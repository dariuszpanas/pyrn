//! Comprehensive soundness, symbol-level precision, in-memory policy, and CAS cache test suite for `pyrn-core`.
//!
//! Works under both `--no-default-features` (pure in-memory tests) and `--all-features` (incl. `cache` & `process`).

use std::collections::{BTreeMap, BTreeSet};

use pyrn_core::{
    CacheSafety, ChangedFileSpec, ChangedSymbols, CompactReceipt, ConfidenceTier, CrashCapsule,
    DEFAULT_METRICS_PREFIX, DependencyGraph, DynamicTestTrace, DynamicTraceFile, DynamicTraceIndex,
    ExecVerdict, GraphConfig, InMemoryTree, MAX_CRASH_CAPSULE_BYTES, MAX_RECEIPT_BYTES,
    PlanOptions, PyrnConfig, SlotRole, diff_python_symbols, parse_python_file, plan_python_tests,
};

fn build_synthetic_django_repo() -> InMemoryTree {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[project]
name = "sample-app"
[tool.hatch.build.targets.wheel]
packages = ["src/myapp"]
[tool.pytest.ini_options]
testpaths = ["tests"]
python_files = ["test_*.py", "*_test.py"]
"#
        .to_vec(),
    );
    tree.insert("uv.lock", b"version = 1\n".to_vec());
    tree.insert("src/myapp/__init__.py", b"__version__ = '0.1.0'\n".to_vec());
    tree.insert(
        "src/myapp/subpkg/__init__.py",
        b"from .core import compute\n".to_vec(),
    );
    tree.insert(
        "src/myapp/subpkg/core.py",
        b"from .helpers import helper_fn\ndef compute(x):\n    return helper_fn(x) + 1\n".to_vec(),
    );
    tree.insert(
        "src/myapp/subpkg/helpers.py",
        b"def helper_fn(x):\n    return x * 2\n".to_vec(),
    );
    tree.insert(
        "src/myapp/lazy_dep.py",
        b"def secret():\n    return 42\n".to_vec(),
    );
    tree.insert(
        "src/myapp/patched_target.py",
        b"def fetch():\n    return 'live'\n".to_vec(),
    );
    tree.insert("src/myapp/models.py", b"class Job:\n    pass\n".to_vec());
    tree.insert(
        "src/myapp/apps.py",
        br#"
class MyAppConfig:
    def ready(self):
        from myapp.conf.settings_helper import validate_settings
        validate_settings()
"#
        .to_vec(),
    );
    tree.insert("src/myapp/migrations/__init__.py", b"".to_vec());
    tree.insert(
        "src/myapp/migrations/0001_initial.py",
        b"operations = []\n".to_vec(),
    );
    tree.insert(
        "src/myapp/admin.py",
        b"class JobAdmin:\n    pass\n".to_vec(),
    );
    tree.insert(
        "src/myapp/management/commands/run_worker.py",
        b"def handle():\n    return True\n".to_vec(),
    );
    tree.insert(
        "src/myapp/workflows.py",
        b"_cached = None\ndef run_wf():\n    return 1\n".to_vec(),
    );
    tree.insert(
        "src/myapp/shared_defaults.py",
        b"DEFAULT_RETRIES = 3\n".to_vec(),
    );
    tree.insert(
        "src/myapp/result_storage.py",
        br#"
import os

_DEFAULT_PREFIX = "results"

class ResultStorageError(RuntimeError):
    pass

def _validate_prefix(cfg):
    return cfg.get("PREFIX", _DEFAULT_PREFIX)

def validate_storage_configuration(cfg):
    if not _validate_prefix(cfg):
        raise ResultStorageError("bad prefix")

class FilesystemResultStorage:
    def delete(self, key):
        return key
"#
        .to_vec(),
    );
    tree.insert(
        "src/myapp/conf/settings_helper.py",
        br#"
from myapp.shared_defaults import DEFAULT_RETRIES

TIMEOUT = 30

def validate_settings():
    from myapp.result_storage import ResultStorageError, validate_storage_configuration
    validate_storage_configuration({})
    return DEFAULT_RETRIES
"#
        .to_vec(),
    );
    tree.insert("testproject/urls.py", b"urlpatterns = []\n".to_vec());
    tree.insert(
        "testproject/templates/index.html",
        b"<h1>Hi</h1>\n".to_vec(),
    );
    tree.insert(".github/workflows/ci.yml", b"name: CI\n".to_vec());

    tree.insert(
        "tests/conftest.py",
        br#"
import pytest
from tests.harness_helper import shared_boot

@pytest.fixture()
def ray_cluster():
    yield "ray"

@pytest.fixture(autouse=True)
def _seed_db(request):
    database_fixtures = {"db", "transactional_db"}
    if not request.node.get_closest_marker("django_db"):
        return
    from myapp.models import Job

@pytest.fixture(autouse=True)
def _clear_caches():
    try:
        import myapp.workflows as wf
        wf._cached = None
    except ImportError:
        pass
"#
        .to_vec(),
    );
    tree.insert(
        "tests/harness_helper.py",
        b"def shared_boot():\n    return True\n".to_vec(),
    );

    tree.insert(
        "tests/unit/test_core.py",
        b"from myapp.subpkg import compute\ndef test_compute():\n    assert compute(2) == 5\n"
            .to_vec(),
    );
    tree.insert(
        "tests/unit/test_lazy_and_patch.py",
        br#"
from unittest.mock import patch
def test_lazy_and_patched():
    from myapp.lazy_dep import secret
    with patch("myapp.patched_target.fetch", return_value="mocked"):
        assert secret() == 42
"#
        .to_vec(),
    );
    tree.insert(
        "tests/integration/test_db_and_cmd.py",
        br#"
import pytest
from django.core.management import call_command

@pytest.mark.django_db
def test_worker_cmd():
    call_command("run_worker")
"#
        .to_vec(),
    );
    tree.insert(
        "tests/unit/test_ci_policy.py",
        br#"
from pathlib import Path
ROOT = Path(__file__).parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
def test_ci_exists():
    assert (WORKFLOWS / "ci.yml").exists()
"#
        .to_vec(),
    );
    tree.insert(
        "tests/unit/test_source_check.py",
        br#"
import inspect
from myapp.subpkg import helpers
def test_helper_source_comment():
    assert "helper_fn" in inspect.getsource(helpers)
"#
        .to_vec(),
    );
    tree.insert(
        "tests/integration/test_real_ray.py",
        br#"
import pytest
@pytest.mark.real_ray
def test_live_ray(ray_cluster):
    assert ray_cluster == "ray"
"#
        .to_vec(),
    );
    tree.insert(
        "tests/unit/test_workflows.py",
        b"from myapp.workflows import run_wf\ndef test_wf():\n    assert run_wf() == 1\n".to_vec(),
    );
    tree.insert(
        "tests/integration/test_admin_ui.py",
        br#"
from django.contrib import admin
from django.urls import reverse
def test_admin_page(client):
    assert client is not None
"#
        .to_vec(),
    );
    // Uses `*_test.py` naming convention AND imports `FilesystemResultStorage` directly!
    tree.insert(
        "tests/unit/result_storage_test.py",
        br#"
from myapp.result_storage import FilesystemResultStorage
def test_fs_delete():
    assert FilesystemResultStorage().delete("k") == "k"
"#
        .to_vec(),
    );

    tree
}

#[test]
fn symbol_level_tia_breaks_apps_result_storage_coupling_soundly_and_preserves_cache_duality() {
    let base_tree = build_synthetic_django_repo();

    // Case A: Edit ONLY `FilesystemResultStorage.delete` + add stdlib `import secrets` + helper `_verify_delete`.
    // `validate_storage_configuration` is completely untouched!
    let mut edited_fs_only = base_tree.clone();
    edited_fs_only.insert(
        "src/myapp/result_storage.py",
        br#"
import os
import secrets

_DEFAULT_PREFIX = "results"

class ResultStorageError(RuntimeError):
    pass

def _validate_prefix(cfg):
    return cfg.get("PREFIX", _DEFAULT_PREFIX)

def validate_storage_configuration(cfg):
    if not _validate_prefix(cfg):
        raise ResultStorageError("bad prefix")

def _verify_delete(key):
    return secrets.token_hex(4) + key

class FilesystemResultStorage:
    def delete(self, key):
        return _verify_delete(key)
"#
        .to_vec(),
    );

    let plan_fs = plan_python_tests(
        Some(&base_tree),
        &edited_fs_only,
        None,
        &PlanOptions {
            tier: ConfidenceTier::StrictImpacted,
            ..PlanOptions::default()
        },
    );
    let selected_fs: BTreeSet<&str> = plan_fs.selected_files.iter().map(String::as_str).collect();
    assert!(
        selected_fs.contains("tests/unit/result_storage_test.py"),
        "direct importer of FilesystemResultStorage MUST be selected (and *_test.py discovered!)"
    );
    assert!(
        !selected_fs.contains("tests/integration/test_db_and_cmd.py"),
        "unrelated DB test reaching result_storage only via apps->validate_settings->validate_storage_configuration must be PRUNED: got {selected_fs:?}"
    );
    assert!(plan_fs.impact.symbol_pruned_edges > 0);

    // Check mathematical cache-key duality: `test_db_and_cmd.py` cache key stays IDENTICAL,
    // while `result_storage_test.py` cache key CHANGES!
    let g_base = DependencyGraph::build(&base_tree, None, GraphConfig::default());
    let g_edit = DependencyGraph::build(&edited_fs_only, None, GraphConfig::default());
    let env = BTreeMap::new();
    let k_base = g_base.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
    let k_edit = g_edit.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);

    let db_base = k_base
        .iter()
        .find(|k| k.file_path == "tests/integration/test_db_and_cmd.py")
        .unwrap();
    let db_edit = k_edit
        .iter()
        .find(|k| k.file_path == "tests/integration/test_db_and_cmd.py")
        .unwrap();
    assert_eq!(
        db_base.cache_key, db_edit.cache_key,
        "symbol-level cache key for unrelated DB test must remain a cache HIT"
    );

    let rs_base = k_base
        .iter()
        .find(|k| k.file_path == "tests/unit/result_storage_test.py")
        .unwrap();
    let rs_edit = k_edit
        .iter()
        .find(|k| k.file_path == "tests/unit/result_storage_test.py")
        .unwrap();
    assert_ne!(
        rs_base.cache_key, rs_edit.cache_key,
        "cache key for direct FilesystemResultStorage test must invalidate"
    );

    // Case B (Soundness!): Edit `_DEFAULT_PREFIX` (transitively used by `validate_storage_configuration` via `_validate_prefix`!).
    // MUST impact BOTH `test_db_and_cmd.py` AND invalidate its cache key!
    let mut edited_validator_dep = base_tree.clone();
    edited_validator_dep.insert(
        "src/myapp/result_storage.py",
        br#"
import os

_DEFAULT_PREFIX = "results_v2"

class ResultStorageError(RuntimeError):
    pass

def _validate_prefix(cfg):
    return cfg.get("PREFIX", _DEFAULT_PREFIX)

def validate_storage_configuration(cfg):
    if not _validate_prefix(cfg):
        raise ResultStorageError("bad prefix")

class FilesystemResultStorage:
    def delete(self, key):
        return key
"#
        .to_vec(),
    );
    let plan_val = plan_python_tests(
        Some(&base_tree),
        &edited_validator_dep,
        None,
        &PlanOptions {
            tier: ConfidenceTier::StrictImpacted,
            ..PlanOptions::default()
        },
    );
    let selected_val: BTreeSet<&str> = plan_val.selected_files.iter().map(String::as_str).collect();
    assert!(
        selected_val.contains("tests/integration/test_db_and_cmd.py"),
        "editing constant transitively used by validate_storage_configuration MUST impact DB tests!"
    );
    let g_val = DependencyGraph::build(&edited_validator_dep, None, GraphConfig::default());
    let k_val = g_val.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted);
    let db_val = k_val
        .iter()
        .find(|k| k.file_path == "tests/integration/test_db_and_cmd.py")
        .unwrap();
    assert_ne!(
        db_base.cache_key, db_val.cache_key,
        "editing transitive dependency of validate_storage_configuration MUST invalidate DB cache key!"
    );

    // Case C (`TransitiveImpacted`): symbol pruning is disabled -> editing `FilesystemResultStorage` impacts DB test too!
    let plan_trans = plan_python_tests(
        Some(&base_tree),
        &edited_fs_only,
        None,
        &PlanOptions {
            tier: ConfidenceTier::TransitiveImpacted,
            ..PlanOptions::default()
        },
    );
    let selected_trans: BTreeSet<&str> = plan_trans
        .selected_files
        .iter()
        .map(String::as_str)
        .collect();
    assert!(
        selected_trans.contains("tests/integration/test_db_and_cmd.py"),
        "TransitiveImpacted must disable symbol pruning and run full file-level closure"
    );
}

#[test]
fn transitive_import_reexport_lazy_patch_and_django_soundness() {
    let tree = build_synthetic_django_repo();
    let g = DependencyGraph::build(&tree, None, GraphConfig::default());

    let r = g.compute_impact(
        &["src/myapp/subpkg/helpers.py".to_string()],
        &BTreeSet::new(),
        ConfidenceTier::StrictImpacted,
    );
    let files: BTreeSet<&str> = r.impacted.iter().map(|i| i.test_file.as_str()).collect();
    assert!(files.contains("tests/unit/test_core.py"));
    assert!(files.contains("tests/unit/test_source_check.py"));
    assert!(!files.contains("tests/unit/test_ci_policy.py"));
    assert!(!files.contains("tests/unit/test_workflows.py"));

    for f in ["src/myapp/lazy_dep.py", "src/myapp/patched_target.py"] {
        let res = g.compute_impact(
            &[f.to_string()],
            &BTreeSet::new(),
            ConfidenceTier::StrictImpacted,
        );
        let hit: BTreeSet<&str> = res.impacted.iter().map(|i| i.test_file.as_str()).collect();
        assert!(
            hit.contains("tests/unit/test_lazy_and_patch.py"),
            "missed {f}"
        );
        assert_eq!(hit.len(), 1);
    }

    // Django migrations (existing + brand new), management commands, admin & templates
    for changed in [
        "src/myapp/migrations/0001_initial.py",
        "src/myapp/migrations/0002_new_index.py",
        "src/myapp/management/commands/run_worker.py",
        "src/myapp/shared_defaults.py",
    ] {
        let res = g.compute_impact(
            &[changed.to_string()],
            &BTreeSet::new(),
            ConfidenceTier::StrictImpacted,
        );
        let hit: BTreeSet<&str> = res.impacted.iter().map(|i| i.test_file.as_str()).collect();
        assert!(
            hit.contains("tests/integration/test_db_and_cmd.py"),
            "missed DB test for {changed}"
        );
    }

    for asset in [
        "src/myapp/admin.py",
        "testproject/templates/index.html",
        "testproject/urls.py",
    ] {
        let res = g.compute_impact(
            &[asset.to_string()],
            &BTreeSet::new(),
            ConfidenceTier::StrictImpacted,
        );
        let hit: BTreeSet<&str> = res.impacted.iter().map(|i| i.test_file.as_str()).collect();
        assert!(
            hit.contains("tests/integration/test_admin_ui.py"),
            "missed {asset}"
        );
    }
}

#[test]
fn conftest_scoping_fail_closed_and_source_introspection_guards() {
    let tree = build_synthetic_django_repo();
    let smart_g = DependencyGraph::build(&tree, None, GraphConfig::default());

    let smart_res = smart_g.compute_impact(
        &["src/myapp/workflows.py".to_string()],
        &BTreeSet::new(),
        ConfidenceTier::StrictImpacted,
    );
    assert_eq!(smart_res.impacted_test_files, 1);
    assert_eq!(
        smart_res.impacted[0].test_file,
        "tests/unit/test_workflows.py"
    );

    let (strict_cfg, _) =
        GraphConfig::default().effective_for_tier(ConfidenceTier::TransitiveImpacted);
    let strict_g = DependencyGraph::build(&tree, None, strict_cfg);
    let strict_res = strict_g.compute_impact(
        &["src/myapp/workflows.py".to_string()],
        &BTreeSet::new(),
        ConfidenceTier::TransitiveImpacted,
    );
    assert_eq!(strict_res.impacted_test_files, strict_res.total_test_files);

    // Direct conftest edit, uv.lock edit, or unknown config edit -> FullVerified!
    for trig in ["tests/conftest.py", "uv.lock", "deploy/mystery.cfg"] {
        let res = smart_g.compute_impact(
            &[trig.to_string()],
            &BTreeSet::new(),
            ConfidenceTier::StrictImpacted,
        );
        assert_eq!(
            res.effective_tier,
            ConfidenceTier::FullVerified,
            "failed closed for {trig}"
        );
    }

    // Comment-only edit on `test_source_check.py` ITSELF and on its dependency `helpers.py` must run!
    let mut comment_only = BTreeSet::new();
    comment_only.insert("tests/unit/test_source_check.py".to_string());
    comment_only.insert("tests/unit/test_core.py".to_string());
    let self_res = smart_g.compute_impact(
        &[
            "tests/unit/test_source_check.py".to_string(),
            "tests/unit/test_core.py".to_string(),
        ],
        &comment_only,
        ConfidenceTier::StrictImpacted,
    );
    let self_hit: BTreeSet<&str> = self_res
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(self_hit.contains("tests/unit/test_source_check.py"));
    assert!(!self_hit.contains("tests/unit/test_core.py"));
}

#[test]
fn dynamic_env_proxy_and_allowlisted_env_prefixes_invalidate_cache_keys() {
    let tree = build_synthetic_django_repo();

    // Dynamic trace reports `test_core.py::test_compute` dynamically read `CUSTOM_FEATURE_FLAG`
    let dyn_idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12.12".to_string(),
        monitoring_backend: "sys.monitoring.PY_START+DISABLE(file)+audit+env".to_string(),
        total_wall_ms: 5.0,
        tests: vec![DynamicTestTrace {
            nodeid: "tests/unit/test_core.py::test_compute".to_string(),
            file_path: "tests/unit/test_core.py".to_string(),
            outcome: "passed".to_string(),
            duration_ms: 1.0,
            env_vars_read: BTreeMap::from([(
                "CUSTOM_FEATURE_FLAG".to_string(),
                Some("1".to_string()),
            )]),
            ..Default::default()
        }],
    });

    let g = DependencyGraph::build(&tree, Some(&dyn_idx), GraphConfig::default());

    let env1 = BTreeMap::from([
        ("CUSTOM_FEATURE_FLAG".to_string(), "1".to_string()),
        (
            "DJANGO_SETTINGS_MODULE".to_string(),
            "settings_a".to_string(),
        ),
    ]);
    let env2 = BTreeMap::from([
        ("CUSTOM_FEATURE_FLAG".to_string(), "0".to_string()),
        (
            "DJANGO_SETTINGS_MODULE".to_string(),
            "settings_a".to_string(),
        ),
    ]);
    let env3 = BTreeMap::from([
        ("CUSTOM_FEATURE_FLAG".to_string(), "1".to_string()),
        (
            "DJANGO_SETTINGS_MODULE".to_string(),
            "settings_b".to_string(),
        ),
    ]);

    let k1 = g.compute_all_cache_keys(&env1, ConfidenceTier::StrictImpacted);
    let k2 = g.compute_all_cache_keys(&env2, ConfidenceTier::StrictImpacted);
    let k3 = g.compute_all_cache_keys(&env3, ConfidenceTier::StrictImpacted);

    let core1 = k1
        .iter()
        .find(|k| k.file_path == "tests/unit/test_core.py")
        .unwrap();
    let core2 = k2
        .iter()
        .find(|k| k.file_path == "tests/unit/test_core.py")
        .unwrap();
    let wf1 = k1
        .iter()
        .find(|k| k.file_path == "tests/unit/test_workflows.py")
        .unwrap();
    let wf2 = k2
        .iter()
        .find(|k| k.file_path == "tests/unit/test_workflows.py")
        .unwrap();
    let wf3 = k3
        .iter()
        .find(|k| k.file_path == "tests/unit/test_workflows.py")
        .unwrap();

    // `CUSTOM_FEATURE_FLAG` change invalidates `test_core.py` (which read it) but NOT `test_workflows.py`!
    assert_ne!(core1.cache_key, core2.cache_key);
    assert_eq!(wf1.cache_key, wf2.cache_key);
    assert!(matches!(
        core1.safety,
        CacheSafety::EnvDependentCacheable { .. }
    ));

    // Allowlisted `DJANGO_*` prefix change invalidates ALL tests (incl. `test_workflows.py`)!
    assert_ne!(wf1.cache_key, wf3.cache_key);
}

#[test]
fn policy_reads_authoritative_config_from_base_tree_and_bounds_receipts() {
    let mut base = build_synthetic_django_repo();
    base.insert(
        ".pyrn.toml",
        b"unknown_path_policy = \"full\"\nextra_full_triggers = [\"custom_trigger.cfg\"]\n"
            .to_vec(),
    );

    // Malicious candidate tries to weaken `.pyrn.toml` to `mapped_only` while modifying `custom_trigger.cfg`!
    let mut cand = base.clone();
    cand.insert(
        ".pyrn.toml",
        b"unknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    cand.insert("custom_trigger.cfg", b"tampered = true\n".to_vec());

    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(
        plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "authoritative base_tree policy must fail closed even when candidate edits .pyrn.toml"
    );

    // Verify receipt & crash capsule byte ceilings and generic KV metrics prefixing!
    let receipt_bytes = plan.receipt.to_bounded_json();
    assert!(receipt_bytes.len() <= MAX_RECEIPT_BYTES);
    assert!(
        plan.metrics
            .to_kv_line(DEFAULT_METRICS_PREFIX)
            .starts_with("PYRN_METRIC ")
    );
    assert!(
        plan.metrics
            .to_kv_line("CUSTOM_METRIC")
            .starts_with("CUSTOM_METRIC ")
    );

    let long_err = "E   AssertionError: ".to_string() + &"x".repeat(400);
    let cap =
        CrashCapsule::from_failure("pyrn-test", "tests/unit/test_big.py::test_boom", &long_err);
    assert!(cap.summary.len() <= MAX_CRASH_CAPSULE_BYTES);
    assert_eq!(ExecVerdict::Pass.as_str(), "pass");
    assert_eq!(ExecVerdict::Failed.as_str(), "failed");
    assert_eq!(ExecVerdict::Flaky.as_str(), "flaky");
    assert_eq!(ExecVerdict::Pass.exit_code(), 0);
    assert_eq!(ExecVerdict::Flaky.exit_code(), 0);
    assert_eq!(ExecVerdict::Failed.exit_code(), 1);
    assert_eq!(ExecVerdict::ConfigError.exit_code(), 2);
}

#[test]
fn pyrn_toml_and_symbol_diff_handle_preamble_changes_fail_closed() {
    let cfg = PyrnConfig::default();
    let before = parse_python_file("src/m.py", b"X = 1\ndef f():\n    return X\n", "r1", &cfg);
    // Adding top-level executable side-effect call MUST change preamble -> `ChangedSymbols::All`
    let after = parse_python_file(
        "src/m.py",
        b"X = 1\nregister_global()\ndef f():\n    return X\n",
        "r2",
        &cfg,
    );
    assert_eq!(diff_python_symbols(&before, &after), ChangedSymbols::All);

    // Pure `CompactReceipt` schema check
    let r = CompactReceipt {
        schema: CompactReceipt::SCHEMA_V1.to_string(),
        verdict: ExecVerdict::Flaky,
        tier: ConfidenceTier::StrictImpacted,
        role: SlotRole::Verify,
        env_fingerprint: "0123456789abcdef0123456789abcdef".to_string(),
        wall_ms: 42,
        tests_total: 10,
        tests_selected: 2,
        tests_cached: 8,
        tests_tainted: 0,
        tests_passed: 10,
        tests_failed: 0,
        tests_skipped: 0,
        tests_flaky: 1,
        worker_restarts: 0,
        fast_path_tests: 2,
        crash_capsule: None,
        summary: "flaky".to_string(),
    };
    assert!(r.to_bounded_json().len() <= MAX_RECEIPT_BYTES);
}

#[cfg(feature = "cache")]
#[test]
fn cache_refuses_failed_partial_fail_cross_role_and_supports_pruning() {
    use pyrn_core::{CachedTestEntry, CasTestCache};

    let dyn_idx = DynamicTraceIndex::from_trace_file(DynamicTraceFile {
        schema_version: 1,
        python_version: "3.12.12".to_string(),
        monitoring_backend: "sys.monitoring".to_string(),
        total_wall_ms: 5.0,
        tests: vec![
            DynamicTestTrace {
                nodeid: "tests/unit/test_core.py::test_compute[a]".to_string(),
                file_path: "tests/unit/test_core.py".to_string(),
                outcome: "passed".to_string(),
                duration_ms: 1.0,
                ..Default::default()
            },
            DynamicTestTrace {
                nodeid: "tests/unit/test_core.py::test_compute[b]".to_string(),
                file_path: "tests/unit/test_core.py".to_string(),
                outcome: "failed".to_string(),
                duration_ms: 1.0,
                ..Default::default()
            },
        ],
    });
    assert!(
        !dyn_idx
            .by_base_nodeid
            .get("tests/unit/test_core.py::test_compute")
            .unwrap()
            .all_passed()
    );

    let mut cache = CasTestCache::open_in_memory().unwrap();
    cache
        .put_batch(&[
            CachedTestEntry {
                cache_key: "k_pass".to_string(),
                role: SlotRole::Agent,
                project_fp: "p1".to_string(),
                env_fingerprint: "e1".to_string(),
                nodeid: "t1".to_string(),
                outcome: "passed".to_string(),
                duration_ms: 1.0,
                commit_sha: "abc".to_string(),
                witness_128b: String::new(),
                confidence_tier: "strict_impacted".to_string(),
                created_at_epoch_s: 1_000,
                hit_count: 0,
            },
            CachedTestEntry {
                cache_key: "k_fail".to_string(),
                role: SlotRole::Agent,
                project_fp: "p1".to_string(),
                env_fingerprint: "e1".to_string(),
                nodeid: "t2".to_string(),
                outcome: "failed".to_string(),
                duration_ms: 1.0,
                commit_sha: "abc".to_string(),
                witness_128b: "boom".to_string(),
                confidence_tier: "strict_impacted".to_string(),
                created_at_epoch_s: 1_000,
                hit_count: 0,
            },
        ])
        .unwrap();

    let hits_agent = cache
        .lookup_passing_hits(
            SlotRole::Agent,
            "p1",
            "e1",
            &["k_pass".to_string(), "k_fail".to_string()],
            true,
        )
        .unwrap();
    assert!(hits_agent.contains_key("k_pass"));
    assert!(!hits_agent.contains_key("k_fail"));

    // Cross-role isolation (`Verify` sees 0 `Agent` entries)
    let hits_verify = cache
        .lookup_passing_hits(SlotRole::Verify, "p1", "e1", &["k_pass".to_string()], false)
        .unwrap();
    assert!(hits_verify.is_empty());

    // Prune old entries (`created_at_epoch_s = 1_000` is older than 1 day!)
    let pruned = cache
        .prune_older_than_days(1, Some(SlotRole::Agent))
        .unwrap();
    assert_eq!(pruned, 2);
    assert_eq!(cache.stats().unwrap().total_entries, 0);
}

#[test]
fn package_init_reexport_and_dunder_main_soundness_and_cache_duality() {
    let mut base = InMemoryTree::default();
    base.insert("pyproject.toml", b"[project]\nname = \"demo\"\n".to_vec());
    base.insert(
        "src/pkg/__init__.py",
        b"from pkg.entry import execute_task\n__all__ = [\"execute_task\"]\n".to_vec(),
    );
    base.insert(
        "src/pkg/storage.py",
        b"class FSStorage:\n    def delete(self):\n        return 1\n".to_vec(),
    );
    base.insert(
        "src/pkg/entry.py",
        br#"
def execute_task():
    from pkg.storage import FSStorage
    return FSStorage().delete()

def main():
    return execute_task()

if __name__ == "__main__":
    raise SystemExit(main())
"#
        .to_vec(),
    );
    base.insert(
        "src/pkg/sibling.py",
        b"def sibling_helper():\n    return 42\n".to_vec(),
    );
    base.insert(
        "tests/test_sibling.py",
        b"from pkg.sibling import sibling_helper\ndef test_sib():\n    assert sibling_helper() == 42\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_entry.py",
        b"from pkg import execute_task\ndef test_ent():\n    assert execute_task() == 1\n".to_vec(),
    );

    // 1. Editing `FSStorage.delete` must impact `test_entry.py`, MUST NOT impact `test_sibling.py`
    //    (even though `test_sibling.py` triggers `pkg/__init__.py` via PackageInit and `entry.py` has
    //    `if __name__ == "__main__": main()`), AND must preserve `test_sibling.py`'s cache key!
    let mut edit_storage = base.clone();
    edit_storage.insert(
        "src/pkg/storage.py",
        b"class FSStorage:\n    def delete(self):\n        return 2\n".to_vec(),
    );
    let plan1 = plan_python_tests(Some(&base), &edit_storage, None, &PlanOptions::default());
    let impacted1: BTreeSet<&str> = plan1
        .impact
        .impacted
        .iter()
        .map(|i| i.test_file.as_str())
        .collect();
    assert!(impacted1.contains("tests/test_entry.py"));
    assert!(
        !impacted1.contains("tests/test_sibling.py"),
        "PackageInit re-export must NOT fan out to unrelated sibling: {impacted1:?}"
    );

    let g_base = DependencyGraph::build(
        &base,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&base)),
    );
    let g_edit = DependencyGraph::build(
        &edit_storage,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&edit_storage)),
    );
    let k_base: BTreeMap<String, String> = g_base
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    let k_edit: BTreeMap<String, String> = g_edit
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_eq!(
        k_base["tests/test_sibling.py::test_sib"], k_edit["tests/test_sibling.py::test_sib"],
        "cache key for sibling test must remain stable across unrelated FSStorage edit"
    );
    assert_ne!(
        k_base["tests/test_entry.py::test_ent"], k_edit["tests/test_entry.py::test_ent"],
        "cache key for entry test MUST invalidate when FSStorage changes"
    );

    // 2. Direct edit to `pkg/__init__.py` MUST impact `test_sibling.py` AND invalidate its cache key!
    let mut edit_init = base.clone();
    edit_init.insert(
        "src/pkg/__init__.py",
        b"from pkg.entry import execute_task\nINIT_FLAG = 1\n__all__ = [\"execute_task\"]\n"
            .to_vec(),
    );
    let plan2 = plan_python_tests(Some(&base), &edit_init, None, &PlanOptions::default());
    assert!(
        plan2
            .impact
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_sibling.py"),
        "direct edit to pkg/__init__.py must impact sibling tests"
    );
    let g_init = DependencyGraph::build(
        &edit_init,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&edit_init)),
    );
    let k_init: BTreeMap<String, String> = g_init
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        k_base["tests/test_sibling.py::test_sib"], k_init["tests/test_sibling.py::test_sib"],
        "direct edit to pkg/__init__.py must invalidate sibling cache key"
    );

    // 3. If `pkg/__init__.py` calls `execute_task()` at import time (preamble), editing `FSStorage`
    //    MUST impact `test_sibling.py` AND invalidate its cache key (zero false negatives)!
    let mut base_eager = base.clone();
    base_eager.insert(
        "src/pkg/__init__.py",
        b"from pkg.entry import execute_task\nBOOT = execute_task()\n__all__ = [\"execute_task\"]\n"
            .to_vec(),
    );
    let mut edit_eager = base_eager.clone();
    edit_eager.insert(
        "src/pkg/storage.py",
        b"class FSStorage:\n    def delete(self):\n        return 2\n".to_vec(),
    );
    let plan3 = plan_python_tests(
        Some(&base_eager),
        &edit_eager,
        None,
        &PlanOptions::default(),
    );
    assert!(
        plan3
            .impact
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_sibling.py"),
        "import-time call in pkg/__init__.py must fail closed to all sibling tests"
    );
    let g_eb = DependencyGraph::build(
        &base_eager,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&base_eager)),
    );
    let g_ee = DependencyGraph::build(
        &edit_eager,
        None,
        GraphConfig::from_project(PyrnConfig::from_tree(&edit_eager)),
    );
    let k_eb: BTreeMap<String, String> = g_eb
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    let k_ee: BTreeMap<String, String> = g_ee
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_ne!(
        k_eb["tests/test_sibling.py::test_sib"], k_ee["tests/test_sibling.py::test_sib"],
        "import-time call in pkg/__init__.py must invalidate sibling cache key"
    );

    // 4. Deleting `execute_task` from `entry.py` breaks `pkg/__init__.py` at import time (`ImportError`)
    //    -> MUST fail closed and impact `test_sibling.py`!
    let mut del_sym = base.clone();
    del_sym.insert("src/pkg/entry.py", b"def other():\n    return 0\n".to_vec());
    let plan4 = plan_python_tests(Some(&base), &del_sym, None, &PlanOptions::default());
    assert!(
        plan4
            .impact
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_sibling.py"),
        "deleting a re-exported symbol must fail closed to catch ImportError in sibling tests"
    );
}

#[test]
fn multi_file_unmapped_no_cross_bleed_and_deleted_global_trigger_fail_closed() {
    // 1. Multi-file commit: `src/pkg/mod_a.py` prunes an unrelated symbol edge (so `file_symbol_pruned > 0`),
    //    AND `src/pkg/orphan_plugin.py` has ZERO static importers (`matched_any == false`, `file_symbol_pruned == 0`).
    //    Under `UnknownPathPolicy::Full`, `mod_a.py`'s pruned edge MUST NOT bleed over and exempt `orphan_plugin.py`!
    let mut base = InMemoryTree::default();
    base.insert("pyproject.toml", b"[project]\nname = \"demo\"\n".to_vec());
    base.insert("src/pkg/__init__.py", b"".to_vec());
    base.insert(
        "src/pkg/mod_a.py",
        b"def used_fn():\n    return 1\ndef unused_fn():\n    return 2\n".to_vec(),
    );
    base.insert(
        "src/pkg/orphan_plugin.py",
        b"def plugin_hook():\n    return 'v1'\n".to_vec(),
    );
    base.insert(
        "tests/test_a.py",
        b"from pkg.mod_a import used_fn\ndef test_used():\n    assert used_fn() == 1\n".to_vec(),
    );

    let mut cand = base.clone();
    cand.insert(
        "src/pkg/mod_a.py",
        b"def used_fn():\n    return 1\ndef unused_fn():\n    return 999\n".to_vec(),
    );
    cand.insert(
        "src/pkg/orphan_plugin.py",
        b"def plugin_hook():\n    return 'v2'\n".to_vec(),
    );
    let plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(
        plan.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "pruned edge on mod_a.py must NOT suppress UnknownPathPolicy::Full fallback for orphan_plugin.py"
    );
    assert!(
        plan.impact
            .full_fallback_reasons
            .iter()
            .any(|r| r.contains("orphan_plugin.py")),
        "expected full_fallback_reasons to cite orphan_plugin.py, got {:?}",
        plan.impact.full_fallback_reasons
    );

    // 2. Deleting a global trigger (`.pyrn.toml` / `pytest.ini`) even under `UnknownPathPolicy::MappedOnly`
    //    MUST still trigger `ConfidenceTier::FullVerified` (global triggers are registered unconditionally).
    let mut base_cfg = base.clone();
    base_cfg.insert(
        ".pyrn.toml",
        b"unknown_path_policy = \"mapped_only\"\n".to_vec(),
    );
    let mut cand_del_cfg = base.clone();
    // `.pyrn.toml` deleted in candidate (not present in candidate tree at all!)
    cand_del_cfg.insert("pytest.ini", b"[pytest]\n".to_vec());
    let plan_del = plan_python_tests(
        Some(&base_cfg),
        &cand_del_cfg,
        None,
        &PlanOptions::default(),
    );
    assert_eq!(
        plan_del.impact.effective_tier,
        ConfidenceTier::FullVerified,
        "deleting `.pyrn.toml` or adding `pytest.ini` must trigger FullVerified even under mapped_only"
    );
    assert!(
        plan_del
            .impact
            .full_fallback_reasons
            .iter()
            .any(|r| r.contains(".pyrn.toml")),
        "expected deleted `.pyrn.toml` to hit global trigger, got {:?}",
        plan_del.impact.full_fallback_reasons
    );
}

#[test]
fn inherited_unittest_zero_static_test_file_is_selected_by_tia() {
    let mut base = InMemoryTree::default();
    base.insert("pyproject.toml", b"[project]\nname = \"demo\"\n".to_vec());
    base.insert(
        "tests/base_helpers.py",
        b"import unittest\nclass BaseCheck(unittest.TestCase):\n    def test_inherited(self):\n        assert True\n"
            .to_vec(),
    );
    base.insert(
        "tests/test_child.py",
        b"from tests.base_helpers import BaseCheck\nclass TestChild(BaseCheck):\n    pass\n"
            .to_vec(),
    );

    // 1. Editing the base class file MUST select `tests/test_child.py` even though it has 0 static `def test_*`!
    let mut edit_base = base.clone();
    edit_base.insert(
        "tests/base_helpers.py",
        b"import unittest\nclass BaseCheck(unittest.TestCase):\n    def test_inherited(self):\n        assert False\n"
            .to_vec(),
    );
    let plan1 = plan_python_tests(Some(&base), &edit_base, None, &PlanOptions::default());
    assert!(
        plan1
            .impact
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_child.py"),
        "inherited unittest test file with 0 static test funcs must be selected when base class changes: {:?}",
        plan1.impact.impacted
    );

    // 2. Directly editing `tests/test_child.py` MUST also select it!
    let mut edit_child = base.clone();
    edit_child.insert(
        "tests/test_child.py",
        b"from tests.base_helpers import BaseCheck\nclass TestChild(BaseCheck):\n    flag = 1\n"
            .to_vec(),
    );
    let plan2 = plan_python_tests(Some(&base), &edit_child, None, &PlanOptions::default());
    assert!(
        plan2
            .impact
            .impacted
            .iter()
            .any(|i| i.test_file == "tests/test_child.py"),
        "direct edit to inherited unittest test file must select it: {:?}",
        plan2.impact.impacted
    );
}

#[test]
fn symbol_level_tia_breaks_hub_module_fanout_with_full_recall() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"hub-app\"\n[tool.hatch.build.targets.wheel]\npackages = [\"src/hubapp\"]\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n".to_vec(),
    );
    base.insert("src/hubapp/__init__.py", b"".to_vec());
    base.insert(
        "src/hubapp/storage.py",
        b"class LocalStorage:\n    def delete(self, k):\n        return f'rm:{k}'\n\nclass RemoteStorage:\n    def fetch(self, k):\n        return f'get:{k}'\n".to_vec(),
    );
    base.insert(
        "src/hubapp/settings.py",
        b"from hubapp.storage import RemoteStorage\nDEFAULT_REMOTE = RemoteStorage\n".to_vec(),
    );
    base.insert(
        "tests/test_local_storage.py",
        b"from hubapp.storage import LocalStorage\ndef test_delete():\n    assert LocalStorage().delete('a') == 'rm:a'\n".to_vec(),
    );
    base.insert(
        "tests/test_remote_storage.py",
        b"from hubapp.storage import RemoteStorage\ndef test_fetch():\n    assert RemoteStorage().fetch('a') == 'get:a'\n".to_vec(),
    );
    base.insert(
        "tests/test_settings.py",
        b"from hubapp.settings import DEFAULT_REMOTE\ndef test_default():\n    assert DEFAULT_REMOTE is not None\n".to_vec(),
    );

    // Edit ONLY `LocalStorage.delete`: symbol-level TIA must select `test_local_storage.py`
    // while pruning `test_remote_storage.py` and `test_settings.py`!
    let mut cand = base.clone();
    cand.insert(
        "src/hubapp/storage.py",
        b"class LocalStorage:\n    def delete(self, k):\n        return f'unlink:{k}'\n\nclass RemoteStorage:\n    def fetch(self, k):\n        return f'get:{k}'\n".to_vec(),
    );

    let sym_plan = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(
        sym_plan.selected_files,
        vec!["tests/test_local_storage.py".to_string()],
        "symbol-level TIA should prune unrelated hub importers"
    );
    assert!(
        sym_plan.impact.symbol_pruned_edges >= 2,
        "expected >= 2 symbol-pruned edges, got {}",
        sym_plan.impact.symbol_pruned_edges
    );

    // Compare against transitive file-level tier (must conservatively select all 3 files)
    let file_opts = PlanOptions {
        tier: ConfidenceTier::TransitiveImpacted,
        ..PlanOptions::default()
    };
    let file_plan = plan_python_tests(Some(&base), &cand, None, &file_opts);
    assert_eq!(file_plan.selected_files.len(), 3);
}

#[cfg(all(feature = "fs", feature = "process"))]
#[test]
fn optional_bench_repo_git_replay_preserves_cochange_recall() {
    use std::path::PathBuf;

    let Ok(repo_str) = std::env::var("PYRN_BENCH_REPO") else {
        return;
    };
    let repo = PathBuf::from(repo_str);
    if !repo.is_dir() {
        return;
    }

    let tree = pyrn_core::FsTreeSource::load_from_fs(&repo).unwrap();
    let cfg = GraphConfig::from_project(PyrnConfig::from_tree(&tree));
    let mut graph = DependencyGraph::build(&tree, None, cfg);

    if let Ok(csv_str) = std::env::var("PYRN_BENCH_TIMINGS_CSV")
        && let Ok(raw) = std::fs::read_to_string(&csv_str)
    {
        for line in raw.lines().skip(1) {
            let parts: Vec<&str> = line.split(',').collect();
            if parts.len() >= 3
                && let Ok(sec) = parts[2].trim().parse::<f64>()
            {
                graph
                    .file_durations_ms
                    .insert(parts[0].trim().replace('\\', "/"), sec * 1000.0);
            }
        }
    }

    let summary =
        pyrn_core::replay_git_history(&repo, &graph, 30, ConfidenceTier::StrictImpacted).unwrap();

    assert_eq!(
        summary.total_cochange_predicted_tests,
        summary.total_cochange_existing_tests,
        "symbol-level TIA must maintain 100% co-change recall! missed: {:?}",
        summary
            .rows
            .iter()
            .filter(|r| !r.cochange_missed_tests.is_empty())
            .map(|r| (&r.sha, &r.cochange_missed_tests))
            .collect::<Vec<_>>()
    );
}

#[test]
fn ignore_paths_and_globs_filter_dependency_graph_and_plan() {
    let mut base = InMemoryTree::default();
    base.insert(
        ".pyrn.toml",
        b"testpaths = [\"tests\"]\nignore = [\"tests/vendor\"]\nignore_globs = [\"*_slow.py\"]\n"
            .to_vec(),
    );
    base.insert("src/app.py", b"def calc():\n    return 1\n".to_vec());
    base.insert(
        "tests/test_fast.py",
        b"from src.app import calc\n\ndef test_fast():\n    assert calc() == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_other.py",
        b"from src.app import calc\n\ndef test_other():\n    assert calc() == 1\n".to_vec(),
    );
    base.insert(
        "tests/vendor/test_vendored.py",
        b"from src.app import calc\n\ndef test_vendored():\n    assert calc() == 1\n".to_vec(),
    );
    base.insert(
        "tests/sub/test_api_slow.py",
        b"from src.app import calc\n\ndef test_slow():\n    assert calc() == 1\n".to_vec(),
    );

    let mut cand = base.clone();
    cand.insert("src/app.py", b"def calc():\n    return 2\n".to_vec());

    // `.pyrn.toml` ignores `tests/vendor` and `*_slow.py`.
    let plan1 = plan_python_tests(Some(&base), &cand, None, &PlanOptions::default());
    assert_eq!(
        plan1.selected_files,
        vec![
            "tests/test_fast.py".to_owned(),
            "tests/test_other.py".to_owned()
        ]
    );

    // CLI/caller `extra_ignore` and `extra_ignore_globs` apply on top of `.pyrn.toml`.
    let plan2 = plan_python_tests(
        Some(&base),
        &cand,
        None,
        &PlanOptions {
            extra_ignore: vec!["tests/test_other.py".to_owned()],
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan2.selected_files, vec!["tests/test_fast.py".to_owned()]);

    let cfg = PyrnConfig::from_tree(&base);
    assert!(cfg.is_ignored("tests/vendor/test_vendored.py"));
    assert!(cfg.is_ignored("tests/sub/test_api_slow.py"));
    assert!(!cfg.is_ignored("tests/test_fast.py"));
}

#[test]
fn pytest_ini_tox_ini_setup_cfg_discovery_precedence_and_norecursedirs() {
    // 1. `setup.cfg` `[tool:pytest]` works even when a non-pytest `pyproject.toml` exists.
    let mut t_setup = InMemoryTree::default();
    t_setup.insert(
        "pyproject.toml",
        b"[project]\nname = \"legacy-app\"\n[tool.hatch.build.targets.wheel]\npackages = [\"src/legacy\"]\n".to_vec(),
    );
    t_setup.insert(
        "setup.cfg",
        concat!(
            "[metadata]\nname = legacy-app\n\n",
            "[tool:pytest]\n",
            "testpaths =\n    specs\n",
            "python_files: spec_*.py\n",
            "python_classes = Spec*\n",
            "python_functions = check_*\n",
            "norecursedirs = .git skipped_dir *_fixtures\n",
        )
        .as_bytes()
        .to_vec(),
    );
    t_setup.insert(
        "specs/spec_ok.py",
        b"def check_ok():\n    assert True\n".to_vec(),
    );
    t_setup.insert(
        "specs/skipped_dir/spec_skip.py",
        b"def check_skip():\n    assert True\n".to_vec(),
    );
    t_setup.insert(
        "specs/old_fixtures/spec_fix.py",
        b"def check_fix():\n    assert True\n".to_vec(),
    );
    let cfg_setup = PyrnConfig::from_tree(&t_setup);
    assert_eq!(cfg_setup.pytest_config_source.as_deref(), Some("setup.cfg"));
    assert_eq!(cfg_setup.testpaths, vec!["specs".to_owned()]);
    assert_eq!(cfg_setup.python_files, vec!["spec_*.py".to_owned()]);
    assert_eq!(cfg_setup.python_classes, vec!["Spec*".to_owned()]);
    assert_eq!(cfg_setup.python_functions, vec!["check_*".to_owned()]);
    assert_eq!(
        cfg_setup.norecursedirs,
        vec![
            ".git".to_owned(),
            "skipped_dir".to_owned(),
            "*_fixtures".to_owned()
        ]
    );
    assert_eq!(cfg_setup.source_roots, vec!["src".to_owned()]);

    let g_setup = DependencyGraph::build(&t_setup, None, GraphConfig::default());
    let files: Vec<&String> = g_setup.tests_by_file.keys().collect();
    assert_eq!(files, vec!["specs/spec_ok.py"]);

    // 2. `tox.ini` `[pytest]` takes precedence over `setup.cfg`.
    let mut t_tox = t_setup.clone();
    t_tox.insert(
        "tox.ini",
        b"[tox]\nenvlist = py312\n\n[pytest]\ntestpaths = tox_tests\npython_files = tox_*.py\n"
            .to_vec(),
    );
    let cfg_tox = PyrnConfig::from_tree(&t_tox);
    assert_eq!(cfg_tox.pytest_config_source.as_deref(), Some("tox.ini"));
    assert_eq!(cfg_tox.testpaths, vec!["tox_tests".to_owned()]);
    assert_eq!(cfg_tox.python_files, vec!["tox_*.py".to_owned()]);

    // 3. `pyproject.toml` `[tool.pytest.ini_options]` takes precedence over `tox.ini` & `setup.cfg`.
    let mut t_pyproj = t_tox.clone();
    t_pyproj.insert(
        "pyproject.toml",
        b"[project]\nname = \"modern\"\n[tool.pytest.ini_options]\ntestpaths = [\"pyproj_tests\"]\n"
            .to_vec(),
    );
    let cfg_pyproj = PyrnConfig::from_tree(&t_pyproj);
    assert_eq!(
        cfg_pyproj.pytest_config_source.as_deref(),
        Some("pyproject.toml")
    );
    assert_eq!(cfg_pyproj.testpaths, vec!["pyproj_tests".to_owned()]);

    // 4. `.pytest.ini` beats `pyproject.toml`, and `pytest.ini` beats `.pytest.ini`.
    let mut t_dot_ini = t_pyproj.clone();
    t_dot_ini.insert(
        ".pytest.ini",
        b"[pytest]\ntestpaths = dot_ini_tests\n".to_vec(),
    );
    let cfg_dot_ini = PyrnConfig::from_tree(&t_dot_ini);
    assert_eq!(
        cfg_dot_ini.pytest_config_source.as_deref(),
        Some(".pytest.ini")
    );
    assert_eq!(cfg_dot_ini.testpaths, vec!["dot_ini_tests".to_owned()]);

    let mut t_ini = t_dot_ini.clone();
    t_ini.insert(
        "pytest.ini",
        b"[pytest]\n# comment\ntestpaths =\n    ini_unit\n    ini_int\n".to_vec(),
    );
    let cfg_ini = PyrnConfig::from_tree(&t_ini);
    assert_eq!(cfg_ini.pytest_config_source.as_deref(), Some("pytest.ini"));
    assert_eq!(
        cfg_ini.testpaths,
        vec!["ini_unit".to_owned(), "ini_int".to_owned()]
    );

    // 5. `.pyrn.toml` overrides all pytest config sources cleanly.
    let mut t_override = t_ini.clone();
    t_override.insert(".pyrn.toml", b"testpaths = [\"override_tests\"]\n".to_vec());
    let cfg_override = PyrnConfig::from_tree(&t_override);
    assert_eq!(
        cfg_override.pytest_config_source.as_deref(),
        Some("pytest.ini")
    );
    assert_eq!(cfg_override.testpaths, vec!["override_tests".to_owned()]);
}

#[test]
fn configurable_serial_markers_and_tainted_markers_fixtures_control_cache_safety() {
    // 1. Defaults: `live_server` is tainted; repo-specific markers/fixtures are NOT hardcoded.
    let mut base = InMemoryTree::default();
    base.insert(
        "tests/test_mix.py",
        br#"
import pytest

@pytest.mark.custom_ext
def test_with_custom_marker():
    assert True

def test_with_custom_fixture(ext_bus):
    assert ext_bus is not None

def test_with_live_server(live_server):
    assert live_server is not None

def test_pure():
    assert 1 + 1 == 2
"#
        .to_vec(),
    );

    let default_cfg = PyrnConfig::from_tree(&base);
    assert!(default_cfg.serial_markers.is_empty());
    assert!(default_cfg.tainted_markers.is_empty());
    assert_eq!(default_cfg.tainted_fixtures, vec!["live_server".to_owned()]);

    let g_def = DependencyGraph::build(&base, None, GraphConfig::default());
    let keys_def = g_def.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    let safety_of = |keys: &[pyrn_core::TestCacheKeyRecord], suffix: &str| {
        keys.iter()
            .find(|k| k.nodeid.ends_with(suffix))
            .unwrap()
            .safety
            .clone()
    };
    assert!(!safety_of(&keys_def, "test_with_custom_marker").is_tainted());
    assert!(!safety_of(&keys_def, "test_with_custom_fixture").is_tainted());
    assert!(safety_of(&keys_def, "test_with_live_server").is_tainted());
    assert!(!safety_of(&keys_def, "test_pure").is_tainted());

    // 2. Configure custom `serial_markers`, `tainted_markers`, and `tainted_fixtures` in `.pyrn.toml`.
    let mut configured = base.clone();
    configured.insert(
        ".pyrn.toml",
        br#"
[runner]
serial_markers = ["exclusive_gpu"]

[tia]
tainted_markers = ["custom_ext"]
tainted_fixtures = ["ext_bus"]
"#
        .to_vec(),
    );
    let cfg = PyrnConfig::from_tree(&configured);
    assert_eq!(cfg.serial_markers, vec!["exclusive_gpu".to_owned()]);
    assert_eq!(cfg.tainted_markers, vec!["custom_ext".to_owned()]);
    assert_eq!(cfg.tainted_fixtures, vec!["ext_bus".to_owned()]);

    let g_cfg = DependencyGraph::build(&configured, None, GraphConfig::default());
    let keys_cfg = g_cfg.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
    assert_eq!(
        safety_of(&keys_cfg, "test_with_custom_marker"),
        CacheSafety::TaintedAlwaysRun {
            reasons: vec!["marker:custom_ext".to_owned()]
        }
    );
    assert_eq!(
        safety_of(&keys_cfg, "test_with_custom_fixture"),
        CacheSafety::TaintedAlwaysRun {
            reasons: vec!["fixture:ext_bus".to_owned()]
        }
    );
    // Explicitly overriding `tainted_fixtures = ["ext_bus"]` replaces the default `live_server`.
    assert!(!safety_of(&keys_cfg, "test_with_live_server").is_tainted());
    assert!(!safety_of(&keys_cfg, "test_pure").is_tainted());
}

#[test]
fn pyrn_toml_source_roots_are_honored_and_preserve_package_and_repo_root_imports() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[tool.hatch.build.targets.wheel]
packages = ["src/corepkg"]

[tool.pyrn.tia]
source_roots = ["src", "libs/extra"]
"#
        .to_vec(),
    );
    // 1. `[tool.pyrn.tia]` overrides Hatch-extracted roots cleanly.
    let from_pyproject = PyrnConfig::from_tree(&tree);
    assert_eq!(
        from_pyproject.source_roots,
        vec!["src".to_owned(), "libs/extra".to_owned()]
    );

    // 2. `.pyrn.toml` overrides `[tool.pyrn]`, normalizing slashes/leading `./` and deduplicating.
    tree.insert(
        ".pyrn.toml",
        br#"
testpaths = ["tests"]
source_roots = ["./src/", "libs\\extra", "sample_app", "tools", "src"]
"#
        .to_vec(),
    );
    let from_pyrn_toml = PyrnConfig::from_tree(&tree);
    assert_eq!(
        from_pyrn_toml.source_roots,
        vec![
            "src".to_owned(),
            "libs/extra".to_owned(),
            "sample_app".to_owned(),
            "tools".to_owned(),
        ]
    );

    // 3. Verify TIA resolves imports across pure container roots (`libs/extra`),
    //    package roots with `__init__.py` (`sample_app` + relative imports),
    //    and dual repo-root/source-root directories (`tools`).
    tree.insert(
        "libs/extra/math_ops.py",
        b"def double(x):\n    return x * 2\n".to_vec(),
    );
    tree.insert("sample_app/__init__.py", b"".to_vec());
    tree.insert(
        "sample_app/helpers.py",
        b"def clamp(x):\n    return max(0, x)\n".to_vec(),
    );
    tree.insert(
        "sample_app/api.py",
        b"from . import helpers\ndef handle(x):\n    return helpers.clamp(x)\n".to_vec(),
    );
    tree.insert(
        "tools/report.py",
        b"def render():\n    return 'ok'\n".to_vec(),
    );
    tree.insert(
        "tests/test_extra_root.py",
        b"from math_ops import double\ndef test_double():\n    assert double(2) == 4\n".to_vec(),
    );
    tree.insert(
        "tests/test_sample_pkg.py",
        b"from sample_app.api import handle\ndef test_handle():\n    assert handle(1) == 1\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_sample_short.py",
        b"import api\ndef test_short():\n    assert api.handle(1) == 1\n".to_vec(),
    );
    tree.insert(
        "tests/test_tools_pkg.py",
        b"from tools import report\ndef test_tools_pkg():\n    assert report.render() == 'ok'\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_tools_short.py",
        b"import report\ndef test_tools_short():\n    assert report.render() == 'ok'\n".to_vec(),
    );
    tree.insert(
        "tests/test_unrelated.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());

    let impacted_files = |res: &pyrn_core::ImpactResult| -> BTreeSet<String> {
        res.impacted.iter().map(|f| f.test_file.clone()).collect()
    };

    let extra_impact = graph.compute_impact(
        &["libs/extra/math_ops.py".to_owned()],
        &BTreeSet::new(),
        ConfidenceTier::StrictImpacted,
    );
    assert!(extra_impact.full_fallback_reasons.is_empty());
    assert_eq!(
        impacted_files(&extra_impact),
        BTreeSet::from(["tests/test_extra_root.py".to_owned()])
    );

    // Changing `sample_app/helpers.py` flows through `sample_app/api.py`'s relative import
    // (`from . import helpers`) to both package-qualified and stripped-root callers.
    let sample_impact = graph.compute_impact(
        &["sample_app/helpers.py".to_owned()],
        &BTreeSet::new(),
        ConfidenceTier::StrictImpacted,
    );
    assert!(sample_impact.full_fallback_reasons.is_empty());
    assert_eq!(
        impacted_files(&sample_impact),
        BTreeSet::from([
            "tests/test_sample_pkg.py".to_owned(),
            "tests/test_sample_short.py".to_owned(),
        ])
    );

    // Changing `tools/report.py` impacts both `from tools import report` and `import report`.
    let tools_impact = graph.compute_impact(
        &["tools/report.py".to_owned()],
        &BTreeSet::new(),
        ConfidenceTier::StrictImpacted,
    );
    assert!(tools_impact.full_fallback_reasons.is_empty());
    assert_eq!(
        impacted_files(&tools_impact),
        BTreeSet::from([
            "tests/test_tools_pkg.py".to_owned(),
            "tests/test_tools_short.py".to_owned(),
        ])
    );
}

#[test]
fn non_exec_asset_literal_is_non_transitive_while_subprocess_caller_stays_transitive() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert("src/app/__init__.py", b"".to_vec());
    base.insert(
        "src/app/worker.py",
        b"def run_job():\n    return 1\n".to_vec(),
    );
    base.insert(
        "scripts/cli_probe.py",
        b"from app.worker import run_job\nif __name__ == '__main__':\n    print(run_job())\n"
            .to_vec(),
    );
    // `conftest.py` compares a test filename literal for ordering (non-executing!).
    base.insert(
        "tests/conftest.py",
        b"SPECIAL = 'tests/test_worker.py'\ndef is_special(p):\n    return p == SPECIAL\n".to_vec(),
    );
    base.insert(
        "tests/test_worker.py",
        b"from app.worker import run_job\ndef test_worker():\n    assert run_job() == 1\n".to_vec(),
    );
    base.insert(
        "tests/test_unrelated.py",
        b"def test_plain():\n    assert 1 + 1 == 2\n".to_vec(),
    );
    // Subprocess caller executing `scripts/cli_probe.py` MUST stay transitively impacted.
    base.insert(
        "tests/test_cli_subprocess.py",
        b"import subprocess, sys\ndef test_cli():\n    subprocess.run([sys.executable, 'scripts/cli_probe.py'], check=True)\n"
            .to_vec(),
    );

    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let keys_base: BTreeMap<String, String> = g_base
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();

    // 1. Editing `src/app/worker.py` must select `test_worker.py` AND `test_cli_subprocess.py`,
    //    while NOT fanning out through `tests/conftest.py`'s string literal to `test_unrelated.py`!
    let mut edit_worker = base.clone();
    edit_worker.insert(
        "src/app/worker.py",
        b"def run_job():\n    return 2\n".to_vec(),
    );
    let plan_worker = plan_python_tests(Some(&base), &edit_worker, None, &PlanOptions::default());
    assert_eq!(
        plan_worker.selected_files,
        vec![
            "tests/test_cli_subprocess.py".to_owned(),
            "tests/test_worker.py".to_owned(),
        ],
        "non-exec conftest string literal must not fan out to unrelated tests, while subprocess caller stays transitive"
    );

    // Cache-key duality: `test_unrelated.py`'s key stays identical while `test_worker.py` & `test_cli_subprocess.py` change!
    let g_worker = DependencyGraph::build(&edit_worker, None, GraphConfig::default());
    let keys_worker: BTreeMap<String, String> = g_worker
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_eq!(
        keys_base["tests/test_unrelated.py::test_plain"],
        keys_worker["tests/test_unrelated.py::test_plain"]
    );
    assert_ne!(
        keys_base["tests/test_worker.py::test_worker"],
        keys_worker["tests/test_worker.py::test_worker"]
    );

    // 2. Direct edit to `tests/test_worker.py` MUST still hit `conftest.py` (depth == 0 direct asset ref).
    let direct_impact = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("tests/test_worker.py")],
        ConfidenceTier::StrictImpacted,
    );
    let direct_files: BTreeSet<String> = direct_impact
        .impacted
        .iter()
        .map(|f| f.test_file.clone())
        .collect();
    assert!(
        direct_files.contains("tests/test_unrelated.py"),
        "direct edit to asset-referenced file must still reach non-exec caller: {direct_files:?}"
    );
}

#[test]
fn type_checking_and_pep562_lazy_init_imports_do_not_fan_out_across_package_init() {
    let mut base = InMemoryTree::default();
    base.insert(
        "pyproject.toml",
        b"[project]\nname = \"pkgdemo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    base.insert(
        "src/pkg/__init__.py",
        b"from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    from pkg.heavy import HeavyBackend\nelse:\n    from pkg.boot import BOOT_FLAG\n\ndef __getattr__(name):\n    if name == 'HeavyBackend':\n        from pkg import heavy\n        return heavy.HeavyBackend\n    raise AttributeError(name)\n"
            .to_vec(),
    );
    base.insert("src/pkg/boot.py", b"BOOT_FLAG = 1\n".to_vec());
    base.insert(
        "src/pkg/heavy.py",
        b"class HeavyBackend:\n    val = 1\n".to_vec(),
    );
    base.insert(
        "src/pkg/light.py",
        b"def add(a, b):\n    return a + b\n".to_vec(),
    );
    base.insert(
        "tests/test_light.py",
        b"from pkg.light import add\ndef test_add():\n    assert add(1, 2) == 3\n".to_vec(),
    );
    base.insert(
        "tests/test_heavy_via_init.py",
        b"from pkg import HeavyBackend\ndef test_heavy():\n    assert HeavyBackend.val == 1\n"
            .to_vec(),
    );

    let g_base = DependencyGraph::build(&base, None, GraphConfig::default());
    let keys_base: BTreeMap<String, String> = g_base
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();

    // Whole-file edit to `src/pkg/heavy.py`: must select `test_heavy_via_init.py` (which accesses
    // `HeavyBackend` dynamically via `__getattr__`), while pruning `test_light.py` (which only
    // hits `pkg/__init__.py` via `PackageInit`/`PreambleOnly`).
    let heavy_impact = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/pkg/heavy.py")],
        ConfidenceTier::StrictImpacted,
    );
    let heavy_files: BTreeSet<String> = heavy_impact
        .impacted
        .iter()
        .map(|f| f.test_file.clone())
        .collect();
    assert_eq!(
        heavy_files,
        BTreeSet::from(["tests/test_heavy_via_init.py".to_owned()]),
        "TYPE_CHECKING + PEP 562 __getattr__ lazy import must not fan out to sibling pkg.light tests"
    );

    // Duality check: editing `heavy.py` keeps `test_light.py`'s CAS cache key identical!
    let mut edit_heavy = base.clone();
    edit_heavy.insert(
        "src/pkg/heavy.py",
        b"class HeavyBackend:\n    val = 2\n".to_vec(),
    );
    let g_heavy = DependencyGraph::build(&edit_heavy, None, GraphConfig::default());
    let keys_heavy: BTreeMap<String, String> = g_heavy
        .compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted)
        .into_iter()
        .map(|r| (r.nodeid, r.cache_key))
        .collect();
    assert_eq!(
        keys_base["tests/test_light.py::test_add"],
        keys_heavy["tests/test_light.py::test_add"]
    );

    // Soundness check: the runtime `else:` branch of `if TYPE_CHECKING:` (`pkg.boot`) DOES run at
    // import time, so editing `pkg/boot.py` MUST still impact BOTH `test_light.py` and `test_heavy_via_init.py`!
    let boot_impact = g_base.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/pkg/boot.py")],
        ConfidenceTier::StrictImpacted,
    );
    let boot_files: BTreeSet<String> = boot_impact
        .impacted
        .iter()
        .map(|f| f.test_file.clone())
        .collect();
    assert_eq!(
        boot_files,
        BTreeSet::from([
            "tests/test_heavy_via_init.py".to_owned(),
            "tests/test_light.py".to_owned(),
        ]),
        "runtime else branch of if TYPE_CHECKING must remain an active PackageInit dependency"
    );
}

#[test]
fn logger_channel_names_do_not_create_false_string_module_ref_hubs() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"logdemo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree.insert("src/pkg/__init__.py", b"VALUE = 1\n".to_vec());
    tree.insert(
        "src/pkg/worker/__init__.py",
        b"def work():\n    return 1\n".to_vec(),
    );
    tree.insert(
        "src/pkg/logutil.py",
        b"import logging\ndef get_logger(name):\n    return logging.getLogger(name)\ndef get_worker_logger():\n    return get_logger('pkg.worker')\ndef get_named_logger():\n    return logging.getLogger(name='pkg.task')\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_log_only.py",
        b"from pkg.logutil import get_logger\ndef test_log():\n    assert get_logger('x') is not None\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_dynamic_import.py",
        b"import importlib\ndef test_dyn():\n    assert importlib.import_module('pkg.worker').work() == 1\n"
            .to_vec(),
    );

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    let impact = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/pkg/worker/__init__.py")],
        ConfidenceTier::StrictImpacted,
    );
    let files: BTreeSet<String> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.clone())
        .collect();
    assert_eq!(
        files,
        BTreeSet::from(["tests/test_dynamic_import.py".to_owned()]),
        "get_logger('pkg.worker') must not create a false StringModuleRef edge while importlib.import_module('pkg.worker') still does"
    );
}

#[test]
fn marker_expression_cnf_and_fail_closed_prefilter() {
    use pyrn_core::parse_required_positive_marker_clauses;

    let c =
        |slice: &[&str]| -> BTreeSet<String> { slice.iter().map(|s| (*s).to_owned()).collect() };

    assert_eq!(
        parse_required_positive_marker_clauses("postgresql"),
        Some(vec![c(&["postgresql"])])
    );
    assert_eq!(
        parse_required_positive_marker_clauses("real_ray and not live_cluster"),
        Some(vec![c(&["real_ray"])])
    );
    assert_eq!(
        parse_required_positive_marker_clauses("postgresql or real_ray"),
        Some(vec![c(&["postgresql", "real_ray"])])
    );
    assert_eq!(
        parse_required_positive_marker_clauses(
            "(postgresql and unit) or (postgresql and integration)"
        ),
        Some(vec![c(&["postgresql"]), c(&["integration", "unit"])])
    );
    assert_eq!(
        parse_required_positive_marker_clauses(
            "not live_cluster and (not postgresql or sqlite_compatible)"
        ),
        Some(vec![])
    );
    assert_eq!(
        parse_required_positive_marker_clauses(
            "postgresql(version='16', retries=-1, strict=True, flag=False, tag=None) and not slow"
        ),
        Some(vec![c(&["postgresql"])])
    );
    // Malformed marker-call syntax and non-space/tab whitespace must fail closed (`None`) so
    // pytest surfaces its own `UsageError` rather than being bypassed by pre-filtering.
    for malformed in [
        "postgresql and",
        "(postgresql",
        "selected(broken)",
        "selected()",
        "selected(for=1)",
        "selected(True=1)",
        "selected(a=1, a=2)",
        "selected(a='x\\y')",
        "selected(a=1,)",
        "selected(a=1.5)",
        "selected(a=+1)",
        "selected(a=foo)",
        "selected\n",
    ] {
        assert_eq!(
            parse_required_positive_marker_clauses(malformed),
            None,
            "malformed marker expression `{malformed}` must fail closed"
        );
    }

    // Build a realistic repo with `conftest.py` adding `tooling` dynamically via `add_marker`,
    // plus direct, aliased, `pytestmark`, helper-inherited, dynamic-mark, and unrelated test files.
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"mdemo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\naddopts = \"-v --tb=short\"\n"
            .to_vec(),
    );
    tree.insert(
        "tests/conftest.py",
        b"import pytest\n\ndef pytest_collection_modifyitems(items):\n    for item in items:\n        if 'tool' in item.nodeid:\n            item.add_marker(pytest.mark.tooling)\n"
            .to_vec(),
    );
    tree.insert(
        "tests/pg_helpers.py",
        b"import pytest\n\n@pytest.mark.postgresql\nclass PgBase:\n    pass\n".to_vec(),
    );
    tree.insert(
        "tests/test_pg_direct.py",
        b"import pytest\n\n@pytest.mark.postgresql\ndef test_pg():\n    assert True\n".to_vec(),
    );
    tree.insert(
        "tests/test_pg_alias.py",
        b"from pytest import mark as mk\n\n@mk.postgresql\ndef test_pg_alias():\n    assert True\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_pg_inherited.py",
        b"from tests.pg_helpers import PgBase\n\nclass TestChild(PgBase):\n    def test_child(self):\n        assert True\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_dynamic_getattr.py",
        b"import pytest\n\ndef _m():\n    return getattr(pytest.mark, 'post' + 'gresql')\n\ndef test_dyn():\n    assert _m() is not None\n"
            .to_vec(),
    );
    tree.insert(
        "tests/test_plain_unit.py",
        b"def test_unit():\n    assert 1 + 1 == 2\n".to_vec(),
    );

    let candidates = vec![
        "tests/test_pg_direct.py".to_owned(),
        "tests/test_pg_alias.py".to_owned(),
        "tests/test_pg_inherited.py".to_owned(),
        "tests/test_dynamic_getattr.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());

    // 1. `-m postgresql` keeps direct, aliased, helper-inherited, AND dynamic `getattr(pytest.mark, ...)`,
    //    while dropping `test_plain_unit.py`!
    let kept_pg = graph
        .prefilter_files_for_marker_expr(&tree, &candidates, "postgresql", &[])
        .expect("postgresql should pre-filter safely");
    assert_eq!(
        kept_pg,
        BTreeSet::from([
            "tests/test_pg_direct.py".to_owned(),
            "tests/test_pg_alias.py".to_owned(),
            "tests/test_pg_inherited.py".to_owned(),
            "tests/test_dynamic_getattr.py".to_owned(),
        ])
    );

    // 2. `-m tooling` MUST fail closed (`None`) because `tests/conftest.py` calls `item.add_marker(pytest.mark.tooling)`.
    assert_eq!(
        graph.prefilter_files_for_marker_expr(&tree, &candidates, "tooling", &[]),
        None,
        "conftest.py add_marker(pytest.mark.tooling) must fail closed for -m tooling"
    );

    // 3. Unbounded dynamic `item.add_marker(var)` in `conftest.py` fails closed for ALL markers!
    let mut dyn_conftest = tree.clone();
    dyn_conftest.insert(
        "tests/conftest.py",
        b"def pytest_collection_modifyitems(items):\n    for item in items:\n        m = 'postgresql'\n        item.add_marker(m)\n"
            .to_vec(),
    );
    let dyn_graph = DependencyGraph::build(&dyn_conftest, None, GraphConfig::default());
    assert_eq!(
        dyn_graph.prefilter_files_for_marker_expr(&dyn_conftest, &candidates, "postgresql", &[]),
        None,
        "non-literal add_marker(var) in conftest.py must fail closed for all markers"
    );

    // 4. Local `pytest11` entry point in `pyproject.toml` fails closed!
    let mut plugin_tree = tree.clone();
    plugin_tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"mdemo\"\n[project.entry-points.pytest11]\nmyplug = \"pkg.plugin\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    let plugin_graph = DependencyGraph::build(&plugin_tree, None, GraphConfig::default());
    assert_eq!(
        plugin_graph.prefilter_files_for_marker_expr(&plugin_tree, &candidates, "postgresql", &[]),
        None,
        "pytest11 entry points must fail closed"
    );

    // 5. `asyncio_mode = "auto"` fails closed for `-m asyncio` while still pre-filtering `-m postgresql`.
    let mut async_tree = tree.clone();
    async_tree.insert(
        "pyproject.toml",
        b"[project]\nname = \"mdemo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nasyncio_mode = \"auto\"\n"
            .to_vec(),
    );
    let async_graph = DependencyGraph::build(&async_tree, None, GraphConfig::default());
    assert_eq!(
        async_graph.prefilter_files_for_marker_expr(&async_tree, &candidates, "asyncio", &[]),
        None
    );
    assert!(
        async_graph
            .prefilter_files_for_marker_expr(&async_tree, &candidates, "postgresql", &[])
            .is_some()
    );

    // 6. Unrelated production helper `def add_marker(v):` does not falsely fail closed, while
    //    escaping `fn = item.add_marker` in `conftest.py` DOES fail closed!
    let mut prod_helper_tree = tree.clone();
    prod_helper_tree.insert(
        "src/prod_util.py",
        b"def collect_errors():\n    seen = set()\n    def add_marker(v):\n        seen.add(v)\n    add_marker('x')\n    return seen\n"
            .to_vec(),
    );
    prod_helper_tree.insert(
        "tests/conftest.py",
        b"import pytest\nfrom src.prod_util import collect_errors\n\ndef pytest_collection_modifyitems(items):\n    _ = collect_errors()\n    for item in items:\n        if 'tool' in item.nodeid:\n            item.add_marker(pytest.mark.tooling)\n"
            .to_vec(),
    );
    let prod_graph = DependencyGraph::build(&prod_helper_tree, None, GraphConfig::default());
    assert!(
        prod_graph
            .prefilter_files_for_marker_expr(&prod_helper_tree, &candidates, "postgresql", &[])
            .is_some(),
        "unrelated local `def add_marker` in non-pytest helper must not force fail-closed"
    );

    let mut escaped_method_tree = tree.clone();
    escaped_method_tree.insert(
        "tests/conftest.py",
        b"def pytest_collection_modifyitems(items):\n    for item in items:\n        fn = item.add_marker\n        fn('postgresql')\n"
            .to_vec(),
    );
    let escaped_graph = DependencyGraph::build(&escaped_method_tree, None, GraphConfig::default());
    assert_eq!(
        escaped_graph.prefilter_files_for_marker_expr(
            &escaped_method_tree,
            &candidates,
            "postgresql",
            &[]
        ),
        None,
        "escaping `item.add_marker` method reference must fail closed"
    );

    // 7. Aliased `Mark` / `MarkDecorator` constructors and Django `@tag(...)` are tracked!
    let mut alias_tree = tree.clone();
    alias_tree.insert(
        "tests/test_mark_ctor_alias.py",
        b"from pytest import Mark as M\n\npytestmark = M('selected', (), {})\n\ndef test_m():\n    assert True\n"
            .to_vec(),
    );
    alias_tree.insert(
        "tests/test_mark_ctor_escaped.py",
        b"from pytest import Mark as M\n\nctor = M\npytestmark = ctor('sel' + 'ected', (), {})\n\ndef test_esc():\n    assert True\n"
            .to_vec(),
    );
    alias_tree.insert(
        "tests/test_django_tag.py",
        b"from django.test import SimpleTestCase, tag\n\n@tag('selected')\nclass TestTagged(SimpleTestCase):\n    def test_t(self):\n        assert True\n"
            .to_vec(),
    );
    let alias_cands = vec![
        "tests/test_mark_ctor_alias.py".to_owned(),
        "tests/test_mark_ctor_escaped.py".to_owned(),
        "tests/test_django_tag.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let alias_graph = DependencyGraph::build(&alias_tree, None, GraphConfig::default());
    assert_eq!(
        alias_graph
            .prefilter_files_for_marker_expr(&alias_tree, &alias_cands, "selected", &[])
            .expect("selected should pre-filter cleanly"),
        BTreeSet::from([
            "tests/test_mark_ctor_alias.py".to_owned(),
            "tests/test_mark_ctor_escaped.py".to_owned(),
            "tests/test_django_tag.py".to_owned(),
        ])
    );

    // 8. Environment-loaded plugins (`PYTEST_PLUGINS`, `PYTEST_ADDOPTS`, `pytest11`) fail closed!
    use pyrn_core::MarkerPrefilterEnv;
    assert_eq!(
        alias_graph.prefilter_files_for_marker_expr_with_env(
            &alias_tree,
            &alias_cands,
            "selected",
            &[],
            &MarkerPrefilterEnv {
                pytest_plugins_env: Some("external_env_plugin".to_owned()),
                ..MarkerPrefilterEnv::default()
            }
        ),
        None,
        "external PYTEST_PLUGINS must fail closed"
    );
    assert_eq!(
        alias_graph.prefilter_files_for_marker_expr_with_env(
            &alias_tree,
            &alias_cands,
            "selected",
            &[],
            &MarkerPrefilterEnv {
                pytest_addopts_env: Some("-p external_addopts_plugin".to_owned()),
                ..MarkerPrefilterEnv::default()
            }
        ),
        None,
        "external -p in PYTEST_ADDOPTS must fail closed"
    );
    assert_eq!(
        alias_graph.prefilter_files_for_marker_expr_with_env(
            &alias_tree,
            &alias_cands,
            "selected",
            &[],
            &MarkerPrefilterEnv {
                env_dynamic_markers: BTreeSet::from(["selected".to_owned()]),
                ..MarkerPrefilterEnv::default()
            }
        ),
        None,
        "env_dynamic_markers containing selected must fail closed for -m selected"
    );
    assert_eq!(
        alias_graph.prefilter_files_for_marker_expr_with_env(
            &alias_tree,
            &alias_cands,
            "selected",
            &[],
            &MarkerPrefilterEnv {
                env_plugins_fail_closed: true,
                ..MarkerPrefilterEnv::default()
            }
        ),
        None,
        "env_plugins_fail_closed must bypass filtering"
    );

    // 9. External package decorator/base/`pytestmark` and inline `exec`/`eval` fail closed!
    let mut ext_tree = tree.clone();
    ext_tree.insert(
        "tests/test_ext_decorator.py",
        b"from shared_test_support import selected\n\n@selected\ndef test_ext_dec():\n    assert True\n"
            .to_vec(),
    );
    ext_tree.insert(
        "tests/test_ext_base.py",
        b"from shared_test_support import MarkedBase\n\nclass TestExt(MarkedBase):\n    def test_ext_base(self):\n        assert True\n"
            .to_vec(),
    );
    ext_tree.insert(
        "tests/test_exec_marker.py",
        b"exec('import pytest\\npytestmark = pytest.mark.selected')\n\ndef test_exec():\n    assert True\n"
            .to_vec(),
    );
    ext_tree.insert(
        "tests/test_stdlib_decorator.py",
        b"from unittest.mock import patch\n\n@patch('os.getcwd')\ndef test_std(mock_cwd):\n    assert mock_cwd is not None\n"
            .to_vec(),
    );
    let ext_cands = vec![
        "tests/test_ext_decorator.py".to_owned(),
        "tests/test_ext_base.py".to_owned(),
        "tests/test_stdlib_decorator.py".to_owned(),
    ];
    let ext_graph = DependencyGraph::build(&ext_tree, None, GraphConfig::default());
    assert_eq!(
        ext_graph
            .prefilter_files_for_marker_expr(&ext_tree, &ext_cands, "selected", &[])
            .expect("selected should retain external carriers while dropping stdlib mock"),
        BTreeSet::from([
            "tests/test_ext_decorator.py".to_owned(),
            "tests/test_ext_base.py".to_owned(),
        ])
    );

    // Top-level `exec(...)` in a candidate test module can declare session-wide `pytest_plugins`,
    // so it fails closed globally (`None`).
    let exec_cands = vec![
        "tests/test_exec_marker.py".to_owned(),
        "tests/test_stdlib_decorator.py".to_owned(),
    ];
    assert_eq!(
        ext_graph.prefilter_files_for_marker_expr(&ext_tree, &exec_cands, "selected", &[]),
        None,
        "top-level exec() inside a candidate test module must fail closed globally"
    );

    // `exec(...)` inside `conftest.py` fails closed for the entire suite.
    let mut exec_conftest = ext_tree.clone();
    exec_conftest.insert(
        "tests/conftest.py",
        b"exec('def pytest_collection_modifyitems(items): pass')\n".to_vec(),
    );
    let exec_cf_graph = DependencyGraph::build(&exec_conftest, None, GraphConfig::default());
    assert_eq!(
        exec_cf_graph.prefilter_files_for_marker_expr(&exec_conftest, &ext_cands, "selected", &[]),
        None,
        "exec() inside conftest.py must fail closed globally"
    );

    // 10. Class-level `pytestmark = selected` (plain and annotated) retains the file, and
    //     `conftest.py` delegating to an external helper (`mark_items(items)`) fails closed!
    let mut cls_pm_tree = tree.clone();
    cls_pm_tree.insert(
        "tests/test_class_pytestmark.py",
        b"from shared_test_support import selected\n\nclass TestGroup:\n    pytestmark = selected\n\n    def test_one(self):\n        assert True\n"
            .to_vec(),
    );
    cls_pm_tree.insert(
        "tests/test_class_pytestmark_ann.py",
        b"from shared_test_support import selected\n\nclass TestAnnGroup:\n    pytestmark: object = selected\n\n    def test_two(self):\n        assert True\n"
            .to_vec(),
    );
    let cls_cands = vec![
        "tests/test_class_pytestmark.py".to_owned(),
        "tests/test_class_pytestmark_ann.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let cls_graph = DependencyGraph::build(&cls_pm_tree, None, GraphConfig::default());
    assert_eq!(
        cls_graph
            .prefilter_files_for_marker_expr(&cls_pm_tree, &cls_cands, "selected", &[])
            .expect("class-level pytestmark should be retained while plain unit is dropped"),
        BTreeSet::from([
            "tests/test_class_pytestmark.py".to_owned(),
            "tests/test_class_pytestmark_ann.py".to_owned(),
        ])
    );

    let mut ext_hook_tree = tree.clone();
    ext_hook_tree.insert(
        "tests/conftest.py",
        b"from shared_test_support import mark_items\n\ndef pytest_collection_modifyitems(items):\n    mark_items(items)\n"
            .to_vec(),
    );
    let ext_hook_graph = DependencyGraph::build(&ext_hook_tree, None, GraphConfig::default());
    assert_eq!(
        ext_hook_graph.prefilter_files_for_marker_expr(
            &ext_hook_tree,
            &candidates,
            "selected",
            &[]
        ),
        None,
        "conftest.py delegating collection hook to external helper must fail closed"
    );

    // Relative-imported in-repo hook helper delegating to external package must also fail closed.
    let mut rel_hook_tree = tree.clone();
    rel_hook_tree.insert("tests/__init__.py", b"".to_vec());
    rel_hook_tree.insert(
        "tests/hook_helper.py",
        b"from shared_test_support import mark_items\n".to_vec(),
    );
    rel_hook_tree.insert(
        "tests/conftest.py",
        b"def pytest_collection_modifyitems(items):\n    from .hook_helper import mark_items\n    mark_items(items)\n"
            .to_vec(),
    );
    let rel_hook_graph = DependencyGraph::build(&rel_hook_tree, None, GraphConfig::default());
    assert_eq!(
        rel_hook_graph.prefilter_files_for_marker_expr(
            &rel_hook_tree,
            &candidates,
            "selected",
            &[]
        ),
        None,
        "conftest.py delegating hook via relative helper to external package must fail closed"
    );

    // Runtime-only fixture body importing an external library must NOT force global fail-closed.
    let mut runtime_fx_tree = tree.clone();
    runtime_fx_tree.insert(
        "tests/conftest.py",
        b"import pytest\n\n@pytest.fixture\ndef runtime_client():\n    import third_party_client\n    return third_party_client.Client()\n"
            .to_vec(),
    );
    let runtime_fx_graph = DependencyGraph::build(&runtime_fx_tree, None, GraphConfig::default());
    assert_eq!(
        runtime_fx_graph
            .prefilter_files_for_marker_expr(&runtime_fx_tree, &candidates, "postgresql", &[])
            .expect("runtime-only fixture import must not fail closed"),
        BTreeSet::from([
            "tests/test_dynamic_getattr.py".to_owned(),
            "tests/test_pg_alias.py".to_owned(),
            "tests/test_pg_direct.py".to_owned(),
            "tests/test_pg_inherited.py".to_owned(),
        ])
    );

    // Relative-imported marker carrier used in class-level `pytestmark = selected` must be retained.
    let mut rel_cls_tree = tree.clone();
    rel_cls_tree.insert("tests/__init__.py", b"".to_vec());
    rel_cls_tree.insert(
        "tests/local_marks.py",
        b"from shared_test_support import selected\n".to_vec(),
    );
    rel_cls_tree.insert(
        "tests/test_rel_class_pm.py",
        b"from .local_marks import selected\n\nclass TestRelGroup:\n    pytestmark = selected\n\n    def test_one(self):\n        assert True\n"
            .to_vec(),
    );
    let rel_cls_cands = vec![
        "tests/test_rel_class_pm.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let rel_cls_graph = DependencyGraph::build(&rel_cls_tree, None, GraphConfig::default());
    assert_eq!(
        rel_cls_graph
            .prefilter_files_for_marker_expr(&rel_cls_tree, &rel_cls_cands, "selected", &[])
            .expect("relative class-level pytestmark carrier should be retained"),
        BTreeSet::from(["tests/test_rel_class_pm.py".to_owned()])
    );

    // 11. Imported parametrization arguments (`@pytest.mark.parametrize("x", CASES)`,
    //     local alias `LOCAL_CASES = CASES`, `@pytest.fixture(params=CASES)`) and symbol-scoped
    //     in-repo helper traversal: external carrier retains its caller while unrelated safe
    //     symbols in the same helper module do NOT falsely retain unrelated tests.
    let mut param_tree = tree.clone();
    param_tree.insert(
        "tests/param_helpers.py",
        b"from shared_test_support import CASES as EXT_CASES\nCASES = EXT_CASES\nSAFE_VALUES = [1, 2, 3]\n"
            .to_vec(),
    );
    param_tree.insert(
        "tests/test_param_direct_ext.py",
        b"import pytest\nfrom shared_test_support import CASES\n\n@pytest.mark.parametrize('x', CASES)\ndef test_direct(x):\n    assert x\n"
            .to_vec(),
    );
    param_tree.insert(
        "tests/test_param_local_alias.py",
        b"import pytest\nfrom shared_test_support import CASES\nLOCAL_CASES = CASES\n\n@pytest.mark.parametrize('x', LOCAL_CASES)\ndef test_alias(x):\n    assert x\n"
            .to_vec(),
    );
    param_tree.insert(
        "tests/test_param_fixture.py",
        b"import pytest\nfrom shared_test_support import CASES\n\n@pytest.fixture(params=CASES)\ndef fx(request):\n    return request.param\n\ndef test_fx(fx):\n    assert fx\n"
            .to_vec(),
    );
    param_tree.insert(
        "tests/test_param_via_helper.py",
        b"import pytest\nfrom tests.param_helpers import CASES\n\n@pytest.mark.parametrize('x', CASES)\ndef test_helper(x):\n    assert x\n"
            .to_vec(),
    );
    param_tree.insert(
        "tests/test_param_safe_helper.py",
        b"import pytest\nfrom tests.param_helpers import SAFE_VALUES\n\n@pytest.mark.parametrize('x', SAFE_VALUES)\ndef test_safe(x):\n    assert x\n"
            .to_vec(),
    );
    let param_cands = vec![
        "tests/test_param_direct_ext.py".to_owned(),
        "tests/test_param_local_alias.py".to_owned(),
        "tests/test_param_fixture.py".to_owned(),
        "tests/test_param_via_helper.py".to_owned(),
        "tests/test_param_safe_helper.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let param_graph = DependencyGraph::build(&param_tree, None, GraphConfig::default());
    assert_eq!(
        param_graph
            .prefilter_files_for_marker_expr(&param_tree, &param_cands, "selected", &[])
            .expect(
                "external parametrize/fixture carriers must be retained while safe symbols drop"
            ),
        BTreeSet::from([
            "tests/test_param_direct_ext.py".to_owned(),
            "tests/test_param_local_alias.py".to_owned(),
            "tests/test_param_fixture.py".to_owned(),
            "tests/test_param_via_helper.py".to_owned(),
        ])
    );

    // 12. Effective disabled plugin extraction only honors CLI `-p no:<name>` tokens before `--`,
    //     normalizes `pytest_` prefixes, and respects later `-p <name>` re-enables.
    let disabled = pyrn_core::disabled_pytest_plugins_from_args(&[
        "-p".to_owned(),
        "no:cov".to_owned(),
        "-p".to_owned(),
        "no:demo".to_owned(),
        "-p".to_owned(),
        "demo".to_owned(),
        "--".to_owned(),
        "-p".to_owned(),
        "no:after_dd".to_owned(),
    ]);
    assert!(disabled.contains("cov"));
    assert!(disabled.contains("pytest_cov"));
    assert!(!disabled.contains("demo"));
    assert!(!disabled.contains("after_dd"));

    // 13. Function/nested/lambda default argument markers, test-module `pytest_generate_tests`
    //     referencing external `CASES`, and externally imported collectable tests (`test_*`/`Test*`).
    let mut r5_tree = tree.clone();
    r5_tree.insert(
        "tests/test_default_arg_marker.py",
        b"import pytest\n\ndef marked(fn, marker=pytest.mark.selected):\n    return marker(fn)\n\n@marked\ndef test_one():\n    assert True\n"
            .to_vec(),
    );
    r5_tree.insert(
        "tests/test_nested_default_arg.py",
        b"import pytest\n\ndef outer():\n    def inner(fn, *, marker=pytest.mark.selected):\n        return marker(fn)\n    return inner\n\n@outer()\ndef test_two():\n    assert True\n"
            .to_vec(),
    );
    r5_tree.insert(
        "tests/test_generate_tests_ext.py",
        b"from shared_support import CASES\n\ndef pytest_generate_tests(metafunc):\n    if 'x' in metafunc.fixturenames:\n        metafunc.parametrize('x', CASES)\n\ndef test_gen(x):\n    assert x\n"
            .to_vec(),
    );
    r5_tree.insert(
        "tests/test_imported_test_fn.py",
        b"from shared_support import test_selected\n".to_vec(),
    );
    r5_tree.insert(
        "tests/test_imported_test_cls.py",
        b"from shared_support import TestSelected\n".to_vec(),
    );
    let r5_cands = vec![
        "tests/test_default_arg_marker.py".to_owned(),
        "tests/test_nested_default_arg.py".to_owned(),
        "tests/test_generate_tests_ext.py".to_owned(),
        "tests/test_imported_test_fn.py".to_owned(),
        "tests/test_imported_test_cls.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let r5_graph = DependencyGraph::build(&r5_tree, None, GraphConfig::default());
    assert_eq!(
        r5_graph
            .prefilter_files_for_marker_expr(&r5_tree, &r5_cands, "selected", &[])
            .expect("default-arg markers, test-module hooks, and imported tests must be retained"),
        BTreeSet::from([
            "tests/test_default_arg_marker.py".to_owned(),
            "tests/test_nested_default_arg.py".to_owned(),
            "tests/test_generate_tests_ext.py".to_owned(),
            "tests/test_imported_test_fn.py".to_owned(),
            "tests/test_imported_test_cls.py".to_owned(),
        ])
    );

    // 14. Imported parametrized fixtures (`from shared_support import value`), imported autouse
    //     fixtures, `@pytest.mark.usefixtures("value")`, and aliased fixture decorators
    //     (`import pytest as pt; @pt.fixture(params=CASES)` / `from pytest import fixture as fx`).
    let mut r6_tree = tree.clone();
    r6_tree.insert(
        "tests/test_imported_fixture.py",
        b"from shared_support import value\n\ndef test_one(value):\n    assert value\n".to_vec(),
    );
    r6_tree.insert(
        "tests/test_imported_autouse_fixture.py",
        b"from shared_support import autouse_value\n\ndef test_two():\n    assert True\n".to_vec(),
    );
    r6_tree.insert(
        "tests/test_aliased_fixture_pt.py",
        b"import pytest as pt\nfrom shared_support import CASES\n\n@pt.fixture(params=CASES)\ndef fx(request):\n    return request.param\n\ndef test_three(fx):\n    assert fx\n"
            .to_vec(),
    );
    r6_tree.insert(
        "tests/test_aliased_fixture_from.py",
        b"from pytest import fixture as fx_dec\nfrom shared_support import CASES\n\n@fx_dec(params=CASES)\ndef fx(request):\n    return request.param\n\ndef test_four(fx):\n    assert fx\n"
            .to_vec(),
    );
    let r6_cands = vec![
        "tests/test_imported_fixture.py".to_owned(),
        "tests/test_imported_autouse_fixture.py".to_owned(),
        "tests/test_aliased_fixture_pt.py".to_owned(),
        "tests/test_aliased_fixture_from.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let r6_graph = DependencyGraph::build(&r6_tree, None, GraphConfig::default());
    assert_eq!(
        r6_graph
            .prefilter_files_for_marker_expr(&r6_tree, &r6_cands, "selected", &[])
            .expect("imported fixtures and aliased fixture decorators must be retained"),
        BTreeSet::from([
            "tests/test_imported_fixture.py".to_owned(),
            "tests/test_imported_autouse_fixture.py".to_owned(),
            "tests/test_aliased_fixture_pt.py".to_owned(),
            "tests/test_aliased_fixture_from.py".to_owned(),
        ])
    );

    // 15. Dynamically imported marker carriers (`importlib.import_module`, `__import__`)
    //     are conservatively retained (and fail closed globally if used in `conftest.py`).
    let mut dyn_imp_tree = tree.clone();
    dyn_imp_tree.insert(
        "tests/test_importlib_carrier.py",
        b"from importlib import import_module\n\nselected = import_module('shared_support').selected\n\n@selected\ndef test_one():\n    assert True\n"
            .to_vec(),
    );
    dyn_imp_tree.insert(
        "tests/test_dunder_import_carrier.py",
        b"selected = __import__('shared_support').selected\n\n@selected\ndef test_two():\n    assert True\n"
            .to_vec(),
    );
    let dyn_imp_cands = vec![
        "tests/test_importlib_carrier.py".to_owned(),
        "tests/test_dunder_import_carrier.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let dyn_imp_graph = DependencyGraph::build(&dyn_imp_tree, None, GraphConfig::default());
    assert_eq!(
        dyn_imp_graph
            .prefilter_files_for_marker_expr(&dyn_imp_tree, &dyn_imp_cands, "selected", &[])
            .expect("dynamically imported carriers must be retained while plain unit drops"),
        BTreeSet::from([
            "tests/test_importlib_carrier.py".to_owned(),
            "tests/test_dunder_import_carrier.py".to_owned(),
        ])
    );

    // 16. Class keyword arguments (`class TestGroup(MarkerBase, marker=pytest.mark.selected)`
    //     and nested classes / external metaclass keywords) extract markers and carriers.
    let mut cls_kw_tree = tree.clone();
    cls_kw_tree.insert(
        "tests/test_class_kw_static.py",
        b"import pytest\n\nclass MarkerBase:\n    def __init_subclass__(cls, marker=None, **kwargs):\n        super().__init_subclass__(**kwargs)\n        if marker is not None:\n            cls.pytestmark = marker\n\nclass TestGroup(MarkerBase, marker=pytest.mark.selected):\n    def test_one(self):\n        assert True\n"
            .to_vec(),
    );
    cls_kw_tree.insert(
        "tests/test_nested_class_kw.py",
        b"import pytest\n\nclass MarkerBase:\n    def __init_subclass__(cls, marker=None, **kwargs):\n        super().__init_subclass__(**kwargs)\n        if marker is not None:\n            cls.pytestmark = marker\n\nclass TestOuter:\n    class TestInner(MarkerBase, marker=pytest.mark.selected):\n        def test_two(self):\n            assert True\n"
            .to_vec(),
    );
    cls_kw_tree.insert(
        "tests/test_class_kw_ext.py",
        b"from shared_support import ExtMeta\n\nclass TestMetaGroup(metaclass=ExtMeta):\n    def test_three(self):\n        assert True\n"
            .to_vec(),
    );
    let cls_kw_cands = vec![
        "tests/test_class_kw_static.py".to_owned(),
        "tests/test_nested_class_kw.py".to_owned(),
        "tests/test_class_kw_ext.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let cls_kw_graph = DependencyGraph::build(&cls_kw_tree, None, GraphConfig::default());
    assert_eq!(
        cls_kw_graph
            .prefilter_files_for_marker_expr(&cls_kw_tree, &cls_kw_cands, "selected", &[])
            .expect("class keyword markers and external metaclass keywords must be retained"),
        BTreeSet::from([
            "tests/test_class_kw_static.py".to_owned(),
            "tests/test_nested_class_kw.py".to_owned(),
            "tests/test_class_kw_ext.py".to_owned(),
        ])
    );

    // 17. Imported/aliased `MarkGenerator` and `store_mark` constructors fail closed.
    let mut mg_tree = tree.clone();
    mg_tree.insert(
        "tests/test_mark_gen_import.py",
        b"from pytest import MarkGenerator as MG\nmarks = MG()\n\n@marks.selected\ndef test_one():\n    assert True\n"
            .to_vec(),
    );
    mg_tree.insert(
        "tests/test_mark_gen_attr.py",
        b"import pytest\nmarks = pytest.MarkGenerator()\n\n@marks.selected\ndef test_two():\n    assert True\n"
            .to_vec(),
    );
    mg_tree.insert(
        "tests/test_store_mark.py",
        b"from _pytest.mark.structures import store_mark\n\ndef test_three():\n    assert True\nstore_mark(test_three, None)\n"
            .to_vec(),
    );
    let mg_cands = vec![
        "tests/test_mark_gen_import.py".to_owned(),
        "tests/test_mark_gen_attr.py".to_owned(),
        "tests/test_store_mark.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let mg_graph = DependencyGraph::build(&mg_tree, None, GraphConfig::default());
    assert_eq!(
        mg_graph
            .prefilter_files_for_marker_expr(&mg_tree, &mg_cands, "selected", &[])
            .expect("MarkGenerator and store_mark files must be retained while plain unit drops"),
        BTreeSet::from([
            "tests/test_mark_gen_import.py".to_owned(),
            "tests/test_mark_gen_attr.py".to_owned(),
            "tests/test_store_mark.py".to_owned(),
        ])
    );

    // 18. Dynamic `pytest_plugins = get_plugins()` in ANY candidate test file must fail closed
    //     globally (`None`) because pytest loads `pytest_plugins` session-wide; explicit `-c`
    //     config flag in extra pytest args must also fail closed globally.
    let mut dyn_plug_tree = tree.clone();
    dyn_plug_tree.insert(
        "tests/test_dyn_plugins.py",
        b"def get_plugins():\n    return ['mark_plugin']\n\npytest_plugins = get_plugins()\n\ndef test_a():\n    assert True\n"
            .to_vec(),
    );
    let dyn_plug_cands = vec![
        "tests/test_dyn_plugins.py".to_owned(),
        "tests/test_plain_unit.py".to_owned(),
    ];
    let dyn_plug_graph = DependencyGraph::build(&dyn_plug_tree, None, GraphConfig::default());
    assert_eq!(
        dyn_plug_graph.prefilter_files_for_marker_expr(
            &dyn_plug_tree,
            &dyn_plug_cands,
            "selected",
            &[],
        ),
        None,
        "dynamic pytest_plugins in any candidate test module must bypass pre-filtering globally"
    );
    assert_eq!(
        graph.prefilter_files_for_marker_expr(
            &tree,
            &candidates,
            "postgresql",
            &["-c".to_owned(), "custom.ini".to_owned()],
        ),
        None,
        "explicit -c config file in extra pytest args must fail closed globally"
    );

    // 19. Pytest 9 native `pytest.toml` / `.pytest.toml` and `-o python_functions=test*`
    //     overrides (wider than default `test_*`) must fail closed globally.
    let mut toml_cfg_tree = tree.clone();
    toml_cfg_tree.insert(
        "pytest.toml",
        b"[pytest]\npython_functions = [\"check_*\"]\n".to_vec(),
    );
    let toml_cfg_graph = DependencyGraph::build(&toml_cfg_tree, None, GraphConfig::default());
    assert_eq!(
        toml_cfg_graph.prefilter_files_for_marker_expr(
            &toml_cfg_tree,
            &candidates,
            "postgresql",
            &[],
        ),
        None,
        "pytest.toml must fail closed globally"
    );
    assert_eq!(
        graph.prefilter_files_for_marker_expr(
            &tree,
            &candidates,
            "postgresql",
            &["-o".to_owned(), "python_functions=test*".to_owned()],
        ),
        None,
        "-o python_functions=test* is wider than test_* and must fail closed globally"
    );

    // 20. Nested pytest config in `tests/pytest.ini` (selected via worker seed dir when no
    //     root config exists) must fail closed globally.
    let mut nested_ini_tree = InMemoryTree::default();
    nested_ini_tree.insert("tests/conftest.py", b"".to_vec());
    nested_ini_tree.insert(
        "tests/pytest.ini",
        b"[pytest]\npython_functions = check_*\n".to_vec(),
    );
    nested_ini_tree.insert(
        "tests/test_nested_cfg.py",
        b"from shared_support import selected\n\n@selected\ndef check_one():\n    assert True\n"
            .to_vec(),
    );
    let nested_cands = vec!["tests/test_nested_cfg.py".to_owned()];
    let nested_graph = DependencyGraph::build(&nested_ini_tree, None, GraphConfig::default());
    assert_eq!(
        nested_graph.prefilter_files_for_marker_expr(
            &nested_ini_tree,
            &nested_cands,
            "selected",
            &[],
        ),
        None,
        "nested tests/pytest.ini must fail closed globally"
    );

    // 21. Arbitrarily named class inheriting from an aliased external `unittest.TestCase`
    //     subclass (`class Example(Base): pass`), top-level external `from ... import ...`
    //     referenced in a helper, and marker expressions in function return/parameter/AnnAssign
    //     annotations must all be retained, while plain typed tests (including forward-ref
    //     string annotations) still filter cleanly.
    let mut r14_tree = InMemoryTree::default();
    r14_tree.insert(
        "tests/test_plain_typed.py",
        b"def test_plain(x: \"pyproject.toml\") -> \"pkg.models.Task\":\n    assert True\n"
            .to_vec(),
    );
    r14_tree.insert(
        "tests/test_unnamed_base.py",
        b"from shared_support import MarkedBase as Base\n\nclass Example(Base):\n    pass\n"
            .to_vec(),
    );
    r14_tree.insert(
        "tests/test_top_import_ref.py",
        b"from shared_support import MarkedBase as Base\n\ndef helper():\n    return Base\n"
            .to_vec(),
    );
    r14_tree.insert(
        "tests/test_return_ann.py",
        b"import pytest\n\ndef marked(fn):\n    return fn.__annotations__['return'](fn)\n\n@marked\ndef test_failure() -> pytest.mark.selected:\n    assert False\n"
            .to_vec(),
    );
    r14_tree.insert(
        "tests/test_param_ann.py",
        b"import pytest\n\ndef test_param(x: pytest.mark.selected):\n    assert False\n".to_vec(),
    );
    r14_tree.insert(
        "tests/test_var_ann.py",
        b"import pytest\n\nclass Example:\n    m: pytest.mark.selected\n".to_vec(),
    );
    let r14_cands = vec![
        "tests/test_plain_typed.py".to_owned(),
        "tests/test_unnamed_base.py".to_owned(),
        "tests/test_top_import_ref.py".to_owned(),
        "tests/test_return_ann.py".to_owned(),
        "tests/test_param_ann.py".to_owned(),
        "tests/test_var_ann.py".to_owned(),
    ];
    let r14_graph = DependencyGraph::build(&r14_tree, None, GraphConfig::default());
    let plain_parsed = r14_graph
        .py_files
        .get("tests/test_plain_typed.py")
        .expect("parsed plain typed file");
    assert!(
        plain_parsed.asset_path_refs.is_empty() && plain_parsed.string_module_refs.is_empty(),
        "forward-ref string annotations must not add TIA asset/module refs"
    );
    assert_eq!(
        r14_graph
            .prefilter_files_for_marker_expr(&r14_tree, &r14_cands, "selected", &[])
            .expect("unresolved base and annotation-marker files must be retained"),
        BTreeSet::from([
            "tests/test_unnamed_base.py".to_owned(),
            "tests/test_top_import_ref.py".to_owned(),
            "tests/test_return_ann.py".to_owned(),
            "tests/test_param_ann.py".to_owned(),
            "tests/test_var_ann.py".to_owned(),
        ])
    );

    // 22. Multiline INI continuation lines in `python_functions` / `python_classes` /
    //     `asyncio_mode` must be accumulated before validation, AND reflective access to the
    //     `pytest` module (`getattr(pytest, "mark")`, `pt = pytest`, `pytest.__dict__`,
    //     `sys.modules["pytest"]`) must set `uses_dynamic_markers` while normal
    //     `pytest.raises(...)` still filters cleanly.
    let mut ml_ini_tree = InMemoryTree::default();
    ml_ini_tree.insert(
        "pytest.ini",
        b"[pytest]\npython_functions =\n    check_*\n".to_vec(),
    );
    ml_ini_tree.insert(
        "tests/test_ml.py",
        b"import shared_support\n\n@shared_support.selected\ndef check_failure():\n    assert False\n"
            .to_vec(),
    );
    let ml_cands = vec!["tests/test_ml.py".to_owned()];
    let ml_graph = DependencyGraph::build(&ml_ini_tree, None, GraphConfig::default());
    assert_eq!(
        ml_graph.prefilter_files_for_marker_expr(&ml_ini_tree, &ml_cands, "selected", &[]),
        None,
        "multiline python_functions continuation in pytest.ini must fail closed globally"
    );

    let mut refl_tree = InMemoryTree::default();
    refl_tree.insert(
        "tests/test_normal_pytest.py",
        b"import pytest\n\ndef test_raises():\n    with pytest.raises(ValueError):\n        raise ValueError('ok')\n"
            .to_vec(),
    );
    refl_tree.insert(
        "tests/test_getattr_mark.py",
        b"import pytest\n\n@getattr(pytest, 'mark').selected\ndef test_ga():\n    assert False\n"
            .to_vec(),
    );
    refl_tree.insert(
        "tests/test_alias_rebind.py",
        b"import pytest\n\npt = pytest\n\n@pt.mark.selected\ndef test_rb():\n    assert False\n"
            .to_vec(),
    );
    refl_tree.insert(
        "tests/test_dunder_dict.py",
        b"import pytest\n\n@pytest.__dict__['mark'].selected\ndef test_dd():\n    assert False\n"
            .to_vec(),
    );
    refl_tree.insert(
        "tests/test_sys_modules.py",
        b"import sys\n\n@sys.modules['pytest'].mark.selected\ndef test_sm():\n    assert False\n"
            .to_vec(),
    );
    refl_tree.insert(
        "tests/test_importorskip.py",
        b"import pytest\n\nsupport = pytest.importorskip('shared_support')\n\n@support.selected\ndef test_ios():\n    assert False\n"
            .to_vec(),
    );
    refl_tree.insert(
        "tests/test_hookimpl_specname.py",
        b"import pytest\n\n@pytest.hookimpl(specname='pytest_collection_modifyitems')\ndef custom_hook(items):\n    pass\n\ndef test_hs():\n    assert False\n"
            .to_vec(),
    );
    let refl_cands = vec![
        "tests/test_normal_pytest.py".to_owned(),
        "tests/test_getattr_mark.py".to_owned(),
        "tests/test_alias_rebind.py".to_owned(),
        "tests/test_dunder_dict.py".to_owned(),
        "tests/test_sys_modules.py".to_owned(),
        "tests/test_importorskip.py".to_owned(),
        "tests/test_hookimpl_specname.py".to_owned(),
    ];
    let refl_graph = DependencyGraph::build(&refl_tree, None, GraphConfig::default());
    assert_eq!(
        refl_graph
            .prefilter_files_for_marker_expr(&refl_tree, &refl_cands, "selected", &[])
            .expect(
                "reflective pytest access files must be retained while normal pytest.raises drops"
            ),
        BTreeSet::from([
            "tests/test_getattr_mark.py".to_owned(),
            "tests/test_alias_rebind.py".to_owned(),
            "tests/test_dunder_dict.py".to_owned(),
            "tests/test_sys_modules.py".to_owned(),
            "tests/test_importorskip.py".to_owned(),
            "tests/test_hookimpl_specname.py".to_owned(),
        ])
    );

    // 23. Unpacked, subscripted, walrus, or match-bound `pytest_plugins` declarations must fail
    //     closed globally (`None`) because pytest loads `pytest_plugins` session-wide.
    for (name, src) in [
        (
            "unpacked tuple",
            "pytest_plugins, = ('mark_plugin',)\n\ndef test_a():\n    assert True\n",
        ),
        (
            "globals subscript",
            "globals()['pytest_plugins'] = ('mark_plugin',)\n\ndef test_a():\n    assert True\n",
        ),
        (
            "match pattern",
            "match 'mark_plugin':\n    case pytest_plugins:\n        pass\n\ndef test_a():\n    assert True\n",
        ),
        (
            "walrus",
            "_ = (pytest_plugins := 'mark_plugin')\n\ndef test_a():\n    assert True\n",
        ),
    ] {
        let mut unpack_tree = InMemoryTree::default();
        unpack_tree.insert("tests/test_a.py", src.as_bytes().to_vec());
        unpack_tree.insert(
            "tests/test_b.py",
            b"def test_b():\n    assert False\n".to_vec(),
        );
        let unpack_cands = vec!["tests/test_a.py".to_owned(), "tests/test_b.py".to_owned()];
        let unpack_graph = DependencyGraph::build(&unpack_tree, None, GraphConfig::default());
        assert_eq!(
            unpack_graph.prefilter_files_for_marker_expr(
                &unpack_tree,
                &unpack_cands,
                "selected",
                &[]
            ),
            None,
            "{name} pytest_plugins binding must fail closed globally"
        );
    }

    // 24. Unresolved wildcard imports (`from shared_support import *`) and in-repo wildcard
    //     imports re-exporting `pytest_plugins` must fail closed globally (`None`) because
    //     imported `pytest_plugins` loads session-wide, while clean in-repo wildcards still
    //     pre-filter normally.
    let mut ext_wc_tree = InMemoryTree::default();
    ext_wc_tree.insert(
        "tests/test_a.py",
        b"from shared_support import *\n\ndef test_a():\n    assert True\n".to_vec(),
    );
    ext_wc_tree.insert(
        "tests/test_b.py",
        b"def test_b():\n    assert False\n".to_vec(),
    );
    let ext_wc_cands = vec!["tests/test_a.py".to_owned(), "tests/test_b.py".to_owned()];
    let ext_wc_graph = DependencyGraph::build(&ext_wc_tree, None, GraphConfig::default());
    assert_eq!(
        ext_wc_graph.prefilter_files_for_marker_expr(&ext_wc_tree, &ext_wc_cands, "selected", &[]),
        None,
        "unresolved wildcard import in candidate test file must fail closed globally"
    );

    let mut clean_wc_tree = InMemoryTree::default();
    clean_wc_tree.insert("tests/__init__.py", b"".to_vec());
    clean_wc_tree.insert("tests/clean_helper.py", b"CONST = 1\n".to_vec());
    clean_wc_tree.insert(
        "tests/test_clean_wc.py",
        b"from tests.clean_helper import *\n\ndef test_clean():\n    assert CONST == 1\n".to_vec(),
    );
    clean_wc_tree.insert(
        "tests/test_marked.py",
        b"import pytest\n\n@pytest.mark.selected\ndef test_m():\n    assert True\n".to_vec(),
    );
    let clean_wc_cands = vec![
        "tests/test_clean_wc.py".to_owned(),
        "tests/test_marked.py".to_owned(),
    ];
    let clean_wc_graph = DependencyGraph::build(&clean_wc_tree, None, GraphConfig::default());
    assert_eq!(
        clean_wc_graph
            .prefilter_files_for_marker_expr(&clean_wc_tree, &clean_wc_cands, "selected", &[])
            .expect("clean in-repo wildcard without pytest_plugins should still pre-filter"),
        BTreeSet::from(["tests/test_marked.py".to_owned()])
    );
}
