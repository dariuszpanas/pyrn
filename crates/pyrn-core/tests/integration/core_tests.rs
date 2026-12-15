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
            env_vars_read: BTreeSet::from(["CUSTOM_FEATURE_FLAG".to_string()]),
            ..Default::default()
        }],
        ..Default::default()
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
    let trace = "Traceback (most recent call last):\n  ...\nDeprecationWarning: old API";
    let cap = CrashCapsule::from_failure("pyrn-test", "teardown", trace);
    assert_eq!(cap.summary, "teardown :: DeprecationWarning: old API");
    let cap = CrashCapsule::from_failure(
        "pyrn-test",
        "teardown",
        &format!("{trace}\nValueError: invalid"),
    );
    assert_eq!(cap.summary, "teardown :: ValueError: invalid");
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
        tests_xfailed: 0,
        tests_xpassed: 0,
        tests_errors: 0,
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
        ..Default::default()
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
fn own_package_init_ancestors_invalidate_tests_in_tia_and_cas() {
    let make_tree = |pkg_init: &[u8]| {
        let mut tree = InMemoryTree::default();
        tree.insert(
            "pyproject.toml",
            b"[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n".to_vec(),
        );
        tree.insert("tests/__init__.py", b"ROOT_FLAG = 1\n".to_vec());
        tree.insert("tests/pkg/__init__.py", pkg_init.to_vec());
        tree.insert(
            "tests/pkg/test_mod.py",
            b"def test_plain():\n    assert 1 + 1 == 2\n".to_vec(),
        );
        tree.insert(
            "tests/other/test_other.py",
            b"def test_other():\n    assert True\n".to_vec(),
        );
        tree
    };

    let init_v1 = "def unused_helper():\n    return 1\n";
    let tree_v1 = make_tree(init_v1.as_bytes());
    let graph_v1 = DependencyGraph::build(&tree_v1, None, GraphConfig::default());
    let cfg_v1 = PyrnConfig::default();
    let parsed_v1 = parse_python_file("tests/pkg/__init__.py", init_v1.as_bytes(), "h1", &cfg_v1);

    // 1. Editing top-level preamble in `tests/pkg/__init__.py` invalidates `tests/pkg/test_mod.py`
    //    even though `test_mod.py` does not explicitly import `tests.pkg`.
    let init_preamble_edit = "EXTRA = 2\ndef unused_helper():\n    return 1\n";
    let parsed_preamble = parse_python_file(
        "tests/pkg/__init__.py",
        init_preamble_edit.as_bytes(),
        "h2",
        &cfg_v1,
    );
    let preamble_syms = diff_python_symbols(&parsed_v1, &parsed_preamble);
    let impact_preamble = graph_v1.compute_impact_with_symbols(
        &[ChangedFileSpec::with_symbols(
            "tests/pkg/__init__.py",
            preamble_syms,
        )],
        ConfidenceTier::StrictImpacted,
    );
    let impacted_files: BTreeSet<String> = impact_preamble
        .impacted
        .iter()
        .map(|f| f.test_file.clone())
        .collect();
    assert_eq!(
        impacted_files,
        BTreeSet::from(["tests/pkg/test_mod.py".to_owned()]),
        "preamble change in tests/pkg/__init__.py must impact tests/pkg/test_mod.py without hitting sibling packages"
    );

    // 2. Under StrictImpacted (AST-level CAS), a comment-only edit in `tests/pkg/__init__.py`
    //    keeps `tests/pkg/test_mod.py::test_plain`'s key stable, whereas a preamble edit
    //    invalidates it (while leaving `tests/other/test_other.py` untouched).
    let env = BTreeMap::new();
    let strict_keys = |t: &InMemoryTree| -> BTreeMap<String, String> {
        let g = DependencyGraph::build(t, None, GraphConfig::default());
        g.compute_all_cache_keys(&env, ConfidenceTier::StrictImpacted)
            .into_iter()
            .map(|k| (k.nodeid, k.cache_key))
            .collect()
    };
    let s_v1 = strict_keys(&tree_v1);
    let tree_comment_only = make_tree(b"# comment only\ndef unused_helper():\n    return 1\n");
    let s_comment = strict_keys(&tree_comment_only);
    assert_eq!(
        s_v1.get("tests/pkg/test_mod.py::test_plain"),
        s_comment.get("tests/pkg/test_mod.py::test_plain"),
        "comment-only edit in __init__.py should keep StrictImpacted CAS key stable"
    );
    let tree_preamble = make_tree(init_preamble_edit.as_bytes());
    let s_preamble = strict_keys(&tree_preamble);
    assert_ne!(
        s_v1.get("tests/pkg/test_mod.py::test_plain"),
        s_preamble.get("tests/pkg/test_mod.py::test_plain"),
        "preamble edit in __init__.py must invalidate StrictImpacted CAS key"
    );
    assert_eq!(
        s_v1.get("tests/other/test_other.py::test_other"),
        s_preamble.get("tests/other/test_other.py::test_other"),
        "unrelated package StrictImpacted CAS key must remain stable"
    );

    // 3. FullVerified CAS cache key for `tests/pkg/test_mod.py::test_plain` changes when
    //    `tests/pkg/__init__.py` changes (e.g. adding `pytestmark`), while `tests/other/test_other.py`
    //    keeps its identical key.
    let keys_v1: BTreeMap<String, String> = graph_v1
        .compute_all_cache_keys(&env, ConfidenceTier::FullVerified)
        .into_iter()
        .map(|k| (k.nodeid, k.cache_key))
        .collect();

    let tree_v2 = make_tree(
        b"import pytest\npytestmark = pytest.mark.selected\ndef unused_helper():\n    return 1\n",
    );
    let graph_v2 = DependencyGraph::build(&tree_v2, None, GraphConfig::default());
    let keys_v2: BTreeMap<String, String> = graph_v2
        .compute_all_cache_keys(&env, ConfidenceTier::FullVerified)
        .into_iter()
        .map(|k| (k.nodeid, k.cache_key))
        .collect();

    assert_ne!(
        keys_v1.get("tests/pkg/test_mod.py::test_plain"),
        keys_v2.get("tests/pkg/test_mod.py::test_plain"),
        "CAS key must invalidate when ancestor tests/pkg/__init__.py changes"
    );
    assert_eq!(
        keys_v1.get("tests/other/test_other.py::test_other"),
        keys_v2.get("tests/other/test_other.py::test_other"),
        "unrelated package test CAS key must remain stable"
    );
}

#[cfg(feature = "fs")]
#[test]
fn load_from_fs_indexes_python_packages_named_target_build_dist_and_skips_build_outputs() {
    use pyrn_core::TreeSource;

    let dir = tempfile::tempdir().expect("temp repo");
    let root = dir.path();

    let write = |rel: &str, body: &str| {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, body).unwrap();
    };

    write(
        "pyproject.toml",
        "[project]\nname = \"demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    // Python packages with build-like names inside `src/demo/`
    write("src/demo/__init__.py", "");
    for pkg in ["target", "build", "dist", "site", "tmp", "artifacts"] {
        write(&format!("src/demo/{pkg}/__init__.py"), "");
        write(
            &format!("src/demo/{pkg}/mod.py"),
            "def value():\n    return 42\n",
        );
    }
    // PEP 420 namespace subdir directly inside a Python package (`src/demo/`)
    write("src/demo/ns_parent/__init__.py", "");
    write("src/demo/ns_parent/target/helper.py", "FLAG = True\n");
    // Top-level Python package literally named `target/`
    write("target/__init__.py", "");
    write("target/top_mod.py", "TOP = 1\n");
    // Nested test directories named `tests/target/` and `tests/site/` (without `__init__.py`),
    // even when candidate marker files like `tests/mkdocs.yml` or `tests/Cargo.toml` exist nearby.
    write(
        "tests/target/test_attestation.py",
        "from demo.target.mod import value\n\ndef test_val():\n    assert value() == 42\n",
    );
    write("tests/mkdocs.yml", "site_name: candidate-marker\n");
    write("tests/site/test_site_suite.py", "def test_site(): pass\n");

    // Non-package root build/output & cache directories that MUST still be skipped:
    write("build/lib/generated.py", "X = 1\n");
    write("dist/pkg.py", "X = 1\n");
    write("site/index.py", "X = 1\n");
    write("tmp/scratch.py", "X = 1\n");
    write("artifacts/dump.py", "X = 1\n");
    write(".venv/lib/site.py", "X = 1\n");
    write("src/demo/__pycache__/cached.py", "X = 1\n");

    let tree = InMemoryTree::load_from_fs(root).expect("load_from_fs");
    let paths: BTreeSet<&str> = tree.paths().iter().map(String::as_str).collect();

    for expected in [
        "src/demo/target/__init__.py",
        "src/demo/target/mod.py",
        "src/demo/build/mod.py",
        "src/demo/dist/mod.py",
        "src/demo/site/mod.py",
        "src/demo/tmp/mod.py",
        "src/demo/artifacts/mod.py",
        "src/demo/ns_parent/target/helper.py",
        "target/__init__.py",
        "target/top_mod.py",
        "tests/target/test_attestation.py",
        "tests/site/test_site_suite.py",
    ] {
        assert!(
            paths.contains(expected),
            "expected Python package/test path '{expected}' to be indexed; got: {paths:?}"
        );
    }

    for skipped in [
        "build/lib/generated.py",
        "dist/pkg.py",
        "site/index.py",
        "tmp/scratch.py",
        "artifacts/dump.py",
        ".venv/lib/site.py",
        "src/demo/__pycache__/cached.py",
    ] {
        assert!(
            !paths.contains(skipped),
            "expected build/cache output path '{skipped}' to be skipped; got: {paths:?}"
        );
    }

    // End-to-end TIA check: editing `src/demo/target/mod.py` must impact `tests/target/test_attestation.py`.
    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());
    let impact = graph.compute_impact_with_symbols(
        &[ChangedFileSpec::all("src/demo/target/mod.py")],
        ConfidenceTier::StrictImpacted,
    );
    let impacted: BTreeSet<String> = impact
        .impacted
        .iter()
        .map(|f| f.test_file.clone())
        .collect();
    assert_eq!(
        impacted,
        BTreeSet::from(["tests/target/test_attestation.py".to_owned()]),
        "TIA must track imports into src/demo/target/mod.py"
    );
}

#[test]
fn pure_collection_hooks_config_normalizes_dedups_and_rejects_escape_paths() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[project]
name = "demo"
[tool.pyrn]
pure_collection_hooks = ["scripts/legacy_hook.py"]
"#
        .to_vec(),
    );
    tree.insert(
        ".pyrn.toml",
        br#"
[runner]
pure_collection_hooks = [
    "./tests\\conftest.py",
    "scripts//./pytest_taxonomy.py",
    "tests/conftest.py",
    "/etc/passwd",
    "C:\\Windows\\hook.py",
    "../outside.py",
    "tests/../escape.py",
    "   ",
]
"#
        .to_vec(),
    );
    tree.insert(
        "tests/test_ok.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    let cfg = PyrnConfig::from_tree(&tree);
    assert_eq!(
        cfg.pure_collection_hooks,
        vec![
            "scripts/pytest_taxonomy.py".to_owned(),
            "tests/conftest.py".to_owned(),
        ]
    );

    // Default GraphConfig inherits detected `pure_collection_hooks` from the tree.
    let graph_default = DependencyGraph::build(&tree, None, GraphConfig::default());
    assert_eq!(
        graph_default.config.project.pure_collection_hooks,
        vec![
            "scripts/pytest_taxonomy.py".to_owned(),
            "tests/conftest.py".to_owned(),
        ]
    );

    // Explicit caller override on GraphConfig::project takes precedence over tree config.
    let mut gcfg = GraphConfig::default();
    gcfg.project.pure_collection_hooks = vec!["custom/hook.py".to_owned()];
    let graph_override = DependencyGraph::build(&tree, None, gcfg);
    assert_eq!(
        graph_override.config.project.pure_collection_hooks,
        vec!["custom/hook.py".to_owned()]
    );
}

#[cfg(feature = "cache")]
#[test]
fn collection_empty_cache_roundtrip_isolation_prune_and_stats() {
    use pyrn_core::{CachedEmptyCollectionEntry, CachedTestEntry, CasTestCache};

    let dir = tempfile::tempdir().expect("temp cache dir");
    let db_path = dir.path().join("cas.sqlite");
    let mut cache = CasTestCache::open(&db_path).expect("open cache");

    let now_s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old_s = now_s - (20 * 86_400);

    let inserted = cache
        .put_empty_collection_batch(&[
            CachedEmptyCollectionEntry {
                cache_key: "ck_fresh".to_owned(),
                role: SlotRole::Agent,
                project_fp: "proj_a".to_owned(),
                collection_env_fp: "env_sel_1".to_owned(),
                file_path: "tests/test_fresh.py".to_owned(),
                deselected_count: 7,
                commit_sha: "abc111".to_owned(),
                confidence_tier: "strict-impacted".to_owned(),
                created_at_epoch_s: now_s,
                hit_count: 0,
            },
            CachedEmptyCollectionEntry {
                cache_key: "ck_old".to_owned(),
                role: SlotRole::Verify,
                project_fp: "proj_a".to_owned(),
                collection_env_fp: "env_sel_1".to_owned(),
                file_path: "tests/test_old.py".to_owned(),
                deselected_count: 2,
                commit_sha: "abc000".to_owned(),
                confidence_tier: "full-verified".to_owned(),
                created_at_epoch_s: old_s,
                hit_count: 0,
            },
        ])
        .expect("put_empty_collection_batch");
    assert_eq!(inserted, 2);

    // Role, project_fp, and collection_env_fp must isolate lookups strictly.
    let miss_role = cache
        .lookup_empty_collection_hits(
            SlotRole::Verify,
            "proj_a",
            "env_sel_1",
            &["ck_fresh".to_owned()],
            true,
        )
        .unwrap();
    assert!(miss_role.is_empty());

    let miss_env = cache
        .lookup_empty_collection_hits(
            SlotRole::Agent,
            "proj_a",
            "env_sel_2",
            &["ck_fresh".to_owned()],
            true,
        )
        .unwrap();
    assert!(miss_env.is_empty());

    let miss_proj = cache
        .lookup_empty_collection_hits(
            SlotRole::Agent,
            "proj_b",
            "env_sel_1",
            &["ck_fresh".to_owned()],
            true,
        )
        .unwrap();
    assert!(miss_proj.is_empty());

    // First lookup with record_hits=false does not bump hit_count.
    let hit0 = cache
        .lookup_empty_collection_hits(
            SlotRole::Agent,
            "proj_a",
            "env_sel_1",
            &["ck_fresh".to_owned()],
            false,
        )
        .unwrap();
    assert_eq!(hit0.len(), 1);
    assert_eq!(hit0["ck_fresh"].deselected_count, 7);
    assert_eq!(hit0["ck_fresh"].hit_count, 0);

    // Two lookups with record_hits=true bump hit_count to 2.
    let _ = cache
        .lookup_empty_collection_hits(
            SlotRole::Agent,
            "proj_a",
            "env_sel_1",
            &["ck_fresh".to_owned()],
            true,
        )
        .unwrap();
    let _ = cache
        .lookup_empty_collection_hits(
            SlotRole::Agent,
            "proj_a",
            "env_sel_1",
            &["ck_fresh".to_owned()],
            true,
        )
        .unwrap();

    // ON CONFLICT upsert must preserve hit_count while updating deselected_count & commit_sha.
    cache
        .put_empty_collection_batch(&[CachedEmptyCollectionEntry {
            cache_key: "ck_fresh".to_owned(),
            role: SlotRole::Agent,
            project_fp: "proj_a".to_owned(),
            collection_env_fp: "env_sel_1".to_owned(),
            file_path: "tests/test_fresh.py".to_owned(),
            deselected_count: 9,
            commit_sha: "abc222".to_owned(),
            confidence_tier: "full-verified".to_owned(),
            created_at_epoch_s: now_s,
            hit_count: 0,
        }])
        .unwrap();

    let hit_after = cache
        .lookup_empty_collection_hits(
            SlotRole::Agent,
            "proj_a",
            "env_sel_1",
            &["ck_fresh".to_owned()],
            false,
        )
        .unwrap();
    assert_eq!(hit_after["ck_fresh"].deselected_count, 9);
    assert_eq!(hit_after["ck_fresh"].commit_sha, "abc222");
    assert_eq!(hit_after["ck_fresh"].hit_count, 2);

    // Also add an old test_cache row to confirm prune_older_than_days prunes BOTH tables.
    cache
        .put_batch(&[CachedTestEntry {
            cache_key: "tk_old".to_owned(),
            role: SlotRole::Verify,
            project_fp: "proj_a".to_owned(),
            env_fingerprint: "efp".to_owned(),
            nodeid: "tests/test_old.py::test_x".to_owned(),
            outcome: "passed".to_owned(),
            duration_ms: 5.0,
            commit_sha: "abc000".to_owned(),
            witness_128b: "w".to_owned(),
            confidence_tier: "full-verified".to_owned(),
            created_at_epoch_s: old_s,
            hit_count: 0,
        }])
        .unwrap();

    let stats_before = cache.stats().unwrap();
    assert_eq!(stats_before.total_entries, 1);
    assert_eq!(stats_before.empty_collection_entries, 2);
    assert_eq!(stats_before.empty_collection_hits, 2);

    // Role-filtered prune for Agent with 10-day cutoff must not delete Verify old entries.
    let pruned_agent = cache
        .prune_older_than_days(10, Some(SlotRole::Agent))
        .unwrap();
    assert_eq!(pruned_agent, 0);

    // Role-filtered prune for Verify with 10-day cutoff must delete BOTH Verify old rows.
    let pruned_verify = cache
        .prune_older_than_days(10, Some(SlotRole::Verify))
        .unwrap();
    assert_eq!(pruned_verify, 2);

    let stats_mid = cache.stats().unwrap();
    assert_eq!(stats_mid.total_entries, 0);
    assert_eq!(stats_mid.empty_collection_entries, 1);
    assert_eq!(stats_mid.empty_collection_hits, 2);

    // Global prune with max_age_days == 0 deletes remaining rows.
    let pruned_all = cache.prune_older_than_days(0, None).unwrap();
    assert_eq!(pruned_all, 1);
    let stats_after = cache.stats().unwrap();
    assert_eq!(stats_after.empty_collection_entries, 0);
    assert_eq!(stats_after.empty_collection_hits, 0);
}

#[test]
fn static_collection_surface_prover_positive_and_fail_closed_cases() {
    let mut tree = InMemoryTree::default();
    tree.insert(
        "pyproject.toml",
        br#"
[project]
name = "prover-demo"
[tool.pytest.ini_options]
testpaths = ["tests"]
"#
        .to_vec(),
    );

    // Package with PEP 562 `__getattr__`, `from __future__ import annotations`, `if TYPE_CHECKING:`
    tree.insert(
        "src/pkg/__init__.py",
        br#"
from __future__ import annotations
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pkg.sub import LazyType

__all__ = ["EXPORTED_CONST"]
EXPORTED_CONST = frozenset({"a", "b"})

def __getattr__(name: str):
    raise AttributeError(name)
"#
        .to_vec(),
    );
    tree.insert(
        "src/pkg/sub.py",
        br#"
from __future__ import annotations
import dataclasses
import enum
import re
from abc import ABC
from functools import cache, lru_cache
from contextlib import contextmanager
from typing import TypeVar

PATTERN = re.compile(r"^foo$", re.IGNORECASE | re.MULTILINE)
SENTINEL = object()
T = TypeVar("T")
BARE_ANN_ONLY: int

class BaseHelper(ABC):
    @staticmethod
    def static_fn() -> int:
        return 1

class Mode(enum.StrEnum):
    FAST = "fast"

@dataclasses.dataclass(frozen=True)
class Payload:
    name: str
    count: int = 1

@lru_cache(maxsize=8)
def helper_fn(x: int = 1) -> int:
    return x + 1

@cache
def cached_fn() -> str:
    return "ok"

@contextmanager
def noop_ctx():
    yield
"#
        .to_vec(),
    );
    tree.insert(
        "src/pkg/impure_helper.py",
        b"import os\nVALUE = os.getenv('DYNAMIC_FLAG')\n".to_vec(),
    );
    tree.insert(
        "src/pkg/impure_fstr_object.py",
        b"BAD_ID = f'{object()}'\n".to_vec(),
    );
    // Non-package module defining `__getattr__`: even statically bound `from pkg.non_pkg_getattr import STATIC_VAL`
    // triggers `__getattr__("__path__")` in CPython `_handle_fromlist` and must fail closed!
    tree.insert(
        "src/pkg/non_pkg_getattr.py",
        b"STATIC_VAL = 1\ndef __getattr__(name):\n    raise AttributeError(name)\n".to_vec(),
    );
    // Imported Enum with custom `__new__` or `__init__` (runs at class creation time -> fail closed!)
    tree.insert(
        "src/pkg/enum_with_init.py",
        b"import enum\nclass BadEnum(enum.Enum):\n    A = 1\n    def __init__(self, val):\n        self.v = val\n".to_vec(),
    );
    tree.insert(
        "src/pkg/enum_with_new.py",
        b"import enum\nclass BadStrEnum(enum.StrEnum):\n    A = 'a'\n    def __new__(cls, val):\n        return str.__new__(cls, val)\n".to_vec(),
    );
    // PEP 420 namespace package (no `src/ns_pkg/__init__.py`)
    tree.insert("src/ns_pkg/existing.py", b"X = 1\n".to_vec());

    // Impure test package ancestor `__init__.py`
    tree.insert(
        "tests/impure_pkg/__init__.py",
        b"import os\nFLAG = os.getenv('X')\n".to_vec(),
    );
    tree.insert(
        "tests/impure_pkg/test_under_impure_init.py",
        b"def test_ok():\n    assert True\n".to_vec(),
    );

    // Positive: comprehensive pure-static test module
    tree.insert(
        "tests/test_pure_positive.py",
        br#"
from __future__ import annotations
import unittest
from typing import TYPE_CHECKING
import pytest
from django.test import TestCase
from pkg.sub import Payload, helper_fn

if TYPE_CHECKING:
    from pkg.impure_helper import VALUE

pytestmark = [pytest.mark.real_ray, pytest.mark.skipif(True, reason="static bool")]

CONST_TUPLE = (1, 2 + 3, f"v-{1 + 1}")

@pytest.fixture(scope="module")
def sample_fixture() -> dict[str, list[int]]:
    return {"a": [1]}

@pytest.mark.parametrize("x", [1, 2], ids=["one", "two"])
@pytest.mark.xfail(False, reason="static bool")
def test_param(x: int = 1) -> None:
    assert helper_fn(x) > 0

async def test_async() -> None:
    assert Payload("ok").count == 1

class TestSuite:
    pytestmark = pytest.mark.postgresql
    CLASS_CONST: int = 42

    @staticmethod
    def helper() -> int:
        return 1

    @classmethod
    def cls_helper(cls) -> int:
        return 2

    @property
    def prop(self) -> int:
        return 3

    def test_method(self) -> None:
        assert self.CLASS_CONST == 42

class TestDjangoCase(TestCase):
    def test_django(self) -> None:
        assert True

class TestUnittestCase(unittest.TestCase):
    @unittest.skip("always")
    def test_ut(self) -> None:
        assert True

if __name__ == "__main__":
    raise SystemExit(0)
"#
        .to_vec(),
    );

    // Fail-closed negatives
    let negatives: &[(&str, &str)] = &[
        (
            "tests/test_neg_call.py",
            "import os\nFLAG = os.getenv('LIVE')\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_module_skip.py",
            "import pytest\npytest.skip('nope', allow_module_level=True)\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_star.py",
            "from pkg.sub import *\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_custom_dec.py",
            "def dec(fn): return fn\n@dec\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_skipif_str_eval.py",
            "import pytest\n@pytest.mark.skipif(\"os.getenv('X')\", reason='eval')\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_xfail_str_eval.py",
            "import pytest\n@pytest.mark.xfail(\"1 == 1\", reason='eval')\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_skipif_var.py",
            "import pytest\nFLAG = True\n@pytest.mark.skipif(FLAG, reason='var')\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_nonconst_default.py",
            "def mk(): return 1\ndef test_x(v=mk()): pass\n",
        ),
        (
            "tests/test_neg_shadow_type_checking.py",
            "from typing import TYPE_CHECKING\nTYPE_CHECKING = True\nif TYPE_CHECKING:\n    import os\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_shadow_dunder_name.py",
            "__name__ = '__main__'\nif __name__ == '__main__':\n    pass\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_shadow_staticmethod_mod.py",
            "staticmethod = lambda f: f\nclass TestA:\n    @staticmethod\n    def f(): pass\n",
        ),
        (
            "tests/test_neg_shadow_staticmethod_cls.py",
            "class TestA:\n    staticmethod = 1\n    @staticmethod\n    def f(): pass\n",
        ),
        (
            "tests/test_neg_type_checking_else.py",
            "from typing import TYPE_CHECKING\nif TYPE_CHECKING:\n    pass\nelse:\n    X = 1\ndef test_x(): pass\n",
        ),
        ("tests/test_neg_pep695.py", "def test_x[T](a: T): pass\n"),
        (
            "tests/test_neg_complex_ann_no_future.py",
            "def test_x(a: list[int]): pass\n",
        ),
        (
            "tests/test_neg_metaclass.py",
            "class TestA(metaclass=type):\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_init_subclass.py",
            "class Helper:\n    def __init_subclass__(cls): pass\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_nested_class.py",
            "class TestA:\n    class Inner:\n        pass\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_pytest_hook.py",
            "def pytest_generate_tests(metafunc): pass\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_class_pytest_hook.py",
            "class TestWithHook:\n    def pytest_generate_tests(self, metafunc): pass\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_pytest_plugins.py",
            "pytest_plugins = ['some_plugin']\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_load_tests.py",
            "def load_tests(loader, tests, pattern): return tests\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_test_getattr.py",
            "def __getattr__(name): raise AttributeError(name)\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_future_alias_test.py",
            "from __future__ import annotations as test_bad\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_pkg_lazy_getattr.py",
            "from pkg import lazy_sym\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_pkg_submod_via_getattr.py",
            "from pkg import sub\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_unresolved_relative.py",
            "from . import nonexistent_sibling\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_partial_multi_import.py",
            "import pkg.sub, pkg.missing_native_ext\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_namespace_missing.py",
            "import ns_pkg.missing_sub\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_bare_ann_import.py",
            "from pkg.sub import BARE_ANN_ONLY\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_impure_dep.py",
            "from pkg.impure_helper import VALUE\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_impure_fstr_obj.py",
            "from pkg.impure_fstr_object import BAD_ID\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_non_pkg_getattr_from_import.py",
            "from pkg.non_pkg_getattr import STATIC_VAL\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_enum_init_in_dep.py",
            "from pkg.enum_with_init import BadEnum\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_enum_new_in_dep.py",
            "from pkg.enum_with_new import BadStrEnum\ndef test_x(): pass\n",
        ),
        (
            "tests/test_neg_testcase_init.py",
            "import unittest\nclass TestCustomInit(unittest.TestCase):\n    def __init__(self, methodName='runTest'):\n        super().__init__(methodName)\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_testcase_new.py",
            "import unittest\nclass CustomBase(unittest.TestCase):\n    def __new__(cls, *a, **k):\n        return super().__new__(cls)\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_testcase_hash.py",
            "import unittest\nclass TestCustomHash(unittest.TestCase):\n    def __hash__(self):\n        return 1\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_testclass_eq.py",
            "class TestCustomEq:\n    def __eq__(self, other):\n        return True\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_helper_dunder_test_optin.py",
            "class Helper:\n    __test__ = True\n    def __hash__(self):\n        return 1\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_testcase_add_type_eq.py",
            "import unittest\nclass TestTypeEq(unittest.TestCase):\n    def addTypeEqualityFunc(self, typeobj, fn):\n        pass\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_testcase_runtest_prop.py",
            "import unittest\nclass TestRunProp(unittest.TestCase):\n    @property\n    def runTest(self):\n        return lambda: None\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_classmethod_property_stack.py",
            "class TestDesc:\n    @classmethod\n    @property\n    def boom(cls):\n        return 1\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_class_getattribute.py",
            "class TestAttr:\n    def __getattribute__(self, name):\n        return super().__getattribute__(name)\n    def test_x(self): pass\n",
        ),
        (
            "tests/test_neg_syntax_error.py",
            "def test_broken(:\n    pass\n",
        ),
    ];

    for (path, src) in negatives {
        tree.insert(*path, src.as_bytes().to_vec());
    }

    let graph = DependencyGraph::build(&tree, None, GraphConfig::default());

    assert!(
        graph.has_pure_static_import_closure("tests/test_pure_positive.py"),
        "expected tests/test_pure_positive.py to be provably pure-static"
    );
    assert!(
        !graph.has_pure_static_import_closure("tests/impure_pkg/test_under_impure_init.py"),
        "ancestor tests/impure_pkg/__init__.py side effect must fail closed"
    );

    for (path, _) in negatives {
        assert!(
            !graph.has_pure_static_import_closure(path),
            "expected fail-closed negative case '{path}' to return false"
        );
    }
}

#[test]
fn compute_file_collection_keys_invalidation_and_conftest_independence() {
    let base_tree = |test_src: &[u8],
                     helper_src: &[u8],
                     init_src: &[u8],
                     conftest_src: &[u8],
                     local_dep_src: &[u8]| {
        let mut tree = InMemoryTree::default();
        tree.insert(
            "pyproject.toml",
            b"[project]\nname = \"demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
                .to_vec(),
        );
        tree.insert("src/demo/__init__.py", init_src.to_vec());
        tree.insert("src/demo/helper.py", helper_src.to_vec());
        tree.insert("src/demo/local_only.py", local_dep_src.to_vec());
        tree.insert("tests/sub/conftest.py", conftest_src.to_vec());
        tree.insert("tests/sub/test_sample.py", test_src.to_vec());
        tree
    };

    let test_v1 = br#"
import pytest
from demo.helper import VALUE

@pytest.mark.real_ray
def test_one():
    from demo.local_only import LOCAL_VAL
    assert VALUE == LOCAL_VAL
"#;
    let helper_v1 = b"VALUE = 1\n";
    let init_v1 = b"PKG = 'demo'\n";
    let conftest_v1 = b"import pytest\n";
    let local_v1 = b"LOCAL_VAL = 1\n";

    let mut env_v1 = BTreeMap::new();
    env_v1.insert("DJANGO_SETTINGS_MODULE".to_owned(), "settings.a".to_owned());

    let g1 = DependencyGraph::build(
        &base_tree(test_v1, helper_v1, init_v1, conftest_v1, local_v1),
        None,
        GraphConfig::default(),
    );
    let (pure1, closure1) = g1.collection_import_closure("tests/sub/test_sample.py");
    assert!(pure1);
    assert_eq!(
        closure1,
        BTreeSet::from([
            "src/demo/__init__.py".to_owned(),
            "src/demo/helper.py".to_owned(),
            "tests/sub/test_sample.py".to_owned(),
        ]),
        "collection closure must include only top-level imports & ancestor __init__.py (not conftest.py or local imports)"
    );

    let all_keys = g1.compute_file_collection_keys(&env_v1, ConfidenceTier::FullVerified);
    assert_eq!(all_keys.len(), 1);
    let rec1 = g1.compute_file_collection_key_for_path(
        "tests/sub/test_sample.py",
        &env_v1,
        ConfidenceTier::FullVerified,
    );
    assert_eq!(all_keys[0].cache_key, rec1.cache_key);
    assert!(rec1.pure_static_collection_surface);
    assert_eq!(rec1.cache_key.len(), 64);
    assert_eq!(rec1.closure_file_count, 3);

    // Subdirectory conftest edit and function-local import edit do NOT change
    // collection_import_closure key (conftest.py is hashed separately in collection_env_fp).
    let g_conftest_local = DependencyGraph::build(
        &base_tree(
            test_v1,
            helper_v1,
            init_v1,
            b"import pytest\nX = 999\n",
            b"LOCAL_VAL = 999\n",
        ),
        None,
        GraphConfig::default(),
    );
    let rec_conftest_local = g_conftest_local.compute_file_collection_key_for_path(
        "tests/sub/test_sample.py",
        &env_v1,
        ConfidenceTier::FullVerified,
    );
    assert_eq!(rec1.cache_key, rec_conftest_local.cache_key);

    // Editing test file invalidates key.
    let g_test = DependencyGraph::build(
        &base_tree(
            br#"
import pytest
from demo.helper import VALUE

@pytest.mark.real_ray
def test_one():
    from demo.local_only import LOCAL_VAL
    assert VALUE == LOCAL_VAL + 0
"#,
            helper_v1,
            init_v1,
            conftest_v1,
            local_v1,
        ),
        None,
        GraphConfig::default(),
    );
    assert_ne!(
        rec1.cache_key,
        g_test
            .compute_file_collection_key_for_path(
                "tests/sub/test_sample.py",
                &env_v1,
                ConfidenceTier::FullVerified
            )
            .cache_key
    );

    // Editing imported helper invalidates key.
    let g_helper = DependencyGraph::build(
        &base_tree(test_v1, b"VALUE = 2\n", init_v1, conftest_v1, local_v1),
        None,
        GraphConfig::default(),
    );
    assert_ne!(
        rec1.cache_key,
        g_helper
            .compute_file_collection_key_for_path(
                "tests/sub/test_sample.py",
                &env_v1,
                ConfidenceTier::FullVerified
            )
            .cache_key
    );

    // Editing ancestor `__init__.py` invalidates key.
    let g_init = DependencyGraph::build(
        &base_tree(
            test_v1,
            helper_v1,
            b"PKG = 'demo2'\n",
            conftest_v1,
            local_v1,
        ),
        None,
        GraphConfig::default(),
    );
    assert_ne!(
        rec1.cache_key,
        g_init
            .compute_file_collection_key_for_path(
                "tests/sub/test_sample.py",
                &env_v1,
                ConfidenceTier::FullVerified
            )
            .cache_key
    );

    // Changing allowlisted env var or confidence tier invalidates key.
    let mut env_v2 = BTreeMap::new();
    env_v2.insert("DJANGO_SETTINGS_MODULE".to_owned(), "settings.b".to_owned());
    assert_ne!(
        rec1.cache_key,
        g1.compute_file_collection_key_for_path(
            "tests/sub/test_sample.py",
            &env_v2,
            ConfidenceTier::FullVerified
        )
        .cache_key
    );
    assert_ne!(
        rec1.cache_key,
        g1.compute_file_collection_key_for_path(
            "tests/sub/test_sample.py",
            &env_v1,
            ConfidenceTier::StrictImpacted
        )
        .cache_key
    );
}

#[test]
fn trusted_external_module_shadow_fails_closed() {
    // Case 1: repo-root `typing_extensions.py` shadows `typing_extensions.NewType` used in helper.
    let mut tree1 = InMemoryTree::default();
    tree1.insert(
        "pyproject.toml",
        b"[project]\nname = \"shadow-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree1.insert(
        "typing_extensions.py",
        b"def NewType(name, tp):\n    return name\n".to_vec(),
    );
    tree1.insert("src/pkg/__init__.py", b"".to_vec());
    tree1.insert(
        "src/pkg/helper.py",
        b"from typing_extensions import NewType\nAlias = NewType('Alias', 'int')\n".to_vec(),
    );
    tree1.insert(
        "tests/test_shadow.py",
        b"from pkg.helper import Alias\ndef test_ok():\n    assert Alias\n".to_vec(),
    );
    let g1 = DependencyGraph::build(&tree1, None, GraphConfig::default());
    assert!(
        !g1.has_pure_static_import_closure("tests/test_shadow.py"),
        "repo-root typing_extensions.py shadow must fail closed"
    );

    // Case 2: sibling `tests/re.py` in non-package `tests/` shadows `re.compile` in imported helper.
    let mut tree2 = InMemoryTree::default();
    tree2.insert(
        "pyproject.toml",
        b"[project]\nname = \"shadow-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree2.insert(
        "tests/re.py",
        b"def compile(pat):\n    return pat\n".to_vec(),
    );
    tree2.insert("src/pkg/__init__.py", b"".to_vec());
    tree2.insert(
        "src/pkg/re_helper.py",
        b"import re\nPAT = re.compile(r'abc')\n".to_vec(),
    );
    tree2.insert(
        "tests/test_re_shadow.py",
        b"from pkg.re_helper import PAT\ndef test_ok():\n    assert PAT\n".to_vec(),
    );
    let g2 = DependencyGraph::build(&tree2, None, GraphConfig::default());
    assert!(
        !g2.has_pure_static_import_closure("tests/test_re_shadow.py"),
        "non-package tests/re.py shadow must fail closed"
    );

    // Case 3: non-package sibling `tests/helper.py` imported as `import helper` via pytest's
    // default `--import-mode=prepend` must fail closed rather than being treated as external.
    let mut tree3 = InMemoryTree::default();
    tree3.insert(
        "pyproject.toml",
        b"[project]\nname = \"prepend-demo\"\n[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n"
            .to_vec(),
    );
    tree3.insert(
        "tests/helper.py",
        b"import os\nSIDE_EFFECT = os.getenv('X')\n".to_vec(),
    );
    tree3.insert(
        "tests/test_sibling_prepend.py",
        b"import helper\ndef test_ok():\n    assert helper\n".to_vec(),
    );
    let g3 = DependencyGraph::build(&tree3, None, GraphConfig::default());
    assert!(
        !g3.has_pure_static_import_closure("tests/test_sibling_prepend.py"),
        "non-package sibling import via pytest prepend mode must fail closed"
    );
}
