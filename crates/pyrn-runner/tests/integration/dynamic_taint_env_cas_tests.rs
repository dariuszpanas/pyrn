//! End-to-end runtime & CAS regression tests for issue #154:
//! 1. Import-time taints (`dynamic:external_file_read`, `dynamic:subprocess.Popen`) in imported
//!    non-test repository modules persist across subsequent `WorkUnit`s on persistent workers.
//! 2. Bulk/iterated `os.environ` reads (`for k in os.environ`, `os.environ.copy()`) emit
//!    `dynamic:environ_iter` taint and block stale CAS hits, POSIX `os.environb` / `os.getenvb`
//!    keys are tracked in `env_vars_read`, and `unittest.mock.patch.dict(os.environ, ...)` stays
//!    cacheable without polluting `env_vars_read`.
//! 3. Standalone `pytest_pyrn_trace.py` captures collection/import-time `open`, `os.environ`, and
//!    `os.environ` iteration taints.
//! 4. `--trace-granularity symbol` (`--trace-symbols`) with `--cache` prunes uncalled functions
//!    while invalidating CAS when a `SymbolKind::Constant` changes on a `DynamicTracePy` target.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_core::{DynamicTraceIndex, TestOutcome};
use pyrn_runner::{
    ConfidenceTier, ENV_REMOVE_SENTINEL, RunConfig, SlotRole, UnifiedRunOptions,
    execute_unified_run, execute_unified_run_with_env,
};

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON")
        && !python.is_empty()
    {
        assert!(
            Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .expect("configured PYRN_TEST_PYTHON")
                .success()
        );
        return Some(python);
    }
    ["python", "python3"]
        .into_iter()
        .find(|python| {
            Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn write_text(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, text).expect("write file");
}

fn clean_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env
}

#[tokio::test]
async fn import_time_external_read_and_popen_taints_persist_across_worker_units_and_block_stale_cas()
 {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let ext_dir = tmp.path().join("external_state");
    fs::create_dir_all(&ext_dir).expect("ext_dir");

    let ext_conf = ext_dir.join("feature.conf");
    write_text(&ext_conf, "allow\n");
    let ext_conf_posix = ext_conf.to_string_lossy().replace('\\', "/");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("src/__init__.py"), "");
    // `src/ext_cfg.py` reads an external file at import time AND spawns a subprocess via `getattr`
    // (so static AST `call:subprocess.Popen` does not mask the dynamic collection taint check!).
    write_text(
        &repo.join("src/ext_cfg.py"),
        &format!(
            "import pathlib, subprocess, sys\nMODE = pathlib.Path({ext_conf_posix:?}).read_text(encoding='utf-8').strip()\n_p = getattr(subprocess, 'Popen')([sys.executable, '-c', 'pass'])\n_p.wait()\n"
        ),
    );

    // Put the two test files in separate `scope="package"` fixture subtrees so the scheduler
    // emits two distinct sequential `WorkUnit`s on our single persistent worker (`workers = Some(1)`).
    // Unit 1 imports `src.ext_cfg`; Unit 2 finds `src.ext_cfg` already cached in `sys.modules`!
    write_text(&repo.join("tests/pkg_a/__init__.py"), "");
    write_text(
        &repo.join("tests/pkg_a/conftest.py"),
        "import pytest\n@pytest.fixture(scope='package')\ndef pkg_a_fx():\n    return 1\n",
    );
    write_text(
        &repo.join("tests/pkg_a/test_01.py"),
        "import src.ext_cfg\ndef test_unit_one(pkg_a_fx):\n    assert pkg_a_fx == 1 and src.ext_cfg.MODE == 'allow'\n",
    );

    write_text(&repo.join("tests/pkg_b/__init__.py"), "");
    write_text(
        &repo.join("tests/pkg_b/conftest.py"),
        "import pytest\n@pytest.fixture(scope='package')\ndef pkg_b_fx():\n    return 2\n",
    );
    write_text(
        &repo.join("tests/pkg_b/test_02.py"),
        "import src.ext_cfg\ndef test_unit_two(pkg_b_fx):\n    assert pkg_b_fx == 2 and src.ext_cfg.MODE == 'allow'\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: both units pass, and BOTH Unit 1 and Unit 2 must carry import-time taints (0 seeded).
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.report.passed, 2);
    assert_eq!(
        out1.cache_seeded, 0,
        "neither Unit 1 nor Unit 2 may be seeded into CAS when shared module has import-time taints"
    );
    for nid in [
        "tests/pkg_a/test_01.py::test_unit_one",
        "tests/pkg_b/test_02.py::test_unit_two",
    ] {
        let tr = out1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == nid)
            .unwrap_or_else(|| panic!("missing trace for {nid}"));
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            "expected dynamic:external_file_read on {nid}, got {:?}",
            tr.taint_reasons
        );
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:subprocess.Popen"),
            "expected dynamic:subprocess.Popen on {nid}, got {:?}",
            tr.taint_reasons
        );
    }

    // Mutate external file outside repo -> Run 2 MUST re-execute BOTH units and fail!
    write_text(&ext_conf, "deny\n");
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run 2");
    assert_eq!(out2.report.exit_code, 1);
    assert_eq!(
        out2.report.failed, 2,
        "both Unit 1 and Unit 2 must re-run and fail when external file changes: {:?}",
        out2.report.results
    );
}

#[tokio::test]
async fn environ_iter_copy_and_environb_block_stale_cas_while_mock_patch_dict_stays_cacheable() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(
        &repo.join("tests/test_iter.py"),
        "import os\ndef test_scan_prefix():\n    hits = [k for k in os.environ if k.startswith('PYRN_ITER_GUARD_')]\n    assert hits == []\n",
    );
    write_text(
        &repo.join("tests/test_copy.py"),
        "import os\ndef test_snapshot_copy():\n    snap = os.environ.copy()\n    assert 'PYRN_COPY_GUARD_X' not in snap\n",
    );
    write_text(
        &repo.join("tests/test_patch_dict.py"),
        "import os\nfrom unittest import mock\ndef test_hermetic_patch_dict():\n    with mock.patch.dict(os.environ, {'PYRN_HERMETIC_KEY': 'ok'}, clear=True):\n        assert os.environ['PYRN_HERMETIC_KEY'] == 'ok'\n",
    );
    #[cfg(unix)]
    write_text(
        &repo.join("tests/test_environb.py"),
        "import os\ndef test_bytes_env():\n    assert os.environb.get(b'PYRN_BYTES_ENV_TEST', b'v1') == b'v1'\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            fast_path: true,
            extra_pytest_args: vec![
                "-p".to_owned(),
                "no:threadexception".to_owned(),
                "-p".to_owned(),
                "no:unraisableexception".to_owned(),
            ],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let mut env1 = clean_env();
    env1.insert(
        "PYRN_ITER_GUARD_1".to_owned(),
        ENV_REMOVE_SENTINEL.to_owned(),
    );
    env1.insert(
        "PYRN_COPY_GUARD_X".to_owned(),
        ENV_REMOVE_SENTINEL.to_owned(),
    );
    #[cfg(unix)]
    env1.insert("PYRN_BYTES_ENV_TEST".to_owned(), "v1".to_owned());

    let out1 = execute_unified_run_with_env(&make_opts(), Some(&env1))
        .await
        .expect("run 1");
    assert_eq!(out1.report.exit_code, 0);

    let iter_tr = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_iter.py::test_scan_prefix")
        .expect("iter trace");
    assert!(
        iter_tr
            .taint_reasons
            .contains(&"dynamic:environ_iter".to_owned()),
        "expected dynamic:environ_iter on test_iter: {:?}",
        iter_tr.taint_reasons
    );

    let copy_tr = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_copy.py::test_snapshot_copy")
        .expect("copy trace");
    assert!(
        copy_tr
            .taint_reasons
            .contains(&"dynamic:environ_iter".to_owned()),
        "expected dynamic:environ_iter on test_copy: {:?}",
        copy_tr.taint_reasons
    );

    let patch_res1 = out1
        .report
        .results
        .iter()
        .find(|r| r.nodeid == "tests/test_patch_dict.py::test_hermetic_patch_dict")
        .expect("patch_dict run 1 result");
    assert!(
        patch_res1.fast_path,
        "test_hermetic_patch_dict must exercise direct fast_path"
    );
    let patch_tr = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_patch_dict.py::test_hermetic_patch_dict")
        .expect("patch_dict trace");
    assert!(
        patch_tr.taint_reasons.is_empty(),
        "mock.patch.dict(os.environ, ..., clear=True) must NOT self-taint: {:?}",
        patch_tr.taint_reasons
    );
    assert!(
        patch_tr
            .env_vars_read
            .iter()
            .any(|k| k.eq_ignore_ascii_case("PYRN_HERMETIC_KEY")),
        "fast_path os.environ lookup must still record PYRN_HERMETIC_KEY: {:?}",
        patch_tr.env_vars_read
    );

    // Run 2: introduce `PYRN_ITER_GUARD_1=1` and `PYRN_COPY_GUARD_X=1` (and on Unix change `PYRN_BYTES_ENV_TEST=v2`).
    // `test_patch_dict` MUST hit CAS (`Cached`), while `test_iter`, `test_copy` (and `test_environb`) MUST re-run and fail!
    let mut env2 = clean_env();
    env2.insert("PYRN_ITER_GUARD_1".to_owned(), "1".to_owned());
    env2.insert("PYRN_COPY_GUARD_X".to_owned(), "1".to_owned());
    #[cfg(unix)]
    env2.insert("PYRN_BYTES_ENV_TEST".to_owned(), "v2".to_owned());

    let out2 = execute_unified_run_with_env(&make_opts(), Some(&env2))
        .await
        .expect("run 2");
    assert_eq!(out2.report.exit_code, 1);
    let patch_res = out2
        .report
        .results
        .iter()
        .find(|r| r.nodeid == "tests/test_patch_dict.py::test_hermetic_patch_dict")
        .expect("patch_dict result");
    assert_eq!(patch_res.outcome, TestOutcome::Cached);

    #[cfg(unix)]
    assert_eq!(out2.report.failed, 3);
    #[cfg(not(unix))]
    assert_eq!(out2.report.failed, 2);
}

#[test]
fn standalone_pytest_pyrn_trace_plugin_captures_collection_imports_and_environ_iter() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let trace_out = tmp.path().join("standalone_trace.json");

    write_text(&repo.join("assets/boot.txt"), "ready\n");
    write_text(&repo.join("src/__init__.py"), "");
    write_text(
        &repo.join("src/boot_mod.py"),
        "import os, pathlib\nBOOT_DATA = (pathlib.Path(__file__).resolve().parents[1] / 'assets' / 'boot.txt').read_text(encoding='utf-8').strip()\nBOOT_FLAG = os.environ.get('PYRN_STANDALONE_BOOT_FLAG', 'default')\n",
    );
    write_text(
        &repo.join("src/iter_mod.py"),
        "import os\nALL_KEYS = [k for k in os.environ if k.startswith('PYRN_STANDALONE_')]\n",
    );
    write_text(
        &repo.join("tests/test_boot.py"),
        "import src.boot_mod\ndef test_boot_values():\n    assert src.boot_mod.BOOT_DATA == 'ready'\n",
    );
    write_text(
        &repo.join("tests/test_iter_col.py"),
        "import src.iter_mod\ndef test_iter_loaded():\n    assert isinstance(src.iter_mod.ALL_KEYS, list)\n",
    );

    let plugin_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let pypath = std::env::join_paths([plugin_dir.as_path(), repo.as_path()]).expect("join_paths");

    let status = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", pypath)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            &trace_out.to_string_lossy(),
        ])
        .status()
        .expect("run standalone pytest_pyrn_trace");
    assert!(status.success(), "standalone pytest_pyrn_trace failed");

    let idx = DynamicTraceIndex::load_json(&trace_out).expect("load standalone trace json");
    let boot_agg = idx
        .by_base_nodeid
        .get("tests/test_boot.py::test_boot_values")
        .expect("boot trace entry");
    assert!(
        boot_agg.read_assets.contains("assets/boot.txt"),
        "expected collection-time assets/boot.txt read in standalone trace: {:?}",
        boot_agg.read_assets
    );
    assert!(
        boot_agg
            .env_vars_read
            .iter()
            .any(|k| k.eq_ignore_ascii_case("PYRN_STANDALONE_BOOT_FLAG")),
        "expected collection-time PYRN_STANDALONE_BOOT_FLAG in standalone trace: {:?}",
        boot_agg.env_vars_read
    );

    let iter_agg = idx
        .by_base_nodeid
        .get("tests/test_iter_col.py::test_iter_loaded")
        .expect("iter trace entry");
    assert!(
        iter_agg.taint_reasons.contains("dynamic:environ_iter"),
        "expected collection-time dynamic:environ_iter taint in standalone trace: {:?}",
        iter_agg.taint_reasons
    );
}

#[tokio::test]
async fn symbol_trace_granularity_prunes_unused_functions_while_invalidating_constants_in_cas() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("plugins/__init__.py"), "");
    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 5\n\ndef compute_base(x):\n    return x * 2\n\ndef unused_helper():\n    return 0\n",
    );
    // Load `plugins.rates` dynamically at module import time in `plugins/loader.py` so no static
    // import edge links `plugins/rates.py`, and only PEP 669 `DynamicTracePy` (`compute_base`)
    // connects `tests/test_rates.py` -> `plugins/rates.py`!
    write_text(
        &repo.join("plugins/loader.py"),
        "import importlib\nMOD = importlib.import_module('plugins.' + 'rates')\n",
    );
    write_text(
        &repo.join("tests/test_rates.py"),
        "from plugins import loader\ndef test_total_rate():\n    assert loader.MOD.compute_base(5) + loader.MOD.FLAT_FEE == 15\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            trace_symbols: true,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: executes and seeds CAS with symbol-level `DynamicTracePy` closure.
    let out1 = execute_unified_run(&make_opts()).await.expect("run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert!(out1.cache_seeded >= 1);

    // Run 2: edit uncalled `unused_helper()` -> CAS key stays valid (`TestOutcome::Cached`)!
    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 5\n\ndef compute_base(x):\n    return x * 2\n\ndef unused_helper():\n    return 9999\n",
    );
    let out2 = execute_unified_run(&make_opts()).await.expect("run 2");
    assert_eq!(out2.report.exit_code, 0);
    assert_eq!(
        out2.report.results[0].outcome,
        TestOutcome::Cached,
        "editing uncalled function under --trace-symbols must still hit CAS"
    );

    // Run 3: edit `FLAT_FEE = 99` (`SymbolKind::Constant`, never seen by PEP 669 `PY_START`) ->
    // CAS MUST invalidate, re-run `test_total_rate`, and fail!
    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 99\n\ndef compute_base(x):\n    return x * 2\n\ndef unused_helper():\n    return 9999\n",
    );
    let out3 = execute_unified_run(&make_opts()).await.expect("run 3");
    assert_eq!(
        out3.report.exit_code, 1,
        "editing SymbolKind::Constant on DynamicTracePy target must invalidate CAS and catch failure"
    );
}

#[tokio::test]
async fn verified_pep669_audit_cold_run_seeds_immediately_and_hits_on_run2() {
    let Some(python) = test_python() else {
        return;
    };
    // `sys.monitoring` (PEP 669) requires Python 3.12+; older interpreters emit
    // `dynamic:sys_monitoring_unavailable` and stay fail-closed tainted.
    let has_monitoring = Command::new(&python)
        .args([
            "-c",
            "import sys; raise SystemExit(0 if hasattr(sys, 'monitoring') else 1)",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !has_monitoring {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("pkg/__init__.py"), "");
    write_text(
        &repo.join("pkg/helper.py"),
        "import subprocess, sys\n\
         SAFE = 7\n\
         HIDDEN = 1\n\
         def dyn_read(obj, key):\n    return getattr(obj, key)\n\
         def lazy_git():\n    return subprocess.check_output([sys.executable, '-c', 'print(1)']).strip()\n",
    );
    write_text(
        &repo.join("pkg/sys_mod.py"),
        "import os\ndef run_sys(cmd):\n    return os.system(cmd)\n",
    );
    write_text(
        &repo.join("tests/test_audited.py"),
        "import subprocess\n\
         from unittest.mock import patch\n\
         import pkg.helper as h\n\
         def test_uncalled_subproc_and_dyn_getattr():\n    assert h.dyn_read(h, 'SAFE') == 7\n\
         def test_direct_mocked_subproc():\n    with patch.object(subprocess, 'check_output', return_value=b'mock'):\n        assert subprocess.check_output(['git', 'status']) == b'mock'\n\
         def test_real_subproc_stays_tainted():\n    assert h.lazy_git() == b'1'\n",
    );
    write_text(
        &repo.join("tests/test_unaudited.py"),
        "from unittest.mock import patch\n\
         import os\n\
         import pkg.sys_mod as sm\n\
         def test_os_system_stays_tainted():\n    with patch.object(os, 'system', return_value=0):\n        assert sm.run_sys('echo hi') == 0\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1 (cold `cache1`): verifies trace-driven graph rebuild happens BEFORE seeding so
    // `test_uncalled_subproc_and_dyn_getattr` and `test_direct_mocked_subproc` seed immediately
    // without requiring a 3-run warmup, while `test_real_subproc_stays_tainted` (PEP 578
    // `dynamic:subprocess.Popen`) and `test_os_system_stays_tainted` (unaudited `call:os.system`)
    // remain uncached.
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("cold run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(
        out1.cache_seeded, 2,
        "expected exactly 2 seeded tests on cold run 1, got {}",
        out1.cache_seeded
    );

    // Run 2 (warm `cache2`): immediate CAS hit on the 2 verified-clean tests; real subprocess and
    // unaudited `os.system` must still execute fresh.
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("warm run 2");
    assert_eq!(out2.report.exit_code, 0);
    let outcome_of = |res: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        res.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    assert_eq!(
        outcome_of(&out2, "::test_uncalled_subproc_and_dyn_getattr"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome_of(&out2, "::test_direct_mocked_subproc"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome_of(&out2, "::test_real_subproc_stays_tainted"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome_of(&out2, "::test_os_system_stays_tainted"),
        TestOutcome::Passed
    );

    // Run 3: edit unimported `HIDDEN` constant in `pkg/helper.py` — because `pkg/helper.py` has
    // `unresolved_namespace`, `key.rs` retains whole-module AST hashing (`SymbolFilter::All`) and
    // MUST invalidate `test_uncalled_subproc_and_dyn_getattr`!
    write_text(
        &repo.join("pkg/helper.py"),
        "import subprocess, sys\n\
         SAFE = 7\n\
         HIDDEN = 99\n\
         def dyn_read(obj, key):\n    return getattr(obj, key)\n\
         def lazy_git():\n    return subprocess.check_output([sys.executable, '-c', 'print(1)']).strip()\n",
    );
    let out3 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run 3 after HIDDEN edit");
    assert_eq!(out3.report.exit_code, 0);
    assert_eq!(
        outcome_of(&out3, "::test_uncalled_subproc_and_dyn_getattr"),
        TestOutcome::Passed,
        "unresolved_namespace must retain whole-module AST hashing after trace clearing"
    );

    // Run 4: inject an unrelated untouched test with `dynamic:daemon_untraced_imports` into the
    // persisted trace file (still under a verified `monitoring_backend` header), run only
    // `tests/test_unaudited.py`, and verify `monitoring_backend` is NOT wiped to `""` so
    // `test_uncalled_subproc_and_dyn_getattr` still hits CAS on Run 5 while the gap-tainted test
    // remains unverified via its persisted `taint_reasons`!
    let mut trace_files = Vec::new();
    for entry in walkdir::WalkDir::new(&cache).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_file()
            && name.starts_with("dynamic_traces")
            && name.ends_with(".json")
        {
            trace_files.push(entry.into_path());
        }
    }
    assert!(
        !trace_files.is_empty(),
        "expected persisted dynamic_traces json"
    );
    for tf_path in &trace_files {
        let mut parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
            &fs::read_to_string(tf_path).expect("read trace"),
        )
        .expect("parse trace")
        .into_expanded();
        parsed.tests.push(pyrn_core::DynamicTestTrace {
            nodeid: "tests/test_other_gap.py::test_gap".to_owned(),
            file_path: "tests/test_other_gap.py".to_owned(),
            outcome: "passed".to_owned(),
            taint_reasons: vec!["dynamic:daemon_untraced_imports".to_owned()],
            ..pyrn_core::DynamicTestTrace::default()
        });
        fs::write(tf_path, serde_json::to_vec(&parsed).expect("ser trace")).expect("write trace");
    }
    let mut partial_opts = make_opts();
    partial_opts.run.targets = vec!["tests/test_unaudited.py".to_owned()];
    let out4 = execute_unified_run_with_env(&partial_opts, Some(&clean_env()))
        .await
        .expect("partial run 4");
    assert_eq!(out4.report.exit_code, 0);

    let out5 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("full run 5 after gap-tainted merge");
    assert_eq!(out5.report.exit_code, 0);
    assert_eq!(
        outcome_of(&out5, "::test_uncalled_subproc_and_dyn_getattr"),
        TestOutcome::Cached,
        "single per-record gap taint must not poison monitoring_backend for sibling cached tests"
    );
}

#[tokio::test]
async fn computed_getattr_os_system_and_spawn_emit_audit_taints_and_stay_uncached() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("pkg/__init__.py"), "");
    // Completely opaque dispatcher where static AST sees neither `os` nor `"system"`:
    // runtime PEP 578 auditing (`os.system`, `os.spawn`) must still taint the test!
    write_text(
        &repo.join("pkg/dispatch.py"),
        "def invoke(target, name, *args):\n    return getattr(target, name)(*args)\n",
    );
    // Split into separate files so `test_opaque_helper_os_system` has zero static `call:reflect.os`
    // taint (proving the runtime PEP 578 `os.system` audit hook alone blocks CAS seeding/reuse)
    // and `test_benign_computed_getattr_caches` shares `pkg.dispatch.invoke` cleanly.
    write_text(
        &repo.join("tests/test_reflected_os_system.py"),
        concat!(
            "import os\n",
            "def test_computed_getattr_os_system():\n",
            "    method = 'sys' + 'tem'\n",
            "    rc = getattr(os, method)('exit 0')\n",
            "    assert rc == 0\n",
        ),
    );
    write_text(
        &repo.join("tests/test_opaque_os_system.py"),
        concat!(
            "import os\n",
            "from pkg.dispatch import invoke\n",
            "def test_opaque_helper_os_system():\n",
            "    rc = invoke(os, 'sys' + 'tem', 'exit 0')\n",
            "    assert rc == 0\n",
        ),
    );
    write_text(
        &repo.join("tests/test_reflected_os_spawn.py"),
        concat!(
            "import os, sys\n",
            "def test_computed_getattr_os_spawnv():\n",
            "    method = 'spawn' + 'v'\n",
            "    rc = getattr(os, method)(os.P_WAIT, sys.executable, [sys.executable, '-c', 'pass'])\n",
            "    assert rc == 0\n",
        ),
    );
    write_text(
        &repo.join("tests/test_opaque_socket_dns.py"),
        concat!(
            "import socket\n",
            "from pkg.dispatch import invoke\n",
            "def test_opaque_socket_getaddrinfo():\n",
            "    try:\n",
            "        invoke(socket, 'getaddr' + 'info', 'localhost', 80)\n",
            "    except OSError:\n",
            "        pass\n",
        ),
    );
    write_text(
        &repo.join("tests/test_user_socket_bind.py"),
        concat!(
            "import socket\n",
            "def test_user_socket_bind():\n",
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    try:\n",
            "        s.bind(('127.0.0.1', 0))\n",
            "    finally:\n",
            "        s.close()\n",
        ),
    );
    write_text(
        &repo.join("tests/test_ctypes_dlopen.py"),
        concat!(
            "import ctypes\n",
            "def test_ctypes_dlopen_tainted():\n",
            "    try:\n",
            "        ctypes.CDLL('__nonexistent_pyrn_probe_lib__')\n",
            "    except OSError:\n",
            "        pass\n",
        ),
    );
    write_text(
        &repo.join("tests/test_benign_ctypes_import.py"),
        concat!(
            "def test_benign_ctypes_import_caches():\n",
            "    import ctypes\n",
            "    assert ctypes.c_int(7).value == 7\n",
        ),
    );
    write_text(
        &repo.join("tests/test_benign_getattr.py"),
        concat!(
            "from pkg.dispatch import invoke\n",
            "class _Box:\n",
            "    def get_value(self):\n",
            "        return 42\n",
            "def test_benign_computed_getattr_caches():\n",
            "    assert invoke(_Box(), 'get_' + 'value') == 42\n",
        ),
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("cold run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.report.passed, 8);
    assert_eq!(
        out1.cache_seeded, 2,
        "only the benign computed getattr and plain ctypes import tests should be seeded into CAS, got {}",
        out1.cache_seeded
    );

    let trace_of = |suffix: &str| {
        out1.report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing trace for {suffix}"))
    };
    for (suffix, expected_taint) in [
        ("::test_computed_getattr_os_system", "dynamic:os.system"),
        ("::test_opaque_helper_os_system", "dynamic:os.system"),
        (
            "::test_opaque_socket_getaddrinfo",
            "dynamic:socket.getaddrinfo",
        ),
        ("::test_user_socket_bind", "dynamic:socket.bind"),
        ("::test_ctypes_dlopen_tainted", "dynamic:ctypes.dlopen"),
    ] {
        let tr = trace_of(suffix);
        assert!(
            tr.taint_reasons.iter().any(|r| r == expected_taint),
            "expected {expected_taint} on {suffix}, got {:?}",
            tr.taint_reasons
        );
    }
    // Windows `os.spawnv` emits `os.spawn`; POSIX implements `os.spawnv` via `fork()` + `execv()`,
    // emitting `os.fork` in the parent process.
    let spawn_tr = trace_of("::test_computed_getattr_os_spawnv");
    #[cfg(windows)]
    assert!(
        spawn_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:os.spawn"),
        "expected dynamic:os.spawn on Windows, got {:?}",
        spawn_tr.taint_reasons
    );
    #[cfg(not(windows))]
    assert!(
        spawn_tr.taint_reasons.iter().any(|r| matches!(
            r.as_str(),
            "dynamic:os.fork" | "dynamic:os.spawn" | "dynamic:os.exec" | "dynamic:os.posix_spawn"
        )),
        "expected process spawn/fork audit taint on POSIX, got {:?}",
        spawn_tr.taint_reasons
    );

    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("warm run 2");
    assert_eq!(out2.report.exit_code, 0);
    let outcome_of = |suffix: &str| {
        out2.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    for uncached in [
        "::test_computed_getattr_os_system",
        "::test_opaque_helper_os_system",
        "::test_computed_getattr_os_spawnv",
        "::test_opaque_socket_getaddrinfo",
        "::test_user_socket_bind",
        "::test_ctypes_dlopen_tainted",
    ] {
        assert_eq!(
            outcome_of(uncached),
            TestOutcome::Passed,
            "{uncached} must remain uncached on warm run 2"
        );
    }
    assert_eq!(
        outcome_of("::test_benign_computed_getattr_caches"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome_of("::test_benign_ctypes_import_caches"),
        TestOutcome::Cached
    );

    // Also verify standalone `pytest_pyrn_trace.py` records `dynamic:socket.getaddrinfo` for the
    // opaque parameter-receiver helper `invoke(socket, 'getaddrinfo', 'localhost', 80)` and keeps
    // the benign computed-getattr test clean.
    let trace_out = tmp.path().join("standalone_trace.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let st = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            trace_out.to_str().expect("utf8 trace path"),
            "tests/test_opaque_socket_dns.py",
            "tests/test_benign_getattr.py",
        ])
        .status()
        .expect("run standalone pytest_pyrn_trace");
    assert!(st.success(), "standalone tracer pytest run failed");
    let parsed_trace = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&trace_out).expect("read standalone trace"),
    )
    .expect("parse standalone trace")
    .into_expanded();
    let dns_tr = parsed_trace
        .tests
        .iter()
        .find(|t| t.nodeid.ends_with("::test_opaque_socket_getaddrinfo"))
        .expect("standalone dns trace");
    assert!(
        dns_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:socket.getaddrinfo"),
        "standalone tracer must record dynamic:socket.getaddrinfo, got {:?}",
        dns_tr.taint_reasons
    );
    let benign_tr = parsed_trace
        .tests
        .iter()
        .find(|t| t.nodeid.ends_with("::test_benign_computed_getattr_caches"))
        .expect("standalone benign trace");
    assert!(
        benign_tr.taint_reasons.is_empty(),
        "standalone tracer must keep benign getattr untainted, got {:?}",
        benign_tr.taint_reasons
    );
}

#[tokio::test]
async fn reflected_os_stat_on_parameter_receiver_never_serves_stale_cas_on_asset_edit() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&repo.join("VERSION"), "12");
    write_text(
        &repo.join("tests/test_stat_literal.py"),
        concat!(
            "import os\n",
            "def size(fs):\n",
            "    return getattr(fs, 'stat')('VERSION').st_size\n",
            "def test_stat_literal_tracks_version():\n",
            "    assert size(os) == 2\n",
        ),
    );
    write_text(
        &repo.join("tests/test_stat_dynamic.py"),
        concat!(
            "import os\n",
            "def size_dyn(fs, path):\n",
            "    return getattr(fs, 'stat')(path).st_size\n",
            "def test_stat_dynamic_stays_uncached():\n",
            "    assert size_dyn(os, 'VERSION') == 2\n",
        ),
    );
    write_text(
        &repo.join("tests/test_stat_escaped.py"),
        concat!(
            "import os\n",
            "def size_esc(fs):\n",
            "    fn = getattr(fs, 'stat')\n",
            "    return fn('VERSION').st_size\n",
            "def test_stat_escaped_stays_uncached():\n",
            "    assert size_esc(os) == 2\n",
        ),
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: all 3 pass when VERSION is 2 bytes; only the literal-path test is safe to seed.
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.cache_seeded, 1);

    // Run 2 (unchanged VERSION): literal-path hits CAS; dynamic & escaped re-run (uncached).
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run2");
    assert_eq!(out2.report.exit_code, 0);
    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    assert_eq!(
        outcome(&out2, "::test_stat_literal_tracks_version"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome(&out2, "::test_stat_dynamic_stays_uncached"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&out2, "::test_stat_escaped_stays_uncached"),
        TestOutcome::Passed
    );

    // Run 3 (VERSION changes from 2 bytes to 5 bytes): ALL 3 must re-run and fail (no stale hit!).
    write_text(&repo.join("VERSION"), "12345");
    let out3 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run3");
    assert_ne!(out3.report.exit_code, 0);
    assert_eq!(
        outcome(&out3, "::test_stat_literal_tracks_version"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&out3, "::test_stat_dynamic_stays_uncached"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&out3, "::test_stat_escaped_stays_uncached"),
        TestOutcome::Failed
    );
}
