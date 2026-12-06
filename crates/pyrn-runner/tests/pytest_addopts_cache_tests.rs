//! Regression tests for `PYTEST_ADDOPTS` isolation across CAS (`pyrn.runtime-env.v2`),
//! `collection_empty_cache`, config/pythonpath overrides, and warm `--daemon` runs (`#146`).

use pyrn_runner::{
    ConfidenceTier, DaemonResponse, DaemonServeConfig, ENV_REMOVE_SENTINEL, ExecVerdict, RunConfig,
    SlotRole, UnifiedRunOptions, daemon_status, daemon_stop, execute_unified_run,
    execute_unified_run_with_env, serve_daemon,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON")
        && !python.is_empty()
    {
        assert!(
            std::process::Command::new(&python)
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
            std::process::Command::new(python)
                .args(["-c", "import pytest"])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        })
        .map(str::to_owned)
}

fn build_opts(repo: &Path, cache: &Path, python: &str, daemon: bool) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.to_owned(),
            python_exe: python.to_owned(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.to_owned()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    }
}

fn env_with_addopts(addopts: Option<&str>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    match addopts {
        Some(v) => {
            env.insert("PYTEST_ADDOPTS".to_owned(), v.to_owned());
        }
        None => {
            env.insert("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
        }
    }
    env
}

async fn start_daemon(repo: &Path, cache: &Path, python: &str) -> tokio::task::JoinHandle<()> {
    let cfg = DaemonServeConfig {
        project_root: repo.to_owned(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.to_owned()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.expect("serve daemon");
    });
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(repo, python, SlotRole::Verify, Some(cache)).await
            && workers_total > 0
        {
            return handle;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("daemon did not become ready");
}

async fn stop_daemon(repo: &Path, cache: &Path, python: &str, handle: tokio::task::JoinHandle<()>) {
    daemon_stop(repo, python, SlotRole::Verify, Some(cache))
        .await
        .expect("stop daemon");
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .expect("daemon stopped")
        .unwrap();
}

#[tokio::test]
async fn filtered_pytest_addopts_never_poisons_unfiltered_cas_or_empty_collection_cache() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\nmarkers =\n    nonexistent: never applied\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_param.py"),
        "import pytest\n\n@pytest.mark.parametrize('x', [0, 1])\ndef test_param(x):\n    assert x == 1\n",
    )
    .unwrap();

    let opts = build_opts(&repo, &cache, &python, false);

    // 1. Filtered `PYTEST_ADDOPTS="-k [1]"` passes and seeds ONLY the `-k [1]` CAS namespace.
    let k_seed = execute_unified_run_with_env(&opts, Some(&env_with_addopts(Some("-k [1]"))))
        .await
        .unwrap();
    assert_eq!(
        (
            k_seed.report.exit_code,
            k_seed.report.passed,
            k_seed.report.failed,
            k_seed.cache_seeded
        ),
        (0, 1, 0, 1),
        "{k_seed:?}"
    );
    let k_hit = execute_unified_run_with_env(&opts, Some(&env_with_addopts(Some("-k [1]"))))
        .await
        .unwrap();
    assert_eq!(
        (k_hit.report.exit_code, k_hit.report.tests_cached),
        (0, 1),
        "{k_hit:?}"
    );

    // 2. Filtered `PYTEST_ADDOPTS="--deselect ..."` also gets its own isolated CAS key.
    let deselect_env = env_with_addopts(Some("--deselect tests/test_param.py::test_param[0]"));
    let d_seed = execute_unified_run_with_env(&opts, Some(&deselect_env))
        .await
        .unwrap();
    assert_eq!(
        (
            d_seed.report.exit_code,
            d_seed.report.passed,
            d_seed.report.failed,
            d_seed.report.tests_cached
        ),
        (0, 1, 0, 0),
        "{d_seed:?}"
    );

    // 3. Filtered `PYTEST_ADDOPTS="-m nonexistent"` seeds `collection_empty_cache` ONLY for that env.
    let m_env = env_with_addopts(Some("-m nonexistent"));
    let m_seed = execute_unified_run_with_env(&opts, Some(&m_env))
        .await
        .unwrap();
    assert_eq!(
        (
            m_seed.report.exit_code,
            m_seed.report.total_collected,
            m_seed.report.deselected,
            m_seed.report.empty_collection_cached
        ),
        (0, 0, 2, 0),
        "{m_seed:?}"
    );
    let m_hit = execute_unified_run_with_env(&opts, Some(&m_env))
        .await
        .unwrap();
    assert_eq!(
        (
            m_hit.report.exit_code,
            m_hit.report.deselected,
            m_hit.report.empty_collection_cached
        ),
        (0, 2, 1),
        "{m_hit:?}"
    );

    // 4. Unfiltered run MUST NOT reuse any filtered CAS or empty-collection entry: `[0]` must fail!
    let unfiltered = execute_unified_run_with_env(&opts, Some(&env_with_addopts(None)))
        .await
        .unwrap();
    assert_eq!(
        (
            unfiltered.report.exit_code,
            unfiltered.report.passed,
            unfiltered.report.failed,
            unfiltered.report.tests_cached,
            unfiltered.report.empty_collection_cached,
            unfiltered.cache_seeded
        ),
        (1, 1, 1, 0, 0, 0),
        "{unfiltered:?}"
    );
    assert_eq!(unfiltered.report.verdict, ExecVerdict::Failed);
}

#[tokio::test]
async fn pytest_addopts_warnings_config_pythonpath_rootdir_and_benign_flags_behave_soundly() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("alt_lib")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("strict.ini"),
        "[pytest]\ntestpaths = tests\nfilterwarnings =\n    error\n",
    )
    .unwrap();
    // Hide `alt_lib` from static `InMemoryTree` via `.gitignore` so only `hash_explicit_pytest_configs`
    // content-hashing `-o pythonpath=alt_lib` catches mutations to `alt_lib/helper.py`.
    fs::write(repo.join(".gitignore"), "alt_lib/\n").unwrap();
    fs::write(repo.join("alt_lib/helper.py"), "VAL = 1\n").unwrap();
    fs::write(
        repo.join("tests/test_warn.py"),
        "import warnings\n\ndef test_warn():\n    warnings.warn('careful', UserWarning)\n",
    )
    .unwrap();

    let opts = build_opts(&repo, &cache, &python, false);

    // 1. Unfiltered run passes (warning allowed) and seeds CAS.
    let base = execute_unified_run_with_env(&opts, Some(&env_with_addopts(None)))
        .await
        .unwrap();
    assert_eq!(
        (base.report.exit_code, base.report.passed, base.cache_seeded),
        (0, 1, 1)
    );

    // 2. Benign stripped xdist / pytest-cov flags in `PYTEST_ADDOPTS` sanitize to `[]` and preserve CAS hit!
    let benign =
        execute_unified_run_with_env(&opts, Some(&env_with_addopts(Some("-n auto --cov=pkg"))))
            .await
            .unwrap();
    assert_eq!(
        (benign.report.exit_code, benign.report.tests_cached),
        (0, 1),
        "{benign:?}"
    );

    // 3. `PYTEST_ADDOPTS="-W error"` MUST miss CAS and fail on the warning!
    let w_err = execute_unified_run_with_env(&opts, Some(&env_with_addopts(Some("-W error"))))
        .await
        .unwrap();
    assert_eq!(
        (
            w_err.report.exit_code,
            w_err.report.failed,
            w_err.report.tests_cached
        ),
        (1, 1, 0),
        "{w_err:?}"
    );

    // 4. `PYTEST_ADDOPTS="-c strict.ini"` MUST also miss CAS and fail on `filterwarnings = error`!
    let c_strict =
        execute_unified_run_with_env(&opts, Some(&env_with_addopts(Some("-c strict.ini"))))
            .await
            .unwrap();
    assert_eq!(
        (
            c_strict.report.exit_code,
            c_strict.report.failed,
            c_strict.report.tests_cached
        ),
        (1, 1, 0),
        "{c_strict:?}"
    );

    // 5. `PYTEST_ADDOPTS="--rootdir ..."` fails closed (`cas_reads_bypassed == true`, `cache_seeded == 0`).
    let rootdir_arg = format!("--rootdir {}", repo.display());
    let rootdir_run =
        execute_unified_run_with_env(&opts, Some(&env_with_addopts(Some(&rootdir_arg))))
            .await
            .unwrap();
    assert_eq!(
        (
            rootdir_run.report.exit_code,
            rootdir_run.report.tests_cached,
            rootdir_run.cache_seeded,
            rootdir_run.cas_reads_bypassed
        ),
        (0, 0, 0, true),
        "{rootdir_run:?}"
    );

    // 6. `PYTEST_ADDOPTS="-o pythonpath=alt_lib"` hashes `alt_lib/helper.py` and invalidates on edit!
    fs::write(
        repo.join("tests/test_warn.py"),
        "import helper\n\ndef test_helper():\n    assert helper.VAL == 1\n",
    )
    .unwrap();
    let pp_env = env_with_addopts(Some("-o pythonpath=alt_lib"));
    let pp1 = execute_unified_run_with_env(&opts, Some(&pp_env))
        .await
        .unwrap();
    assert_eq!(
        (pp1.report.exit_code, pp1.report.passed, pp1.cache_seeded),
        (0, 1, 1),
        "{pp1:?}"
    );
    let pp2 = execute_unified_run_with_env(&opts, Some(&pp_env))
        .await
        .unwrap();
    assert_eq!(
        (pp2.report.exit_code, pp2.report.tests_cached),
        (0, 1),
        "{pp2:?}"
    );
    fs::write(repo.join("alt_lib/helper.py"), "VAL = 2\n").unwrap();
    let pp3 = execute_unified_run_with_env(&opts, Some(&pp_env))
        .await
        .unwrap();
    assert_eq!(
        (
            pp3.report.exit_code,
            pp3.report.failed,
            pp3.report.tests_cached
        ),
        (1, 1, 0),
        "{pp3:?}"
    );
}

#[tokio::test]
async fn warm_daemon_isolates_pytest_addopts_across_cached_requests() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_daemon_addopts.py"),
        "import pytest\n\n@pytest.mark.parametrize('x', [0, 1])\ndef test_pair(x):\n    assert x == 1\n",
    )
    .unwrap();

    let handle = start_daemon(&repo, &cache, &python).await;
    let mut filtered_opts = build_opts(&repo, &cache, &python, true);
    filtered_opts.run.env_overrides = env_with_addopts(Some("-k [1]"));

    let filtered = execute_unified_run(&filtered_opts).await.unwrap();
    assert_eq!(
        (
            filtered.report.exit_code,
            filtered.report.passed,
            filtered.report.failed,
            filtered.cache_seeded
        ),
        (0, 1, 0, 1),
        "{filtered:?}"
    );

    // Clearing `PYTEST_ADDOPTS` against the same warm daemon must recycle/re-run and catch `[0]` failing!
    let mut cleared_opts = build_opts(&repo, &cache, &python, true);
    cleared_opts.run.env_overrides = env_with_addopts(None);
    let cleared = execute_unified_run(&cleared_opts).await.unwrap();
    assert_eq!(
        (
            cleared.report.exit_code,
            cleared.report.passed,
            cleared.report.failed,
            cleared.report.tests_cached,
            cleared.cache_seeded
        ),
        (1, 1, 1, 0, 0),
        "{cleared:?}"
    );

    stop_daemon(&repo, &cache, &python, handle).await;
}
