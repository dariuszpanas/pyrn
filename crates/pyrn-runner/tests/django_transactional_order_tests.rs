//! End-to-end integration tests for issue #610: ordering transactional Django DB
//! units (`@pytest.mark.django_db(transaction=True)`, `transactional_db`, etc.)
//! after ordinary `django_db` units and recycling workers if an ordinary Django DB
//! unit ever follows a transactional unit (`--ff`, retries, warm daemon reuse).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_runner::protocol::CollectionScope;
use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole, TimingHistory,
    daemon_status, daemon_stop, execute_cold_run, execute_via_daemon, serve_daemon,
};

fn find_pytest_python() -> Option<String> {
    if let Ok(py) = std::env::var("PYRN_TEST_PYTHON")
        && !py.trim().is_empty()
    {
        let ok = Command::new(&py)
            .args(["-c", "import pytest"])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Some(py);
        }
    }
    for cand in ["python", "python3"] {
        let ok = Command::new(cand)
            .args(["-c", "import pytest"])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Some(cand.to_owned());
        }
    }
    None
}

fn find_django_python() -> Option<String> {
    let py = std::env::var("PYRN_TEST_PYTHON")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.to_owned());
    let ok = Command::new(&py)
        .args(["-c", "import django, pytest, pytest_django"])
        .output()
        .is_ok_and(|o| o.status.success());
    if ok {
        Some(py)
    } else {
        assert!(
            std::env::var_os("PYRN_REQUIRE_DJANGO_TESTS").is_none(),
            "required Django + pytest-django test environment is unavailable in {py}"
        );
        None
    }
}

fn write_rel(root: &Path, rel: &str, content: &str) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test fixture");
}

fn find_file_recursive(dir: &Path, filename: &str) -> Option<PathBuf> {
    for entry in fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(found) = find_file_recursive(&path, filename) {
                return Some(found);
            }
        } else if path.file_name().and_then(|n| n.to_str()) == Some(filename) {
            return Some(path);
        }
    }
    None
}

fn clear_exec_log(log_dir: &Path) {
    let _ = fs::remove_dir_all(log_dir);
    fs::create_dir_all(log_dir).expect("recreate exec log dir");
}

fn read_exec_logs_by_pid(log_dir: &Path) -> BTreeMap<String, Vec<(u128, String, String)>> {
    let mut by_pid: BTreeMap<String, Vec<(u128, String, String)>> = BTreeMap::new();
    let entries = fs::read_dir(log_dir).expect("read exec log dir");
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("log") {
            continue;
        }
        let content = fs::read_to_string(&path).expect("read per-pid exec log");
        for line in content.lines() {
            let parts: Vec<&str> = line.split('|').collect();
            assert_eq!(parts.len(), 4, "malformed log line in {path:?}: {line:?}");
            let ts_ns: u128 = parts[0].parse().expect("parse perf_counter_ns");
            by_pid.entry(parts[1].to_owned()).or_default().push((
                ts_ns,
                parts[2].to_owned(),
                parts[3].to_owned(),
            ));
        }
    }
    by_pid
}

fn read_exec_log(log_dir: &Path) -> Vec<(String, String, String)> {
    let mut rows: Vec<(u128, String, usize, String, String)> = Vec::new();
    for (pid, events) in read_exec_logs_by_pid(log_dir) {
        for (line_idx, (ts_ns, kind, nodeid)) in events.into_iter().enumerate() {
            rows.push((ts_ns, pid.clone(), line_idx, kind, nodeid));
        }
    }
    rows.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    rows.into_iter()
        .map(|(_, pid, _, kind, nodeid)| (pid, kind, nodeid))
        .collect()
}

fn write_simulated_django_repo(root: &Path, state_dir: &Path, log_dir: Option<&Path>) {
    fs::create_dir_all(state_dir).expect("create state dir");
    if let Some(dir) = log_dir {
        fs::create_dir_all(dir).expect("create log dir");
    }
    write_rel(
        root,
        "pytest.ini",
        "[pytest]\ntestpaths = tests\nmarkers =\n    django_db: simulate pytest-django database access\n",
    );
    let state_literal = format!("{:?}", state_dir.to_string_lossy());
    let log_literal = log_dir
        .map(|p| format!("{:?}", p.to_string_lossy()))
        .unwrap_or_else(|| "None".to_owned());
    write_rel(
        root,
        "tests/conftest.py",
        &format!(
            concat!(
                "import os\n",
                "import time\n",
                "from pathlib import Path\n",
                "import pytest\n\n",
                "# Simulated per-worker SQLite DB state stored outside conftest globals so\n",
                "# warm-daemon conftest-state checks do not mask worker-recycle behavior.\n",
                "_STATE_DIR = {state_literal}\n",
                "_LOG_DIR = {log_literal}\n\n",
                "def _flushed_marker():\n",
                "    return Path(_STATE_DIR) / f'pid_{{os.getpid()}}.flushed'\n\n",
                "def _record(kind, nodeid):\n",
                "    if _LOG_DIR is None:\n",
                "        return\n",
                "    log_dir = Path(_LOG_DIR)\n",
                "    log_dir.mkdir(parents=True, exist_ok=True)\n",
                "    with (log_dir / f'pid_{{os.getpid()}}.log').open('a', encoding='utf-8') as fh:\n",
                "        fh.write(f'{{time.perf_counter_ns()}}|{{os.getpid()}}|{{kind}}|{{nodeid}}\\n')\n\n",
                "def _is_tx_item(item):\n",
                "    marker = item.get_closest_marker('django_db')\n",
                "    is_tx = 'transactional_db' in getattr(item, 'fixturenames', ())\n",
                "    if marker is not None:\n",
                "        if marker.args and bool(marker.args[0]):\n",
                "            is_tx = True\n",
                "        if marker.kwargs.get('transaction') or marker.kwargs.get('reset_sequences'):\n",
                "            is_tx = True\n",
                "    return is_tx\n\n",
                "@pytest.fixture\n",
                "def transactional_db():\n",
                "    return _STATE_DIR\n\n",
                "@pytest.fixture(autouse=True)\n",
                "def _simulate_pytest_django_db(request):\n",
                "    marker = request.node.get_closest_marker('django_db')\n",
                "    is_tx = _is_tx_item(request.node)\n",
                "    if is_tx:\n",
                "        _record('tx', request.node.nodeid)\n",
                "    elif marker is not None:\n",
                "        _record('ord', request.node.nodeid)\n",
                "        assert not _flushed_marker().exists(), (\n",
                "            f'legacy worker admission is closed on pid {{os.getpid()}}'\n",
                "        )\n",
                "    else:\n",
                "        _record('hermetic', request.node.nodeid)\n",
                "    yield\n",
                "    if is_tx:\n",
                "        # Transactional DB tests flush session-seeded rows on teardown.\n",
                "        _flushed_marker().write_text('flushed', encoding='utf-8')\n",
            ),
            state_literal = state_literal,
            log_literal = log_literal,
        ),
    );
}

#[tokio::test]
async fn heavy_transactional_django_files_run_after_ordinary_django_files_across_workers() {
    let Some(python) = find_pytest_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let state_dir = tmp.path().join("db_state");
    write_simulated_django_repo(&repo, &state_dir, None);

    // Heavy transactional file with 20 tests (high cold duration estimate).
    let mut tx_body = String::from("import pytest\n\n");
    for i in 0..20 {
        tx_body.push_str(&format!(
            "@pytest.mark.django_db(transaction=True)\ndef test_rollout_seed_{i:02}():\n    assert True\n\n"
        ));
    }
    write_rel(&repo, "tests/test_rollout_seed_fixture.py", &tx_body);

    // Second heavy transactional file using the `transactional_db` fixture.
    let mut tx_fx_body = String::new();
    for i in 0..16 {
        tx_fx_body.push_str(&format!(
            "def test_tx_fixture_{i:02}(transactional_db):\n    assert transactional_db is not None\n\n"
        ));
    }
    write_rel(&repo, "tests/test_tx_fixture_heavy.py", &tx_fx_body);

    // 10 fast ordinary `@pytest.mark.django_db` files (enough to exercise small-unit batching too).
    for i in 0..10 {
        write_rel(
            &repo,
            &format!("tests/test_ordinary_{i:02}.py"),
            &format!(
                "import pytest\n\n@pytest.mark.django_db\ndef test_ordinary_{i:02}():\n    assert True\n"
            ),
        );
    }

    let make_cfg = |workers: usize| RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(workers),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 30,
        env_overrides: BTreeMap::from([("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())]),
        ..RunConfig::default()
    };

    // Cold single-worker run: the single worker executes every ordinary and transactional file.
    let rep_1w = execute_cold_run(&make_cfg(1)).await.expect("cold 1w run");
    assert_eq!(rep_1w.exit_code, 0, "1w failures: {:?}", rep_1w.results);
    assert_eq!(rep_1w.verdict, ExecVerdict::Pass);
    assert_eq!(rep_1w.passed, 46);

    // Inflate warm timing history so transactional files look 6,000x heavier than ordinary files.
    let timings_path =
        find_file_recursive(&cache, "timings.json").expect("timings.json persisted after run 1");
    let mut history = TimingHistory::load(&timings_path);
    history
        .file_ms
        .insert("tests/test_rollout_seed_fixture.py".into(), 30_000.0);
    history
        .file_ms
        .insert("tests/test_tx_fixture_heavy.py".into(), 25_000.0);
    for i in 0..10 {
        history
            .file_ms
            .insert(format!("tests/test_ordinary_{i:02}.py"), 5.0);
    }
    fs::write(
        &timings_path,
        serde_json::to_string_pretty(&history).expect("serialize timings"),
    )
    .expect("write skewed timings");

    // Warm multi-worker runs with strongly skewed LPT weights must still pass 100%.
    for workers in [1usize, 2, 4] {
        let rep = execute_cold_run(&make_cfg(workers))
            .await
            .expect("warm multi-worker run");
        assert_eq!(
            rep.exit_code, 0,
            "{workers}w warm failures: {:?}",
            rep.results
        );
        assert_eq!(rep.verdict, ExecVerdict::Pass);
        assert_eq!(rep.passed, 46);
    }
}

#[tokio::test]
async fn failed_first_transactional_unit_recycles_worker_before_ordinary_django_unit() {
    let Some(python) = find_pytest_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let state_dir = tmp.path().join("db_state");
    let log_dir = tmp.path().join("exec_log");
    write_simulated_django_repo(&repo, &state_dir, Some(&log_dir));

    // Run 1: transactional file fails so `last_failed.json` records it for `--ff`.
    write_rel(
        &repo,
        "tests/test_rollout_seed_fixture.py",
        "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_tx_flushes():\n    assert False\n",
    );
    write_rel(
        &repo,
        "tests/test_ordinary.py",
        "import pytest\n\n@pytest.mark.django_db\ndef test_ordinary_needs_seed():\n    assert True\n",
    );

    let base_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 30,
        env_overrides: BTreeMap::from([("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())]),
        ..RunConfig::default()
    };

    let rep1 = execute_cold_run(&base_cfg).await.expect("run 1");
    assert_eq!(rep1.failed, 1);
    assert_eq!(rep1.passed, 1);

    // Fix the transactional test and clear the log, then run with `--ff` on 1 worker.
    write_rel(
        &repo,
        "tests/test_rollout_seed_fixture.py",
        "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_tx_flushes():\n    assert True\n",
    );
    clear_exec_log(&log_dir);

    let mut ff_cfg = base_cfg;
    ff_cfg.failed_first = true;
    let rep2 = execute_cold_run(&ff_cfg).await.expect("run 2 --ff");
    assert_eq!(rep2.exit_code, 0, "--ff run failed: {:?}", rep2.results);
    assert_eq!(rep2.verdict, ExecVerdict::Pass);
    assert_eq!(rep2.passed, 2);

    let entries = read_exec_log(&log_dir);
    assert_eq!(entries.len(), 2, "unexpected exec log: {entries:?}");
    assert_eq!(
        entries[0].1, "tx",
        "expected --ff to run transactional first"
    );
    assert_eq!(entries[1].1, "ord", "expected ordinary test to run second");
    assert_ne!(
        entries[0].0, entries[1].0,
        "supervisor must recycle worker into a fresh PID between --ff transactional and ordinary django_db units"
    );
}

#[tokio::test]
async fn subsequent_django_units_recycle_after_transactional_while_ordinary_then_tx_reuses_worker()
{
    let Some(python) = find_pytest_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let state_dir = tmp.path().join("db_state");
    let log_dir = tmp.path().join("mixed_exec_log");
    write_simulated_django_repo(&repo, &state_dir, Some(&log_dir));

    // Run 1: transactional file fails so `--ff` puts it first on Run 2.
    write_rel(
        &repo,
        "tests/test_tx_first.py",
        "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_tx_first():\n    assert False\n",
    );
    write_rel(
        &repo,
        "tests/test_ord_before.py",
        "import pytest\n\n@pytest.mark.django_db\ndef test_ord_before():\n    assert True\n",
    );
    write_rel(
        &repo,
        "tests/test_mixed.py",
        concat!(
            "import pytest\n\n",
            "@pytest.mark.django_db\n",
            "def test_mixed_ord():\n",
            "    assert True\n\n",
            "@pytest.mark.django_db(transaction=True)\n",
            "def test_mixed_tx():\n",
            "    assert True\n",
        ),
    );
    write_rel(
        &repo,
        "tests/test_tx_last.py",
        "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_tx_last():\n    assert True\n",
    );

    let base_cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 30,
        env_overrides: BTreeMap::from([("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())]),
        ..RunConfig::default()
    };

    let rep1 = execute_cold_run(&base_cfg).await.expect("run 1");
    assert_eq!(rep1.failed, 1);
    assert_eq!(rep1.passed, 4);

    // Fix the first transactional test and run with `--ff` on 1 worker:
    // Order: test_tx_first (PID A) -> [recycle to PID B] -> test_ord_before (PID B)
    //        -> first transactional/mixed unit (reuses PID B with 0 recycles!)
    //        -> [recycle to PID C] -> second transactional/mixed unit (PID C).
    write_rel(
        &repo,
        "tests/test_tx_first.py",
        "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_tx_first():\n    assert True\n",
    );
    clear_exec_log(&log_dir);

    let mut ff_cfg = base_cfg;
    ff_cfg.failed_first = true;
    let rep2 = execute_cold_run(&ff_cfg).await.expect("run 2 --ff");
    assert_eq!(
        rep2.exit_code, 0,
        "--ff mixed run failed: {:?}",
        rep2.results
    );
    assert_eq!(rep2.verdict, ExecVerdict::Pass);
    assert_eq!(rep2.passed, 5);

    let entries = read_exec_log(&log_dir);
    assert_eq!(entries.len(), 5, "unexpected mixed exec log: {entries:?}");
    assert_eq!(entries[0].1, "tx");
    assert!(entries[0].2.ends_with("test_tx_first"));
    assert_eq!(entries[1].1, "ord");
    assert!(entries[1].2.ends_with("test_ord_before"));
    assert_ne!(
        entries[0].0, entries[1].0,
        "ordinary unit after --ff transactional unit must recycle into a fresh PID"
    );
    // Remaining 3 events are test_mixed (ord + tx) and test_tx_last (tx); whichever transactional
    // unit runs right after test_ord_before reuses PID B (zero recycle!), and the next
    // SqliteDjango unit recycles into a fresh PID C.
    assert_eq!(
        entries[1].0, entries[2].0,
        "first transactional/mixed unit after ordinary unit reuses the clean worker with zero recycles"
    );
    let pid_set: std::collections::BTreeSet<&str> = entries.iter().map(|e| e.0.as_str()).collect();
    assert_eq!(
        pid_set.len(),
        3,
        "expected 3 distinct PIDs (tx_first -> [recycle] ord+first_tx -> [recycle] second_tx): {entries:?}"
    );
}

#[tokio::test]
async fn warm_daemon_recycles_transactional_worker_before_django_runs_while_hermetic_reuses_it() {
    let Some(python) = find_pytest_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let state_dir = tmp.path().join("db_state");
    let log_dir = tmp.path().join("daemon_log");
    write_simulated_django_repo(&repo, &state_dir, Some(&log_dir));

    write_rel(
        &repo,
        "tests/test_tx.py",
        "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_tx():\n    assert True\n",
    );
    write_rel(
        &repo,
        "tests/test_ord.py",
        "import pytest\n\n@pytest.mark.django_db\ndef test_ord():\n    assert True\n",
    );
    write_rel(
        &repo,
        "tests/test_hermetic.py",
        "def test_plain():\n    assert True\n",
    );
    write_rel(
        &repo,
        "tests/test_mixed.py",
        concat!(
            "import pytest\n\n",
            "@pytest.mark.django_db\n",
            "def test_mixed_ord():\n",
            "    assert True\n\n",
            "@pytest.mark.django_db(transaction=True)\n",
            "def test_mixed_tx():\n",
            "    assert True\n",
        ),
    );

    let serve_cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: vec!["-p".to_owned(), "no:django".to_owned()],
    };

    let server_handle = tokio::spawn(async move { serve_daemon(serve_cfg).await });

    let mut ready = false;
    for _ in 0..120 {
        if matches!(
            daemon_status(&repo, &python, SlotRole::Agent, Some(&cache)).await,
            Ok(DaemonResponse::Status {
                workers_total: 1,
                ..
            })
        ) {
            ready = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(ready, "daemon must become ready");

    let make_run_cfg = |target: &str| RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![target.to_owned()],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 30,
        extra_pytest_args: vec!["-p".to_owned(), "no:django".to_owned()],
        ..RunConfig::default()
    };

    // Always stop the daemon before asserting results.
    let run1 = execute_via_daemon(&make_run_cfg("tests/test_tx.py")).await;
    let run2 = execute_via_daemon(&make_run_cfg("tests/test_ord.py")).await;
    let run3 = execute_via_daemon(&make_run_cfg("tests/test_tx.py")).await;
    let run4 = execute_via_daemon(&make_run_cfg("tests/test_hermetic.py")).await;
    let run5 = execute_via_daemon(&make_run_cfg("tests/test_mixed.py")).await;
    let run6 = execute_via_daemon(&make_run_cfg("tests/test_tx.py")).await;

    let _ = daemon_stop(&repo, &python, SlotRole::Agent, Some(&cache)).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server_handle).await;

    let r1 = run1.expect("daemon run 1");
    assert_eq!(r1.exit_code, 0, "daemon run 1 failed: {:?}", r1.results);
    let r2 = run2.expect("daemon run 2");
    assert_eq!(r2.exit_code, 0, "daemon run 2 failed: {:?}", r2.results);
    assert_eq!(r2.passed, 1);
    let r3 = run3.expect("daemon run 3");
    assert_eq!(r3.exit_code, 0, "daemon run 3 failed: {:?}", r3.results);
    let r4 = run4.expect("daemon run 4");
    assert_eq!(r4.exit_code, 0, "daemon run 4 failed: {:?}", r4.results);
    assert_eq!(r4.passed, 1);
    let r5 = run5.expect("daemon run 5");
    assert_eq!(r5.exit_code, 0, "daemon run 5 failed: {:?}", r5.results);
    assert_eq!(r5.passed, 2);
    let r6 = run6.expect("daemon run 6");
    assert_eq!(r6.exit_code, 0, "daemon run 6 failed: {:?}", r6.results);

    let entries = read_exec_log(&log_dir);
    assert_eq!(entries.len(), 7, "unexpected daemon log: {entries:?}");
    assert_eq!(entries[0].1, "tx");
    assert_eq!(entries[1].1, "ord");
    assert_eq!(entries[2].1, "tx");
    assert_eq!(entries[3].1, "hermetic");
    assert_eq!(entries[4].1, "ord");
    assert_eq!(entries[5].1, "tx");
    assert_eq!(entries[6].1, "tx");
    assert_ne!(
        entries[0].0, entries[1].0,
        "warm daemon must recycle transactional worker before serving ordinary django_db run"
    );
    assert_eq!(
        entries[1].0, entries[2].0,
        "transactional run after ordinary run reuses warm worker with zero recycles"
    );
    assert_eq!(
        entries[2].0, entries[3].0,
        "non-Django hermetic run after transactional run reuses warm worker without recycling"
    );
    assert_ne!(
        entries[3].0, entries[4].0,
        "warm daemon must recycle transactional worker before serving mixed django_db run"
    );
    assert_eq!(
        entries[4].0, entries[5].0,
        "mixed run executes ordinary and transactional tests in one worker"
    );
    assert_ne!(
        entries[5].0, entries[6].0,
        "warm daemon must recycle transactional worker before any subsequent SqliteDjango run"
    );
    // Daemon housekeeping must not retire the pool between runs; recycles on runs 2, 5, and 6
    // come strictly from supervisor `ran_transactional_django` tracking.
    assert_eq!(r2.pool_ready_ms, 0);
    assert_eq!(r3.pool_ready_ms, 0);
    assert_eq!(r4.pool_ready_ms, 0);
    assert_eq!(r5.pool_ready_ms, 0);
    assert_eq!(r6.pool_ready_ms, 0);
}

#[tokio::test]
async fn per_worker_inventory_recycles_flushed_worker_before_subsequent_mixed_django_jobs() {
    let Some(python) = find_pytest_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let state_dir = tmp.path().join("db_state");
    let log_dir = tmp.path().join("per_worker_log");
    write_simulated_django_repo(&repo, &state_dir, Some(&log_dir));

    // Append a cross-item `pytest_collection_finish` hook so discovery selects
    // `CollectionScope::PerWorker` (full inventory sharding across workers).
    let conftest_path = repo.join("tests/conftest.py");
    let mut conftest = fs::read_to_string(&conftest_path).expect("read conftest");
    conftest.push_str(concat!(
        "\ndef pytest_collection_finish(session):\n",
        "    session.config._seen_items = len(session.items)\n",
    ));
    fs::write(&conftest_path, conftest).expect("update conftest");

    // 1 pure ordinary + 3 mixed files (> 2 workers!) + 2 pure transactional files.
    write_rel(
        &repo,
        "tests/test_ord_0.py",
        "import pytest\n\n@pytest.mark.django_db\ndef test_ord_only():\n    assert True\n",
    );
    for i in 0..3 {
        write_rel(
            &repo,
            &format!("tests/test_mixed_{i}.py"),
            &format!(
                concat!(
                    "import pytest\n\n",
                    "@pytest.mark.django_db\n",
                    "def test_mixed_ord_{i}():\n",
                    "    assert True\n\n",
                    "@pytest.mark.django_db(transaction=True)\n",
                    "def test_mixed_tx_{i}():\n",
                    "    assert True\n",
                ),
                i = i,
            ),
        );
    }
    for i in 0..2 {
        write_rel(
            &repo,
            &format!("tests/test_pure_tx_{i}.py"),
            &format!(
                "import pytest\n\n@pytest.mark.django_db(transaction=True)\ndef test_pure_tx_{i}():\n    assert True\n",
                i = i
            ),
        );
    }

    // Run on 2 workers (activates `Inventory` with 2 replicas for 3 mixed files -> must recycle!).
    let cfg_2w = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.clone()),
        test_timeout_secs: 30,
        env_overrides: BTreeMap::from([("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())]),
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg_2w).await.expect("PerWorker 2w run");
    assert_eq!(
        rep.schedule_diagnostics
            .as_ref()
            .expect("schedule_diagnostics")
            .collection_hook_scope,
        CollectionScope::PerWorker,
        "expected test fixture to exercise CollectionScope::PerWorker inventory path"
    );
    assert_eq!(
        rep.exit_code, 0,
        "PerWorker mixed-file run failed: {:?}",
        rep.results
    );
    assert_eq!(rep.verdict, ExecVerdict::Pass);
    assert_eq!(rep.passed, 9);

    // Every mixed file's ordinary test must run on a distinct clean PID (3 mixed files => >=3 PIDs
    // across 2 workers, proving a flushed worker recycled before running the 3rd mixed file!), and
    // within each PID no ordinary test may ever follow a transactional test.
    let by_pid = read_exec_logs_by_pid(&log_dir);
    for (pid, events) in &by_pid {
        let mut saw_tx = false;
        for (_, kind, nodeid) in events {
            if kind == "tx" {
                saw_tx = true;
            } else if kind == "ord" {
                assert!(
                    !saw_tx,
                    "ordinary test {nodeid} ran after a transactional test on pid {pid}: {events:?}"
                );
            }
        }
    }
    let entries = read_exec_log(&log_dir);
    assert_eq!(entries.len(), 9, "unexpected per_worker log: {entries:?}");
    let mixed_ord_pids: std::collections::BTreeSet<&str> = entries
        .iter()
        .filter(|e| e.1 == "ord" && e.2.contains("test_mixed_"))
        .map(|e| e.0.as_str())
        .collect();
    assert_eq!(
        mixed_ord_pids.len(),
        3,
        "each mixed file must execute on a fresh clean PID when mixed files outnumber workers: {entries:?}"
    );
}

#[tokio::test]
async fn real_pytest_django_session_seeded_rows_survive_heavy_transactional_file() {
    let Some(python) = find_django_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("django_repo");
    let cache = tmp.path().join("cache");

    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\ntestpaths = tests\n",
    );
    write_rel(
        &repo,
        "settings.py",
        concat!(
            "SECRET_KEY = 'test-secret'\n",
            "USE_TZ = True\n",
            "INSTALLED_APPS = [\n",
            "    'django.contrib.contenttypes',\n",
            "    'django.contrib.auth',\n",
            "]\n",
            "DATABASES = {\n",
            "    'default': {\n",
            "        'ENGINE': 'django.db.backends.sqlite3',\n",
            "        'NAME': ':memory:',\n",
            "    }\n",
            "}\n",
        ),
    );
    write_rel(
        &repo,
        "tests/conftest.py",
        concat!(
            "import pytest\n",
            "from django.contrib.auth.models import Group\n\n",
            "@pytest.fixture(scope='session')\n",
            "def django_db_setup(django_db_setup, django_db_blocker):\n",
            "    with django_db_blocker.unblock():\n",
            "        Group.objects.get_or_create(name='session-seeded-admission')\n",
        ),
    );

    let mut tx_tests =
        String::from("import pytest\nfrom django.contrib.auth.models import Group\n\n");
    for i in 0..12 {
        tx_tests.push_str(&format!(
            "@pytest.mark.django_db(transaction=True)\ndef test_tx_flush_{i:02}():\n    Group.objects.create(name='tx-{i:02}')\n    assert Group.objects.filter(name='tx-{i:02}').exists()\n\n"
        ));
    }
    write_rel(&repo, "tests/test_rollout_seed_fixture.py", &tx_tests);

    for i in 0..4 {
        write_rel(
            &repo,
            &format!("tests/test_ordinary_{i:02}.py"),
            concat!(
                "import pytest\n",
                "from django.contrib.auth.models import Group\n\n",
                "@pytest.mark.django_db\n",
                "def test_sees_session_seed():\n",
                "    assert Group.objects.filter(name='session-seeded-admission').exists()\n",
            ),
        );
    }

    // Two mixed files (each containing both an ordinary django_db test and a transactional test):
    // on a single worker, the second mixed file runs after the first flushed the DB, so it must
    // recycle into a fresh worker to see the session-seeded Group row.
    for i in 0..2 {
        write_rel(
            &repo,
            &format!("tests/test_mixed_{i:02}.py"),
            &format!(
                concat!(
                    "import pytest\n",
                    "from django.contrib.auth.models import Group\n\n",
                    "@pytest.mark.django_db(transaction=True)\n",
                    "def test_mixed_tx_flush_{i:02}():\n",
                    "    Group.objects.create(name='mixed-tx-{i:02}')\n",
                    "    assert Group.objects.filter(name='mixed-tx-{i:02}').exists()\n\n",
                    "@pytest.mark.django_db\n",
                    "def test_mixed_sees_session_seed_{i:02}():\n",
                    "    assert Group.objects.filter(name='session-seeded-admission').exists()\n",
                ),
                i = i,
            ),
        );
    }

    for workers in [1usize, 2] {
        let cfg = RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(workers),
            role: SlotRole::Agent,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 60,
            ..RunConfig::default()
        };
        let rep = execute_cold_run(&cfg).await.expect("real django run");
        assert_eq!(
            rep.exit_code, 0,
            "real pytest-django {workers}w failures: {:?}",
            rep.results
        );
        assert_eq!(rep.verdict, ExecVerdict::Pass);
        assert_eq!(rep.passed, 20);
    }
}
