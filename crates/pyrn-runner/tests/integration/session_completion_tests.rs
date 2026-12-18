use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, ExecVerdict, RunConfig, SlotRole, UnifiedRunOptions,
    build_compact_receipt, daemon_status, daemon_stop, execute_unified_run, serve_daemon,
};
use std::{fs, path::Path, process::Command, time::Duration};

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON") {
        assert!(
            Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .unwrap()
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

fn options(repo: &Path, cache: &Path, python: &str, daemon: bool) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.to_owned(),
            python_exe: python.to_owned(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache.to_owned()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        daemon,
        cache: true,
        ..UnifiedRunOptions::default()
    }
}

fn fixture(repo: &Path, hook: &str, test: &str) {
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(repo.join("conftest.py"), hook).unwrap();
    fs::write(repo.join("tests/test_completion.py"), test).unwrap();
}

fn pytest_status(repo: &Path, python: &str) -> i32 {
    let output = Command::new(python)
        .args(["-m", "pytest", "-q", "-p", "no:cacheprovider"])
        .current_dir(repo)
        .output()
        .unwrap();
    output.status.code().unwrap()
}

fn assert_failure(out: &pyrn_runner::UnifiedRunOutcome, expected_errors: usize) {
    assert_eq!(out.report.exit_code, 1, "{out:?}");
    assert_eq!(out.report.verdict, ExecVerdict::Failed, "{out:?}");
    assert_eq!(out.report.errors, expected_errors, "{out:?}");
    assert_eq!(
        (out.report.tests_cached, out.cache_seeded),
        (0, 0),
        "{out:?}"
    );
    assert_eq!(out.report.session_finalization_required, Some(true));
    let (receipt, _) = build_compact_receipt(&out.report, &out.env_fingerprint);
    assert_eq!(receipt.verdict, ExecVerdict::Failed);
    assert!(receipt.crash_capsule.is_some());
}

#[tokio::test]
async fn cache_only_trace_stops_after_session_veto_but_requested_trace_is_complete() {
    let Some(python) = test_python() else { return };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(
        &repo,
        "def pytest_sessionfinish(session, exitstatus):\n    assert exitstatus == 0\n",
        "def test_first(): pass\n",
    );
    fs::write(repo.join("tests/test_next.py"), "def test_next(): pass\n").unwrap();
    let mut opts = options(&repo, &cache, &python, false);
    for requested in [false, true] {
        opts.run.trace = requested;
        let out = execute_unified_run(&opts).await.unwrap();
        let report = &out.report;
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
        assert_eq!((report.tests_cached, out.cache_seeded), (0, 0));
        assert_eq!(report.session_finalization_required, Some(true));
        assert!(
            report
                .bottlenecks
                .iter()
                .any(|h| h.code == "cache_session_blocked")
        );
        assert_eq!(report.traces.len(), if requested { 2 } else { 1 });
        if !requested {
            assert!(!report.trace_symbols_verified);
        }
    }
    fs::write(
        repo.join("conftest.py"),
        "def pytest_sessionfinish(session, exitstatus): session.exitstatus = 1\n",
    )
    .unwrap();
    opts.run.trace = false;
    let failing = execute_unified_run(&opts).await.unwrap();
    assert_ne!(failing.report.exit_code, 0);
    assert_eq!((failing.report.tests_cached, failing.cache_seeded), (0, 0));
}

#[tokio::test]
async fn cache_only_trace_stops_within_the_registering_item_but_requested_trace_continues() {
    let Some(python) = test_python() else { return };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let test = r#"import sys

def monitored():
    return any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))

def test_before():
    assert monitored()

def test_during(pytestconfig):
    manager = pytestconfig.pluginmanager
    plugin = object()
    manager.register(plugin, "temporary")
    manager.unregister(plugin)
    assert monitored() is EXPECT

def test_after():
    assert monitored() is EXPECT
"#;
    let mut opts = options(&repo, &cache, &python, false);
    for requested in [false, true] {
        let expect = if requested { "True" } else { "False" };
        fixture(&repo, "", &format!("EXPECT = {expect}\n{test}"));
        opts.run.trace = requested;
        let out = execute_unified_run(&opts).await.unwrap();
        let report = &out.report;
        assert_eq!((report.exit_code, report.passed), (0, 3), "{report:?}");
        assert!(report.dynamic_plugin_registered);
        assert_eq!((report.tests_cached, out.cache_seeded), (0, 0));
        assert_eq!(report.traces.len(), if requested { 3 } else { 1 });
        if !requested {
            assert!(!report.trace_symbols_verified);
        }
    }
}

#[tokio::test]
async fn cache_only_boot_enumeration_retains_opaque_items_and_rechecks_them() {
    let Some(python) = test_python() else { return };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(
        &repo,
        "import os\ndef pytest_configure(config):\n    config.snapshot = dict(os.environ)\n",
        "import os\ndef test_setting(pytestconfig):\n    assert pytestconfig.snapshot.get('TEST_APP_BOOT_INPUT') != 'bad'\n    os.getenv('TEST_APP_ITEM_INPUT')\n",
    );
    fs::write(repo.join("tests/test_more.py"), "def test_more(): pass\n").unwrap();
    let mut opts = options(&repo, &cache, &python, false);
    opts.run.trace_granularity = "symbol".into();
    for _ in 0..2 {
        let out = execute_unified_run(&opts).await.unwrap();
        let report = &out.report;
        assert_eq!(
            (
                report.exit_code,
                report.passed,
                report.tests_cached,
                out.cache_seeded
            ),
            (0, 2, 0, 0)
        );
        assert_eq!(report.traces.len(), 2);
        for tr in &report.traces {
            assert!(tr.taint_reasons.iter().any(|s| s == "dynamic:environ_iter"));
            assert!(
                tr.taint_reasons
                    .iter()
                    .any(|s| s == "dynamic:seed_trace_omitted"),
                "{tr:?}"
            );
            assert!(tr.executed_symbols.is_empty());
        }
        assert!(!report.trace_symbols_verified);
    }
    opts.tia = true;
    opts.changed_files = vec!["README.md".to_owned()];
    opts.run
        .env_overrides
        .insert("TEST_APP_BOOT_INPUT".into(), "bad".into());
    let run = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (
            run.report.exit_code,
            run.report.failed,
            run.report.tests_cached
        ),
        (1, 1, 0)
    );
    opts.tia = false;
    opts.run.env_overrides.remove("TEST_APP_BOOT_INPUT");
    opts.trace_out = Some(temp.path().join("observed.json"));
    let explicit = execute_unified_run(&opts).await.unwrap();
    assert_eq!(explicit.report.exit_code, 0);
    assert!(
        explicit
            .report
            .traces
            .iter()
            .any(|tr| tr.env_vars_read.contains("TEST_APP_ITEM_INPUT"))
    );
}

#[tokio::test]
async fn cache_only_trace_stops_peer_items_and_keeps_requested_order_and_observations() {
    let Some(python) = test_python() else { return };
    for mode in ["cache", "trace", "tia"] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let cache = temp.path().join("cache");
        fixture(
            &repo,
            "",
            r#"from arrivals import arrive, directory

def test_register(pytestconfig):
    arrive('registration')
    plugin = object()
    pytestconfig.pluginmanager.register(plugin, 'temporary')
    pytestconfig.pluginmanager.unregister(plugin)
    (directory / 'registered').touch()
"#,
        );
        // Record the first two assignments without relying on relative boot
        // times. Keep the first peer in its unit until registration occurs.
        fs::write(
            repo.join("arrivals.py"),
            r#"from pathlib import Path
from time import monotonic, sleep

directory = Path(__file__).resolve().parent.parent
def arrive(name):
    for i in range(3):
        try:
            with (directory / str(i)).open('x') as f:
                f.write(name)
            break
        except FileExistsError:
            continue
    end = monotonic() + 10
    ready = 'registered' if name != 'registration' and (directory / 'sync').exists() else '1'
    while not (directory / ready).exists():
        assert monotonic() < end
        sleep(0.01)
"#,
        )
        .unwrap();
        for name in ["first", "second"] {
            let mut tests =
                format!("from arrivals import arrive\ndef test_start(): arrive('{name}')\n");
            for i in 0..20 {
                tests.push_str(&format!("def test_{i}(): assert sum(range(10)) == 45\n"));
            }
            fs::write(repo.join(format!("tests/test_{name}.py")), tests).unwrap();
        }
        let mut opts = options(&repo, &cache, &python, false);
        opts.run.workers = Some(2);
        opts.run.shard_heavy = false;
        opts.run.trace_granularity = "symbol".into();
        if mode == "trace" {
            opts.trace_out = Some(temp.path().join("observed.json"));
        } else if mode == "tia" {
            opts.tia = true;
            opts.changed_files = vec!["arrivals.py".to_owned()];
        } else {
            fs::write(temp.path().join("sync"), "").unwrap();
        }
        let out = execute_unified_run(&opts).await.unwrap();
        let report = &out.report;
        assert_eq!(
            (report.exit_code, report.passed),
            (0, 43),
            "{mode}: {report:?}"
        );
        assert!(report.dynamic_plugin_registered);
        assert_eq!((report.tests_cached, out.cache_seeded), (0, 0));
        let first_wave = ["0", "1"].map(|p| fs::read_to_string(temp.path().join(p)).unwrap());
        assert_eq!(
            first_wave.iter().any(|s| s == "registration"),
            mode == "cache",
            "{mode}: {first_wave:?}"
        );
        if mode == "cache" {
            assert!(
                report
                    .traces
                    .iter()
                    .any(|t| t.nodeid.ends_with("::test_start"))
            );
            assert!(
                !report
                    .traces
                    .iter()
                    .any(|t| t.nodeid.ends_with("::test_19"))
            );
            assert!(!report.trace_symbols_verified);
        } else if mode == "tia" {
            // Without explicit `--trace`/`--trace-out`, `--tia --cache` arms tracing only for
            // CAS seeding, so a session-wide plugin veto stops seed tracing cleanly while
            // preserving the non-reordered TIA wave order.
            assert!(
                !report
                    .traces
                    .iter()
                    .any(|t| t.nodeid.ends_with("::test_register")),
                "registering test must stop seed tracing under --tia --cache: {:?}",
                report.traces
            );
            assert!(report.traces.len() < 43, "{:?}", report.traces.len());
            assert!(!report.trace_symbols_verified);
        } else {
            assert_eq!(report.traces.len(), 43);
        }
    }
}

#[tokio::test]
async fn cache_only_trace_keeps_clean_peers_when_registration_is_never_called() {
    let Some(python) = test_python() else { return };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(
        &repo,
        "",
        "def optional(config): config.pluginmanager.register(object())\ndef test_unused(): pass\n",
    );
    for name in ["first", "second"] {
        fs::write(
            repo.join(format!("tests/test_{name}.py")),
            "def test_clean(): assert True\n",
        )
        .unwrap();
    }
    let mut opts = options(&repo, &cache, &python, false);
    opts.run.workers = Some(2);
    let cold = execute_unified_run(&opts).await.unwrap();
    assert!(!cold.report.dynamic_plugin_registered);
    assert_eq!((cold.report.passed, cold.report.traces.len()), (3, 3));
    assert!(cold.report.trace_symbols_verified);
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(warm.report.exit_code, 0);
    assert!(warm.report.tests_cached >= 2, "{:?}", warm.report.results);
}

#[tokio::test]
async fn cache_only_trace_stops_during_collection_without_skipping_failures() {
    let Some(python) = test_python() else { return };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(
        &repo,
        r#"def pytest_collection_modifyitems(config):
    plugin = object()
    config.pluginmanager.register(plugin, "temporary")
    config.pluginmanager.unregister(plugin)
"#,
        "def test_ok(): pass\ndef test_failure(): assert False\n",
    );
    let mut opts = options(&repo, &cache, &python, false);
    for requested in [false, true] {
        opts.trace_out = requested.then(|| temp.path().join("trace.json"));
        let out = execute_unified_run(&opts).await.unwrap();
        let report = &out.report;
        assert_eq!(
            (report.exit_code, report.passed, report.failed),
            (1, 1, 1),
            "{report:?}"
        );
        assert!(report.dynamic_plugin_registered);
        assert_eq!((report.tests_cached, out.cache_seeded), (0, 0));
        assert_eq!(report.traces.len(), if requested { 2 } else { 0 });
    }
}

#[tokio::test]
async fn restoring_the_logging_plugin_still_counts_as_dynamic_registration() {
    let Some(python) = test_python() else {
        return;
    };
    if !Command::new(&python)
        .args([
            "-c",
            "import pytest; raise SystemExit(pytest.version_tuple[:2] < (9, 1))",
        ])
        .status()
        .unwrap()
        .success()
    {
        return;
    }

    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    fixture(
        &repo,
        "",
        r#"import pytest

@pytest.fixture(autouse=True)
def suspend_logging(pytestconfig):
    manager = pytestconfig.pluginmanager
    plugin = manager.unregister(name="logging-plugin")
    assert plugin is not None
    yield
    assert manager.register(plugin, "logging-plugin") == "logging-plugin"

def test_logging_is_suspended(pytestconfig):
    assert pytestconfig.pluginmanager.get_plugin("logging-plugin") is None
"#,
    );
    let dependency = repo.join("value_for_test.py");
    fs::write(&dependency, "def value():\n    return 7\n").unwrap();
    fs::write(
        repo.join("tests/test_dependency.py"),
        "from value_for_test import value\n\ndef test_dependency():\n    assert value() == 7\n",
    )
    .unwrap();

    let opts = options(&repo, &cache, &python, false);
    let cold = execute_unified_run(&opts).await.unwrap();
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert!(cold.report.dynamic_plugin_registered);
    assert!(
        cold.report
            .bottlenecks
            .iter()
            .any(|h| { h.code == "cache_session_blocked" && h.cause.contains("plugin") })
    );
    assert_eq!(cold.cache_seeded, 0);

    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|result| result.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing result {suffix}"))
            .outcome
    };
    let warm = execute_unified_run(&opts).await.unwrap();
    assert!(warm.report.dynamic_plugin_registered);
    assert_eq!(warm.report.tests_cached, 0);
    assert_eq!(
        outcome(&warm, "::test_dependency"),
        pyrn_core::TestOutcome::Passed
    );
    assert_eq!(
        outcome(&warm, "::test_logging_is_suspended"),
        pyrn_core::TestOutcome::Passed
    );

    fs::write(&dependency, "def value():\n    return 999\n").unwrap();
    let changed = execute_unified_run(&opts).await.unwrap();
    assert_eq!(changed.report.exit_code, 1, "{:?}", changed.report.results);
    assert_eq!(changed.report.tests_cached, 0);
    assert_eq!(
        outcome(&changed, "::test_dependency"),
        pyrn_core::TestOutcome::Failed
    );

    fs::write(&dependency, "def value():\n    return 7\n").unwrap();
    fs::write(
        repo.join("conftest.py"),
        r#"registrations = []

def pytest_plugin_registered(plugin_name):
    if plugin_name == "logging-plugin":
        registrations.append(plugin_name)
"#,
    )
    .unwrap();
    let observed = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        observed.report.exit_code, 0,
        "{:?}",
        observed.report.results
    );
    assert!(observed.report.dynamic_plugin_registered);
    assert_eq!(
        (observed.report.tests_cached, observed.cache_seeded),
        (0, 0)
    );
}

#[tokio::test]
async fn disabled_logfire_still_requires_session_completion() {
    disabled_logfire_cache_round_trip(false).await;
}

#[tokio::test]
async fn explicitly_disabled_inline_snapshot_reruns_after_a_dependency_changes() {
    let Some(python) = test_python() else {
        return;
    };
    if !Command::new(&python)
        .args([
            "-c",
            "import sys; from importlib.metadata import version; raise SystemExit(not (sys.implementation.name == 'cpython' and sys.version_info[:2] == (3, 12) and version('inline-snapshot') == '0.37.0' and version('pytest') == '9.1.1' and version('rich') == '14.3.2'))",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .expect("check installed inline-snapshot profile")
        .success()
    {
        return;
    }

    let temp = tempfile::tempdir().expect("test directory");
    let repo = temp.path().join("repo");
    let dependency = repo.join("dependency.py");
    fixture(
        &repo,
        "",
        "from dependency import VALUE\n\ndef test_dependency():\n    assert VALUE == 1\n",
    );
    fs::write(&dependency, "VALUE = 1\n").expect("write dependency");
    fs::write(
        repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert 8 * 5 == 40\n",
    )
    .expect("write independent case");
    let mut opts = options(&repo, &temp.path().join("cache"), &python, false);
    opts.run.trace_granularity = "symbol".to_owned();
    opts.run.env_overrides.extend([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        (
            "PYTEST_PLUGINS".to_owned(),
            "inline_snapshot.pytest_plugin".to_owned(),
        ),
        (
            "PYTEST_ADDOPTS".to_owned(),
            pyrn_runner::ENV_REMOVE_SENTINEL.to_owned(),
        ),
        ("GITHUB_ACTIONS".to_owned(), "true".to_owned()),
    ]);
    opts.run.extra_pytest_args = vec!["--inline-snapshot=disable".to_owned()];

    let cold = execute_unified_run(&opts).await.expect("cold Verify run");
    assert_eq!(cold.report.passed, 2);
    assert_eq!(cold.report.session_finalization_required, Some(true));
    assert_eq!(cold.cache_seeded, 0);
    let warm = execute_unified_run(&opts).await.expect("warm Verify run");
    assert_eq!(warm.report.tests_cached, 0);
    assert_eq!(warm.report.passed, 2);

    fs::write(&dependency, "VALUE = 2\n").expect("change dependency");
    let edited = execute_unified_run(&opts)
        .await
        .expect("run after dependency edit");
    assert_eq!(edited.report.failed, 1);
    assert_eq!(edited.report.tests_cached, 0);
    assert!(edited.report.results.iter().any(|row| {
        row.nodeid == "tests/test_completion.py::test_dependency"
            && row.outcome == pyrn_core::TestOutcome::Failed
    }));

    fs::write(&dependency, "VALUE = 1\n").expect("restore dependency");
    for args in [vec!["--inline-snapshot=report".to_owned()], Vec::new()] {
        opts.run.extra_pytest_args = args;
        for _ in 0..2 {
            let run = execute_unified_run(&opts)
                .await
                .expect("run reporting profile");
            assert_eq!(run.report.passed, 2);
            assert_eq!(run.report.tests_cached, 0);
            assert_eq!(run.report.session_finalization_required, Some(true));
        }
    }

    opts.run.extra_pytest_args = vec!["--inline-snapshot=disable".to_owned()];
    for conftest in [
        r#"import pytest
from inline_snapshot.pytest_plugin import state

@pytest.fixture(scope="session", autouse=True)
def completion_diagnostic():
    yield
    state().disable_reason = "ci"
"#,
        r#"from inline_snapshot._core._snapshot_session import SnapshotSession

original_report = SnapshotSession.show_report

def replaced_report(self, console, **kwargs):
    return original_report(self, console, **kwargs)

SnapshotSession.show_report = replaced_report
"#,
        r#"import threading

finished = threading.Event()
background = threading.Thread(target=finished.wait, daemon=True)

def pytest_configure():
    background.start()

def pytest_unconfigure():
    finished.set()
    background.join()
"#,
    ] {
        fs::write(repo.join("conftest.py"), conftest).expect("change session completion");
        for _ in 0..2 {
            let run = execute_unified_run(&opts)
                .await
                .expect("run with a changed completion path");
            assert_eq!(run.report.passed, 2);
            assert_eq!(run.report.tests_cached, 0);
            assert_eq!(run.report.session_finalization_required, Some(true));
        }
    }
}

#[tokio::test]
async fn anyio_shutdown_before_inline_snapshot_completion() {
    let required = std::env::var_os("PYRN_REQUIRE_ANYIO_SHUTDOWN_TESTS").is_some();
    let python = test_python().filter(|python| {
        Command::new(python)
            .args([
                "-c",
                r#"import sys
from importlib.metadata import version
assert sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 12)
assert version("pytest") == "9.1.1" and version("pluggy") == "1.6.0"
assert version("inline-snapshot") == "0.37.0" and version("rich") == "14.3.2"
assert version("anyio") == "4.16.0"
"#,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    assert!(
        !required || python.is_some(),
        "AnyIO shutdown requires CPython 3.12, pytest 9.1.1, pluggy 1.6.0, inline-snapshot 0.37.0, Rich 14.3.2 and AnyIO 4.16.0"
    );
    let Some(python) = python else { return };
    let temp = tempfile::tempdir().expect("test directory");
    let setup = r#"import asyncio
import time
from collections import deque
from anyio._backends._asyncio import WorkerThread

async def parked_worker():
    worker = WorkerThread(asyncio.current_task(), set(), deque())
    worker.daemon = True
    worker.start()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        with worker.queue.mutex:
            if worker.queue.not_empty._waiters:
                return worker
        await asyncio.sleep(0.001)
    raise AssertionError("AnyIO worker never entered Queue.get")
"#;

    // Even with a stopped AnyIO worker, a plugin can still change its report.
    let stop_before_completion = r#"
def test_shutdown():
    from inline_snapshot._core._snapshot_session import SnapshotSession
    original = SnapshotSession.show_report
    def replacement(self, *args, **kwargs):
        return original(self, *args, **kwargs)

    worker = asyncio.run(parked_worker())
    worker.stop()
    worker.join(5)
    assert not worker.is_alive()
    if CHANGE_REPORT:
        SnapshotSession.show_report = replacement
"#;

    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "",
        "from dependency import VALUE\n\ndef test_dependency():\n    assert VALUE == 1\n",
    );
    let dependency = repo.join("dependency.py");
    fs::write(&dependency, "VALUE = 1\n").unwrap();
    fs::write(
        repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert 6 * 7 == 42\n",
    )
    .unwrap();
    let worker_test = repo.join("tests/test_worker.py");
    let mut opts = options(&repo, &temp.path().join("cache"), &python, false);
    opts.run.trace_granularity = "symbol".to_owned();
    opts.run.env_overrides.extend([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        (
            "PYTEST_PLUGINS".to_owned(),
            "inline_snapshot.pytest_plugin".to_owned(),
        ),
        (
            "PYTEST_ADDOPTS".to_owned(),
            pyrn_runner::ENV_REMOVE_SENTINEL.to_owned(),
        ),
        ("GITHUB_ACTIONS".to_owned(), "true".to_owned()),
    ]);
    opts.run.extra_pytest_args = vec!["--inline-snapshot=disable".to_owned()];
    fs::write(
        &worker_test,
        format!("{setup}\nCHANGE_REPORT = False\n{stop_before_completion}"),
    )
    .unwrap();
    let cold = execute_unified_run(&opts).await.expect("stop notified");
    assert_eq!(cold.report.passed, 3, "{cold:?}");
    assert_eq!(cold.report.session_finalization_required, Some(true));
    assert_eq!(cold.cache_seeded, 0);
    let warm = execute_unified_run(&opts).await.expect("warm run");
    assert_eq!(warm.report.tests_cached, 0, "{warm:?}");
    assert_eq!(warm.report.passed, 3, "{warm:?}");
    fs::write(&dependency, "VALUE = 2\n").unwrap();
    let edited = execute_unified_run(&opts).await.expect("edited dependency");
    assert!(
        edited.report.results.iter().any(|r| {
            r.nodeid.ends_with("::test_dependency") && r.outcome == pyrn_core::TestOutcome::Failed
        }),
        "{edited:?}"
    );
    assert!(
        edited.report.results.iter().any(|r| {
            r.nodeid.ends_with("::test_independent") && r.outcome == pyrn_core::TestOutcome::Passed
        }),
        "{edited:?}"
    );

    // Both a changed hook after shutdown and a live AnyIO worker still
    // require the complete session, including the independent cases.
    fs::write(&dependency, "VALUE = 1\n").unwrap();
    let persistent = r#"
def test_persistent():
    import atexit
    worker = asyncio.run(parked_worker())
    atexit.register(worker.stop)
"#;
    for (label, source) in [
        (
            "changed-report",
            format!("{setup}\nCHANGE_REPORT = True\n{stop_before_completion}"),
        ),
        ("persistent", format!("{setup}\n{persistent}")),
    ] {
        fs::write(&worker_test, source).unwrap();
        opts.run.cache_dir = Some(temp.path().join(label));
        let active = execute_unified_run(&opts)
            .await
            .expect("completion control");
        assert_eq!(active.report.passed, 3, "{label}: {active:?}");
        assert_eq!(
            active.report.session_finalization_required,
            Some(true),
            "{label}"
        );
        assert_eq!(
            (active.cache_seeded, active.report.tests_cached),
            (0, 0),
            "{label}"
        );
    }
}

#[tokio::test]
async fn tmp_path_teardown_cannot_skip_plugin_completion() {
    disabled_logfire_cache_round_trip(true).await;
}

async fn disabled_logfire_cache_round_trip(use_tmp_path: bool) {
    let Some(python) = test_python() else {
        return;
    };

    let temp = tempfile::tempdir().unwrap();
    let user_base = temp.path().join("userbase");
    let output = Command::new(&python)
        .env("PYTHONUSERBASE", &user_base)
        .args(["-c", "import site; print(site.getusersitepackages())"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let site = Path::new(std::str::from_utf8(&output.stdout).unwrap().trim());
    let plugin = site.join("logfire/_internal/integrations/pytest.py");
    fs::create_dir_all(plugin.parent().unwrap()).unwrap();
    for package in [
        "logfire",
        "logfire/_internal",
        "logfire/_internal/integrations",
    ] {
        fs::write(site.join(package).join("__init__.py"), "").unwrap();
    }
    fs::write(
        &plugin,
        r#"def pytest_addoption(parser):
    parser.addoption('--no-logfire', action='store_true', default=False)

def _is_enabled(config):
    if config.getoption('--no-logfire', default=False):
        return False
    return True

def pytest_sessionfinish(session, exitstatus):
    if not _is_enabled(session.config):
        return
    session.exitstatus = 1
"#,
    )
    .unwrap();

    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let test_args = if use_tmp_path {
        "request, tmp_path"
    } else {
        "request"
    };
    let tests = format!(
        r#"from dependency import value

def test_dependency({test_args}):
    if value() == 333:
        request.config.option.no_logfire = False
    assert value() in (1, 333)
"#
    );
    fixture(&repo, "", &tests);
    let dep = repo.join("dependency.py");
    fs::write(&dep, "def value():\n    return 1\n").unwrap();
    fs::write(
        repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();
    let mut opts = options(&repo, &cache, &python, false);
    opts.run.extra_pytest_args.push("--no-logfire".to_owned());
    opts.run.env_overrides.extend([
        (
            "PYTHONUSERBASE".to_owned(),
            user_base.to_string_lossy().into_owned(),
        ),
        ("PYTHONPATH".to_owned(), site.to_string_lossy().into_owned()),
        (
            "PYTEST_PLUGINS".to_owned(),
            "logfire._internal.integrations.pytest".to_owned(),
        ),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
    ]);

    let cold = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        cold.report.session_finalization_required,
        Some(true),
        "{cold:?}"
    );
    assert_eq!(
        (cold.report.exit_code, cold.cache_seeded),
        (0, 0),
        "{cold:?}"
    );
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(warm.report.tests_cached, 0, "{warm:?}");
    assert_eq!(warm.report.passed, 2, "{warm:?}");

    fs::write(&dep, "def value():\n    return 22\n").unwrap();
    let changed = execute_unified_run(&opts).await.unwrap();
    assert_eq!(changed.report.exit_code, 1, "{changed:?}");
    assert_eq!(changed.report.tests_cached, 0, "{changed:?}");
    assert!(
        changed.report.results.iter().any(|r| {
            r.nodeid.ends_with("::test_dependency") && r.outcome == pyrn_runner::TestOutcome::Failed
        }),
        "{changed:?}"
    );
    assert!(
        changed.report.results.iter().any(|r| {
            r.nodeid.ends_with("::test_independent")
                && r.outcome == pyrn_runner::TestOutcome::Passed
        }),
        "{changed:?}"
    );

    fs::write(&dep, "def value():\n    return 333\n").unwrap();
    let activated = execute_unified_run(&opts).await.unwrap();
    assert_failure(&activated, 1);
    assert_eq!(activated.report.passed, 2, "{activated:?}");

    fs::write(&dep, "def value():\n    return 1\n").unwrap();
    opts.run.extra_pytest_args.clear();
    let active = execute_unified_run(&opts).await.unwrap();
    assert_failure(&active, 1);
    assert_eq!(active.report.passed, 2, "{active:?}");

    if use_tmp_path {
        fs::write(
            repo.join("conftest.py"),
            r#"def pytest_fixture_post_finalizer(fixturedef, request):
    if fixturedef.argname == 'tmp_path_factory':
        request.config.option.no_logfire = False
"#,
        )
        .unwrap();
        opts.run.extra_pytest_args.push("--no-logfire".to_owned());
        let custom = execute_unified_run(&opts).await.unwrap();
        assert_failure(&custom, 1);
        assert_eq!(custom.report.passed, 2, "{custom:?}");
    }
}

#[tokio::test]
async fn sessionfinish_exitstatus_changes_match_pytest_failure_and_receipt() {
    let Some(python) = test_python() else {
        return;
    };
    for status in [0, 1, 3, 4, 5] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let cache = temp.path().join("cache");
        fixture(
            &repo,
            &format!(
                "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = {status}\n"
            ),
            "def test_pass():\n    assert True\n",
        );
        assert_eq!(pytest_status(&repo, &python), status);
        let out = execute_unified_run(&options(&repo, &cache, &python, false))
            .await
            .unwrap();
        assert_eq!(out.report.passed, 1, "{out:?}");
        if status == 0 {
            assert_eq!(
                (out.report.exit_code, out.report.errors, out.cache_seeded),
                (0, 0, 0),
                "{out:?}"
            );
            assert_eq!(out.report.session_finalization_required, Some(true));
        } else {
            assert_failure(&out, 1);
            assert!(out.report.results.iter().any(
                |row| row.nodeid.starts_with("<session teardown:")
                    && row.longrepr.as_deref().is_some_and(|message| {
                        message.contains(&format!("exit status from 0 to {status}"))
                    })
            ));
        }
    }
}

#[tokio::test]
async fn sessionfinish_exceptions_stay_errors_and_prior_test_failure_is_not_counted_twice() {
    let Some(python) = test_python() else {
        return;
    };
    for hook in [
        "def pytest_sessionfinish(session, exitstatus):\n    raise RuntimeError('completion rejected')\n",
        "import pytest\ndef pytest_sessionfinish(session, exitstatus):\n    pytest.exit('completion rejected', returncode=3)\n",
    ] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        fixture(&repo, hook, "def test_pass():\n    assert True\n");
        assert_ne!(pytest_status(&repo, &python), 0);
        let out = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
            .await
            .unwrap();
        assert_failure(&out, 1);
        assert!(out.report.results.iter().any(|row| {
            row.longrepr
                .as_deref()
                .is_some_and(|message| message.contains("completion rejected"))
        }));
    }
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "def pytest_sessionfinish(session, exitstatus):\n    assert exitstatus == 1\n",
        "def test_fail():\n    assert False\n",
    );
    assert_eq!(pytest_status(&repo, &python), 1);
    let out = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
        .await
        .unwrap();
    assert_failure(&out, 0);
    assert_eq!(
        (out.report.failed, out.report.results.len()),
        (1, 1),
        "{out:?}"
    );
}

#[tokio::test]
async fn completion_validation_cannot_be_skipped_by_test_or_empty_collection_cache() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let gate = temp.path().join("completion_status.txt");
    fs::write(&gate, "0").unwrap();
    fixture(
        &repo,
        &format!(
            "from pathlib import Path\ndef pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = int(Path({}).read_text())\n",
            serde_json::to_string(&gate.to_string_lossy()).unwrap()
        ),
        "def test_pass():\n    assert True\n",
    );
    let opts = options(&repo, &temp.path().join("cache"), &python, false);
    // External completion state changes with byte-for-byte identical test/config source.
    let pass = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (pass.report.exit_code, pass.report.passed, pass.cache_seeded),
        (0, 1, 0),
        "{pass:?}"
    );
    fs::write(&gate, "1").unwrap();
    for _ in 0..2 {
        let fail = execute_unified_run(&opts).await.unwrap();
        assert_failure(&fail, 1);
    }
    let mut deselected = opts.clone();
    deselected.run.keyword = Some("absent_name".to_owned());
    for status in ["0", "1", "1"] {
        fs::write(&gate, status).unwrap();
        let out = execute_unified_run(&deselected).await.unwrap();
        assert_eq!(
            (out.cache_seeded, out.report.empty_collection_cached),
            (0, 0),
            "{out:?}"
        );
        assert_eq!(out.report.total_collected, 0, "{out:?}");
        if status == "1" {
            assert_failure(&out, 1);
        }
    }
}

#[tokio::test]
async fn warm_completion_finishes_before_each_response_and_never_seeds_cas() {
    let Some(python) = test_python() else {
        return;
    };
    check_warm_completion(&python, false).await;
}

#[tokio::test]
async fn terminal_summary_validation_finishes_before_each_warm_response() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "def pytest_terminal_summary(terminalreporter, exitstatus, config):\n    raise RuntimeError('terminal summary rejected')\n",
        "def test_pass():\n    assert True\n",
    );
    assert_ne!(pytest_status(&repo, &python), 0);
    let cold = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
        .await
        .unwrap();
    assert_failure(&cold, 1);
    assert!(cold.report.results.iter().any(|row| {
        row.longrepr
            .as_deref()
            .is_some_and(|message| message.contains("terminal summary rejected"))
    }));
    check_warm_completion(&python, true).await;
}

async fn check_warm_completion(python: &str, terminal_summary: bool) {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let gate = temp.path().join("completion_status.txt");
    let log = temp.path().join("completion_log.txt");
    let hook = if terminal_summary {
        "def pytest_terminal_summary(terminalreporter, exitstatus, config):"
    } else {
        "def pytest_sessionfinish(session, exitstatus):"
    };
    let finish = if terminal_summary {
        "if status:\n        raise RuntimeError('terminal summary rejected')"
    } else {
        "session.exitstatus = status"
    };
    fixture(
        &repo,
        &format!(
            "from pathlib import Path\n{hook}\n    with open({}, 'a') as stream:\n        stream.write('finished\\n')\n    status = int(Path({}).read_text())\n    {finish}\n",
            serde_json::to_string(&log.to_string_lossy()).unwrap(),
            serde_json::to_string(&gate.to_string_lossy()).unwrap()
        ),
        "def test_pass():\n    assert True\n",
    );
    fs::write(&gate, "0").unwrap();
    let cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.unwrap();
    });
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&repo, python, SlotRole::Verify, Some(&cache)).await
            && workers_total > 0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "daemon did not become ready");
    let opts = options(&repo, &cache, python, true);
    for (index, status) in ["0", "1", "0"].into_iter().enumerate() {
        fs::write(&gate, status).unwrap();
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!(
            fs::read_to_string(&log).unwrap().lines().count(),
            index + 1,
            "response preceded completion: {out:?}"
        );
        assert_eq!(
            (out.report.tests_cached, out.cache_seeded),
            (0, 0),
            "{out:?}"
        );
        assert_eq!(out.report.session_finalization_required, Some(true));
        if status == "1" {
            assert_failure(&out, 1);
        } else {
            assert_eq!(
                (out.report.exit_code, out.report.passed, out.report.errors),
                (0, 1, 0),
                "{out:?}"
            );
        }
    }
    daemon_stop(&repo, python, SlotRole::Verify, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fs::read_to_string(&log).unwrap().lines().count(),
        3,
        "sessions should finalize exactly once"
    );
}

#[tokio::test]
async fn unfinished_session_completion_times_out_to_an_error() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fixture(
        &repo,
        "import time\ndef pytest_sessionfinish(session, exitstatus):\n    time.sleep(60)\n",
        "def test_pass():\n    assert True\n",
    );
    let out = execute_unified_run(&options(&repo, &temp.path().join("cache"), &python, false))
        .await
        .unwrap();
    assert_failure(&out, 1);
    assert!(out.report.results.iter().any(|row| {
        row.longrepr
            .as_deref()
            .is_some_and(|message| message.contains("session shutdown timed out"))
    }));
}

#[tokio::test]
async fn warm_finalized_daemon_refills_pool_after_response_without_extra_sessionfinish() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    let log = temp.path().join("completion_log.txt");
    let pid_file = temp.path().join("worker_pid.txt");
    fixture(
        &repo,
        &format!(
            "from pathlib import Path\ndef pytest_sessionfinish(session, exitstatus):\n    with open({}, 'a', encoding='utf-8') as stream:\n        stream.write('finished\\n')\n",
            serde_json::to_string(&log.to_string_lossy()).unwrap(),
        ),
        &format!(
            "import os\nfrom pathlib import Path\ndef test_pass():\n    Path({}).write_text(str(os.getpid()), encoding='utf-8')\n    assert True\n",
            serde_json::to_string(&pid_file.to_string_lossy()).unwrap(),
        ),
    );
    let cfg = DaemonServeConfig {
        project_root: repo.clone(),
        python_exe: python.to_owned(),
        config_file: None,
        markers: None,
        workers: Some(2),
        role: SlotRole::Verify,
        cache_dir: Some(cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(cfg).await.unwrap();
    });
    let wait_workers = |expected: usize| {
        let repo = repo.clone();
        let python = python.clone();
        let cache = cache.clone();
        async move {
            for _ in 0..120 {
                if let Ok(DaemonResponse::Status { workers_total, .. }) =
                    daemon_status(&repo, &python, SlotRole::Verify, Some(&cache)).await
                    && workers_total == expected
                {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(wait_workers(2).await, "daemon did not reach 2 warm workers");

    let mut opts = options(&repo, &cache, &python, true);
    opts.run.workers = Some(2);

    // Run 1: 1 test file on 2 workers -> only the active worker finalizes `pytest_sessionfinish`.
    let out1 = execute_unified_run(&opts).await.unwrap();
    assert_eq!(out1.report.exit_code, 0, "{out1:?}");
    assert_eq!(out1.report.session_finalization_required, Some(true));
    assert_eq!(out1.cache_seeded, 0, "{out1:?}");
    assert_eq!(
        fs::read_to_string(&log).unwrap().lines().count(),
        1,
        "idle sibling worker must not emit a duplicate pytest_sessionfinish"
    );
    let pid1 = fs::read_to_string(&pid_file).unwrap().trim().to_owned();

    // Background post-response refill restores both warm workers without a new client request.
    assert!(
        wait_workers(2).await,
        "daemon did not refill warm workers in the background after finalization"
    );

    // Run 2 executes immediately on the pre-warmed replacement pool (`pool_ready_ms == 0`).
    let out2 = execute_unified_run(&opts).await.unwrap();
    assert_eq!(out2.report.exit_code, 0, "{out2:?}");
    assert_eq!(out2.report.session_finalization_required, Some(true));
    assert_eq!(
        out2.report.pool_ready_ms, 0,
        "expected pre-warmed replacement pool on run 2: {out2:?}"
    );
    assert_eq!(fs::read_to_string(&log).unwrap().lines().count(), 2);
    let pid2 = fs::read_to_string(&pid_file).unwrap().trim().to_owned();
    assert_ne!(pid1, pid2, "run 1 worker must have exited on finalization");

    // Wait for standby refill again, then stop daemon; unused standby workers must not finalize.
    assert!(
        wait_workers(2).await,
        "daemon did not refill warm workers after run 2"
    );
    daemon_stop(&repo, &python, SlotRole::Verify, Some(&cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        fs::read_to_string(&log).unwrap().lines().count(),
        2,
        "unused standby workers discarded on daemon stop must not fire pytest_sessionfinish"
    );
}

#[tokio::test]
async fn benign_inactive_site_plugins_skip_finalization_while_active_and_spoofed_finalize() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let site_dir = temp.path().join("fake_site");
    let repo_dir = temp.path().join("fake_repo");
    fs::create_dir_all(site_dir.join("pytest_codspeed")).unwrap();
    fs::create_dir_all(site_dir.join("pytest_run_parallel")).unwrap();
    fs::create_dir_all(site_dir.join("pytest_benchmark")).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    fs::write(
        site_dir.join("pytest_pretty.py"),
        "end_time = 0\ndef pytest_sessionfinish(session, exitstatus):\n    global end_time\n    end_time = 1\n",
    )
    .unwrap();
    fs::write(
        site_dir.join("pytest_examples.py"),
        "summary = None\ndef pytest_terminal_summary():\n    if summary:\n        print(summary)\n",
    )
    .unwrap();
    fs::write(site_dir.join("pytest_codspeed/__init__.py"), "").unwrap();
    fs::write(
        site_dir.join("pytest_codspeed/plugin.py"),
        "class _State:\n    is_codspeed_enabled = False\n_state = _State()\ndef get_plugin(config):\n    return _state\ndef pytest_sessionfinish(session, exitstatus):\n    pass\n",
    )
    .unwrap();
    fs::write(site_dir.join("pytest_run_parallel/__init__.py"), "").unwrap();
    fs::write(
        site_dir.join("pytest_run_parallel/plugin.py"),
        "workers = 1\ndef get_configured_num_workers(config):\n    return workers\ndef pytest_terminal_summary(terminalreporter, exitstatus, config):\n    pass\n",
    )
    .unwrap();
    fs::write(site_dir.join("pytest_benchmark/__init__.py"), "").unwrap();
    fs::write(
        site_dir.join("pytest_benchmark/session.py"),
        "class BenchmarkSession:\n    def __init__(self):\n        self.benchmarks = []\n        self.groups = None\n        self.performance_regressions = []\n        self.disabled = True\n        self.save = None\n        self.autosave = None\n        self.json = None\n",
    )
    .unwrap();
    fs::write(
        site_dir.join("pytest_benchmark/plugin.py"),
        "def pytest_sessionfinish(session, exitstatus):\n    pass\ndef pytest_terminal_summary(terminalreporter):\n    pass\n",
    )
    .unwrap();
    fs::write(
        site_dir.join("unknown_plug.py"),
        "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 1\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("pytest_pretty.py"),
        "def pytest_sessionfinish(session, exitstatus):\n    session.exitstatus = 1\n",
    )
    .unwrap();

    let worker_script = Path::new(env!("CARGO_MANIFEST_DIR")).join("python/pyrn_worker.py");
    let probe = r#"
import functools, importlib, importlib.util, os, sys, types
from types import SimpleNamespace

worker_path, site_dir, repo_dir = sys.argv[1], sys.argv[2], sys.argv[3]
spec = importlib.util.spec_from_file_location("pyrn_worker_probe", worker_path)
pw = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pw)

t_site = (os.path.realpath(site_dir),)
root_s = os.path.realpath(repo_dir) + os.sep
root_l = root_s.lower()
import _pytest
t_pytest = os.path.realpath(os.path.dirname(_pytest.__file__))

def make_cfg(sf_fns=(), ts_fns=(), bs=None):
    class _Hook:
        def __init__(self, fns):
            self._impls = [SimpleNamespace(function=f) for f in fns]
        def get_hookimpls(self):
            return self._impls
    cfg = SimpleNamespace(
        hook=SimpleNamespace(
            pytest_sessionfinish=_Hook(sf_fns),
            pytest_terminal_summary=_Hook(ts_fns),
        )
    )
    if bs is not None:
        cfg._benchmarksession = bs
    return cfg

sys.path.insert(0, site_dir)
import pytest_pretty, pytest_examples
import pytest_codspeed.plugin as cs
import pytest_run_parallel.plugin as rp
import pytest_benchmark.plugin as bm
from pytest_benchmark.session import BenchmarkSession
import unknown_plug

bs = BenchmarkSession()
all_benign = make_cfg(
    sf_fns=(pytest_pretty.pytest_sessionfinish, cs.pytest_sessionfinish, bm.pytest_sessionfinish),
    ts_fns=(pytest_examples.pytest_terminal_summary, rp.pytest_terminal_summary, bm.pytest_terminal_summary),
    bs=bs,
)
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is False

# Active pytest-examples summary -> must finalize
pytest_examples.summary = "updated 1 example"
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is True
pytest_examples.summary = None

# Active pytest-codspeed -> must finalize
cs._state.is_codspeed_enabled = True
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is True
cs._state.is_codspeed_enabled = False

# Active pytest-run-parallel (>1 worker) -> must finalize
rp.workers = 4
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is True
rp.workers = 1

# pytest-benchmark enabled without save/benchmarks -> benign
bs.disabled = False
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is False
# pytest-benchmark enabled with save option -> must finalize
bs.save = "baseline"
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is True
bs.save = None
# pytest-benchmark with executed benchmark -> must finalize
bs.benchmarks.append(object())
assert pw._session._requires_session_finalization(all_benign, t_pytest, t_site, root_s, root_l) is True
bs.benchmarks.clear()
# pytest-benchmark subclass spoof -> must finalize
class CustomBS(BenchmarkSession):
    pass
spoof_bs = make_cfg(sf_fns=(bm.pytest_sessionfinish,), bs=CustomBS())
assert pw._session._requires_session_finalization(spoof_bs, t_pytest, t_site, root_s, root_l) is True

# Wrapped hook -> must finalize
@functools.wraps(pytest_pretty.pytest_sessionfinish)
def wrapped(session, exitstatus):
    return pytest_pretty.pytest_sessionfinish(session, exitstatus)
wrapped.__module__ = "pytest_pretty"
assert pw._session._requires_session_finalization(make_cfg(sf_fns=(wrapped,)), t_pytest, t_site, root_s, root_l) is True

# Unknown site-packages plugin -> must finalize
assert pw._session._requires_session_finalization(make_cfg(sf_fns=(unknown_plug.pytest_sessionfinish,)), t_pytest, t_site, root_s, root_l) is True

# Repo-local spoof with matching module name -> must finalize (even if site_dir == repo_dir)
spoof_spec = importlib.util.spec_from_file_location("pytest_pretty", os.path.join(repo_dir, "pytest_pretty.py"))
spoof_mod = importlib.util.module_from_spec(spoof_spec)
spoof_spec.loader.exec_module(spoof_mod)
assert pw._session._requires_session_finalization(make_cfg(sf_fns=(spoof_mod.pytest_sessionfinish,)), t_pytest, t_site, root_s, root_l) is True
assert pw._session._requires_session_finalization(make_cfg(sf_fns=(spoof_mod.pytest_sessionfinish,)), t_pytest, (os.path.realpath(repo_dir),), root_s, root_l) is True
print("PROBE_OK")
"#;
    let out = Command::new(&python)
        .args(["-c", probe])
        .arg(&worker_script)
        .arg(&site_dir)
        .arg(&repo_dir)
        .output()
        .expect("run benign plugin probe");
    assert!(
        out.status.success(),
        "probe failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("PROBE_OK"));

    // End-to-end warm daemon + CAS seeding with `pytest_pretty` installed in `PYTHONUSERBASE`
    // (`site.getusersitepackages()`): stays warm on run 2 AND seeds CAS on run 1.
    let user_base = temp.path().join("userbase");
    let user_site_out = Command::new(&python)
        .env("PYTHONUSERBASE", &user_base)
        .args(["-c", "import site; print(site.getusersitepackages())"])
        .output()
        .expect("query user site-packages");
    assert!(user_site_out.status.success());
    let user_site =
        Path::new(std::str::from_utf8(&user_site_out.stdout).unwrap().trim()).to_path_buf();
    fs::create_dir_all(&user_site).unwrap();
    fs::write(
        user_site.join("pytest_pretty.py"),
        "end_time = 0\ndef pytest_sessionfinish(session, exitstatus):\n    global end_time\n    end_time = 1\n",
    )
    .unwrap();

    let live_repo = temp.path().join("live_repo");
    let live_cache = temp.path().join("live_cache");
    fs::create_dir_all(live_repo.join("tests")).unwrap();
    fs::write(
        live_repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\n",
    )
    .unwrap();
    fs::write(
        live_repo.join("tests/test_pure.py"),
        "def test_pure():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();

    let mut env_overrides = std::collections::BTreeMap::new();
    env_overrides.insert(
        "PYTHONUSERBASE".to_owned(),
        user_base.to_string_lossy().into_owned(),
    );
    env_overrides.insert(
        "PYTHONPATH".to_owned(),
        user_site.to_string_lossy().into_owned(),
    );
    env_overrides.insert("PYTEST_PLUGINS".to_owned(), "pytest_pretty".to_owned());

    let dcfg = DaemonServeConfig {
        project_root: live_repo.clone(),
        python_exe: python.clone(),
        config_file: None,
        markers: None,
        workers: Some(1),
        role: SlotRole::Verify,
        cache_dir: Some(live_cache.clone()),
        sqlite_template: false,
        extra_pytest_args: Vec::new(),
    };
    let handle = tokio::spawn(async move {
        serve_daemon(dcfg).await.unwrap();
    });
    let mut ready = false;
    for _ in 0..100 {
        if let Ok(DaemonResponse::Status { workers_total, .. }) =
            daemon_status(&live_repo, &python, SlotRole::Verify, Some(&live_cache)).await
            && workers_total > 0
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ready, "live daemon did not become ready");

    let mut run_opts = options(&live_repo, &live_cache, &python, true);
    run_opts.run.env_overrides = env_overrides;

    let run1 = execute_unified_run(&run_opts).await.unwrap();
    assert_eq!(run1.report.exit_code, 0, "{run1:?}");
    assert_eq!(
        run1.report.session_finalization_required,
        Some(false),
        "benign pytest_pretty must not force session finalization: {run1:?}"
    );
    assert_eq!(
        run1.cache_seeded, 1,
        "benign pytest_pretty must not block CAS seeding: {run1:?}"
    );

    let mut nocache_opts = run_opts.clone();
    nocache_opts.cache = false;
    let run2 = execute_unified_run(&nocache_opts).await.unwrap();
    assert_eq!(run2.report.exit_code, 0, "{run2:?}");
    assert_eq!(run2.report.session_finalization_required, Some(false));
    assert_eq!(
        run2.report.pool_ready_ms, 0,
        "expected warm pool reuse on run 2 with pytest_pretty: {run2:?}"
    );

    daemon_stop(&live_repo, &python, SlotRole::Verify, Some(&live_cache))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), handle)
        .await
        .unwrap()
        .unwrap();
}
