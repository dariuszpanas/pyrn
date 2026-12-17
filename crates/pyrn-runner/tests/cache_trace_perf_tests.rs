//! Regression tests for issue #605: avoiding `sys.monitoring.events.CALL` overhead
//! during Django DB creation and statically/dynamically tainted tests under `--cache`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_runner::{RunConfig, TestOutcome, UnifiedRunOptions, execute_unified_run};

fn write_rel(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(path, content).expect("write test fixture");
}

fn test_python_312() -> Option<String> {
    let python = std::env::var("PYRN_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.to_owned());
    let output = Command::new(&python)
        .args([
            "-c",
            "import sys, pytest; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)",
        ])
        .output();
    if output.is_ok_and(|res| res.status.success()) {
        Some(python)
    } else {
        None
    }
}

fn django_python_312() -> Option<String> {
    let python = std::env::var("PYRN_TEST_PYTHON")
        .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.to_owned());
    let output = Command::new(&python)
        .args([
            "-c",
            "import sys, django, pytest, pytest_django; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)",
        ])
        .output();
    if output.is_ok_and(|res| res.status.success()) {
        Some(python)
    } else {
        assert!(
            std::env::var_os("PYRN_REQUIRE_DJANGO_TESTS").is_none(),
            "required Django 3.12+ test environment is unavailable in {python}"
        );
        None
    }
}

fn base_options(tmp: &Path, root: &Path, python: &str) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_owned(),
            python_exe: python.to_owned(),
            cache_dir: Some(tmp.join("cache")),
            workers: Some(1),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
            ..RunConfig::default()
        },
        ..UnifiedRunOptions::default()
    }
}

#[test]
fn without_active_tracer_and_without_call_monitoring_suspend_callbacks_reentrantly() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let third_party = tmp.path().join("site_pkg");
    write_rel(
        &third_party,
        "ext_dep.py",
        r#"import functools
import os

def call_loop(n):
    acc = 0
    for i in range(n):
        acc += _leaf(i)
    return acc

def _leaf(x):
    return x + 1

@functools.lru_cache(maxsize=16)
def cached_flag(key):
    return os.getenv(key, "unset")

def deferred_dep(key):
    return cached_flag(key)
"#,
    );
    write_rel(
        &repo,
        "app_mod.py",
        r#"import os
import ext_dep

def repo_work():
    return ext_dep.call_loop(5)

def read_env_and_file(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = fh.read().strip()
    return f"{os.getenv('PYRN_TEST_MIG_ENV', 'none')}:{data}"
"#,
    );
    write_rel(&repo, "data.txt", "hello\n");

    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = r#"import os
import sys
from pathlib import Path
from types import SimpleNamespace

repo = Path(sys.argv[1])
site_pkg = Path(sys.argv[2])
sys.path.insert(0, str(repo))
sys.path.insert(0, str(site_pkg))

import pyrn_worker
import app_mod
import ext_dep

trace_mod = pyrn_worker._trace_support()
tracer = trace_mod._WorkerTracer(repo, granularity="symbol")
item = SimpleNamespace(
    path=repo / "test_demo.py",
    nodeid="test_demo.py::test_demo",
    iter_markers=lambda: [],
    fixturenames=(),
)

# Count actual CPython sys.monitoring callbacks on both PY_START and CALL.
counts = {"start": 0, "call": 0}
orig_start = tracer._on_start
orig_call = tracer._calls.on_call

def counted_start(code, offset):
    counts["start"] += 1
    return orig_start(code, offset)

def counted_call(code, offset, callable_obj, arg0):
    counts["call"] += 1
    return orig_call(code, offset, callable_obj, arg0)

tracer._on_start = counted_start
tracer._calls.on_call = counted_call

tracer.install()
try:
    slot = tracer.tool_id
    assert slot is not None
    ev = sys.monitoring.events

    def peek_cb(s, e):
        prev = sys.monitoring.register_callback(s, e, None)
        if prev is not None:
            sys.monitoring.register_callback(s, e, prev)
        return prev

    tracer.begin_test(item)
    # Prime local CALL monitoring on ext_dep.call_loop and verify callbacks fire.
    app_mod.repo_work()
    assert id(ext_dep.call_loop.__code__) in tracer._calls.armed
    counts["start"] = 0
    counts["call"] = 0
    ext_dep.call_loop(20)
    assert counts["call"] > 0, f"expected CALL callbacks on armed code, got {counts}"

    # 1. Nested _without_active_tracer() must suppress ALL PY_START and CALL callbacks
    #    even for previously CALL-armed code objects, and restore cleanly only at depth 0.
    with pyrn_worker._without_active_tracer():
        counts["start"] = 0
        counts["call"] = 0
        assert trace_mod._ACTIVE_TRACER is None
        assert sys.monitoring.get_events(slot) == 0
        assert peek_cb(slot, ev.PY_START) is None
        assert peek_cb(slot, ev.CALL) is None
        assert peek_cb(slot, ev.PY_RETURN) is None
        assert peek_cb(slot, ev.PY_RESUME) is None
        ext_dep.call_loop(50)
        app_mod.repo_work()
        with pyrn_worker._without_active_tracer():
            assert trace_mod._ACTIVE_TRACER is None
            assert peek_cb(slot, ev.CALL) is None
            ext_dep.call_loop(50)
        # Still inside outer context: callbacks must remain suppressed!
        assert trace_mod._ACTIVE_TRACER is None
        assert peek_cb(slot, ev.CALL) is None
        ext_dep.call_loop(50)
        assert counts == {"start": 0, "call": 0}, f"callbacks fired inside _without_active_tracer: {counts}"
    assert trace_mod._ACTIVE_TRACER is tracer
    assert peek_cb(slot, ev.PY_START) is counted_start
    assert peek_cb(slot, ev.CALL) is counted_call
    # Restored CALL monitoring must fire again on the previously armed code object!
    counts["call"] = 0
    ext_dep.call_loop(10)
    assert counts["call"] > 0, f"CALL callbacks did not resume after _without_active_tracer: {counts}"

    # 2. Nested _without_call_monitoring() suppresses CALL/PY_RETURN/PY_RESUME completely
    #    while still recording repo PY_START, audit file reads, and os.environ reads.
    os.environ["PYRN_TEST_MIG_ENV"] = "val1"
    with pyrn_worker._without_call_monitoring():
        counts["call"] = 0
        assert trace_mod._ACTIVE_TRACER is tracer
        assert peek_cb(slot, ev.CALL) is None
        assert peek_cb(slot, ev.PY_RETURN) is None
        assert peek_cb(slot, ev.PY_RESUME) is None
        assert peek_cb(slot, ev.PY_START) == tracer._on_start_repo_only
        ext_dep.call_loop(50)
        # Calling a new non-project function during repo_only returns DISABLE,
        # which must be cleared by restart_events() on exit.
        ext_dep.deferred_dep("PYRN_TEST_DEP_ENV")
        with pyrn_worker._without_call_monitoring():
            assert peek_cb(slot, ev.CALL) is None
            val = app_mod.read_env_and_file(repo / "data.txt")
            assert val == "val1:hello"
        assert peek_cb(slot, ev.CALL) is None
        assert counts["call"] == 0, f"CALL fired during _without_call_monitoring: {counts}"
    assert "app_mod.py" in tracer.active.executed_py_files
    assert "app_mod.py::read_env_and_file" in tracer.active.executed_symbols
    assert "data.txt" in tracer.active.read_assets
    assert "PYRN_TEST_MIG_ENV" in tracer.active.env_vars_read
    # After exit, CALL monitoring is restored AND restart_events() allows observing
    # non-project functions that were DISABLEd during repo_only.
    assert peek_cb(slot, ev.CALL) is counted_call
    counts["call"] = 0
    ext_dep.deferred_dep("PYRN_TEST_DEP_ENV")
    assert id(ext_dep.deferred_dep.__code__) in tracer._calls.armed
    assert counts["call"] > 0, f"expected restored CALL after repo_only exit: {counts}"

    # 3. Calling uninstall() inside _without_active_tracer() must not crash or re-enable.
    with pyrn_worker._without_active_tracer():
        tracer.uninstall()
    assert tracer.tool_id is None
    assert trace_mod._ACTIVE_TRACER is None
    assert not any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))

    # 4. Fake SimpleNamespace tracer (as used by unit tests) must still work safely.
    fake = SimpleNamespace(active=SimpleNamespace(env_vars_read=set()), collect_cap=None)
    trace_mod._ACTIVE_TRACER = fake
    with pyrn_worker._without_active_tracer():
        assert trace_mod._ACTIVE_TRACER is None
    assert trace_mod._ACTIVE_TRACER is fake
    trace_mod._ACTIVE_TRACER = None
finally:
    tracer.uninstall()
"#;
    let output = Command::new(&python)
        .current_dir(crate_dir.join("python"))
        .args(["-B", "-c", script])
        .arg(&repo)
        .arg(&third_party)
        .output()
        .expect("run python monitoring suspension test");
    assert!(
        output.status.success(),
        "python test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn django_create_without_template_suspends_call_monitoring_while_preserving_cache_soundness()
{
    let Some(python) = django_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");

    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\n",
    );
    write_rel(
        &repo,
        "settings.py",
        r#"SECRET_KEY = "test-secret-key"
USE_TZ = True
INSTALLED_APPS = ["shop"]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
"#,
    );
    write_rel(&repo, "shop/__init__.py", "");
    write_rel(
        &repo,
        "shop/models.py",
        r#"from django.db import models

class Item(models.Model):
    title = models.CharField(max_length=128)

    class Meta:
        app_label = "shop"
"#,
    );
    write_rel(&repo, "shop/migrations/__init__.py", "");
    write_rel(
        &repo,
        "shop/migrations/0001_initial.py",
        r#"import os
import sys
from django.db import migrations, models

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _run_sql_seed(apps, schema_editor):
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    assert len(slots) == 1, f"expected active worker tracer during migration, got {slots}"
    slot = slots[0]
    ev = sys.monitoring.events
    call_cb = _peek_cb(slot, ev.CALL)
    ret_cb = _peek_cb(slot, ev.PY_RETURN)
    res_cb = _peek_cb(slot, ev.PY_RESUME)
    assert call_cb is None, "CALL monitoring must be suspended during create_without_template"
    assert ret_cb is None, "PY_RETURN monitoring must be suspended during create_without_template"
    assert res_cb is None, "PY_RESUME monitoring must be suspended during create_without_template"
    with open("shop/migrations/0001_seed.sql", encoding="utf-8") as fh:
        seed_val = fh.read().strip()
    tag = os.environ.get("PYRN_MIG_SEED_TAG", "tag-a")
    title = f"{tag}:{seed_val}:call={call_cb is not None},ret={ret_cb is not None},res={res_cb is not None}"
    with schema_editor.connection.cursor() as cur:
        cur.execute("INSERT INTO shop_item (title) VALUES (%s)", [title])

class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.CreateModel(
            name="Item",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("title", models.CharField(max_length=128)),
            ],
        ),
        migrations.RunPython(_run_sql_seed),
    ]
"#,
    );
    write_rel(&repo, "shop/migrations/0001_seed.sql", "v1\n");
    write_rel(
        &repo,
        "tests/test_shop.py",
        r#"import sys
import pytest
from shop.models import Item

@pytest.mark.django_db
def test_seeded_item():
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    assert len(slots) == 1, f"expected restored tracer in cacheable test body, got {slots}"
    prev = sys.monitoring.register_callback(slots[0], sys.monitoring.events.CALL, None)
    if prev is not None:
        sys.monitoring.register_callback(slots[0], sys.monitoring.events.CALL, prev)
    assert prev is not None
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["tag-a:v1:call=False,ret=False,res=False"], titles
"#,
    );

    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            cache_dir: Some(tmp.path().join("cache")),
            workers: Some(1),
            sqlite_template: true,
            env_overrides: [("PYRN_MIG_SEED_TAG".into(), "tag-a".into())].into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let run1 = execute_unified_run(&opts).await.expect("cold django run");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.report.passed, 1, "{:?}", run1.report.results);
    let trace = run1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_shop.py::test_seeded_item")
        .expect("trace for django_db test");
    assert!(
        trace
            .read_assets
            .iter()
            .any(|p| p == "shop/migrations/0001_seed.sql"),
        "migration SQL asset read must remain captured for soundness: {trace:?}"
    );
    assert!(
        trace.env_vars_read.iter().any(|k| k == "PYRN_MIG_SEED_TAG"),
        "migration env var read must remain captured for soundness: {trace:?}"
    );

    // Django's MigrationLoader lists `shop/migrations`, so Run 1 records the directory
    // inventory in `dynamic_traces.json`, Run 2 certifies & seeds CAS, and Run 3 hits CAS.
    let seeded = if run1.cache_seeded == 1 {
        run1
    } else {
        let run2 = execute_unified_run(&opts)
            .await
            .expect("second django run to seed CAS");
        assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
        assert_eq!(
            run2.cache_seeded, 1,
            "cacheable django_db test must seed CAS once migration dirs are inventoried: tainted={}, bottlenecks={:?}",
            run2.report.tests_tainted, run2.report.bottlenecks
        );
        run2
    };
    let _ = seeded;
    let warm = execute_unified_run(&opts).await.expect("warm django run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);

    write_rel(&repo, "shop/migrations/0001_seed.sql", "v2\n");
    let sql_changed = execute_unified_run(&opts)
        .await
        .expect("sql-changed django run");
    assert_eq!(sql_changed.report.tests_cached, 0);
    assert_eq!(sql_changed.report.failed, 1);

    write_rel(&repo, "shop/migrations/0001_seed.sql", "v1\n");
    opts.run
        .env_overrides
        .insert("PYRN_MIG_SEED_TAG".into(), "tag-b".into());
    let env_changed = execute_unified_run(&opts)
        .await
        .expect("env-changed django run");
    assert_eq!(env_changed.report.tests_cached, 0);
    assert_eq!(env_changed.report.failed, 1);
}

#[tokio::test]
async fn permanently_tainted_suite_skips_tracing_under_cache_and_skips_call_under_tia_cache() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(&repo, "pyrn.toml", "tainted_markers = [\"django_db\"]\n");
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nmarkers =\n    no_cache: disable cache\n    django_db: db test\n",
    );
    write_rel(
        &repo,
        "helper.py",
        "def read_val(path):\n    return open(path).read().strip()\n",
    );
    write_rel(&repo, "asset.txt", "ok\n");
    write_rel(
        &repo,
        "test_tainted_suite.py",
        r#"import os
import sys
import pytest
from helper import read_val

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _monitoring_state():
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    if not slots:
        return ("none", False)
    slot = slots[0]
    has_call = _peek_cb(slot, sys.monitoring.events.CALL) is not None
    return ("installed", has_call)

@pytest.mark.no_cache
def test_no_cache_item():
    assert read_val("asset.txt") == "ok"
    expected = os.environ["EXPECT_MON"]
    tool_state, has_call = _monitoring_state()
    if expected == "off":
        assert tool_state == "none", (tool_state, has_call)
    elif expected == "no_call":
        assert tool_state == "installed" and not has_call, (tool_state, has_call)
    elif expected == "full":
        assert tool_state == "installed" and has_call, (tool_state, has_call)

@pytest.mark.django_db
def test_configured_tainted_marker():
    assert read_val("asset.txt") == "ok"
    expected = os.environ["EXPECT_MON"]
    tool_state, has_call = _monitoring_state()
    if expected == "off":
        assert tool_state == "none", (tool_state, has_call)
    elif expected == "no_call":
        assert tool_state == "installed" and not has_call, (tool_state, has_call)
    elif expected == "full":
        assert tool_state == "installed" and has_call, (tool_state, has_call)
"#,
    );

    // 1. `--cache` on 100% permanently statically tainted suite: zero sys.monitoring overhead.
    let mut cache_opts = base_options(tmp.path(), &repo, &python);
    cache_opts.cache = true;
    cache_opts
        .run
        .env_overrides
        .insert("EXPECT_MON".into(), "off".into());
    let cold_cache = execute_unified_run(&cache_opts).await.expect("cache run");
    assert_eq!(
        cold_cache.report.exit_code, 0,
        "{:?}",
        cold_cache.report.results
    );
    assert_eq!(cold_cache.report.passed, 2);
    assert_eq!(cold_cache.cache_seeded, 0);
    assert!(
        cold_cache.report.traces.is_empty(),
        "expected tracing skipped on 100% permanently tainted suite: {:?}",
        cold_cache.report.traces
    );

    // 2. `--tia --cache` on 100% permanently tainted suite: zero CALL overhead, TIA traces kept.
    let mut tia_opts = base_options(tmp.path(), &repo, &python);
    tia_opts.run.cache_dir = Some(tmp.path().join("cache_tia"));
    tia_opts.cache = true;
    tia_opts.tia = true;
    tia_opts.changed_files = vec!["test_tainted_suite.py".into()];
    tia_opts
        .run
        .env_overrides
        .insert("EXPECT_MON".into(), "no_call".into());
    let tia_run = execute_unified_run(&tia_opts).await.expect("tia cache run");
    assert_eq!(tia_run.report.exit_code, 0, "{:?}", tia_run.report.results);
    assert_eq!(tia_run.report.passed, 2);
    assert_eq!(
        tia_run.report.traces.len(),
        2,
        "TIA must still collect dynamic traces without CALL overhead: {:?}",
        tia_run.report.traces
    );
    assert!(
        tia_run.report.traces.iter().all(|tr| tr
            .executed_py_files
            .iter()
            .any(|p| p == "helper.py")
            && tr.read_assets.iter().any(|p| p == "asset.txt")),
        "repo PY_START and audit reads must still populate TIA traces: {:?}",
        tia_run.report.traces
    );

    // 3. Explicit `--trace` and `--trace-out` keep full CALL monitoring active.
    for with_trace_out in [false, true] {
        let mut trace_opts = base_options(tmp.path(), &repo, &python);
        trace_opts.run.cache_dir = Some(tmp.path().join(format!("cache_tr_{with_trace_out}")));
        trace_opts.cache = true;
        trace_opts.run.trace = !with_trace_out;
        if with_trace_out {
            trace_opts.trace_out = Some(tmp.path().join("explicit_trace.json"));
        }
        trace_opts
            .run
            .env_overrides
            .insert("EXPECT_MON".into(), "full".into());
        let tr_run = execute_unified_run(&trace_opts)
            .await
            .expect("explicit trace run");
        assert_eq!(tr_run.report.exit_code, 0, "{:?}", tr_run.report.results);
        assert_eq!(tr_run.report.traces.len(), 2);
    }

    // 4. Clearable static taint (uncalled helper with subprocess.run) must NOT skip tracing and must seed CAS.
    let clearable_repo = tmp.path().join("clearable_repo");
    write_rel(
        &clearable_repo,
        "external_helper.py",
        "import subprocess, sys\ndef run_external():\n    subprocess.run([sys.executable, '-V'], check=True)\n",
    );
    write_rel(
        &clearable_repo,
        "test_clearable.py",
        r#"from external_helper import run_external

def test_untaken_subprocess():
    if False:
        run_external()
    assert 2 + 2 == 4
"#,
    );
    let mut clear_opts = base_options(tmp.path(), &clearable_repo, &python);
    clear_opts.run.cache_dir = Some(tmp.path().join("cache_clearable"));
    clear_opts.cache = true;
    let c1 = execute_unified_run(&clear_opts)
        .await
        .expect("clearable cold");
    assert_eq!(c1.report.exit_code, 0, "{:?}", c1.report.results);
    assert_eq!(c1.cache_seeded, 1, "{:?}", c1.report.traces);
    let c2 = execute_unified_run(&clear_opts)
        .await
        .expect("clearable warm");
    assert_eq!(c2.report.exit_code, 0, "{:?}", c2.report.results);
    assert_eq!(c2.report.tests_cached, 1, "{:?}", c2.report.results);
}

#[tokio::test]
async fn mixed_suite_keeps_warm_cas_hits_and_suspends_monitoring_on_tainted_units_and_tail_items() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nmarkers =\n    no_cache: disable cache\n",
    );
    write_rel(
        &repo,
        "test_clean.py",
        r#"import sys

def test_pure_unit():
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    assert len(slots) == 1
    prev = sys.monitoring.register_callback(slots[0], sys.monitoring.events.CALL, None)
    if prev is not None:
        sys.monitoring.register_callback(slots[0], sys.monitoring.events.CALL, prev)
    assert prev is not None
    assert 6 * 7 == 42
"#,
    );
    write_rel(
        &repo,
        "test_tainted_file.py",
        r#"import sys
import pytest

@pytest.mark.no_cache
def test_always_tainted_file():
    for i in range(6):
        if sys.monitoring.get_tool(i) == "pyrn-worker-tia":
            for ev in (sys.monitoring.events.CALL, sys.monitoring.events.PY_START):
                prev = sys.monitoring.register_callback(i, ev, None)
                if prev is not None:
                    sys.monitoring.register_callback(i, ev, prev)
                assert prev is None
    assert True
"#,
    );
    write_rel(
        &repo,
        "test_single_mixed.py",
        r#"import subprocess
import sys
import pytest

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _callbacks_active():
    for i in range(6):
        if sys.monitoring.get_tool(i) == "pyrn-worker-tia":
            ev = sys.monitoring.events
            return (
                _peek_cb(i, ev.PY_START) is not None,
                _peek_cb(i, ev.CALL) is not None,
            )
    return (False, False)

def _trigger_subprocess():
    subprocess.run([sys.executable, "-c", "pass"], check=True)

def test_01_cacheable_head():
    assert _callbacks_active() == (True, True)
    assert 1 + 1 == 2

def test_02_dynamic_tainted_tail():
    # Last potentially-cacheable item: tainted dynamically on line 1; monitoring
    # suspends immediately for the remainder of the test.
    assert _callbacks_active() == (True, True)
    _trigger_subprocess()
    assert _callbacks_active() == (False, False)

@pytest.mark.no_cache
def test_03_static_tainted_tail():
    # Statically tainted tail item after last potentially-cacheable item:
    # monitoring is already suspended before the test body runs.
    assert _callbacks_active() == (False, False)
    assert True
"#,
    );

    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.cache = true;

    // Cold Run 1: cacheable tests seed CAS; tainted unit and tainted tail items suspend monitoring.
    let cold = execute_unified_run(&opts).await.expect("mixed cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.report.passed, 5, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 2, "{:?}", cold.report.traces);
    assert!(
        !cold
            .report
            .traces
            .iter()
            .any(|t| t.file_path == "test_tainted_file.py"),
        "permanently tainted unit must skip tracing in cold mixed run: {:?}",
        cold.report.traces
    );

    // Warm Run 2: BOTH cacheable tests get 100% CAS hits; remaining tainted tests run with zero CALL overhead.
    let warm = execute_unified_run(&opts).await.expect("mixed warm run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);
    let outcomes: BTreeMap<_, _> = warm
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        outcomes["test_clean.py::test_pure_unit"],
        TestOutcome::Cached
    );
    assert_eq!(
        outcomes["test_single_mixed.py::test_01_cacheable_head"],
        TestOutcome::Cached
    );
    assert_eq!(
        outcomes["test_tainted_file.py::test_always_tainted_file"],
        TestOutcome::Passed
    );
    assert_eq!(
        outcomes["test_single_mixed.py::test_02_dynamic_tainted_tail"],
        TestOutcome::Passed
    );
    assert_eq!(
        outcomes["test_single_mixed.py::test_03_static_tainted_tail"],
        TestOutcome::Passed
    );
}

#[tokio::test]
async fn mixed_suite_tainted_warmer_before_cacheable_consumer_never_serves_stale_cas() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nmarkers =\n    no_cache: disable cache\n",
    );
    write_rel(&repo, ".gitignore", "runtime_flag.txt\n");
    write_rel(
        &repo,
        "memo_dep.py",
        r#"import functools
from pathlib import Path

@functools.lru_cache(maxsize=4)
def flag_present():
    return Path("runtime_flag.txt").exists()
"#,
    );
    // Single-file adversarial order: tainted warmer runs BEFORE cacheable consumer.
    write_rel(
        &repo,
        "test_warmer_order.py",
        r#"import pytest
from memo_dep import flag_present

@pytest.mark.no_cache
def test_01_warmer():
    assert flag_present() is False

def test_02_consumer():
    assert flag_present() is False
"#,
    );
    // Multi-file adversarial order: alphabetically first file is tainted, second is cacheable.
    write_rel(
        &repo,
        "test_a_tainted_warmer.py",
        r#"import pytest
from memo_dep import flag_present

@pytest.mark.no_cache
def test_a_warmer():
    assert flag_present() is False
"#,
    );
    write_rel(
        &repo,
        "test_z_clean_consumer.py",
        r#"from memo_dep import flag_present

def test_z_consumer():
    assert flag_present() is False
"#,
    );

    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.cache = true;
    let cold = execute_unified_run(&opts).await.expect("cold warmer run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.report.passed, 4, "{:?}", cold.report.results);

    // Creating the ignored runtime flag MUST invalidate both consumers (zero false-green CAS hits).
    write_rel(&repo, "runtime_flag.txt", "triggered\n");
    let after_flag = execute_unified_run(&opts).await.expect("post-flag run");
    assert_ne!(
        after_flag.report.exit_code, 0,
        "{:?}",
        after_flag.report.results
    );
    let outcomes: BTreeMap<_, _> = after_flag
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        outcomes["test_warmer_order.py::test_02_consumer"],
        TestOutcome::Failed,
        "tainted warmer before cacheable consumer must never produce a false-green CAS hit"
    );
    assert_eq!(
        outcomes["test_z_clean_consumer.py::test_z_consumer"],
        TestOutcome::Failed,
        "cross-file tainted warmer must never contaminate a cacheable consumer"
    );
}

#[tokio::test]
async fn audit_callback_veto_stops_seed_tracing_across_units_without_affecting_explicit_trace() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(
        &repo,
        "test_01_audit.py",
        r#"import sys

def test_registers_audit_hook():
    sys.addaudithook(lambda event, args: None)
    assert True
"#,
    );
    write_rel(
        &repo,
        "test_02_after.py",
        r#"import os
import sys

def test_after_audit_veto():
    installed = any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))
    if os.environ.get("EXPECT_TRACED") == "1":
        assert installed
    else:
        assert not installed
"#,
    );

    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.cache = true;
    opts.run
        .env_overrides
        .insert("EXPECT_TRACED".into(), "0".into());
    let cold = execute_unified_run(&opts)
        .await
        .expect("cold audit veto run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 0);
    assert!(cold.report.unverified_audit_callback);
    assert_eq!(
        cold.report.traces.len(),
        1,
        "subsequent unit must skip seed tracing after unverified_audit_callback: {:?}",
        cold.report.traces
    );

    let mut traced = base_options(tmp.path(), &repo, &python);
    traced.run.cache_dir = Some(tmp.path().join("cache_traced"));
    traced.cache = true;
    traced.run.trace = true;
    traced
        .run
        .env_overrides
        .insert("EXPECT_TRACED".into(), "1".into());
    let explicit = execute_unified_run(&traced)
        .await
        .expect("explicit trace audit veto run");
    assert_eq!(
        explicit.report.exit_code, 0,
        "{:?}",
        explicit.report.results
    );
    assert_eq!(explicit.report.traces.len(), 2);
}
