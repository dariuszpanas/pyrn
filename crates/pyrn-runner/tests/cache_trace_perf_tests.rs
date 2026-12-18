//! Regression tests for issue #605: avoiding `sys.monitoring.events.CALL` overhead
//! during Django DB creation and statically/dynamically tainted tests under `--cache`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_core::{ConfidenceTier, DynamicTraceIndex, InMemoryTree, PlanOptions, plan_python_tests};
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
    if slots:
        slot = slots[0]
        ev = sys.monitoring.events
        call_cb = _peek_cb(slot, ev.CALL)
        ret_cb = _peek_cb(slot, ev.PY_RETURN)
        res_cb = _peek_cb(slot, ev.PY_RESUME)
        state = f"call={call_cb is not None},ret={ret_cb is not None},res={res_cb is not None}"
    else:
        state = "tool=none"
    expected = os.environ.get("PYRN_EXPECT_MIG_STATE")
    if expected is not None:
        assert state == expected, f"expected {expected!r} during migration, got {state!r}"
    with open("shop/migrations/0001_seed.sql", encoding="utf-8") as fh:
        seed_val = fh.read().strip()
    tag = os.environ.get("PYRN_MIG_SEED_TAG", "tag-a")
    title = f"{tag}:{seed_val}:{state}"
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
        r#"import os
import pytest
from shop.models import Item

@pytest.mark.django_db
def test_seeded_item():
    titles = list(Item.objects.values_list("title", flat=True))
    expected_state = os.environ["PYRN_EXPECT_MIG_STATE"]
    assert titles == [f"tag-a:v1:{expected_state}"], titles
"#,
    );

    // 1. Clean cacheable `@pytest.mark.django_db` test preserves full CALL observation during
    //    `create_without_template()`, saves a verified template, seeds CAS, hits CAS, and
    //    invalidates on migration SQL or env changes.
    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            cache_dir: Some(tmp.path().join("cache_cacheable")),
            workers: Some(1),
            sqlite_template: true,
            env_overrides: [
                ("PYRN_MIG_SEED_TAG".into(), "tag-a".into()),
                (
                    "PYRN_EXPECT_MIG_STATE".into(),
                    "call=True,ret=True,res=True".into(),
                ),
            ]
            .into(),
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

    // 2. When `django_db` is configured as a tainted marker, `create_without_template()` runs
    //    with zero CALL monitoring under both `--cache` and `--tia --cache`.
    write_rel(&repo, "pyrn.toml", "tainted_markers = [\"django_db\"]\n");
    let mut tainted_cache_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            cache_dir: Some(tmp.path().join("cache_tainted")),
            workers: Some(1),
            sqlite_template: true,
            env_overrides: [
                ("PYRN_MIG_SEED_TAG".into(), "tag-a".into()),
                ("PYRN_EXPECT_MIG_STATE".into(), "tool=none".into()),
            ]
            .into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let tainted_cache = execute_unified_run(&tainted_cache_opts)
        .await
        .expect("tainted django cache run");
    assert_eq!(
        tainted_cache.report.exit_code, 0,
        "{:?}",
        tainted_cache.report.results
    );
    assert!(tainted_cache.report.traces.is_empty());

    tainted_cache_opts.run.cache_dir = Some(tmp.path().join("cache_tainted_tia"));
    tainted_cache_opts.tia = true;
    tainted_cache_opts.changed_files = vec!["tests/test_shop.py".into()];
    tainted_cache_opts.run.env_overrides.insert(
        "PYRN_EXPECT_MIG_STATE".into(),
        "call=False,ret=False,res=False".into(),
    );
    let tainted_tia = execute_unified_run(&tainted_cache_opts)
        .await
        .expect("tainted django tia cache run");
    assert_eq!(
        tainted_tia.report.exit_code, 0,
        "{:?}",
        tainted_tia.report.results
    );
    assert_eq!(tainted_tia.report.traces.len(), 1);
    assert!(
        tainted_tia.report.traces[0]
            .read_assets
            .iter()
            .any(|p| p == "shop/migrations/0001_seed.sql"),
        "TIA trace must still record migration SQL asset without CALL overhead: {:?}",
        tainted_tia.report.traces
    );
}

#[tokio::test]
async fn django_cacheable_migration_tracks_third_party_metadata_probes_without_stale_cas() {
    let Some(python) = django_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let third_party = tmp.path().join("ext_site");
    let flag_path = tmp.path().join("external_seed_flag.txt");

    // Installed third-party helper outside the repo that uses `os.path.exists()` / `os.stat()`
    // (neither emits a PEP 578 audit event) to pick migration seed data.
    write_rel(
        &third_party,
        "mig_probe_pkg.py",
        &format!(
            r#"import os

FLAG_PATH = {flag:?}

def choose_seed_title():
    if os.path.exists(FLAG_PATH):
        st = os.stat(FLAG_PATH)
        return f"flag-present-{{st.st_size}}"
    return "flag-absent"
"#,
            flag = flag_path.to_string_lossy()
        ),
    );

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
        r#"from django.db import migrations, models
import mig_probe_pkg

def _seed_from_probe(apps, schema_editor):
    title = mig_probe_pkg.choose_seed_title()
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
        migrations.RunPython(_seed_from_probe),
    ]
"#,
    );
    write_rel(
        &repo,
        "tests/test_create_probe.py",
        r#"import pytest
from shop.models import Item

@pytest.mark.django_db
def test_create_db_probe():
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["flag-absent"], titles
"#,
    );
    write_rel(
        &repo,
        "tests/test_migrate_probe.py",
        r#"import sqlite3
from django.core.management import call_command
from django.db import connections

def test_file_migrate_probe(tmp_path, django_db_blocker):
    db_file = tmp_path / "fresh.sqlite3"
    conn = connections["default"]
    prev_name = conn.settings_dict["NAME"]
    with django_db_blocker.unblock():
        conn.close()
        conn.settings_dict["NAME"] = str(db_file)
        try:
            call_command("migrate", verbosity=0)
            conn.close()
            raw = sqlite3.connect(str(db_file))
            try:
                titles = [row[0] for row in raw.execute("SELECT title FROM shop_item").fetchall()]
            finally:
                raw.close()
            assert titles == ["flag-absent"], titles
        finally:
            conn.close()
            conn.settings_dict["NAME"] = prev_name
"#,
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            cache_dir: Some(tmp.path().join("cache")),
            workers: Some(1),
            sqlite_template: true,
            env_overrides: [(
                "PYTHONPATH".into(),
                third_party.to_string_lossy().into_owned(),
            )]
            .into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: both `create_without_template()` and `_patched_migrate_handle()` must detect
    // `os.path.exists()` inside `mig_probe_pkg` (`dynamic:external_file_read`), refuse to
    // seed CAS, and refuse to publish an unverified SQLite template.
    let run1 = execute_unified_run(&opts).await.expect("probe run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.report.passed, 2, "{:?}", run1.report.results);
    assert_eq!(run1.cache_seeded, 0, "{:?}", run1.report.traces);
    for nodeid in [
        "tests/test_create_probe.py::test_create_db_probe",
        "tests/test_migrate_probe.py::test_file_migrate_probe",
    ] {
        let tr = run1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == nodeid)
            .unwrap_or_else(|| panic!("missing trace for {nodeid}: {:?}", run1.report.traces));
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            "{nodeid} must retain dynamic:external_file_read from third-party metadata probe: {tr:?}"
        );
    }

    // Run 2 (flag still absent): neither test may hit a template clone or seed CAS.
    let run2 = execute_unified_run(&opts).await.expect("probe run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert_eq!(run2.report.tests_cached, 0, "{:?}", run2.report.results);
    assert_eq!(run2.cache_seeded, 0, "{:?}", run2.report.traces);
    assert_eq!(
        run2.report.db_template_hits, 0,
        "tainted migrations must not publish reusable SQLite templates: {:?}",
        run2.report
    );

    // Run 3 (external flag file appears): BOTH tests must re-run and fail (zero stale CAS hits).
    fs::write(&flag_path, "enabled").expect("write external flag");
    let run3 = execute_unified_run(&opts).await.expect("probe run 3");
    assert_eq!(run3.report.tests_cached, 0, "{:?}", run3.report.results);
    assert_eq!(run3.report.failed, 2, "{:?}", run3.report.results);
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
            && tr.read_assets.iter().any(|p| p == "asset.txt")
            && tr.call_monitoring_skipped),
        "repo PY_START and audit reads must still populate fail-closed TIA traces: {:?}",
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
    # Last potentially-cacheable item: tainted dynamically on line 1; CALL monitoring
    # suspends immediately while lightweight repo-only PY_START stays active.
    assert _callbacks_active() == (True, True)
    _trigger_subprocess()
    assert _callbacks_active() == (True, False)

@pytest.mark.no_cache
def test_03_static_tainted_tail():
    # Statically tainted tail item after last potentially-cacheable item:
    # CALL monitoring is already suspended before the test body runs.
    assert _callbacks_active() == (True, False)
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
    let head_tr = cold
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "test_single_mixed.py::test_01_cacheable_head")
        .expect("head trace");
    assert!(!head_tr.call_monitoring_skipped, "{head_tr:?}");
    let dyn_tail_tr = cold
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "test_single_mixed.py::test_02_dynamic_tainted_tail")
        .expect("dynamic tail trace");
    assert!(dyn_tail_tr.call_monitoring_skipped, "{dyn_tail_tr:?}");
    assert!(
        !dyn_tail_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:seed_trace_omitted"),
        "mid-item CALL suspension must not pollute taint_reasons: {dyn_tail_tr:?}"
    );
    let static_tail_tr = cold
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "test_single_mixed.py::test_03_static_tainted_tail")
        .expect("static tail trace");
    assert!(static_tail_tr.call_monitoring_skipped, "{static_tail_tr:?}");
    assert_eq!(static_tail_tr.taint_reasons, vec!["marker:no_cache"]);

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
        r#"import os
import sys

def test_01_registers_audit_hook():
    sys.addaudithook(lambda event, args: None)
    assert True

def test_02_same_unit_after_audit_veto():
    installed = any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))
    if os.environ.get("EXPECT_TRACED") == "1":
        assert installed
    else:
        assert not installed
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
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 0);
    assert!(cold.report.unverified_audit_callback);
    assert_eq!(
        cold.report.traces.len(),
        1,
        "subsequent items and units must skip seed tracing after unverified_audit_callback: {:?}",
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
    assert_eq!(explicit.report.passed, 3, "{:?}", explicit.report.results);
    assert_eq!(explicit.report.traces.len(), 3);
}

#[tokio::test]
async fn mid_item_call_suspension_preserves_exact_reflect_taint_runpy_files_and_listed_dirs() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    write_rel(&repo, "data_dir/settings.json", "{}");
    write_rel(&repo, "demos/__init__.py", "");
    write_rel(&repo, "demos/one.py", "print('one')\n");
    write_rel(
        &repo,
        "demos/two.py",
        "import os\nassert sorted(os.listdir('demos/scanned')) == ['marker.txt']\n",
    );
    write_rel(&repo, "demos/scanned/marker.txt", "ok\n");
    write_rel(
        &repo,
        "tests/test_reflect_tail.py",
        r#"import os
import typing

def resolve(value, globalns):
    return typing._eval_type(value, globalns, {})

def test_clean():
    assert sorted(os.listdir("data_dir")) == ["settings.json"]

def test_reflect():
    assert resolve(typing.ForwardRef("T"), {"T": int}) is int
    assert sorted(os.listdir("data_dir")) == ["settings.json"]
"#,
    );
    write_rel(
        &repo,
        "tests/test_runpy_tail.py",
        r#"import runpy
import pytest

@pytest.mark.parametrize("name", ["one", "two"])
def test_run_module(name):
    runpy.run_module(f"demos.{name}", run_name="__main__")
"#,
    );

    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.cache = true;
    opts.run.trace_granularity = "symbol".to_owned();

    let cold = execute_unified_run(&opts).await.expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.report.passed, 4, "{:?}", cold.report.results);
    assert_eq!(cold.report.traces.len(), 4, "{:?}", cold.report.traces);

    let clean = cold
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_reflect_tail.py::test_clean")
        .expect("test_clean trace");
    assert!(clean.taint_reasons.is_empty(), "{clean:?}");
    assert!(!clean.call_monitoring_skipped, "{clean:?}");
    assert!(clean.listed_dirs.iter().any(|d| d == "data_dir"));

    let reflect = cold
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_reflect_tail.py::test_reflect")
        .expect("test_reflect trace");
    assert_eq!(
        reflect.taint_reasons,
        vec!["dynamic:reflect_symbol:tests/test_reflect_tail.py::resolve"],
        "reflective tail item must keep exact taint_reasons without dynamic:seed_trace_omitted"
    );
    assert!(reflect.call_monitoring_skipped, "{reflect:?}");
    assert!(
        reflect.listed_dirs.iter().any(|d| d == "data_dir"),
        "audit directory listing after mid-item CALL suspension must remain captured: {reflect:?}"
    );

    for name in ["one", "two"] {
        let nodeid = format!("tests/test_runpy_tail.py::test_run_module[{name}]");
        let tr = cold
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == nodeid)
            .unwrap_or_else(|| panic!("missing trace for {nodeid}"));
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:reflect_symbol:tests/test_runpy_tail.py::test_run_module"),
            "{tr:?}"
        );
        assert!(
            !tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:seed_trace_omitted"),
            "{tr:?}"
        );
        assert!(
            tr.executed_py_files
                .iter()
                .any(|p| p == &format!("demos/{name}.py")),
            "repo PY_START must capture runpy target after mid-item CALL suspension: {tr:?}"
        );
        if name == "two" {
            assert!(tr.call_monitoring_skipped, "{tr:?}");
            assert!(
                tr.listed_dirs.iter().any(|d| d == "demos/scanned"),
                "audit listing inside runpy target must remain captured: {tr:?}"
            );
        }
    }

    // Run 2 establishes live directory inventory for `data_dir` and seeds `test_clean`;
    // Run 3 hits CAS on `test_clean` while keeping reflective tests re-executed.
    let seeded = execute_unified_run(&opts).await.expect("seeded run");
    assert_eq!(seeded.report.exit_code, 0, "{:?}", seeded.report.results);
    let warm = execute_unified_run(&opts).await.expect("warm run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    let warm_outcomes: BTreeMap<_, _> = warm
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        warm_outcomes["tests/test_reflect_tail.py::test_clean"],
        TestOutcome::Cached,
        "{warm_outcomes:?}"
    );
    assert_eq!(
        warm_outcomes["tests/test_reflect_tail.py::test_reflect"],
        TestOutcome::Passed,
        "{warm_outcomes:?}"
    );
}

#[tokio::test]
async fn skipped_call_monitoring_traces_fail_closed_under_tia_mapped_only() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let third_party = tmp.path().join("ext_site");

    // Installed third-party helper outside the repo that probes a mapped repo file via
    // `os.path.exists()` / `os.stat()` (neither emits a PEP 578 audit event).
    write_rel(
        &third_party,
        "ext_probe_pkg.py",
        r#"import os

def probe_size(rel_path):
    if not os.path.exists(rel_path):
        return -1
    return os.stat(rel_path).st_size
"#,
    );
    write_rel(
        &repo,
        "pyrn.toml",
        "unknown_path_policy = \"mapped_only\"\n",
    );
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nmarkers =\n    no_cache: disable cache\n",
    );
    write_rel(&repo, "mapped_asset.txt", "v1\n");
    write_rel(
        &repo,
        "test_other.py",
        "def test_reads_mapped():\n    assert open('mapped_asset.txt').read().strip() == 'v1'\n",
    );
    write_rel(
        &repo,
        "test_clean.py",
        "def test_pure():\n    assert 2 + 2 == 4\n",
    );
    let cache_dir = tmp.path().join("cache");
    let make_opts = || {
        let mut opts = base_options(tmp.path(), &repo, &python);
        opts.run.cache_dir = Some(cache_dir.clone());
        opts.run.tier = ConfidenceTier::StrictImpacted;
        opts.run.env_overrides.insert(
            "PYTHONPATH".into(),
            third_party.to_string_lossy().into_owned(),
        );
        opts.cache = true;
        opts
    };

    // 1. Seed `test_clean.py` + `test_other.py` in a full `--cache` run so `dynamic_traces.json`
    //    carries a verified ambient stamp and verified backend header for the clean tests.
    let seed_run = execute_unified_run(&make_opts()).await.expect("seed run");
    assert_eq!(
        seed_run.report.exit_code, 0,
        "{:?}",
        seed_run.report.results
    );
    assert_eq!(seed_run.cache_seeded, 2, "{:?}", seed_run.report.traces);

    // 2. Add `test_tainted.py` and run `--tia --cache --changed-files test_tainted.py`:
    //    only `test_tainted.py` is selected, runs with zero CALL callbacks (`not _has_call_cb()`),
    //    and persists `call_monitoring_skipped = true`.
    write_rel(
        &repo,
        "test_tainted.py",
        r#"import sys
import pytest
import ext_probe_pkg

def _has_call_cb():
    for i in range(6):
        if sys.monitoring.get_tool(i) == "pyrn-worker-tia":
            prev = sys.monitoring.register_callback(i, sys.monitoring.events.CALL, None)
            if prev is not None:
                sys.monitoring.register_callback(i, sys.monitoring.events.CALL, prev)
            return prev is not None
    return False

@pytest.mark.no_cache
def test_tainted_third_party_stat():
    assert ext_probe_pkg.probe_size("mapped_asset.txt") == 3
    assert not _has_call_cb()
"#,
    );
    let mut tia_tainted = make_opts();
    tia_tainted.tia = true;
    tia_tainted.changed_files = vec!["test_tainted.py".into()];
    let tainted_run = execute_unified_run(&tia_tainted)
        .await
        .expect("tia tainted run");
    assert_eq!(
        tainted_run.report.exit_code, 0,
        "{:?}",
        tainted_run.report.results
    );
    assert_eq!(
        tainted_run.report.results.len(),
        1,
        "{:?}",
        tainted_run.report.results
    );
    let tainted_trace = tainted_run
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "test_tainted.py::test_tainted_third_party_stat")
        .expect("tainted trace");
    assert!(tainted_trace.call_monitoring_skipped, "{tainted_trace:?}");

    // 3. Add `test_mixed_tail.py` and run full `--cache`: sibling clean tests must retain warm
    //    CAS hits after persisting `test_tainted.py`'s `call_monitoring_skipped` trace,
    //    `test_mixed_tail.py` seeds its clean head while recording `call_monitoring_skipped = true`
    //    via mid-item suspension on its tail item, AND `test_tainted.py` (executed untraced) must
    //    retain its fail-closed `call_monitoring_skipped` trace in `dynamic_traces.json`.
    write_rel(
        &repo,
        "test_mixed_tail.py",
        r#"import subprocess
import sys
import ext_probe_pkg

def test_01_clean():
    assert 3 * 3 == 9

def test_02_tail_third_party_stat():
    # Dynamic taint suspends CALL monitoring mid-item BEFORE the third-party stat probe.
    subprocess.run([sys.executable, "-c", "pass"], check=True)
    assert ext_probe_pkg.probe_size("mapped_asset.txt") == 3
"#,
    );
    let warm_and_mixed = execute_unified_run(&make_opts())
        .await
        .expect("warm clean + mixed tail run");
    assert_eq!(
        warm_and_mixed.report.exit_code, 0,
        "{:?}",
        warm_and_mixed.report.results
    );
    assert_eq!(
        warm_and_mixed.report.tests_cached, 2,
        "persisting a call_monitoring_skipped trace must not invalidate sibling clean CAS hits: {:?}",
        warm_and_mixed.report.results
    );
    assert_eq!(
        warm_and_mixed.cache_seeded, 1,
        "{:?}",
        warm_and_mixed.report.traces
    );
    let tail_trace = warm_and_mixed
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "test_mixed_tail.py::test_02_tail_third_party_stat")
        .expect("mixed tail trace");
    assert!(tail_trace.call_monitoring_skipped, "{tail_trace:?}");

    // Snapshot base tree BEFORE editing `mapped_asset.txt`, then mutate `mapped_asset.txt`
    // (which is mapped to `test_other.py` under `unknown_path_policy = "mapped_only"`).
    let base_tree = InMemoryTree::load_from_fs(&repo).expect("load base tree");
    write_rel(&repo, "mapped_asset.txt", "v2-longer\n");
    let cand_tree = InMemoryTree::load_from_fs(&repo).expect("load candidate tree");

    // 3a. Verify snapshot-based `plan_python_tests` (`compute_impact_with_base`,
    //     `include_runtime = false`) STILL selects BOTH `test_tainted.py` and `test_mixed_tail.py`
    //     even though `mapped_asset.txt` is mapped to `test_other.py` under `mapped_only`.
    let mut trace_files = Vec::new();
    let mut stack = vec![cache_dir.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).expect("read cache dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.file_name().and_then(|n| n.to_str()) == Some("dynamic_traces.json") {
                trace_files.push(path);
            }
        }
    }
    assert!(
        !trace_files.is_empty(),
        "expected persisted dynamic_traces.json under {}",
        cache_dir.display()
    );
    let mut persisted_idx = DynamicTraceIndex::default();
    for tf in &trace_files {
        let raw = fs::read_to_string(tf).expect("read persisted trace");
        let file: pyrn_core::DynamicTraceFile =
            serde_json::from_str(&raw).expect("parse persisted trace");
        persisted_idx.merge(file);
    }
    let plan = plan_python_tests(
        Some(&base_tree),
        &cand_tree,
        Some(&persisted_idx),
        &PlanOptions {
            tier: ConfidenceTier::StrictImpacted,
            ..PlanOptions::default()
        },
    );
    assert!(
        plan.selected_files.iter().any(|f| f == "test_tainted.py"),
        "plan_python_tests must fail closed for call_monitoring_skipped trace under mapped_only: {:?}",
        plan.selected_files
    );
    assert!(
        plan.selected_files
            .iter()
            .any(|f| f == "test_mixed_tail.py"),
        "plan_python_tests must fail closed for mid-item CALL-suspended trace under mapped_only: {:?}",
        plan.selected_files
    );

    // 3b. Verify live `pyrn --tia --cache --changed-files mapped_asset.txt` executes BOTH
    //     tests and catches the regression (zero false-green gate!).
    let mut tia_change = make_opts();
    tia_change.tia = true;
    tia_change.changed_files = vec!["mapped_asset.txt".into()];
    let attack_run = execute_unified_run(&tia_change)
        .await
        .expect("tia mapped_only attack run");
    assert_ne!(
        attack_run.report.exit_code, 0,
        "TIA under mapped_only must catch changed mapped_asset.txt in call-skipped tests: {:?}",
        attack_run.report.results
    );
    let outcomes: BTreeMap<_, _> = attack_run
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        outcomes.get("test_other.py::test_reads_mapped").copied(),
        Some(TestOutcome::Failed),
        "{outcomes:?}"
    );
    assert_eq!(
        outcomes
            .get("test_tainted.py::test_tainted_third_party_stat")
            .copied(),
        Some(TestOutcome::Failed),
        "permanently tainted test with call_monitoring_skipped must not be omitted under mapped_only: {outcomes:?}"
    );
    assert_eq!(
        outcomes
            .get("test_mixed_tail.py::test_02_tail_third_party_stat")
            .copied(),
        Some(TestOutcome::Failed),
        "mid-item CALL-suspended test must not be omitted under mapped_only: {outcomes:?}"
    );
}

#[tokio::test]
async fn untraced_tainted_cache_run_invalidates_stale_prior_trace_for_tia_mapped_only() {
    let Some(python) = test_python_312() else {
        return;
    };

    // Exercise ALL THREE cold/warm untraced tainted paths after an earlier full `--trace` run:
    //   1. `all_tainted_cold`: 100%-tainted `--cache` run (`skip_seed_trace = true`,
    //      `report.traces.is_empty()`).
    //   2. `warm_only_tainted`: warm `--cache` where clean siblings hit CAS and only
    //      `test_tainted.py` runs (`\0skip-monitoring:v1`, `report.traces.is_empty()`).
    //   3. `mixed_cold_untraced`: mixed `--cache` where `test_clean.py` executes traced
    //      alongside untraced `test_tainted.py` (`untraced_tainted_files`, non-empty
    //      `report.traces` without `test_tainted.py`).
    for mode in [
        "all_tainted_cold",
        "warm_only_tainted",
        "mixed_cold_untraced",
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        let third_party = tmp.path().join("ext_site");

        write_rel(
            &third_party,
            "ext_dep_switch.py",
            r#"import os

def read_text(rel_path):
    with open(rel_path, "r", encoding="utf-8") as fh:
        return fh.read().strip()

def probe_size(rel_path):
    if not os.path.exists(rel_path):
        return -1
    return os.stat(rel_path).st_size
"#,
        );
        write_rel(
            &repo,
            "pyrn.toml",
            "unknown_path_policy = \"mapped_only\"\n",
        );
        write_rel(
            &repo,
            "pytest.ini",
            "[pytest]\nmarkers =\n    no_cache: disable cache\n",
        );
        write_rel(&repo, "asset_a.txt", "a1\n");
        write_rel(&repo, "asset_b.txt", "b1\n");
        write_rel(
            &repo,
            "test_other.py",
            r#"def test_reads_both_assets():
    assert open("asset_a.txt").read().strip() == "a1"
    assert open("asset_b.txt").read().strip() == "b1"
"#,
        );
        if mode != "all_tainted_cold" {
            write_rel(
                &repo,
                "test_clean.py",
                "def test_pure():\n    assert 2 + 2 == 4\n",
            );
        }
        write_rel(
            &repo,
            "test_tainted.py",
            r#"import pytest
import ext_dep_switch

@pytest.mark.no_cache
def test_dynamic_asset():
    assert ext_dep_switch.read_text("asset_a.txt") == "a1"
"#,
        );

        let cache_dir = tmp.path().join("cache");
        let make_opts = || {
            let mut opts = base_options(tmp.path(), &repo, &python);
            opts.run.cache_dir = Some(cache_dir.clone());
            opts.run.tier = ConfidenceTier::StrictImpacted;
            opts.run.env_overrides.insert(
                "PYTHONPATH".into(),
                third_party.to_string_lossy().into_owned(),
            );
            opts.cache = true;
            opts
        };

        // Run 1: full `--trace --cache` persists a complete trace for `test_tainted.py`
        // recording ONLY `asset_a.txt` (with `call_monitoring_skipped = false`).
        let mut traced_opts = make_opts();
        traced_opts.run.trace = true;
        let run1 = execute_unified_run(&traced_opts)
            .await
            .expect("traced run1");
        assert_eq!(
            run1.report.exit_code, 0,
            "{mode}: {:?}",
            run1.report.results
        );
        let r1_trace = run1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == "test_tainted.py::test_dynamic_asset")
            .expect("initial full trace for test_tainted.py");
        assert!(!r1_trace.call_monitoring_skipped, "{mode}: {r1_trace:?}");
        assert!(
            r1_trace.read_assets.iter().any(|p| p == "asset_a.txt"),
            "{mode}: {r1_trace:?}"
        );

        // Edit `test_tainted.py` so its runtime dependency switches from `asset_a.txt` to
        // `asset_b.txt` via a third-party `os.stat`/`os.path.exists` probe.
        write_rel(
            &repo,
            "test_tainted.py",
            r#"import pytest
import ext_dep_switch

@pytest.mark.no_cache
def test_dynamic_asset():
    assert ext_dep_switch.probe_size("asset_b.txt") == 3
"#,
        );
        if mode == "mixed_cold_untraced" {
            // Force `test_clean.py` to execute traced alongside untraced `test_tainted.py`.
            write_rel(
                &repo,
                "test_clean.py",
                "def test_pure():\n    assert 3 + 3 == 6\n",
            );
        }

        // Run 2: cold/warm non-daemon `--cache` executes `test_tainted.py` untraced.
        // Its stale `asset_a.txt` trace MUST be invalidated/marked `call_monitoring_skipped = true`.
        let mut cache_opts = make_opts();
        if mode == "all_tainted_cold" {
            cache_opts.run.targets = vec!["test_tainted.py".into()];
        }
        let run2 = execute_unified_run(&cache_opts)
            .await
            .expect("untraced cache run2");
        assert_eq!(
            run2.report.exit_code, 0,
            "{mode}: {:?}",
            run2.report.results
        );
        assert!(
            !run2
                .report
                .traces
                .iter()
                .any(|t| t.file_path == "test_tainted.py"),
            "{mode}: test_tainted.py must execute untraced: {:?}",
            run2.report.traces
        );
        if mode == "warm_only_tainted" {
            assert_eq!(
                run2.report.tests_cached, 2,
                "{mode}: clean sibling tests must retain warm CAS hits: {:?}",
                run2.report.results
            );
        } else if mode == "mixed_cold_untraced" {
            assert_eq!(
                run2.report.tests_cached, 1,
                "{mode}: test_other.py must hit CAS while test_clean.py runs traced: {:?}",
                run2.report.results
            );
            assert!(
                run2.report
                    .traces
                    .iter()
                    .any(|t| t.file_path == "test_clean.py"),
                "{mode}: test_clean.py must emit a trace alongside untraced test_tainted.py: {:?}",
                run2.report.traces
            );
        }

        // Snapshot base tree before changing `asset_b.txt` (mapped to `test_other.py` under
        // `unknown_path_policy = "mapped_only"`).
        let base_tree = InMemoryTree::load_from_fs(&repo).expect("load base tree");
        write_rel(&repo, "asset_b.txt", "b2-longer\n");
        let cand_tree = InMemoryTree::load_from_fs(&repo).expect("load candidate tree");

        // Run 3a: snapshot-based `plan_python_tests` under `mapped_only` must NOT trust the
        // stale `asset_a.txt` trace and MUST select `test_tainted.py`.
        let mut trace_files = Vec::new();
        let mut stack = vec![cache_dir.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(dir).expect("read cache dir").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().and_then(|n| n.to_str()) == Some("dynamic_traces.json") {
                    trace_files.push(path);
                }
            }
        }
        assert!(
            !trace_files.is_empty(),
            "{mode}: expected persisted dynamic_traces.json"
        );
        let mut persisted_idx = DynamicTraceIndex::default();
        for tf in &trace_files {
            let raw = fs::read_to_string(tf).expect("read persisted trace");
            let file: pyrn_core::DynamicTraceFile =
                serde_json::from_str(&raw).expect("parse persisted trace");
            persisted_idx.merge(file);
        }
        let persisted_tainted = persisted_idx
            .by_test_file
            .get("test_tainted.py")
            .expect("persisted call_monitoring_skipped marker for test_tainted.py");
        assert!(
            persisted_tainted.call_monitoring_skipped,
            "{mode}: untraced tainted run must invalidate stale trace: {persisted_tainted:?}"
        );
        let plan = plan_python_tests(
            Some(&base_tree),
            &cand_tree,
            Some(&persisted_idx),
            &PlanOptions {
                tier: ConfidenceTier::StrictImpacted,
                ..PlanOptions::default()
            },
        );
        assert!(
            plan.selected_files.iter().any(|f| f == "test_tainted.py"),
            "{mode}: plan_python_tests must select test_tainted.py after untraced cache run: {:?}",
            plan.selected_files
        );

        // Run 3b: live `--tia --cache --changed-files asset_b.txt` under `mapped_only` must
        // execute `test_tainted.py` and fail on changed `asset_b.txt` (zero false-green gate).
        let mut tia_opts = make_opts();
        tia_opts.tia = true;
        tia_opts.changed_files = vec!["asset_b.txt".into()];
        let run3 = execute_unified_run(&tia_opts)
            .await
            .expect("tia mapped_only run3");
        assert_ne!(
            run3.report.exit_code, 0,
            "{mode}: TIA must catch changed asset_b.txt: {:?}",
            run3.report.results
        );
        let outcomes: BTreeMap<_, _> = run3
            .report
            .results
            .iter()
            .map(|r| (r.nodeid.as_str(), r.outcome))
            .collect();
        assert_eq!(
            outcomes.get("test_tainted.py::test_dynamic_asset").copied(),
            Some(TestOutcome::Failed),
            "{mode}: test_tainted.py must run and fail on asset_b.txt change: {outcomes:?}"
        );
    }
}

fn collect_trace_json_files(cache_dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![cache_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.starts_with("dynamic_traces") && name.ends_with(".json"))
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

#[tokio::test]
async fn warm_all_tainted_cache_run_does_not_rewrite_trace_files() {
    let Some(python) = test_python_312() else {
        return;
    };

    // Part 1: Fresh 100%-tainted suite with no prior traces must NOT create or write any
    // dynamic trace files on cold or warm `--cache` runs.
    {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        write_rel(
            &repo,
            "pytest.ini",
            "[pytest]\nmarkers =\n    no_cache: disable cache\n",
        );
        write_rel(
            &repo,
            "test_tainted_only.py",
            "import pytest\n\n@pytest.mark.no_cache\ndef test_a():\n    assert 1 + 1 == 2\n",
        );
        let cache_dir = tmp.path().join("cache");
        let mut opts = base_options(tmp.path(), &repo, &python);
        opts.run.cache_dir = Some(cache_dir.clone());
        opts.run.tier = ConfidenceTier::StrictImpacted;
        opts.cache = true;

        let cold = execute_unified_run(&opts).await.expect("fresh cold run");
        assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
        assert!(cold.report.traces.is_empty(), "{:?}", cold.report.traces);
        assert!(
            collect_trace_json_files(&cache_dir).is_empty(),
            "fresh 100%-tainted cold run must not write redundant trace files: {:?}",
            collect_trace_json_files(&cache_dir)
        );

        let warm = execute_unified_run(&opts).await.expect("fresh warm run");
        assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
        assert!(warm.report.traces.is_empty(), "{:?}", warm.report.traces);
        assert!(
            collect_trace_json_files(&cache_dir).is_empty(),
            "fresh 100%-tainted warm run must not write redundant trace files: {:?}",
            collect_trace_json_files(&cache_dir)
        );
    }

    // Part 2: Both 100%-tainted and warm-only-tainted suites AFTER an earlier full `--trace`
    // run MUST invalidate the stale prior trace on Run 2, MUST NOT rewrite worktree or shared
    // `dynamic_traces*.json` on Run 3 (warm), and MUST still fail closed under TIA `mapped_only`.
    for mode in ["all_tainted_warm", "warm_only_tainted"] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        let third_party = tmp.path().join("ext_site");
        write_rel(
            &third_party,
            "ext_probe_warm.py",
            r#"import os

def read_text(rel_path):
    with open(rel_path, "r", encoding="utf-8") as fh:
        return fh.read().strip()

def probe_size(rel_path):
    return os.stat(rel_path).st_size
"#,
        );
        write_rel(
            &repo,
            "pyrn.toml",
            "unknown_path_policy = \"mapped_only\"\n",
        );
        write_rel(
            &repo,
            "pytest.ini",
            "[pytest]\nmarkers =\n    no_cache: disable cache\n",
        );
        write_rel(&repo, "asset_a.txt", "a1\n");
        write_rel(&repo, "asset_b.txt", "b1\n");
        write_rel(
            &repo,
            "test_other.py",
            r#"def test_reads_both():
    assert open("asset_a.txt").read().strip() == "a1"
    assert open("asset_b.txt").read().strip() == "b1"
"#,
        );
        if mode == "warm_only_tainted" {
            write_rel(
                &repo,
                "test_clean.py",
                "def test_pure():\n    assert 2 + 2 == 4\n",
            );
        }
        write_rel(
            &repo,
            "test_tainted.py",
            r#"import pytest
import ext_probe_warm

@pytest.mark.no_cache
def test_dynamic_asset():
    assert ext_probe_warm.read_text("asset_a.txt") == "a1"
"#,
        );

        let cache_dir = tmp.path().join("cache");
        let make_opts = || {
            let mut opts = base_options(tmp.path(), &repo, &python);
            opts.run.cache_dir = Some(cache_dir.clone());
            opts.run.tier = ConfidenceTier::StrictImpacted;
            opts.run.env_overrides.insert(
                "PYTHONPATH".into(),
                third_party.to_string_lossy().into_owned(),
            );
            opts.cache = true;
            opts
        };

        // Run 1: full `--trace --cache` persists a full `!call_monitoring_skipped` trace.
        let mut traced = make_opts();
        traced.run.trace = true;
        let run1 = execute_unified_run(&traced).await.expect("traced run1");
        assert_eq!(
            run1.report.exit_code, 0,
            "{mode}: {:?}",
            run1.report.results
        );

        // Switch `test_tainted.py` to probe `asset_b.txt` via third-party `os.stat`.
        write_rel(
            &repo,
            "test_tainted.py",
            r#"import pytest
import ext_probe_warm

@pytest.mark.no_cache
def test_dynamic_asset():
    assert ext_probe_warm.probe_size("asset_b.txt") == 3
"#,
        );

        // Run 2: first untraced `--cache` run invalidates stale prior trace in both local & shared.
        let mut cache_opts = make_opts();
        if mode == "all_tainted_warm" {
            cache_opts.run.targets = vec!["test_tainted.py".into()];
        }
        let run2 = execute_unified_run(&cache_opts).await.expect("cache run2");
        assert_eq!(
            run2.report.exit_code, 0,
            "{mode}: {:?}",
            run2.report.results
        );
        assert!(
            run2.report.traces.is_empty(),
            "{mode}: {:?}",
            run2.report.traces
        );
        if mode == "warm_only_tainted" {
            assert_eq!(
                run2.report.tests_cached, 2,
                "{mode}: {:?}",
                run2.report.results
            );
        }

        let trace_files = collect_trace_json_files(&cache_dir);
        assert!(
            trace_files.len() >= 2,
            "{mode}: expected worktree and shared dynamic_traces*.json, got {trace_files:?}"
        );
        let sentinel_mtime =
            std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let mut snapshots = Vec::new();
        for path in &trace_files {
            let bytes = fs::read(path).expect("read trace bytes");
            let file = fs::OpenOptions::new()
                .write(true)
                .open(path)
                .expect("open trace for mtime sentinel");
            file.set_modified(sentinel_mtime)
                .expect("set sentinel mtime");
            let recorded_mtime = fs::metadata(path)
                .expect("trace metadata")
                .modified()
                .expect("modified time");
            snapshots.push((path.clone(), recorded_mtime, bytes));
        }

        // Run 3: warm `--cache` run MUST NOT rewrite worktree or shared `dynamic_traces*.json`.
        let run3 = execute_unified_run(&cache_opts)
            .await
            .expect("warm cache run3");
        assert_eq!(
            run3.report.exit_code, 0,
            "{mode}: {:?}",
            run3.report.results
        );
        assert!(
            run3.report.traces.is_empty(),
            "{mode}: {:?}",
            run3.report.traces
        );
        if mode == "warm_only_tainted" {
            assert_eq!(
                run3.report.tests_cached, 2,
                "{mode}: {:?}",
                run3.report.results
            );
        }
        for (path, before_mtime, before_bytes) in &snapshots {
            let after_mtime = fs::metadata(path)
                .expect("trace metadata after warm")
                .modified()
                .expect("modified time after warm");
            let after_bytes = fs::read(path).expect("trace bytes after warm");
            assert_eq!(
                &after_mtime,
                before_mtime,
                "{mode}: warm run must not rewrite {}",
                path.display()
            );
            assert_eq!(
                &after_bytes,
                before_bytes,
                "{mode}: warm run altered bytes of {}",
                path.display()
            );
        }

        // Run 4: fail-closed TIA under `mapped_only` MUST still select and fail `test_tainted.py`
        // when `asset_b.txt` changes.
        write_rel(&repo, "asset_b.txt", "b2-longer\n");
        let mut tia_opts = make_opts();
        tia_opts.tia = true;
        tia_opts.changed_files = vec!["asset_b.txt".into()];
        let run4 = execute_unified_run(&tia_opts).await.expect("tia run4");
        assert_ne!(
            run4.report.exit_code, 0,
            "{mode}: {:?}",
            run4.report.results
        );
        let outcomes: BTreeMap<_, _> = run4
            .report
            .results
            .iter()
            .map(|r| (r.nodeid.as_str(), r.outcome))
            .collect();
        assert_eq!(
            outcomes.get("test_tainted.py::test_dynamic_asset").copied(),
            Some(TestOutcome::Failed),
            "{mode}: test_tainted.py must fail closed under mapped_only: {outcomes:?}"
        );
    }
}

#[tokio::test]
async fn mixed_warm_cache_run_with_invalidated_tainted_and_clean_traces_is_idempotent() {
    let Some(python) = test_python_312() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let third_party = tmp.path().join("ext_site");
    let ext_data = tmp.path().join("external_input.txt");
    fs::write(&ext_data, "ext1\n").expect("write external data");
    let ext_data_py = ext_data.to_string_lossy().replace('\\', "/");

    write_rel(
        &third_party,
        "ext_mixed_helper.py",
        r#"import os

def read_text(path):
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()

def probe_size(rel_path):
    return os.stat(rel_path).st_size
"#,
    );
    write_rel(
        &repo,
        "pyrn.toml",
        "unknown_path_policy = \"mapped_only\"\n",
    );
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nmarkers =\n    no_cache: disable cache\n",
    );
    write_rel(&repo, "asset_a.txt", "a1\n");
    write_rel(&repo, "asset_b.txt", "b1\n");
    write_rel(
        &repo,
        "test_other.py",
        r#"def test_reads_both():
    assert open("asset_a.txt").read().strip() == "a1"
    assert open("asset_b.txt").read().strip() == "b1"
"#,
    );
    write_rel(
        &repo,
        "test_clean.py",
        "def test_pure():\n    assert 2 + 2 == 4\n",
    );
    // Dynamically tainted (reads an external file outside project_root) but NOT permanently
    // statically tainted, so warm runs execute it traced alongside untraced tainted files.
    write_rel(
        &repo,
        "test_dyn_tainted.py",
        &format!(
            "import ext_mixed_helper\n\ndef test_ext_read():\n    assert ext_mixed_helper.read_text({ext_data_py:?}) == \"ext1\"\n"
        ),
    );
    write_rel(
        &repo,
        "test_tainted_prior.py",
        r#"import pytest
import ext_mixed_helper

@pytest.mark.no_cache
def test_prior():
    assert ext_mixed_helper.read_text("asset_a.txt") == "a1"
"#,
    );

    let cache_dir = tmp.path().join("cache");
    let make_opts = || {
        let mut opts = base_options(tmp.path(), &repo, &python);
        opts.run.cache_dir = Some(cache_dir.clone());
        opts.run.tier = ConfidenceTier::StrictImpacted;
        opts.run.env_overrides.insert(
            "PYTHONPATH".into(),
            third_party.to_string_lossy().into_owned(),
        );
        opts.cache = true;
        opts
    };

    // Run 1: `--trace --cache` seeds clean siblings and persists a full prior trace for
    // `test_tainted_prior.py` and `test_dyn_tainted.py`.
    let mut traced = make_opts();
    traced.run.trace = true;
    let run1 = execute_unified_run(&traced).await.expect("traced run1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.cache_seeded, 2, "{:?}", run1.report.traces);

    // Edit `test_tainted_prior.py` to probe `asset_b.txt` and add a brand-new permanently
    // tainted file `test_tainted_never_traced.py` that has NO prior trace.
    write_rel(
        &repo,
        "test_tainted_prior.py",
        r#"import pytest
import ext_mixed_helper

@pytest.mark.no_cache
def test_prior():
    assert ext_mixed_helper.probe_size("asset_b.txt") == 3
"#,
    );
    write_rel(
        &repo,
        "test_tainted_never_traced.py",
        "import pytest\n\n@pytest.mark.no_cache\ndef test_never_traced():\n    assert 3 + 3 == 6\n",
    );

    // Run 2: mixed `--cache` hits CAS for clean siblings, traces `test_dyn_tainted.py`,
    // invalidates stale `test_tainted_prior.py`, and does NOT bloat trace stores with
    // `test_tainted_never_traced.py`.
    let run2 = execute_unified_run(&make_opts()).await.expect("mixed run2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert_eq!(run2.report.tests_cached, 2, "{:?}", run2.report.results);
    assert!(
        run2.report
            .traces
            .iter()
            .any(|t| t.file_path == "test_dyn_tainted.py"),
        "{:?}",
        run2.report.traces
    );
    assert!(
        !run2
            .report
            .traces
            .iter()
            .any(|t| t.file_path == "test_tainted_prior.py"
                || t.file_path == "test_tainted_never_traced.py"),
        "{:?}",
        run2.report.traces
    );

    // Run 3: warm mixed `--cache` with unchanged traced sibling + already-invalidated tainted
    // file + never-traced tainted file stays idempotent: clean siblings stay cached,
    // `test_tainted_prior.py` retains `call_monitoring_skipped = true`, and
    // `test_tainted_never_traced.py` is never written to worktree or shared traces.
    let run3 = execute_unified_run(&make_opts())
        .await
        .expect("mixed warm run3");
    assert_eq!(run3.report.exit_code, 0, "{:?}", run3.report.results);
    assert_eq!(run3.report.tests_cached, 2, "{:?}", run3.report.results);

    let trace_files = collect_trace_json_files(&cache_dir);
    assert!(trace_files.len() >= 2, "{trace_files:?}");
    for tf in &trace_files {
        let raw = fs::read_to_string(tf).expect("read persisted trace");
        let parsed: pyrn_core::DynamicTraceFile =
            serde_json::from_str(&raw).expect("parse persisted trace");
        let idx = DynamicTraceIndex::from_trace_file(parsed);
        let prior = idx
            .by_test_file
            .get("test_tainted_prior.py")
            .unwrap_or_else(|| panic!("expected test_tainted_prior.py in {}", tf.display()));
        assert!(
            prior.call_monitoring_skipped,
            "warm mixed run must retain call_monitoring_skipped in {}: {prior:?}",
            tf.display()
        );
        assert!(
            !idx.by_test_file
                .contains_key("test_tainted_never_traced.py"),
            "never-traced permanently tainted file must not be written into {}",
            tf.display()
        );
        assert!(
            idx.by_test_file.contains_key("test_clean.py")
                && idx.by_test_file.contains_key("test_other.py")
                && idx.by_test_file.contains_key("test_dyn_tainted.py"),
            "expected sibling traces retained in {}",
            tf.display()
        );
    }

    // Run 4: mutating `asset_b.txt` under TIA `mapped_only` MUST still select and fail
    // `test_tainted_prior.py`.
    write_rel(&repo, "asset_b.txt", "b2-longer\n");
    let mut tia_opts = make_opts();
    tia_opts.tia = true;
    tia_opts.changed_files = vec!["asset_b.txt".into()];
    let run4 = execute_unified_run(&tia_opts).await.expect("tia run4");
    assert_ne!(run4.report.exit_code, 0, "{:?}", run4.report.results);
    let outcomes: BTreeMap<_, _> = run4
        .report
        .results
        .iter()
        .map(|r| (r.nodeid.as_str(), r.outcome))
        .collect();
    assert_eq!(
        outcomes.get("test_tainted_prior.py::test_prior").copied(),
        Some(TestOutcome::Failed),
        "already-invalidated tainted test must still fail closed under mapped_only: {outcomes:?}"
    );
}

#[test]
fn migration_call_monitoring_cases_cover_cache_blocked_clean_and_tainted_captures() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let third_party = tmp.path().join("site_pkg");
    write_rel(
        &third_party,
        "ext_mig_dep.py",
        r#"import os

def spin(n):
    acc = 0
    for i in range(n):
        acc += _step(i)
    return acc

def _step(x):
    return x + (1 if os.getenv("PYRN_MIG_CASE_UNUSED", "1") else 0)
"#,
    );
    write_rel(
        &repo,
        "app_mig.py",
        r#"import ext_mig_dep

def invoke():
    return ext_mig_dep.spin(10)
"#,
    );

    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = r#"import sys
from pathlib import Path
from types import SimpleNamespace

repo = Path(sys.argv[1])
site_pkg = Path(sys.argv[2])
sys.path.insert(0, str(repo))
sys.path.insert(0, str(site_pkg))

import pyrn_worker
import app_mig
import ext_mig_dep

class _FakeItem:
    def __init__(self, path, nodeid, markers=(), fixturenames=(), fixtureinfo=None):
        self.path = path
        self.nodeid = nodeid
        self._markers = [SimpleNamespace(name=m) for m in markers]
        self.fixturenames = fixturenames
        self._obj = lambda: None
        if fixtureinfo is not None:
            self._fixtureinfo = fixtureinfo

    def iter_markers(self):
        return list(self._markers)

trace_mod = pyrn_worker._trace_support()
tracer = trace_mod._WorkerTracer(repo, granularity="file")
tracer._item_dict = _FakeItem.__dict__["__dict__"]

def make_item(name, markers=(), fixturenames=(), fixtureinfo=None):
    return _FakeItem(
        repo / "test_mig_cases.py",
        f"test_mig_cases.py::{name}",
        markers=markers,
        fixturenames=fixturenames,
        fixtureinfo=fixtureinfo,
    )

counts = {"call": 0}
orig_call = tracer._calls.on_call
def counted_call(code, offset, callable_obj, arg0):
    counts["call"] += 1
    return orig_call(code, offset, callable_obj, arg0)
tracer._calls.on_call = counted_call

def peek_call_cb(slot):
    prev = sys.monitoring.register_callback(slot, sys.monitoring.events.CALL, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, sys.monitoring.events.CALL, prev)
    return prev

# Case 1: Uncached run (_ACTIVE_TRACER is None) -> CALL off, allow_snapshot=True.
trace_mod._ACTIVE_TRACER = None
with pyrn_worker._without_migration_call_monitoring() as mig_state:
    assert mig_state == [True], mig_state
assert mig_state == [True], mig_state

tracer.install()
try:
    slot = tracer.tool_id
    assert slot is not None
    orig_unverified = trace_mod._UNVERIFIED_AUDIT_CALLBACK
    orig_audit_installed = trace_mod._AUDIT_HOOK_INSTALLED

    # Prime CALL monitoring on ext_mig_dep.spin.
    tracer.begin_test(make_item("test_clean"))
    app_mig.invoke()
    assert id(ext_mig_dep.spin.__code__) in tracer._calls.armed

    # Case 3a: Clean cacheable capture -> CALL stays active, clean migration keeps allow_snapshot=True.
    assert tracer.has_cacheable_migration_capture() is True
    counts["call"] = 0
    with pyrn_worker._without_migration_call_monitoring() as mig_state:
        assert peek_call_cb(slot) is counted_call
        ext_mig_dep.spin(10)
        assert counts["call"] > 0
    assert mig_state == [True], mig_state

    # Case 3b: Clean cacheable capture -> taint during migration flips allow_snapshot=False.
    with pyrn_worker._without_migration_call_monitoring() as mig_state:
        assert peek_call_cb(slot) is counted_call
        tracer._taint_events += 1
    assert mig_state == [False], mig_state

    # Case 3c: Child-launch-only active capture stays cacheable until a non-child taint arrives.
    tracer.active.child_launch = SimpleNamespace(proof=None)
    tracer.active.taint_reasons.add("dynamic:subprocess.Popen")
    assert tracer.has_cacheable_migration_capture() is True
    tracer.active.taint_reasons.add("dynamic:external_file_read")
    assert tracer.has_cacheable_migration_capture() is False
    counts["call"] = 0
    with pyrn_worker._without_migration_call_monitoring() as mig_state:
        assert peek_call_cb(slot) is None
        ext_mig_dep.spin(10)
        assert counts["call"] == 0
    assert mig_state == [False], mig_state
    tracer.end_test("passed")

    # Case 2: Every session-level cache-block signal with an active tracer still installed
    # (e.g. explicit `--trace --cache`) suspends CALL AND suppresses SQLite template publication
    # (`allow_snapshot=False`) because third-party metadata probes cannot be observed.
    for blocker in (
        "unverified_audit",
        "no_audit_hook",
        "untraced_imports",
        "dynamic_plugin",
        "session_finalization",
    ):
        tracer.begin_test(make_item(f"test_blocked_{blocker}"))
        trace_mod._UNVERIFIED_AUDIT_CALLBACK = blocker == "unverified_audit"
        trace_mod._AUDIT_HOOK_INSTALLED = blocker != "no_audit_hook"
        tracer.untraced_imports_occurred = blocker == "untraced_imports"
        tracer._dynamic_plugin_registered = blocker == "dynamic_plugin"
        tracer._session_finalization_required = blocker == "session_finalization"
        try:
            assert tracer.is_session_cache_blocked() is True, blocker
            assert tracer.has_cacheable_migration_capture() is False, blocker
            counts["call"] = 0
            with pyrn_worker._without_migration_call_monitoring() as mig_state:
                assert peek_call_cb(slot) is None, blocker
                ext_mig_dep.spin(10)
                assert counts["call"] == 0, blocker
            assert mig_state == [False], (blocker, mig_state)
        finally:
            trace_mod._UNVERIFIED_AUDIT_CALLBACK = orig_unverified
            trace_mod._AUDIT_HOOK_INSTALLED = orig_audit_installed
            tracer.untraced_imports_occurred = False
            tracer._dynamic_plugin_registered = False
            tracer._session_finalization_required = False
            tracer.end_test("passed")

    # Case 4a: Already-tainted active capture in a non-cache-blocked mixed session ->
    # suspend CALL AND suppress template snapshot (allow_snapshot=False), and mark any
    # enclosing session-scoped fixture so a sibling clean test cannot seed stale CAS.
    session_fdef = SimpleNamespace(argname="django_db_setup", baseid="", scope="session")
    tainted_item = make_item("test_01_tainted", markers=("no_cache",))
    tracer.begin_test(tainted_item)
    assert "marker:no_cache" in tracer.active.taint_reasons
    assert tracer.has_cacheable_migration_capture() is False
    tok = tracer.begin_fixture_setup(session_fdef)
    counts["call"] = 0
    with pyrn_worker._without_migration_call_monitoring() as mig_state:
        assert peek_call_cb(slot) is None
        ext_mig_dep.spin(10)
        assert counts["call"] == 0
    assert mig_state == [False], mig_state
    tracer.end_fixture_setup(session_fdef, tok)
    rec_tainted = tracer.end_test("passed")
    assert rec_tainted.get("call_monitoring_skipped") is True, rec_tainted

    # Clean sibling item reusing that cached session fixture must inherit call_monitoring_skipped.
    clean_sibling = make_item(
        "test_02_clean",
        fixturenames=("django_db_setup",),
        fixtureinfo=SimpleNamespace(name2fixturedefs={"django_db_setup": [session_fdef]}),
    )
    clean_sibling.path = repo / "test_sibling.py"
    clean_sibling.nodeid = "test_sibling.py::test_02_clean"
    tracer.begin_test(clean_sibling)
    rec_sibling = tracer.end_test("passed")
    assert rec_sibling.get("call_monitoring_skipped") is True, rec_sibling

    # Case 4b: File-level accumulated taint in granularity="file" also suspends CALL + snapshot.
    tracer.begin_test(make_item("test_file_taint_accum"))
    tracer.file_taint_accum.add("dynamic:external_file_read")
    assert tracer.has_cacheable_migration_capture() is False
    with pyrn_worker._without_migration_call_monitoring() as mig_state:
        assert peek_call_cb(slot) is None
    assert mig_state == [False], mig_state
    tracer.end_test("passed")
finally:
    tracer.uninstall()

# Case 1b: After `StopSeedTrace` (`tracer.uninstall()`), `_ACTIVE_TRACER is None` ->
# CALL is off and SQLite template snapshots remain enabled (`allow_snapshot=True`).
assert trace_mod._ACTIVE_TRACER is None
with pyrn_worker._without_migration_call_monitoring() as mig_state:
    assert mig_state == [True], mig_state
assert mig_state == [True], mig_state
"#;
    let output = Command::new(&python)
        .current_dir(crate_dir.join("python"))
        .args(["-B", "-c", script])
        .arg(&repo)
        .arg(&third_party)
        .output()
        .expect("run python migration capture cases test");
    assert!(
        output.status.success(),
        "python migration cases test failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn cache_blocked_tia_cache_django_suspends_migration_call_keeps_templates_and_stops_peer_trace()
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
    write_rel(&repo, "shop/migrations/0001_seed.sql", "seed-v1\n");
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

def _run_seed(apps, schema_editor):
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    if slots:
        slot = slots[0]
        ev = sys.monitoring.events
        call_cb = _peek_cb(slot, ev.CALL)
        ret_cb = _peek_cb(slot, ev.PY_RETURN)
        res_cb = _peek_cb(slot, ev.PY_RESUME)
        state = f"call={call_cb is not None},ret={ret_cb is not None},res={res_cb is not None}"
    else:
        state = "tool=none"
    expected = os.environ.get("PYRN_EXPECT_MIG_STATE")
    if expected is not None:
        assert state == expected, f"expected {expected!r} during migration, got {state!r}"
    with open("shop/migrations/0001_seed.sql", encoding="utf-8") as fh:
        note = fh.read().strip()
    with schema_editor.connection.cursor() as cur:
        cur.execute("INSERT INTO shop_item (title) VALUES (%s)", [f"{note}:{state}"])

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
        migrations.RunPython(_run_seed),
    ]
"#,
    );
    write_rel(
        &repo,
        "conftest.py",
        "import sys\nsys.addaudithook(lambda event, args: None)\n",
    );
    for idx in 1..=4 {
        write_rel(
            &repo,
            &format!("tests/test_db_{idx}.py"),
            &format!(
                r#"import pytest
from shop.models import Item

@pytest.mark.django_db
def test_seeded_{idx}():
    titles = list(Item.objects.values_list("title", flat=True))
    assert len(titles) == 1 and titles[0].startswith("seed-v1:"), titles
"#
            ),
        );
    }

    // 1. Cache-blocked `--tia --cache` with 2 workers: boot audit hook triggers `StopSeedTrace`
    //    before unit 1 runs (`tool=none`), zero traces emitted, AND SQLite templates are saved
    //    and reused across workers and across runs.
    let cache_dir = tmp.path().join("cache_tia_blocked");
    let mut tia_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            cache_dir: Some(cache_dir.clone()),
            workers: Some(2),
            sqlite_template: true,
            env_overrides: [("PYRN_EXPECT_MIG_STATE".into(), "tool=none".into())].into(),
            ..RunConfig::default()
        },
        cache: true,
        tia: true,
        changed_files: vec!["shop/models.py".into()],
        ..UnifiedRunOptions::default()
    };
    let run1 = execute_unified_run(&tia_opts)
        .await
        .expect("cache-blocked tia run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.report.passed, 4, "{:?}", run1.report.results);
    assert!(run1.report.unverified_audit_callback);
    assert_eq!(run1.cache_seeded, 0);
    assert!(
        run1.report.traces.is_empty(),
        "boot audit veto must stop seed tracing under --tia --cache: {:?}",
        run1.report.traces
    );
    let run2 = execute_unified_run(&tia_opts)
        .await
        .expect("cache-blocked tia run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert!(
        run2.report.db_template_hits >= 2,
        "cache-blocked --tia --cache must preserve SQLite templates across workers/runs: {:?}",
        run2.report
    );

    // 2. Explicit `--trace` on the same cache-blocked session keeps tracing active, yet
    //    `has_cacheable_migration_capture()` MUST still suspend CALL during migrations AND
    //    suppress SQLite template publication so unobserved metadata probes never go stale.
    let explicit_cache = tmp.path().join("cache_tr");
    tia_opts.run.cache_dir = Some(explicit_cache.clone());
    tia_opts.run.trace = true;
    tia_opts.run.env_overrides.insert(
        "PYRN_EXPECT_MIG_STATE".into(),
        "call=False,ret=False,res=False".into(),
    );
    let traced_1 = execute_unified_run(&tia_opts)
        .await
        .expect("explicit trace cache-blocked run 1");
    assert_eq!(
        traced_1.report.exit_code, 0,
        "{:?}",
        traced_1.report.results
    );
    assert_eq!(traced_1.report.traces.len(), 4);
    let traced_2 = execute_unified_run(&tia_opts)
        .await
        .expect("explicit trace cache-blocked run 2");
    assert_eq!(
        traced_2.report.exit_code, 0,
        "{:?}",
        traced_2.report.results
    );
    assert_eq!(traced_2.report.traces.len(), 4);
    assert_eq!(
        traced_2.report.db_template_hits, 0,
        "cache-blocked explicit --trace run must suppress SQLite template publication while CALL is suspended: {:?}",
        traced_2.report
    );

    // 3. Mid-run peer `StopSeedTrace` under `--tia --cache` (without boot veto): one worker hits
    //    an unverified audit hook while a peer worker is mid-unit and stops peer tracing cleanly.
    let peer_repo = tmp.path().join("peer_repo");
    let sync_dir = tmp.path().join("peer_sync");
    fs::create_dir_all(&sync_dir).expect("create sync dir");
    write_rel(
        &peer_repo,
        "sync_helper.py",
        &format!(
            r#"from pathlib import Path
from time import monotonic, sleep

SYNC = Path({sync:?})

def wait_for(name, timeout=15.0):
    end = monotonic() + timeout
    while not (SYNC / name).exists():
        assert monotonic() < end, f"timed out waiting for {{name}}"
        sleep(0.01)
"#,
            sync = sync_dir.to_string_lossy()
        ),
    );
    write_rel(
        &peer_repo,
        "tests/test_01_veto.py",
        r#"import sys
from sync_helper import SYNC, wait_for

def test_register_audit_hook():
    wait_for("peer_started")
    sys.addaudithook(lambda event, args: None)
    (SYNC / "veto_sent").touch()
"#,
    );
    let mut peer_tests = String::from(
        "from sync_helper import SYNC, wait_for\n\ndef test_00_start():\n    (SYNC / 'peer_started').touch()\n    wait_for('veto_sent')\n",
    );
    for i in 1..=20 {
        peer_tests.push_str(&format!(
            "def test_{i:02}_work():\n    import time\n    time.sleep(0.02)\n    assert {i} > 0\n"
        ));
    }
    write_rel(&peer_repo, "tests/test_02_peer.py", &peer_tests);

    let mut peer_opts = base_options(tmp.path(), &peer_repo, &python);
    peer_opts.run.cache_dir = Some(tmp.path().join("cache_peer_tia"));
    peer_opts.run.workers = Some(2);
    peer_opts.run.shard_heavy = false;
    peer_opts.cache = true;
    peer_opts.tia = true;
    peer_opts.changed_files = vec!["sync_helper.py".into()];
    let peer_run = execute_unified_run(&peer_opts)
        .await
        .expect("peer stop_seed_trace under --tia --cache");
    assert_eq!(
        peer_run.report.exit_code, 0,
        "{:?}",
        peer_run.report.results
    );
    assert_eq!(peer_run.report.passed, 22, "{:?}", peer_run.report.results);
    assert!(peer_run.report.unverified_audit_callback);
    assert_eq!(peer_run.cache_seeded, 0);
    assert!(
        !peer_run
            .report
            .traces
            .iter()
            .any(|t| t.nodeid.ends_with("::test_20_work")),
        "peer worker must stop seed tracing mid-unit after StopSeedTrace under --tia --cache: {:?}",
        peer_run.report.traces
    );
    assert!(!peer_run.report.trace_symbols_verified);
}

#[tokio::test]
async fn mixed_django_tainted_first_suspends_migration_call_without_publishing_unverified_template()
{
    let Some(python) = django_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    // Place the helper under `<repo>/.venv/site-packages` (benign external prefix) so importing
    // it emits zero audit taint; ONLY CALL-based metadata-probe tracking catches `os.path.exists`.
    let third_party = repo.join(".venv").join("site-packages");
    let flag_path = tmp.path().join("mixed_external_flag.txt");

    write_rel(
        &third_party,
        "mixed_probe_pkg.py",
        &format!(
            r#"import os

FLAG_PATH = {flag:?}

def choose_title():
    if os.path.exists(FLAG_PATH):
        return f"flag-present-{{os.stat(FLAG_PATH).st_size}}"
    return "flag-absent"
"#,
            flag = flag_path.to_string_lossy()
        ),
    );
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\nmarkers =\n    no_cache: disable cache\n",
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
        r#"import sys
from django.db import migrations, models
import mixed_probe_pkg

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _seed(apps, schema_editor):
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    if slots:
        slot = slots[0]
        call_cb = _peek_cb(slot, sys.monitoring.events.CALL)
        state = f"call={call_cb is not None}"
    else:
        state = "tool=none"
    title = f"{mixed_probe_pkg.choose_title()}:{state}"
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
        migrations.RunPython(_seed),
    ]
"#,
    );
    // Tainted test runs BEFORE clean sibling in the same file (creating django_db_setup).
    write_rel(
        &repo,
        "tests/test_mixed_db.py",
        r#"import pytest
from shop.models import Item

@pytest.mark.no_cache
@pytest.mark.django_db
def test_01_tainted_builds_db():
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["flag-absent:call=False"], titles

@pytest.mark.django_db
def test_02_clean_sibling():
    titles = list(Item.objects.values_list("title", flat=True))
    assert len(titles) == 1 and titles[0].startswith("flag-absent:"), titles
"#,
    );
    // Clean test in a separate file would clone a SQLite template if test_01 published one!
    write_rel(
        &repo,
        "tests/test_z_clean.py",
        r#"import pytest
from shop.models import Item

@pytest.mark.django_db
def test_clean_other_file():
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["flag-absent:call=True"], titles
"#,
    );

    let cache_dir = tmp.path().join("cache");
    let make_opts = |target: Option<&str>| {
        let mut opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                cache_dir: Some(cache_dir.clone()),
                workers: Some(1),
                sqlite_template: true,
                targets: target.map(|t| vec![t.to_owned()]).unwrap_or_default(),
                env_overrides: [(
                    "PYTHONPATH".into(),
                    third_party.to_string_lossy().into_owned(),
                )]
                .into(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        opts.tia = target.is_some();
        if let Some(t) = target {
            opts.changed_files = vec![t.to_owned()];
        }
        opts
    };

    // Run 1: execute `tests/test_mixed_db.py` first (`test_01_tainted_builds_db` runs migration
    // with CALL suspended, MUST suppress SQLite template publication AND mark the session
    // fixture `call_monitoring_skipped` so `test_02_clean_sibling` never seeds stale CAS).
    let run1 = execute_unified_run(&make_opts(Some("tests/test_mixed_db.py")))
        .await
        .expect("mixed db run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.report.passed, 2, "{:?}", run1.report.results);
    assert_eq!(
        run1.cache_seeded, 0,
        "clean sibling sharing unobserved migration fixture must not seed CAS: {:?}",
        run1.report.traces
    );
    let sib_trace = run1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_mixed_db.py::test_02_clean_sibling")
        .expect("sibling trace");
    assert!(sib_trace.call_monitoring_skipped, "{sib_trace:?}");

    // Run 2: execute `tests/test_z_clean.py`: MUST NOT hit a template clone from Run 1, MUST run
    // migration with `call=True`, detect the third-party `os.path.exists()` probe, and refuse CAS.
    let run2 = execute_unified_run(&make_opts(Some("tests/test_z_clean.py")))
        .await
        .expect("clean db run 2");
    assert_eq!(
        run2.report.exit_code, 0,
        "results={:?}\ntraces={:?}",
        run2.report.results, run2.report.traces
    );
    assert_eq!(
        run2.report.db_template_hits, 0,
        "already-tainted mixed capture must not publish a SQLite template for clean tests: {:?}",
        run2.report
    );
    assert_eq!(run2.cache_seeded, 0, "{:?}", run2.report.traces);
    let clean_tr = run2
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_z_clean.py::test_clean_other_file")
        .expect("clean trace");
    assert!(
        clean_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "clean test must still observe third-party migration probe: {clean_tr:?}"
    );

    // Run 3: external flag appears -> full `--cache` run must re-execute ALL tests and fail.
    fs::write(&flag_path, "changed").expect("write external flag");
    let run3 = execute_unified_run(&make_opts(None))
        .await
        .expect("post-flag run 3");
    assert_eq!(run3.report.tests_cached, 0, "{:?}", run3.report.results);
    assert_eq!(run3.report.failed, 3, "{:?}", run3.report.results);
}

#[tokio::test]
async fn session_veto_stop_trace_and_pass2_fallback_invalidate_stale_traces_for_tia_mapped_only() {
    let Some(python) = test_python_312() else {
        return;
    };

    for (mode, workers) in [
        ("tia_cache_stop_trace", 1),
        ("tia_cache_stop_trace", 2),
        ("pass2_fallback_session_veto", 1),
        ("pass2_fallback_session_veto", 2),
    ] {
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        let third_party = tmp.path().join("ext_site");
        let pass2_marker = tmp.path().join("pass1_ran.marker");

        write_rel(
            &third_party,
            "ext_dep_veto.py",
            r#"import os

def read_text(rel_path):
    with open(rel_path, "r", encoding="utf-8") as fh:
        return fh.read().strip()

def probe_size(rel_path):
    if not os.path.exists(rel_path):
        return -1
    return os.stat(rel_path).st_size
"#,
        );
        write_rel(
            &repo,
            "pyrn.toml",
            "unknown_path_policy = \"mapped_only\"\n",
        );
        write_rel(&repo, "asset_a.txt", "a1\n");
        write_rel(&repo, "asset_b.txt", "b1\n");
        write_rel(
            &repo,
            "test_other.py",
            r#"def test_reads_both():
    assert open("asset_a.txt").read().strip() == "a1"
    assert open("asset_b.txt").read().strip() == "b1"
"#,
        );
        write_rel(
            &repo,
            "test_clean.py",
            "def test_pure():\n    assert 2 + 2 == 4\n",
        );
        write_rel(
            &repo,
            "test_b_target.py",
            r#"import ext_dep_veto

def test_dynamic_asset():
    assert ext_dep_veto.read_text("asset_a.txt") == "a1"
"#,
        );

        let cache_dir = tmp.path().join("cache");
        let make_opts = || {
            let mut opts = base_options(tmp.path(), &repo, &python);
            opts.run.cache_dir = Some(cache_dir.clone());
            opts.run.workers = Some(workers);
            opts.run.tier = ConfidenceTier::StrictImpacted;
            opts.run.env_overrides.insert(
                "PYTHONPATH".into(),
                third_party.to_string_lossy().into_owned(),
            );
            opts.cache = true;
            opts
        };

        // Run 1: full `--trace --cache` seeds CAS and persists full traces
        // (`call_monitoring_skipped = false`) recording ONLY `asset_a.txt` for `test_b_target.py`.
        let mut run1_opts = make_opts();
        run1_opts.run.trace = true;
        let run1 = execute_unified_run(&run1_opts).await.expect("run 1");
        assert_eq!(
            run1.report.exit_code, 0,
            "{mode}: {:?}",
            run1.report.results
        );
        assert_eq!(run1.cache_seeded, 3, "{mode}: {:?}", run1.report.traces);
        let r1_tr = run1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == "test_b_target.py::test_dynamic_asset")
            .expect("initial full trace");
        assert!(!r1_tr.call_monitoring_skipped, "{mode}: {r1_tr:?}");

        // Edit `test_b_target.py` to switch to a third-party metadata probe on `asset_b.txt`
        // and introduce a session veto.
        if mode == "tia_cache_stop_trace" {
            // Register the unverified audit hook at worker boot (`conftest.py`) so
            // `StopSeedTrace` disarms tracing deterministically before `test_b_target.py`
            // regardless of Run 1 timing history or worker count.
            write_rel(
                &repo,
                "conftest.py",
                "import sys\nsys.addaudithook(lambda event, args: None)\n",
            );
            write_rel(
                &repo,
                "test_b_target.py",
                r#"import os
import sys
import ext_dep_veto

def test_dynamic_asset():
    if os.environ.get("PYRN_EXPECT_UNTRACED") == "1":
        assert not any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))
    assert ext_dep_veto.probe_size("asset_b.txt") == 3
"#,
            );
            let mut run2_opts = make_opts();
            run2_opts.tia = true;
            run2_opts.changed_files = vec!["test_b_target.py".into()];
            run2_opts
                .run
                .env_overrides
                .insert("PYRN_EXPECT_UNTRACED".into(), "1".into());
            let run2 = execute_unified_run(&run2_opts)
                .await
                .expect("run 2 tia_cache_stop_trace");
            assert_eq!(
                run2.report.exit_code, 0,
                "{mode}: {:?}",
                run2.report.results
            );
            assert!(run2.report.unverified_audit_callback);
            assert!(
                !run2
                    .report
                    .traces
                    .iter()
                    .any(|t| t.file_path == "test_b_target.py"),
                "{mode}: StopSeedTrace must skip tracing test_b_target.py: {:?}",
                run2.report.traces
            );
        } else {
            // Pass 1 has warm CAS hits (`test_clean.py` + `test_other.py`), runs `test_b_target.py`,
            // hits a dynamic plugin veto, and falls back to Pass 2 WITHOUT re-arming tracing.
            write_rel(
                &repo,
                "test_b_target.py",
                &format!(
                    r#"import os
import sys
from pathlib import Path
import ext_dep_veto

MARKER = Path({marker:?})

def test_dynamic_asset(pytestconfig):
    has_tool = any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))
    if not MARKER.exists():
        MARKER.write_text("pass1", encoding="utf-8")
        pytestconfig.pluginmanager.register(object(), "late_pass1_veto")
    elif os.environ.get("PYRN_EXPECT_PASS2_UNTRACED") == "1":
        assert not has_tool, "Pass 2 fallback after session veto must not re-arm tracing"
    assert ext_dep_veto.probe_size("asset_b.txt") == 3
"#,
                    marker = pass2_marker.to_string_lossy()
                ),
            );
            let mut run2_opts = make_opts();
            run2_opts.tia = true;
            run2_opts.changed_files = vec![
                "test_clean.py".into(),
                "test_other.py".into(),
                "test_b_target.py".into(),
            ];
            run2_opts
                .run
                .env_overrides
                .insert("PYRN_EXPECT_PASS2_UNTRACED".into(), "1".into());
            let run2 = execute_unified_run(&run2_opts)
                .await
                .expect("run 2 pass2_fallback_session_veto");
            assert_eq!(
                run2.report.exit_code, 0,
                "{mode}: {:?}",
                run2.report.results
            );
            assert!(run2.report.dynamic_plugin_registered);
            assert_eq!(run2.report.tests_cached, 0);
            assert!(
                run2.report.traces.is_empty(),
                "{mode}: Pass 2 fallback after session veto must skip tracing: {:?}",
                run2.report.traces
            );
            assert!(pass2_marker.is_file(), "{mode}: expected Pass 1 marker");
        }

        // Verify persisted traces invalidated `test_b_target.py` (`call_monitoring_skipped = true`)
        // while keeping unexecuted `test_clean.py` intact in `tia_cache_stop_trace`.
        let mut trace_files = Vec::new();
        let mut stack = vec![cache_dir.clone()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(dir).expect("read cache dir").flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.file_name().and_then(|n| n.to_str()) == Some("dynamic_traces.json") {
                    trace_files.push(path);
                }
            }
        }
        assert!(
            !trace_files.is_empty(),
            "{mode}: missing dynamic_traces.json"
        );
        let mut persisted_idx = DynamicTraceIndex::default();
        for tf in &trace_files {
            let raw = fs::read_to_string(tf).expect("read persisted trace");
            let file: pyrn_core::DynamicTraceFile =
                serde_json::from_str(&raw).expect("parse persisted trace");
            persisted_idx.merge(file);
        }
        let persisted_b = persisted_idx
            .by_test_file
            .get("test_b_target.py")
            .expect("persisted marker for test_b_target.py");
        assert!(
            persisted_b.call_monitoring_skipped,
            "{mode}: stale prior trace for test_b_target.py must be invalidated: {persisted_b:?}"
        );
        if mode == "tia_cache_stop_trace" {
            let persisted_clean = persisted_idx
                .by_test_file
                .get("test_clean.py")
                .expect("unexecuted test_clean.py trace preserved");
            assert!(
                !persisted_clean.call_monitoring_skipped,
                "{mode}: unexecuted clean file must keep its verified trace: {persisted_clean:?}"
            );
        }

        // Snapshot base tree, mutate `asset_b.txt`, and verify BOTH snapshot `plan_python_tests`
        // AND live `--tia --cache --changed-files asset_b.txt` under `mapped_only` select & fail
        // `test_b_target.py` (zero false-green TIA!).
        let base_tree = InMemoryTree::load_from_fs(&repo).expect("load base tree");
        write_rel(&repo, "asset_b.txt", "b2-longer\n");
        let cand_tree = InMemoryTree::load_from_fs(&repo).expect("load candidate tree");
        let plan = plan_python_tests(
            Some(&base_tree),
            &cand_tree,
            Some(&persisted_idx),
            &PlanOptions {
                tier: ConfidenceTier::StrictImpacted,
                ..PlanOptions::default()
            },
        );
        assert!(
            plan.selected_files.iter().any(|f| f == "test_b_target.py"),
            "{mode}: plan_python_tests must fail closed for invalidated test_b_target.py: {:?}",
            plan.selected_files
        );

        let mut run3_opts = make_opts();
        run3_opts.tia = true;
        run3_opts.changed_files = vec!["asset_b.txt".into()];
        let run3 = execute_unified_run(&run3_opts)
            .await
            .expect("run 3 tia mapped_only");
        assert_ne!(
            run3.report.exit_code, 0,
            "{mode}: live --tia --cache must catch changed asset_b.txt: {:?}",
            run3.report.results
        );
        let outcomes: BTreeMap<_, _> = run3
            .report
            .results
            .iter()
            .map(|r| (r.nodeid.as_str(), r.outcome))
            .collect();
        assert_eq!(
            outcomes
                .get("test_b_target.py::test_dynamic_asset")
                .copied(),
            Some(TestOutcome::Failed),
            "{mode}: test_b_target.py must run and fail on asset_b.txt change: {outcomes:?}"
        );
    }
}

#[tokio::test]
async fn cache_blocked_explicit_trace_migration_external_read_suppresses_stale_sqlite_template() {
    let Some(python) = django_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let external_seed = tmp.path().join("external_seed.txt");
    fs::write(&external_seed, "ext-v1\n").expect("write external seed");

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
        &format!(
            r#"import sys
from django.db import migrations, models

EXTERNAL_SEED = {seed:?}

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _run_external_seed(apps, schema_editor):
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    assert slots, "explicit --trace must keep tracer installed"
    slot = slots[0]
    ev = sys.monitoring.events
    assert _peek_cb(slot, ev.CALL) is None, "cache-blocked session must still suspend CALL during migration"
    with open(EXTERNAL_SEED, encoding="utf-8") as fh:
        title = fh.read().strip()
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
        migrations.RunPython(_run_external_seed),
    ]
"#,
            seed = external_seed.to_string_lossy()
        ),
    );
    write_rel(
        &repo,
        "conftest.py",
        "import sys\nsys.addaudithook(lambda event, args: None)\n",
    );
    write_rel(
        &repo,
        "tests/test_ext_seed.py",
        r#"import pytest
from shop.models import Item

@pytest.mark.django_db
def test_external_seed_rows():
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["ext-v1"], titles
"#,
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            cache_dir: Some(tmp.path().join("cache_ext")),
            workers: Some(1),
            sqlite_template: true,
            trace: true,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: migration runs with CALL suspended (`unverified_audit_callback`), records
    // `dynamic:external_file_read` via the audit hook, and MUST suppress SQLite template publication.
    let run1 = execute_unified_run(&opts).await.expect("run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert!(run1.report.unverified_audit_callback);
    assert_eq!(run1.cache_seeded, 0);
    let tr1 = run1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_ext_seed.py::test_external_seed_rows")
        .expect("trace for test_external_seed_rows");
    assert!(
        tr1.taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "expected migration external read taint in trace: {tr1:?}"
    );

    // Run 2 (external file unchanged): must NOT reuse a SQLite template from Run 1.
    let run2 = execute_unified_run(&opts).await.expect("run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert_eq!(
        run2.report.db_template_hits, 0,
        "tainted migration in cache-blocked explicit --trace run must not publish a SQLite template: {:?}",
        run2.report
    );

    // Run 3 (external file modified): must re-run migration and fail instead of falsely passing
    // on stale rows cloned from a cached SQLite template.
    fs::write(&external_seed, "ext-v2\n").expect("update external seed");
    let run3 = execute_unified_run(&opts).await.expect("run 3");
    assert_eq!(run3.report.db_template_hits, 0, "{:?}", run3.report);
    assert_eq!(run3.report.tests_cached, 0, "{:?}", run3.report.results);
    assert_eq!(
        run3.report.failed, 1,
        "changing external file read by RunPython migration must cause test failure: {:?}",
        run3.report.results
    );
}

#[tokio::test]
async fn cache_blocked_explicit_trace_migration_metadata_probe_suppresses_stale_sqlite_template() {
    let Some(python) = django_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    // Place the helper under `<repo>/.venv/site-packages` (benign external prefix) so importing
    // it emits zero audit taint; `os.path.exists()` produces NO audit event while CALL is off.
    let third_party = repo.join(".venv").join("site-packages");
    let flag_path = tmp.path().join("blocked_probe_flag.txt");

    write_rel(
        &third_party,
        "blocked_probe_pkg.py",
        &format!(
            r#"import os

FLAG_PATH = {flag:?}

def choose_title():
    if os.path.exists(FLAG_PATH):
        return f"flag-present-{{os.stat(FLAG_PATH).st_size}}"
    return "flag-absent"
"#,
            flag = flag_path.to_string_lossy()
        ),
    );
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
        r#"import sys
from django.db import migrations, models
import blocked_probe_pkg

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _run_probe_seed(apps, schema_editor):
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    assert slots, "explicit --trace must keep tracer installed"
    slot = slots[0]
    assert _peek_cb(slot, sys.monitoring.events.CALL) is None, (
        "cache-blocked session must still suspend CALL during migration"
    )
    title = blocked_probe_pkg.choose_title()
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
        migrations.RunPython(_run_probe_seed),
    ]
"#,
    );
    write_rel(
        &repo,
        "conftest.py",
        "import sys\nsys.addaudithook(lambda event, args: None)\n",
    );
    write_rel(
        &repo,
        "tests/test_meta_probe.py",
        r#"import pytest
from shop.models import Item

@pytest.mark.django_db
def test_metadata_probe_seed_rows():
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["flag-absent"], titles
"#,
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            cache_dir: Some(tmp.path().join("cache_mp")),
            workers: Some(1),
            sqlite_template: true,
            trace: true,
            env_overrides: [(
                "PYTHONPATH".into(),
                third_party.to_string_lossy().into_owned(),
            )]
            .into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: explicit `--trace --cache` on a cache-blocked session suspends CALL during the
    // migration (so the third-party `os.path.exists()` probe emits zero audit taint) AND MUST
    // suppress SQLite template publication so later runs cannot clone stale rows.
    let run1 = execute_unified_run(&opts).await.expect("run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert!(run1.report.unverified_audit_callback);
    assert_eq!(run1.cache_seeded, 0);
    let tr1 = run1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_meta_probe.py::test_metadata_probe_seed_rows")
        .expect("trace for test_metadata_probe_seed_rows");
    assert!(
        !tr1.taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "expected third-party os.path.exists() probe to emit no audit taint with CALL off: {tr1:?}"
    );

    // Run 2 (flag still absent): must NOT hit a SQLite template from Run 1.
    let run2 = execute_unified_run(&opts).await.expect("run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert_eq!(
        run2.report.db_template_hits, 0,
        "suspended CALL migration under active tracer must not publish a SQLite template: {:?}",
        run2.report
    );

    // Run 3 (external flag appears): migration must re-run and fail instead of falsely passing
    // on stale rows cloned from a cached SQLite template.
    fs::write(&flag_path, "flag-on").expect("create external flag");
    let run3 = execute_unified_run(&opts).await.expect("run 3");
    assert_eq!(run3.report.db_template_hits, 0, "{:?}", run3.report);
    assert_eq!(run3.report.tests_cached, 0, "{:?}", run3.report.results);
    assert_eq!(
        run3.report.failed, 1,
        "creating external flag probed by RunPython migration must cause test failure: {:?}",
        run3.report.results
    );
}

#[tokio::test]
async fn dependent_session_fixture_propagates_call_monitoring_skipped_to_later_consumers() {
    let Some(python) = django_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    // Place the helper under `<repo>/.venv/site-packages` (benign external prefix) so importing
    // it emits zero audit taint; ONLY CALL-based metadata-probe tracking catches `os.path.exists`.
    let third_party = repo.join(".venv").join("site-packages");
    let flag_path = tmp.path().join("dep_fixture_flag.txt");

    write_rel(
        &third_party,
        "dep_probe_pkg.py",
        &format!(
            r#"import os

FLAG_PATH = {flag:?}

def choose_title():
    if os.path.exists(FLAG_PATH):
        return f"flag-present-{{os.stat(FLAG_PATH).st_size}}"
    return "flag-absent"
"#,
            flag = flag_path.to_string_lossy()
        ),
    );
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\nmarkers =\n    no_cache: disable cache\n",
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
        r#"import sys
from django.db import migrations, models
import dep_probe_pkg

def _peek_cb(slot, event):
    prev = sys.monitoring.register_callback(slot, event, None)
    if prev is not None:
        sys.monitoring.register_callback(slot, event, prev)
    return prev

def _seed(apps, schema_editor):
    slots = [i for i in range(6) if sys.monitoring.get_tool(i) == "pyrn-worker-tia"]
    if slots:
        call_cb = _peek_cb(slots[0], sys.monitoring.events.CALL)
        state = f"call={call_cb is not None}"
    else:
        state = "tool=none"
    title = f"{dep_probe_pkg.choose_title()}:{state}"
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
        migrations.RunPython(_seed),
    ]
"#,
    );
    write_rel(
        &repo,
        "conftest.py",
        r#"import pytest
from shop.models import Item

@pytest.fixture(scope="session")
def outer_session_fixture(request):
    request.getfixturevalue("django_db_setup")
    with request.getfixturevalue("django_db_blocker").unblock():
        return list(Item.objects.values_list("title", flat=True))

@pytest.fixture(scope="session")
def outer_after_db_fixture(request):
    request.getfixturevalue("django_db_setup")
    with request.getfixturevalue("django_db_blocker").unblock():
        return list(Item.objects.values_list("title", flat=True))
"#,
    );
    write_rel(
        &repo,
        "tests/test_chain.py",
        r#"import pytest
from shop.models import Item

@pytest.mark.no_cache
@pytest.mark.django_db
def test_01_tainted_builds_db():
    assert list(Item.objects.values_list("title", flat=True)) == ["flag-absent:call=False"]

def test_02_outer_resolves_db_dynamically(outer_session_fixture):
    assert outer_session_fixture == ["flag-absent:call=False"]

@pytest.mark.django_db
def test_02b_outer_after_existing_db_in_request(outer_after_db_fixture):
    assert outer_after_db_fixture == ["flag-absent:call=False"]

def test_03_clean_reuses_outer_only(outer_session_fixture):
    assert outer_session_fixture == ["flag-absent:call=False"]

def test_04_clean_reuses_outer_after_db_only(outer_after_db_fixture):
    assert outer_after_db_fixture == ["flag-absent:call=False"]
"#,
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            cache_dir: Some(tmp.path().join("cache_dep")),
            workers: Some(1),
            sqlite_template: true,
            env_overrides: [(
                "PYTHONPATH".into(),
                third_party.to_string_lossy().into_owned(),
            )]
            .into(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: test_01 builds `django_db_setup` with CALL suspended; test_02 and test_02b create
    // session fixtures calling `request.getfixturevalue("django_db_setup")` (both before and after
    // `django_db_setup` is already in `_fixture_defs`); test_03 and test_04 consume ONLY those
    // outer fixtures. ALL 5 must inherit `call_monitoring_skipped == true` and seed 0 CAS entries!
    let run1 = execute_unified_run(&opts).await.expect("run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.report.passed, 5, "{:?}", run1.report.results);
    assert_eq!(
        run1.cache_seeded, 0,
        "downstream consumers of dependent cached fixtures must not certify CAS: {:?}",
        run1.report.traces
    );
    for suffix in [
        "::test_01_tainted_builds_db",
        "::test_02_outer_resolves_db_dynamically",
        "::test_02b_outer_after_existing_db_in_request",
        "::test_03_clean_reuses_outer_only",
        "::test_04_clean_reuses_outer_after_db_only",
    ] {
        let tr = run1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing trace for {suffix}: {:?}", run1.report.traces));
        assert!(
            tr.call_monitoring_skipped,
            "expected call_monitoring_skipped=true for {suffix}: {tr:?}"
        );
    }

    // Run 2: external flag appears -> ALL 5 tests must re-execute and fail (zero stale CAS hits).
    fs::write(&flag_path, "flag-on").expect("create external flag");
    let run2 = execute_unified_run(&opts).await.expect("run 2");
    assert_eq!(run2.report.tests_cached, 0, "{:?}", run2.report.results);
    assert_eq!(
        run2.report.failed, 5,
        "changing external flag must cause all 5 tests to re-run and fail: {:?}",
        run2.report.results
    );
}

#[tokio::test]
async fn warm_all_call_skipped_environ_iter_cache_run_skips_trace_rewrites() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(&repo, "pytest.ini", "[pytest]\ntestpaths = tests\n");
    // Simulate Pydantic's pattern: tests are statically clean (so `\0suspend-tainted-tail:v1` is
    // active) and every test triggers `dynamic:environ_iter` mid-item suspension -> all emitted
    // `report.traces` have `call_monitoring_skipped = true` and `monitoring_backend = ""`.
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
import pytest

@pytest.fixture(autouse=True)
def scan_env_keys():
    _ = list(os.environ)
"#,
    );
    write_rel(&repo, "data.txt", "v1\n");
    write_rel(
        &repo,
        "tests/test_env_a.py",
        r#"def test_one():
    assert 1 + 1 == 2
"#,
    );
    write_rel(
        &repo,
        "tests/test_env_b.py",
        r#"def test_two():
    assert 2 + 2 == 4
"#,
    );

    let cache_dir = tmp.path().join("cache");
    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.run.cache_dir = Some(cache_dir.clone());
    opts.run.tier = ConfidenceTier::StrictImpacted;
    opts.cache = true;

    // Run 1 (cold): persists both worktree and shared trace files with `monitoring_backend = ""`
    // and every record marked `call_monitoring_skipped = true`.
    let run1 = execute_unified_run(&opts).await.expect("cold run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.report.passed, 2, "{:?}", run1.report.results);
    assert_eq!(run1.cache_seeded, 0, "{:?}", run1.report.traces);
    assert_eq!(run1.report.traces.len(), 2, "{:?}", run1.report.traces);
    assert!(
        run1.report
            .traces
            .iter()
            .all(|tr| tr.call_monitoring_skipped
                && tr.taint_reasons.iter().any(|r| r == "dynamic:environ_iter")),
        "expected all traces to suspend on dynamic:environ_iter: {:?}",
        run1.report.traces
    );

    let trace_files = collect_trace_json_files(&cache_dir);
    assert!(
        trace_files.len() >= 2,
        "expected both worktree and shared dynamic_traces*.json, got {trace_files:?}"
    );
    let sentinel_mtime =
        std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    let mut snapshots = Vec::new();
    for path in &trace_files {
        let bytes = fs::read(path).expect("read trace bytes");
        let parsed: pyrn_core::DynamicTraceFile =
            serde_json::from_slice(&bytes).expect("parse persisted trace");
        assert_eq!(parsed.monitoring_backend, "", "{}", path.display());
        assert_eq!(parsed.tests.len(), 2, "{}", path.display());
        assert!(
            parsed.tests.iter().all(|tr| tr.call_monitoring_skipped),
            "{}: {:?}",
            path.display(),
            parsed.tests
        );
        let file = fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open trace for sentinel mtime");
        file.set_modified(sentinel_mtime)
            .expect("set sentinel mtime");
        let recorded_mtime = fs::metadata(path)
            .expect("trace metadata")
            .modified()
            .expect("modified time");
        snapshots.push((path.clone(), recorded_mtime, bytes));
    }

    // Run 2 (warm unchanged): must NOT rewrite either worktree or shared `dynamic_traces*.json`
    // and must keep `cas_store_ms` minimal.
    let run2 = execute_unified_run(&opts).await.expect("warm run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert_eq!(run2.report.passed, 2, "{:?}", run2.report.results);
    assert_eq!(run2.report.traces.len(), 2, "{:?}", run2.report.traces);
    assert!(
        run2.report
            .traces
            .iter()
            .all(|tr| tr.call_monitoring_skipped),
        "{:?}",
        run2.report.traces
    );
    for (path, before_mtime, before_bytes) in &snapshots {
        let after_mtime = fs::metadata(path)
            .expect("trace metadata after warm")
            .modified()
            .expect("modified time after warm");
        let after_bytes = fs::read(path).expect("trace bytes after warm");
        assert_eq!(
            &after_mtime,
            before_mtime,
            "warm all-call-skipped run must not rewrite {}",
            path.display()
        );
        assert_eq!(
            &after_bytes,
            before_bytes,
            "warm all-call-skipped run altered bytes of {}",
            path.display()
        );
    }

    // Run 3 (edited test adds an asset read): MUST rewrite BOTH worktree and shared trace files
    // with the updated trace evidence.
    write_rel(
        &repo,
        "tests/test_env_a.py",
        r#"def test_one():
    with open("data.txt", encoding="utf-8") as fh:
        assert fh.read().strip() == "v1"
"#,
    );
    let run3 = execute_unified_run(&opts).await.expect("edited run 3");
    assert_eq!(run3.report.exit_code, 0, "{:?}", run3.report.results);
    for (path, before_mtime, _) in &snapshots {
        let after_mtime = fs::metadata(path)
            .expect("trace metadata after edit")
            .modified()
            .expect("modified time after edit");
        assert_ne!(
            &after_mtime,
            before_mtime,
            "edited test must rewrite {}",
            path.display()
        );
        let parsed = DynamicTraceIndex::load_json(path).expect("reload updated trace");
        let tr = parsed
            .by_nodeid
            .get("tests/test_env_a.py::test_one")
            .expect("test_one trace");
        assert!(
            tr.read_assets.iter().any(|a| a == "data.txt"),
            "updated trace in {} must record new asset read: {tr:?}",
            path.display()
        );
    }
}

#[tokio::test]
async fn permanently_tainted_suite_with_platform_gated_zero_static_file_skips_tracing() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(&repo, "pytest.ini", "[pytest]\ntestpaths = tests\n");
    write_rel(
        &repo,
        "pkg/__init__.py",
        "import os\nCWD_ROOT = os.path.abspath(os.getcwd())\n",
    );
    write_rel(
        &repo,
        "tests/test_main.py",
        "import pkg\n\ndef test_regular():\n    assert pkg.CWD_ROOT\n",
    );
    // Platform-gated tests produce zero static top-level `def test_*` entries in the graph,
    // yet unconditionally import `pkg` (`call:cwd_abspath`).
    write_rel(
        &repo,
        "tests/test_gated.py",
        r#"import sys
import pkg

if sys.platform != "nonexistent_os":
    def test_dynamic_gated():
        assert pkg.CWD_ROOT
"#,
    );

    let cache_dir = tmp.path().join("cache");
    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.run.cache_dir = Some(cache_dir.clone());
    opts.run.tier = ConfidenceTier::StrictImpacted;
    opts.cache = true;

    for label in ["cold", "warm"] {
        let outcome = execute_unified_run(&opts).await.expect(label);
        assert_eq!(
            outcome.report.exit_code, 0,
            "{label}: {:?}",
            outcome.report.results
        );
        assert_eq!(
            outcome.report.passed, 2,
            "{label}: {:?}",
            outcome.report.results
        );
        assert!(
            outcome.report.traces.is_empty(),
            "{label}: permanently tainted suite with gated 0-static-key file must skip tracing: {:?}",
            outcome.report.traces
        );
        assert!(
            collect_trace_json_files(&cache_dir).is_empty(),
            "{label}: must not persist trace files when skip_seed_trace is active"
        );
    }
}

#[tokio::test]
async fn warm_skip_monitoring_file_plan_activates_boot_fast_path_and_preserves_audit_veto() {
    let Some(python) = test_python_312() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_rel(
        &repo,
        "pytest.ini",
        "[pytest]\ntestpaths = tests\nmarkers =\n    no_cache: disable cache\n",
    );
    write_rel(
        &repo,
        "tests/test_clean.py",
        "def test_cached_clean():\n    assert 2 + 2 == 4\n",
    );
    write_rel(
        &repo,
        "tests/test_tainted.py",
        r#"import os
import sys
import pytest

@pytest.mark.no_cache
def test_verify_skip_boot_monitoring():
    if os.environ.get("PYRN_ASSERT_SKIP_BOOT_MONITORING") != "1":
        return
    main_mod = sys.modules["__main__"]
    trace_mod = getattr(main_mod, "_TRACE", None)
    assert trace_mod is not None, "expected _TRACE on worker __main__"
    assert trace_mod._AUDIT_HOOK_INSTALLED is True, "audit hook must stay installed before pytest import"
    assert trace_mod._BOOT_ENV is None, "skip_boot_monitoring must activate from reflect_symbol_lines_file"
    assert trace_mod._ENVIRON_HOOK_INSTALLED is False, "environ proxy must stay deferred under skip-monitoring"
    tracer = trace_mod._ACTIVE_TRACER
    assert tracer is not None and tracer._skip_monitoring is True
    assert tracer.tool_id is None
    assert not any(sys.monitoring.get_tool(i) == "pyrn-worker-tia" for i in range(6))
"#,
    );

    let cache_dir = tmp.path().join("cache");
    let mut opts = base_options(tmp.path(), &repo, &python);
    opts.run.cache_dir = Some(cache_dir.clone());
    opts.run.tier = ConfidenceTier::StrictImpacted;
    opts.cache = true;

    // Run 1: seed `test_clean.py` into CAS.
    let run1 = execute_unified_run(&opts).await.expect("seed run 1");
    assert_eq!(run1.report.exit_code, 0, "{:?}", run1.report.results);
    assert_eq!(run1.cache_seeded, 1, "{:?}", run1.report.results);

    // Run 2: `test_clean.py` hits CAS (`cached_count == 1`), while the only remaining file
    // `test_tainted.py` is permanently tainted -> supervisor ships `\0skip-monitoring:v1` via
    // `reflect_symbol_lines_file`. Verify the worker loads it BEFORE computing
    // `skip_boot_monitoring` and keeps `_AUDIT_HOOK_INSTALLED == True`.
    let mut warm_opts = opts.clone();
    warm_opts
        .run
        .env_overrides
        .insert("PYRN_ASSERT_SKIP_BOOT_MONITORING".into(), "1".into());
    let run2 = execute_unified_run(&warm_opts).await.expect("warm run 2");
    assert_eq!(run2.report.exit_code, 0, "{:?}", run2.report.results);
    assert_eq!(run2.report.tests_cached, 1, "{:?}", run2.report.results);
    assert_eq!(run2.report.passed, 1, "{:?}", run2.report.results);
    assert!(run2.report.traces.is_empty(), "{:?}", run2.report.traces);

    // Run 3: add an unverified `sys.addaudithook` callback inside `conftest.py` (loaded during
    // pytest boot) while `test_clean.py` would otherwise speculatively hit CAS -> audit hook
    // installed before `import pytest` MUST still catch it and veto the speculative CAS hit.
    write_rel(
        &repo,
        "conftest.py",
        r#"import os
import sys

if os.environ.get("PYRN_INSTALL_UNVERIFIED_HOOK") == "1":
    sys.addaudithook(lambda _event, _args: None)
"#,
    );
    // Re-seed once without the hook so `conftest.py` is part of `test_clean.py`'s CAS key.
    let reseed = execute_unified_run(&opts).await.expect("reseed run");
    assert_eq!(reseed.report.exit_code, 0, "{:?}", reseed.report.results);
    assert_eq!(reseed.cache_seeded, 1, "{:?}", reseed.report.results);

    let mut veto_opts = opts.clone();
    veto_opts
        .run
        .env_overrides
        .insert("PYRN_INSTALL_UNVERIFIED_HOOK".into(), "1".into());
    let run3 = execute_unified_run(&veto_opts).await.expect("veto run 3");
    assert_eq!(run3.report.exit_code, 0, "{:?}", run3.report.results);
    assert!(
        run3.report.unverified_audit_callback,
        "audit hook under skip_boot_monitoring must detect boot-time sys.addaudithook: {:?}",
        run3.report
    );
    assert_eq!(
        run3.report.tests_cached, 0,
        "boot-time unverified audit hook must invalidate speculative CAS hit: {:?}",
        run3.report.results
    );
    assert_eq!(run3.report.passed, 2, "{:?}", run3.report.results);
}
