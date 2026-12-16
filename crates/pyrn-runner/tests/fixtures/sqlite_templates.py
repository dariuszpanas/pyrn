"""Real Django migration/clone regression fixture, invoked by sqlite_template_tests.rs."""

import importlib.util
import os
from pathlib import Path
import sqlite3
import sys

from django.conf import settings

worker_path, root_arg, scenario, storage = sys.argv[1:]
root = Path(root_arg)
base = root / "template.sqlite3"
database = {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}
if storage == "file":
    database.update(NAME=str(root / "live.sqlite3"), TEST={"NAME": str(root / "test.sqlite3")})
settings.configure(
    SECRET_KEY="test", INSTALLED_APPS=["django.contrib.contenttypes"],
    DATABASES={"default": database}, BASE_DIR=root, SCHEMA_LABEL="initial",
)
import django
django.setup()
from django.db import connections, router
from django.db.models.signals import post_migrate

spec = importlib.util.spec_from_file_location("template_worker", worker_path)
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)
worker = core._django_support()
stats = {"db_setup_ms": 0.0, "db_template_hit": False, "db_template_hits": 0}
worker._install_sqlite_template_hook(str(base), stats)
conn = connections["default"]


def seed_schema(sender, using, **kwargs):
    if sender.label != "contenttypes":
        return
    label = settings.SCHEMA_LABEL + "_" + os.environ.get("TEMPLATE_SCHEMA", "initial")
    with connections[using].cursor() as cursor:
        cursor.execute("CREATE TABLE IF NOT EXISTS schema_marker (value text)")
        cursor.execute("INSERT INTO schema_marker VALUES (%s)", [label])


post_migrate.connect(seed_schema, weak=False)


def fresh_database():
    if conn.connection is not None:
        conn.connection.close()
        conn.connection = None
    if storage == "file":
        Path(conn.creation._get_test_db_name()).unlink(missing_ok=True)


def marker_values():
    with conn.cursor() as cursor:
        cursor.execute("SELECT value FROM schema_marker")
        return cursor.fetchall()


def create(expected_hit):
    before = stats["db_template_hits"]
    conn.creation.create_test_db(verbosity=0, autoclobber=True)
    assert stats["db_template_hits"] - before == int(expected_hit), stats
    assert "legacy_marker" not in conn.introspection.table_names()
    label = settings.SCHEMA_LABEL + "_" + os.environ.get("TEMPLATE_SCHEMA", "initial")
    assert marker_values() == [(label,)], marker_values()


if scenario == "create":
    # A valid old unqualified database must never be loaded by the new hook.
    with sqlite3.connect(base) as legacy:
        legacy.execute("CREATE TABLE legacy_marker (value text)")
    create(False)
    fresh_database()
    create(True)
    # Simulate concurrent eviction between `is_file()` and `stat()` during clone lookup:
    # `FileNotFoundError` must be treated as a clean cache miss rather than escaping.
    orig_path_stat = Path.stat
    evicted_once = [False]
    def _evicting_stat(self_path, *a, **kw):
        if not evicted_once[0] and "_v3_create_" in self_path.name and self_path.suffix == ".sqlite3":
            evicted_once[0] = True
            self_path.unlink(missing_ok=True)
            raise FileNotFoundError(str(self_path))
        return orig_path_stat(self_path, *a, **kw)
    fresh_database()
    Path.stat = _evicting_stat
    try:
        create(False)
    finally:
        Path.stat = orig_path_stat
    assert evicted_once[0]
    fresh_database()
    create(True)
    settings.SCHEMA_LABEL = "changed"
    fresh_database()
    create(False)
    fresh_database()
    create(True)
    os.environ["TEMPLATE_SCHEMA"] = "changed"
    fresh_database()
    create(False)
    fresh_database()
    create(True)
    # An altered app registry must not load a schema created before its migrations.
    from django.test.utils import override_settings
    with override_settings(INSTALLED_APPS=["django.contrib.contenttypes", "django.contrib.sessions"]):
        fresh_database()
        create(False)
        assert "django_session" in conn.introspection.table_names()
    with override_settings(MIGRATION_MODULES={"contenttypes": None}):
        fresh_database()
        create(False)
        from django.db.migrations.recorder import MigrationRecorder
        assert not any(app == "contenttypes" for app, _ in MigrationRecorder(conn).applied_migrations())
    fresh_database()
    # Keepdb may preserve user data and must not load or publish a template.
    before = stats["db_template_hits"]
    snapshots = set(root.glob("template*.sqlite3"))
    for _ in range(2):
        fresh_database()
        conn.creation.create_test_db(verbosity=0, autoclobber=True, keepdb=True)
        assert stats["db_template_hits"] == before
        assert getattr(conn, "_pyrn_sqlite_snapshot", None) is None
        assert set(root.glob("template*.sqlite3")) == snapshots
elif scenario == "reset":
    create(False)
    with conn.cursor() as cursor:
        cursor.execute("INSERT INTO schema_marker VALUES ('test mutation')")
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values() == [("initial_initial",)]
    # Even if >=8 newer `_v3_migrate_*` snapshots run cleanup (or another worker unlinks the disk
    # `.sqlite3` file), local `_pyrn_sqlite_snapshot` protection + in-memory reset source must
    # preserve seeded rows across between-unit resets (regression for PR #167 review).
    active_tpl = conn._pyrn_sqlite_snapshot[0]
    assert active_tpl.is_file()
    for idx in range(10):
        mig_snap = root / f"template_v3_migrate_{idx:064x}.sqlite3"
        mig_snap.write_bytes(b"migrate-snapshot")
    worker._cleanup_stale_sqlite_templates(str(base), max_keep=3)
    assert active_tpl.is_file(), "active create snapshot must survive migrate churn and local protection"
    assert len(list(root.glob("template_v3_migrate_*.sqlite3"))) == 3
    # Simulate cross-worker eviction unlinking the `.sqlite3` file from disk completely:
    active_tpl.unlink()
    assert not active_tpl.is_file()
    with conn.cursor() as cursor:
        cursor.execute("DELETE FROM schema_marker")
    assert marker_values() == []
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values() == [("initial_initial",)]
    with conn.cursor() as cursor:
        cursor.execute("INSERT INTO schema_marker VALUES ('must survive')")
    settings.SCHEMA_LABEL = "changed"
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values()[-1] == ("must survive",)
    settings.SCHEMA_LABEL = "initial"
    os.environ["TEMPLATE_SCHEMA"] = "changed"
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values()[-1] == ("must survive",)
    del os.environ["TEMPLATE_SCHEMA"]
    router.routers.append(object())
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values()[-1] == ("must survive",)
    router.routers.clear()
    connections.settings["other"] = dict(conn.settings_dict)
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values()[-1] == ("must survive",)
    del connections.settings["other"]
    original_connection = conn.connection
    conn.connection = sqlite3.connect(":memory:")
    conn.connection.execute("CREATE TABLE schema_marker (value text)")
    conn.connection.execute("INSERT INTO schema_marker VALUES ('different connection')")
    worker._reset_sqlite_from_template_if_active(str(base))
    assert marker_values() == [("different connection",)]
    original_connection.close()
elif scenario == "identity":
    def identity():
        return worker._qualified_sqlite_template(str(base), conn)
    initial = identity()
    assert initial is not None
    settings.MIGRATION_MODULES = {"contenttypes": None}
    assert identity() != initial
    settings.MIGRATION_MODULES = {}
    assert identity() == initial
    settings.SCHEMA_KIND = ["value"]
    list_identity = identity()
    settings.SCHEMA_KIND = ("value",)
    assert identity() != list_identity
    settings.SCHEMA_KIND = root
    path_identity = identity()
    settings.SCHEMA_KIND = {"path": str(root)}
    assert identity() != path_identity
    # Extended immutable setting types: set, frozenset, timedelta, Decimal, Pattern, bytes, int-keyed dict.
    import datetime
    import decimal
    import re
    import warnings
    settings.SCHEMA_KIND = {"b", "a"}
    set_identity = identity()
    assert set_identity is not None
    settings.SCHEMA_KIND = {"a", "b"}
    assert identity() == set_identity
    settings.SCHEMA_KIND = frozenset({"a", "b"})
    assert identity() != set_identity
    settings.SCHEMA_KIND = datetime.timedelta(minutes=5, microseconds=250)
    td_identity = identity()
    assert td_identity is not None
    settings.SCHEMA_KIND = datetime.timedelta(minutes=6)
    assert identity() != td_identity
    settings.SCHEMA_KIND = decimal.Decimal("10.50")
    dec_identity = identity()
    assert dec_identity is not None
    settings.SCHEMA_KIND = decimal.Decimal("10.5")
    assert identity() != dec_identity
    settings.SCHEMA_KIND = re.compile(r"^/items/\d+$")
    pat_identity = identity()
    assert pat_identity is not None
    settings.SCHEMA_KIND = re.compile(r"^/items/\d+$", re.IGNORECASE)
    assert identity() != pat_identity
    settings.SCHEMA_KIND = b"\x00\xffschema"
    bytes_identity = identity()
    assert bytes_identity is not None
    settings.SCHEMA_KIND = {40: "danger", 20: "info"}
    int_dict_identity = identity()
    assert int_dict_identity is not None
    settings.SCHEMA_KIND = {"40": "danger", "20": "info"}
    assert identity() != int_dict_identity
    del settings.SCHEMA_KIND
    # Under `-W error`, Django 6+ deprecated settings (`EMAIL_*`) must not disable templates.
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert identity() == initial
    # Volatile WorkerSandbox / pytest env keys and per-worker sandbox DB paths must share identity.
    saved_env = {k: os.environ.get(k) for k in (
        "PYRN_WORKER_ID", "TMPDIR", "TEMP", "TMP", "PYRN_PORT_START", "PYRN_PORT_END",
        "DJANGO_LIVE_TEST_SERVER_ADDRESS", "PYTEST_CURRENT_TEST", "PYTHONPYCACHEPREFIX",
    )}
    try:
        w0_tmp = str(root / "pr" / "w0-0123456789ab")
        w1_tmp = str(root / "pr" / "w1-fedcba987654")
        os.environ.update(
            PYRN_WORKER_ID="w0-sqlite_django",
            TMPDIR=w0_tmp,
            TEMP=w0_tmp,
            TMP=w0_tmp,
            PYRN_PORT_START="20000",
            PYRN_PORT_END="20099",
            DJANGO_LIVE_TEST_SERVER_ADDRESS="127.0.0.1:20000-20099",
            PYTEST_CURRENT_TEST="tests/test_a.py::test_one (call)",
            PYTHONPYCACHEPREFIX=str(root / "pc"),
        )
        w0_mem = worker._qualified_sqlite_template(str(base), conn)
        w0_file = worker._qualified_sqlite_template(
            str(base), conn, test_database_name=f"{w0_tmp}/worker_db.sqlite3"
        )
        w0_named = worker._qualified_sqlite_template(
            str(base), conn, test_database_name=str(root / "db_w0-sqlite_django.sqlite3")
        )
        os.environ.update(
            PYRN_WORKER_ID="w1-hermetic",
            TMPDIR=w1_tmp,
            TEMP=w1_tmp,
            TMP=w1_tmp,
            PYRN_PORT_START="24100",
            PYRN_PORT_END="24199",
            DJANGO_LIVE_TEST_SERVER_ADDRESS="127.0.0.1:24100-24199",
            PYTEST_CURRENT_TEST="tests/test_b.py::test_two (setup)",
        )
        w1_mem = worker._qualified_sqlite_template(str(base), conn)
        w1_file = worker._qualified_sqlite_template(
            str(base), conn, test_database_name=f"{w1_tmp}/worker_db.sqlite3"
        )
        w1_named = worker._qualified_sqlite_template(
            str(base), conn, test_database_name=str(root / "db_w1-hermetic.sqlite3")
        )
        other_non_worker = worker._qualified_sqlite_template(
            str(base), conn, test_database_name=str(root / "analytics_other.sqlite3")
        )
        assert w0_mem == w1_mem
        assert w0_file == w1_file
        assert w0_named == w1_named
        assert other_non_worker != w1_file
        assert other_non_worker != w1_named
        os.environ["DJANGO_LIVE_TEST_SERVER_ADDRESS"] = "localhost:47989"
        assert worker._qualified_sqlite_template(str(base), conn) != w1_mem
    finally:
        for k, v in saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    settings.UNSUPPORTED_SCHEMA_OBJECT = object()
    assert identity() is None
    del settings.UNSUPPORTED_SCHEMA_OBJECT
    router.routers.append(object())
    assert identity() is None
elif scenario == "trace":
    from types import SimpleNamespace
    sentinel_key = "PYRN_TEMPLATE_SENTINEL_SECRET"
    os.environ[sentinel_key] = "not-a-real-secret"
    capture = SimpleNamespace(env_vars_read=set())
    trace = core._trace_support()
    trace._install_environ_read_proxy()
    trace._ACTIVE_TRACER = SimpleNamespace(active=capture, collect_cap=None)
    initial = worker._qualified_sqlite_template(str(base), conn)
    assert initial is not None
    assert capture.env_vars_read == set()
    os.environ[sentinel_key] = "changed-not-a-real-secret"
    assert worker._qualified_sqlite_template(str(base), conn) != initial
    assert capture.env_vars_read == set()
    # Explicit application reads still reach the existing tracer unchanged.
    assert os.environ[sentinel_key] == "changed-not-a-real-secret"
    assert capture.env_vars_read == {sentinel_key}
    trace._ACTIVE_TRACER = None
elif scenario == "migrate":
    from django.core.management import call_command
    # The runtime file hook also uses the qualified identity and its migration options.
    for expected_hit in (False, True):
        if conn.connection is not None:
            conn.close()
        Path(conn.settings_dict["NAME"]).unlink(missing_ok=True)
        before = stats["db_template_hits"]
        call_command("migrate", verbosity=0)
        assert stats["db_template_hits"] - before == int(expected_hit), stats
        assert marker_values() == [("initial_initial",)]
    # Concurrent eviction during `try_clone_migrate_template` must fall back cleanly to migration.
    import shutil
    orig_copyfile = shutil.copyfile
    evicted_mig = [False]
    def _evicting_copyfile(src, dst, *a, **kw):
        if not evicted_mig[0] and "_v3_migrate_" in Path(src).name:
            evicted_mig[0] = True
            Path(src).unlink(missing_ok=True)
            raise FileNotFoundError(str(src))
        return orig_copyfile(src, dst, *a, **kw)
    conn.close()
    Path(conn.settings_dict["NAME"]).unlink(missing_ok=True)
    before = stats["db_template_hits"]
    shutil.copyfile = _evicting_copyfile
    try:
        call_command("migrate", verbosity=0)
    finally:
        shutil.copyfile = orig_copyfile
    assert evicted_mig[0]
    assert stats["db_template_hits"] == before
    assert marker_values() == [("initial_initial",)]
    settings.SCHEMA_LABEL = "changed"
    conn.close()
    Path(conn.settings_dict["NAME"]).unlink()
    before = stats["db_template_hits"]
    call_command("migrate", verbosity=0)
    assert stats["db_template_hits"] == before
    assert marker_values() == [("changed_initial",)]
    # Configured routers disable the migrate hook as well as test DB creation.
    class DenyRouter:
        def allow_migrate(self, db, app_label, **hints):
            return False
    router.routers.append(DenyRouter())
    post_migrate.disconnect(seed_schema)
    conn.close()
    Path(conn.settings_dict["NAME"]).unlink()
    call_command("migrate", verbosity=0)
    assert stats["db_template_hits"] == before
    assert "django_content_type" not in conn.introspection.table_names()
else:
    raise AssertionError(scenario)

print("sqlite template regression passed:", scenario, storage, stats)
