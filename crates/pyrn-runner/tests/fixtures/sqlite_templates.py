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
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)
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
    del settings.SCHEMA_KIND
    settings.UNSUPPORTED_SCHEMA_OBJECT = object()
    assert identity() is None
    del settings.UNSUPPORTED_SCHEMA_OBJECT
    router.routers.append(object())
    assert identity() is None
elif scenario == "trace":
    from types import SimpleNamespace
    sentinel_key = "PYRN_TEMPLATE_SENTINEL_SECRET"
    os.environ[sentinel_key] = "not-a-real-secret"
    capture = SimpleNamespace(env_vars_read={})
    worker._install_environ_read_proxy()
    worker._ACTIVE_TRACER = SimpleNamespace(active=capture, collect_cap=None)
    initial = worker._qualified_sqlite_template(str(base), conn)
    assert initial is not None
    assert sentinel_key not in capture.env_vars_read
    os.environ[sentinel_key] = "changed-not-a-real-secret"
    assert worker._qualified_sqlite_template(str(base), conn) != initial
    assert sentinel_key not in capture.env_vars_read
    # Explicit application reads still reach the existing tracer unchanged.
    assert os.environ[sentinel_key] == "changed-not-a-real-secret"
    assert sentinel_key in capture.env_vars_read
    worker._ACTIVE_TRACER = None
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
