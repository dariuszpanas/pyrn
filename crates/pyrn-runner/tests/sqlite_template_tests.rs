//! Real Django schema parity for qualified templates and unsupported alias/router layouts.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_runner::{
    DaemonResponse, DaemonServeConfig, RunConfig, SlotRole, daemon_status, daemon_stop,
    execute_cold_run, execute_via_daemon, serve_daemon,
};

fn django_python() -> Option<String> {
    let explicit = std::env::var("PYRN_TEST_PYTHON").ok();
    let python = explicit.clone().unwrap_or_else(|| "python".to_owned());
    let output = Command::new(&python)
        .args(["-c", "import django, pytest, pytest_django"])
        .output();
    if output.is_ok_and(|result| result.status.success()) {
        Some(python)
    } else {
        eprintln!("SQLite template regressions need Django, pytest and pytest-django in {python}");
        // The dedicated CI job explicitly provisions the complete test environment.
        assert!(
            std::env::var_os("PYRN_REQUIRE_DJANGO_TESTS").is_none(),
            "required Django test environment is unavailable"
        );
        None
    }
}

fn fixture(scenario: &str, storage: &str) {
    let Some(python) = django_python() else {
        return;
    };
    let root = tempfile::tempdir().expect("fixture directory");
    let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = Command::new(python)
        .arg(crate_dir.join("tests/fixtures/sqlite_templates.py"))
        .arg(crate_dir.join("python/pyrn_worker.py"))
        .arg(root.path())
        .args([scenario, storage])
        .env_remove("TEMPLATE_SCHEMA")
        .output()
        .expect("run real Django fixture");
    assert!(
        output.status.success(),
        "{scenario}/{storage}:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn memory_templates_match_settings_environment_and_installed_apps() {
    fixture("create", "memory");
}

#[test]
fn file_templates_match_settings_environment_and_installed_apps() {
    fixture("create", "file");
}

#[test]
fn between_unit_reset_requires_original_connection_and_schema_identity() {
    fixture("reset", "memory");
}

#[test]
fn migration_overrides_and_unknown_setting_objects_do_not_reuse_templates() {
    fixture("identity", "memory");
}

#[test]
fn file_migrate_hook_qualifies_schema_and_rejects_routers() {
    fixture("migrate", "file");
}

#[test]
fn internal_environment_fingerprint_does_not_expand_test_traces() {
    fixture("trace", "memory");
}

fn write_router_project(root: &Path, storage: &str, first: &str, allowed: &str) {
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\n",
    )
    .unwrap();
    fs::write(
        root.join("conftest.py"),
        r#"from django.db.models.signals import post_migrate
creation_order = []
def record_alias(sender, using, **kwargs):
    creation_order.append(using)
post_migrate.connect(record_alias, weak=False)
"#,
    )
    .unwrap();
    fs::write(
        root.join("settings.py"),
        format!(
            r#"from pathlib import Path
ROOT = Path(__file__).parent
SECRET_KEY = "test"
INSTALLED_APPS = ["django.contrib.contenttypes"]
class Router:
    def allow_migrate(self, db, app_label, model_name=None, **hints):
        return db == {allowed:?}
DATABASE_ROUTERS = [Router()]
DATABASES = {{}}
for alias in ("default", "other"):
    test = {{"DEPENDENCIES": [] if alias == {first:?} else [{first:?}]}}
    if {storage:?} == "file":
        test["NAME"] = str(ROOT / (alias + "_test.sqlite3"))
    DATABASES[alias] = {{"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:", "TEST": test}}
"#,
        ),
    )
    .unwrap();
    for file in ["test_first.py", "test_second.py"] {
        fs::write(
            root.join(file),
            format!(
                r#"import pytest
import conftest
from django.db import connections
@pytest.mark.django_db(databases=["default", "other"])
def test_alias_schema_and_seed_data():
    assert conftest.creation_order[:2] == [{first:?}, "other" if {first:?} == "default" else "default"]
    for alias in ("default", "other"):
        conn = connections[alias]
        assert ("django_content_type" in conn.introspection.table_names()) == (alias == {allowed:?})
        if alias == {allowed:?}:
            with conn.cursor() as cursor:
                cursor.execute("SELECT app_label, model FROM django_content_type")
                assert cursor.fetchall() == [("contenttypes", "contenttype")]
"#,
            ),
        )
        .unwrap();
    }
}

async fn alias_matrix(storage: &str) {
    let Some(python) = django_python() else {
        return;
    };
    for first in ["default", "other"] {
        for allowed in ["default", "other"] {
            let repo = tempfile::tempdir().unwrap();
            let cache = tempfile::tempdir().unwrap();
            write_router_project(repo.path(), storage, first, allowed);
            let pytest = Command::new(&python)
                .args(["-m", "pytest", "-q"])
                .current_dir(repo.path())
                .output()
                .unwrap();
            assert!(pytest.status.success(), "plain pytest: {pytest:?}");
            let mut config = RunConfig {
                project_root: repo.path().to_path_buf(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Agent,
                cache_dir: Some(cache.path().to_path_buf()),
                sqlite_template: false,
                test_timeout_secs: 30,
                ..RunConfig::default()
            };
            let baseline = execute_cold_run(&config).await.unwrap();
            assert_eq!(baseline.exit_code, 0, "baseline {baseline:?}");
            assert_eq!(baseline.passed, 2, "baseline {baseline:?}");
            config.sqlite_template = true;
            for _ in 0..2 {
                let report = execute_cold_run(&config).await.unwrap();
                assert_eq!(report.exit_code, baseline.exit_code, "{report:?}");
                assert_eq!(report.passed, baseline.passed, "{report:?}");
                assert_eq!(report.db_template_hits, 0, "unsupported layout: {report:?}");
            }
            let server = tokio::spawn(serve_daemon(DaemonServeConfig {
                project_root: config.project_root.clone(),
                python_exe: python.clone(),
                config_file: None,
                markers: None,
                workers: Some(1),
                role: SlotRole::Agent,
                cache_dir: config.cache_dir.clone(),
                sqlite_template: true,
                extra_pytest_args: Vec::new(),
            }));
            let mut ready = false;
            for _ in 0..120 {
                if matches!(
                    daemon_status(repo.path(), &python, SlotRole::Agent, Some(cache.path())).await,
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
            // Always stop the daemon before asserting results, including regression failures.
            let first_warm = execute_via_daemon(&config).await;
            let second_warm = execute_via_daemon(&config).await;
            daemon_stop(repo.path(), &python, SlotRole::Agent, Some(cache.path()))
                .await
                .unwrap();
            server.await.unwrap().unwrap();
            for result in [first_warm, second_warm] {
                let report = result.unwrap();
                assert_eq!(report.exit_code, baseline.exit_code, "{report:?}");
                assert_eq!(report.passed, baseline.passed, "{report:?}");
                assert_eq!(report.db_template_hits, 0, "unsupported layout: {report:?}");
            }
        }
    }
}

#[tokio::test]
async fn opposing_routers_preserve_memory_alias_schemas_cold_and_warm() {
    alias_matrix("memory").await;
}

#[tokio::test]
async fn opposing_routers_preserve_file_alias_schemas_cold_and_warm() {
    alias_matrix("file").await;
}

#[test]
fn compute_migrations_hash_covers_models_packages_sql_root_settings_and_pytest_toml() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Verify `project_needs_django_sqlite_template` detects pytest 9 `pytest.toml` / `.pytest.toml`.
    assert!(!pyrn_runner::discovery::project_needs_django_sqlite_template(root, None));
    fs::write(
        root.join("pytest.toml"),
        "[pytest]\nDJANGO_SETTINGS_MODULE = \"config.settings.test\"\n",
    )
    .unwrap();
    assert!(pyrn_runner::discovery::project_needs_django_sqlite_template(root, None));
    fs::remove_file(root.join("pytest.toml")).unwrap();
    fs::write(
        root.join(".pytest.toml"),
        "[pytest]\naddopts = [\"-p\", \"pytest_django\"]\n",
    )
    .unwrap();
    assert!(pyrn_runner::discovery::project_needs_django_sqlite_template(root, None));

    let write_rel = |rel: &str, content: &str| {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    };

    write_rel("models.py", "V = 1\n");
    write_rel("apps.py", "APP = 1\n");
    write_rel("migrations/0001_initial.py", "M = 1\n");
    write_rel("migrations/0002_raw.sql", "CREATE VIEW v AS SELECT 1;\n");
    write_rel("shop/apps.py", "SHOP_APP = 1\n");
    write_rel("shop/models/__init__.py", "from .item import Item\n");
    write_rel("shop/models/item.py", "class Item:\n    sku = 1\n");
    write_rel("shop/migrations/0001_initial.py", "SM = 1\n");
    write_rel("shop/migrations/0002_triggers.sql", "SELECT 1;\n");
    write_rel("shop/fixtures/seed.json", "[{\"pk\": 1}]\n");
    write_rel("config/settings/__init__.py", "");
    write_rel("config/settings/base.py", "DEBUG = False\n");
    write_rel("config/settings/test.py", "from .base import *\n");
    write_rel(
        "pytest.toml",
        "[pytest]\nDJANGO_SETTINGS_MODULE = \"config.settings.test\"\n",
    );
    write_rel(
        "tests/test_unrelated.py",
        "def test_ok():\n    assert True\n",
    );

    let mut prev = pyrn_runner::compute_migrations_hash(root, "python3");

    // Unrelated test edits must NOT invalidate the SQLite template hash.
    write_rel(
        "tests/test_unrelated.py",
        "def test_ok():\n    assert 1 + 1 == 2\n",
    );
    assert_eq!(
        pyrn_runner::compute_migrations_hash(root, "python3"),
        prev,
        "unrelated test edits should not invalidate compute_migrations_hash"
    );

    // Every schema/settings/config input from #153 must change `compute_migrations_hash`.
    for (rel, updated) in [
        ("shop/models/item.py", "class Item:\n    sku = 2\n"),
        ("shop/models/__init__.py", "from .item import Item  # v2\n"),
        ("shop/apps.py", "SHOP_APP = 2\n"),
        ("shop/migrations/0002_triggers.sql", "SELECT 2;\n"),
        ("shop/fixtures/seed.json", "[{\"pk\": 2}]\n"),
        ("models.py", "V = 2\n"),
        ("apps.py", "APP = 2\n"),
        ("migrations/0001_initial.py", "M = 2\n"),
        ("migrations/0002_raw.sql", "CREATE VIEW v AS SELECT 2;\n"),
        ("config/settings/base.py", "DEBUG = True\n"),
        (
            "config/settings/test.py",
            "from .base import *\nEXTRA = 1\n",
        ),
        (
            "pytest.toml",
            "[pytest]\nDJANGO_SETTINGS_MODULE = \"config.settings.base\"\n",
        ),
        (
            ".pytest.toml",
            "[pytest]\naddopts = [\"-p\", \"pytest_django\", \"-q\"]\n",
        ),
    ] {
        write_rel(rel, updated);
        let next = pyrn_runner::compute_migrations_hash(root, "python3");
        assert_ne!(
            next, prev,
            "editing '{rel}' must change compute_migrations_hash"
        );
        prev = next;
    }
}

fn write_memory_auth_project(root: &Path) -> PathBuf {
    let tests = root.join("tests");
    fs::create_dir(&tests).unwrap();
    fs::write(tests.join("__init__.py"), "").unwrap();
    fs::write(
        root.join("pytest.ini"),
        "[pytest]\nDJANGO_SETTINGS_MODULE = tests.settings\n",
    )
    .unwrap();
    fs::write(
        tests.join("settings.py"),
        r#"SECRET_KEY = "test"
INSTALLED_APPS = ["django.contrib.contenttypes", "django.contrib.auth"]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": ":memory:"}}
"#,
    )
    .unwrap();
    tests
}

#[tokio::test]
async fn session_seed_survives_sqlite_units_but_test_writes_do_not() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let tests = write_memory_auth_project(repo.path());
    fs::write(
        tests.join("conftest.py"),
        r#"import pytest
from django.contrib.auth import get_user_model

@pytest.fixture(scope="session")
def django_db_setup(django_db_setup, django_db_blocker):
    users = get_user_model().objects
    with django_db_blocker.unblock():
        assert not users.exists()  # No previous worker's seed in the shared template.
        users.create(username="session")
    expected = ["session"]
    yield expected
    with django_db_blocker.unblock():
        assert list(users.values_list("username", flat=True)) == expected
"#,
    )
    .unwrap();
    let rollback = r#"import pytest

@pytest.mark.django_db
def test_seed_and_rollback(django_user_model):
    users = django_user_model.objects
    assert users.get().username == "session"
    users.create(username="test-only")

@pytest.mark.django_db
@pytest.mark.xfail(strict=True, raises=AssertionError, reason="the session seed is present")
def test_empty_db_must_not_pass(django_user_model):
    assert not django_user_model.objects.exists()
"#;
    let flush = r#"import pytest

@pytest.mark.django_db(transaction=True)
def test_flush(django_db_setup, django_user_model):
    users = django_user_model.objects
    assert list(users.values_list("username", flat=True)) == django_db_setup
    users.create(username="test-only")
    django_db_setup.clear()  # TransactionTestCase flushes even session rows.
"#;
    let config = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache.path().to_path_buf()),
        sqlite_template: true,
        test_timeout_secs: 30,
        ..RunConfig::default()
    };
    // A fresh worker must clone only migrations, never the previous worker's seed.
    // After a transactional `django_db(transaction=True)` unit runs, the planned worker
    // recycle before the next `SqliteDjango` unit clones the SQLite template freshly
    // (`db_template_hits == 2` across two transactional files on one worker).
    for (source, expected_hits, expected_xfails) in
        [(rollback, 0, 2), (rollback, 1, 2), (flush, 2, 0)]
    {
        for idx in 0..2 {
            fs::write(tests.join(format!("test_users_{idx}.py")), source).unwrap();
        }
        let pytest = Command::new(&config.python_exe)
            .args(["-m", "pytest", "-q"])
            .current_dir(repo.path())
            .output()
            .unwrap();
        assert!(pytest.status.success(), "plain pytest: {pytest:?}");
        let report = execute_cold_run(&config).await.unwrap();
        assert_eq!(report.exit_code, 0, "{report:?}");
        assert_eq!(report.passed, 2, "{report:?}");
        assert_eq!(report.xfailed, expected_xfails, "{report:?}");
        assert_eq!(report.worker_stats[0].units_run, 2, "{report:?}");
        assert_eq!(report.worker_restarts, 0, "{report:?}");
        assert_eq!(report.db_template_hits, expected_hits, "{report:?}");
    }
}

#[tokio::test]
async fn django_setup_and_user_model_in_package_conftest_keep_sqlite_workers_parallel() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let tests = write_memory_auth_project(repo.path());
    fs::write(
        tests.join("conftest.py"),
        r#"import django
import pytest
from django.contrib.auth import get_user_model

django.setup()
User = get_user_model()

@pytest.fixture
def user_model():
    return User
"#,
    )
    .unwrap();
    // Reuse a unique username across files so a leaked transaction fails the next test.
    for idx in 0..4 {
        fs::write(
            tests.join(format!("test_users_{idx}.py")),
            r#"import pytest

@pytest.mark.django_db
def test_isolated_users(user_model):
    assert not user_model.objects.exists()
    user = user_model.objects.create(username="alice")
    assert user_model.objects.get() == user
"#,
        )
        .unwrap();
    }

    let config = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.path().to_path_buf()),
        test_timeout_secs: 30,
        ..RunConfig::default()
    };
    let report = execute_cold_run(&config).await.unwrap();
    assert_eq!(report.exit_code, 0, "{report:?}");
    assert_eq!(report.passed, 4, "{report:?}");
    assert_eq!(report.workers_requested, 2, "{report:?}");
    assert_eq!(report.worker_stats.len(), 2, "{report:?}");
    assert_eq!(report.worker_restarts, 0, "{report:?}");
    let schedule = report.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(schedule.package_grouped_files, 0, "{schedule:?}");
    assert!(schedule.package_fixture_roots.is_empty(), "{schedule:?}");
}

#[tokio::test]
async fn django_app_startup_cannot_duplicate_an_unexpected_package_fixture() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let tests = repo.path().join("tests");
    fs::create_dir(&tests).unwrap();
    fs::write(tests.join("__init__.py"), "").unwrap();
    fs::write(tests.join("conftest.py"), "import django\ndjango.setup()\n").unwrap();
    // Import the settings during setup, after pytest has started loading the
    // conftest. Static discovery cannot see this runtime registration.
    fs::write(
        tests.join("settings.py"),
        r#"import pytest, sys
from pathlib import Path
SECRET_KEY = "test"
INSTALLED_APPS = []

@pytest.fixture(scope="package", autouse=True)
def shared():
    with Path(__file__).with_name("ran").open("a") as log:
        log.write("once")
sys.modules["tests.conftest"].shared = shared
"#,
    )
    .unwrap();
    for name in ["a", "b"] {
        fs::write(
            tests.join(format!("test_{name}.py")),
            "def test_ok(): pass\n",
        )
        .unwrap();
    }
    let config = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        workers: Some(2),
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: [
            ("DJANGO_SETTINGS_MODULE".into(), "tests.settings".into()),
            ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
        ]
        .into(),
        ..RunConfig::default()
    };
    let report = execute_cold_run(&config).await.unwrap();
    assert_eq!(report.workers_requested, 1, "{report:?}");
    assert_eq!(report.exit_code, 0, "{report:?}");
    assert_eq!(report.passed, 2, "{report:?}");
    assert_eq!(fs::read_to_string(tests.join("ran")).unwrap(), "once");
}

#[tokio::test]
async fn late_parent_package_setup_keeps_child_packages_together_on_rerun() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let tests = repo.path().join("tests");
    fs::create_dir(&tests).unwrap();
    fs::write(tests.join("__init__.py"), "").unwrap();
    for name in ["a", "b"] {
        let child = tests.join(name);
        fs::create_dir(&child).unwrap();
        fs::write(child.join("__init__.py"), "").unwrap();
        fs::write(
            child.join("conftest.py"),
            r#"import pytest
from pathlib import Path

@pytest.fixture(scope="package", autouse=True)
def local_setup():
    Path(__file__).with_name("local_ran").touch()
"#,
        )
        .unwrap();
        fs::write(child.join("test_local.py"), "def test_local(): pass\n").unwrap();
        // A module-level generation hook runs during collection, after the
        // workers have reported startup fixtures. Both modules target a
        // parent. Give the registrations distinct names to avoid shadowing.
        fs::write(
            child.join("test_late.py"),
            r#"import pytest
from pathlib import Path

def pytest_generate_tests(metafunc):
    parent = metafunc.definition.getparent(pytest.Package).parent
    def shared(request):
        assert request.scope == "package"
        Path(__file__).parents[1].joinpath("parent_ran").touch()
        return request.node.nodeid
    promote = Path(__file__).parent.name == "b"
    scope = "function" if promote else "package"
    if hasattr(pytest, "register_fixture"):
        pytest.register_fixture(name="shared", func=shared, node=parent, scope=scope)
    else:
        parent.session._fixturemanager._register_fixture(
            name="shared", func=shared, nodeid=parent.nodeid, scope=scope
        )
    if promote:
        # A late scope override changes request.scope without changing fixturedef.scope.
        configure = metafunc.parametrize
        configure("shared", [1], indirect=True, scope="package")

def test_late(shared):
    assert shared == "tests"
    marker = Path(__file__).with_name("first_attempt")
    if not marker.exists():
        marker.touch()
        pytest.fail("exercise the configured retry")
"#
            .replace("shared", &format!("shared_{name}")),
        )
        .unwrap();
    }
    // Both the ordinary and inline (--maxfail) retry paths must work.
    for maxfail in [None, Some(3)] {
        for marker in ["parent_ran", "a/first_attempt", "b/first_attempt"] {
            let _ = fs::remove_file(tests.join(marker));
        }
        let config = RunConfig {
            project_root: repo.path().to_path_buf(),
            python_exe: python.clone(),
            workers: Some(2),
            reruns: 1,
            maxfail,
            cache_dir: Some(cache.path().to_path_buf()),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
            ..RunConfig::default()
        };
        let report = execute_cold_run(&config).await.unwrap();
        assert_eq!(report.workers_requested, 1, "{report:?}");
        assert_eq!(report.exit_code, 0, "{report:?}");
        assert_eq!(
            (report.passed, report.flaky, report.errors),
            (2, 2, 0),
            "{report:?}"
        );
        assert!(report.warnings.is_empty(), "{report:?}");
        let late: Vec<_> = report
            .results
            .iter()
            .filter(|r| r.nodeid.contains("::test_late"))
            .collect();
        assert_eq!(late.len(), 2, "{report:?}");
        for rec in late {
            assert_eq!(rec.attempts, 2, "{rec:?}");
        }
        assert!(tests.join("parent_ran").exists());
        for name in ["a", "b"] {
            assert!(tests.join(name).join("local_ran").exists());
        }
    }
}

#[tokio::test]
async fn multi_worker_cold_and_repeat_runs_clone_sqlite_templates_under_warnings_as_errors() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let log_dir = tempfile::tempdir().unwrap();
    let mig_log = log_dir.path().join("migrations.log");

    let write_rel = |rel: &str, content: &str| {
        let p = repo.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    };

    write_rel(
        "pytest.toml",
        "[pytest]\nDJANGO_SETTINGS_MODULE = \"config.settings.test\"\n",
    );
    write_rel("config/__init__.py", "");
    write_rel("config/settings/__init__.py", "");
    write_rel(
        "config/settings/base.py",
        &format!(
            r#"import datetime
import decimal
import re
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parents[2]
SECRET_KEY = "test-secret"
INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "shop.apps.ShopConfig",
]
DATABASES = {{
    "default": {{
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": str(BASE_DIR / "db.sqlite3"),
    }}
}}
MESSAGE_TAGS = {{40: "danger", 20: "info"}}
SESSION_TTL = datetime.timedelta(minutes=15)
ALLOWED_SCOPES = frozenset({{"read", "write"}})
FEATURE_SET = {{"alpha", "beta"}}
PRICE_CAP = decimal.Decimal("99.95")
API_PATTERN = re.compile(r"^/api/v1/")
RAW_MAGIC = b"pyrn-v3"
MIGRATION_LOG_FILE = Path({mig_log_str:?})
"#,
            mig_log_str = mig_log.to_string_lossy().as_ref()
        ),
    );
    write_rel("config/settings/test.py", "from .base import *\n");
    write_rel("shop/__init__.py", "");
    write_rel(
        "shop/apps.py",
        r#"from django.apps import AppConfig
from django.conf import settings
from django.db.models.signals import post_migrate

def _on_post_migrate(sender, using, **kwargs):
    if sender.label == "shop":
        with open(settings.MIGRATION_LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"migrated:{using}\n")

class ShopConfig(AppConfig):
    name = "shop"
    default_auto_field = "django.db.models.BigAutoField"

    def ready(self):
        post_migrate.connect(_on_post_migrate, weak=False)
"#,
    );
    write_rel("shop/models/__init__.py", "from .item import Item\n");
    write_rel(
        "shop/models/item.py",
        r#"from django.db import models

class Item(models.Model):
    title = models.CharField(max_length=64)

    class Meta:
        app_label = "shop"
"#,
    );
    write_rel("shop/migrations/__init__.py", "");
    write_rel(
        "shop/migrations/0001_initial.py",
        r#"from pathlib import Path
from django.db import migrations, models

SQL_PATH = Path(__file__).with_name("0001_seed.sql")

def _run_sql_seed(apps, schema_editor):
    sql = SQL_PATH.read_text(encoding="utf-8")
    with schema_editor.connection.cursor() as cur:
        cur.execute(sql)

class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.CreateModel(
            name="Item",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("title", models.CharField(max_length=64)),
            ],
        ),
        migrations.RunPython(_run_sql_seed),
    ]
"#,
    );
    write_rel(
        "shop/migrations/0001_seed.sql",
        "INSERT INTO shop_item (title) VALUES ('seeded-v1');\n",
    );

    for idx in 0..4 {
        write_rel(
            &format!("tests/test_worker_{idx}.py"),
            &format!(
                r#"import os
import time
import pytest
from shop.models import Item

@pytest.mark.django_db
def test_seeded_schema_{idx}():
    time.sleep(0.08)
    titles = list(Item.objects.values_list("title", flat=True))
    assert titles == ["seeded-v1"]
    Item.objects.create(title="ephemeral-{idx}")
    assert os.environ.get("PYRN_WORKER_ID")
"#
            ),
        );
    }

    let config = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.path().to_path_buf()),
        sqlite_template: true,
        test_timeout_secs: 30,
        extra_pytest_args: vec!["-W".to_owned(), "error".to_owned()],
        ..RunConfig::default()
    };

    // Cold Run 1 with 2 parallel workers: Worker 0 builds once; Worker 1 clones via `.lock`.
    let run1 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run1.exit_code, 0, "run1 failed: {run1:?}");
    assert_eq!(run1.passed, 4, "run1 passed count: {run1:?}");
    assert!(
        run1.db_template_hits >= 1,
        "expected sibling worker template clone hit on 2-worker cold run, got {run1:?}"
    );
    let mig_lines_1 = fs::read_to_string(&mig_log)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        mig_lines_1, 1,
        "expected exactly 1 real migration execution across 2 workers, got {mig_lines_1}"
    );

    // Cold Run 2 with fresh WorkerSandboxes (`TMPDIR`, `PYRN_PORT_START`, `PYRN_WORKER_ID`):
    // BOTH workers must hit the persisted SQLite template with 0 new migrations!
    let run2 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run2.exit_code, 0, "run2 failed: {run2:?}");
    assert_eq!(run2.passed, 4, "run2 passed count: {run2:?}");
    assert!(
        run2.db_template_hits >= 2,
        "expected both workers to hit cached template on repeat cold run, got {run2:?}"
    );
    let mig_lines_2 = fs::read_to_string(&mig_log)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        mig_lines_2, 1,
        "repeat cold run should perform 0 real migrations, got {mig_lines_2}"
    );

    // Editing raw `.sql` migration asset must invalidate the template and seed v2 data.
    write_rel(
        "shop/migrations/0001_seed.sql",
        "INSERT INTO shop_item (title) VALUES ('seeded-v2');\n",
    );
    for idx in 0..4 {
        write_rel(
            &format!("tests/test_worker_{idx}.py"),
            &format!(
                r#"import time
import pytest
from shop.models import Item

@pytest.mark.django_db
def test_seeded_schema_{idx}():
    time.sleep(0.08)
    assert list(Item.objects.values_list("title", flat=True)) == ["seeded-v2"]
"#
            ),
        );
    }

    let run3 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run3.exit_code, 0, "run3 after .sql edit failed: {run3:?}");
    assert_eq!(run3.passed, 4, "run3 passed count: {run3:?}");
    assert!(
        run3.db_template_hits >= 1,
        "expected sibling worker clone hit after .sql invalidation rebuild, got {run3:?}"
    );
    let mig_lines_3 = fs::read_to_string(&mig_log)
        .unwrap_or_default()
        .lines()
        .count();
    assert_eq!(
        mig_lines_3, 2,
        "editing .sql migration asset must trigger exactly 1 fresh template migration"
    );
}

#[tokio::test]
async fn multi_worker_file_backed_test_name_and_per_test_migrate_share_templates() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();

    let write_rel = |rel: &str, content: &str| {
        let p = repo.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    };

    write_rel(
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\n",
    );
    write_rel(
        "settings.py",
        r#"import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SECRET_KEY = "test"
INSTALLED_APPS = ["django.contrib.contenttypes"]
WORKER_TMP = Path(os.environ.get("TMPDIR") or os.environ.get("TEMP") or str(BASE_DIR))
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": str(BASE_DIR / "live.sqlite3"),
        "TEST": {
            "NAME": str(WORKER_TMP / "per_worker_test.sqlite3"),
        },
    }
}
"#,
    );

    for idx in 0..4 {
        write_rel(
            &format!("tests/test_file_clone_{idx}.py"),
            &format!(
                r#"import time
import pytest
from django.core.management import call_command
from django.db import connections

@pytest.mark.django_db
def test_per_worker_file_db_{idx}():
    time.sleep(0.08)
    assert "django_content_type" in connections["default"].introspection.table_names()

def test_per_test_owned_migrate_{idx}(tmp_path, django_db_blocker):
    time.sleep(0.05)
    owned_db = tmp_path / "owned_{idx}.sqlite3"
    with django_db_blocker.unblock():
        conn = connections["default"]
        prev_conn_name = conn.settings_dict["NAME"]
        prev_settings_name = conn.settings_dict.get("NAME")
        conn.close()
        conn.settings_dict["NAME"] = str(owned_db)
        try:
            call_command("migrate", verbosity=0)
            assert "django_content_type" in conn.introspection.table_names()
        finally:
            conn.close()
            conn.settings_dict["NAME"] = prev_conn_name
            _ = prev_settings_name
"#
            ),
        );
    }

    let config = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.path().to_path_buf()),
        sqlite_template: true,
        test_timeout_secs: 30,
        ..RunConfig::default()
    };

    // Run 1 (2 workers, 4 `create_test_db` worker-file setups across 2 workers + 4 per-test `migrate` calls):
    // 1 `create` miss + 1 `create` hit, and 1 `migrate` miss + 3 `migrate` hits => >= 4 hits!
    let run1 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run1.exit_code, 0, "run1 failed: {run1:?}");
    assert_eq!(run1.passed, 8, "run1 passed: {run1:?}");
    assert!(
        run1.db_template_hits >= 4,
        "expected cross-worker file TEST.NAME + per-test migrate hits >= 4, got {run1:?}"
    );

    // Run 2: all 2 workers + all 4 per-test `migrate` calls hit cached templates => >= 6 hits!
    let run2 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run2.exit_code, 0, "run2 failed: {run2:?}");
    assert_eq!(run2.passed, 8, "run2 passed: {run2:?}");
    assert!(
        run2.db_template_hits >= 6,
        "expected repeat cold run to hit both create and migrate templates (>= 6), got {run2:?}"
    );
}

#[tokio::test]
async fn nomigrations_model_schema_edits_invalidate_templates_and_bound_sidecars() {
    let Some(python) = django_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();

    let write_rel = |rel: &str, content: &str| {
        let p = repo.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    };

    write_rel(
        "pytest.ini",
        "[pytest]\nDJANGO_SETTINGS_MODULE = settings\n",
    );
    write_rel(
        "settings.py",
        r#"from pathlib import Path
BASE_DIR = Path(__file__).resolve().parent
SECRET_KEY = "test"
INSTALLED_APPS = ["django.contrib.contenttypes", "catalog"]
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": ":memory:",
    }
}
"#,
    );
    write_rel("catalog/__init__.py", "");
    write_rel(
        "catalog/models/__init__.py",
        "from .product import Product\n",
    );
    write_rel(
        "catalog/models/product.py",
        r#"from django.db import models

class Product(models.Model):
    name = models.CharField(max_length=64)

    class Meta:
        app_label = "catalog"
"#,
    );

    for idx in 0..2 {
        write_rel(
            &format!("tests/test_nomig_{idx}.py"),
            &format!(
                r#"import time
import pytest
from catalog.models import Product

@pytest.mark.django_db
def test_syncdb_v1_{idx}():
    time.sleep(0.08)
    p = Product.objects.create(name="widget-{idx}")
    assert p.name == "widget-{idx}"
"#
            ),
        );
    }

    let config = RunConfig {
        project_root: repo.path().to_path_buf(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache.path().to_path_buf()),
        sqlite_template: true,
        test_timeout_secs: 30,
        extra_pytest_args: vec!["--nomigrations".to_owned()],
        ..RunConfig::default()
    };

    let run1 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run1.exit_code, 0, "nomigrations run1 failed: {run1:?}");
    assert_eq!(run1.passed, 2);
    assert!(
        run1.db_template_hits >= 1,
        "expected --nomigrations multi-worker template hit on run1, got {run1:?}"
    );

    let run2 = execute_cold_run(&config).await.unwrap();
    assert_eq!(run2.exit_code, 0, "nomigrations run2 failed: {run2:?}");
    assert!(
        run2.db_template_hits >= 2,
        "expected --nomigrations repeat cold run hits >= 2, got {run2:?}"
    );

    // Plant > 8 stale `_v3_create_` snapshots plus orphaned `.meta.json` and `.lock` sidecars
    // inside the runtime cache directory before triggering a schema-invalidating model edit.
    let mig_hash = pyrn_runner::compute_migrations_hash(repo.path(), &python);
    let layout = pyrn_runner::CacheLayout::prepare(
        Some(cache.path()),
        SlotRole::Agent,
        repo.path(),
        &python,
        &mig_hash,
    )
    .unwrap();
    let rt_dir = &layout.runtime_dir;
    for i in 0..12u32 {
        let hex64 = format!("{i:064x}");
        let snap = rt_dir.join(format!(
            "sqlite_template_v3_old{i:02}_v3_create_{hex64}.sqlite3"
        ));
        fs::write(&snap, b"stale-sqlite").unwrap();
        fs::write(snap.with_extension("meta.json"), b"{}").unwrap();
        fs::write(snap.with_extension("lock"), b"stale-lock").unwrap();
    }
    let orphan_meta = rt_dir.join(format!(
        "sqlite_template_v3_orphan_v3_create_{}.meta.json",
        "a".repeat(64)
    ));
    let orphan_lock = rt_dir.join(format!(
        "sqlite_template_v3_orphan_v3_create_{}.lock",
        "b".repeat(64)
    ));
    fs::write(&orphan_meta, b"{}").unwrap();
    fs::write(&orphan_lock, br#"{"pid": 99999999, "created_ns": 1}"#).unwrap();

    // Edit `catalog/models/product.py` (no migration files exist; `--nomigrations` syncdb schema).
    write_rel(
        "catalog/models/product.py",
        r#"from django.db import models

class Product(models.Model):
    name = models.CharField(max_length=64)
    sku = models.CharField(max_length=32, default="SKU-DEFAULT")

    class Meta:
        app_label = "catalog"
"#,
    );
    for idx in 0..2 {
        write_rel(
            &format!("tests/test_nomig_{idx}.py"),
            &format!(
                r#"import time
import pytest
from catalog.models import Product

@pytest.mark.django_db
def test_syncdb_v2_{idx}():
    time.sleep(0.08)
    p = Product.objects.create(name="widget-{idx}", sku="SKU-{idx}")
    assert p.sku == "SKU-{idx}"
"#
            ),
        );
    }

    let run3 = execute_cold_run(&config).await.unwrap();
    assert_eq!(
        run3.exit_code, 0,
        "nomigrations run3 after model column addition failed: {run3:?}"
    );
    assert_eq!(run3.passed, 2);
    assert!(
        run3.db_template_hits >= 1,
        "expected sibling worker clone hit after nomigrations model edit, got {run3:?}"
    );

    // Verify stale `_v3_*.sqlite3` snapshots were bounded to <= 8 and orphaned sidecars were swept!
    let remaining_sqlite: Vec<_> = fs::read_dir(rt_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with("sqlite_template_v3_") && name.ends_with(".sqlite3"))
        .collect();
    assert!(
        !remaining_sqlite.is_empty() && remaining_sqlite.len() <= 8,
        "expected bounded sqlite template snapshots (1..=8), found {}: {remaining_sqlite:?}",
        remaining_sqlite.len()
    );
    assert!(
        !orphan_meta.exists(),
        "orphaned .meta.json sidecar should have been swept"
    );
    assert!(
        !orphan_lock.exists(),
        "orphaned .lock sidecar should have been swept"
    );
    let remaining_locks: Vec<_> = fs::read_dir(rt_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with("sqlite_template_v3_") && name.ends_with(".lock"))
        .collect();
    assert!(
        remaining_locks.is_empty(),
        "expected zero stale or orphaned .lock sidecars after run completion, found {remaining_locks:?}"
    );
    let remaining_metas: Vec<_> = fs::read_dir(rt_dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.starts_with("sqlite_template_v3_") && name.ends_with(".meta.json"))
        .collect();
    for meta_name in &remaining_metas {
        let expected_sqlite = meta_name.trim_end_matches(".meta.json").to_owned() + ".sqlite3";
        assert!(
            remaining_sqlite.contains(&expected_sqlite),
            "every retained .meta.json must belong to a retained .sqlite3 snapshot, got orphan {meta_name}"
        );
    }
}
