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
