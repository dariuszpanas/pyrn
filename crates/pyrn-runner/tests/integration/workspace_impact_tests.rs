//! Isolated workspace edits must agree across TIA, result and empty collection caches.
use pyrn_runner::{
    ConfidenceTier, RunConfig, SlotRole, UnifiedRunOptions, execute_unified_run_with_env,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

fn dependencies(root: &Path, version: &str) {
    fs::write(
        root.join("pyproject.toml"),
        format!(
            r#"[tool.pytest.ini_options]
markers=['slow: slow tests']
[tool.uv.workspace]
members = ['packages/*']
[tool.uv.sources]
a = {{ workspace = true }}
b = {{ workspace = true }}
[dependency-groups]
dev = ['a', 'b']
cli = ['click>={version}']
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("uv.lock"),
        format!(
            r#"version = 1
revision = 5

[manifest]
members = ["a", "b"]

[manifest.dependency-groups]
dev = [{{ name = "a", editable = "packages/a" }}, {{ name = "b", editable = "packages/b" }}]
cli = [{{ name = "click", specifier = ">={version}" }}]

[[package]]
name = "a"
version = "1.0"
source = {{ editable = "packages/a" }}
dependencies = [{{ name = "click" }}]

[[package]]
name = "b"
version = "1.0"
source = {{ editable = "packages/b" }}

[[package]]
name = "click"
version = "{version}"
source = {{ registry = "https://pypi.org/simple" }}
"#
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn isolated_workspace_change_preserves_unrelated_result_and_empty_collection() {
    let Ok(python) = std::env::var("PYRN_TEST_PYTHON") else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("repo");
    for member in ["a", "b"] {
        let pkg = root.join("packages").join(member);
        fs::create_dir_all(pkg.join("tests")).unwrap();
        let deps = if member == "a" { "['click']" } else { "[]" };
        fs::write(
            pkg.join("pyproject.toml"),
            format!("[project]\nname = '{member}'\nversion = '1.0'\ndependencies = {deps}\n"),
        )
        .unwrap();
        fs::write(
            pkg.join(format!("tests/test_{member}.py")),
            format!("def test_{member}(): assert True\n"),
        )
        .unwrap();
    }
    fs::write(
        root.join("packages/b/tests/test_empty.py"),
        "import pytest\n@pytest.mark.slow\ndef test_slow(): pass\n",
    )
    .unwrap();
    fs::write(
        root.join(".pyrn.toml"),
        "[workspace]\r\nisolated = true\r\n[workspace.members]\r\n'packages/a' = ['cli']\r\n'packages/b' = []\r\n",
    ).unwrap();
    dependencies(&root, "8.1");
    for args in [
        vec!["init", "-q"],
        vec!["config", "core.autocrlf", "true"],
        vec!["add", "."],
        vec![
            "-c",
            "user.name=CI",
            "-c",
            "user.email=ci@example.com",
            "commit",
            "-qm",
            "base",
        ],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&root)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let env = BTreeMap::from([
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned()),
        ("PYTEST_PLUGINS".to_owned(), String::new()),
        ("PYTEST_ADDOPTS".to_owned(), String::new()),
    ]);
    let full = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.clone(),
            python_exe: python,
            cache_dir: Some(work.path().join("cache")),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(3),
            markers: Some("not slow".to_owned()),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = |opts| execute_unified_run_with_env(opts, Some(&env));
    // A standalone trace should distinguish pytest's own discovery from
    // tests that actually read the manifest, even without symbol tracing.
    let trace = work.path().join("baseline.json");
    let standalone = UnifiedRunOptions {
        run: RunConfig {
            trace_symbols: false,
            ..full.run.clone()
        },
        cache: false,
        trace_out: Some(trace.clone()),
        ..full.clone()
    };
    assert_eq!(run(&standalone).await.unwrap().report.passed, 2);
    let cold = run(&full).await.unwrap().report;
    assert_eq!((cold.passed, cold.deselected), (2, 1), "{cold:?}");
    assert_eq!(cold.empty_collected_files.len(), 1, "{cold:?}");
    let warm = run(&full).await.unwrap().report;
    assert_eq!(
        (warm.tests_cached, warm.empty_collection_cached),
        (2, 1),
        "{warm:?}"
    );
    dependencies(&root, "8.2");
    let partial = UnifiedRunOptions {
        tia: true,
        base_ref: Some("HEAD".to_owned()),
        ..full.clone()
    };
    let replay = UnifiedRunOptions {
        cache: false,
        trace_in: Some(trace),
        ..partial.clone()
    };
    let selected = run(&replay).await.unwrap().impact.unwrap();
    assert_eq!(selected.impacted_test_files, 1, "{selected:?}");
    assert_eq!(selected.impacted[0].test_file, "packages/a/tests/test_a.py");
    let changed = run(&partial).await.unwrap();
    let impact = changed.impact.unwrap();
    assert_eq!(
        impact.effective_tier,
        ConfidenceTier::StrictImpacted,
        "{impact:?}"
    );
    assert_eq!(
        impact
            .impacted
            .iter()
            .map(|f| f.test_file.as_str())
            .collect::<Vec<_>>(),
        ["packages/a/tests/test_a.py"],
        "{impact:?}"
    );
    assert_eq!(
        (changed.report.passed, changed.report.tests_cached),
        (1, 0),
        "{:?}",
        changed.report
    );
    let all = run(&full).await.unwrap().report;
    assert_eq!(
        (all.tests_cached, all.empty_collection_cached),
        (2, 1),
        "{all:?}"
    );
    // An actual edit in the other member must invalidate its own result.
    fs::write(
        root.join("packages/b/tests/test_b.py"),
        "def test_b(): assert False\n",
    )
    .unwrap();
    let failed = run(&full).await.unwrap().report;
    assert_eq!((failed.failed, failed.tests_cached), (1, 1), "{failed:?}");

    // Graph construction can discover implicit fixture requests after the
    // runner has chosen a project prefix for loading shared traces.
    let path = root.join("pyproject.toml");
    let old = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        old.replace(
            "[tool.pytest.ini_options]",
            "[tool.pytest.ini_options]\naddopts='-q'",
        ),
    )
    .unwrap();
    let global = run(&full).await.unwrap().report;
    assert_eq!(
        (
            global.failed,
            global.tests_cached,
            global.empty_collection_cached
        ),
        (1, 0, 0),
        "{global:?}"
    );
}
