//! Exercise the wheel's Python API from outside its source tree.

use pyrn_core::{
    ChangedFileSpec, DynamicTraceFile, DynamicTraceIndex, InMemoryTree, PlanOptions,
    plan_python_tests,
};
use pyrn_runner::{
    ConfidenceTier, RunConfig, SlotRole, UnifiedRunOptions, execute_unified_run_with_env,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

fn python() -> Option<String> {
    let executable = std::env::var("PYRN_TEST_PYTHON").unwrap_or_else(|_| "python".to_owned());
    Command::new(&executable)
        .args([
            "-c",
            "import pytest, sys; sys.exit(sys.version_info < (3, 12))",
        ])
        .status()
        .is_ok_and(|s| s.success())
        .then_some(executable)
}

fn options(dir: &Path, python: &str) -> UnifiedRunOptions {
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../src/pyrn");
    let package = dir.join("site-packages");
    fs::create_dir_all(package.join("pyrn")).unwrap();
    for name in ["__init__.py", "entrypoint.py", "child.py"] {
        fs::copy(source.join(name), package.join("pyrn").join(name)).unwrap();
    }
    let env = BTreeMap::from([
        (
            "PYTHONPATH".to_owned(),
            package.to_string_lossy().into_owned(),
        ),
        ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
        ("PYTEST_ADDOPTS".into(), String::new()),
        ("PYTEST_PLUGINS".into(), String::new()),
    ]);
    UnifiedRunOptions {
        run: RunConfig {
            project_root: dir.join("repo"),
            python_exe: python.to_owned(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(dir.join("cache")),
            env_overrides: env,
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        trace_out: Some(dir.join("export.json")),
        ..UnifiedRunOptions::default()
    }
}

fn fresh(opts: &UnifiedRunOptions) -> bool {
    let output = Command::new(&opts.run.python_exe)
        .current_dir(&opts.run.project_root)
        .envs(&opts.run.env_overrides)
        .args(["-B", "-m", "pytest", "-q", "-p", "no:cacheprovider"])
        .output()
        .unwrap();
    output.status.success()
}

const PARENT: &str = r#"from pyrn.child import run_module
def test_message():
    result = run_module("greet", "name.txt", "never-put-this-in-traces")
    assert result.stdout.strip() == "Ada"
"#;
const CHILD: &str = r#"from pathlib import Path
import sys
print(Path(sys.argv[1]).read_text(encoding="utf-8").strip())
"#;

fn setup(dir: &Path) {
    let repo = dir.join("repo");
    fs::create_dir(&repo).unwrap();
    for (path, source) in [
        (".pyrn.toml", "[runner]\nfollow_python_children = true\n"),
        ("test_message.py", PARENT),
        ("greet.py", CHILD),
        ("name.txt", "Ada\n"),
        ("unrelated.py", "unused = 1\n"),
        (
            "test_other.py",
            "from unrelated import unused\ndef test_other(): assert unused > 0\n",
        ),
    ] {
        fs::write(repo.join(path), source).unwrap();
    }
}

#[tokio::test]
async fn python_child_cold_warm_replay_and_read_invalidation() {
    let Some(python) = python() else { return };
    let tmp = tempfile::tempdir().unwrap();
    setup(tmp.path());
    let opts = options(tmp.path(), &python);
    let root = &opts.run.project_root;
    let run = |opts| execute_unified_run_with_env(opts, Some(&opts.run.env_overrides));
    assert!(fresh(&opts));
    let cold = run(&opts).await.unwrap();
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    let raw = fs::read_to_string(opts.trace_out.as_ref().unwrap()).unwrap();
    assert!(!raw.contains("never-put-this-in-traces"));
    let export: DynamicTraceFile = serde_json::from_str(&raw).unwrap();
    let index = DynamicTraceIndex::from_trace_file(export);
    let row = &index.by_nodeid["test_message.py::test_message"];
    let snapshot = pyrn_core::InMemoryTree::load_from_fs(root).unwrap();
    let graph = pyrn_core::DependencyGraph::build(
        &snapshot,
        Some(&index),
        pyrn_core::GraphConfig::default(),
    );
    assert_eq!(cold.cache_seeded, 2, "{:?}", graph.test_safety);
    let proof = row.verified_python_child.as_ref().unwrap();
    assert_eq!(proof.entry, "greet.py");
    assert!(proof.inputs.contains_key("name.txt"));
    assert!(row.read_assets.iter().any(|p| p == "name.txt"));
    assert!(row.has_only_child_launch_taints());
    let warm = run(&opts).await.unwrap();
    assert_eq!(warm.report.tests_cached, 2, "{warm:?}");
    let mut replay = opts.clone();
    replay.trace_in = replay.trace_out.take();
    replay.tia = true;
    replay.cache = false;
    replay.changed_files = vec!["unrelated.py".into()];
    fs::write(root.join("unrelated.py"), "unused = 2\n").unwrap();
    let independent = run(&replay).await.unwrap();
    assert_eq!(
        independent.impact.as_ref().unwrap().impacted_test_files,
        1,
        "{:?}",
        independent.impact
    );
    assert_eq!(
        independent.report.results[0].nodeid,
        "test_other.py::test_other"
    );
    assert_eq!(run(&opts).await.unwrap().report.tests_cached, 1);
    assert!(fresh(&opts));
    fs::write(root.join("name.txt"), "Grace\n").unwrap();
    assert!(!fresh(&opts));
    let mut input_edit = replay.clone();
    input_edit.changed_files = vec!["name.txt".into()];
    let changed = run(&input_edit).await.unwrap();
    assert_eq!(changed.report.failed, 1, "{changed:?}");
    let miss = run(&opts).await.unwrap();
    assert_eq!(miss.report.tests_cached, 1);
    assert_eq!(miss.report.failed, 1);
}

#[tokio::test]
async fn python_child_script_receipt_requires_the_entire_observation() {
    let Some(python) = python() else { return };
    let tmp = tempfile::tempdir().unwrap();
    setup(tmp.path());
    let mut opts = options(tmp.path(), &python);
    opts.run.trace_granularity = "file".into();
    let root = &opts.run.project_root;
    fs::create_dir(root.join("tools")).unwrap();
    fs::write(
        root.join("tools/__init__.py"),
        "raise AssertionError('must not import package')\n",
    )
    .unwrap();
    fs::write(root.join("tools/lookup.pyc"), b"stale bytecode").unwrap();
    fs::write(root.join("tools/lookup.py"),
        "import json\nimport sys\ndef main():\n    data = open(sys.argv[1]).read()\n    print(json.loads(data)['name'])\nif __name__ == '__main__':\n    main()\n").unwrap();
    fs::write(root.join("profile.json"), r#"{"name":"Ada"}"#).unwrap();
    fs::write(
        root.join("test_message.py"),
        PARENT
            .replace("run_module", "run_script")
            .replace("greet", "tools/lookup.py")
            .replace("name.txt", "profile.json"),
    )
    .unwrap();
    let run = || execute_unified_run_with_env(&opts, Some(&opts.run.env_overrides));
    assert!(fresh(&opts));
    let cold = run().await.unwrap();
    assert_eq!(cold.cache_seeded, 2, "{:?}", cold.report.traces);
    let trace = fs::read_to_string(opts.trace_out.as_ref().unwrap()).unwrap();
    let snapshot = InMemoryTree::load_from_fs(root).unwrap();
    let export: DynamicTraceFile = serde_json::from_str(&trace).unwrap();
    let verify = |tree: &InMemoryTree, export: DynamicTraceFile, allowed: bool| {
        let index = DynamicTraceIndex::from_trace_file(export);
        let plan = plan_python_tests(
            None,
            tree,
            Some(&index),
            &PlanOptions {
                explicit_changed: Some(vec![ChangedFileSpec::all("unrelated.py")]),
                ..Default::default()
            },
        );
        assert_eq!(
            plan.selected_files.iter().any(|p| p == "test_message.py"),
            !allowed,
            "{:?}",
            plan.impact
        );
        let graph = pyrn_core::DependencyGraph::build(
            tree,
            Some(&index),
            pyrn_core::GraphConfig::default(),
        );
        let keys = graph.compute_all_cache_keys(&BTreeMap::new(), ConfidenceTier::StrictImpacted);
        let key = keys
            .iter()
            .find(|k| k.file_path == "test_message.py")
            .unwrap();
        assert_eq!(key.safety.is_tainted(), !allowed, "{key:?}");
    };
    verify(&snapshot, export.clone(), true);
    for issue in [
        "omitted",
        "missing_read",
        "partial",
        "wrong_launcher",
        "parent",
        "unverified",
        "failed",
        "taint",
    ] {
        let mut altered = export.clone();
        let row = altered
            .tests
            .iter_mut()
            .find(|t| t.file_path == "test_message.py")
            .unwrap();
        match issue {
            "omitted" => row.verified_python_child = None,
            "missing_read" => row.read_assets.clear(),
            "partial" => {
                row.verified_python_child
                    .as_mut()
                    .unwrap()
                    .inputs
                    .remove("profile.json");
            }
            "wrong_launcher" => row.verified_python_child.as_mut().unwrap().version += 1,
            "parent" => row
                .verified_python_child
                .as_mut()
                .unwrap()
                .parent_sha256
                .clear(),
            "unverified" => altered.monitoring_backend = "legacy".into(),
            "failed" => row.outcome = "failed".into(),
            "taint" => row.taint_reasons.push("dynamic:external_file_read".into()),
            _ => unreachable!(),
        }
        verify(&snapshot, altered, false);
    }
    for (path, replacement) in [
        (".pyrn.toml", "[runner]\nfollow_python_children = false\n"),
        ("pyrn/child.py", "raise RuntimeError\n"),
        ("profile.json", "{}"),
        ("tools/lookup.py", "print('other')\n"),
        ("test_message.py", PARENT),
    ] {
        let mut changed = snapshot.clone();
        changed.insert(path, replacement.as_bytes().to_vec());
        verify(&changed, export.clone(), false);
    }
    assert_eq!(run().await.unwrap().report.tests_cached, 2);
    fs::write(root.join("tools/lookup.py"), "print('other')\n").unwrap();
    assert!(!fresh(&opts));
    let changed = run().await.unwrap();
    assert_eq!(changed.report.tests_cached, 1, "{changed:?}");
    assert_eq!(changed.report.failed, 1);
}

#[tokio::test]
async fn python_child_opaque_launches_never_seed_or_narrow() {
    let Some(python) = python() else { return };
    let tmp = tempfile::tempdir().unwrap();
    setup(tmp.path());
    let opts = options(tmp.path(), &python);
    let root = &opts.run.project_root;
    fs::remove_file(root.join("test_message.py")).unwrap();
    let negative = [
        (
            "nested",
            "import sys, subprocess\nsubprocess.run([sys.executable, '-c', 'pass'], check=True)\n",
            0,
        ),
        ("early", "import os\nos._exit(0)\n", 0),
        ("failed", "raise SystemExit(7)\n", 7),
        ("env", "import os\nprint(os.environ.get('EXAMPLE'))\n", 0),
        (
            "directory",
            "from pathlib import Path\nprint(list(Path('.').iterdir()))\n",
            0,
        ),
        (
            "outside",
            "print(open('../outside.txt', encoding='utf-8').read())\n",
            0,
        ),
    ];
    fs::write(tmp.path().join("outside.txt"), "unindexed\n").unwrap();
    for (name, source, status) in negative {
        fs::write(root.join(format!("{name}.py")), source).unwrap();
        fs::write(root.join(format!("test_{name}.py")), format!(
            "from pyrn.child import run_module\ndef test_{name}():\n    result = run_module('{name}', check=False)\n    assert result.returncode == {status}\n"
        )).unwrap();
    }
    fs::write(root.join("test_plain.py"), "import subprocess, sys\ndef test_plain():\n    subprocess.run([sys.executable, '-c', 'pass', 'never-put-this-in-traces'], check=True)\n").unwrap();
    assert!(fresh(&opts));
    let run = || execute_unified_run_with_env(&opts, Some(&opts.run.env_overrides));
    let cold = run().await.unwrap();
    assert_eq!(
        cold.report.passed,
        negative.len() + 2,
        "{:?}",
        cold.report.results
    );
    assert_eq!(cold.cache_seeded, 1, "{:?}", cold.report.traces);
    for tr in &cold.report.traces {
        if tr.file_path != "test_other.py" {
            assert!(tr.verified_python_child.is_none(), "{tr:?}");
            assert!(
                tr.taint_reasons
                    .iter()
                    .any(|t| t == "dynamic:subprocess.Popen"),
                "{tr:?}"
            );
        }
    }
    let raw = fs::read_to_string(opts.trace_out.as_ref().unwrap()).unwrap();
    assert!(!raw.contains("never-put-this-in-traces"));
    assert_eq!(run().await.unwrap().report.tests_cached, 1);
    let mut replay = opts.clone();
    replay.tia = true;
    replay.trace_in = replay.trace_out.take();
    replay.changed_files = vec!["unrelated.py".into()];
    let selected = execute_unified_run_with_env(&replay, Some(&replay.run.env_overrides))
        .await
        .unwrap();
    assert_eq!(
        selected.impact.unwrap().impacted_test_files,
        negative.len() + 2
    );
    assert_eq!(selected.report.passed, negative.len() + 1);
}

#[tokio::test]
async fn python_child_never_clears_a_separate_collection_launch() {
    let Some(python) = python() else { return };
    let tmp = tempfile::tempdir().unwrap();
    setup(tmp.path());
    let opts = options(tmp.path(), &python);
    let root = &opts.run.project_root;
    fs::remove_file(root.join("test_other.py")).unwrap();
    fs::write(
        root.join("conftest.py"),
        "import sys, subprocess\nsubprocess.run([sys.executable, '-c', 'pass'], check=True)\n",
    )
    .unwrap();
    let run = || execute_unified_run_with_env(&opts, Some(&opts.run.env_overrides));
    let seeded = run().await.unwrap();
    assert_eq!(seeded.report.passed, 1);
    assert_eq!(seeded.cache_seeded, 0, "{:?}", seeded.report.traces);
    assert!(seeded.report.traces[0].verified_python_child.is_none());
    fs::remove_file(root.join("conftest.py")).unwrap();
    fs::write(
        root.join(".pyrn.toml"),
        "[runner]\nfollow_python_children = false\n",
    )
    .unwrap();
    let disabled = run().await.unwrap();
    assert_eq!(disabled.cache_seeded, 0);
    assert!(disabled.report.traces[0].verified_python_child.is_none());
}
