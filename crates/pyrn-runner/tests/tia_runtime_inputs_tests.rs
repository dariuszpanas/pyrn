//! Inputs missing from a project-relative Python import graph or Git diff.

use std::fs;
use std::path::Path;
use std::process::Command;

use pyrn_core::{
    ChangedFileSpec, ConfidenceTier, DynamicTraceIndex, InMemoryTree, PlanOptions,
    plan_python_tests,
};
use pyrn_runner::{RunConfig, TestOutcome, UnifiedRunOptions, execute_unified_run};

fn write(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn commit_baseline(root: &Path) {
    for args in [
        vec!["init", "-q"],
        vec!["add", "."],
        vec![
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.org",
            "commit",
            "--no-gpg-sign",
            "--no-verify",
            "-qm",
            "baseline",
        ],
    ] {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
}

fn options(tmp: &Path, root: &Path) -> UnifiedRunOptions {
    UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_owned(),
            python_exe: std::env::var("PYRN_TEST_PYTHON")
                .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into()),
            cache_dir: Some(tmp.join("cache")),
            workers: Some(1),
            env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
            ..RunConfig::default()
        },
        ..UnifiedRunOptions::default()
    }
}

async fn seed_and_check_reuse(opts: &UnifiedRunOptions, total: usize, hits: usize) {
    let mut opts = opts.clone();
    opts.cache = true;
    for expected in [0, hits] {
        let out = execute_unified_run(&opts).await.unwrap();
        opts.trace_out = None;
        let report = &out.report;
        assert_eq!(report.exit_code, 0, "{:?}", report.results);
        assert_eq!(report.tests_selected, total);
        assert_eq!(
            report.tests_cached, expected,
            "{:?} {:?}",
            report.results, report.traces
        );
    }
}

#[tokio::test]
async fn static_cwd_block_skips_only_unusable_cache_seed_traces() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        &root,
        "palette/__init__.py",
        "import os\ntry:\n    ROOT = os.path.abspath(os.getcwd())\nexcept FileNotFoundError:\n    ROOT = ''\n",
    );
    write(
        &root,
        "palette/render.py",
        "from pathlib import Path\nfrom . import ROOT\ndef read(): return (Path(ROOT) / 'color').read_text()\n",
    );
    write(
        &root,
        "test_color.py",
        "from palette.render import read\ndef test_color(): assert read() == 'red'\n",
    );
    write(&root, "color", "red");
    let mut opts = options(tmp.path(), &root);
    opts.cache = true;
    opts.run.trace_granularity = "symbol".into();
    let cold = execute_unified_run(&opts).await.unwrap();
    assert_eq!((cold.report.passed, cold.cache_seeded), (1, 0));
    assert_eq!(cold.report.tests_tainted, 1);
    assert!(cold.report.traces.is_empty(), "{:?}", cold.report);
    write(&root, "color", "blue");
    let changed = execute_unified_run(&opts).await.unwrap();
    assert_eq!((changed.report.failed, changed.report.tests_cached), (1, 0));
    assert!(changed.report.traces.is_empty());

    // Each requested observation must work even with a completely fresh index.
    for impact in [true, false] {
        let cache = tempfile::tempdir().unwrap();
        let mut requested = opts.clone();
        requested.run.cache_dir = Some(cache.path().to_owned());
        requested.run.trace = !impact;
        requested.tia = impact;
        requested.changed_files = vec!["test_color.py".into()];
        let out = execute_unified_run(&requested).await.unwrap();
        assert_eq!((out.report.failed, out.cache_seeded), (1, 0));
        assert_eq!(out.report.traces.len(), 1, "{:?}", out.report);
        assert!(!out.report.trace_cwd_abspath_verified);
    }

    // Even when all keys are initially tainted, a second module's ordinary
    // audited input can narrow to a reusable key after the first observation.
    write(
        &root,
        "check_color.py",
        r#"import subprocess
import sys

def check_external():
    subprocess.run([sys.executable, '-V'], check=True)
"#,
    );
    write(
        &root,
        "test_narrow.py",
        r#"from check_color import check_external

def test_narrow():
    with open('color') as f:
        value = f.read()
    if value == 'green':
        check_external()
    assert value == 'blue'
"#,
    );
    let mixed = execute_unified_run(&opts).await.unwrap();
    assert_eq!((mixed.report.failed, mixed.report.passed), (1, 1));
    assert_eq!(mixed.report.tests_tainted, 2);
    assert_eq!(
        mixed
            .report
            .traces
            .iter()
            .map(|t| t.nodeid.as_str())
            .collect::<Vec<_>>(),
        vec!["test_narrow.py::test_narrow"]
    );
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (warm.report.failed, warm.report.tests_cached),
        (1, 1),
        "{:?}",
        warm.report.traces
    );
}

#[tokio::test]
async fn redefined_tests_count_once_and_never_hide_the_active_definition() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("project");
    let body = "def test_same(): assert True\n";
    write(&root, "test_names.py", &body.repeat(2));
    write(&root, "test_other.py", body);
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.cache = true;
    opts.run.targets.push("test_names.py::test_same".into());
    let selected = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(selected.tests_selected, 1);
    assert_eq!(selected.tests_cached, 0);
    assert_eq!(selected.passed, 1);

    opts.run.targets.clear();
    seed_and_check_reuse(&opts, 2, 1).await;
    write(
        &root,
        "test_names.py",
        &format!("{body}def test_same(): assert False\n"),
    );
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(changed.exit_code, 1);
    assert_eq!(changed.failed, 1);
    assert_eq!(changed.results.len(), 2);
    let repeated = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!((repeated.failed, repeated.tests_cached), (1, 1));

    // Static definitions can collide, but distinct runtime items must survive.
    write(
        &root,
        "test_names.py",
        &format!(
            "{body}import pytest\n@pytest.mark.parametrize('x', [1,2])\ndef test_same(x): assert x\n"
        ),
    );
    opts.run.targets.push("test_names.py::test_same".into());
    let params = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!((params.passed, params.tests_cached), (2, 0));
    let ids: Vec<_> = params.results.iter().map(|r| r.nodeid.as_str()).collect();
    assert_eq!(
        ids,
        ["test_names.py::test_same[1]", "test_names.py::test_same[2]"]
    );
}

// Exercise impact-only and combined against the original seed before a
// cache-only run can update the stored traces with the changed inputs.
async fn compare_failures(
    opts: &UnifiedRunOptions,
    expected: &[&str],
    total: usize,
    impacted: usize,
) {
    for (tia, cache) in [(false, false), (true, false), (true, true), (false, true)] {
        let mut opts = opts.clone();
        opts.tia = tia;
        opts.cache = cache;
        let out = execute_unified_run(&opts).await.unwrap();
        let report = &out.report;
        let mut failures: Vec<_> = report
            .results
            .iter()
            .filter(|r| r.outcome == TestOutcome::Failed)
            .map(|r| r.nodeid.as_str())
            .collect();
        failures.sort_unstable();
        let label = format!("tia={tia}, cache={cache}");
        assert_eq!(report.exit_code, 1, "{label}: {:?}", report.results);
        assert_eq!(
            report.failed,
            expected.len(),
            "{label}: {:?}",
            report.results
        );
        assert_eq!(failures, expected, "{label}: {:?}", report.results);
        if cache && !tia && impacted < total {
            assert!(
                report.tests_cached >= total - impacted,
                "{label}: expected reuse of independent controls: {:?}",
                report.results
            );
        }
        assert_eq!(
            report.tests_selected,
            if tia { impacted } else { total },
            "{label}: {:?}",
            report.results
        );
    }
}

#[tokio::test]
async fn text_doctest_edits_fail_in_all_modes_and_match_the_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        &root,
        "pytest.ini",
        "[pytest]\naddopts = --doctest-glob=*.rst\n",
    );
    write(&root, "guide.rst", ">>> 1 + 1\n2\n");
    write(&root, "test_other.py", "def test_ok(): pass\n");
    commit_baseline(&root);
    let opts = options(tmp.path(), &root);
    seed_and_check_reuse(&opts, 2, 1).await;
    write(&root, "guide.rst", ">>> 1 + 1\n3\n");
    let tree = InMemoryTree::load_from_fs(&root).unwrap();
    let plan = plan_python_tests(
        None,
        &tree,
        None,
        &PlanOptions {
            explicit_changed: Some(vec![ChangedFileSpec::all("guide.rst")]),
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan.selected_nodeids, ["guide.rst::guide.rst"]);
    compare_failures(&opts, &["guide.rst::guide.rst"], 2, 1).await;
}

#[tokio::test]
async fn missing_git_history_runs_changed_tests_in_every_mode() {
    for unborn in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        write(&root, "test_case.py", "def test_value(): assert True\n");
        write(&root, "test_other.py", "def test_ok(): pass\n");
        if unborn {
            assert!(
                Command::new("git")
                    .current_dir(&root)
                    .args(["init", "-q"])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let opts = options(tmp.path(), &root);
        seed_and_check_reuse(&opts, 2, 2).await;
        write(&root, "test_case.py", "def test_value(): assert False\n");
        compare_failures(&opts, &["test_case.py::test_value"], 2, 2).await;
    }
}

#[tokio::test]
async fn interpreter_startup_inputs_are_checked_even_without_python_environment_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        &root,
        "test_flags.py",
        "import time\ndef test_flags(): assert time.timezone == 0\n",
    );
    write(&root, "test_other.py", "def test_ok(): pass\n");
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert("TZ".into(), "UTC0".into());
    opts.trace_out = Some(tmp.path().join("baseline.json"));
    seed_and_check_reuse(&opts, 2, 2).await;
    let exported = fs::read_to_string(opts.trace_out.take().unwrap()).unwrap();
    assert!(!exported.contains("ambient_runtime"));
    assert!(!exported.contains("UTC0"));
    opts.run
        .env_overrides
        .insert("UNRELATED_CHANGE".into(), "1".into());
    opts.cache = true;
    let warm = execute_unified_run(&opts).await.unwrap();
    assert_eq!(warm.report.tests_cached, 2);
    opts.tia = true;
    let clean = execute_unified_run(&opts).await.unwrap();
    assert_eq!(clean.report.tests_selected, 0);
    opts.run.env_overrides.insert("TZ".into(), "EST5".into());
    // A passing filtered run must not certify the omitted timezone reader.
    let mut partial = opts.clone();
    partial.run.targets.push("test_other.py".into());
    let filtered = execute_unified_run(&partial).await.unwrap();
    assert_eq!((filtered.report.exit_code, filtered.report.passed), (0, 1));
    assert!(filtered.cas_reads_bypassed);
    compare_failures(&opts, &["test_flags.py::test_flags"], 2, 2).await;
    let still_failed = execute_unified_run(&opts).await.unwrap();
    assert_eq!(still_failed.report.exit_code, 1);
    assert!(still_failed.cas_reads_bypassed);
    opts.run.env_overrides.insert("TZ".into(), "UTC0".into());
    let fresh = execute_unified_run(&opts).await.unwrap();
    assert_eq!((fresh.report.exit_code, fresh.report.passed), (0, 2));
    let clean = execute_unified_run(&opts).await.unwrap();
    assert_eq!(clean.report.tests_selected, 0);
}

#[tokio::test]
async fn third_party_settings_and_lazy_imports_recheck_each_input() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, "stream.txt", "good");
    write(&root, "settings.txt", "good");
    write(
        tmp.path(),
        "packages/third_party.py",
        r#"import os
from pathlib import Path
MODE = os.getenv("DEMO_SETTING")
TEXT = Path("settings.txt").read_text()
STREAM = open("stream.txt", encoding="utf-8")
"#,
    );
    write(
        &root,
        "test_settings.py",
        r#"from third_party import MODE, TEXT, STREAM
def test_settings():
    STREAM.seek(0)
    assert MODE == TEXT == STREAM.read() == "good"
"#,
    );
    write(&root, "local.py", "VALUE = 1\n");
    write(
        &root,
        "test_other.py",
        "def test_ok():\n    from local import VALUE\n    assert VALUE == 1\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    opts.run
        .env_overrides
        .insert("DEMO_SETTING".into(), "good".into());
    seed_and_check_reuse(&opts, 2, 2).await;
    for input in ["DEMO_SETTING", "stream.txt", "settings.txt"] {
        let mut changed = opts.clone();
        if input == "DEMO_SETTING" {
            changed.run.env_overrides.insert(input.into(), "bad".into());
        } else {
            write(&root, input, "bad");
        }
        compare_failures(&changed, &["test_settings.py::test_settings"], 2, 1).await;
        if input != "DEMO_SETTING" {
            write(&root, input, "good");
        }
    }
}

#[tokio::test]
async fn imported_metadata_defaults_cannot_survive_an_ignored_file_appearing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "local.ini\n");
    write(
        tmp.path(),
        "packages/vendor_options.py",
        r#"from pathlib import Path
config = Path("local.ini")
VALUE = config.read_text() if config.is_file() else "default"
"#,
    );
    write(
        &root,
        "test_settings.py",
        "from vendor_options import VALUE\ndef test_default(): assert VALUE == 'default'\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    seed_and_check_reuse(&opts, 1, 0).await;
    write(&root, "local.ini", "changed");
    compare_failures(&opts, &["test_settings.py::test_default"], 1, 1).await;
}

#[tokio::test]
async fn external_metadata_calls_preserve_reuse_for_unaffected_tests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "flag\nfolder/\n");
    write(tmp.path(), "external.txt", "one");
    write(
        tmp.path(),
        "packages/vendor_options.py",
        r#"from os import stat as lookup
import os.path as files
from os.path import exists as present, isfile
from pathlib import Path

def by_stat():
    try:
        lookup("flag")
    except FileNotFoundError:
        return False
    return True

def by_size():
    return Path("../external.txt").stat().st_size

def by_path():
    return Path("flag").exists()

def by_dir():
    return Path("folder").is_dir()

def by_os():
    return present("flag")

def by_file():
    return isfile("flag")

def by_map():
    return any(map(Path.exists, [Path("flag")]))

def by_filter():
    return list(filter(Path.is_file, [Path("flag")]))

def by_partial():
    from functools import partial
    return partial(present, "flag")()

def by_keyword():
    paths = [Path("flag"), Path("missing")]
    return sorted(paths, key=Path.exists)[0] == paths[0]

def by_native_alias():
    return max(["missing", "flag"], key=present) == "missing"

def by_native_module():
    return max(["missing", "flag"], key=files.exists) == "missing"

def by_native_local():
    from os.path import exists as check
    return max(["missing", "flag"], key=check) == "missing"

def by_callback(path, probe):
    check = probe
    return max(["missing", path], key=check) == "missing"

def by_args(path, *checks):
    return max(["missing", path], key=checks[-1]) == "missing"

def by_kwargs(path, **options):
    return max(["missing", path], **options) == "missing"

def by_sort(path, probe):
    paths = [path, "missing"]
    paths.sort(key=probe)
    return paths[0] == path

class Control:
    def exists(self, name=None):
        return False

def by_lookalike():
    return max(["missing", "flag"], key=Control().exists) == "missing"
"#,
    );
    write(
        &root,
        "test_helpers.py",
        r#"import vendor_options as options

def test_size(): assert options.by_size() == 3
def test_stat(): assert not options.by_stat()
def test_path(): assert not options.by_path()
def test_dir(): assert not options.by_dir()
def test_os(): assert not options.by_os()
def test_file(): assert not options.by_file()
def test_map(): assert not options.by_map()
def test_filter(): assert not options.by_filter()
def test_partial(): assert not options.by_partial()
def test_keyword(): assert options.by_keyword()
def test_native_alias(): assert options.by_native_alias()
def test_native_module(): assert options.by_native_module()
def test_native_local(): assert options.by_native_local()
def test_callback_control(): assert options.by_callback("flag", bool)
def test_callback(): assert options.by_callback("flag", options.present)
def test_args(): assert options.by_args("flag", bool, options.present)
def test_kwargs(): assert options.by_kwargs("flag", key=options.present)
def test_sort(): assert options.by_sort("flag", options.present)
def test_lookalike(): assert options.by_lookalike()
def test_control(): assert not options.Control().exists()
"#,
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    seed_and_check_reuse(&opts, 20, 3).await;
    write(&root, "flag", "");
    let mut cached = opts.clone();
    cached.cache = true;
    let changed = execute_unified_run(&cached).await.unwrap().report;
    assert_eq!(changed.failed, 15, "{:?}", changed.results);
    let mut hits: Vec<_> = changed
        .results
        .iter()
        .filter(|r| r.outcome == TestOutcome::Cached)
        .map(|r| r.nodeid.as_str())
        .collect();
    hits.sort_unstable();
    assert_eq!(
        hits,
        [
            "test_helpers.py::test_callback_control",
            "test_helpers.py::test_control",
            "test_helpers.py::test_lookalike",
        ]
    );
    write(tmp.path(), "external.txt", "changed");
    write(&root, "folder/file", "");
    compare_failures(
        &opts,
        &[
            "test_helpers.py::test_args",
            "test_helpers.py::test_callback",
            "test_helpers.py::test_dir",
            "test_helpers.py::test_file",
            "test_helpers.py::test_filter",
            "test_helpers.py::test_keyword",
            "test_helpers.py::test_kwargs",
            "test_helpers.py::test_map",
            "test_helpers.py::test_native_alias",
            "test_helpers.py::test_native_local",
            "test_helpers.py::test_native_module",
            "test_helpers.py::test_os",
            "test_helpers.py::test_partial",
            "test_helpers.py::test_path",
            "test_helpers.py::test_size",
            "test_helpers.py::test_sort",
            "test_helpers.py::test_stat",
        ],
        20,
        20,
    )
    .await;
}

#[test]
fn repeated_project_entries_record_symbols_once_per_capture_and_keep_later_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let python = options(tmp.path(), tmp.path()).run.python_exe;
    write(
        tmp.path(),
        "paint.py",
        "import os\ndef render(key): return os.getenv(key)\ndef style(): pass\n",
    );
    let output = Command::new(python)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
        .args([
            "-B",
            "-c",
            r#"import sys
from pathlib import Path
from types import SimpleNamespace
from pyrn_worker import _trace_support

root = Path(sys.argv[1])
sys.path.insert(0, str(root))
import paint

tracer = _trace_support()._WorkerTracer(root, granularity="symbol")
hits = []
record = tracer._record_repo_hit
def count(cap, rel, code, symlink):
    hits.append(code.co_name)
    record(cap, rel, code, symlink)
tracer._record_repo_hit = count
item = SimpleNamespace(path=root / "test.py", nodeid="test.py::test", iter_markers=lambda: [])
fixture = SimpleNamespace(scope="session", argname="theme")
tracer.install()
try:
    for _ in range(2):
        tracer.begin_test(item)
        hits.clear()
        for _ in range(100):
            paint.render("DEMO_INITIAL")
            paint.style()
        paint.render("DEMO_LATE")
        assert hits == ["render", "style"], hits
        assert {"DEMO_INITIAL", "DEMO_LATE"} <= tracer.active.env_vars_read
        token = tracer.begin_fixture_setup(fixture)
        paint.render("DEMO_FIXTURE")
        tracer.end_fixture_setup(fixture, token)
        assert "paint.py::render" in token["sym"] and "DEMO_FIXTURE" in token["env"]
        assert hits == ["render", "style", "render"], hits
        tracer.end_test("passed")
finally:
    tracer.uninstall()
"#,
        ])
        .arg(tmp.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn repeated_shared_inputs_skip_stack_walks_without_losing_fixture_or_session_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let python = options(tmp.path(), tmp.path()).run.python_exe;
    let output = Command::new(python)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
        .args([
            "-B",
            "-c",
            r#"from pathlib import Path
import pytest_pyrn_trace as plugin
from pyrn_worker import _trace_support

worker = _trace_support()
def helper(): pass
for module, tracer in (
    (worker, worker._WorkerTracer(Path.cwd())),
    (plugin, plugin._PyrnTracer(Path.cwd(), Path("unused.json"))),
):
    def capture():
        return module._ActiveTestCapture(nodeid="test.py::test", file_path="test.py",
            fixtures=[], markers=[], taint_reasons=set(), start_ns=0)

    calls = tracer._calls
    walks = []
    tracer._dependency_owner = lambda callers: walks.append(1)
    calls._retain(helper.__code__, "env_vars_read", "DEMO")
    tracer.active = capture()
    calls._replay(helper)
    calls._replay(helper)
    assert len(walks) == 2  # Already in this test, but not globally shared.

    tracer.active = None
    tracer.collect_cap = module._CollectionCapture()
    calls._replay(helper)
    assert "DEMO" in tracer.collect_cap.env_vars_read
    tracer.collect_cap = None
    tracer.active = capture()
    fixture = dict(env=set(), assets=set(), dirs=set(), taint=set())
    tracer._fixture_capture_stack.append(fixture)
    for _ in range(100):
        calls._replay(helper)
    assert "DEMO" in fixture["env"] and "DEMO" in tracer.active.env_vars_read
    assert not calls.requires_restart
    calls.temporary_env = lambda key: key == "DEMO"
    calls._replay(helper)
    assert calls.requires_restart
    tracer.record_import_asset("<external import>", "settings.json")
    tracer.record_import_dir("<external import>", "templates")
    tracer.record_import_taint("<external import>", "dynamic:external_file_read")
    calls._retain(helper.__code__, "read_assets", "settings.json")
    calls._retain(helper.__code__, "listed_dirs", "templates")
    calls._retain(helper.__code__, "taint_reasons", "dynamic:external_file_read")
    calls._replay(helper)
    assert "settings.json" in fixture["assets"] and "templates" in fixture["dirs"]
    assert "dynamic:external_file_read" in fixture["taint"]
    assert len(walks) == 2

    tracer._fixture_capture_stack.clear()
    calls.reset_pending()
    if module is worker:
        tracer.on_invalidate(["other.py"])
    next_test = capture()
    tracer._merge_collection_capture(next_test)
    assert "DEMO" in next_test.env_vars_read and "settings.json" in next_test.read_assets
    assert "templates" in next_test.listed_dirs
    assert "dynamic:external_file_read" in next_test.taint_reasons
"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[tokio::test]
async fn cached_dependency_calls_keep_metadata_and_environment_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "flag\n");
    write(&root, "data/.keep", "");
    write(&root, "data/value.txt", "good");
    write(
        tmp.path(),
        "packages/vendor_settings.py",
        r#"import os
from functools import lru_cache
from pathlib import Path

@lru_cache
def flag():
    return Path("flag").exists()

@lru_cache
def mode():
    return os.getenv("DEMO_SETTING")

@lru_cache
def through(callback):
    return callback("DEMO_CALLBACK")

def memoize(callback):
    return lru_cache(callback)

class Settings:
    @property
    def value(self):
        if not hasattr(self, "_value"):
            self._value = os.getenv("DEMO_PROPERTY")
        return self._value
settings = Settings()

@lru_cache
def entries():
    return os.listdir("data")

@lru_cache
def text():
    return Path("data/value.txt").read_text()

def stable():
    return True
"#,
    );
    write(
        &root,
        "test_config.py",
        r#"import os
from vendor_settings import entries, flag, memoize, mode, settings, stable, text, through

def load(key): return os.getenv(key)
def read(): return through(load)
cached_load = memoize(load)
def local(): return cached_load("DEMO_LOCAL")

@memoize
def outer(): return mode()

def test_prime():
    flag()
    # Repeated hits in the same test still need to teach the outer cache.
    for _ in range(100): mode()
    outer()
    read()
    local()
    os.path.basename(settings.value)
    entries()
    text()
def test_callback(): assert read() == "good"
def test_entries(): assert "added.txt" not in entries()
def test_text(): assert text() == "good"
def test_flag(): assert not flag()
def test_local(): assert local() == "good"
def test_mode(): assert outer() == "good"
def test_property(): assert os.path.basename(settings.value) == "good"
def test_stable(): assert stable()
"#,
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    let settings = [
        "DEMO_SETTING",
        "DEMO_CALLBACK",
        "DEMO_LOCAL",
        "DEMO_PROPERTY",
    ];
    for setting in settings {
        opts.run.env_overrides.insert(setting.into(), "good".into());
    }
    // Exercise the self-contained plugin with no worker helpers on sys.path.
    write(
        tmp.path(),
        "packages/pytest_pyrn_trace.py",
        pyrn_runner::EMBEDDED_TRACE_PLUGIN_PY,
    );
    let trace = tmp.path().join("standalone.json");
    let plugin = Command::new(&opts.run.python_exe)
        .current_dir(&root)
        .envs(&opts.run.env_overrides)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--rootdir=.",
            "--pyrn-trace-out",
        ])
        .arg(&trace)
        .output()
        .unwrap();
    assert!(plugin.status.success(), "{plugin:?}");
    let index = DynamicTraceIndex::load_json(&trace).unwrap();
    let traces = &index.by_base_nodeid;
    assert!(
        traces["test_config.py::test_flag"]
            .taint_reasons
            .contains("dynamic:external_file_read")
    );
    for (name, setting) in ["mode", "callback", "local", "property"]
        .into_iter()
        .zip(settings)
    {
        let test = format!("test_config.py::test_{name}");
        assert!(traces[&test].env_vars_read.contains(setting), "{test}");
        assert!(
            !traces["test_config.py::test_stable"]
                .env_vars_read
                .contains(setting)
        );
    }
    assert!(
        traces["test_config.py::test_entries"]
            .listed_dirs
            .contains("data")
    );
    assert!(
        traces["test_config.py::test_text"]
            .read_assets
            .contains("data/value.txt")
    );
    let stable = &traces["test_config.py::test_stable"];
    assert!(!stable.taint_reasons.contains("dynamic:external_file_read"));
    // Metadata and ordinary directory listings must run. The environment
    // reader, tracked file reader and unrelated helper can reuse their passes.
    seed_and_check_reuse(&opts, 9, 6).await;
    write(&root, "flag", "");
    for setting in settings {
        opts.run.env_overrides.insert(setting.into(), "bad".into());
    }
    opts.cache = true;
    let after = execute_unified_run(&opts).await.unwrap();
    assert_eq!(after.report.failed, 5, "{:?}", after.report.results);
    assert!(after.report.results.iter().any(|row| {
        row.nodeid == "test_config.py::test_stable" && row.outcome == TestOutcome::Cached
    }));
    // Changing a tracked directory can invalidate the whole test file.
    write(&root, "data/added.txt", "");
    write(&root, "data/value.txt", "bad");
    compare_failures(
        &opts,
        &[
            "test_config.py::test_callback",
            "test_config.py::test_entries",
            "test_config.py::test_flag",
            "test_config.py::test_local",
            "test_config.py::test_mode",
            "test_config.py::test_property",
            "test_config.py::test_text",
        ],
        9,
        9,
    )
    .await;
}

#[tokio::test]
async fn memoized_inputs_survive_python_and_native_cache_hits_across_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "setting.txt\n");
    write(&root, "setting.txt", "good");
    write(
        &root,
        "settings.py",
        r#"import os
from functools import lru_cache

@lru_cache
def cached(key):
    return os.getenv(key)

def pick(items, callback):
    return sorted(items, key=callback)

cache = {}
def setting(key):
    if key not in cache:
        cache[key] = os.getenv(key)
    return cache[key]

def text(path):
    if path not in cache:
        with open(path) as stream:
            cache[path] = stream.read()
    return cache[path]

def make_reader(key):
    values = []
    def read():
        if not values:
            values.append(os.getenv(key))
        return values[0]
    return read
read = make_reader("DEMO_CLOSURE")

def generate(key):
    retained = os.getenv(key)
    while True:
        yield retained
values = generate("DEMO_GENERATOR")
"#,
    );
    write(
        tmp.path(),
        "packages/vendor.py",
        r#"import os
from functools import lru_cache, partial

@lru_cache
def setting(key):
    return os.getenv(key)
bound = partial(setting, "DEMO_BOUND")

@lru_cache
def reverse(key):
    return os.getenv(key)
bound_sort = partial(sorted, key=reverse)
options = dict(key=reverse)

cache = {}
def lookup(key):
    if key not in cache:
        cache[key] = os.getenv(key)
    return cache[key]

class Config:
    @lru_cache
    def value(self, key):
        return os.getenv(key)
config = Config()
"#,
    );
    write(
        &root,
        "test_a.py",
        r#"import settings, vendor
def test_prime():
    # First input in the worker, before any direct cache wrapper is seen.
    settings.pick(["DEMO_FORWARD"], settings.cached)
    vendor.bound_sort(["DEMO_PARTIAL_SORT"])
    min(["DEMO_OPTIONS"], **vendor.options)
    settings.setting("DEMO_" + "DICT")
    settings.text("setting" + ".txt")
    settings.read()
    next(settings.values)
    vendor.setting("DEMO_BOUND")
    vendor.config.value("DEMO_METHOD")
    sorted(["DEMO_REVERSE"], key=vendor.reverse)
    for key in ("DEMO_REFERENCE", "DEMO_ORDER"):
        vendor.setting(key)
    for key in ("DEMO_REFERENCE", "DEMO_LOOKUP"):
        vendor.lookup(key)
"#,
    );
    write(
        &root,
        "test_b.py",
        r#"import settings, vendor
from operator import methodcaller

def test_dict(): assert settings.setting("DEMO_" + "DICT") == "good"
def test_text(): assert settings.text("setting" + ".txt") == "good"
def test_closure(): assert settings.read() == "good"
def test_generator(): assert next(settings.values) == "good"
def test_bound(): assert vendor.bound() == "good"
def test_forward(): assert settings.cached("DEMO_FORWARD") == "good"
def test_partial_sort(): assert vendor.reverse("DEMO_PARTIAL_SORT") == "good"
def test_options(): assert vendor.reverse("DEMO_OPTIONS") == "good"
def test_method(): assert methodcaller("value", "DEMO_METHOD")(vendor.config) == "good"
def test_reverse(): assert vendor.reverse("DEMO_REVERSE") == "good"
def test_sorted():
    assert sorted(["DEMO_REFERENCE", "DEMO_ORDER"], key=vendor.setting)[0] == "DEMO_ORDER"
def test_lookup():
    assert sorted(["DEMO_REFERENCE", "DEMO_LOOKUP"], key=vendor.lookup)[0] == "DEMO_LOOKUP"
"#,
    );
    write(&root, "test_c.py", "def test_stable(): pass\n");
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    opts.run
        .env_overrides
        .insert("DEMO_REFERENCE".into(), "middle".into());
    let cases = [
        ("DEMO_BOUND", "test_b.py::test_bound"),
        ("DEMO_CLOSURE", "test_b.py::test_closure"),
        ("DEMO_DICT", "test_b.py::test_dict"),
        ("DEMO_FORWARD", "test_b.py::test_forward"),
        ("DEMO_GENERATOR", "test_b.py::test_generator"),
        ("DEMO_LOOKUP", "test_b.py::test_lookup"),
        ("DEMO_METHOD", "test_b.py::test_method"),
        ("DEMO_OPTIONS", "test_b.py::test_options"),
        ("DEMO_PARTIAL_SORT", "test_b.py::test_partial_sort"),
        ("DEMO_REVERSE", "test_b.py::test_reverse"),
        ("DEMO_ORDER", "test_b.py::test_sorted"),
    ];
    for (key, _) in cases {
        opts.run.env_overrides.insert(key.into(), "good".into());
    }
    opts.trace_out = Some(tmp.path().join("baseline.json"));
    seed_and_check_reuse(&opts, 14, 12).await;
    let index = DynamicTraceIndex::load_json(&opts.trace_out.take().unwrap()).unwrap();
    let traces = &index.by_base_nodeid;
    for (key, test) in cases {
        assert!(traces[test].env_vars_read.contains(key), "{test}");
        assert!(!traces["test_c.py::test_stable"].env_vars_read.contains(key));
        opts.run.env_overrides.insert(key.into(), "wrong".into());
    }
    assert!(
        traces["test_b.py::test_text"]
            .read_assets
            .contains("setting.txt")
    );
    write(&root, "setting.txt", "wrong");
    let mut expected = cases.map(|(_, test)| test).to_vec();
    expected.push("test_b.py::test_text");
    let mut targeted = opts.clone();
    targeted.cache = true;
    targeted.run.targets.push("test_b.py".into());
    let out = execute_unified_run(&targeted).await.unwrap();
    assert_eq!(
        out.report.failed,
        expected.len(),
        "{:?}",
        out.report.results
    );
    compare_failures(&opts, &expected, 14, 13).await;
}

#[tokio::test]
async fn stdlib_callbacks_retain_inputs_on_native_and_python_cache_hits() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        &root,
        "settings.py",
        r#"import os
from functools import lru_cache

@lru_cache
def rank(name):
    return os.getenv(name)

token = object()
@lru_cache
def serialize(obj):
    return os.getenv("DEMO_DEFAULT")

values = {}
def encode(obj):
    key = "DEMO_JSON"
    if key not in values:
        values[key] = os.getenv(key)
    return values[key]
"#,
    );
    write(
        &root,
        "test_a.py",
        r#"import heapq, itertools, json
from settings import encode, rank, serialize, token

def test_prime():
    # Prime a plain dictionary and a native wrapper through stdlib frames.
    assert json.dumps([object()], default=encode)
    assert serialize(token)
    assert heapq.nsmallest(1, ["DEMO_REVERSE"], key=rank)
    groups = itertools.groupby(["DEMO_DELAY"], key=rank)
    assert next(groups)
    for key in ("DEMO_GROUP", "DEMO_BISECT", "DEMO_HEAP", "DEMO_REFERENCE"):
        assert rank(key)
"#,
    );
    write(
        &root,
        "test_b.py",
        r#"import bisect, heapq, itertools, json
from settings import encode, rank, serialize, token

def test_bisect():
    assert bisect.bisect_left(["DEMO_BISECT"], "m", key=rank) == 1
def test_default():
    assert json.dumps(token, default=serialize) == '"a"'
def test_delay():
    assert rank("DEMO_DELAY") == "a"
def test_group():
    assert [key for key, _ in itertools.groupby(["DEMO_GROUP"], key=rank)] == ["a"]
def test_heap():
    assert heapq.nlargest(1, ["DEMO_HEAP", "DEMO_REFERENCE"], key=rank) == ["DEMO_REFERENCE"]
def test_json():
    assert encode(None) == "a"
def test_reverse():
    assert rank("DEMO_REVERSE") == "a"
"#,
    );
    write(
        &root,
        "test_c.py",
        "import json\ndef test_stable(): assert json.dumps([1]) == '[1]'\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    let cases = [
        ("DEMO_BISECT", "test_b.py::test_bisect"),
        ("DEMO_DEFAULT", "test_b.py::test_default"),
        ("DEMO_DELAY", "test_b.py::test_delay"),
        ("DEMO_GROUP", "test_b.py::test_group"),
        ("DEMO_HEAP", "test_b.py::test_heap"),
        ("DEMO_JSON", "test_b.py::test_json"),
        ("DEMO_REVERSE", "test_b.py::test_reverse"),
    ];
    opts.run
        .env_overrides
        .insert("DEMO_REFERENCE".into(), "m".into());
    for (key, _) in cases {
        opts.run.env_overrides.insert(key.into(), "a".into());
    }
    opts.trace_out = Some(tmp.path().join("baseline.json"));
    seed_and_check_reuse(&opts, 9, 9).await;
    let index = DynamicTraceIndex::load_json(&opts.trace_out.take().unwrap()).unwrap();
    let traces = &index.by_base_nodeid;
    for (key, test) in cases {
        assert!(traces[test].env_vars_read.contains(key), "{test}");
        assert!(!traces["test_c.py::test_stable"].env_vars_read.contains(key));
        opts.run.env_overrides.insert(key.into(), "z".into());
    }
    let mut targeted = opts.clone();
    targeted.cache = true;
    targeted.run.targets.push("test_b.py".into());
    let changed = execute_unified_run(&targeted).await.unwrap();
    assert_eq!(
        changed.report.failed,
        cases.len(),
        "{:?}",
        changed.report.results
    );
    compare_failures(&opts, &cases.map(|(_, test)| test), 9, 8).await;
}

#[tokio::test]
async fn cached_descriptors_keep_inputs_when_later_reads_have_no_call_event() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        tmp.path(),
        "packages/vendor_settings.py",
        r#"import os
from functools import cached_property, lru_cache

class Settings:
    @cached_property
    def mode(self): return os.getenv("DEMO_SETTING")

    @property
    @lru_cache
    def region(self): return os.getenv("DEMO_REGION")

    @lru_cache
    def get_zone(self): return os.getenv("DEMO_ZONE")
    zone = property(get_zone)

settings = Settings()
"#,
    );
    write(
        &root,
        "test_config.py",
        r#"import os
from functools import cached_property
from vendor_settings import settings

class Local:
    @cached_property
    def mode(self): return os.getenv("DEMO_LOCAL")
local = Local()

def test_prime():
    os.path.basename(settings.mode)
    os.path.basename(settings.region)
    os.path.basename(settings.zone)
    os.path.basename(local.mode)
def test_local(): assert os.path.basename(local.mode) == "good"
def test_mode(): assert os.path.basename(settings.mode) == "good"
def test_region(): assert os.path.basename(settings.region) == "good"
def test_zone(): assert os.path.basename(settings.zone) == "good"
"#,
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    let cases = [
        ("DEMO_LOCAL", "test_config.py::test_local"),
        ("DEMO_SETTING", "test_config.py::test_mode"),
        ("DEMO_REGION", "test_config.py::test_region"),
        ("DEMO_ZONE", "test_config.py::test_zone"),
    ];
    for (key, _) in cases {
        opts.run.env_overrides.insert(key.into(), "good".into());
    }
    opts.trace_out = Some(tmp.path().join("baseline.json"));
    seed_and_check_reuse(&opts, 5, 5).await;
    // Check each input independently so that a shared fallback on one
    // descriptor cannot mask a missing dependency on another.
    let index = DynamicTraceIndex::load_json(&opts.trace_out.take().unwrap()).unwrap();
    for (key, case) in cases {
        assert!(
            index.by_base_nodeid[case].env_vars_read.contains(key),
            "{case}"
        );
        opts.run.env_overrides.insert(key.into(), "bad".into());
    }
    compare_failures(&opts, &cases.map(|(_, case)| case), 5, 5).await;
}

#[tokio::test]
async fn external_and_git_metadata_reads_are_not_hidden_by_a_clean_diff() {
    for input in ["../external.txt", ".git/probe.txt"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        write(
            &root,
            "test_data.py",
            &format!(
                "from pathlib import Path\ndef test_data(): assert Path('{input}').read_text() == 'good'\n"
            ),
        );
        write(&root, "test_other.py", "def test_ok(): pass\n");
        commit_baseline(&root);
        write(&root, input, "good");
        let opts = options(tmp.path(), &root);
        seed_and_check_reuse(&opts, 2, 1).await;
        write(&root, input, "bad");
        compare_failures(&opts, &["test_data.py::test_data"], 2, 1).await;
    }
}

#[test]
fn text_doctests_are_visible_in_plans_and_never_reused_as_static_cases() {
    for (config, file) in [
        ("[pytest]\n", "test_doc.txt"),
        ("[pytest]\naddopts = --doctest-glob=*.rst\n", "guide.rst"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        write(root, "pytest.ini", config);
        write(root, file, ">>> 1 + 1\n3\n");
        write(root, "test_other.py", "def test_ok(): pass\n");
        let tree = InMemoryTree::load_from_fs(root).unwrap();
        let plan = plan_python_tests(
            None,
            &tree,
            None,
            &PlanOptions {
                explicit_changed: Some(vec![ChangedFileSpec::all(file)]),
                ..PlanOptions::default()
            },
        );
        assert_eq!(plan.selected_files, [file]);
        assert_eq!(plan.selected_nodeids, [format!("{file}::{file}")]);
        assert_eq!(plan.impact.tainted_test_nodes, 1);
        assert!(plan.impact.selected_nodeids_by_file.is_empty());
        assert!(
            plan.cache_keys
                .iter()
                .any(|k| k.file_path == file && k.safety.is_tainted())
        );
        let clean = plan_python_tests(
            None,
            &tree,
            None,
            &PlanOptions {
                explicit_changed: Some(vec![]),
                ..PlanOptions::default()
            },
        );
        assert!(clean.selected_files.is_empty());
    }
}

#[tokio::test]
async fn changed_helper_selects_doctest_with_or_without_a_trace() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, "helper.py", "def value(): return 1\n");
    write(
        &root,
        "test_doc.txt",
        ">>> from helper import value\n>>> value()\n1\n",
    );
    write(
        &root,
        "test_positive.py",
        "from helper import value\ndef test_positive(): assert value() > 0\n",
    );
    write(&root, "test_unrelated.py", "def test_ok(): pass\n");
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.cache = true;
    opts.trace_out = Some(tmp.path().join("baseline.json"));
    seed_and_check_reuse(&opts, 3, 2).await;
    write(&root, "helper.py", "def value(): return 200\n");
    let trace = opts.trace_out.take();
    let tree = InMemoryTree::load_from_fs(&root).unwrap();
    let plan = plan_python_tests(
        None,
        &tree,
        None,
        &PlanOptions {
            explicit_changed: Some(vec![ChangedFileSpec::all("helper.py")]),
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan.selected_files, ["test_doc.txt", "test_positive.py"]);
    compare_failures(&opts, &["test_doc.txt::test_doc.txt"], 3, 2).await;
    opts.tia = true;
    for cached in [false, true] {
        opts.cache = cached;
        opts.trace_in = if cached { trace.clone() } else { None };
        opts.run.cache_dir = Some(tmp.path().join(if cached { "cache" } else { "cold" }));
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!((out.report.exit_code, out.report.failed), (1, 1), "{out:?}");
        assert_eq!(out.report.tests_selected, 2, "{out:?}");
        assert!(
            out.report
                .results
                .iter()
                .any(|r| r.nodeid == "test_doc.txt::test_doc.txt")
        );
    }
}

#[tokio::test]
async fn cold_impact_checks_unversioned_readers_before_the_first_trace() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", ".env\n");
    write(&root, ".env", "wrong");
    write(tmp.path(), "external.txt", "wrong");
    write(
        &root,
        "test_dot.py",
        "from pathlib import Path\ndef test_dot(): assert Path('.env').read_text() == 'ok'\n",
    );
    write(
        &root,
        "test_external.py",
        "from pathlib import Path\ndef test_outside(): assert Path('../external.txt').read_text() == 'ok'\n",
    );
    write(
        &root,
        "reader.py",
        "import os\ndef setting(): return os.getenv('DEMO_SETTING')\n",
    );
    write(
        &root,
        "test_env.py",
        "from reader import setting\ndef test_setting(): assert setting() == 'ok'\n",
    );
    write(&root, "test_other.py", "def test_ok(): pass\n");
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run
        .env_overrides
        .insert("DEMO_SETTING".into(), "wrong".into());
    opts.tia = true;
    let out = execute_unified_run(&opts).await.unwrap();
    assert_eq!(
        (
            out.report.exit_code,
            out.report.tests_selected,
            out.report.failed
        ),
        (1, 3, 3),
        "{:?}",
        out.report.results
    );
}

#[tokio::test]
async fn outside_search_root_and_django_settings_need_a_current_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let lib = tmp.path().join("external");
    write(&lib, "demo.py", "VALUE = 1\n");
    write(
        &root,
        "test_demo.py",
        "from demo import VALUE\ndef test_value(): assert VALUE == 1\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run
        .env_overrides
        .insert("PYTHONPATH".into(), lib.to_string_lossy().into_owned());
    opts.tia = true;
    assert_eq!(execute_unified_run(&opts).await.unwrap().report.passed, 1);
    opts.cache = true;
    assert_eq!(execute_unified_run(&opts).await.unwrap().report.passed, 1);
    assert_eq!(
        execute_unified_run(&opts)
            .await
            .unwrap()
            .report
            .tests_selected,
        0
    );
    opts.run
        .env_overrides
        .insert("DJANGO_SETTINGS_MODULE".into(), "demo".into());
    assert_eq!(execute_unified_run(&opts).await.unwrap().report.passed, 1);
    write(&lib, "demo.py", "VALUE = 22\n");
    for cache in [false, true] {
        opts.cache = cache;
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!(out.report.failed, 1, "{:?}", out.report.results);
    }
}

#[tokio::test]
async fn package_markdown_is_runtime_data_in_a_cold_plan() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, "src/demo/__init__.py", "");
    write(&root, "src/demo/prompt.md", "good");
    write(
        &root,
        "test_demo.py",
        "from pathlib import Path\ndef test_prompt(): assert Path('src', 'demo', 'prompt' + '.md').read_text() == 'good'\n",
    );
    commit_baseline(&root);
    write(&root, "src/demo/prompt.md", "bad");
    let tree = InMemoryTree::load_from_fs(&root).unwrap();
    let plan = plan_python_tests(
        None,
        &tree,
        None,
        &PlanOptions {
            explicit_changed: Some(vec![ChangedFileSpec::all("src/demo/prompt.md")]),
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan.selected_files, ["test_demo.py"]);
    let mut opts = options(tmp.path(), &root);
    opts.tia = true;
    assert_eq!(execute_unified_run(&opts).await.unwrap().report.failed, 1);
}

#[tokio::test]
async fn clean_diff_rechecks_traced_environment_and_ignored_assets_only() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", ".env\n");
    write(&root, ".env", "good");
    write(
        &root,
        "test_env.py",
        "import os\ndef test_env(): assert os.getenv('DEMO_SETTING') == 'good'\n",
    );
    write(
        &root,
        "test_asset.py",
        "from pathlib import Path\ndef test_asset(): assert Path('.env').read_text() == 'good'\n",
    );
    write(&root, "test_other.py", "def test_ok(): pass\n");
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run
        .env_overrides
        .insert("DEMO_SETTING".into(), "good".into());
    opts.cache = true;
    opts.trace_out = Some(tmp.path().join("baseline.json"));
    seed_and_check_reuse(&opts, 3, 2).await;
    let trace = opts.trace_out.take().unwrap();
    let dynamic = DynamicTraceIndex::load_json(&trace).unwrap();
    let tree = InMemoryTree::load_from_fs(&root).unwrap();
    let plan = plan_python_tests(
        None,
        &tree,
        Some(&dynamic),
        &PlanOptions {
            explicit_changed: Some(Vec::new()),
            ..PlanOptions::default()
        },
    );
    assert_eq!(plan.selected_files, ["test_asset.py", "test_env.py"]);
    write(&root, ".env", "changed");
    compare_failures(&opts, &["test_asset.py::test_asset"], 3, 2).await;
    write(&root, ".env", "good");
    opts.tia = true;
    opts.run
        .env_overrides
        .insert("DEMO_SETTING".into(), "changed".into());
    compare_failures(&opts, &["test_env.py::test_env"], 3, 2).await;
    write(&root, ".env", "changed");
    for cached in [false, true] {
        opts.cache = cached;
        opts.trace_in = cached.then(|| trace.clone());
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!((out.report.exit_code, out.report.failed), (1, 2), "{out:?}");
        assert_eq!(out.report.tests_selected, 2, "{out:?}");
        assert_eq!(out.report.tests_cached, 0);
    }
}

#[tokio::test]
async fn ignored_existence_checks_and_listings_cannot_replay_absence() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "flag.txt\nlisted/extra\n");
    write(&root, "listed/keep", "tracked");
    write(
        &root,
        "probe.py",
        "from pathlib import Path\ndef enabled(): return Path('flag.txt').exists()\n",
    );
    write(
        &root,
        "test_flag.py",
        "from probe import enabled\ndef test_flag(): assert not enabled()\n",
    );
    write(
        &root,
        "test_path.py",
        "import os\ndef test_flag(): assert not os.path.exists('flag.txt')\n",
    );
    write(
        &root,
        "test_listing.py",
        "import os\ndef test_listing(): assert os.listdir('listed') == ['keep']\n",
    );
    write(
        &root,
        "test_indexed.py",
        "from pathlib import Path\ndef test_file(): assert Path('listed/keep').is_file()\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.cache = true;
    seed_and_check_reuse(&opts, 4, 2).await;
    write(&root, "flag.txt", "ignored");
    compare_failures(
        &opts,
        &["test_flag.py::test_flag", "test_path.py::test_flag"],
        4,
        3,
    )
    .await;
    fs::remove_file(root.join("flag.txt")).unwrap();
    write(&root, "listed/extra", "ignored");
    compare_failures(&opts, &["test_listing.py::test_listing"], 4, 3).await;
    write(&root, "flag.txt", "ignored");
    for tia in [true, false] {
        opts.tia = tia;
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!((out.report.exit_code, out.report.failed), (1, 3), "{out:?}");
        assert_eq!(
            out.report.tests_selected,
            if tia { 3 } else { 4 },
            "{out:?}"
        );
    }
}

#[tokio::test]
async fn ignored_metadata_probes_in_tests_and_helpers_survive_a_clean_diff() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", ".env\n*.flag\n");
    write(&root, ".env", "ok");
    write(&root, "tracked.txt", "ok");
    write(&root, "old.flag", "");
    write(
        &root,
        "helpers.py",
        r#"from pathlib import Path
def enabled(name): return Path(name + ".flag").exists()
def size(name): return Path(name).stat().st_size
def unrelated(): return True
"#,
    );
    write(
        &root,
        "test_missing.py",
        r#"from pathlib import Path
def test_missing():
    name = "new.flag"
    assert not Path(name).exists()
"#,
    );
    write(
        &root,
        "test_size.py",
        "from pathlib import Path\ndef test_size(): assert Path('.env').stat().st_size == 2\n",
    );
    write(
        &root,
        "test_getsize.py",
        "import os\ndef test_size(): assert os.path.getsize('.env') == 2\n",
    );
    write(
        &root,
        "test_helper_exists.py",
        "from helpers import enabled\ndef test_present(): assert enabled('old')\n",
    );
    write(
        &root,
        "test_helper_stat.py",
        "from helpers import size\ndef test_size(): assert size('.env') == 2\n",
    );
    write(
        &root,
        "test_other.py",
        "from helpers import unrelated\ndef test_other(): assert unrelated()\n",
    );
    write(
        &root,
        "test_indexed.py",
        "import os\ndef test_indexed(): assert os.path.getsize('tracked.txt') == 2\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.trace_out = Some(tmp.path().join("seed.json"));
    seed_and_check_reuse(&opts, 7, 2).await;
    write(&root, ".env", "longer");
    write(&root, "new.flag", "");
    fs::remove_file(root.join("old.flag")).unwrap();
    let failures = [
        "test_getsize.py::test_size",
        "test_helper_exists.py::test_present",
        "test_helper_stat.py::test_size",
        "test_missing.py::test_missing",
        "test_size.py::test_size",
    ];
    let trace = opts.trace_out.take().unwrap();
    let tree = InMemoryTree::load_from_fs(&root).unwrap();
    let plan_opts = PlanOptions {
        explicit_changed: Some(Vec::new()),
        ..PlanOptions::default()
    };
    // Without a trace, a dynamic read in the imported helper module can
    // retain its other importers. The seed identifies the actual readers.
    let cold = plan_python_tests(None, &tree, None, &plan_opts);
    for id in failures {
        assert!(cold.selected_nodeids.iter().any(|n| n == id), "{id}");
    }
    let index = DynamicTraceIndex::load_json(&trace).unwrap();
    let seeded = plan_python_tests(None, &tree, Some(&index), &plan_opts);
    assert_eq!(seeded.selected_nodeids, failures);
    compare_failures(&opts, &failures, 7, 5).await;
    opts.tia = true;
    opts.trace_in = Some(trace);
    let report = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(
        (report.exit_code, report.tests_selected, report.failed),
        (1, 5, 5)
    );
}

#[tokio::test]
async fn git_diff_considers_only_importable_sibling_roots() {
    for from_pytest_config in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let root = repo.join("apps/service");
        write(
            &root,
            "test_value.py",
            "from examplelib import VALUE\ndef test_value(): assert VALUE == 1\n",
        );
        write(&repo, "libs/examplelib.py", "VALUE = 1\n");
        write(&repo, "other/tool.py", "ok = True\n");
        let mut opts = options(tmp.path(), &root);
        if from_pytest_config {
            write(&root, "pytest.ini", "[pytest]\npythonpath = ../../libs\n");
        } else {
            opts.run
                .env_overrides
                .insert("PYTHONPATH".into(), "../../libs".into());
        }
        commit_baseline(&repo);
        opts.cache = true;
        seed_and_check_reuse(&opts, 1, 1).await;
        opts.tia = true;
        write(&repo, "other/tool.py", "ok = False\n");
        let clean = execute_unified_run(&opts).await.unwrap();
        assert_eq!(clean.report.tests_selected, 0, "{clean:?}");
        write(&repo, "libs/examplelib.py", "VALUE = 200\n");
        compare_failures(&opts, &["test_value.py::test_value"], 1, 1).await;
        let out = execute_unified_run(&opts).await.unwrap();
        assert_eq!((out.report.exit_code, out.report.failed), (1, 1), "{out:?}");
        assert_eq!(
            out.impact.unwrap().effective_tier,
            ConfidenceTier::FullVerified
        );
        assert!(out.cas_reads_bypassed);
    }
}

#[test]
fn constructor_callbacks_keep_their_inputs_without_tainting_other_call_sites() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    write(tmp.path(), "outside.txt", "value");
    write(tmp.path(), "worker.py", pyrn_runner::EMBEDDED_WORKER_PY);
    write(
        tmp.path(),
        "vendor.py",
        r#"from functools import lru_cache
import os

def load():
    with open(os.path.join(os.path.dirname(__file__), "outside.txt")) as data: return data.read()
class Meta(type):
    @lru_cache
    def __call__(cls): return os.getenv("FACTORY")
class Settings(metaclass=Meta): pass
"#,
    );
    write(
        &root,
        "test_sites.py",
        r#"from functools import lru_cache
import os
from vendor import Settings, load

class Item:
    @lru_cache
    def __index__(self): return int(os.getenv("DEFERRED_INDEX", "3"))
    @lru_cache
    def __str__(self): return os.getenv("LOCAL_STR", "ok")
item = Item()
def deferred(): return range(item)
def prime():
    tmp = range(3)
    return load()
def prime_many():
    tmp = list(range(3)), str(1), dict()
    return load()
def unrelated(): return list(range(3)), str(1), dict()
def constant(): return 1
def construct(): return Settings()
def convert(): return str(item)
"#,
    );
    let output = Command::new(options(tmp.path(), &root).run.python_exe)
        .current_dir(tmp.path())
        .args([
            "-c",
            r#"from pathlib import Path
import sys
import worker

root = Path.cwd() / "repo"
sys.path.insert(0, str(root))
import test_sites
m = worker._trace_support()
tracer = m._WorkerTracer(root, "symbol")
# The scratch directory and the worker's own directory are normally exempt.
# Here both also contain the external package and its data file.
tracer._benign_external_prefixes = ()
def capture(name):
    tracer._calls.reset_pending()
    tracer._recent_code = None
    tracer.active = cap = m._ActiveTestCapture(name, "test_sites.py", [], [], set(), 0)
    getattr(test_sites, name)()
    tracer._merge_collection_capture(cap)
    tracer.active = None
    return cap

tracer.install()
try:
    # No previous external dispatch has armed the builtin-only caller.
    for _ in range(2):
        assert "DEFERRED_INDEX" in capture("deferred").env_vars_read
    for name in ("prime", "prime_many"):
        assert "dynamic:external_file_read" in capture(name).taint_reasons
        clean = capture("unrelated")
        assert "dynamic:external_file_read" not in clean.taint_reasons, clean
        assert "dynamic:external_file_read" not in capture("constant").taint_reasons
    # A cached metaclass or implicit protocol method can return the second
    # value entirely from native code, bypassing another Python entry.
    for name, key in (("construct", "FACTORY"), ("convert", "LOCAL_STR")):
        for _ in range(2):
            assert key in capture(name).env_vars_read
        assert key not in capture("constant").env_vars_read
finally:
    tracer.uninstall()
"#,
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
}

#[tokio::test]
async fn a_thread_rebinding_a_scalar_loop_to_a_cached_helper_cannot_hide_its_input() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        tmp.path(),
        "packages/rankings.py",
        r#"import os, sys, threading
from functools import lru_cache

@lru_cache
def cached(n):
    return os.getenv("DEMO_RANK")

def rank(n):
    return "a"

def loop():
    for n in range(2):
        value = rank(n)
    return value

def synchronized_loop():
    global rank
    original = rank
    ready = threading.Event()
    done = threading.Event()
    def replace():
        global rank
        if ready.wait(5):
            rank = cached
            done.set()

    # Stop after the original helper returns, before the second lookup.
    def first_return(*args):
        ready.set()
        assert done.wait(5)
        thread.join()

    mon = sys.monitoring
    slot = next(i for i in range(6) if mon.get_tool(i) is None)
    mon.use_tool_id(slot, "test-loop")
    mon.register_callback(slot, mon.events.PY_RETURN, first_return)
    mon.set_local_events(slot, original.__code__, mon.events.PY_RETURN)
    thread = threading.Thread(target=replace)
    thread.start()
    try:
        return loop()
    finally:
        thread.join()
        rank = original
        mon.set_local_events(slot, original.__code__, 0)
        mon.register_callback(slot, mon.events.PY_RETURN, None)
        mon.free_tool_id(slot)
"#,
    );
    write(
        &root,
        "test_a.py",
        "import rankings\ndef test_prime(): assert rankings.cached(1)\n",
    );
    write(
        &root,
        "test_b.py",
        "import rankings\ndef test_loop(): assert rankings.synchronized_loop() == 'a'\n",
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    opts.run
        .env_overrides
        .insert("DEMO_RANK".into(), "a".into());
    seed_and_check_reuse(&opts, 2, 2).await;
    opts.run
        .env_overrides
        .insert("DEMO_RANK".into(), "z".into());
    opts.cache = true;
    opts.run.targets.push("test_b.py".into());
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(
        (changed.failed, changed.tests_cached),
        (1, 0),
        "{changed:?}"
    );
}

#[tokio::test]
async fn dependency_metadata_distinguishes_unused_names_and_test_outputs_from_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(tmp.path(), "artifact", "source");
    write(
        tmp.path(),
        "packages/queries.py",
        r#"import os

def unused(value):
    if False:
        os.path.exists("not-used")
    return len((value,)) == 1

class Query:
    path = os.sep
    def exists(self):
        return True

def unrelated(q):
    return len(q.path) == 1 and q.exists() and q.path == os.sep

class Settings:
    value = None
    @property
    def enabled(self):
        if self.value is None:
            self.value = os.getenv("DEMO_FEATURE")
        if self.value == "off":
            raise ValueError()
        return True

settings = Settings()

def exists(path):
    return os.path.exists(path)
"#,
    );
    write(
        &root,
        "test_queries.py",
        r#"from pathlib import Path
import queries

def test_unused(): assert queries.unused(1)
def test_query(): assert queries.unrelated(queries.Query())
def test_prime():
    try: queries.settings.enabled
    except ValueError: pass
def test_property():
    try: queries.settings.enabled
    except ValueError: return
    assert False, "expected disabled feature"
def test_output(tmp_path):
    path = tmp_path / "result"
    path.write_text("ok", encoding="utf8")
    assert queries.exists(path)
def test_input(tmp_path):
    assert not queries.exists(Path("../external"))
def test_staged(tmp_path):
    path = tmp_path / "staged"
    path.hardlink_to("../artifact")
    assert queries.exists(path)
"#,
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").to_string_lossy().into_owned(),
    );
    opts.run
        .env_overrides
        .insert("DEMO_FEATURE".into(), "off".into());
    seed_and_check_reuse(&opts, 7, 5).await;
    opts.run
        .env_overrides
        .insert("DEMO_FEATURE".into(), "on".into());
    write(tmp.path(), "external", "now present");
    fs::remove_file(tmp.path().join("artifact")).unwrap();
    opts.cache = true;
    let report = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!((report.failed, report.tests_cached), (3, 3), "{report:?}");
    assert!(
        report
            .results
            .iter()
            .any(|r| { r.nodeid.ends_with("::test_staged") && r.outcome == TestOutcome::Failed })
    );
}

#[cfg(windows)]
#[tokio::test]
async fn project_native_windows_path_probe_observes_an_ignored_file_appearing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "flag\n");
    write(
        &root,
        "test_native.py",
        "from nt import _path_exists as probe\ndef test_flag(): assert not probe('flag')\n",
    );
    commit_baseline(&root);
    let opts = options(tmp.path(), &root);
    seed_and_check_reuse(&opts, 1, 0).await;
    write(&root, "flag", "new");
    compare_failures(&opts, &["test_native.py::test_flag"], 1, 1).await;
}

#[tokio::test]
async fn native_type_checks_and_hash_keywords_can_dispatch_hidden_metadata_callbacks() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, ".gitignore", "flag\n");
    write(
        tmp.path(),
        "packages/feature.py",
        r#"import os
from hashlib import sha256

class Check(type):
    __instancecheck__ = os.stat
    __subclasscheck__ = os.stat

class Feature(metaclass=Check): pass

class Source(type):
    def __fspath__(cls): return "flag"

class Resource(metaclass=Source): pass

def instance(path):
    try:
        return os.stat("flag") if path is None else isinstance(path, Feature)
    except FileNotFoundError:
        return False

def subclass(cls):
    try:
        return os.stat("flag") if cls is None else issubclass(cls, Feature)
    except FileNotFoundError:
        return False

def digest(option):
    try:
        if option is None:
            return os.stat("flag")
        return sha256(b"", usedforsecurity=option)
    except FileNotFoundError:
        return False
    except TypeError:
        return True  # stat_result is not a bool
"#,
    );
    write(
        &root,
        "test_feature.py",
        r#"import feature
from functools import partial

class Option:
    __bool__ = staticmethod(partial(feature.Check.__instancecheck__, "flag"))

def test_instance(): assert not feature.instance("flag")
def test_subclass(): assert not feature.subclass(feature.Resource)
def test_digest(): assert not feature.digest(Option())
def test_control(): assert True
"#,
    );
    commit_baseline(&root);
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").display().to_string(),
    );
    seed_and_check_reuse(&opts, 4, 1).await;
    write(&root, "flag", "");
    opts.cache = true;
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(
        (changed.exit_code, changed.failed, changed.tests_cached),
        (1, 3, 1),
        "{changed:?}"
    );
    assert!(
        changed
            .results
            .iter()
            .any(|r| { r.nodeid.ends_with("::test_control") && r.outcome == TestOutcome::Cached })
    );
}

#[tokio::test]
async fn importing_a_config_class_keeps_only_executed_reflection_uncached() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(
        &root,
        "config.py",
        r#"class Config(dict):
    def from_mapping(self, values):
        self.update(values)

    def from_pyfile(self, filename):
        with open(filename, "rb") as f:
            exec(compile(f.read(), filename, "exec"), self)
"#,
    );
    write(&root, "conftest.py", "from config import Config\n");
    write(
        &root,
        "test_mapping.py",
        r#"from config import Config

def test_mapping():
    config = Config()
    config.from_mapping({"MODE": "dev"})
    assert config["MODE"] == "dev"
"#,
    );
    write(
        &root,
        "test_file.py",
        r#"from config import Config

def test_file():
    config = Config()
    config.from_pyfile("app.cfg")
    assert config["MODE"] == "dev"
"#,
    );
    write(&root, "test_other.py", "def test_other(): pass\n");
    write(&root, ".gitignore", "app.cfg\n");
    write(&root, "app.cfg", "MODE = 'dev'\n");
    commit_baseline(&root);
    let opts = options(tmp.path(), &root);
    seed_and_check_reuse(&opts, 3, 2).await;
    write(&root, "app.cfg", "MODE = 'prod'\n");
    compare_failures(&opts, &["test_file.py::test_file"], 3, 1).await;
}

#[test]
fn ordinary_loops_avoid_per_call_frame_lookups_without_losing_dynamic_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    write(tmp.path(), "worker.py", pyrn_runner::EMBEDDED_WORKER_PY);
    write(
        tmp.path(),
        "probe.py",
        r#"import os
from pathlib import Path
import sys
import worker

root = Path.cwd() / "repo"
def source(path, name, text, **values):
    values["__name__"] = name
    exec(compile(text, str(path), "exec"), values)
    return values["work"]

loop = """
def plus(i):
    return i + 1

def work(n):
    items = []
    for i in range(n):
        items.append(plus(i) + max(0, len(items)))
    return items[-1]
"""
project = source(root / "app.py", "app", loop)
local_read = source(root / "setting_local.py", "setting_local", """
import os
def load(): return os.getenv("DEMO_LOOP_SETTING")
def work(): return load()
""")
external = source(root.parent / "vendor.py", "vendor", loop)
bridge = source(root / "bridge.py", "bridge", "def work(n): return go(n)", go=external)
dispatch = source(root.parent / "dispatch.py", "dispatch", """
def work(callback):
    return callback("flag")
""")
caller = source(root / "caller.py", "caller", "def work(callback): return go(callback)", go=dispatch)
changing = """
def check(path): return False
def work(n, callback):
    for _ in range(n):
        if callback and callback("flag"): return True
        if check("flag"): return True
    return False
"""
rebind = source(root.parent / "rebind.py", "rebind", changing)
other = source(root.parent / "other.py", "other", changing)
invoke = source(root / "invoke.py", "invoke", "def work(go, cb): return go(1, cb)")
import weakref
class Token: pass
released = source(root.parent / "release.py", "release", """
def work(value):
    for _ in range(1):
        before = ref(value)
        max(1, 2)
        del value
        if before() is not None:
            return False
        after = Token()
        check = ref(after)
        max(1, 2)
        del after
        return check() is None
""", ref=weakref.ref, Token=Token)
class Globals(dict):
    def __missing__(self, name):
        if name == "range": return os.stat
        raise KeyError(name)
custom = Globals(__name__="special")
exec(compile("def work(path): return range(path)", str(root.parent / "special.py"), "exec"), custom)
build = source(root.parent / "models.py", "models", "def work(**data): return data['value']")
read_property = source(root.parent / "box.py", "box", """
class Box:
    value = 7
    @property
    def doubled(self):
        return self.value * 2
box = Box()
def work():
    return box.doubled
""")
digest = source(root.parent / "digests.py", "digests", """
from hashlib import sha256
def digest_series(n):
    data = b"initial"
    for _ in range(n):
        data = sha256(data).digest()
    return data
work = digest_series
""")
hash_series = source(root / "hashes.py", "hashes", "def work(n): return digest(n)", digest=digest)
replacement = source(root / "replacement.py", "replacement", """
import os, hashlib
def work(data):
    os.getenv("DEMO_DIGEST_TARGET")
    return hashlib.sha256(data)
""")
order = source(root.parent / "order.py", "order", "def work(path, **opts): [path].sort(**opts)")
sort_by = source(root / "order.py", "sort_by", "def work(): order('.', key=probe)", order=order, probe=os.stat)

frames = []
def audit(event, args):
    if event == "sys._getframe":
        frames.append(1)
sys.addaudithook(audit)
m = worker._trace_support()
tracer = m._WorkerTracer(root, "symbol")
tracer.install()
assert tracer.tool_id is not None
try:
    tracer.active = m._ActiveTestCapture("case", "case.py", [], [], set(), 0)
    # Count deliveries, including cheap callbacks that never fetch a frame.
    calls = []
    def counted(code, offset, fn, arg):
        calls.append(code)
        return previous(code, offset, fn, arg)
    mon = sys.monitoring
    previous = mon.register_callback(tracer.tool_id, mon.events.CALL, counted)
    try:
        for run in (project, bridge):
            run(4)
            local_read()
            assert "DEMO_LOOP_SETTING" in tracer.active.env_vars_read
            frames.clear()
            calls.clear()
            assert run(256) == 511
            assert len(frames) < 32, (run.__module__, len(frames))
            assert len(calls) < 8, (run.__module__, len(calls))
    finally:
        mon.register_callback(tracer.tool_id, mon.events.CALL, previous)
    assert "app.py::plus" in tracer.active.executed_symbols
    assert build(value=1) == 1
    frames.clear()
    for i in range(256):
        assert build(value=i) == i
    assert len(frames) < 32, len(frames)
    assert read_property() == 14
    frames.clear()
    for i in range(256):
        assert read_property() == 14
    assert len(frames) < 32, len(frames)
    sha256 = digest.__globals__["sha256"]
    if sha256.__module__ == "_hashlib":
        hash_series(4)
        frames.clear()
        assert len(hash_series(256)) == 32
        assert len(frames) < 32, len(frames)
    digest.__globals__["sha256"] = replacement
    hash_series(1)
    assert "DEMO_DIGEST_TARGET" in tracer.active.env_vars_read
    assert released(Token())
    for helper in (rebind, other):
        assert not invoke(helper, None)
        assert not mon.get_local_events(tracer.tool_id, helper.__code__) & mon.events.CALL
    env = source(root.parent / "config.py", "config", "import os; work = lambda: os.getenv('DEMO_SETTING')")
    setting = source(root / "setting.py", "setting", "def work(): return env()", env=env)
    os.environ["DEMO_SETTING"] = "stable"
    data = os.environ._data
    m._BOOT_ENV = os.environ, getattr(os, "environb", None), data, data.copy()
    assert setting() == "stable"
    assert not tracer._calls.requires_restart
    os.environ["DEMO_SETTING"] = "temporary"
    assert setting() == "temporary"
    os.environ["DEMO_SETTING"] = "stable"
    assert tracer._calls.requires_restart

    assert caller(bool)
    assert "dynamic:external_file_read" not in tracer.active.taint_reasons
    assert not caller(os.path.exists)
    assert "dynamic:external_file_read" in tracer.active.taint_reasons
    rebind.__globals__["check"] = os.path.exists
    custom["work"](".")
    assert mon.get_local_events(tracer.tool_id, custom["work"].__code__) & mon.events.CALL
    tracer.active.taint_reasons.clear()
    sort_by()
    assert "dynamic:external_file_read" in tracer.active.taint_reasons
    for helper, callback in ((rebind, None), (other, os.path.exists)):
        tracer.active.taint_reasons.clear()
        assert not invoke(helper, callback)
        assert mon.get_local_events(tracer.tool_id, helper.__code__) & mon.events.CALL
        assert "dynamic:external_file_read" in tracer.active.taint_reasons

    # One native dispatch may replay many cached inputs. Walk its stack
    # once, while retaining all values independently in each new test.
    from functools import lru_cache
    cached = source(root.parent / "wrap.py", "wrap", """
@lru_cache(None)
def work(key): return os.getenv(key)
""", os=os, lru_cache=lru_cache)
    prime = source(root / "keys.py", "keys", "def work(keys): return [cached(k) for k in keys]", cached=cached)
    keys = ["DEMO_REPLAY_%d" % i for i in range(24)]
    prime(keys)
    pairs = {("env_vars_read", key) for key in keys}
    assert pairs <= tracer._calls.wrapper_inputs, tracer._calls.wrapper_inputs
    # Forwarding the key through **options means the tracer cannot see
    # which retained wrapper is invoked, even on a hit.
    pick = source(root.parent / "choose.py", "choose", """
def work(key, options): return min([key], **options)
""")
    choose = source(root / "picker.py", "picker", """
def work(key): return pick(key, {"key": cached})
""", pick=pick, cached=cached)
    for i in range(2):
        tracer.active = m._ActiveTestCapture("hit", "picker.py", [], [], set(), 0)
        frames.clear()
        assert choose(keys[i]) == keys[i]
        assert set(keys) <= tracer.active.env_vars_read
        assert len(frames) < len(keys), len(frames)
finally:
    tracer.uninstall()
"#,
    );
    let probe = Command::new(options(tmp.path(), &root).run.python_exe)
        .current_dir(tmp.path())
        .env_remove("PYTHONPATH")
        .args(["-B", "probe.py"])
        .output()
        .unwrap();
    assert!(probe.status.success(), "{probe:?}");
}

fn trace_with_installed_plugins(tmp: &Path, opts: &UnifiedRunOptions) -> DynamicTraceIndex {
    write(
        tmp,
        "packages/pytest_pyrn_trace.py",
        pyrn_runner::EMBEDDED_TRACE_PLUGIN_PY,
    );
    let trace = tmp.join("standalone.json");
    let plugin = Command::new(&opts.run.python_exe)
        .current_dir(&opts.run.project_root)
        .envs(&opts.run.env_overrides)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--rootdir=.",
            "--pyrn-trace-out",
        ])
        .arg(&trace)
        .args(&opts.run.extra_pytest_args)
        .output()
        .unwrap();
    assert!(plugin.status.success(), "{plugin:?}");
    DynamicTraceIndex::load_json(&trace).unwrap()
}

#[tokio::test]
async fn installed_plugin_configuration_inputs_reach_all_tests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, "pytest.ini", "[pytest]\n");
    write(tmp.path(), "settings.txt", "good");
    write(
        tmp.path(),
        "packages/demo_settings-1.dist-info/METADATA",
        "Metadata-Version: 2.1\nName: demo-settings\nVersion: 1\n",
    );
    write(
        tmp.path(),
        "packages/demo_settings-1.dist-info/entry_points.txt",
        "[pytest11]\ndemo_settings_plugin = demo_settings\n",
    );
    write(
        tmp.path(),
        "packages/demo_settings.py",
        r#"import os
from pathlib import Path

default = os.getenv("DEMO_DEFAULT")

def pytest_configure(config):
    config.mode = os.getenv("DEMO_MODE")
    config.value = default
    if os.getenv("DEMO_FILE") == "1":
        config.value = (Path(__file__).parent.parent / "settings.txt").read_text()
"#,
    );
    write(
        &root,
        "test_config.py",
        "def test_mode(pytestconfig): assert pytestconfig.mode == 'good'\n\
         def test_value(pytestconfig): assert pytestconfig.value == 'good'\n",
    );
    let mut opts = options(tmp.path(), &root);
    opts.run.extra_pytest_args = vec!["-p".into(), "demo_settings_plugin".into()];
    opts.run.env_overrides.extend([
        (
            "PYTHONPATH".into(),
            tmp.path().join("packages").display().to_string(),
        ),
        ("DEMO_DEFAULT".into(), "good".into()),
        ("DEMO_MODE".into(), "good".into()),
        ("DEMO_FILE".into(), "0".into()),
    ]);
    let worker = tmp.path().join("worker.json");
    opts.trace_out = Some(worker.clone());
    seed_and_check_reuse(&opts, 2, 2).await;
    let index = DynamicTraceIndex::load_json(&worker).unwrap();
    assert_eq!(index.by_base_nodeid.len(), 2);
    for trace in index.by_base_nodeid.values() {
        assert!(trace.env_vars_read.contains("DEMO_DEFAULT"));
        assert!(trace.env_vars_read.contains("DEMO_MODE"));
    }

    opts.cache = true;
    opts.trace_out = None;
    opts.run
        .env_overrides
        .insert("DEMO_MODE".into(), "bad".into());
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(changed.failed, 1, "{:?}", changed.results);
    assert_eq!(changed.tests_cached, 0);

    opts.run
        .env_overrides
        .insert("DEMO_MODE".into(), "good".into());
    opts.run
        .env_overrides
        .insert("DEMO_FILE".into(), "1".into());
    let standalone = trace_with_installed_plugins(tmp.path(), &opts);
    assert_eq!(standalone.by_base_nodeid.len(), 2);
    for trace in standalone.by_base_nodeid.values() {
        assert!(trace.env_vars_read.contains("DEMO_MODE"));
        assert!(trace.taint_reasons.contains("dynamic:external_file_read"));
        assert!(
            !trace
                .taint_reasons
                .contains("dynamic:opaque_native_import_callback")
        );
    }
    seed_and_check_reuse(&opts, 2, 0).await;
    write(tmp.path(), "settings.txt", "bad");
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(changed.failed, 1, "{:?}", changed.results);
    assert_eq!(changed.tests_cached, 0);
}

#[tokio::test]
async fn opaque_native_import_callbacks_are_distinct_from_observed_file_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, "pytest.ini", "[pytest]\n");
    write(&root, ".gitignore", "flag\n");
    write(&root, "conftest.py", "import codec_helper\n");
    write(
        &root,
        "test_codec.py",
        "import codec_helper\ndef test_codec(): assert codec_helper.ok\n",
    );
    // These imports and the first dumps call mirror a template engine's
    // bytecode header. CALL exposes only the first argument to the tracer.
    let header = "import os, pickle, stat\nmagic = pickle.dumps(42, 2)\n";
    write(
        tmp.path(),
        "packages/codec_helper.py",
        &format!("{header}ok = bool(magic)\n"),
    );
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.insert(
        "PYTHONPATH".into(),
        tmp.path().join("packages").display().to_string(),
    );
    let standalone = trace_with_installed_plugins(tmp.path(), &opts);
    let worker = tmp.path().join("worker.json");
    opts.trace_out = Some(worker.clone());
    seed_and_check_reuse(&opts, 1, 0).await;
    for index in [standalone, DynamicTraceIndex::load_json(&worker).unwrap()] {
        let reasons = &index.by_base_nodeid["test_codec.py::test_codec"].taint_reasons;
        assert!(
            reasons.contains("dynamic:external_file_read"),
            "{reasons:?}"
        );
        assert!(
            reasons.contains("dynamic:opaque_native_import_callback"),
            "{reasons:?}"
        );
    }

    // Identical first argument, but a native special method observes a file
    // without a Python function entry at the point of the hidden callback.
    write(
        tmp.path(),
        "packages/codec_helper.py",
        r#"import os, pickle, stat
from functools import partial
class Option:
    __bool__ = staticmethod(partial(os.stat, "flag"))
try:
    pickle.dumps(42, 2, fix_imports=Option())
except FileNotFoundError:
    ok = True
except TypeError:
    ok = False  # stat_result is not a bool
"#,
    );
    opts.trace_out = None;
    seed_and_check_reuse(&opts, 1, 0).await;
    write(&root, "flag", "");
    opts.cache = true;
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(
        (changed.failed, changed.tests_cached),
        (1, 0),
        "{changed:?}"
    );
}

#[tokio::test]
async fn installed_plugin_import_listings_reach_workers_and_standalone() {
    for external in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        let registry = if external { tmp.path() } else { root.as_path() };
        write(registry, "settings/keep", "");
        write(&root, ".gitignore", "settings/extra\n");
        write(&root, "pytest.ini", "[pytest]\n");
        write(
            &root,
            "conftest.py",
            "pytest_plugins = ('demo_registry',)\n",
        );
        write(
            tmp.path(),
            "packages/demo_registry/__init__.py",
            "from .store import entries\n\ndef pytest_configure(config): config.entries = entries\n",
        );
        write(
            tmp.path(),
            "packages/demo_registry/store.py",
            r#"import os
from pathlib import Path

directory = Path(__file__).parents[2] / "settings" if os.getenv("EXTERNAL") == "1" else "settings"
entries = sorted(os.listdir(directory))
"#,
        );
        write(
            &root,
            "test_registry.py",
            "def test_entries(pytestconfig): assert pytestconfig.entries == ['keep']\n",
        );
        let mut opts = options(tmp.path(), &root);
        opts.run.env_overrides.extend([
            (
                "PYTHONPATH".into(),
                tmp.path().join("packages").display().to_string(),
            ),
            ("EXTERNAL".into(), u8::from(external).to_string()),
        ]);
        // Standalone capture starts before conftests. The embedded worker
        // also sees earlier imports requested directly with -p.
        let standalone = trace_with_installed_plugins(tmp.path(), &opts);
        opts.run.extra_pytest_args = vec!["-p".into(), "demo_registry".into()];
        let worker = tmp.path().join("worker.json");
        opts.trace_out = Some(worker.clone());
        opts.cache = true;
        // The first execution discovers the listing. Only the next one can
        // compare a pre-run inventory to its post-run counterpart.
        seed_and_check_reuse(&opts, 1, 0).await;
        for index in [standalone, DynamicTraceIndex::load_json(&worker).unwrap()] {
            let trace = &index.by_base_nodeid["test_registry.py::test_entries"];
            if external {
                assert!(
                    trace.taint_reasons.contains("dynamic:external_file_read"),
                    "{trace:?}"
                );
            } else {
                assert!(trace.listed_dirs.contains("settings"), "{trace:?}");
                assert!(!trace.taint_reasons.contains("dynamic:external_file_read"));
            }
        }
        opts.trace_out = None;
        let warm = execute_unified_run(&opts).await.unwrap().report;
        assert_eq!(warm.tests_cached, usize::from(!external), "{warm:?}");
        write(registry, "settings/extra", "");
        let changed = execute_unified_run(&opts).await.unwrap().report;
        assert_eq!(
            (changed.failed, changed.tests_cached),
            (1, 0),
            "{changed:?}"
        );
    }
}

#[tokio::test]
async fn terminal_progress_ignores_only_pytest_dimension_reads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    write(&root, "pytest.ini", "[pytest]\n");
    // Switching files causes stock pytest to compute the progress padding.
    for name in ["a", "b", "c"] {
        write(&root, &format!("test_{name}.py"), "def test_pass(): pass\n");
    }
    write(
        &root,
        "test_size.py",
        "import os, shutil\n\
         def test_columns(): assert shutil.get_terminal_size().columns == 110\n\
         def test_lines(): assert os.getenv('LINES') == '30'\n",
    );
    let mut opts = options(tmp.path(), &root);
    opts.run.env_overrides.extend([
        (
            "PYTHONPATH".into(),
            tmp.path().join("packages").display().to_string(),
        ),
        ("COLUMNS".into(), "110".into()),
        ("LINES".into(), "30".into()),
    ]);
    let standalone = trace_with_installed_plugins(tmp.path(), &opts);
    opts.run.extra_pytest_args.push("-v".into());
    let verbose = trace_with_installed_plugins(tmp.path(), &opts);
    opts.run.extra_pytest_args.clear();
    let worker = tmp.path().join("worker.json");
    opts.trace_out = Some(worker.clone());
    seed_and_check_reuse(&opts, 5, 5).await;
    for index in [
        standalone,
        verbose,
        DynamicTraceIndex::load_json(&worker).unwrap(),
    ] {
        let traces = index.by_base_nodeid;
        for name in ["a", "b", "c"] {
            let env = &traces[&format!("test_{name}.py::test_pass")].env_vars_read;
            assert!(
                !env.contains("COLUMNS") && !env.contains("LINES"),
                "{env:?}"
            );
        }
        let env = &traces["test_size.py::test_columns"].env_vars_read;
        assert!(env.contains("COLUMNS") && env.contains("LINES"), "{env:?}");
        assert!(
            traces["test_size.py::test_lines"]
                .env_vars_read
                .contains("LINES")
        );
    }
    opts.trace_out = None;
    opts.cache = true;
    opts.run.env_overrides.insert("COLUMNS".into(), "90".into());
    opts.run.env_overrides.insert("LINES".into(), "29".into());
    let changed = execute_unified_run(&opts).await.unwrap().report;
    assert_eq!(changed.failed, 2, "{:?}", changed.results);
    assert_eq!(changed.tests_cached, 3);
}
