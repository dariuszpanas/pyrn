//! End-to-end runtime & CAS regression tests for issue #154:
//! 1. Import-time taints (`dynamic:external_file_read`, `dynamic:subprocess.Popen`) in imported
//!    non-test repository modules persist across subsequent `WorkUnit`s on persistent workers.
//! 2. Bulk/iterated `os.environ` reads (`for k in os.environ`, `os.environ.copy()`) emit
//!    `dynamic:environ_iter` taint and block stale CAS hits, POSIX `os.environb` / `os.getenvb`
//!    keys are tracked in `env_vars_read`, and `unittest.mock.patch.dict(os.environ, ...)` stays
//!    cacheable without polluting `env_vars_read`.
//! 3. Standalone `pytest_pyrn_trace.py` captures collection/import-time `open`, `os.environ`, and
//!    `os.environ` iteration taints.
//! 4. `--trace-granularity symbol` (`--trace-symbols`) with `--cache` prunes uncalled functions
//!    while invalidating CAS when a `SymbolKind::Constant` changes on a `DynamicTracePy` target.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use pyrn_core::{DynamicTraceFile, DynamicTraceIndex, TestOutcome};
use pyrn_runner::{
    CacheLayout, ConfidenceTier, ENV_REMOVE_SENTINEL, RunConfig, SlotRole, UnifiedRunOptions,
    execute_unified_run, execute_unified_run_with_env,
};

use super::worker_boot_overhead_tests::write_external_pluggy_asset_reader;

fn test_python() -> Option<String> {
    if let Ok(python) = std::env::var("PYRN_TEST_PYTHON")
        && !python.is_empty()
    {
        assert!(
            Command::new(&python)
                .args(["-c", "import pytest"])
                .status()
                .expect("configured PYRN_TEST_PYTHON")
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

fn write_text(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(path, text).expect("write file");
}

fn clean_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PYTEST_ADDOPTS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env
}

#[tokio::test]
async fn fixture_provider_keeps_partial_execution_cache_and_exported_traces_consistent() {
    let Some(python) = test_python() else { return };
    const CLIENT: &str = "tests/test_mixed.py::test_client";
    const PLAIN: &str = "tests/test_mixed.py::test_plain";
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let trace = temp.path().join("trace.json");
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into());
    env.insert("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into());
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(
        &repo.join("tests/conftest.py"),
        "import pytest\n@pytest.fixture\ndef client():\n    from provider import number\n    return number()\n",
    );
    write_text(
        &repo.join("tests/test_mixed.py"),
        "def test_client(client):\n    assert client >= 40\n\ndef test_plain():\n    assert True\n",
    );
    let source = repo.join("provider.py");
    write_text(&source, "def number():\n    return 42\n");
    let opts = |tia: bool, cache: bool| UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(temp.path().join("cache")),
            env_overrides: env.clone(),
            trace_granularity: "symbol".into(),
            ..RunConfig::default()
        },
        tia,
        cache,
        changed_files: vec!["provider.py".into()],
        trace_out: cache.then(|| trace.clone()),
        ..UnifiedRunOptions::default()
    };
    let seed = execute_unified_run(&opts(false, true)).await.unwrap();
    assert_eq!(seed.report.passed, 2, "{seed:?}");
    assert_eq!(seed.cache_seeded, 2, "{seed:?}");

    write_text(&source, "def number():\n    return 411\n");
    for cache in [false, true] {
        let run = execute_unified_run(&opts(true, cache)).await.unwrap();
        assert_eq!(run.report.results.len(), 1, "cache={cache}: {run:?}");
        assert_eq!(run.report.results[0].nodeid, CLIENT);
        assert_eq!(run.report.passed, 1);
    }
    let saved: DynamicTraceFile = serde_json::from_slice(&fs::read(&trace).unwrap()).unwrap();
    let index = DynamicTraceIndex::from_trace_file(saved);
    assert!(index.by_nodeid.contains_key(PLAIN));
    assert!(index.by_nodeid.contains_key(CLIENT));
    let repeat = execute_unified_run(&opts(false, true)).await.unwrap();
    assert_eq!(repeat.report.tests_cached, 2, "{repeat:?}");

    let mut autoload = opts(true, false);
    autoload.run.env_overrides.insert(
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(),
        ENV_REMOVE_SENTINEL.into(),
    );
    // Keep this negative control independent of the host's installed plugins.
    let plugins = temp.path().join("external");
    write_text(
        &plugins.join("options_plugin.py"),
        "def pytest_configure(config): pass\n",
    );
    autoload
        .run
        .env_overrides
        .insert("PYTHONPATH".into(), plugins.to_string_lossy().into_owned());
    autoload
        .run
        .env_overrides
        .insert("PYTEST_PLUGINS".into(), "options_plugin".into());
    let broad = execute_unified_run(&autoload).await.unwrap();
    assert_eq!(broad.report.results.len(), 2, "{broad:?}");
    let mut filtered = opts(true, false);
    filtered.run.targets = vec![PLAIN.into()];
    let unrelated = execute_unified_run(&filtered).await.unwrap();
    assert!(unrelated.report.results.is_empty(), "{unrelated:?}");

    write_text(&source, "def number():\n    return 1\n");
    let impacted = execute_unified_run(&opts(true, true)).await.unwrap();
    assert_eq!(impacted.report.failed, 1, "{impacted:?}");
    assert_eq!(impacted.report.results.len(), 1);
    assert_eq!(impacted.report.results[0].nodeid, CLIENT);
    let full = Command::new(python)
        .current_dir(&repo)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_PLUGINS")
        .args(["-m", "pytest", "-q"])
        .output()
        .unwrap();
    let output = String::from_utf8_lossy(&full.stdout);
    assert_eq!(full.status.code(), Some(1), "{output}");
    assert!(
        output.contains(CLIENT) && output.contains("1 failed, 1 passed"),
        "{output}"
    );
}

#[tokio::test]
async fn external_pytest_collection_hook_reads_invalidate_cached_results() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let plugin = tmp.path().join("plugin");
    let setting = repo.join("collection_setting.txt");
    write_text(&setting, "before");
    write_text(
        &plugin.join("collection_config_plugin.py"),
        r#"from pathlib import Path
import sys

setting = None

def pytest_collection_modifyitems():
    global setting
    if setting is None:
        setting = Path("collection_setting.txt").read_text()
    sys.pytest_collection_setting = setting
"#,
    );
    for file in ["test_first.py", "test_second.py"] {
        write_text(
            &repo.join(file),
            "import sys\n\ndef test_setting():\n    assert sys.pytest_collection_setting == 'before'\n",
        );
    }

    let mut env = clean_env();
    env.insert(
        "PYTHONPATH".to_owned(),
        plugin.to_string_lossy().into_owned(),
    );
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            extra_pytest_args: vec!["-p".to_owned(), "collection_config_plugin".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("cold run");
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    assert!(
        cold.report.worker_stats.iter().any(|worker| {
            worker.units_run == 2 && worker.tests_run == 2 && worker.restarts == 0
        }),
        "{:?}",
        cold.report.worker_stats
    );
    assert_eq!(cold.report.traces.len(), 2);
    assert!(
        cold.report.traces.iter().all(|trace| {
            trace
                .read_assets
                .iter()
                .any(|asset| asset == "collection_setting.txt")
        }),
        "{:?}",
        cold.report.traces
    );
    let warm = run().await.expect("warm run");
    assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);

    write_text(&setting, "changed");
    let changed = run().await.expect("run after editing the collection input");
    assert_eq!(changed.report.failed, 2, "{:?}", changed.report.results);
}

#[tokio::test]
async fn source_line_readers_rerun_after_comment_only_dependency_edit() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let dependency = repo.join("dependency.py");
    let original = "def line_source():\n    value = 1\n    return value\n";
    let traceback_source = r#"
def capture_failure():
    try:
        raise ValueError('test')
    except ValueError as error:
        return error
"#;
    let baseline = format!("{original}{traceback_source}");
    write_text(&dependency, &baseline);
    write_text(&repo.join("reference.py"), &baseline);
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    let readers = [
        (
            "test_raw_line_table.py",
            "",
            "observed.__code__.co_linetable == reference.__code__.co_linetable",
        ),
        (
            "test_find_line_starts.py",
            "from dis import findlinestarts as line_starts\n",
            "list(line_starts(observed.__code__)) == list(line_starts(reference.__code__))",
        ),
        (
            "test_instruction_lines.py",
            "import dis as bytecode\n",
            "positions(bytecode.get_instructions(observed)) == positions(bytecode.get_instructions(reference))",
        ),
        (
            "test_bytecode_lines.py",
            "from dis import Bytecode\n",
            "positions(Bytecode(observed)) == positions(Bytecode(reference))",
        ),
        (
            "test_disassembly_output.py",
            "import dis as bytecode\n",
            "dump(bytecode.dis, observed) == dump(bytecode.dis, reference)",
        ),
        (
            "test_disassemble_output.py",
            "from dis import disassemble as output\n",
            "dump(output, observed.__code__) == dump(output, reference.__code__)",
        ),
        (
            "test_disco_output.py",
            "import dis\n",
            "dump(dis.disco, observed.__code__) == dump(dis.disco, reference.__code__)",
        ),
        (
            "test_distb_output.py",
            "from dis import distb\n\
             from dependency import capture_failure as observed_failure\n\
             from reference import capture_failure as reference_failure\n",
            "dump(distb, observed_failure().__traceback__) == dump(distb, reference_failure().__traceback__)",
        ),
    ];
    let expected_failures = readers.len();
    for (file, imports, assertion) in readers {
        write_text(
            &repo.join("tests").join(file),
            &format!(
                "from io import StringIO\n\
                 from dependency import line_source as observed\n\
                 from reference import line_source as reference\n\
                 {imports}\n\
                 def positions(instructions):\n    return [item.positions for item in instructions]\n\n\
                 def dump(renderer, value):\n    output = StringIO()\n    renderer(value, file=output)\n    return output.getvalue()\n\n\
                 def test_reader():\n    assert {assertion}\n"
            ),
        );
    }
    write_text(
        &repo.join("tests/test_independent.py"),
        "from dependency import line_source\n\ndef test_independent():\n    assert line_source() == 1\n",
    );

    let mut env = clean_env();
    env.insert("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("cold run");
    assert!(cold.report.trace_symbols_verified);
    assert_eq!(
        cold.report.passed,
        expected_failures + 1,
        "{:?}",
        cold.report.results
    );
    let warm = run().await.expect("warm run");
    assert_eq!(
        warm.report.tests_cached,
        expected_failures + 1,
        "{:?}",
        warm.report.results
    );

    let edited = "# Shift the source positions.\ndef line_source():\n    # Shift the relative offsets.\n    value = 1\n    return value\n";
    write_text(&dependency, &format!("{edited}{traceback_source}"));
    let changed = run().await.expect("run after editing the observed source");
    assert_eq!(
        changed.report.failed, expected_failures,
        "{:?}",
        changed.report.results
    );
    assert_eq!(
        changed.report.tests_cached, 1,
        "{:?}",
        changed.report.results
    );
    assert!(
        changed.report.results.iter().any(|result| {
            result.nodeid == "tests/test_independent.py::test_independent"
                && result.outcome == TestOutcome::Cached
        }),
        "{:?}",
        changed.report.results
    );
}

#[tokio::test]
async fn passive_provider_nonlocal_error_invalidates_independent_hit() {
    let Some(python) = test_python() else { return };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    for name in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(name.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }

    for (case, provider, consumer) in [
        (
            "class",
            "class Generator:\n    enabled = True\n\nclass AliasPath:\n    def lookup():\n        return 'world'\n",
            "from scope_provider import Generator\n\ndef test_field():\n    assert Generator.__dict__['enabled'] is True\n",
        ),
        (
            "registry",
            "def encode(value):\n    return 'world'\n\ndef status():\n    return 'ready'\n\nTABLE = {'decimal': encode}\n",
            "from scope_provider import status\n\ndef test_status():\n    assert status() == 'ready'\n",
        ),
    ] {
        // Only the independent consumer is selected. A second, invalidated
        // reader would force pytest collection and mask a stale cache hit.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let module = repo.join("scope_provider.py");
        write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
        write_text(&repo.join("tests/test_independent.py"), consumer);
        write_text(&module, provider);
        let options = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo,
                python_exe: python.clone(),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                workers: Some(1),
                targets: vec!["tests".to_owned()],
                cache_dir: Some(tmp.path().join("cache")),
                trace_granularity: "symbol".to_owned(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let run = || execute_unified_run_with_env(&options, Some(&env));
        let cold = run().await.unwrap();
        assert_eq!(cold.report.passed, 1, "{case}: {:?}", cold.report.results);
        write_text(&module, &provider.replace("world", "WORLD"));
        let warm = run().await.unwrap();
        assert_eq!(
            warm.report.tests_cached, 1,
            "{case}: {:?}",
            warm.report.results
        );

        write_text(
            &module,
            &provider.replace("return 'world'", "nonlocal missing"),
        );
        let invalid = run().await.unwrap();
        let errors = invalid.report.collection_errors.join("\n");
        assert_eq!(invalid.report.tests_cached, 0, "{case}: {errors}");
        assert_eq!(invalid.report.exit_code, 2, "{case}: {errors}");
        assert!(
            errors.contains("no binding for nonlocal"),
            "{case}: {errors}"
        );
    }
}

#[tokio::test]
async fn literal_class_field_keeps_its_hit_when_lookup_and_source_readers_rerun() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let aliases = repo.join("probe/aliases.py");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    let original = r#"class Generator:
    enabled = True

class AliasPath:
    def lookup():
        return 'world'
"#;
    write_text(&repo.join("probe/__init__.py"), "");
    write_text(&aliases, original);
    write_text(
        &repo.join("probe/flags.py"),
        "from .aliases import Generator\n\ndef enabled():\n    return Generator.__dict__['enabled']\n",
    );
    write_text(
        &repo.join("tests/test_field.py"),
        "from probe.flags import enabled\n\ndef test_field():\n    assert enabled() is True\n",
    );
    write_text(
        &repo.join("tests/test_lookup.py"),
        "from probe.aliases import AliasPath\n\ndef lookup():\n    return AliasPath.lookup()\n\ndef test_lookup():\n    assert lookup() == 'world'\n",
    );
    write_text(
        &repo.join("tests/test_source.py"),
        r#"import inspect
from probe.aliases import AliasPath

def test_source():
    assert "return 'world'" in inspect.getsource(AliasPath)
"#,
    );

    let mut env = clean_env();
    env.insert("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("cold run");
    assert!(cold.report.trace_symbols_verified);
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    let field = "tests/test_field.py::test_field";
    let lookup = "tests/test_lookup.py::test_lookup";
    let source = "tests/test_source.py::test_source";
    for (nodeid, called) in [(field, false), (lookup, true), (source, false)] {
        let trace = cold
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == nodeid)
            .expect("cold trace");
        assert_eq!(
            trace
                .executed_symbols
                .iter()
                .any(|s| s == "probe/aliases.py::AliasPath.lookup"),
            called,
            "{nodeid}: {trace:?}"
        );
    }
    let warm = run().await.expect("warm run");
    assert_eq!(warm.report.tests_cached, 3, "{:?}", warm.report.results);

    write_text(&aliases, &original.replace("world", "WORLD"));
    let edited = run().await.expect("run after editing the lookup body");
    for (nodeid, outcome) in [
        (field, TestOutcome::Cached),
        (lookup, TestOutcome::Failed),
        (source, TestOutcome::Failed),
    ] {
        assert!(
            edited
                .report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == outcome),
            "{nodeid} expected {outcome:?}, got {:?} with cold traces {:?}",
            edited.report.results,
            cold.report.traces
        );
    }
}

#[tokio::test]
async fn verified_initializer_preserves_cache_for_unentered_lazy_imports() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let initializer = repo.join("probe/__init__.py");
    write_text(
        &initializer,
        r#"from .settings import set_prefix

def describe(prefix=set_prefix()):
    from .console import Console
    return Console().__dict__["color"]
"#,
    );
    let settings = repo.join("probe/settings.py");
    let settings_source = r#"prefix = ""

def set_prefix():
    global prefix
    prefix = "rgb:"
    return prefix

def get_prefix():
    return prefix
"#;
    write_text(&settings, settings_source);
    let color = repo.join("probe/color.py");
    let color_source = "def blend(value=0):\n    return value\n";
    write_text(&color, color_source);
    write_text(
        &repo.join("probe/console.py"),
        "from .color import blend\n\nclass Console:\n    def __init__(self):\n        self.color = blend()\n",
    );
    write_text(
        &repo.join("probe/triplet.py"),
        "from .settings import get_prefix\n\ndef hex_string():\n    return get_prefix() + 'ffffff'\n",
    );
    write_text(
        &repo.join("test_direct.py"),
        "from probe.color import blend\n\ndef test_direct():\n    assert blend() == 0\n",
    );
    write_text(
        &repo.join("test_independent.py"),
        "from probe.triplet import hex_string\n\ndef test_independent():\n    assert hex_string() == 'rgb:ffffff'\n",
    );
    write_text(
        &repo.join("test_lazy.py"),
        "from probe import describe

def test_lazy():
    assert describe() == 0
",
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));

    let cold = run().await.expect("cold run");
    assert_eq!(cold.report.passed, 3);
    assert!(cold.report.trace_symbols_verified);

    let warm = run().await.expect("warm run");
    assert_eq!(warm.report.tests_cached, 3, "{:?}", warm.report.results);

    write_text(&color, "def blend(value=1):\n    return value\n");
    let edited = run()
        .await
        .expect("run after changing the color dependency");
    for (nodeid, outcome) in [
        ("test_direct.py::test_direct", TestOutcome::Failed),
        ("test_lazy.py::test_lazy", TestOutcome::Failed),
        ("test_independent.py::test_independent", TestOutcome::Cached),
    ] {
        assert!(
            edited
                .report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == outcome),
            "{nodeid} expected {outcome:?}, got {:?}",
            edited.report.results
        );
    }

    write_text(&color, color_source);
    write_text(&settings, &settings_source.replace("rgb:", "rgba:"));
    let eager = run()
        .await
        .expect("run after changing the eager default dependency");
    assert!(
        eager.report.results.iter().any(|row| {
            row.nodeid == "test_independent.py::test_independent"
                && row.outcome == TestOutcome::Failed
        }),
        "{:?}",
        eager.report.results
    );
}

#[tokio::test]
async fn passive_reflective_reexport_preserves_independent_cache_reuse() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let dependency = repo.join("values.py");
    write_text(&dependency, "VALUE = 7\n");
    write_text(&repo.join("tools/__init__.py"), "");
    write_text(
        &repo.join("tools/provider.py"),
        "def field(receiver, name):\n    return getattr(receiver, name)\n",
    );
    write_text(
        &repo.join("facade.py"),
        "from tools import provider\nlookup = provider.field\n",
    );
    write_text(&repo.join("registry.py"), "import os\nmodules = (os,)\n");
    write_text(
        &repo.join("conftest.py"),
        "import facade\nimport registry\n",
    );
    write_text(
        &repo.join("test_dependent.py"),
        "from values import VALUE\n\ndef test_value():\n    assert VALUE == 7\n",
    );
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert 2 + 2 == 4\n",
    );
    write_text(
        &repo.join("test_invocation.py"),
        r#"from facade import lookup
from registry import modules

def test_lookup():
    name = ''.join(('get', 'cwd'))
    assert lookup(modules[0], name)()
"#,
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let assert_outcome = |report: &pyrn_runner::RunReport, nodeid: &str, expected| {
        assert!(
            report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == expected),
            "{nodeid} expected {expected:?}: {:?}",
            report.results
        );
    };
    let dependent = "test_dependent.py::test_value";
    let independent = "test_independent.py::test_independent";
    let invocation = "test_invocation.py::test_lookup";

    // The startup imports expose both the reflective callable and the module
    // registry to every test. No per-instruction witness exempts a consumer.
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.passed, 3);
    assert_eq!(cold.report.tests_tainted, 3);
    assert_eq!(cold.cache_seeded, 0);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.tests_cached, 0);
    for nodeid in [dependent, independent, invocation] {
        assert_outcome(&warm.report, nodeid, TestOutcome::Passed);
    }
    write_text(&dependency, "VALUE = 99\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after editing the dependency");
    assert_outcome(&changed.report, dependent, TestOutcome::Failed);
    assert_outcome(&changed.report, independent, TestOutcome::Passed);
    assert_outcome(&changed.report, invocation, TestOutcome::Passed);

    let repo = &opts.run.project_root;
    write_text(&dependency, "VALUE = 7\n");
    write_text(
        &repo.join("replacement.py"),
        "def field(receiver, name):\n    return getattr(receiver, name)\n",
    );
    write_text(
        &repo.join("conftest.py"),
        "from tools import provider\nfrom replacement import field\nprovider.field = field\nimport facade\nimport registry\n",
    );
    let rebound = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after replacing the provider's callable");
    assert_eq!(rebound.report.passed, 3);
    assert_eq!(rebound.report.tests_cached, 0);
    assert_eq!(rebound.cache_seeded, 0);
    assert_eq!(rebound.report.tests_tainted, 3);

    // Positive control with the same three consumers. A passive re-export
    // alone at startup keeps the dynamic lookup local to its actual caller.
    write_text(&repo.join("conftest.py"), "import facade\n");
    opts.run.cache_dir = Some(tmp.path().join("facade-cache"));
    let passive = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("seed with just the passive re-export at startup");
    assert_eq!(passive.report.passed, 3);
    assert_eq!(passive.cache_seeded, 2);
    let reused = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("reuse the independent tests");
    assert_eq!(reused.report.tests_cached, 2);
    assert_outcome(&reused.report, dependent, TestOutcome::Cached);
    assert_outcome(&reused.report, independent, TestOutcome::Cached);
    assert_outcome(&reused.report, invocation, TestOutcome::Passed);
    write_text(&dependency, "VALUE = 99\n");
    let edited = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("edit with the passive re-export at startup");
    assert_outcome(&edited.report, dependent, TestOutcome::Failed);
    assert_outcome(&edited.report, independent, TestOutcome::Cached);
    assert_outcome(&edited.report, invocation, TestOutcome::Passed);
}

#[tokio::test]
async fn external_pytest_plugin_boot_reads_invalidate_cached_results() {
    let Some(python) = test_python() else {
        return;
    };
    for (scenario, initial_setting, ignore_setting) in [
        ("existing", Some("before"), false),
        ("optional ignored", None, true),
        ("optional indexed", None, false),
    ] {
        let tmp = tempfile::tempdir().expect("temporary project");
        let repo = tmp.path().join("repo");
        let plugin = tmp.path().join("plugin");
        let setting = repo.join("plugin_setting.txt");
        if let Some(contents) = initial_setting {
            write_text(&setting, contents);
        } else if ignore_setting {
            // Keep creation invisible to the source index so the absence witness must invalidate CAS.
            write_text(&repo.join(".gitignore"), "plugin_setting.txt\n");
            let status = Command::new("git")
                .args(["init", "--quiet"])
                .current_dir(&repo)
                .status()
                .expect("initialize fixture repository");
            assert!(status.success());
        }
        write_text(
            &plugin.join("project_config_plugin.py"),
            r#"from pathlib import Path
import sys

try:
    sys.pytest_plugin_setting = Path("plugin_setting.txt").read_text()
except FileNotFoundError:
    sys.pytest_plugin_setting = "before"
"#,
        );
        write_text(
            &repo.join("test_setting.py"),
            "import sys\n\ndef test_setting():\n    assert sys.pytest_plugin_setting == 'before'\n",
        );
        write_text(
            &repo.join("test_other.py"),
            "def test_other():\n    assert True\n",
        );
        let mut env = clean_env();
        env.insert(
            "PYTHONPATH".to_owned(),
            plugin.to_string_lossy().into_owned(),
        );
        env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
        env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo,
                python_exe: python.clone(),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                workers: Some(2),
                cache_dir: Some(tmp.path().join("cache")),
                trace_granularity: "symbol".to_owned(),
                extra_pytest_args: vec!["-p".to_owned(), "project_config_plugin".to_owned()],
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };

        let run = || execute_unified_run_with_env(&opts, Some(&env));
        let cold = run().await.expect("cold run");
        assert_eq!(
            cold.report.passed, 2,
            "{scenario}: {:?}",
            cold.report.results
        );
        assert_eq!(cold.cache_seeded, 2, "{scenario}: {:?}", cold.report.traces);
        assert_eq!(cold.report.traces.len(), 2, "{scenario}");
        assert!(
            cold.report.traces.iter().all(|trace| {
                let assets = if initial_setting.is_some() {
                    &trace.read_assets
                } else {
                    &trace.boot_absent_assets
                };
                assets.iter().any(|asset| asset == "plugin_setting.txt")
            }),
            "{scenario}: {:?}",
            cold.report.traces
        );
        let warm = run().await.expect("warm run");
        assert_eq!(
            warm.report.tests_cached, 2,
            "{scenario}: {:?}",
            warm.report.results
        );

        write_text(&setting, "changed");
        let indexed_creation = initial_setting.is_none() && !ignore_setting;
        if indexed_creation {
            let mut filtered = opts.clone();
            filtered.run.targets = vec!["test_other.py".to_owned()];
            let first = execute_unified_run_with_env(&filtered, Some(&env))
                .await
                .expect("run only the independent test after creation");
            assert_eq!(first.report.passed, 1, "{:?}", first.report.results);
            assert_eq!(first.report.tests_cached, 0, "{:?}", first.report.results);
            let second = execute_unified_run_with_env(&filtered, Some(&env))
                .await
                .expect("repeat the independent test after creation");
            assert_eq!(second.report.tests_cached, 1, "{:?}", second.report.results);
        }
        let updated = run().await.expect("run after changing the plugin's data");
        if !indexed_creation {
            assert_eq!(
                updated.report.tests_cached, 0,
                "{scenario}: {:?}",
                updated.report.results
            );
        }
        if ignore_setting {
            assert_eq!(updated.cache_seeded, 0, "{scenario}");
        }
        assert!(
            updated.report.results.iter().any(|result| {
                result.nodeid == "test_setting.py::test_setting"
                    && result.outcome == TestOutcome::Failed
            }),
            "{scenario}: {:?}",
            updated.report.results
        );
    }
}

#[tokio::test]
async fn early_pytest_dependency_reads_invalidate_cached_results() {
    let Some(python) = test_python() else {
        return;
    };
    for initial in [Some("before"), None] {
        let tmp = tempfile::tempdir().expect("temporary project");
        let repo = tmp.path().join("repo");
        let override_dir = tmp.path().join("override");
        let asset = "settings.txt";
        let setting = repo.join(asset);
        if let Some(initial) = initial {
            write_text(&setting, initial);
        } else {
            write_text(&repo.join(".gitignore"), "/settings.txt\n");
        }
        let status = Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&repo)
            .status()
            .expect("initialize fixture repository");
        assert!(status.success());
        if initial.is_some() {
            let status = Command::new("git")
                .args(["add", "--", asset])
                .current_dir(&repo)
                .status()
                .expect("index the startup asset");
            assert!(status.success());
        }
        write_external_pluggy_asset_reader(&python, &override_dir, asset);
        write_text(
            &repo.join("test_setting.py"),
            "import sys\n\ndef test_setting():\n    assert sys.pyrn_early_pytest_setting == 'before'\n",
        );
        write_text(
            &repo.join("test_other.py"),
            "def test_other():\n    assert True\n",
        );

        let mut env = clean_env();
        env.insert(
            "PYTHONPATH".to_owned(),
            override_dir.to_string_lossy().into_owned(),
        );
        env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
        env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
        env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo,
                python_exe: python.clone(),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                workers: Some(2),
                cache_dir: Some(tmp.path().join("cache")),
                trace_granularity: "symbol".to_owned(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let run = || execute_unified_run_with_env(&opts, Some(&env));

        let cold = run().await.expect("cold run");
        assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
        let warm = run().await.expect("warm run");
        assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);

        write_text(&setting, "after!");
        let edited = run().await.expect("run after editing the early input");
        assert_eq!(edited.report.tests_cached, 0, "{:?}", edited.report.results);
        assert!(edited.report.results.iter().any(|result| {
            result.nodeid == "test_setting.py::test_setting"
                && result.outcome == TestOutcome::Failed
        }));
        assert_eq!(cold.report.traces.len(), 2);
        assert!(cold.report.traces.iter().all(|trace| {
            let assets = if initial.is_some() {
                &trace.read_assets
            } else {
                &trace.boot_absent_assets
            };
            assets.iter().any(|path| path == asset)
        }));
    }
}

#[tokio::test]
async fn checkout_pytest_startup_reads_invalidate_cached_results() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let setting = repo.join("settings.txt");
    write_text(&setting, "before");
    let copy = Command::new(&python)
        .current_dir(tmp.path())
        .env_remove("PYTHONPATH")
        .args([
            "-B",
            "-c",
            r#"from pathlib import Path
import shutil
import sys

import pytest

checkout_package = Path(sys.argv[1]) / "pytest"
shutil.copytree(
    Path(pytest.__file__).parent,
    checkout_package,
    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
)
with (checkout_package / "__init__.py").open("a", encoding="utf-8") as init:
    init.write('''
from pathlib import Path as _fixture_path
import sys as _fixture_sys
_fixture_sys.checkout_pytest_setting = (
    _fixture_path(__file__).resolve().parent.parent / "settings.txt"
).read_text(encoding="utf-8")
''')
"#,
        ])
        .arg(&repo)
        .output()
        .expect("copy the installed pytest package");
    assert!(
        copy.status.success(),
        "{}",
        String::from_utf8_lossy(&copy.stderr)
    );
    write_text(
        &repo.join("test_setting.py"),
        "import sys\n\ndef test_setting():\n    assert sys.checkout_pytest_setting == 'before'\n",
    );
    write_text(
        &repo.join("test_other.py"),
        "def test_other():\n    assert True\n",
    );

    let mut env = clean_env();
    env.insert("PYTHONPATH".to_owned(), repo.to_string_lossy().into_owned());
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(2),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("cold run");
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    let warm = run().await.expect("warm run");
    assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);

    write_text(&setting, "changed");
    let changed = run().await.expect("run after editing the startup input");
    assert_eq!(
        changed.report.tests_cached, 0,
        "{:?}",
        changed.report.results
    );
    assert!(
        changed.report.results.iter().any(|result| {
            result.nodeid == "test_setting.py::test_setting"
                && result.outcome == TestOutcome::Failed
        }),
        "{:?}",
        changed.report.results
    );
}

#[tokio::test]
async fn boot_time_dataclass_field_reads_invalidate_changed_limits() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let dependency = repo.join("defaults.py");
    write_text(&dependency, "VALUE = 7\n");
    let limits_source = r#"from dataclasses import dataclass, fields

from defaults import VALUE


@dataclass(frozen=True)
class Ceilings:
    value: int = 100


MAXIMUM = Ceilings()


@dataclass(frozen=True)
class Limits:
    value: int = VALUE

    def __post_init__(self):
        for item in fields(self):
            value = getattr(self, item.name)
            hard_limit = getattr(MAXIMUM, item.name)
            if type(value) is not int or not 1 <= value <= hard_limit:
                raise ValueError(f"{item.name} is outside the allowed range")


CURRENT = Limits()
"#;
    write_text(&repo.join("limits.py"), limits_source);
    write_text(&repo.join("registry.py"), "import os\nmodules = (os,)\n");
    write_text(
        &repo.join("conftest.py"),
        "import limits\nimport registry\n",
    );
    write_text(
        &repo.join("test_default.py"),
        "from limits import CURRENT\n\ndef test_default():\n    assert CURRENT.value == 7\n",
    );
    write_text(
        &repo.join("test_custom.py"),
        r#"from limits import Limits

class Intercepted(Limits):
    def __getattribute__(self, name):
        if name == "value":
            return 10
        return super().__getattribute__(name)

def test_intercepted():
    assert Intercepted().value == 10
"#,
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.passed, 2);
    // The reflective loop executes while constructing CURRENT at startup.
    // Its whole function applies to both consumers, including the subclass.
    assert_eq!(cold.report.tests_tainted, 2);
    assert_eq!(cold.cache_seeded, 0);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.tests_cached, 0);
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid == "test_default.py::test_default" && row.outcome == TestOutcome::Passed
    }));
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid == "test_custom.py::test_intercepted" && row.outcome == TestOutcome::Passed
    }));

    write_text(&dependency, "VALUE = 12\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after editing the imported default");
    assert!(changed.report.results.iter().any(|row| {
        row.nodeid == "test_default.py::test_default" && row.outcome == TestOutcome::Failed
    }));

    assert!(changed.report.results.iter().any(|row| {
        row.nodeid == "test_custom.py::test_intercepted" && row.outcome == TestOutcome::Passed
    }));

    write_text(&dependency, "VALUE = 7\n");
    write_text(
        &opts.run.project_root.join("limits.py"),
        &limits_source.replace(
            "MAXIMUM = Ceilings()",
            "class InterceptedCeiling(Ceilings):\n    def __getattribute__(self, name):\n        if name == 'value':\n            return 100\n        return super().__getattribute__(name)\n\nMAXIMUM = InterceptedCeiling()",
        ),
    );
    let intercepted = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run with an intercepted field read at startup");
    assert_eq!(intercepted.report.passed, 2);
    assert_eq!(intercepted.report.tests_cached, 0);
    assert_eq!(intercepted.cache_seeded, 0);
    assert_eq!(intercepted.report.tests_tainted, 2);

    write_text(&opts.run.project_root.join("limits.py"), limits_source);
    for (profile, rebind) in [("registered", ""), ("rebound", "gc.callbacks = []")] {
        opts.run.cache_dir = Some(tmp.path().join(profile));
        write_text(
            &opts.run.project_root.join("conftest.py"),
            &format!(
                r#"import gc

saved_callbacks = gc.callbacks

def observe_collection(phase, info):
    pass

saved_callbacks.append(observe_collection)
{rebind}
try:
    import limits
finally:
    gc.callbacks = saved_callbacks
    saved_callbacks.remove(observe_collection)

import registry
"#
            ),
        );
        let callback_run = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .expect("cold run with a registered callback");
        assert_eq!(callback_run.report.passed, 2);
        assert_eq!(callback_run.report.tests_tainted, 2, "{profile}");
        assert_eq!(callback_run.cache_seeded, 0, "{profile}");
        let repeat = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .expect("repeat run with a registered callback");
        assert_eq!(repeat.report.passed, 2, "{profile}");
        assert_eq!(repeat.report.tests_cached, 0, "{profile}");
    }
}

#[tokio::test]
async fn removed_trace_variant_seeds_the_next_default_or_explicit_lookup() {
    let Some(python) = test_python() else {
        return;
    };
    if !Command::new(&python)
        .args(["-c", "from sys import monitoring"])
        .output()
        .expect("check sys.monitoring support")
        .status
        .success()
    {
        return;
    }
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("TRACE_CASE_EXPECTED".to_owned(), "ok".to_owned());
    let source = r#"import os
import pytest

@pytest.mark.parametrize('name', ['a', 'b'])
def test_value(name):
    path = '/'.join(['da' + 'ta', name + '.txt'])
    with open(path, encoding='utf-8') as stream:
        assert stream.read() == os.environ['TRACE_CASE_EXPECTED']
"#;
    for explicit in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let cache = tmp.path().join("cache");
        let file = repo.join("test_value.py");
        write_text(&file, source);
        write_text(&repo.join("data/a.txt"), "ok");
        write_text(&repo.join("data/b.txt"), "ok");
        let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "")
            .expect("cache layout");
        let local = layout.project_dir.join("dynamic_traces.json");
        let mut opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(cache),
                trace_granularity: "symbol".to_owned(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let cold = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .unwrap();
        assert_eq!(cold.report.passed, 2);
        assert_eq!(cold.cache_seeded, 1);

        opts.trace_in = explicit.then(|| local.clone());
        let exported = tmp.path().join("export.json");
        opts.trace_out = Some(exported.clone());
        opts.redact_trace_env = true;
        let run = || execute_unified_run_with_env(&opts, Some(&env));
        write_text(&file, &source.replace("['a', 'b']", "['a']"));
        let edited = run().await.unwrap();
        assert_eq!(edited.report.passed, 1);
        assert_eq!(edited.cache_seeded, 1);
        let snapshot = DynamicTraceIndex::load_json(&local).unwrap();
        assert_eq!(snapshot.by_nodeid.len(), 1);
        let export = DynamicTraceIndex::load_json(&exported).unwrap();
        assert_eq!(export.by_nodeid.len(), 1);
        assert!(
            export
                .by_nodeid
                .contains_key("test_value.py::test_value[a]")
        );
        let remaining = &snapshot.by_nodeid["test_value.py::test_value[a]"];
        assert!(remaining.env_vars_read.contains("TRACE_CASE_EXPECTED"));
        let redacted = &export.by_nodeid["test_value.py::test_value[a]"];
        assert!(redacted.env_vars_read.is_empty());
        assert!(
            redacted
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:redacted_env_v1")
        );
        assert!(
            remaining
                .read_assets
                .iter()
                .any(|path| path == "data/a.txt")
        );
        assert!(
            !remaining
                .read_assets
                .iter()
                .any(|path| path == "data/b.txt")
        );
        let warm = run().await.unwrap();
        assert_eq!(warm.report.tests_cached, 1, "explicit={explicit}");

        // Only the default lookup still includes b through the shared snapshot.
        write_text(&repo.join("data/b.txt"), "changed");
        let old_asset = run().await.unwrap();
        assert_eq!(old_asset.report.tests_cached, usize::from(explicit));
        assert_eq!(old_asset.report.passed, usize::from(!explicit));

        write_text(&repo.join("data/a.txt"), "changed");
        let live_asset = run().await.unwrap();
        assert_eq!(live_asset.report.failed, 1, "explicit={explicit}");
    }
}

#[tokio::test]
async fn compacted_large_trace_reruns_when_a_runtime_dependency_changes() {
    let Some(python) = test_python() else {
        return;
    };

    const CASES_PER_FILE: usize = 128;
    const DEPENDENT_FILES: [&str; 2] = ["test_dependent_a.py", "test_dependent_b.py"];
    const AFFECTED_CASES: usize = CASES_PER_FILE * DEPENDENT_FILES.len();
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let asset = repo.join("data/factor.txt");
    write_text(&asset, "7\n");
    write_text(
        &repo.join("dependency.py"),
        r#"def factor():
    path = '/'.join(['da' + 'ta', 'fac' + 'tor.txt'])
    with open(path, encoding='utf-8') as data:
        return int(data.read())
"#,
    );
    let test_source = format!(
        r#"import pytest
from dependency import factor

@pytest.mark.parametrize('index', list(range({CASES_PER_FILE})))
def test_factor(index):
    assert index >= 0
    assert factor() == 7
"#,
    );
    for file in DEPENDENT_FILES {
        write_text(&repo.join(file), &test_source);
    }
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert 2 + 2 == 4\n",
    );

    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "")
        .expect("cache layout");
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(cache),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.passed, AFFECTED_CASES + 1);
    assert_eq!(cold.cache_seeded, DEPENDENT_FILES.len() + 1);
    let local_trace_path = layout.project_dir.join("dynamic_traces.json");
    let mut saved: DynamicTraceFile =
        serde_json::from_slice(&fs::read(&local_trace_path).expect("saved trace"))
            .expect("parse compacted trace");
    assert_eq!(saved.tests.len(), AFFECTED_CASES + 1);
    for file in DEPENDENT_FILES {
        assert!(
            saved.file_shared[file]
                .read_assets
                .iter()
                .any(|asset| asset == "data/factor.txt")
        );
    }
    let shared_trace_path = fs::read_dir(layout.cas_db_path.parent().expect("cache directory"))
        .expect("shared cache files")
        .map(|entry| entry.expect("cache entry").path())
        .find(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("dynamic_traces_"))
        })
        .expect("shared trace snapshot");

    // Older snapshots can contain relative segments and Windows separators.
    for file in DEPENDENT_FILES {
        let mut group = saved.file_shared.remove(file).expect("shared dependencies");
        let factor = group
            .read_assets
            .iter_mut()
            .find(|asset| *asset == "data/factor.txt")
            .expect("factor dependency");
        *factor = r"./data\factor.txt".to_owned();
        saved.file_shared.insert(format!("./{file}"), group);
    }
    fs::write(
        &local_trace_path,
        serde_json::to_vec(&saved).expect("serialize legacy trace"),
    )
    .expect("write legacy trace");

    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.tests_cached, DEPENDENT_FILES.len() + 1);

    write_text(&asset, "99\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after editing the asset");
    assert_eq!(changed.report.failed, AFFECTED_CASES);
    assert_eq!(changed.report.tests_cached, 1);
    assert!(changed.report.results.iter().any(|row| {
        row.nodeid == "test_independent.py::test_independent" && row.outcome == TestOutcome::Cached
    }));
    let shared: DynamicTraceFile =
        serde_json::from_slice(&fs::read(shared_trace_path).expect("updated shared trace"))
            .expect("parse shared trace");
    assert_eq!(shared.tests.len(), AFFECTED_CASES + 1);
    assert_eq!(
        shared
            .tests
            .iter()
            .filter(|trace| trace.outcome == "failed")
            .count(),
        AFFECTED_CASES
    );
}

#[tokio::test]
async fn class_import_does_not_execute_reflective_method_for_cache_eligibility() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let dependency = repo.join("dependency.py");
    write_text(&dependency, "LABEL = 'ready'\n");
    write_text(
        &repo.join("lookup.py"),
        r#"import os

def sink(value):
    return value

class Lookup:
    def __init__(self):
        sink(os)

    def constant(self):
        return 7

    @staticmethod
    def retrieve(receiver, attribute):
        return sink(getattr(receiver, attribute))
"#,
    );
    write_text(
        &repo.join("test_dependency.py"),
        "from dependency import LABEL\nfrom lookup import Lookup\n\ndef test_dependency():\n    assert Lookup().constant() == 7\n    assert LABEL == 'ready'\n",
    );
    write_text(
        &repo.join("test_reflect.py"),
        "from lookup import Lookup\n\nclass Target:\n    value = 3\n\ndef test_reflect():\n    Lookup()\n    assert Lookup.retrieve(Target(), 'value') == 3\n",
    );
    write_text(
        &repo.join("test_reflect_only.py"),
        r#"from lookup import Lookup

class Target:
    value = 4

def test_reflect_only():
    assert Lookup.retrieve(Target(), "value") == 4
"#,
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert!(cold.report.trace_symbols_verified);
    assert_eq!(cold.report.passed, 3);
    assert_eq!(cold.cache_seeded, 2);

    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.tests_cached, 2);
    for (nodeid, outcome) in [
        ("test_dependency.py::test_dependency", TestOutcome::Cached),
        ("test_reflect.py::test_reflect", TestOutcome::Passed),
        (
            "test_reflect_only.py::test_reflect_only",
            TestOutcome::Cached,
        ),
    ] {
        assert!(
            warm.report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == outcome),
            "{nodeid} should report {outcome:?}: {:?}",
            warm.report.results
        );
    }

    write_text(&dependency, "LABEL = 'changed'\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after imported dependency changed");
    assert_eq!(changed.report.tests_cached, 1);
    assert!(changed.report.results.iter().any(|row| {
        row.nodeid == "test_dependency.py::test_dependency" && row.outcome == TestOutcome::Failed
    }));
}

#[tokio::test]
async fn collection_reflection_placement_recovers_independent_hit_and_checks_edits() {
    let Some(python) = test_python() else {
        return;
    };
    if !Command::new(&python)
        .args(["-c", "import sys; assert sys.implementation.name == 'cpython' and sys.version_info[:2] == (3, 12)"])
        .output()
        .expect("inspect the CPython evaluator")
        .status
        .success()
    {
        return;
    }
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(&repo.join("field_type.py"), "VALUE_TYPE = str\n");
    write_text(
        &repo.join("schema.py"),
        r#"import typing
from field_type import VALUE_TYPE

def evaluate(value, globalns):
    return typing._eval_type(value, globalns, {})

RESOLVED = evaluate(typing.ForwardRef("VALUE_TYPE"), globals())
"#,
    );
    write_text(
        &repo.join("test_schema.py"),
        "from schema import RESOLVED\ndef test_schema():\n    assert RESOLVED is str\n",
    );
    write_text(&repo.join("color.py"), "def as_hex():\n    return '#abc'\n");
    write_text(
        &repo.join("test_color.py"),
        "from color import as_hex\ndef test_color():\n    assert as_hex() == '#abc'\n",
    );
    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "")
        .expect("cache layout");
    // Force the adverse LPT order with an old-format timing file. The producer
    // remains more expensive on the second run, so only placement can help.
    write_text(
        &layout.timings_path,
        r#"{"file_ms":{"test_schema.py":1000,"test_color.py":1},"test_ms":{}}"#,
    );
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(cache),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("producer first");
    assert_eq!(cold.report.passed, 2);
    assert_eq!(cold.report.traces.len(), 2);
    let reflected = |trace: &pyrn_core::DynamicTestTrace| {
        trace
            .taint_reasons
            .iter()
            .any(|tag| tag == "dynamic:reflect_symbol:schema.py::evaluate")
    };
    assert!(
        cold.report.traces.iter().all(reflected),
        "{:?}",
        cold.report.traces
    );
    assert_eq!(cold.cache_seeded, 0);
    assert_eq!(
        pyrn_runner::TimingHistory::load(&layout.timings_path).collection_reflection,
        std::collections::BTreeSet::from(["test_schema.py".to_owned()])
    );

    let reordered = run().await.expect("independent case before shared import");
    assert_eq!(reordered.report.tests_cached, 0);
    assert_eq!(reordered.cache_seeded, 1, "{:?}", reordered.report.traces);
    let warm = run().await.expect("reuse independent case");
    assert!(
        warm.report.results.iter().any(|r| {
            r.nodeid == "test_color.py::test_color" && r.outcome == TestOutcome::Cached
        })
    );
    assert!(
        warm.report
            .traces
            .iter()
            .any(|trace| { trace.nodeid == "test_schema.py::test_schema" && reflected(trace) })
    );
    write_text(
        &repo.join("color.py"),
        "def as_hex():\n    return '#ff0000'\n",
    );
    write_text(&repo.join("field_type.py"), "VALUE_TYPE = float\n");
    let edited = run().await.expect("edit both dependencies");
    assert_eq!(edited.report.tests_cached, 0);
    assert_eq!(edited.report.failed, 2, "{:?}", edited.report.results);
}

#[tokio::test]
async fn collection_reflection_owners_recover_innocent_batch_neighbors() {
    verify_collection_owners(false).await;
}

#[tokio::test]
async fn collection_reflection_owners_keep_whole_batch_for_unowned_event() {
    verify_collection_owners(true).await;
}

async fn verify_collection_owners(unowned_event: bool) {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    let cache = temp.path().join("cache");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(&repo.join("field_type.py"), "VALUE_TYPE = str\n");
    let schema = r#"import typing
from field_type import VALUE_TYPE

def evaluate(value, globalns):
    return typing._eval_type(value, globalns, {})

RESOLVED = evaluate(typing.ForwardRef("VALUE_TYPE"), globals())
"#;
    write_text(&repo.join("schema.py"), schema);
    if unowned_event {
        // This additional import runs after the stock Module reports. A partial
        // list of known producers must not replace the batch fallback.
        write_text(&repo.join("extra_schema.py"), schema);
        write_text(
            &repo.join("conftest.py"),
            "def pytest_collection_modifyitems(items):\n    import extra_schema\n",
        );
    }
    const OWNER: &str = "test_04_schema.py";
    const CLEAN: usize = 9;
    write_text(
        &repo.join(OWNER),
        "from schema import RESOLVED\ndef test_schema():\n    assert RESOLVED is str\n",
    );
    write_text(&repo.join("color.py"), "LABEL = 'blue'\n");
    // Measured tiny files on one worker form a single whole-file batch,
    // without the fresh-checkout hint that would isolate the producer.
    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "")
        .expect("cache layout");
    let mut timings = pyrn_runner::TimingHistory::default();
    timings.file_ms.insert(OWNER.to_owned(), 1.0);
    for i in 0..CLEAN {
        let path = format!("test_{i:02}_color.py");
        write_text(
            &repo.join(&path),
            "from color import LABEL\ndef test_color():\n    assert LABEL == 'blue'\n",
        );
        timings.file_ms.insert(path, 1.0);
    }
    timings.update_and_save(&layout.timings_path, &[]);
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(cache),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("mixed collection");
    assert_eq!(cold.report.passed, CLEAN + 1);
    assert_eq!(
        cold.report
            .schedule_diagnostics
            .as_ref()
            .unwrap()
            .largest_unit_files,
        CLEAN + 1
    );
    assert_eq!(cold.cache_seeded, 0);
    assert_eq!(cold.report.traces.len(), CLEAN + 1);
    for trace in &cold.report.traces {
        for module in ["schema", "extra_schema"] {
            let reason = format!("dynamic:reflect_symbol:{module}.py::evaluate");
            assert_eq!(
                trace.taint_reasons.contains(&reason),
                module == "schema" || unowned_event,
                "{trace:?}"
            );
        }
    }
    let observed = pyrn_runner::TimingHistory::load(&layout.timings_path).collection_reflection;
    if unowned_event {
        assert_eq!(observed, timings.file_ms.into_keys().collect());
        return;
    }
    assert_eq!(
        observed,
        std::collections::BTreeSet::from([OWNER.to_owned()])
    );

    let reordered = run().await.expect("independent files run first");
    assert_eq!(reordered.report.tests_cached, 0);
    assert_eq!(
        reordered.cache_seeded, CLEAN,
        "{:?}",
        reordered.report.traces
    );
    let warm = run().await.expect("reuse independent results");
    assert_eq!(warm.report.tests_cached, CLEAN);
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid == "test_04_schema.py::test_schema" && row.outcome == TestOutcome::Passed
    }));
    write_text(&repo.join("color.py"), "LABEL = 'orange'\n");
    write_text(&repo.join("field_type.py"), "VALUE_TYPE = float\n");
    let edited = run().await.expect("edit both dependencies");
    assert_eq!(edited.report.tests_cached, 0);
    assert_eq!(
        edited.report.failed,
        CLEAN + 1,
        "{:?}",
        edited.report.results
    );
}

#[tokio::test]
async fn collection_reflection_placement_separates_tiny_files_on_first_warm_run() {
    verify_collection_batches(
        "schema.py",
        r#"import typing
from field_type import VALUE_TYPE

def evaluate(value, globalns):
    return typing._eval_type(value, globalns, {})

RESOLVED = evaluate(typing.ForwardRef("VALUE_TYPE"), globals())
"#,
        "from schema import RESOLVED\ndef test_schema():\n    assert RESOLVED is str\n",
        "dynamic:reflect_symbol:schema.py::evaluate",
    )
    .await;
}

#[tokio::test]
async fn collection_reflection_placement_separates_registered_callback_signatures() {
    verify_collection_batches(
        "schema.py",
        r#"import inspect
from field_type import VALUE_TYPE

class Provider:
    def __call__(self) -> VALUE_TYPE:
        return VALUE_TYPE()

provider = Provider()

def inject(call):
    return call

def register(endpoint):
    dependency = endpoint.__defaults__[0]
    signature = inspect.signature(dependency, eval_str=True)
    return signature.return_annotation
"#,
        r#"from schema import inject, provider, register

@register
def endpoint(value=inject(provider)):
    return value

def test_schema():
    assert endpoint is str
"#,
        "dynamic:reflect_symbol:schema.py::register",
    )
    .await;
}

#[tokio::test]
async fn collection_reflection_placement_separates_model_field_evaluation() {
    // Model construction can evaluate fields without a call in the test module.
    verify_collection_batches(
        "models.py",
        r#"import typing
from field_type import VALUE_TYPE

def evaluate(field):
    return typing._eval_type(field, globals(), {})

class BaseModel:
    def __init_subclass__(cls):
        cls.resolved = evaluate(cls.__annotations__["items"])
"#,
        r#"from models import BaseModel

class Schema(BaseModel):
    items: list["VALUE_TYPE"]

def test_schema():
    assert Schema.resolved == list[str]
"#,
        "dynamic:reflect_symbol:models.py::evaluate",
    )
    .await;
}

async fn verify_collection_batches(module: &str, schema: &str, consumer: &str, reason: &str) {
    let Some(python) = test_python() else {
        return;
    };
    if !Command::new(&python)
        .args(["-c", "import sys; assert sys.implementation.name == 'cpython' and sys.version_info[:2] == (3, 12)"])
        .output()
        .expect("inspect the CPython evaluator")
        .status
        .success()
    {
        return;
    }
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(&repo.join("field_type.py"), "VALUE_TYPE = str\n");
    write_text(&repo.join(module), schema);
    write_text(&repo.join("color.py"), "def as_hex():\n    return '#abc'\n");

    // A fresh one-worker queue normally batches these in path order. Every
    // batch would collect the shared reflective import alongside clean files.
    const PAIRS: usize = 6;
    for i in 0..PAIRS {
        write_text(&repo.join(format!("test_{i:02}_a_schema.py")), consumer);
        write_text(
            &repo.join(format!("test_{i:02}_b_color.py")),
            "from color import as_hex\ndef test_color():\n    assert as_hex() == '#abc'\n",
        );
    }
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("fresh run without timings");
    assert_eq!(cold.report.passed, PAIRS * 2);
    assert_eq!(cold.report.traces.len(), PAIRS * 2);
    for trace in &cold.report.traces {
        assert_eq!(
            trace.taint_reasons.iter().any(|tag| tag == reason),
            trace.nodeid.ends_with("::test_schema"),
            "{trace:?}"
        );
    }
    assert_eq!(cold.cache_seeded, PAIRS);

    let warm = run().await.expect("first warm run");
    assert_eq!(warm.report.tests_cached, PAIRS, "{:?}", warm.report.results);
    assert_eq!(warm.report.results.len(), PAIRS * 2);
    for row in &warm.report.results {
        let expected = if row.nodeid.ends_with("::test_color") {
            TestOutcome::Cached
        } else {
            TestOutcome::Passed
        };
        assert_eq!(row.outcome, expected, "{}", row.nodeid);
    }

    write_text(&repo.join("field_type.py"), "VALUE_TYPE = float\n");
    let changed = run().await.expect("edit the reflected type");
    assert_eq!(changed.report.failed, PAIRS, "{:?}", changed.report.results);
    assert_eq!(changed.report.tests_cached, PAIRS);
    write_text(
        &repo.join("color.py"),
        "def as_hex():\n    return '#ff0000'\n",
    );
    let edited = run().await.expect("also edit the independent dependency");
    assert_eq!(edited.report.tests_cached, 0);
    assert_eq!(
        edited.report.failed,
        PAIRS * 2,
        "{:?}",
        edited.report.results
    );
}

#[tokio::test]
async fn resolved_typing_eval_reruns_when_the_imported_type_changes() {
    let Some(python) = test_python() else {
        return;
    };

    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    let dependency = repo.join("dependency.py");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    let native_annotation = "class NativeMeta(type):\n    pass\n\nclass Model(metaclass=NativeMeta):\n    expected = True\n";
    write_text(
        &dependency,
        &format!("VALUE_TYPE = str\n\n{native_annotation}"),
    );
    write_text(
        &repo.join("test_resolved.py"),
        r#"import typing
from dependency import VALUE_TYPE

def test_resolved():
    result = typing._eval_type(
        VALUE_TYPE,
        {},
        {},
    )
    assert result is str
"#,
    );
    write_text(
        &repo.join("test_forwarding.py"),
        r#"import sys
import typing
from dependency import Model, VALUE_TYPE

def _eval_type(value, globals_, locals_, type_params=None):
    if sys.version_info >= (3, 14):
        return typing._eval_type(value, globals_, locals_, type_params=type_params)
    elif sys.version_info >= (3, 13):
        return typing._eval_type(value, globals_, locals_, type_params=type_params)
    return typing._eval_type(
        value, globals_, locals_
    )

def test_forwarding():
    result = _eval_type(VALUE_TYPE, {}, {}, None)
    assert result is str
    model = _eval_type(Model, {}, {}, None)
    assert model.expected is True
"#,
    );
    write_text(
        &repo.join("test_metaclass.py"),
        r#"import typing
from dependency import Model

def test_native_lookup():
    result = typing._eval_type(Model, {}, {})
    assert result.expected is True
"#,
    );
    write_text(
        &repo.join("test_custom_lookup.py"),
        r#"import typing

class CustomMeta(type):
    @property
    def __class__(cls):
        return type

class Model(metaclass=CustomMeta):
    expected = True

def test_custom_lookup():
    result = typing._eval_type(Model, {}, {})
    assert result.expected is True
"#,
    );

    write_text(
        &repo.join("test_forward.py"),
        r#"import typing
from dependency import VALUE_TYPE

def evaluate(value, globalns):
    return typing._eval_type(
        value,
        globalns,
        {},
    )

def test_forward():
    globalns = {"VALUE_TYPE": VALUE_TYPE}
    assert evaluate(VALUE_TYPE, globalns) is str
    assert evaluate(typing.ForwardRef("VALUE_TYPE"), globalns) is str
"#,
    );
    write_text(
        &repo.join("test_rebound.py"),
        r#"import typing
from dependency import VALUE_TYPE

def identity(value, globalns, localns):
    return value

def test_rebound(monkeypatch):
    monkeypatch.setattr(typing, "_eval_type", identity)
    result = typing._eval_type(VALUE_TYPE, {}, {})
    assert result is str
"#,
    );
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert 6 * 7 == 42\n",
    );
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.passed, 7);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    let outcome = |report: &pyrn_runner::protocol::RunReport, nodeid: &str| {
        report
            .results
            .iter()
            .find(|row| row.nodeid == nodeid)
            .expect("case outcome")
            .outcome
    };
    assert_eq!(
        outcome(&warm.report, "test_resolved.py::test_resolved"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&warm.report, "test_forwarding.py::test_forwarding"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&warm.report, "test_metaclass.py::test_native_lookup"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&warm.report, "test_custom_lookup.py::test_custom_lookup"),
        TestOutcome::Passed
    );
    assert!(warm.report.traces.iter().any(|trace| {
        trace.nodeid == "test_custom_lookup.py::test_custom_lookup"
            && trace.taint_reasons.iter().any(|reason| {
                reason == "dynamic:reflect_symbol:test_custom_lookup.py::test_custom_lookup"
            })
    }));
    assert_eq!(
        outcome(&warm.report, "test_forward.py::test_forward"),
        TestOutcome::Passed
    );
    assert!(warm.report.traces.iter().any(|trace| {
        trace.nodeid == "test_forward.py::test_forward"
            && trace
                .taint_reasons
                .iter()
                .any(|reason| reason == "dynamic:reflect_symbol:test_forward.py::evaluate")
    }));
    assert_eq!(
        outcome(&warm.report, "test_rebound.py::test_rebound"),
        TestOutcome::Passed
    );
    assert!(warm.report.traces.iter().any(|trace| {
        trace.nodeid == "test_rebound.py::test_rebound"
            && trace
                .taint_reasons
                .iter()
                .any(|reason| reason == "dynamic:reflect_symbol:test_rebound.py::test_rebound")
    }));

    write_text(
        &dependency,
        &format!(
            "VALUE_TYPE = int\n\n{}",
            native_annotation.replace("True", "False")
        ),
    );
    let edited = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("edited dependency");
    assert_eq!(
        outcome(&edited.report, "test_resolved.py::test_resolved"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&edited.report, "test_forwarding.py::test_forwarding"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&edited.report, "test_metaclass.py::test_native_lookup"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&edited.report, "test_forward.py::test_forward"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&edited.report, "test_rebound.py::test_rebound"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&edited.report, "test_independent.py::test_independent"),
        TestOutcome::Cached
    );
}

#[tokio::test]
async fn imported_typing_eval_checks_live_bindings_and_annotation_edits() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dependency = repo.join("field_type.py");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(&dependency, "FIELD = int\n");
    // Preserve the loop, exception handler and jump into the three-argument
    // call used by Pydantic v1 on the reviewed CPython interpreter.
    write_text(
        &repo.join("evaluation.py"),
        r#"import sys
from typing import ForwardRef, _eval_type

def resolve_annotations(fields, base_globals=None):
    resolved = {}
    for name, value in fields.items():
        if isinstance(value, str):
            value = ForwardRef(value, is_argument=False, is_class=True)
        try:
            if sys.version_info >= (3, 13):
                value = _eval_type(value, base_globals, None, type_params=())
            else:
                value = _eval_type(value, base_globals, None)
        except NameError:
            pass
        resolved[name] = value
    return resolved
"#,
    );
    write_text(
        &repo.join("test_reader.py"),
        r#"from evaluation import resolve_annotations
from field_type import FIELD

def test_reader():
    assert resolve_annotations({"key": FIELD})["key"] is int
"#,
    );
    write_text(
        &repo.join("test_controls.py"),
        r#"import typing
import pytest
import evaluation

@pytest.mark.parametrize("change", ["import", "module", "positional", "keyword"])
def test_changed_binding(change, monkeypatch):
    def replacement(value, globalns, localns):
        return bytes

    with monkeypatch.context() as patch:
        if change == "import":
            patch.setattr(evaluation, "_eval_type", replacement)
        elif change == "module":
            patch.setattr(typing, "_eval_type", replacement)
        elif change == "positional":
            patch.setattr(typing._eval_type, "__defaults__", ((),))
        elif typing._eval_type.__kwdefaults__ is not None:
            patch.setitem(typing._eval_type.__kwdefaults__, "recursive_guard", frozenset({"x"}))
        else:
            patch.setattr(typing._eval_type, "__kwdefaults__", {})
        result = evaluation.resolve_annotations({"key": int})
    assert result["key"] is (bytes if change == "import" else int)

def test_mixed():
    result = evaluation.resolve_annotations({"key": int, "other": "Other"}, {"Other": bytes})
    assert result == {"key": int, "other": bytes}
"#,
    );
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("collect imported evaluator cases");
    assert_eq!(cold.report.passed, 7, "{:?}", cold.report.results);
    let warm = run().await.expect("reuse only resolved annotations");
    let outcomes = |report: &pyrn_runner::protocol::RunReport| {
        report
            .results
            .iter()
            .map(|r| (r.nodeid.clone(), r.outcome))
            .collect::<BTreeMap<_, _>>()
    };
    let reader = "test_reader.py::test_reader";
    let independent = "test_independent.py::test_independent";
    let cached = outcomes(&warm.report);
    assert_eq!(
        cached[reader],
        TestOutcome::Passed,
        "{:?}",
        warm.report.traces
    );
    assert_eq!(cached[independent], TestOutcome::Cached);
    for name in [
        "test_changed_binding[import]",
        "test_changed_binding[module]",
        "test_changed_binding[positional]",
        "test_changed_binding[keyword]",
        "test_mixed",
    ] {
        let nodeid = format!("test_controls.py::{name}");
        assert_eq!(cached[&nodeid], TestOutcome::Passed, "{nodeid}");
        for report in [&cold.report, &warm.report] {
            assert!(
                report.traces.iter().any(|t| {
                    t.nodeid == nodeid
                        && t.taint_reasons.iter().any(|reason| {
                            reason == "dynamic:reflect_symbol:evaluation.py::resolve_annotations"
                        })
                }),
                "missing imported evaluator fallback for {nodeid}: {:?}",
                report.traces
            );
        }
    }
    write_text(&dependency, "FIELD = bytes\n");
    let edited = run().await.expect("change the imported type");
    let after = outcomes(&edited.report);
    assert_eq!(after[reader], TestOutcome::Failed);
    assert_eq!(after[independent], TestOutcome::Cached);
}

#[tokio::test]
async fn opaque_typing_eval_reruns_even_when_an_alias_is_skipped() {
    let Some(python) = test_python() else {
        return;
    };
    let source = r#"import sys
from typing import Any, ForwardRef, _eval_type, get_type_hints

if sys.version_info < (3, 9):
    get_all_type_hints = get_type_hints
else:
    def get_all_type_hints(obj: Any, globalns: Any = None, localns: Any = None) -> Any:
        return get_type_hints(obj, globalns, localns, include_extras=True)

def resolve_annotations(fields, module_name):
    base_globals = None
    if module_name:
        try:
            module = sys.modules[module_name]
        except KeyError:
            pass
        else:
            base_globals = module.__dict__
    resolved = {}
    for name, value in fields.items():
        if isinstance(value, str):
            value = ForwardRef(value, is_argument=False, is_class=True)
        try:
            if sys.version_info >= (3, 13):
                value = _eval_type(value, base_globals, None, type_params=())
            else:
                value = _eval_type(value, base_globals, None)
        except NameError:
            pass
        resolved[name] = value
    return resolved
"#;
    // Keep the import evidence for each collection path on a separate worker.
    for (case, module) in [
        ("skipped", source.to_owned()),
        (
            "executed",
            source.replace("sys.version_info < (3, 9)", "True"),
        ),
        ("mixed", format!("{source}\nOTHER = get_type_hints\n")),
        (
            "eager",
            source.replace("globalns: Any = None", "globalns: Any = eval('None')"),
        ),
        ("reloaded", source.to_owned()),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let field = repo.join("field_type.py");
        write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
        write_text(&field, "FIELD = int\n");
        write_text(&repo.join("evaluation.py"), &module);
        if case == "reloaded" {
            write_text(
                &repo.join("conftest.py"),
                "import importlib\nimport evaluation\nimportlib.reload(evaluation)\n",
            );
        }
        write_text(
            &repo.join("test_reader.py"),
            r#"from evaluation import get_all_type_hints, resolve_annotations
from field_type import FIELD

def test_reader():
    assert resolve_annotations({"key": FIELD}, __name__)["key"] is int

def test_called():
    def endpoint(value: int):
        pass
    assert get_all_type_hints(endpoint)["value"] is int
"#,
        );
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo,
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                trace_granularity: "symbol".to_owned(),
                cache_dir: Some(tmp.path().join("cache")),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let mut env = clean_env();
        env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
        env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
        let run = || execute_unified_run_with_env(&opts, Some(&env));
        let cold = run().await.expect("collect version-dependent binding");
        assert_eq!(cold.report.passed, 2, "{case}: {:?}", cold.report.results);
        let warm = run().await.expect("check each imported binding");
        let outcome = |report: &pyrn_runner::protocol::RunReport, nodeid: &str| {
            report
                .results
                .iter()
                .find(|row| row.nodeid == nodeid)
                .expect(nodeid)
                .outcome
        };
        let reader = "test_reader.py::test_reader";
        let called = "test_reader.py::test_called";
        assert_eq!(outcome(&warm.report, called), TestOutcome::Passed, "{case}");
        // The observer tracks whole functions rather than selected branches.
        assert_eq!(outcome(&warm.report, reader), TestOutcome::Passed, "{case}");
        if case != "skipped" {
            continue;
        }
        for report in [&cold.report, &warm.report] {
            assert!(
                report.traces.iter().any(|t| {
                    t.nodeid == called
                        && t.taint_reasons.iter().any(|r| {
                            r == "dynamic:reflect_symbol:evaluation.py::get_all_type_hints"
                        })
                }),
                "missing wrapper warning: {:?}",
                report.traces
            );
        }
        write_text(&field, "FIELD = bytes\n");
        let edited = run().await.expect("edit the resolved annotation");
        assert_eq!(outcome(&edited.report, reader), TestOutcome::Failed);
    }
}

#[tokio::test]
async fn passive_encoder_registry_keeps_independent_export_and_tracks_source() {
    let Some(python) = test_python() else { return };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    let module = repo.join("encoders.py");
    let original = r#"def decimal_encoder(value):
    return float(value)

def status():
    return "ready"

ENCODERS = {"decimal": decimal_encoder}
"#;
    write_text(&module, original);
    for (name, source) in [
        (
            "test_dispatch",
            r#"from encoders import ENCODERS

def test_dispatch():
    assert ENCODERS["decimal"](1.5) == 1.5
"#,
        ),
        (
            "test_status",
            r#"from encoders import status

def test_status():
    assert status() == "ready"
"#,
        ),
        (
            "test_source",
            r#"import inspect
from encoders import decimal_encoder

def test_source():
    lines, first = inspect.getsourcelines(decimal_encoder)
    assert first == 1
    assert "return float(value)" in "".join(lines)
"#,
        ),
    ] {
        write_text(&repo.join(format!("tests/{name}.py")), source);
    }
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            targets: vec!["tests".to_owned()],
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let check = |report: &pyrn_runner::protocol::RunReport, name: &str, expected| {
        let nodeid = format!("tests/{name}.py::{name}");
        let row = report.results.iter().find(|r| r.nodeid == nodeid).unwrap();
        assert_eq!(row.outcome, expected, "{row:?}");
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.unwrap();
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    let warm = run().await.unwrap();
    assert_eq!(warm.report.tests_cached, 3, "{:?}", warm.report.results);

    write_text(&module, &format!("\n{original}"));
    let shifted = run().await.unwrap();
    check(&shifted.report, "test_source", TestOutcome::Failed);
    check(&shifted.report, "test_dispatch", TestOutcome::Cached);
    check(&shifted.report, "test_status", TestOutcome::Cached);

    write_text(&module, &original.replace("float(value)", "int(value)"));
    let edited = run().await.unwrap();
    check(&edited.report, "test_source", TestOutcome::Failed);
    check(&edited.report, "test_dispatch", TestOutcome::Failed);
    check(&edited.report, "test_status", TestOutcome::Cached);

    write_text(&module, &original.replace("ready", "changed"));
    let changed = run().await.unwrap();
    check(&changed.report, "test_status", TestOutcome::Failed);
}

#[tokio::test]
async fn passive_type_registries_rerun_when_an_imported_type_changes() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    let dependency = repo.join("dependency.py");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(&dependency, "EXTRA_TYPE = str\n");
    for (file, source) in [
        (
            "registry_set.py",
            r#"from types import CodeType
from dependency import EXTRA_TYPE

IMMUTABLE_TYPES = {CodeType, EXTRA_TYPE, int}

def accepts(value):
    value_type = type(value)
    return value_type in IMMUTABLE_TYPES
"#,
        ),
        (
            "registry_tuple.py",
            r#"import types
from dependency import EXTRA_TYPE

_function_like = (types.FunctionType, EXTRA_TYPE)

def accepts(value):
    return isinstance(value, _function_like)
"#,
        ),
        (
            "test_registry_set.py",
            "from registry_set import accepts\n\ndef test_set():\n    assert accepts('text')\n",
        ),
        (
            "test_registry_tuple.py",
            "from registry_tuple import accepts\n\ndef test_tuple():\n    assert accepts('text')\n",
        ),
        (
            "test_independent.py",
            "def test_independent():\n    assert 6 * 7 == 42\n",
        ),
        (
            "test_indirect_constructor.py",
            r#"from registry_tuple import accepts

def test_constructor():
    def original():
        return 7
    assert accepts(original)
    create_function = type(original)
    assert create_function(original.__code__, {})() == 7
"#,
        ),
    ] {
        write_text(&repo.join(file), source);
    }

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.passed, 4);
    // Resolving a dynamic function type is opaque even when the apparent
    // use is membership testing. Keep the independent file reusable.
    assert_eq!(cold.report.tests_tainted, 3);
    assert_eq!(cold.cache_seeded, 1);

    let set = "test_registry_set.py::test_set";
    let tuple = "test_registry_tuple.py::test_tuple";
    let independent = "test_independent.py::test_independent";
    let outcome = |report: &pyrn_runner::protocol::RunReport, nodeid: &str| {
        report
            .results
            .iter()
            .find(|row| row.nodeid == nodeid)
            .expect("case outcome")
            .outcome
    };
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    let indirect = "test_indirect_constructor.py::test_constructor";
    let check_reuse = |report: &pyrn_runner::RunReport, expected| {
        assert_eq!(report.tests_cached, 1, "{:?}", report.results);
        assert_eq!(outcome(report, independent), TestOutcome::Cached);
        assert_eq!(outcome(report, indirect), TestOutcome::Passed);
        for nodeid in [set, tuple] {
            assert_eq!(outcome(report, nodeid), expected, "{nodeid}");
        }
    };
    check_reuse(&warm.report, TestOutcome::Passed);
    write_text(&dependency, "EXTRA_TYPE = bytes\n");
    let edited = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("edited dependency");
    check_reuse(&edited.report, TestOutcome::Failed);

    write_text(&dependency, "EXTRA_TYPE = str\n");
    let restored = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("restore the original dependency");
    check_reuse(&restored.report, TestOutcome::Passed);
    let rewarmed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm the restored registry");
    check_reuse(&rewarmed.report, TestOutcome::Passed);

    // A newly added consumer can expose a registry even when its defining source is unchanged.
    write_text(
        &opts.run.project_root.join("test_constructor.py"),
        r#"from registry_tuple import _function_like

def test_constructor():
    create_function = _function_like[0]
    function = create_function((lambda: 7).__code__, {})
    assert function() == 7
"#,
    );
    for _ in 0..2 {
        let escaped = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .expect("run with an exposed registry");
        check_reuse(&escaped.report, TestOutcome::Passed);
        assert_eq!(
            outcome(&escaped.report, "test_constructor.py::test_constructor"),
            TestOutcome::Passed
        );
    }
}

#[tokio::test]
async fn previously_tainted_checkout_key_is_rebuilt_and_tracks_dependency_edits() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let dependency = repo.join("dependency.py");
    write_text(&dependency, "LABEL = eval(\"'ready'\")\n");
    write_text(
        &repo.join("test_dependency.py"),
        "from dependency import LABEL\n\ndef test_dependency():\n    assert 'test_dependency.py' in __file__\n    assert LABEL == 'ready'\n",
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let tainted = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("tainted run");
    assert_eq!(tainted.report.passed, 1);
    assert_eq!(tainted.report.tests_tainted, 1);
    assert_eq!(tainted.cache_seeded, 0);

    write_text(&dependency, "LABEL = 'ready'\n");
    let clean = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after removing taint");
    assert_eq!(clean.report.passed, 1);
    assert_eq!(clean.cache_seeded, 1);

    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.tests_cached, 1);

    write_text(&dependency, "LABEL = 'changed'\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after dependency edit");
    assert_eq!(changed.report.tests_cached, 0);
    assert_eq!(changed.report.failed, 1);
}

#[tokio::test]
async fn local_path_alias_allows_sibling_test_reuse_until_dependency_changes() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let dependency = repo.join("dependency.py");
    write_text(&dependency, "LABEL = 'ready'\n");
    write_text(
        &repo.join("paths.py"),
        concat!(
            "from pathlib import Path\n\n",
            "def unused_namespace_path():\n",
            "    package_path = Path('namespace')\n",
            "    return package_path\n\n",
            "def as_label(label):\n",
            "    package_path = label\n",
            "    return package_path\n\n",
            "class Bag(dict):\n",
            "    def __init__(self, value):\n",
            "        super().__init__(value=value)\n\n",
            "    def load(self, source, name):\n",
            "        self[name] = getattr(source, name)\n",
        ),
    );
    write_text(
        &repo.join("test_paths.py"),
        concat!(
            "from dependency import LABEL\nfrom paths import Bag, as_label\n\n",
            "def test_label():\n",
            "    assert Bag(as_label(LABEL))['value'] == 'ready'\n",
        ),
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(tmp.path().join("cache")),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(cold.report.exit_code, 0);
    assert_eq!(cold.cache_seeded, 1, "{:?}", cold.report.bottlenecks);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(warm.report.exit_code, 0);
    assert_eq!(warm.report.tests_cached, 1);
    assert_eq!(warm.report.results[0].outcome, TestOutcome::Cached);

    write_text(&dependency, "LABEL = 'changed'\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(changed.report.exit_code, 1, "{:?}", changed.report.results);
    assert_eq!(changed.report.tests_cached, 0);
    assert_eq!(changed.report.results[0].outcome, TestOutcome::Failed);
}

#[tokio::test]
async fn imported_worker_group_preserves_fixture_order_and_invalidates_cached_dependencies() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = ['tests']\nmarkers = ['xdist_group(name): worker affinity']\n",
    );
    write_text(&repo.join("tests/__init__.py"), "");
    write_text(
        &repo.join("tests/marks.py"),
        "import pytest\nworkdir_lock = pytest.mark.xdist_group('workdir_lock')\n",
    );
    for name in ["alpha", "beta"] {
        let decorator = if name == "alpha" {
            "@workdir_lock"
        } else {
            "@workdir_lock()"
        };
        write_text(
            &repo.join(format!("tests/test_{name}.py")),
            &format!(
                r#"from pathlib import Path
from time import sleep

import pytest
from tests.marks import workdir_lock

@pytest.fixture(scope='module')
def workspace():
    path = Path('workspace.lock')
    with path.open('x', encoding='utf-8') as stream:
        stream.write('ready')
    try:
        sleep(0.2)
        yield path
    finally:
        path.unlink()

{decorator}
def test_owns_workspace(workspace):
    assert workspace.read_text(encoding='utf-8') == 'ready'
"#
            ),
        );
    }
    let dependency = repo.join("tests/dependency.py");
    write_text(&dependency, "LABEL = 'ready'\n");
    write_text(
        &repo.join("tests/test_label.py"),
        r#"import pytest
from tests.dependency import LABEL
from tests.marks import workdir_lock as in_workspace

@pytest.mark.parametrize('label', [pytest.param('ready', marks=in_workspace)])
def test_label(label):
    assert LABEL == label
"#,
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert 2 + 2 == 4\n",
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(2),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    let grouped: Vec<_> = cold
        .report
        .results
        .iter()
        .filter(|row| !row.nodeid.starts_with("tests/test_independent.py::"))
        .collect();
    assert_eq!(grouped.len(), 3);
    assert!(
        grouped
            .iter()
            .all(|row| row.worker_id == grouped[0].worker_id)
    );
    assert!(cold.report.results.iter().any(|row| {
        row.nodeid.starts_with("tests/test_independent.py::")
            && row.worker_id != grouped[0].worker_id
    }));

    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    // The two workspace owners rerun. Their grouped consumer has to run
    // with them while the unrelated file retains its cache entry.
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid.ends_with("::test_independent") && row.outcome == TestOutcome::Cached
    }));
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid == "tests/test_label.py::test_label[ready]" && row.outcome == TestOutcome::Passed
    }));

    write_text(&dependency, "LABEL = 'changed'\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after dependency edit");
    assert_eq!(changed.report.exit_code, 1, "{:?}", changed.report.results);
    assert!(changed.report.results.iter().any(|row| {
        row.nodeid == "tests/test_label.py::test_label[ready]" && row.outcome == TestOutcome::Failed
    }));
}

#[tokio::test]
async fn installed_plugin_startup_disproves_tentative_groups_without_conftests() {
    use pyrn_core::config::PyrnConfig;
    use pyrn_runner::discovery::{
        DiscoveryOptions, ExplicitDiscoveryEnv, discover_test_files_with_cache_report,
    };

    let Some(python) = test_python() else { return };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let site = tmp.path().join("site-packages");
    let path = site.to_string_lossy();
    write_text(&site.join("devtools/__init__.py"), "");
    write_text(
        &site.join("devtools/pytest_plugin.py"),
        "import pytest\nfrom executing import registry\n@pytest.fixture\ndef sample(): return registry['answer']\n",
    );
    // Ordinary startup work in a transitive dependency, with no particular
    // release's filenames, hashes or implementation required for parallelism.
    write_text(
        &site.join("executing/__init__.py"),
        "from collections import UserDict\nclass Registry(UserDict): pass\nregistry = Registry(answer=7)\n",
    );
    write_text(&repo.join("tests/pkg/__init__.py"), "");
    for name in ["a", "b"] {
        write_text(
            &repo.join(format!("tests/pkg/test_{name}.py")),
            "def test_sample(sample): assert sample == 7\n",
        );
    }
    let args = vec!["-p".to_owned(), "devtools.pytest_plugin".to_owned()];
    let planned = discover_test_files_with_cache_report(
        &repo,
        &[],
        None,
        &PyrnConfig::load_from_dir(&repo),
        &DiscoveryOptions {
            extra_pytest_args: &args,
            ..Default::default()
        },
        &ExplicitDiscoveryEnv {
            disable_plugin_autoload: true,
            pythonpath: Some(&path),
            python_exe: Some(&python),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(planned.files.len(), 2);
    for file in planned.files {
        assert!(!file.package_fixture_roots.is_empty(), "{file:?}");
    }
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into());
    env.insert("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into());
    env.insert("PYTHONPATH".into(), path.into_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(2),
            cache_dir: Some(tmp.path().join("cache")),
            extra_pytest_args: args,
            ..RunConfig::default()
        },
        ..UnifiedRunOptions::default()
    };
    for (workers, grouped) in [(2, 0), (1, 2)] {
        if grouped > 0 {
            write_text(
                &repo.join("tests/pkg/conftest.py"),
                r#"import pytest
@pytest.fixture(scope="package", autouse=True)
def shared():
    with open("events", "a") as f:
        f.write("setup ")
        yield
        f.write("done ")
"#,
            );
        }
        let report = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .unwrap()
            .report;
        assert_eq!((report.exit_code, report.passed), (0, 2), "{report:?}");
        assert_eq!(report.workers_requested, workers, "{report:?}");
        assert_eq!(
            report
                .schedule_diagnostics
                .as_ref()
                .unwrap()
                .package_grouped_files,
            grouped,
            "{report:?}"
        );
        assert_eq!(
            report
                .worker_stats
                .iter()
                .filter(|w| w.tests_run > 0)
                .count(),
            workers
        );
    }
    assert_eq!(
        fs::read_to_string(repo.join("events")).unwrap(),
        "setup done "
    );
}

#[tokio::test]
async fn changing_an_installed_devtools_fixture_dependency_forces_a_rerun() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temp project");
    let repo = tmp.path().join("repo");
    let site_packages = tmp.path().join("site-packages");
    // A locally maintained variant at the installed entry point must still
    // be scanned, including fixture dependencies outside the entry point.
    write_text(&site_packages.join("devtools/__init__.py"), "");
    write_text(
        &site_packages.join("devtools/pytest_plugin.py"),
        "from .helper import sample\n",
    );
    let helper = site_packages.join("devtools/helper.py");
    write_text(
        &helper,
        "import pytest\n\n@pytest.fixture\ndef sample():\n    return 7\n",
    );
    write_text(&repo.join("tests/pkg/__init__.py"), "");
    for name in ["test_a", "test_b"] {
        write_text(
            &repo.join(format!("tests/pkg/{name}.py")),
            &format!("def {name}(sample):\n    assert sample == 7\n"),
        );
    }

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert(
        "PYTHONPATH".to_owned(),
        site_packages.to_string_lossy().into_owned(),
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(2),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(tmp.path().join("cache")),
            extra_pytest_args: vec!["-p".to_owned(), "devtools.pytest_plugin".to_owned()],
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 2, "{cold:?}");
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(warm.report.tests_cached, 2, "{warm:?}");

    write_text(
        &helper,
        "import pytest\n\n@pytest.fixture\ndef sample():\n    return 999\n",
    );
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(changed.report.exit_code, 1, "{:?}", changed.report.results);
    assert_eq!(changed.report.tests_cached, 0);
    assert_eq!(changed.report.results.len(), 2);
    assert!(
        changed
            .report
            .results
            .iter()
            .all(|result| result.outcome == TestOutcome::Failed),
        "{:?}",
        changed.report.results
    );
}

#[tokio::test]
async fn checkout_local_cache_reuses_passes_and_invalidates_changed_dependencies() {
    let Some(python) = test_python() else {
        return;
    };

    let cwd = std::env::current_dir().expect("test cwd");
    let tmp = tempfile::tempdir_in(&cwd).expect("tempdir in caller cwd");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    let dependency = repo.join("app/__init__.py");
    write_text(&dependency, "def value():\n    return 3\n");
    write_text(
        &repo.join("tests/test_app.py"),
        r#"from app import value

def test_depends_on_app():
    assert value() == 3
"#,
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert len('abc') == 3\n",
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(
                repo.strip_prefix(&cwd)
                    .expect("repo under the caller cwd")
                    .join(".pyrn-cache"),
            ),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let env = clean_env();
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert!(cold.report.traces.iter().any(|trace| {
        trace.nodeid.ends_with("::test_depends_on_app")
            && trace
                .executed_py_files
                .iter()
                .any(|file| file == "app/__init__.py")
    }));
    assert!(cold.report.traces.iter().all(|trace| {
        trace
            .executed_py_files
            .iter()
            .all(|file| !file.starts_with(".pyrn-cache/"))
    }));
    assert_eq!(cold.cache_seeded, 2, "{:?}", cold.report.traces);

    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);

    write_text(&dependency, "def value():\n    return 22\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after dependency edit");
    let outcomes: BTreeMap<_, _> = changed
        .report
        .results
        .iter()
        .map(|test| (test.nodeid.as_str(), test.outcome))
        .collect();
    assert_eq!(
        outcomes["tests/test_app.py::test_depends_on_app"],
        TestOutcome::Failed
    );
    assert_eq!(
        outcomes["tests/test_independent.py::test_independent"],
        TestOutcome::Cached
    );
}

#[tokio::test]
async fn loaded_module_root_reruns_after_a_config_asset_changes() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    #[cfg(windows)]
    let repo = tmp.path().join("repo");
    #[cfg(not(windows))]
    let repo = tmp
        .path()
        .canonicalize()
        .expect("canonical temporary directory")
        .join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    write_text(&repo.join("app/__init__.py"), "");
    write_text(
        &repo.join("app/root_path.py"),
        r#"import os
import sys


def get_root_path(import_name):
    mod = sys.modules.get(import_name)
    if mod is not None and hasattr(mod, '__file__') and mod.__file__ is not None:
        return os.path.dirname(os.path.abspath(mod.__file__))
    raise AssertionError("expected an already loaded module")
"#,
    );
    write_text(
        &repo.join("tests/test_primary.py"),
        r#"import gc
from pathlib import Path

from app.root_path import get_root_path


def test_config():
    # A GC interruption has its own fallback and is unrelated to the asset edit.
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        root = get_root_path(__name__)
    finally:
        if gc_was_enabled:
            gc.enable()
    assert (Path(root) / 'config.txt').read_text() == 'original'
"#,
    );
    let asset = "tests/config.txt";
    write_text(&repo.join(asset), "original");

    let mut env = clean_env();
    env.insert("PYTHONPATH".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let primary = "tests/test_primary.py::test_config";
    let outcome = |report: &pyrn_runner::protocol::RunReport, nodeid: &str| {
        report
            .results
            .iter()
            .find(|row| row.nodeid == nodeid)
            .expect(nodeid)
            .outcome
    };
    let execute = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = execute().await.expect("cold config reads");
    assert_eq!(cold.report.passed, 1, "{:?}", cold.report.results);
    assert!(
        cold.report.traces.iter().any(|trace| {
            trace.nodeid == primary && trace.read_assets.iter().any(|path| path == asset)
        }),
        "missing config read: {:?}",
        cold.report.traces
    );
    let warm = execute().await.expect("warm config reads");
    // A computed lookup in sys.modules requires a fresh execution.
    assert_eq!(outcome(&warm.report, primary), TestOutcome::Passed);
    assert!(!warm.report.trace_reflect_lines_verified);
    write_text(&repo.join(asset), "edited");
    let changed = execute().await.expect("run after editing a config asset");
    assert_eq!(outcome(&changed.report, primary), TestOutcome::Failed);

    write_text(
        &repo.join("tests/test_replaced_file.py"),
        r#"from pathlib import Path
import sys

from app.root_path import get_root_path


def test_replaced_file(monkeypatch):
    redirected = Path(__file__).with_name("redirected")
    monkeypatch.setattr(sys.modules[__name__], "__file__", str(redirected / "module.py"))
    assert (Path(get_root_path(__name__)) / "config.txt").read_text() == "redirected"
"#,
    );
    write_text(
        &repo.join("tests/redirected/module.py"),
        "# alternate module path\n",
    );
    write_text(&repo.join("tests/redirected/config.txt"), "redirected");
    let mut negative_opts = opts;
    negative_opts.run.targets = vec!["tests/test_replaced_file.py".to_owned()];
    negative_opts.run.cache_dir = Some(tmp.path().join("replaced-file-cache"));
    let negative = "tests/test_replaced_file.py::test_replaced_file";
    for _ in 0..2 {
        let run = execute_unified_run_with_env(&negative_opts, Some(&env))
            .await
            .expect("run the replaced module path control");
        assert_eq!(outcome(&run.report, negative), TestOutcome::Passed);
        assert!(
            run.report.traces.iter().any(|trace| {
                trace.nodeid == negative
                    && trace.taint_reasons.iter().any(|reason| {
                        reason == "dynamic:reflect_symbol:app/root_path.py::get_root_path"
                    })
            }),
            "missing reflection fallback: {:?}",
            run.report.traces
        );
    }
}

#[tokio::test]
async fn cwd_abspath_reruns_after_asset_change_and_preserves_independent_hit() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_text(
        &repo.join("app/__init__.py"),
        r#"import os

try:
    ROOT = os.path.abspath(os.getcwd())
except FileNotFoundError:
    ROOT = ""
"#,
    );
    write_text(
        &repo.join("tests/test_version.py"),
        r#"from pathlib import Path
from app import ROOT

def test_version():
    assert (Path(ROOT) / "VERSION").read_text() == "first\n"
"#,
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert 1 + 1 == 2\n",
    );
    write_text(&repo.join("VERSION"), "first\n");

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let env = clean_env();
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert!(!cold.report.trace_cwd_abspath_verified);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    let version = warm
        .report
        .results
        .iter()
        .find(|test| test.nodeid == "tests/test_version.py::test_version")
        .expect("version test outcome");
    assert_eq!(version.outcome, TestOutcome::Passed);
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);

    write_text(&repo.join("VERSION"), "second\n");
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after asset edit");
    let outcomes: BTreeMap<_, _> = changed
        .report
        .results
        .iter()
        .map(|test| (test.nodeid.as_str(), test.outcome))
        .collect();
    assert_eq!(
        outcomes["tests/test_version.py::test_version"],
        TestOutcome::Failed
    );
    assert_eq!(
        outcomes["tests/test_independent.py::test_independent"],
        TestOutcome::Cached
    );

    #[cfg(windows)]
    {
        // Even with a temporary path implementation, retain the input file.
        write_text(&repo.join("VERSION"), "first\n");
        write_text(
            &repo.join("app/__init__.py"),
            r#"import os

original_fullpath = os.path._getfullpathname
try:
    os.path._getfullpathname = lambda path: original_fullpath(path)
    ROOT = os.path.abspath(os.getcwd())
finally:
    os.path._getfullpathname = original_fullpath
"#,
        );
        let rebound = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .expect("run with rebound Windows path function");
        assert_eq!(rebound.report.exit_code, 0, "{:?}", rebound.report.results);
        assert!(
            rebound.report.traces.is_empty(),
            "cache-only warm run skips monitoring on permanently tainted remaining unit: {:?}",
            rebound.report.traces
        );
        let mut traced_opts = opts.clone();
        traced_opts.run.trace = true;
        let rebound_traced = execute_unified_run_with_env(&traced_opts, Some(&env))
            .await
            .expect("explicit trace run with rebound Windows path function");
        assert_eq!(
            rebound_traced.report.exit_code, 0,
            "{:?}",
            rebound_traced.report.results
        );
        let version_trace = rebound_traced
            .report
            .traces
            .iter()
            .find(|trace| trace.nodeid == "tests/test_version.py::test_version")
            .expect("trace for the path-dependent test");
        assert!(
            version_trace.read_assets.iter().any(|p| p == "VERSION"),
            "{version_trace:?}"
        );
        assert!(!rebound_traced.report.trace_cwd_abspath_verified);
        let rebound_warm = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .expect("repeat with rebound Windows path function");
        assert_eq!(
            rebound_warm.report.exit_code, 0,
            "{:?}",
            rebound_warm.report.results
        );
        assert!(rebound_warm.report.results.iter().any(|row| {
            row.nodeid == "tests/test_version.py::test_version"
                && row.outcome == TestOutcome::Passed
        }));
    }
}

#[tokio::test]
async fn direct_and_indirect_parameter_changes_invalidate_results() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    write_text(&repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n");
    write_text(
        &repo.join("tests/test_params.py"),
        r#"import pytest

@pytest.fixture(name="provided")
def get_direct_param_fixture_func(request):
    return request.param

@pytest.mark.parametrize(("current_version", "bump"), [(1, 2), (2, 3)])
def test_direct(current_version, bump):
    assert current_version + 1 == bump

@pytest.mark.parametrize("provided", [3], indirect=True)
def test_indirect(provided):
    assert provided == 3

@pytest.mark.parametrize("shared", [4], scope="module")
def test_shared(shared):
    assert shared == 4
"#,
    );
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            fast_path: false,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("collect direct and indirect fixtures");
    assert_eq!(cold.report.passed, 4, "{:?}", cold.report.results);
    assert_eq!(cold.report.traces.len(), 4);
    // No inference about private pytest fixture classes or per-item bytecode.
    for trace in &cold.report.traces {
        assert!(trace.verified_direct_params.is_empty(), "{trace:?}");
    }
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    // The cache counts one base nodeid for both direct parameter variants.
    assert_eq!(warm.report.tests_cached, 3, "{:?}", warm.report.results);
    assert_eq!(warm.report.passed, 0);
    let path = opts.run.project_root.join("tests/test_params.py");
    let source = std::fs::read_to_string(&path).unwrap();
    let changed = source
        .replace("(2, 3)", "(2, 4)")
        .replace("[3], indirect", "[33], indirect")
        .replace("[4], scope", "[44], scope");
    write_text(&path, &changed);
    let edited = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(edited.report.failed, 3, "{:?}", edited.report.results);
    assert_eq!(edited.report.exit_code, 1);
}

#[tokio::test]
async fn private_leaf_import_keeps_cli_cached_across_shared_config_edit() {
    check_leaf_imports_after_edits(false).await;
}

#[tokio::test]
async fn batched_leaf_imports_keep_independent_hits_across_shared_config_edit() {
    check_leaf_imports_after_edits(true).await;
}

async fn check_leaf_imports_after_edits(batched: bool) {
    let Some(python) = test_python() else {
        return;
    };

    const CLI: &str = "tests/test_z_cli.py::test_version";
    const OTHER: &str = "tests/test_z_other.py::test_label";
    // Two workers produce six equal cold batches for twelve small files.
    // The last pair imports only example helpers. The other five pairs
    // read a shared setting while importing the application.
    let (files, per_file, independent) = if batched { (10, 1, 2) } else { (4, 10, 1) };
    let readers = files * per_file;
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    let config = repo.join("data/mode.txt");
    write_text(&config, "ready\n");
    write_text(
        &repo.join("settings.py"),
        "with open('data/mode.txt', encoding='utf-8') as stream:\n    MODE = stream.read().strip()\n",
    );
    // The singleton control has five whole files below the batching threshold.
    // Its ten-test readers would otherwise run before the CLI.
    let mut reader = if batched {
        write_text(&repo.join("app.py"), "from settings import MODE\n");
        String::from("from app import MODE\n")
    } else {
        String::from("from settings import MODE\n")
    };
    for i in 0..per_file {
        reader.push_str(&format!(
            "\ndef test_mode_{i}():\n    assert MODE == 'ready'\n"
        ));
    }
    for i in 0..files {
        write_text(&repo.join(format!("tests/test_reader_{i}.py")), &reader);
    }
    if batched {
        write_text(&repo.join("examples/__init__.py"), "");
        write_text(&repo.join("examples/text.py"), "def label(): return 'ok'\n");
        write_text(
            &repo.join("tests/test_z_other.py"),
            "from examples.text import label\n\ndef test_label(): assert label() == 'ok'\n",
        );
    }
    let helper = repo.join("cli_helper.py");
    write_text(&helper, "def version():\n    return '1.0'\n");
    write_text(
        &repo.join("tests/test_z_cli.py"),
        "from cli_helper import version\n\ndef test_version():\n    assert version() == '1.0'\n",
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(2),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("cold run without timings");
    assert_eq!(
        cold.report.passed,
        readers + independent,
        "{:?}",
        cold.report.results
    );
    assert!(cold.report.trace_symbols_verified);
    let schedule = cold.report.schedule_diagnostics.as_ref().expect("schedule");
    assert_eq!(schedule.worker_budget, 2);
    assert_eq!(schedule.scheduled_units, if batched { 6 } else { 5 });
    assert_eq!(schedule.largest_unit_files, independent);
    assert_eq!(cold.cache_seeded, readers + independent);
    assert_eq!(cold.report.traces.len(), readers + independent);
    let warm = run().await.expect("warm run");
    assert_eq!(
        warm.report.tests_cached,
        readers + independent,
        "{:?}",
        warm.report.results
    );

    write_text(&config, "changed\n");
    let changed = run().await.expect("edit shared import input");
    assert_eq!(
        changed.report.failed, readers,
        "{:?}",
        changed.report.results
    );
    assert_eq!(changed.report.tests_cached, independent);
    assert!(
        changed
            .report
            .results
            .iter()
            .any(|row| { row.nodeid == CLI && row.outcome == TestOutcome::Cached })
    );
    for trace in &cold.report.traces {
        assert_eq!(
            trace.read_assets.iter().any(|path| path == "data/mode.txt"),
            trace.nodeid != CLI && trace.nodeid != OTHER,
            "{trace:?}"
        );
    }

    write_text(&helper, "def version():\n    return 'changed'\n");
    let edited = run().await.expect("edit the CLI helper");
    assert_eq!(edited.report.tests_cached, independent - 1);
    assert!(
        edited
            .report
            .results
            .iter()
            .any(|row| row.nodeid == CLI && row.outcome == TestOutcome::Failed)
    );
    if batched {
        assert!(
            edited
                .report
                .results
                .iter()
                .any(|row| row.nodeid == OTHER && row.outcome == TestOutcome::Cached)
        );
    }
}

fn external_import_run(tmp: &Path) -> Option<(UnifiedRunOptions, BTreeMap<String, String>)> {
    let python = test_python()?;
    let mut env = clean_env();
    env.insert(
        "PYTHONPATH".into(),
        tmp.join("packages").to_string_lossy().into_owned(),
    );
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into());
    env.insert("PYTEST_PLUGINS".into(), ENV_REMOVE_SENTINEL.into());
    env.insert("APP_PROBE_MODE".into(), "ready".into());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: tmp.join("repo"),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(tmp.join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    Some((opts, env))
}

#[tokio::test]
async fn native_pickle_options_cannot_hide_metadata_callbacks() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((mut opts, env)) = external_import_run(tmp.path()) else {
        return;
    };
    opts.run.trace_granularity = "symbol".into();
    let repo = &opts.run.project_root;
    write_text(&repo.join(".gitignore"), "flag\n");
    write_text(
        &tmp.path().join("packages/codec_helper.py"),
        r#"import _pickle
import os
import pickle
from functools import partial

def token():
    return pickle.dumps(42, 2)

def by_native_option(option):
    probe = os.stat
    try:
        pickle.dumps(42, 2, fix_imports=option)
    except FileNotFoundError:
        return False
    except TypeError:
        # stat returned a stat_result rather than bool.
        return True
    raise AssertionError(probe)

def resolve():
    return os.stat

def replaced():
    import os, stat
    original = _pickle.dumps
    try:
        _pickle.dumps = max
        _pickle.dumps("flag", "flag", key=resolve())
    except FileNotFoundError:
        return False
    finally:
        _pickle.dumps = original
    return True

class Value(int):
    def __reduce__(self):
        os.stat("flag")
        return int, (42,)

class Protocol:
    def __index__(self):
        os.stat("flag")
        return 2

class FixImports:
    def __bool__(self):
        os.stat("flag")
        return True

def by_value():
    try:
        pickle.dumps(Value(42), 2)
    except FileNotFoundError:
        return False
    return True

def by_protocol():
    try:
        pickle.dumps(42, Protocol())
    except FileNotFoundError:
        return False
    return True

def by_option():
    try:
        pickle.dumps(42, 2, fix_imports=FixImports())
    except FileNotFoundError:
        return False
    return True
"#,
    );
    write_text(
        &repo.join("tests/test_codec.py"),
        r#"import codec_helper as codec

def test_token(): assert codec.token()
def test_native():
        import os
        from functools import partial
        class NativeOption:
            __bool__ = staticmethod(partial(os.stat, "flag"))
        assert not codec.by_native_option(NativeOption())
def test_unrelated(): assert True
def test_replacement(): assert not codec.replaced()
def test_reducer(): assert not codec.by_value()
def test_protocol(): assert not codec.by_protocol()
def test_option(): assert not codec.by_option()
"#,
    );
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(cold.report.passed, 7, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 2, "{:?}", cold.report.traces);
    for changed in [false, true] {
        if changed {
            write_text(&repo.join("flag"), "present");
        }
        let run = execute_unified_run_with_env(&opts, Some(&env))
            .await
            .unwrap();
        assert_eq!(run.report.tests_cached, 2, "{:?}", run.report.results);
        assert_eq!(run.report.results.len(), 7);
        for row in &run.report.results {
            let expected = match row.nodeid.rsplit("::").next().unwrap() {
                "test_token" | "test_unrelated" => TestOutcome::Cached,
                _ if changed => TestOutcome::Failed,
                _ => TestOutcome::Passed,
            };
            assert_eq!(row.outcome, expected, "{row:?}");
        }
    }
}

#[tokio::test]
async fn cache_inputs_external_module_body_tracks_env_files_and_retained_handles() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((opts, env)) = external_import_run(tmp.path()) else {
        return;
    };
    let repo = &opts.run.project_root;
    let packages = tmp.path().join("packages");
    write_text(&repo.join("mode.txt"), "ready");
    write_text(&repo.join("stream.txt"), "ready");
    write_text(
        &packages.join("remote_settings.py"),
        r#"import os
from pathlib import Path
MODE = os.getenv("APP_PROBE_MODE")
TEXT = Path("mode.txt").read_text()
STREAM = open("stream.txt", encoding="utf-8")
"#,
    );
    // The second unit gets the same module from sys.modules, without a second open.
    for package in ["first", "second"] {
        let dir = repo.join("tests").join(package);
        write_text(&dir.join("__init__.py"), "");
        write_text(
            &dir.join("conftest.py"),
            "import pytest\n@pytest.fixture(scope='package')\ndef expected():\n    return 'ready'\n",
        );
        write_text(
            &dir.join("test_mode.py"),
            r#"from remote_settings import MODE, TEXT, STREAM

def test_mode(expected):
    STREAM.seek(0)
    assert MODE == TEXT == STREAM.read() == expected
"#,
        );
    }
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 2, "{:?}", cold.report.traces);
    assert!(
        cold.report
            .worker_stats
            .iter()
            .any(|w| w.units_run == 2 && w.restarts == 0)
    );
    for trace in &cold.report.traces {
        assert!(
            trace.env_vars_read.iter().any(|k| k == "APP_PROBE_MODE"),
            "{trace:?}"
        );
        for file in ["mode.txt", "stream.txt"] {
            assert!(trace.read_assets.iter().any(|p| p == file), "{trace:?}");
        }
    }
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);
    for input in ["APP_PROBE_MODE", "mode.txt", "stream.txt"] {
        let mut changed = env.clone();
        if input == "APP_PROBE_MODE" {
            changed.insert(input.into(), "changed".into());
        } else {
            write_text(&repo.join(input), "changed");
        }
        let run = execute_unified_run_with_env(&opts, Some(&changed))
            .await
            .unwrap();
        assert_eq!(run.report.failed, 2, "{input} {:?}", run.report.results);
        if input != "APP_PROBE_MODE" {
            write_text(&repo.join(input), "ready");
        }
    }
}

#[tokio::test]
async fn cache_inputs_deferred_external_handle_blocks_reuse_across_consumers() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((opts, env)) = external_import_run(tmp.path()) else {
        return;
    };
    let repo = &opts.run.project_root;
    let external = tmp.path().join("external.txt");
    write_text(&external, "ready");
    write_text(&repo.join("mode.txt"), "ready");
    write_text(
        &tmp.path().join("packages/remote_stream.py"),
        r#"import os
MODE = os.environ["APP_PROBE_MODE"]
with open("mode.txt") as handle:
    TEXT = handle.read()
STREAM = open("../external.txt", encoding="utf-8")
"#,
    );
    write_text(
        &repo.join("test_stream.py"),
        r#"import pytest

def test_stream():
    settings = pytest.importorskip("remote_stream")
    settings.STREAM.seek(0)
    assert settings.MODE == settings.TEXT == settings.STREAM.read()

def test_reuse():
    test_stream()
"#,
    );
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.unwrap();
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 0, "{:?}", cold.report.traces);
    for trace in &cold.report.traces {
        assert!(
            trace
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            "{trace:?}"
        );
        assert!(
            trace.env_vars_read.iter().any(|k| k == "APP_PROBE_MODE"),
            "{trace:?}"
        );
        assert!(
            trace.read_assets.iter().any(|p| p == "mode.txt"),
            "{trace:?}"
        );
    }

    let standalone = tmp.path().join("trace.json");
    // Match the worker's isolated temporary directory. The external file
    // represents persistent user data, outside pytest's scratch tree.
    let scratch = tmp.path().join("scratch");
    fs::create_dir(&scratch).unwrap();
    let path = std::env::join_paths([
        Path::new(env!("CARGO_MANIFEST_DIR")).join("python"),
        tmp.path().join("packages"),
    ])
    .unwrap();
    let output = Command::new(&opts.run.python_exe)
        .current_dir(repo)
        .envs(&env)
        .env("PYTHONPATH", path)
        .env("TMPDIR", &scratch)
        .env("TEMP", &scratch)
        .env("TMP", &scratch)
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_PLUGINS")
        .args([
            "-m",
            "pytest",
            "--rootdir=.",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
        ])
        .arg(&standalone)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let index = DynamicTraceIndex::load_json(&standalone).unwrap();
    assert_eq!(index.by_base_nodeid.len(), 2);
    for trace in index.by_base_nodeid.values() {
        assert!(trace.taint_reasons.contains("dynamic:external_file_read"));
        assert!(trace.env_vars_read.contains("APP_PROBE_MODE"));
        assert!(trace.read_assets.contains("mode.txt"));
    }
    write_text(&external, "changed");
    let changed = run().await.unwrap();
    assert_eq!(changed.report.failed, 2, "{:?}", changed.report.results);
}

#[tokio::test]
async fn cache_inputs_git_metadata_blocks_reuse_but_ordinary_imports_stay_cacheable() {
    let tmp = tempfile::tempdir().unwrap();
    let Some((opts, env)) = external_import_run(tmp.path()) else {
        return;
    };
    let repo = &opts.run.project_root;
    let packages = tmp.path().join("packages");
    write_text(&repo.join(".git/HEAD"), "ref: refs/heads/blue");
    write_text(&repo.join("mode.txt"), "blue");
    write_text(&packages.join("plain_module.py"), "COLOR = 'blue'\n");
    write_text(
        &repo.join("test_plain.py"),
        "from plain_module import COLOR\ndef test_plain():\n    assert open('mode.txt').read() == COLOR\n",
    );
    write_text(
        &repo.join("test_head.py"),
        "from pathlib import Path\ndef test_head():\n    assert Path('.git/HEAD').read_text().endswith('blue')\n",
    );
    write_text(
        &repo.join("test_head_import.py"),
        "with open('.git/HEAD') as f:\n    HEAD = f.read()\ndef test_import():\n    assert HEAD.endswith('blue')\n",
    );
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.unwrap();
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 1, "{:?}", cold.report.traces);
    for trace in &cold.report.traces {
        assert_eq!(
            trace
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            trace.nodeid.starts_with("test_head"),
            "{trace:?}"
        );
    }
    write_text(&repo.join(".git/HEAD"), "ref: refs/heads/pink");
    let changed = run().await.unwrap();
    assert_eq!(changed.report.failed, 2, "{:?}", changed.report.results);
    assert_eq!(
        changed.report.tests_cached, 1,
        "{:?}",
        changed.report.results
    );
}

#[tokio::test]
async fn shared_import_asset_invalidates_cached_results_across_worker_units() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\ntestpaths = [\"tests\"]\n",
    );
    write_text(
        &repo.join("inputs.py"),
        "with open('mode.txt', encoding='utf-8') as mode:\n    MODE = mode.read().strip()\n",
    );
    write_text(&repo.join("mode.txt"), "ready\n");
    // Package-scoped fixtures put the tests in separate units on one persistent worker.
    // After the first import, the second unit reads MODE from the already-loaded module.
    for package in ["first", "second"] {
        let dir = repo.join("tests").join(package);
        write_text(&dir.join("__init__.py"), "");
        write_text(
            &dir.join("conftest.py"),
            "import pytest\n@pytest.fixture(scope='package')\ndef expected():\n    return 'ready'\n",
        );
        write_text(
            &dir.join("test_mode.py"),
            "from inputs import MODE\ndef test_mode(expected):\n    assert MODE == expected\n",
        );
    }

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let env = clean_env();
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 2, "{:?}", cold.report.traces);
    assert!(
        cold.report.worker_stats.iter().any(|worker| {
            worker.units_run == 2 && worker.tests_run == 2 && worker.restarts == 0
        }),
        "{:?}",
        cold.report.worker_stats
    );
    assert_eq!(cold.report.traces.len(), 2);
    for trace in &cold.report.traces {
        assert!(
            trace.read_assets.iter().any(|path| path == "mode.txt"),
            "{:?}",
            trace
        );
    }

    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);

    write_text(&repo.join("mode.txt"), "changed\n");
    let edited = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after editing import dependency");
    assert_eq!(edited.report.exit_code, 1, "{:?}", edited.report.results);
    assert_eq!(edited.report.failed, 2, "{:?}", edited.report.results);
    assert_eq!(edited.report.tests_cached, 0, "{:?}", edited.report.results);
}

#[tokio::test]
async fn import_time_external_read_and_popen_taints_persist_across_worker_units_and_block_stale_cas()
 {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let ext_dir = tmp.path().join("external_state");
    fs::create_dir_all(&ext_dir).expect("ext_dir");

    let ext_conf = ext_dir.join("feature.conf");
    write_text(&ext_conf, "allow\n");
    let ext_conf_posix = ext_conf.to_string_lossy().replace('\\', "/");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("src/__init__.py"), "");
    // `src/ext_cfg.py` reads an external file at import time AND spawns a subprocess via `getattr`
    // (so static AST `call:subprocess.Popen` does not mask the dynamic collection taint check!).
    write_text(
        &repo.join("src/ext_cfg.py"),
        &format!(
            "import pathlib, subprocess, sys\nMODE = pathlib.Path({ext_conf_posix:?}).read_text(encoding='utf-8').strip()\n_p = getattr(subprocess, 'Popen')([sys.executable, '-c', 'pass'])\n_p.wait()\n"
        ),
    );

    // Put the two test files in separate `scope="package"` fixture subtrees so the scheduler
    // emits two distinct sequential `WorkUnit`s on our single persistent worker (`workers = Some(1)`).
    // Unit 1 imports `src.ext_cfg`; Unit 2 finds `src.ext_cfg` already cached in `sys.modules`!
    write_text(&repo.join("tests/pkg_a/__init__.py"), "");
    write_text(
        &repo.join("tests/pkg_a/conftest.py"),
        "import pytest\n@pytest.fixture(scope='package')\ndef pkg_a_fx():\n    return 1\n",
    );
    write_text(
        &repo.join("tests/pkg_a/test_01.py"),
        "import src.ext_cfg\ndef test_unit_one(pkg_a_fx):\n    assert pkg_a_fx == 1 and src.ext_cfg.MODE == 'allow'\n",
    );

    write_text(&repo.join("tests/pkg_b/__init__.py"), "");
    write_text(
        &repo.join("tests/pkg_b/conftest.py"),
        "import pytest\n@pytest.fixture(scope='package')\ndef pkg_b_fx():\n    return 2\n",
    );
    write_text(
        &repo.join("tests/pkg_b/test_02.py"),
        "import src.ext_cfg\ndef test_unit_two(pkg_b_fx):\n    assert pkg_b_fx == 2 and src.ext_cfg.MODE == 'allow'\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: both units pass, and BOTH Unit 1 and Unit 2 must carry import-time taints (0 seeded).
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.report.passed, 2);
    assert_eq!(
        out1.cache_seeded, 0,
        "neither Unit 1 nor Unit 2 may be seeded into CAS when shared module has import-time taints"
    );
    for nid in [
        "tests/pkg_a/test_01.py::test_unit_one",
        "tests/pkg_b/test_02.py::test_unit_two",
    ] {
        let tr = out1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == nid)
            .unwrap_or_else(|| panic!("missing trace for {nid}"));
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            "expected dynamic:external_file_read on {nid}, got {:?}",
            tr.taint_reasons
        );
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:subprocess.Popen"),
            "expected dynamic:subprocess.Popen on {nid}, got {:?}",
            tr.taint_reasons
        );
    }

    // Mutate external file outside repo -> Run 2 MUST re-execute BOTH units and fail!
    write_text(&ext_conf, "deny\n");
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run 2");
    assert_eq!(out2.report.exit_code, 1);
    assert_eq!(
        out2.report.failed, 2,
        "both Unit 1 and Unit 2 must re-run and fail when external file changes: {:?}",
        out2.report.results
    );
}

#[tokio::test]
async fn environ_iter_copy_and_environb_block_stale_cas_while_mock_patch_dict_stays_cacheable() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(
        &repo.join("tests/test_iter.py"),
        "import os\ndef test_scan_prefix():\n    hits = [k for k in os.environ if k.startswith('PYRN_ITER_GUARD_')]\n    assert hits == []\n",
    );
    write_text(
        &repo.join("tests/test_copy.py"),
        "import os\ndef test_snapshot_copy():\n    snap = os.environ.copy()\n    assert 'PYRN_COPY_GUARD_X' not in snap\n",
    );
    write_text(
        &repo.join("tests/test_patch_dict.py"),
        "import os\nfrom unittest import mock\ndef test_hermetic_patch_dict():\n    with mock.patch.dict(os.environ, {'PYRN_HERMETIC_KEY': 'ok'}, clear=True):\n        assert os.environ['PYRN_HERMETIC_KEY'] == 'ok'\n",
    );
    #[cfg(unix)]
    write_text(
        &repo.join("tests/test_environb.py"),
        "import os\ndef test_bytes_env():\n    assert os.environb.get(b'PYRN_BYTES_ENV_TEST', b'v1') == b'v1'\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            test_timeout_secs: 20,
            fast_path: true,
            extra_pytest_args: vec![
                "-p".to_owned(),
                "no:threadexception".to_owned(),
                "-p".to_owned(),
                "no:unraisableexception".to_owned(),
            ],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let mut env1 = clean_env();
    env1.insert(
        "PYRN_ITER_GUARD_1".to_owned(),
        ENV_REMOVE_SENTINEL.to_owned(),
    );
    env1.insert(
        "PYRN_COPY_GUARD_X".to_owned(),
        ENV_REMOVE_SENTINEL.to_owned(),
    );
    #[cfg(unix)]
    env1.insert("PYRN_BYTES_ENV_TEST".to_owned(), "v1".to_owned());

    let out1 = execute_unified_run_with_env(&make_opts(), Some(&env1))
        .await
        .expect("run 1");
    assert_eq!(out1.report.exit_code, 0);

    let iter_tr = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_iter.py::test_scan_prefix")
        .expect("iter trace");
    assert!(
        iter_tr
            .taint_reasons
            .contains(&"dynamic:environ_iter".to_owned()),
        "expected dynamic:environ_iter on test_iter: {:?}",
        iter_tr.taint_reasons
    );

    let copy_tr = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_copy.py::test_snapshot_copy")
        .expect("copy trace");
    assert!(
        copy_tr
            .taint_reasons
            .contains(&"dynamic:environ_iter".to_owned()),
        "expected dynamic:environ_iter on test_copy: {:?}",
        copy_tr.taint_reasons
    );

    let patch_res1 = out1
        .report
        .results
        .iter()
        .find(|r| r.nodeid == "tests/test_patch_dict.py::test_hermetic_patch_dict")
        .expect("patch_dict run 1 result");
    assert!(
        !patch_res1.fast_path,
        "test_hermetic_patch_dict must use the full pytest protocol"
    );
    let patch_tr = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid == "tests/test_patch_dict.py::test_hermetic_patch_dict")
        .expect("patch_dict trace");
    assert!(
        patch_tr.taint_reasons.is_empty(),
        "mock.patch.dict(os.environ, ..., clear=True) must NOT self-taint: {:?}",
        patch_tr.taint_reasons
    );
    assert!(
        patch_tr
            .env_vars_read
            .iter()
            .any(|k| k.eq_ignore_ascii_case("PYRN_HERMETIC_KEY")),
        "pytest execution must still record PYRN_HERMETIC_KEY: {:?}",
        patch_tr.env_vars_read
    );

    // Run 2: introduce `PYRN_ITER_GUARD_1=1` and `PYRN_COPY_GUARD_X=1` (and on Unix change `PYRN_BYTES_ENV_TEST=v2`).
    // `test_patch_dict` MUST hit CAS (`Cached`), while `test_iter`, `test_copy` (and `test_environb`) MUST re-run and fail!
    let mut env2 = clean_env();
    env2.insert("PYRN_ITER_GUARD_1".to_owned(), "1".to_owned());
    env2.insert("PYRN_COPY_GUARD_X".to_owned(), "1".to_owned());
    #[cfg(unix)]
    env2.insert("PYRN_BYTES_ENV_TEST".to_owned(), "v2".to_owned());

    let out2 = execute_unified_run_with_env(&make_opts(), Some(&env2))
        .await
        .expect("run 2");
    assert_eq!(out2.report.exit_code, 1);
    let patch_res = out2
        .report
        .results
        .iter()
        .find(|r| r.nodeid == "tests/test_patch_dict.py::test_hermetic_patch_dict")
        .expect("patch_dict result");
    assert_eq!(patch_res.outcome, TestOutcome::Cached);

    #[cfg(unix)]
    assert_eq!(out2.report.failed, 3);
    #[cfg(not(unix))]
    assert_eq!(out2.report.failed, 2);
}

#[tokio::test]
async fn subprocess_traces_keep_taints_and_observed_reads_without_arguments() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let embedded = tmp.path().join("embedded.json");
    let standalone = tmp.path().join("standalone.json");
    // Both the script and an opaque word happen to name real repository files.
    write_text(&repo.join("pass"), "unused");
    write_text(&repo.join("payload.txt"), "unused");
    write_text(&repo.join("observed.txt"), "ok");
    let probe = r#"import pathlib, subprocess, sys

def launch():
    assert pathlib.Path('observed.txt').read_text() == 'ok'
    argv = [sys.executable, '-c', 'pass', 'opaque-word', 'payload.txt', 'observed.txt']
    if sys.platform == 'win32':
        # Windows normally delivers one command-line string. Exercise list form too.
        sys.audit('subprocess.Popen', sys.executable, argv, None, None)
    subprocess.run(argv, check=True)
"#;
    write_text(
        &repo.join("test_collect.py"),
        &format!("{probe}\nlaunch()\ndef test_collect(): pass\n"),
    );
    write_text(
        &repo.join("test_call.py"),
        &format!("{probe}\ndef test_call(): launch()\n"),
    );
    let layout = CacheLayout::prepare(Some(&cache), SlotRole::Verify, &repo, &python, "")
        .expect("cache layout");
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            cache_dir: Some(cache),
            trace_granularity: "test".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        trace_out: Some(embedded.clone()),
        ..UnifiedRunOptions::default()
    };
    let result = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("embedded run");
    assert_eq!(result.report.passed, 2, "{:?}", result.report.results);
    assert_eq!(result.cache_seeded, 0);
    let report = serde_json::to_string(&result.report).expect("serialize detailed report");
    assert!(!report.contains("opaque-word"));

    let status = Command::new(&python)
        .current_dir(&repo)
        .env(
            "PYTHONPATH",
            Path::new(env!("CARGO_MANIFEST_DIR")).join("python"),
        )
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_PLUGINS")
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-granularity",
            "test",
            "--pyrn-trace-out",
        ])
        .arg(&standalone)
        .status()
        .expect("standalone run");
    assert!(status.success());

    for path in [
        embedded,
        standalone,
        layout.project_dir.join("dynamic_traces.json"),
    ] {
        let index = DynamicTraceIndex::load_json(&path).expect("load trace");
        for node in ["test_collect.py::test_collect", "test_call.py::test_call"] {
            let trace = &index.by_base_nodeid[node];
            assert!(
                trace.taint_reasons.contains("dynamic:subprocess.Popen"),
                "{path:?} {node}"
            );
            assert!(
                trace.read_assets.contains("observed.txt"),
                "{path:?} {node}"
            );
            for argument in ["-c", "pass", "opaque-word", "payload.txt"] {
                assert!(
                    !trace.read_assets.contains(argument),
                    "{path:?} {node} {argument}"
                );
            }
        }
    }
}

#[test]
fn standalone_pytest_pyrn_trace_plugin_captures_collection_imports_and_environ_iter() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let trace_out = tmp.path().join("standalone_trace.json");

    write_text(&repo.join("assets/boot.txt"), "ready\n");
    write_text(&repo.join("src/__init__.py"), "");
    write_text(
        &repo.join("src/boot_mod.py"),
        "import os, pathlib\nBOOT_DATA = (pathlib.Path(__file__).resolve().parents[1] / 'assets' / 'boot.txt').read_text(encoding='utf-8').strip()\nBOOT_FLAG = os.environ.get('PYRN_STANDALONE_BOOT_FLAG', 'default')\n",
    );
    write_text(
        &repo.join("src/iter_mod.py"),
        "import os\nALL_KEYS = [k for k in os.environ if k.startswith('PYRN_STANDALONE_')]\n",
    );
    write_text(
        &repo.join("tests/test_boot.py"),
        "import src.boot_mod\ndef test_boot_values():\n    assert src.boot_mod.BOOT_DATA == 'ready'\n",
    );
    write_text(
        &repo.join("tests/test_iter_col.py"),
        "import src.iter_mod\ndef test_iter_loaded():\n    assert isinstance(src.iter_mod.ALL_KEYS, list)\n",
    );

    let plugin_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let pypath = std::env::join_paths([plugin_dir.as_path(), repo.as_path()]).expect("join_paths");

    let mut command = Command::new(&python);
    command
        .current_dir(&repo)
        .env("PYTHONPATH", pypath)
        .env_remove("PYTEST_ADDOPTS")
        // On the second run the output file exists outside the checkout. Pin
        // pytest's root so it does not use that argument to rebase node IDs.
        .args([
            "-m",
            "pytest",
            "--rootdir=.",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            &trace_out.to_string_lossy(),
        ]);
    let status = command.status().expect("run standalone pytest_pyrn_trace");
    assert!(status.success(), "standalone pytest_pyrn_trace failed");

    let idx = DynamicTraceIndex::load_json(&trace_out).expect("load standalone trace json");
    let boot_agg = idx
        .by_base_nodeid
        .get("tests/test_boot.py::test_boot_values")
        .expect("boot trace entry");
    assert!(
        boot_agg.read_assets.contains("assets/boot.txt"),
        "expected collection-time assets/boot.txt read in standalone trace: {:?}",
        boot_agg.read_assets
    );
    assert!(
        boot_agg
            .env_vars_read
            .iter()
            .any(|k| k.eq_ignore_ascii_case("PYRN_STANDALONE_BOOT_FLAG")),
        "expected collection-time PYRN_STANDALONE_BOOT_FLAG in standalone trace: {:?}",
        boot_agg.env_vars_read
    );

    let iter_agg = idx
        .by_base_nodeid
        .get("tests/test_iter_col.py::test_iter_loaded")
        .expect("iter trace entry");
    assert!(
        iter_agg.taint_reasons.contains("dynamic:environ_iter"),
        "expected collection-time dynamic:environ_iter taint in standalone trace: {:?}",
        iter_agg.taint_reasons
    );

    assert!(
        command
            .arg("--pyrn-redact-trace-env")
            .status()
            .unwrap()
            .success()
    );
    let text = fs::read_to_string(&trace_out).unwrap();
    assert!(!text.contains("PYRN_STANDALONE_BOOT_FLAG"));
    assert!(!text.contains("env_vars_read"));
    let redacted = DynamicTraceIndex::from_json_str(&text).unwrap();
    let boot = &redacted.by_base_nodeid["tests/test_boot.py::test_boot_values"];
    assert!(boot.taint_reasons.contains("dynamic:redacted_env_v1"));
    assert!(boot.read_assets.contains("assets/boot.txt"));
    assert!(
        redacted.by_base_nodeid["tests/test_iter_col.py::test_iter_loaded"]
            .taint_reasons
            .contains("dynamic:environ_iter")
    );
}

#[tokio::test]
async fn symbol_trace_granularity_prunes_unused_functions_while_invalidating_constants_in_cas() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("plugins/__init__.py"), "");
    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 5\n\ndef compute_base(x):\n    return x * 2\n\ndef unused_helper():\n    return 0\n",
    );
    // Load `plugins.rates` dynamically at module import time in `plugins/loader.py` so no static
    // import edge links `plugins/rates.py`, and only PEP 669 `DynamicTracePy` (`compute_base`)
    // connects `tests/test_rates.py` -> `plugins/rates.py`!
    write_text(
        &repo.join("plugins/loader.py"),
        "import importlib\nMOD = importlib.import_module('plugins.' + 'rates')\n",
    );
    write_text(
        &repo.join("tests/test_rates.py"),
        "from plugins import loader\ndef test_total_rate():\n    assert loader.MOD.compute_base(5) + loader.MOD.FLAT_FEE == 15\n",
    );
    write_text(
        &repo.join("tests/test_quote.py"),
        "from plugins import loader\ndef test_quote():\n    assert loader.MOD.compute_base(3) + loader.MOD.FLAT_FEE == 11\n",
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert 2 + 2 == 4\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            trace_symbols: true,
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: executes and seeds CAS with symbol-level `DynamicTracePy` closure.
    let out1 = execute_unified_run(&make_opts()).await.expect("run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.cache_seeded, 3);

    // Run 2: edit uncalled `unused_helper()` -> CAS key stays valid (`TestOutcome::Cached`)!
    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 5\n\ndef compute_base(x):\n    return x * 2\n\ndef unused_helper():\n    return 9999\n",
    );
    let out2 = execute_unified_run(&make_opts()).await.expect("run 2");
    assert_eq!(out2.report.exit_code, 0);
    assert_eq!(
        out2.report.tests_cached, 3,
        "editing an uncalled function must retain the passing results"
    );

    // Run 3: edit `FLAT_FEE = 99` (`SymbolKind::Constant`, never seen by PEP 669 `PY_START`) ->
    // CAS MUST invalidate, re-run `test_total_rate`, and fail!
    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 99\n\ndef compute_base(x):\n    return x * 2\n\ndef unused_helper():\n    return 9999\n",
    );
    let out3 = execute_unified_run(&make_opts()).await.expect("run 3");
    assert_eq!(
        out3.report.exit_code, 1,
        "editing SymbolKind::Constant on DynamicTracePy target must invalidate CAS and catch failure"
    );
    assert_eq!(out3.report.failed, 2);
    assert_eq!(out3.report.tests_cached, 1);

    write_text(
        &repo.join("plugins/rates.py"),
        "FLAT_FEE = 5\n\ndef compute_base(x):\n    return x * 3\n\ndef unused_helper():\n    return 9999\n",
    );
    let changed = execute_unified_run(&make_opts())
        .await
        .expect("run after editing the symbol shared by both files");
    assert_eq!(changed.report.failed, 2);
    assert_eq!(changed.report.tests_cached, 1);
    assert!(changed.report.results.iter().any(|test| {
        test.nodeid == "tests/test_independent.py::test_independent"
            && test.outcome == TestOutcome::Cached
    }));
}

// Mirror the filelock 4.3.1 / 4.5.0 callback, with a minimal owner and no
// third-party dependencies. The native tests can emit the event without forking.
const FORK_AUDIT_FIXTURE: &str = r#"from __future__ import annotations
import sys
from _thread import get_ident

class _ForkState:
    def __init__(self):
        self.transitions = {}
        self.fork_owner_depths = {}

_FORK_STATE = _ForkState()

def _audit_fork_safety(
    event: str,
    _args: Unused,
    *,
    _fork_events: frozenset[str] = frozenset({"os.fork", "os.forkpty"}),
    _state: _ForkState = _FORK_STATE,
    _get_ident: Callable[[], int] = get_ident,
) -> None:
    if event in _fork_events:
        if _get_ident() in _state.transitions or _state.fork_owner_depths:
            msg = f"{event} is unsafe while filelock is changing descriptor ownership"
            raise RuntimeError(msg)
    elif event == "_posixsubprocess.fork_exec" and _get_ident() in _state.transitions:
        msg = "fork_exec is unsafe while filelock is changing descriptor ownership"
        raise RuntimeError(msg)

def _register_fork_hooks():
    sys.addaudithook(_audit_fork_safety)

def _add_audit_hook(callback):
    sys.addaudithook(callback)

if __name__ == "fork_guard":
    _register_fork_hooks()
"#;

#[tokio::test]
async fn fork_audit_filter_blocks_reuse_and_reruns_fork_and_edited_reader() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let site = repo.join(".venv/site-packages");
    let provider = repo.join("provider.py");
    write_text(&site.join("fork_guard.py"), FORK_AUDIT_FIXTURE);
    write_text(&provider, "VALUE = 7\n");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(
        &repo.join("tests/test_reader.py"),
        "import fork_guard\nfrom provider import VALUE\n\ndef test_reader():\n    assert VALUE == 7\n",
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "import fork_guard\n\ndef test_independent():\n    assert True\n",
    );
    write_text(
        &repo.join("tests/test_fork.py"),
        "import fork_guard, sys\n\ndef test_fork():\n    sys.audit('os.fork')\n",
    );
    let mut env = clean_env();
    env.insert("PYTHONPATH".to_owned(), site.to_string_lossy().into_owned());
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let mut options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            targets: vec!["tests".to_owned()],
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    // All three modules import fork_guard. Its callback becomes visible
    // during collection of the first unit, stopping seed tracing immediately
    // before the first item executes.
    let implicit = execute_unified_run_with_env(&options, Some(&env))
        .await
        .unwrap();
    assert_eq!((implicit.report.exit_code, implicit.report.passed), (0, 3));
    assert_eq!(
        (implicit.report.tests_cached, implicit.cache_seeded),
        (0, 0)
    );
    assert!(implicit.report.unverified_audit_callback);
    assert!(implicit.report.traces.is_empty());
    assert!(!implicit.report.trace_symbols_verified);

    options.run.trace = true;
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.expect("cold run with a fork filter");
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    let warm = run().await.expect("warm run with a fork filter");
    assert_eq!(warm.report.passed, 3, "{:?}", warm.report.results);
    assert!(warm.report.traces.iter().any(|trace| {
        trace.nodeid == "tests/test_fork.py::test_fork"
            && trace
                .taint_reasons
                .iter()
                .any(|reason| reason == "dynamic:os.fork")
    }));
    write_text(&provider, "VALUE = 8\n");
    let edited = run().await.expect("run after changing the imported value");
    let outcomes: BTreeMap<_, _> = edited
        .report
        .results
        .iter()
        .map(|test| (test.nodeid.as_str(), test.outcome))
        .collect();
    assert_eq!(
        outcomes["tests/test_reader.py::test_reader"],
        TestOutcome::Failed
    );
    assert_eq!(
        outcomes["tests/test_independent.py::test_independent"],
        TestOutcome::Passed
    );
    assert_eq!(
        outcomes["tests/test_fork.py::test_fork"],
        TestOutcome::Passed
    );
    // The process-wide callback can observe every unit, including the
    // otherwise independent test and those that never emit a fork event.
    for (phase, output) in [("cold", cold), ("warm", warm), ("edited", edited)] {
        assert!(output.report.unverified_audit_callback, "{phase}");
        assert_eq!(output.cache_seeded, 0, "{phase}");
        assert_eq!(output.report.tests_cached, 0, "{phase}");
        assert_eq!(output.report.traces.len(), 3, "{phase}");
        for trace in &output.report.traces {
            assert!(
                trace
                    .taint_reasons
                    .iter()
                    .any(|reason| reason == "dynamic:unverified_audit_callback"),
                "{phase}: {trace:?}"
            );
        }
    }
}

#[test]
fn fork_audit_filter_rejects_unknown_or_transiently_modified_callbacks() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temporary project");
    let fixture = tmp.path().join("filter.py");
    write_text(&fixture, FORK_AUDIT_FIXTURE);
    for mode in ["wrong", "code", "defaults", "attributes", "late", "idle"] {
        let output = Command::new(&python)
            .args([
                "-B",
                "-c",
                r#"import runpy, sys
from pathlib import Path
import pyrn_worker
trace = pyrn_worker._trace_support()
fixture = runpy.run_path(sys.argv[1])
mode = sys.argv[2]
register = fixture["_add_audit_hook"]
fn = fixture["_audit_fork_safety"]
attrs = fn.__kwdefaults__
tracer = trace._WorkerTracer(root=Path(sys.argv[1]).parent, granularity="symbol")
tracer.begin_boot_capture()
def other(event, args):
    pass
try:
    assert not trace._UNVERIFIED_AUDIT_CALLBACK
    register(other if mode == "wrong" else fn)
    assert trace._UNVERIFIED_AUDIT_CALLBACK, mode
    if mode == "code":
        old = fn.__code__
        fn.__code__ = other.__code__
        fn.__code__ = old
    elif mode == "defaults":
        old = attrs["_fork_events"]
        attrs["_fork_events"] = frozenset({"other"})
        sys.audit("other")
        attrs["_fork_events"] = old
    elif mode == "attributes":
        fn.__cantrace__ = True
        sys.audit("other")
        del fn.__cantrace__
    elif mode == "late":
        register(other)
    elif mode == "idle":
        sys.audit("_posixsubprocess.fork_exec")
    tracer.end_boot_capture()
    tracer.active = trace._ActiveTestCapture("test.py::test_item", "test.py", [], [], set(), 0)
    result = tracer.end_test("passed")
    assert "dynamic:unverified_audit_callback" in result["taint_reasons"], (mode, result)
finally:
    tracer.uninstall()
"#,
            ])
            .arg(&fixture)
            .arg(mode)
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
            .output()
            .expect("probe the fork callback guard");
        assert!(
            output.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn external_audit_callback_keeps_verify_source_line_reader_uncached() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let plugin = tmp.path().join("external");
    let dependency = repo.join("provider.py");
    let original = "def meaning():\n    return 7\n";
    write_text(&dependency, original);
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(
        &plugin.join("source_line_observer.py"),
        r#"import sys

def record_origin(event, args):
    if event == "example.report_function_origin":
        function, records = args
        records.append(function.__code__.co_firstlineno)

def pytest_configure(config):
    if not getattr(sys, "_example_source_line_hook_registered", False):
        sys.addaudithook(record_origin)
        sys._example_source_line_hook_registered = True
"#,
    );
    write_text(
        &repo.join("test_origin.py"),
        r#"import sys
from provider import meaning

def test_emitted_source_origin():
    records = []
    sys.audit("example.report_function_origin", meaning, records)
    assert records == [1]
"#,
    );
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    );

    let mut env = clean_env();
    env.insert(
        "PYTHONPATH".to_owned(),
        plugin.to_string_lossy().into_owned(),
    );
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            extra_pytest_args: vec!["-p".to_owned(), "source_line_observer".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // A callback registered in pytest_configure is already known at Hello.
    // Both tests still run, including the one that relies on the callback.
    let implicit = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!((implicit.report.exit_code, implicit.report.passed), (0, 2));
    assert_eq!(
        (implicit.report.tests_cached, implicit.cache_seeded),
        (0, 0)
    );
    assert!(implicit.report.unverified_audit_callback);
    assert!(implicit.report.traces.is_empty());
    assert!(
        implicit
            .report
            .bottlenecks
            .iter()
            .any(|hint| { hint.code == "cache_session_blocked" && hint.cause.contains("audit") })
    );

    opts.run.trace = true;
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run()
        .await
        .expect("cold run with an external audit callback");
    assert_eq!(cold.report.passed, 2, "{:?}", cold.report.results);
    let warm = run()
        .await
        .expect("repeat with the external audit callback");
    write_text(
        &dependency,
        &format!("# Preserve the value and shift its source line.\n{original}"),
    );
    let edited = run().await.expect("run after shifting the dependency line");
    assert!(
        edited.report.results.iter().any(|result| {
            result.nodeid == "test_origin.py::test_emitted_source_origin"
                && result.outcome == TestOutcome::Failed
        }),
        "{:?}",
        edited.report.results
    );
    assert_eq!(warm.report.passed, 2, "{:?}", warm.report.results);
    assert_eq!(edited.report.passed, 1, "{:?}", edited.report.results);

    // Stopping cache-only tracing must neither suppress the callback nor
    // turn the changed line into a cached pass.
    opts.run.trace = false;
    let repeated = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .unwrap();
    assert_eq!((repeated.report.exit_code, repeated.report.failed), (1, 1));
    assert_eq!(repeated.report.tests_cached, 0);
    assert!(repeated.report.traces.is_empty());

    for (phase, output) in [("cold", cold), ("warm", warm), ("edited", edited)] {
        assert_eq!(output.report.tests_cached, 0, "{phase}");
        assert_eq!(output.cache_seeded, 0, "{phase}");
        // The callback is registered once in the worker, so the second unit must retain its taint.
        assert!(
            output.report.worker_stats.iter().any(|worker| {
                worker.units_run == 2 && worker.tests_run == 2 && worker.restarts == 0
            }),
            "{phase}: {:?}",
            output.report.worker_stats
        );
        assert_eq!(output.report.traces.len(), 2, "{phase}");
        assert!(
            output.report.traces.iter().all(|trace| {
                trace
                    .taint_reasons
                    .iter()
                    .any(|reason| reason == "dynamic:unverified_audit_callback")
            }),
            "{phase}: {:?}",
            output.report.traces
        );
    }
}

#[tokio::test]
async fn audit_callback_registered_at_config_cleanup_blocks_verify_cache() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let plugin = tmp.path().join("external");
    write_text(
        &plugin.join("terminal_audit_observer.py"),
        r#"import sys

def observe(event, args):
    if event == "example.terminal_audit_cleanup":
        args[0].append(True)

def install_observer():
    sys.addaudithook(observe)

def pytest_configure(config):
    config.add_cleanup(install_observer)
"#,
    );
    write_text(
        &repo.join("test_terminal_audit.py"),
        r#"import sys

def test_observer_is_inactive_during_test():
    seen = []
    sys.audit("example.terminal_audit_cleanup", seen)
    assert seen == []
"#,
    );
    let mut env = clean_env();
    env.insert(
        "PYTHONPATH".to_owned(),
        plugin.to_string_lossy().into_owned(),
    );
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            extra_pytest_args: vec!["-p".to_owned(), "terminal_audit_observer".to_owned()],
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run()
        .await
        .expect("cold run with terminal callback registration");
    let warm = run()
        .await
        .expect("repeat with terminal callback registration");
    for (phase, output) in [("cold", cold), ("warm", warm)] {
        assert_eq!(
            output.report.passed, 1,
            "{phase}: {:?}",
            output.report.results
        );
        assert_eq!(output.report.tests_cached, 0, "{phase}");
        assert_eq!(output.cache_seeded, 0, "{phase}");
        assert_eq!(
            output.report.session_finalization_required,
            Some(false),
            "{phase}"
        );
        assert!(output.report.unverified_audit_callback, "{phase}");
        assert_eq!(output.report.traces.len(), 1, "{phase}");
        let trace = &output.report.traces[0];
        assert_eq!(
            trace.nodeid,
            "test_terminal_audit.py::test_observer_is_inactive_during_test"
        );
        assert!(
            trace
                .taint_reasons
                .iter()
                .any(|reason| reason == "dynamic:unverified_audit_callback"),
            "{phase}: {trace:?}"
        );
    }
}

#[tokio::test]
async fn vetoed_audit_hook_keeps_verify_results_uncached() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("temporary project");
    let repo = tmp.path().join("repo");
    let startup = tmp.path().join("startup");
    let trace_path = tmp.path().join("trace.json");
    write_text(&repo.join(".gitignore"), "/data/flag.txt\n");
    write_text(&repo.join("data/tracked.txt"), "keep the directory");
    write_text(
        &repo.join("test_directory.py"),
        "import os\n\ndef test_directory():\n    assert 'flag.txt' not in os.listdir('data')\n",
    );
    for args in [&["init", "--quiet"][..], &["add", "--", "."][..]] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .expect("prepare fixture repository")
                .success()
        );
    }
    write_text(
        &startup.join("sitecustomize.py"),
        r#"import sys

def protect_existing_audit_configuration(event, args):
    if event == "sys.addaudithook":
        raise RuntimeError("audit configuration is already closed")

sys.addaudithook(protect_existing_audit_configuration)
"#,
    );

    let mut env = clean_env();
    env.insert(
        "PYTHONPATH".to_owned(),
        startup.to_string_lossy().into_owned(),
    );
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(tmp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        trace_out: Some(trace_path.clone()),
        ..UnifiedRunOptions::default()
    };

    let run = || execute_unified_run_with_env(&opts, Some(&env));
    for (phase, flag_present, expected) in [
        ("cold", false, TestOutcome::Passed),
        ("warm", false, TestOutcome::Passed),
        ("edited", true, TestOutcome::Failed),
    ] {
        if flag_present {
            write_text(&repo.join("data/flag.txt"), "new member");
        }
        let output = run().await.expect("run after vetoed audit installation");
        assert_eq!(output.report.results.len(), 1, "{phase}");
        assert_eq!(
            output.report.results[0].outcome, expected,
            "{phase}: {:?}",
            output.report.results
        );
        assert_eq!(output.report.tests_cached, 0, "{phase}");
        assert_eq!(output.cache_seeded, 0, "{phase}");
        assert_eq!(output.report.traces.len(), 1, "{phase}");
        assert!(
            output.report.traces[0]
                .taint_reasons
                .iter()
                .any(|reason| reason == "dynamic:audit_hook_unavailable"),
            "{phase}: {:?}",
            output.report.traces
        );
        let trace: DynamicTraceFile =
            serde_json::from_slice(&fs::read(&trace_path).expect("read exported trace"))
                .expect("decode exported trace");
        assert!(
            !trace.monitoring_backend.contains("+audit"),
            "{phase} advertised audit backend: {:?}",
            trace.monitoring_backend
        );
    }
}

#[tokio::test]
async fn verified_pep669_audit_cold_run_seeds_immediately_and_hits_on_run2() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("pkg/__init__.py"), "");
    write_text(
        &repo.join("pkg/helper.py"),
        "import subprocess, sys\n\
         SAFE = 7\n\
         HIDDEN = 1\n\
         def dyn_read(obj, key):\n    return getattr(obj, key)\n\
         def lazy_git():\n    return subprocess.check_output([sys.executable, '-c', 'print(1)']).strip()\n",
    );
    write_text(
        &repo.join("pkg/sys_mod.py"),
        "import os\ndef run_sys(cmd):\n    return os.system(cmd)\n",
    );
    write_text(
        &repo.join("tests/test_audited.py"),
        "import subprocess\n\
         from unittest.mock import patch\n\
         import pkg.helper as h\n\
         def test_uncalled_subproc_and_dyn_getattr():\n    assert h.dyn_read(h, 'SAFE') == 7\n\
         def test_direct_mocked_subproc():\n    with patch.object(subprocess, 'check_output', return_value=b'mock'):\n        assert subprocess.check_output(['git', 'status']) == b'mock'\n\
         def test_real_subproc_stays_tainted():\n    assert h.lazy_git() == b'1'\n",
    );
    write_text(
        &repo.join("tests/test_unaudited.py"),
        "from unittest.mock import patch\n\
         import os\n\
         import pkg.sys_mod as sm\n\
         def test_os_system_stays_tainted():\n    with patch.object(os, 'system', return_value=0):\n        assert sm.run_sys('echo hi') == 0\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1 (cold `cache1`): verifies trace-driven graph rebuild happens BEFORE seeding so
    // `test_uncalled_subproc_and_dyn_getattr` and `test_direct_mocked_subproc` seed immediately
    // without requiring a 3-run warmup, while `test_real_subproc_stays_tainted` (PEP 578
    // `dynamic:subprocess.Popen`) and `test_os_system_stays_tainted` (unaudited `call:os.system`)
    // remain uncached.
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("cold run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(
        out1.cache_seeded, 2,
        "expected exactly 2 seeded tests on cold run 1, got {}",
        out1.cache_seeded
    );

    // Run 2 (warm `cache2`): immediate CAS hit on the 2 verified-clean tests; real subprocess and
    // unaudited `os.system` must still execute fresh.
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("warm run 2");
    assert_eq!(out2.report.exit_code, 0);
    let outcome_of = |res: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        res.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    assert_eq!(
        outcome_of(&out2, "::test_uncalled_subproc_and_dyn_getattr"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome_of(&out2, "::test_direct_mocked_subproc"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome_of(&out2, "::test_real_subproc_stays_tainted"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome_of(&out2, "::test_os_system_stays_tainted"),
        TestOutcome::Passed
    );

    // Run 3: edit unimported `HIDDEN` constant in `pkg/helper.py` — because `pkg/helper.py` has
    // `unresolved_namespace`, `key.rs` retains whole-module AST hashing (`SymbolFilter::All`) and
    // MUST invalidate `test_uncalled_subproc_and_dyn_getattr`!
    write_text(
        &repo.join("pkg/helper.py"),
        "import subprocess, sys\n\
         SAFE = 7\n\
         HIDDEN = 99\n\
         def dyn_read(obj, key):\n    return getattr(obj, key)\n\
         def lazy_git():\n    return subprocess.check_output([sys.executable, '-c', 'print(1)']).strip()\n",
    );
    let out3 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run 3 after HIDDEN edit");
    assert_eq!(out3.report.exit_code, 0);
    assert_eq!(
        outcome_of(&out3, "::test_uncalled_subproc_and_dyn_getattr"),
        TestOutcome::Passed,
        "unresolved_namespace must retain whole-module AST hashing after trace clearing"
    );

    // Run 4: inject an unrelated untouched test with `dynamic:daemon_untraced_imports` into the
    // persisted trace file (still under a verified `monitoring_backend` header), run only
    // `tests/test_unaudited.py`, and verify `monitoring_backend` is NOT wiped to `""` so
    // `test_uncalled_subproc_and_dyn_getattr` still hits CAS on Run 5 while the gap-tainted test
    // remains unverified via its persisted `taint_reasons`!
    let mut trace_files = Vec::new();
    for entry in walkdir::WalkDir::new(&cache).into_iter().flatten() {
        let name = entry.file_name().to_string_lossy();
        if entry.file_type().is_file()
            && name.starts_with("dynamic_traces")
            && name.ends_with(".json")
        {
            trace_files.push(entry.into_path());
        }
    }
    assert!(
        !trace_files.is_empty(),
        "expected persisted dynamic_traces json"
    );
    for tf_path in &trace_files {
        let mut parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
            &fs::read_to_string(tf_path).expect("read trace"),
        )
        .expect("parse trace")
        .into_expanded();
        parsed.tests.push(pyrn_core::DynamicTestTrace {
            nodeid: "tests/test_other_gap.py::test_gap".to_owned(),
            file_path: "tests/test_other_gap.py".to_owned(),
            outcome: "passed".to_owned(),
            taint_reasons: vec!["dynamic:daemon_untraced_imports".to_owned()],
            ..pyrn_core::DynamicTestTrace::default()
        });
        fs::write(tf_path, serde_json::to_vec(&parsed).expect("ser trace")).expect("write trace");
    }
    let mut partial_opts = make_opts();
    partial_opts.run.targets = vec!["tests/test_unaudited.py".to_owned()];
    let out4 = execute_unified_run_with_env(&partial_opts, Some(&clean_env()))
        .await
        .expect("partial run 4");
    assert_eq!(out4.report.exit_code, 0);

    let out5 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("full run 5 after gap-tainted merge");
    assert_eq!(out5.report.exit_code, 0);
    assert_eq!(
        outcome_of(&out5, "::test_uncalled_subproc_and_dyn_getattr"),
        TestOutcome::Cached,
        "single per-record gap taint must not poison monitoring_backend for sibling cached tests"
    );
}

#[tokio::test]
async fn computed_getattr_os_system_and_spawn_emit_audit_taints_and_stay_uncached() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");

    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&repo.join("pkg/__init__.py"), "");
    // Completely opaque dispatcher where static AST sees neither `os` nor `"system"`:
    // runtime PEP 578 auditing (`os.system`, `os.spawn`) must still taint the test!
    write_text(
        &repo.join("pkg/dispatch.py"),
        "def invoke(target, name, *args):\n    return getattr(target, name)(*args)\n",
    );
    // Split into separate files so `test_opaque_helper_os_system` has zero static `call:reflect.os`
    // taint (proving the runtime PEP 578 `os.system` audit hook alone blocks CAS seeding/reuse)
    // and `test_benign_computed_getattr_caches` shares `pkg.dispatch.invoke` cleanly.
    write_text(
        &repo.join("tests/test_reflected_os_system.py"),
        concat!(
            "import os\n",
            "def test_computed_getattr_os_system():\n",
            "    method = 'sys' + 'tem'\n",
            "    rc = getattr(os, method)('exit 0')\n",
            "    assert rc == 0\n",
        ),
    );
    write_text(
        &repo.join("tests/test_opaque_os_system.py"),
        concat!(
            "import os\n",
            "from pkg.dispatch import invoke\n",
            "def test_opaque_helper_os_system():\n",
            "    rc = invoke(os, 'sys' + 'tem', 'exit 0')\n",
            "    assert rc == 0\n",
        ),
    );
    write_text(
        &repo.join("tests/test_reflected_os_spawn.py"),
        concat!(
            "import os, sys\n",
            "def test_computed_getattr_os_spawnv():\n",
            "    method = 'spawn' + 'v'\n",
            "    rc = getattr(os, method)(os.P_WAIT, sys.executable, [sys.executable, '-c', 'pass'])\n",
            "    assert rc == 0\n",
        ),
    );
    write_text(
        &repo.join("tests/test_opaque_socket_dns.py"),
        concat!(
            "import socket\n",
            "from pkg.dispatch import invoke\n",
            "def test_opaque_socket_getaddrinfo():\n",
            "    try:\n",
            "        invoke(socket, 'getaddr' + 'info', 'localhost', 80)\n",
            "    except OSError:\n",
            "        pass\n",
        ),
    );
    write_text(
        &repo.join("tests/test_user_socket_bind.py"),
        concat!(
            "import socket\n",
            "def test_user_socket_bind():\n",
            "    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n",
            "    try:\n",
            "        s.bind(('127.0.0.1', 0))\n",
            "    finally:\n",
            "        s.close()\n",
        ),
    );
    write_text(
        &repo.join("tests/test_ctypes_dlopen.py"),
        concat!(
            "import ctypes\n",
            "def test_ctypes_dlopen_tainted():\n",
            "    try:\n",
            "        ctypes.CDLL('__nonexistent_pyrn_probe_lib__')\n",
            "    except OSError:\n",
            "        pass\n",
        ),
    );
    write_text(
        &repo.join("tests/test_benign_ctypes_import.py"),
        concat!(
            "def test_benign_ctypes_import_caches():\n",
            "    import ctypes\n",
            "    assert ctypes.c_int(7).value == 7\n",
        ),
    );
    write_text(
        &repo.join("tests/test_benign_getattr.py"),
        concat!(
            "from pkg.dispatch import invoke\n",
            "class _Box:\n",
            "    def get_value(self):\n",
            "        return 42\n",
            "def test_benign_computed_getattr_stays_uncached():\n",
            "    assert invoke(_Box(), 'get_' + 'value') == 42\n",
            "def test_benign_literal_and_unexecuted_import_caches():\n",
            "    assert getattr(_Box(), 'get_value')() == 42\n",
        ),
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("cold run 1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.report.passed, 9);
    assert_eq!(
        out1.cache_seeded, 2,
        "only the literal/unexecuted-import getattr and plain ctypes import tests should be seeded into CAS, got {}",
        out1.cache_seeded
    );

    let trace_of = |suffix: &str| {
        out1.report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing trace for {suffix}"))
    };
    for (suffix, expected_taint) in [
        ("::test_computed_getattr_os_system", "dynamic:os.system"),
        ("::test_opaque_helper_os_system", "dynamic:os.system"),
        (
            "::test_opaque_socket_getaddrinfo",
            "dynamic:socket.getaddrinfo",
        ),
        ("::test_user_socket_bind", "dynamic:socket.bind"),
        ("::test_ctypes_dlopen_tainted", "dynamic:ctypes.dlopen"),
    ] {
        let tr = trace_of(suffix);
        assert!(
            tr.taint_reasons.iter().any(|r| r == expected_taint),
            "expected {expected_taint} on {suffix}, got {:?}",
            tr.taint_reasons
        );
    }
    // Windows `os.spawnv` emits `os.spawn`; POSIX implements `os.spawnv` via `fork()` + `execv()`,
    // emitting `os.fork` in the parent process.
    let spawn_tr = trace_of("::test_computed_getattr_os_spawnv");
    #[cfg(windows)]
    assert!(
        spawn_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:os.spawn"),
        "expected dynamic:os.spawn on Windows, got {:?}",
        spawn_tr.taint_reasons
    );
    #[cfg(not(windows))]
    assert!(
        spawn_tr.taint_reasons.iter().any(|r| matches!(
            r.as_str(),
            "dynamic:os.fork" | "dynamic:os.spawn" | "dynamic:os.exec" | "dynamic:os.posix_spawn"
        )),
        "expected process spawn/fork audit taint on POSIX, got {:?}",
        spawn_tr.taint_reasons
    );

    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("warm run 2");
    assert_eq!(out2.report.exit_code, 0);
    let outcome_of = |suffix: &str| {
        out2.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    for uncached in [
        "::test_computed_getattr_os_system",
        "::test_opaque_helper_os_system",
        "::test_computed_getattr_os_spawnv",
        "::test_opaque_socket_getaddrinfo",
        "::test_user_socket_bind",
        "::test_ctypes_dlopen_tainted",
        "::test_benign_computed_getattr_stays_uncached",
    ] {
        assert_eq!(
            outcome_of(uncached),
            TestOutcome::Passed,
            "{uncached} must remain uncached on warm run 2"
        );
    }
    assert!(
        trace_of("::test_benign_computed_getattr_stays_uncached")
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:reflect_symbol:pkg/dispatch.py::invoke"),
        "executing computed getattr helper must emit dynamic:reflect_line taint, got {:?}",
        trace_of("::test_benign_computed_getattr_stays_uncached").taint_reasons
    );
    assert_eq!(
        outcome_of("::test_benign_literal_and_unexecuted_import_caches"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome_of("::test_benign_ctypes_import_caches"),
        TestOutcome::Cached
    );

    // Also verify standalone `pytest_pyrn_trace.py` records `dynamic:socket.getaddrinfo` for the
    // opaque parameter-receiver helper `invoke(socket, 'getaddrinfo', 'localhost', 80)` and keeps
    // the benign computed-getattr test clean.
    let trace_out = tmp.path().join("standalone_trace.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let st = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            trace_out.to_str().expect("utf8 trace path"),
            "tests/test_opaque_socket_dns.py",
            "tests/test_benign_getattr.py",
        ])
        .status()
        .expect("run standalone pytest_pyrn_trace");
    assert!(st.success(), "standalone tracer pytest run failed");
    let parsed_trace = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&trace_out).expect("read standalone trace"),
    )
    .expect("parse standalone trace")
    .into_expanded();
    let dns_tr = parsed_trace
        .tests
        .iter()
        .find(|t| t.nodeid.ends_with("::test_opaque_socket_getaddrinfo"))
        .expect("standalone dns trace");
    assert!(
        dns_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:socket.getaddrinfo"),
        "standalone tracer must record dynamic:socket.getaddrinfo, got {:?}",
        dns_tr.taint_reasons
    );
    let benign_tr = parsed_trace
        .tests
        .iter()
        .find(|t| {
            t.nodeid
                .ends_with("::test_benign_computed_getattr_stays_uncached")
        })
        .expect("standalone benign trace");
    assert!(
        pyrn_core::is_verified_symbol_backend(&parsed_trace.monitoring_backend)
            && !pyrn_core::is_verified_reflect_lines_backend(&parsed_trace.monitoring_backend),
        "standalone trace without --pyrn-reflect-lines must emit +symbols only, got {:?}",
        parsed_trace.monitoring_backend
    );
    assert!(
        benign_tr
            .executed_symbols
            .iter()
            .any(|s| s == "pkg/dispatch.py::invoke"),
        "standalone trace must capture executed pkg/dispatch.py::invoke, got {:?}",
        benign_tr.executed_symbols
    );
    assert!(
        benign_tr.taint_reasons.is_empty(),
        "standalone tracer must keep benign getattr untainted, got {:?}",
        benign_tr.taint_reasons
    );
}

#[tokio::test]
async fn reflected_os_stat_on_parameter_receiver_never_serves_stale_cas_on_asset_edit() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&repo.join("VERSION"), "12");
    write_text(
        &repo.join("tests/test_stat_literal.py"),
        concat!(
            "import os\n",
            "def size(fs):\n",
            "    return getattr(fs, 'stat')('VERSION').st_size\n",
            "def test_stat_literal_tracks_version():\n",
            "    assert size(os) == 2\n",
        ),
    );
    write_text(
        &repo.join("tests/test_stat_dynamic.py"),
        concat!(
            "import os\n",
            "def size_dyn(fs, path):\n",
            "    return getattr(fs, 'stat')(path).st_size\n",
            "def test_stat_dynamic_stays_uncached():\n",
            "    assert size_dyn(os, 'VERSION') == 2\n",
        ),
    );
    write_text(
        &repo.join("tests/test_stat_escaped.py"),
        concat!(
            "import os\n",
            "def size_esc(fs):\n",
            "    fn = getattr(fs, 'stat')\n",
            "    return fn('VERSION').st_size\n",
            "def test_stat_escaped_stays_uncached():\n",
            "    assert size_esc(os) == 2\n",
        ),
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    // Run 1: all 3 pass when VERSION is 2 bytes; reflected `os.stat` observes filesystem metadata
    // beyond byte content (mtime/mode/inode), so none of the 3 is seeded into CAS.
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run1");
    assert_eq!(out1.report.exit_code, 0);
    assert_eq!(out1.cache_seeded, 0);

    // Run 2 (unchanged VERSION): all 3 reflected `os.stat` tests re-run (uncached).
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run2");
    assert_eq!(out2.report.exit_code, 0);
    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    assert_eq!(
        outcome(&out2, "::test_stat_literal_tracks_version"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&out2, "::test_stat_dynamic_stays_uncached"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&out2, "::test_stat_escaped_stays_uncached"),
        TestOutcome::Passed
    );

    // Run 3 (VERSION changes from 2 bytes to 5 bytes): ALL 3 must re-run and fail (no stale hit!).
    write_text(&repo.join("VERSION"), "12345");
    let out3 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run3");
    assert_ne!(out3.report.exit_code, 0);
    assert_eq!(
        outcome(&out3, "::test_stat_literal_tracks_version"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&out3, "::test_stat_dynamic_stays_uncached"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&out3, "::test_stat_escaped_stays_uncached"),
        TestOutcome::Failed
    );
}

#[tokio::test]
async fn reflective_calls_block_reuse_through_imports_and_session_fixtures() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&repo.join("VERSION"), "12");
    write_text(&repo.join("pkg/__init__.py"), "");
    write_text(
        &repo.join("pkg/probe.py"),
        concat!(
            "import functools, os\n",
            "def probe(fs, method):\n",
            "    return getattr(fs, method)('VERSION').st_size\n",
            "def via_partial():\n",
            "    return functools.partial(os.stat, 'VERSION')().st_size\n",
            "def via_map():\n",
            "    return list(map(os.stat, ['VERSION']))[0].st_size\n",
            "def branched(take, normpath_fn=None):\n",
            "    if take:\n",
            "        fn = normpath_fn or os.path.realpath\n",
            "        return os.stat(fn('VERSION')).st_size\n",
            "    return 2\n",
            "class Helper:\n",
            "    def safe(self):\n",
            "        return 2\n",
            "    def unsafe(self, fs, method):\n",
            "        return getattr(fs, method)('VERSION').st_size\n",
        ),
    );
    write_text(
        &repo.join("pkg/eager_boot.py"),
        "import os\nfrom pkg.probe import probe\nBOOT_SIZE = probe(os, 'stat')\n",
    );
    write_text(
        &repo.join("tests/conftest.py"),
        concat!(
            "import os, pytest\n",
            "from pkg.probe import probe\n",
            "@pytest.fixture(scope='session')\n",
            "def session_stat_size():\n",
            "    return probe(os, 'stat')\n",
        ),
    );
    write_text(
        &repo.join("tests/test_probe_and_branches.py"),
        concat!(
            "import os\n",
            "from pkg.probe import Helper, branched, probe, via_map, via_partial\n",
            "def test_probe_computed_stat():\n",
            "    assert probe(os, 'stat') == 2\n",
            "def test_partial_stat():\n",
            "    assert via_partial() == 2\n",
            "def test_map_stat():\n",
            "    assert via_map() == 2\n",
            "def test_branch_untaken_caches():\n",
            "    assert branched(False) == 2\n",
            "def test_branch_taken_uncached():\n",
            "    assert branched(True) == 2\n",
            "def test_class_safe_method_caches():\n",
            "    assert Helper().safe() == 2\n",
            "def test_class_unsafe_method_uncached():\n",
            "    assert Helper().unsafe(os, 'stat') == 2\n",
        ),
    );
    write_text(
        &repo.join("tests/test_sess_a.py"),
        "def test_sess_first(session_stat_size):\n    assert session_stat_size == 2\n",
    );
    write_text(
        &repo.join("tests/test_sess_b.py"),
        "def test_sess_second_file(session_stat_size):\n    assert session_stat_size == 2\n",
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };

    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };

    // Whole-function tracking makes no assumptions about untaken branches.
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run1");
    assert_eq!(out1.report.exit_code, 0, "{:?}", out1.report.results);
    assert_eq!(out1.report.passed, 9);
    assert_eq!(
        out1.cache_seeded, 1,
        "only the independent Helper.safe method should seed CAS, got {}",
        out1.cache_seeded
    );

    // Entering Helper.safe does not enter Helper.unsafe. An untaken
    // branch inside a reflective function still requires execution.
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run2");
    assert_eq!(out2.report.exit_code, 0, "{:?}", out2.report.results);
    assert_eq!(
        outcome(&out2, "::test_branch_untaken_caches"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&out2, "::test_class_safe_method_caches"),
        TestOutcome::Cached
    );
    for uncached in [
        "::test_probe_computed_stat",
        "::test_partial_stat",
        "::test_map_stat",
        "::test_branch_taken_uncached",
        "::test_class_unsafe_method_uncached",
        "::test_sess_first",
        "::test_sess_second_file",
    ] {
        assert_eq!(
            outcome(&out2, uncached),
            TestOutcome::Passed,
            "{uncached} must remain uncached on Run 2"
        );
    }

    // Run 3 (VERSION edited from 2 bytes to 5 bytes): all 7 reflective tests must FAIL (zero stale hits!).
    write_text(&repo.join("VERSION"), "12345");
    let out3 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run3");
    assert_ne!(out3.report.exit_code, 0);
    for should_fail in [
        "::test_probe_computed_stat",
        "::test_partial_stat",
        "::test_map_stat",
        "::test_branch_taken_uncached",
        "::test_class_unsafe_method_uncached",
        "::test_sess_first",
        "::test_sess_second_file",
    ] {
        assert_eq!(
            outcome(&out3, should_fail),
            TestOutcome::Failed,
            "{should_fail} must re-run and fail when VERSION changes"
        );
    }
    assert_eq!(
        outcome(&out3, "::test_branch_untaken_caches"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&out3, "::test_class_safe_method_caches"),
        TestOutcome::Cached
    );

    // Boot/import-time reflective call in a shared non-test module persists across worker units
    // (even when `pkg.eager_boot` is already in `sys.modules` for `test_boot_b.py`).
    let boot_repo = tmp.path().join("boot_repo");
    let boot_cache = tmp.path().join("boot_cache");
    write_text(&boot_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&boot_repo.join("VERSION"), "12");
    write_text(&boot_repo.join("pkg/__init__.py"), "");
    write_text(
        &boot_repo.join("pkg/probe.py"),
        "def probe(fs, method):\n    return getattr(fs, method)('VERSION').st_size\n",
    );
    write_text(
        &boot_repo.join("pkg/eager_boot.py"),
        "import os\nfrom pkg.probe import probe\nBOOT_SIZE = probe(os, 'stat')\n",
    );
    write_text(
        &boot_repo.join("tests/test_boot_a.py"),
        "import pkg.eager_boot\ndef test_boot_first():\n    assert pkg.eager_boot.BOOT_SIZE == 2\n",
    );
    write_text(
        &boot_repo.join("tests/test_boot_b.py"),
        "import pkg.eager_boot\ndef test_boot_second():\n    assert pkg.eager_boot.BOOT_SIZE == 2\n",
    );
    let make_boot_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: boot_repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(boot_cache.clone()),
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let b1 = execute_unified_run_with_env(&make_boot_opts(), Some(&clean_env()))
        .await
        .expect("boot run1");
    assert_eq!(b1.report.exit_code, 0);
    assert_eq!(b1.cache_seeded, 0);
    write_text(&boot_repo.join("VERSION"), "12345");
    let b2 = execute_unified_run_with_env(&make_boot_opts(), Some(&clean_env()))
        .await
        .expect("boot run2");
    assert_ne!(b2.report.exit_code, 0);
    assert_eq!(outcome(&b2, "::test_boot_first"), TestOutcome::Failed);
    assert_eq!(outcome(&b2, "::test_boot_second"), TestOutcome::Failed);
}

#[tokio::test]
async fn pep578_sqlite3_connect_and_glob_glob2_track_assets_and_taint_external_paths() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let ext_db = tmp.path().join("external.sqlite");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&repo.join("VERSION"), "v1\n");

    let init_db = |path: &Path, val: &str| {
        let st = Command::new(&python)
            .args([
                "-c",
                "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('CREATE TABLE IF NOT EXISTS kv (v TEXT)'); c.execute('DELETE FROM kv'); c.execute('INSERT INTO kv VALUES (?)', (sys.argv[2],)); c.commit(); c.close()",
                path.to_str().expect("utf8 db path"),
                val,
            ])
            .status()
            .expect("init sqlite db");
        assert!(st.success());
    };
    let repo_db = repo.join("data.sqlite");
    fs::create_dir_all(&repo).expect("create repo");
    init_db(&repo_db, "alpha");
    init_db(&ext_db, "ext1");

    let ext_db_lit = ext_db.to_string_lossy().replace('\\', "\\\\");
    write_text(
        &repo.join("tests/test_sqlite_mem.py"),
        concat!(
            "import sqlite3\n",
            "def test_memory_and_uri_cache():\n",
            "    c1 = sqlite3.connect(':memory:')\n",
            "    c2 = sqlite3.connect('file:pyrn_mem?mode=memory&cache=shared', uri=True)\n",
            "    assert c1.execute('SELECT 1').fetchone() == (1,)\n",
            "    assert c2.execute('SELECT 2').fetchone() == (2,)\n",
            "    c1.close(); c2.close()\n",
        ),
    );
    write_text(
        &repo.join("tests/test_sqlite_repo.py"),
        concat!(
            "import sqlite3\n",
            "def open_db(name):\n",
            "    return sqlite3.connect(name)\n",
            "def test_repo_db_caches_and_invalidates():\n",
            "    c = open_db('data.sqlite')\n",
            "    assert c.execute('SELECT v FROM kv').fetchone() == ('alpha',)\n",
            "    c.close()\n",
        ),
    );
    write_text(
        &repo.join("tests/test_sqlite_ext.py"),
        &format!(
            "import sqlite3\ndef test_ext_db_stays_uncached():\n    c = sqlite3.connect('{ext_db_lit}')\n    assert c.execute('SELECT v FROM kv').fetchone() == ('ext1',)\n    c.close()\n",
        ),
    );
    write_text(
        &repo.join("tests/test_glob_repo.py"),
        concat!(
            "import glob\n",
            "def find_it(pat):\n",
            "    return glob.glob(pat)\n",
            "def test_glob_non_wildcard_tracks_version():\n",
            "    assert find_it('VERSION') == ['VERSION']\n",
        ),
    );
    write_text(
        &repo.join("tests/test_glob_tmp.py"),
        concat!(
            "import glob\n",
            "def test_glob_tmp_root_dir_caches(tmp_path):\n",
            "    (tmp_path / 'a.txt').write_text('ok', encoding='utf-8')\n",
            "    assert glob.glob('*.txt', root_dir=tmp_path) == ['a.txt']\n",
        ),
    );

    let make_opts = || UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.clone()),
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .map(|r| r.outcome)
            .unwrap_or_else(|| panic!("missing result for {suffix}"))
    };
    fn trace_of<'a>(
        out: &'a pyrn_runner::UnifiedRunOutcome,
        suffix: &str,
    ) -> &'a pyrn_core::DynamicTestTrace {
        out.report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing trace for {suffix}"))
    }

    // Run 1: all 5 pass; 3 cacheable (:memory:, glob non-wildcard, glob tmp root_dir).
    // In-repo file-backed sqlite records data.sqlite in read_assets for TIA AND conservatively
    // emits dynamic:sqlite3.connect (preventing stale CAS hits across WAL/sidecar updates);
    // external sqlite DB emits dynamic:external_file_read.
    let out1 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run1");
    assert_eq!(out1.report.exit_code, 0, "{:?}", out1.report.results);
    assert_eq!(out1.report.passed, 5);
    let repo_db_tr = trace_of(&out1, "::test_repo_db_caches_and_invalidates");
    assert!(
        repo_db_tr.read_assets.iter().any(|a| a == "data.sqlite"),
        "sqlite3.connect must record data.sqlite in read_assets"
    );
    assert!(
        repo_db_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:sqlite3.connect"),
        "in-repo on-disk sqlite3.connect must emit dynamic:sqlite3.connect"
    );
    assert!(
        trace_of(&out1, "::test_ext_db_stays_uncached")
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:external_file_read"),
        "external sqlite3.connect must emit dynamic:external_file_read"
    );
    assert!(
        trace_of(&out1, "::test_glob_non_wildcard_tracks_version")
            .read_assets
            .iter()
            .any(|a| a == "VERSION"),
        "glob.glob non-wildcard must record VERSION in read_assets"
    );
    assert!(
        trace_of(&out1, "::test_glob_tmp_root_dir_caches")
            .listed_dirs
            .is_empty(),
        "glob.glob with root_dir=tmp_path must not record repo-root listed_dirs"
    );
    assert_eq!(out1.cache_seeded, 3);

    // Run 2 (unchanged): all 3 cacheable tests HIT CAS; on-disk sqlite DBs re-run.
    let out2 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run2");
    assert_eq!(out2.report.exit_code, 0);
    for cached in [
        "::test_memory_and_uri_cache",
        "::test_glob_non_wildcard_tracks_version",
        "::test_glob_tmp_root_dir_caches",
    ] {
        assert_eq!(outcome(&out2, cached), TestOutcome::Cached, "{cached}");
    }
    assert_eq!(
        outcome(&out2, "::test_repo_db_caches_and_invalidates"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&out2, "::test_ext_db_stays_uncached"),
        TestOutcome::Passed
    );

    // Run 3: mutate repo DB, external DB, and delete VERSION -> affected tests invalidate & fail.
    init_db(&repo_db, "beta");
    init_db(&ext_db, "ext2");
    fs::remove_file(repo.join("VERSION")).expect("remove VERSION");
    let out3 = execute_unified_run_with_env(&make_opts(), Some(&clean_env()))
        .await
        .expect("run3");
    assert_ne!(out3.report.exit_code, 0);
    assert_eq!(
        outcome(&out3, "::test_memory_and_uri_cache"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome(&out3, "::test_glob_tmp_root_dir_caches"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome(&out3, "::test_repo_db_caches_and_invalidates"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&out3, "::test_ext_db_stays_uncached"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&out3, "::test_glob_non_wildcard_tracks_version"),
        TestOutcome::Failed
    );

    // Restore VERSION & repo_db and verify standalone pytest_pyrn_trace.py parity.
    write_text(&repo.join("VERSION"), "v1\n");
    init_db(&repo_db, "alpha");
    let trace_out = tmp.path().join("standalone.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let st = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            trace_out.to_str().expect("utf8 trace path"),
            "tests/test_sqlite_repo.py",
            "tests/test_glob_repo.py",
        ])
        .status()
        .expect("standalone pytest");
    assert!(st.success());
    let parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&trace_out).expect("read standalone trace"),
    )
    .expect("parse standalone trace")
    .into_expanded();
    assert!(pyrn_core::is_verified_symbol_backend(
        &parsed.monitoring_backend
    ));
    assert!(!pyrn_core::is_verified_reflect_lines_backend(
        &parsed.monitoring_backend
    ));
    let standalone_sqlite = parsed
        .tests
        .iter()
        .find(|t| t.nodeid.ends_with("::test_repo_db_caches_and_invalidates"))
        .expect("sqlite trace");
    assert!(
        standalone_sqlite
            .read_assets
            .iter()
            .any(|a| a == "data.sqlite")
    );
    assert!(
        standalone_sqlite
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:sqlite3.connect"),
        "standalone tracer must emit dynamic:sqlite3.connect for in-repo on-disk sqlite DB: {:?}",
        standalone_sqlite.taint_reasons
    );
    assert!(
        parsed
            .tests
            .iter()
            .find(|t| t
                .nodeid
                .ends_with("::test_glob_non_wildcard_tracks_version"))
            .expect("glob trace")
            .read_assets
            .iter()
            .any(|a| a == "VERSION")
    );
}

#[tokio::test]
async fn memoized_endpoint_context_invalidates_each_source_reader() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    let site_packages = repo.join(".venv/site-packages");
    let endpoint = repo.join("endpoint_fixture.py");
    let original = "def my_endpoint():\n    return 'same value'\n";
    write_text(&endpoint, original);
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\npythonpath = [\".\"]\n",
    );
    write_text(&site_packages.join("fastapi/__init__.py"), "");
    // The stock helper from FastAPI 0124309e, kept outside the indexed project sources.
    write_text(
        &site_packages.join("fastapi/routing.py"),
        r#"import inspect
from typing import Any, TypedDict

class EndpointContext(TypedDict, total=False):
    function: str
    path: str
    file: str
    line: int

_endpoint_context_cache: dict[int, EndpointContext] = {}


def _extract_endpoint_context(func: Any) -> EndpointContext:
    """Extract endpoint context with caching to avoid repeated file I/O."""
    func_id = id(func)

    if func_id in _endpoint_context_cache:
        return _endpoint_context_cache[func_id]

    try:
        ctx: EndpointContext = {}

        if (source_file := inspect.getsourcefile(func)) is not None:
            ctx["file"] = source_file
        if (line_number := inspect.getsourcelines(func)[1]) is not None:
            ctx["line"] = line_number
        if (func_name := getattr(func, "__name__", None)) is not None:
            ctx["function"] = func_name
    except Exception:
        ctx = EndpointContext()

    _endpoint_context_cache[func_id] = ctx
    return ctx
"#,
    );
    write_text(
        &repo.join("tests/test_01_prime.py"),
        r#"from endpoint_fixture import my_endpoint
from fastapi.routing import _extract_endpoint_context

def test_prime():
    assert _extract_endpoint_context(my_endpoint)["line"] >= 1
"#,
    );
    write_text(
        &repo.join("tests/test_02_memo.py"),
        r#"from endpoint_fixture import my_endpoint
from fastapi.routing import _extract_endpoint_context

def test_memo():
    assert _extract_endpoint_context(my_endpoint)["line"] == 1
"#,
    );
    write_text(
        &repo.join("tests/test_03_ordinary.py"),
        "from endpoint_fixture import my_endpoint\n\ndef test_ordinary():\n    assert my_endpoint() == 'same value'\n",
    );

    let mut env = clean_env();
    env.insert(
        "PYTHONPATH".to_owned(),
        site_packages.to_string_lossy().into_owned(),
    );
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            targets: vec!["tests".to_owned()],
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run()
        .await
        .expect("prime the shared worker's endpoint cache");
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    assert_eq!(cold.report.worker_stats.len(), 1);
    assert_eq!(cold.report.worker_stats[0].units_run, 3);
    assert_eq!(cold.report.worker_restarts, 0);

    let memo = "tests/test_02_memo.py::test_memo";
    for nodeid in ["tests/test_01_prime.py::test_prime", memo] {
        assert!(
            cold.report.traces.iter().any(|trace| {
                trace.nodeid == nodeid
                    && trace
                        .read_assets
                        .iter()
                        .any(|asset| asset == "endpoint_fixture.py")
            }),
            "source byte input missing for {nodeid}: {:?}",
            cold.report.traces
        );
    }
    assert_eq!(cold.cache_seeded, 3);
    let steady = run()
        .await
        .expect("reuse passes with the shared source dependency");
    assert_eq!(steady.report.tests_cached, 3, "{:?}", steady.report.results);

    write_text(
        &endpoint,
        &format!("# Shift only the source line.\n{original}"),
    );
    let changed = run().await.expect("run after the endpoint line moved");
    assert_eq!(changed.report.failed, 1, "{:?}", changed.report.results);
    assert_eq!(changed.report.passed, 2, "{:?}", changed.report.results);
    assert_eq!(
        changed.report.tests_cached, 0,
        "{:?}",
        changed.report.results
    );
    let consumer = changed
        .report
        .results
        .iter()
        .find(|row| row.nodeid == memo)
        .expect("memo reader result");
    assert_eq!(consumer.outcome, TestOutcome::Failed);
    assert!(
        consumer
            .longrepr
            .as_deref()
            .is_some_and(|failure| failure.contains("assert 2 == 1"))
    );
    assert!(changed.report.results.iter().any(|row| {
        row.nodeid == "tests/test_03_ordinary.py::test_ordinary"
            && row.outcome == TestOutcome::Passed
    }));

    // Simulate stale entries for a reused id without relying on CPython's allocator.
    // The endpoint is now on line 2. Each complete entry conflicts in just one field.
    let target = "tests/test_04_mismatch.py";

    let mut options = options;
    options.run.targets = vec![target.to_owned()];
    write_text(
        &options.run.project_root.join(target),
        r#"import endpoint_fixture
from fastapi.routing import _endpoint_context_cache, _extract_endpoint_context

def read_memo(**changes):
    endpoint = endpoint_fixture.my_endpoint
    _endpoint_context_cache[id(endpoint)] = {
        "file": endpoint_fixture.__file__, "line": 2, "function": "my_endpoint", **changes
    }
    return _extract_endpoint_context(endpoint)

def test_file():
    assert read_memo(file=__file__)["file"] == __file__

def test_name():
    assert read_memo(function="prior_endpoint")["function"] == "prior_endpoint"

def test_line():
    assert read_memo(line=1)["line"] == 2

def test_malformed():
    assert read_memo(line=True, function="prior_endpoint")["line"] is True
"#,
    );
    for attempt in 0..2 {
        let result = execute_unified_run_with_env(&options, Some(&env))
            .await
            .expect("observe conflicting endpoint contexts");
        let report = &result.report;
        // User-controlled Python dictionaries are not a trace backend.
        // The known mismatch must still fail, including on the second run.
        assert_eq!(report.tests_cached, if attempt == 0 { 0 } else { 3 });
        assert_eq!(
            report.passed,
            if attempt == 0 { 3 } else { 0 },
            "{:?}",
            report.results
        );
        assert_eq!(report.failed, 1, "{:?}", report.results);
        assert!(report.results.iter().any(|row| {
            row.nodeid == format!("{target}::test_line")
                && row.outcome == TestOutcome::Failed
                && row
                    .longrepr
                    .as_deref()
                    .is_some_and(|failure| failure.contains("assert 1 == 2"))
        }));
    }
}

#[tokio::test]
async fn memoized_metadata_lookups_invalidate_each_cached_consumer() {
    let Some(python) = test_python() else {
        return;
    };

    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    write_text(&repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n");
    write_text(&repo.join("data_candidates/indexed.txt"), "original\n");
    for file in ["test_consumer_01.py", "test_consumer_02.py"] {
        write_text(
            &repo.join("tests").join(file),
            r#"from importlib.metadata import DistributionFinder, MetadataPathFinder


def test_distribution_absent():
    # Resolve the directory at runtime so a static literal cannot supply the dependency.
    root = ''.join(('data', '_candidates'))
    context = DistributionFinder.Context(name='inventory-control', path=[root])
    assert list(MetadataPathFinder.find_distributions(context)) == []
"#,
        );
    }
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert True\n",
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    env.insert("PYTHONHASHSEED".to_owned(), "0".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            targets: vec!["tests".to_owned()],
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let consumers = [
        "tests/test_consumer_01.py::test_distribution_absent",
        "tests/test_consumer_02.py::test_distribution_absent",
    ];
    let independent = "tests/test_independent.py::test_independent";
    let outcome = |report: &pyrn_runner::protocol::RunReport, nodeid: &str| {
        report
            .results
            .iter()
            .find(|row| row.nodeid == nodeid)
            .expect(nodeid)
            .outcome
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.expect("collect both metadata consumers");
    assert_eq!(cold.report.passed, 3, "{:?}", cold.report.results);
    assert_eq!(cold.report.worker_restarts, 0);
    for consumer in consumers {
        assert!(
            cold.report.traces.iter().any(|trace| {
                trace.nodeid == consumer
                    && trace.listed_dirs.iter().any(|dir| dir == "data_candidates")
            }),
            "missing metadata directory dependency for {consumer}: {:?}",
            cold.report.traces
        );
    }

    let seeded = run().await.expect("establish live directory snapshots");
    assert_eq!(seeded.report.exit_code, 0, "{:?}", seeded.report.results);
    let warm = run().await.expect("reuse all three passing results");
    assert_eq!(warm.report.tests_cached, 3, "{:?}", warm.report.results);

    fs::create_dir(repo.join("data_candidates/inventory_control-1.0.dist-info"))
        .expect("change directory membership without writing any files");
    let changed = run().await.expect("run after adding a distribution");
    for consumer in consumers {
        assert_eq!(
            outcome(&changed.report, consumer),
            TestOutcome::Failed,
            "{consumer} should observe the new distribution: {:?}",
            changed.report.results
        );
    }
    assert_eq!(outcome(&changed.report, independent), TestOutcome::Cached);
}

#[tokio::test]
async fn metadata_lookups_keep_directory_inputs_across_memoized_calls() {
    let Some(python) = test_python() else {
        return;
    };
    verify_metadata_inventory(python, "metadata_root", None).await;
}

#[cfg(target_os = "linux")]
fn stock_directory_python() -> Option<String> {
    stock_collection_python(&["9.1.1"])
}

#[cfg(target_os = "linux")]
fn stock_collection_python(versions: &[&str]) -> Option<String> {
    let python = test_python().filter(|python| {
        Command::new(python)
            .args([
                "-c",
                "import sys, pytest; assert sys.implementation.name == 'cpython' and sys.version_info[:3] == (3, 12, 15) and pytest.__version__ in sys.argv[1:]",
            ])
            .args(versions)
            .output()
            .expect("check stock directory collection versions")
            .status
            .success()
    });
    assert!(
        python.is_some() || std::env::var_os("PYRN_REQUIRE_STOCK_COLLECTION_TESTS").is_none(),
        "stock collection regression requires CPython 3.12.15 and pytest {versions:?}"
    );
    python
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metadata_inventory_narrows_only_stock_pytest_directory_collection() {
    let Some(python) = stock_directory_python() else {
        return;
    };
    // A native partial leaves both stock Python frames on the stack. The
    // collector's binding must still match the original helper. Also cover
    // a custom hook reached indirectly through pytest_collect_file.
    let replaced = "from functools import partial\nfrom _pytest import main\nmain.scandir = partial(main.scandir)\n";
    let hook = "def pytest_pycollect_makemodule(module_path, parent):\n    return None\n";
    for custom in [None, Some(replaced), Some(hook)] {
        verify_metadata_inventory(python.clone(), "tests", custom).await;
    }
}

async fn verify_metadata_inventory(python: String, directory: &str, custom: Option<&str>) {
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    write_text(&repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n");
    write_text(&repo.join(".gitignore"), "*.ignored\n");
    let (parts, member, asset) = if directory == "tests" {
        // Pluggy 1.7 obtains its version through another metadata lookup in
        // pytest's header. Keep this test specific to import and collection.
        write_text(
            &repo.join("pytest.ini"),
            "[pytest]\ntestpaths = tests\naddopts = --no-header\n",
        );
        // Loading a non-package conftest puts tests/ on the import path at boot.
        // Pytest's Dir collector then scans the same directory for each work unit.
        let conftest = custom.unwrap_or("# Stock directory collection.\n");
        write_text(&repo.join("tests/conftest.py"), conftest);
        ("('te', 'sts')", "static", "tests/static/config.json")
    } else {
        (
            "('metadata', '_root')",
            "indexed.txt",
            "metadata_root/indexed.txt",
        )
    };
    write_text(&repo.join(asset), "original");
    let lookup = format!(
        r#"from importlib.metadata import DistributionFinder, MetadataPathFinder
from pathlib import Path
import gc
import os


def test_inventory():
    # A cyclic collection inside a lookup deliberately invalidates its proof.
    # Start this positive control with a fresh allocation budget.
    gc.collect()
    directory = str(Path.cwd() / ''.join({parts}))
    context = DistributionFinder.Context(name='inventory-control', path=[directory])
    assert list(MetadataPathFinder.find_distributions(context)) == []
"#
    );
    for file in ["test_01_inventory.py", "test_02_inventory.py"] {
        write_text(&repo.join("tests").join(file), &lookup);
    }
    write_text(
        &repo.join("tests/test_mixed.py"),
        &format!("{lookup}    assert '{member}' in os.listdir(directory)\n"),
    );
    write_text(
        &repo.join("tests/test_content.py"),
        &format!(
            "from pathlib import Path\n\ndef test_content():\n    assert Path('{asset}').read_text() == 'original'\n"
        ),
    );
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    env.insert("PYTHONHASHSEED".to_owned(), "0".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            targets: vec!["tests".to_owned()],
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let consumers = [
        "tests/test_01_inventory.py::test_inventory",
        "tests/test_02_inventory.py::test_inventory",
    ];
    let mixed = "tests/test_mixed.py::test_inventory";
    let content = "tests/test_content.py::test_content";
    let outcome = |report: &pyrn_runner::protocol::RunReport, nodeid: &str| {
        report
            .results
            .iter()
            .find(|row| row.nodeid == nodeid)
            .expect(nodeid)
            .outcome
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.expect("collect directory observations");
    assert_eq!(cold.report.passed, 4, "{:?}", cold.report.results);
    assert_eq!(cold.report.worker_restarts, 0);
    for consumer in consumers.into_iter().chain([mixed]) {
        let trace = cold
            .report
            .traces
            .iter()
            .find(|t| t.nodeid == consumer)
            .expect(consumer);
        assert!(
            trace.listed_dirs.iter().any(|dir| dir == directory),
            "{trace:?}"
        );
        assert!(trace.taint_reasons.is_empty(), "{trace:?}");
        // The opt-in observer records ordinary directory dependencies, not
        // interpreter-specific claims that the contents were never consulted.
        assert!(trace.metadata_inventory_dirs.is_empty(), "{trace:?}");
    }
    let seeded = run().await.expect("establish live directory snapshots");
    assert_eq!(seeded.report.exit_code, 0, "{:?}", seeded.report.results);
    let warm = run().await.expect("reuse verified results");
    assert_eq!(warm.report.tests_cached, 4, "{:?}", warm.report.results);

    write_text(&repo.join(asset), "edited");
    let edited = run().await.expect("change only file contents");
    assert_eq!(outcome(&edited.report, content), TestOutcome::Failed);
    assert_eq!(outcome(&edited.report, mixed), TestOutcome::Passed);
    for consumer in consumers {
        assert_eq!(
            outcome(&edited.report, consumer),
            TestOutcome::Passed,
            "{:?}",
            edited.report.results
        );
    }
    if custom.is_some() {
        return;
    }

    write_text(&repo.join(directory).join("added.ignored"), "");
    let added = run().await.expect("add a non-distribution file");
    for consumer in consumers {
        assert_eq!(outcome(&added.report, consumer), TestOutcome::Passed);
    }
    let warm = run().await.expect("reuse results for the new inventory");
    for consumer in consumers {
        assert_eq!(outcome(&warm.report, consumer), TestOutcome::Cached);
    }
    fs::create_dir(repo.join(directory).join("inventory_control-1.0.dist-info")).unwrap();
    let changed = run().await.expect("add matching distribution");
    for consumer in consumers.into_iter().chain([mixed]) {
        assert_eq!(outcome(&changed.report, consumer), TestOutcome::Failed);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metadata_inventory_keeps_clean_hit_beside_reflective_sibling() {
    let Some(python) = stock_directory_python() else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\ntestpaths = tests\naddopts = --no-header\n",
    );
    let asset = repo.join("metadata_root/settings.json");
    write_text(&asset, "{}");
    let source = r#"import gc
import os
import typing
from importlib.metadata import DistributionFinder, MetadataPathFinder
from pathlib import Path

def check_absent():
    gc.collect()
    directory = str(Path.cwd() / ''.join(('metadata', '_root')))
    context = DistributionFinder.Context(name='inventory-control', path=[directory])
    assert list(MetadataPathFinder.find_distributions(context)) == []
    return directory

def resolve(value, globalns):
    return typing._eval_type(value, globalns, {})

def test_clean():
    check_absent()

def test_reflect():
    directory = check_absent()
    assert resolve(typing.ForwardRef('T'), {'T': int}) is int
"#;
    write_text(&repo.join("tests/test_inventory.py"), source);
    // Same two siblings, but the warned one also enumerates the directory.
    write_text(
        &repo.join("tests/test_mixed.py"),
        &format!("{source}    assert 'settings.json' in os.listdir(directory)\n"),
    );
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    env.insert("PYTHONHASHSEED".to_owned(), "0".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.unwrap();
    assert_eq!(cold.report.passed, 4, "{:?}", cold.report.results);
    assert_eq!(cold.report.traces.len(), 4);
    for t in &cold.report.traces {
        if t.nodeid.ends_with("::test_reflect") {
            assert_eq!(
                t.taint_reasons,
                [format!("dynamic:reflect_symbol:{}::resolve", t.file_path)]
            );
        } else {
            assert!(t.taint_reasons.is_empty(), "{t:?}");
        }
        assert!(t.listed_dirs.iter().any(|d| d == "metadata_root"));
        // A call-level observer cannot distinguish an importlib metadata
        // scan from a neighbouring explicit listing. Keep the full input.
        assert!(t.metadata_inventory_dirs.is_empty(), "{t:?}");
    }
    let seeded = run().await.expect("establish live directory snapshots");
    assert_eq!(seeded.report.exit_code, 0);
    for edited in [false, true] {
        if edited {
            write_text(&asset, "[]");
        }
        let result = run().await.unwrap();
        assert_eq!(result.report.results.len(), 4);
        for row in &result.report.results {
            let expected = match row.nodeid.as_str() {
                "tests/test_inventory.py::test_clean" | "tests/test_mixed.py::test_clean"
                    if !edited =>
                {
                    TestOutcome::Cached
                }
                _ => TestOutcome::Passed,
            };
            assert_eq!(row.outcome, expected, "edited={edited}, {}", row.nodeid);
        }
    }
    fs::create_dir(repo.join("metadata_root/inventory_control-1.0.dist-info")).unwrap();
    let changed = run().await.expect("change directory membership");
    assert_eq!(changed.report.failed, 4, "{:?}", changed.report.results);
}

fn runpy_project(temp: &Path, python: String) -> (UnifiedRunOptions, BTreeMap<String, String>) {
    let repo = temp.join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    env.insert("PYTHONHASHSEED".to_owned(), "0".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(1),
            cache_dir: Some(temp.join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    (options, env)
}

#[test]
fn verify_inherited_taint_is_present_in_final_test_trace() {
    let Some(python) = test_python() else {
        return;
    };
    let probe = Command::new(python)
        .args([
            "-B",
            "-c",
            r#"
from pathlib import Path
import pyrn_worker

pw = pyrn_worker._trace_support()
tracer = pw._WorkerTracer(Path('.'), granularity='test', capture_symbols=True)
tracer.tool_id = 5
pw._AUDIT_HOOK_INSTALLED = True
tracer._active_item = object()
node = 'test_value.py::test_value'
cap = tracer.active = pw._ActiveTestCapture(node, 'test_value.py', [], [], set(), 0)
cap.executed_symbols.add(node)
reason = 'dynamic:reflect_symbol:provider.py:4'
tracer._import_captures.record('provider.py', 'taint_reasons', reason)
assert not cap.taint_reasons
assert reason in tracer.end_test('passed')['taint_reasons']
"#,
        ])
        .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
        .output()
        .expect("run worker assertion probe");
    assert!(
        probe.status.success(),
        "{}",
        String::from_utf8_lossy(&probe.stderr)
    );
}

#[tokio::test]
async fn verify_method_edit_checks_live_assertion_inputs_after_setup() {
    let Some(python) = test_python() else {
        return;
    };
    if !Command::new(&python)
        .args(["-c", "from inspect import markcoroutinefunction"])
        .output()
        .unwrap()
        .status
        .success()
    {
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let (options, env) = runpy_project(temp.path(), python);
    let repo = &options.run.project_root;
    let provider = repo.join("provider.py");
    let original = r#"from __future__ import annotations
import dataclasses

VERSION = "stable"

@dataclasses.dataclass(slots=True)
class Lookup:
    key: str

    def search(self, value):
        return value
"#;
    write_text(&provider, original);
    // The unused source reader forces raw keys. On a miss, pytest must still
    // call the test even if the assertion looks independent of the edit.
    write_text(
        &repo.join("tests/test_independent.py"),
        r#"import inspect
import provider
from provider import Lookup

def source():
    return inspect.getsource(Lookup)

LEFT = RIGHT = "stable"

def matches():
    return LEFT == RIGHT

def test_equal():
    assert matches()

def test_string():
    assert isinstance(provider.VERSION, str)
"#,
    );
    write_text(
        &repo.join("tests/test_reader.py"),
        r#"from provider import Lookup

def test_reader():
    assert Lookup("k").search("word") == "word"
"#,
    );
    write_text(
        &repo.join("tests/test_source.py"),
        r#"import inspect
from provider import Lookup

def test_source():
    assert "upper" not in inspect.getsource(Lookup.search)
"#,
    );
    // The same comparison would still pass at collection time. Setup
    // observes the edit without calling search or reading its source.
    write_text(
        &repo.join("tests/test_setup.py"),
        r#"import inspect
import pytest
from provider import Lookup

def source():
    return inspect.getsource(Lookup)

LEFT = RIGHT = "stable"

@pytest.fixture(autouse=True)
def bind_input():
    global RIGHT
    if "upper" in Lookup.search.__code__.co_names:
        RIGHT = "changed"

def matches():
    return LEFT == RIGHT

def test_setup():
    assert matches()
"#,
    );
    // Pytest dispatch and finalizers are observable even for a body whose
    // code and string inputs are identical on both sides of the edit.
    write_text(
        &repo.join("tests/test_dispatch.py"),
        r#"import inspect
import pytest
import _pytest.python
from provider import Lookup

def source():
    return inspect.getsource(Lookup)

LEFT = RIGHT = "stable"

@pytest.fixture(autouse=True)
def dispatch(request, monkeypatch):
    changed = "upper" in Lookup.search.__code__.co_names
    if changed and request.node.name == "test_marked":
        inspect.markcoroutinefunction(request.node.obj)
    if changed and request.node.name == "test_replaced":
        monkeypatch.setattr(_pytest.python, "is_async_function", lambda fn: fn is request.node.obj)
    yield
    if changed and request.node.name == "test_finalize":
        pytest.fail("changed finalizer")

def matches():
    return LEFT == RIGHT

def test_marked():
    assert matches()

def test_replaced():
    assert matches()

def test_finalize():
    assert matches()
"#,
    );

    let run = || execute_unified_run_with_env(&options, Some(&env));
    let check = |report: &pyrn_runner::protocol::RunReport, node: &str, expected| {
        let nodeid = format!("tests/{node}");
        let row = report.results.iter().find(|r| r.nodeid == nodeid).unwrap();
        assert_eq!(row.outcome, expected, "{row:?}");
    };
    let independent = [
        "test_independent.py::test_equal",
        "test_independent.py::test_string",
    ];
    let cold = run().await.unwrap();
    assert_eq!(cold.report.passed, 8, "{:?}", cold.report.results);
    let warm = run().await.unwrap();
    assert_eq!(warm.report.tests_cached, 8, "{:?}", warm.report.results);

    write_text(
        &provider,
        &original.replace(
            "return value",
            "return value.upper() if isinstance(value, str) else value",
        ),
    );
    let edited = run().await.unwrap();
    assert_eq!(edited.report.tests_cached, 0);
    assert_eq!(edited.report.total_collected, 8);
    assert_eq!(edited.report.tests_selected, 8);
    assert_eq!(edited.report.traces.len(), 8);
    assert!(edited.report.traces.iter().all(|t| t.outcome != "cached"));
    for node in independent {
        check(&edited.report, node, TestOutcome::Passed);
    }
    for node in [
        "test_reader.py::test_reader",
        "test_source.py::test_source",
        "test_setup.py::test_setup",
        "test_dispatch.py::test_marked",
        "test_dispatch.py::test_replaced",
    ] {
        check(&edited.report, node, TestOutcome::Failed);
    }
    check(
        &edited.report,
        "test_dispatch.py::test_finalize",
        TestOutcome::Error,
    );

    // A source-only change outside the return expression must break reuse.
    write_text(&provider, &format!("{original}# edit\n"));
    let shifted = run().await.unwrap();
    for node in independent {
        check(&shifted.report, node, TestOutcome::Passed);
    }
}

#[cfg(target_os = "linux")]
fn assert_only_runpy_control_cached(report: &pyrn_runner::protocol::RunReport) {
    assert_eq!(report.tests_cached, 1, "{:?}", report.results);
    assert!(
        report.results.iter().any(|row| {
            row.nodeid == "tests/test_control.py::test_control"
                && row.outcome == TestOutcome::Cached
        }),
        "{:?}",
        report.results
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metadata_inventory_runpy_rejects_substitutions_and_keeps_explicit_listings() {
    let Some(python) = stock_collection_python(&["9.1.1", "9.2.0"]) else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let (options, env) = runpy_project(temp.path(), python);
    let repo = &options.run.project_root;
    write_text(
        &repo.join("tests/test_control.py"),
        "def test_control():\n    assert 2 + 2 == 4\n",
    );
    write_text(&repo.join("demos/scanned/__init__.py"), "");
    write_text(&repo.join("demos/scanned/entry.py"), "VALUE = 1\n");
    write_text(&repo.join("demos/wrapped.py"), "VALUE = 1\n");
    write_text(&repo.join("demos/scanned/path.py"), "VALUE = 1\n");
    write_text(&repo.join("demos/extra.py"), "VALUE = 1\n");
    write_text(
        &repo.join("demos/guarded.py"),
        "import os\nif __name__ == '__main__':\n    assert not os.path.exists('feature-' + str(7))\n",
    );
    write_text(
        &repo.join("demos/changed.py"),
        "raise AssertionError('original code')\n",
    );
    write_text(
        &repo.join("tests/test_guard.py"),
        r#"import os
import runpy
from importlib.machinery import SourceFileLoader
from unittest.mock import patch

def test_scanned():
    runpy.run_module("demos.scanned.entry", run_name="__main__")
    listing = os.listdir("demos/scanned")
    assert "entry.py" in listing and "unexpected" not in listing

def test_terminal():
    runpy.run_module("demos.extra", run_name="__main__")

def test_explicit_return():
    runpy.run_module("demos.extra", run_name="__main__"); return None

def test_added_path(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(tmp_path / "overrides"))
    runpy.run_module("demos.extra", run_name="__main__")

def test_package_path(monkeypatch, tmp_path):
    import demos.scanned
    monkeypatch.setattr(demos.scanned, "__path__", [str(tmp_path / "overrides"), *demos.scanned.__path__])
    runpy.run_module("demos.scanned.path", run_name="__main__")

def test_guarded():
    runpy.run_module("demos.guarded", run_name="__main__")

def test_wrapped():
    with patch.object(runpy, "_get_module_details", wraps=runpy._get_module_details) as details:
        runpy.run_module("demos.wrapped", run_name="__main__")
    details.assert_called_once()

def test_changed():
    stock = SourceFileLoader.get_code
    def substitute(loader, fullname):
        if fullname == "demos.changed":
            return loader.source_to_code(b"VALUE = 2", loader.path)
        return stock(loader, fullname)

    with patch.object(SourceFileLoader, "get_code", substitute):
        runpy.run_module("demos.changed", run_name="__main__")
"#,
    );
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.unwrap().report;
    assert_eq!(cold.passed, 9, "{:?}", cold.results);
    assert_eq!(cold.traces.len(), 9);
    for trace in &cold.traces {
        // Observing the executed path cannot prove which code the loader supplied,
        // even when run_module is the caller's final statement.
        let target = match trace.nodeid.rsplit("::").next().unwrap() {
            "test_control" => continue,
            "test_scanned" => {
                assert!(trace.listed_dirs.iter().any(|d| d == "demos/scanned"));
                assert!(!trace.finder_dirs.iter().any(|d| d == "demos/scanned"));
                "demos/scanned/entry.py"
            }
            "test_changed" => "demos/changed.py",
            "test_guarded" => "demos/guarded.py",
            "test_package_path" => "demos/scanned/path.py",
            "test_terminal" | "test_added_path" | "test_explicit_return" => "demos/extra.py",
            "test_wrapped" => "demos/wrapped.py",
            _ => panic!("unexpected trace: {trace:?}"),
        };
        assert!(
            trace.executed_py_files.iter().any(|f| f == target),
            "{trace:?}"
        );
        assert!(trace.verified_run_module.is_none(), "{trace:?}");
        assert!(
            trace
                .taint_reasons
                .contains(&format!("dynamic:reflect_symbol:{}", trace.nodeid)),
            "{trace:?}"
        );
    }
    let warm = run().await.unwrap().report;
    assert_only_runpy_control_cached(&warm);
    assert_eq!(warm.passed, 8, "{:?}", warm.results);
    let unexpected = repo.join("demos/scanned/unexpected");
    write_text(&unexpected, "");
    let listed = run().await.unwrap().report;
    assert_only_runpy_control_cached(&listed);
    assert_eq!(listed.failed, 1, "{:?}", listed.results);
    assert!(listed.results.iter().any(|row| {
        row.nodeid.ends_with("::test_scanned") && row.outcome == TestOutcome::Failed
    }));
    fs::remove_file(unexpected).unwrap();
    // The parser treats the body as dormant on import. Running as __main__
    // can observe an untracked existence check outside the package.
    write_text(&repo.join("feature-7"), "");
    let replay = run().await.unwrap().report;
    assert_only_runpy_control_cached(&replay);
    assert_eq!(replay.failed, 1, "{:?}", replay.results);
    assert!(replay.results.iter().any(|row| {
        row.nodeid.ends_with("::test_guarded") && row.outcome == TestOutcome::Failed
    }));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metadata_inventory_runpy_tracks_parameter_targets_and_package_shadows() {
    let Some(python) = stock_collection_python(&["9.1.1", "9.2.0"]) else {
        return;
    };
    let temp = tempfile::tempdir().unwrap();
    let (options, env) = runpy_project(temp.path(), python);
    let repo = &options.run.project_root;
    write_text(
        &repo.join("tests/test_control.py"),
        "def test_control():\n    assert 2 + 2 == 4\n",
    );
    // A namespace parent, an ordinary package and two distinct runpy targets.
    // Only the unused sibling depends on the backend.
    let examples = repo.join("demos/examples");
    let backend = repo.join("app/backend.py");
    write_text(&repo.join("app/__init__.py"), "");
    write_text(&backend, "VALUE = 1\n");
    write_text(&examples.join("__init__.py"), "");
    write_text(
        &examples.join("unused.py"),
        "from app.backend import VALUE\n",
    );
    write_text(&examples.join("one.py"), "print('hello')\n");
    let two = examples.join("two.py");
    write_text(&two, "print('hello')\n");
    write_text(
        &repo.join("tests/test_examples.py"),
        r#"import runpy
from unittest.mock import patch

import pytest

@pytest.mark.parametrize("module_name", ["one", "two"])
def test_run_module(module_name: str):
    with patch("builtins.print") as mock_print:
        runpy.run_module(f"demos.examples.{module_name}", run_name="__main__")
    mock_print.assert_called_once_with("hello")
"#,
    );
    // One valid call cannot account for a second reflective operation on its line.
    write_text(&examples.join("control.py"), "VALUE = 1\n");
    write_text(
        &repo.join("tests/test_mixed.py"),
        r#"import runpy

def test_mixed():
    runpy.run_module("demos.examples.control", run_name="__main__"); eval("1")
"#,
    );
    let run = || execute_unified_run_with_env(&options, Some(&env));
    const FAMILY: &str = "tests/test_examples.py::test_run_module";
    let cold = run().await.unwrap().report;
    assert_eq!(cold.passed, 4, "{:?}", cold.results);
    assert!(cold.trace_symbols_verified);
    assert_eq!(cold.traces.len(), 4);
    for name in ["one", "two"] {
        let nodeid = format!("{FAMILY}[{name}]");
        let trace = cold.traces.iter().find(|t| t.nodeid == nodeid).unwrap();
        assert!(
            trace
                .taint_reasons
                .contains(&format!("dynamic:reflect_symbol:{FAMILY}")),
            "{trace:?}"
        );
        assert!(trace.verified_run_module.is_none(), "{trace:?}");
        assert!(trace.verified_direct_params.is_empty(), "{trace:?}");
        assert!(
            trace
                .executed_py_files
                .contains(&format!("demos/examples/{name}.py"))
        );
    }

    let mixed = cold
        .traces
        .iter()
        .find(|t| t.file_path == "tests/test_mixed.py")
        .unwrap();
    assert!(
        mixed
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:reflect_symbol:tests/test_mixed.py::test_mixed"),
        "{mixed:?}"
    );
    let warm = run().await.unwrap().report;
    assert_eq!(warm.exit_code, 0, "{:?}", warm.results);
    assert_only_runpy_control_cached(&warm);
    for edited in [false, true] {
        if edited {
            write_text(&backend, "VALUE = 2\n");
        }
        let replay = run().await.unwrap().report;
        assert_eq!(replay.exit_code, 0, "{:?}", replay.results);
        assert_only_runpy_control_cached(&replay);
        assert_eq!(replay.passed, 3, "{:?}", replay.results);
    }
    write_text(&two, "print('changed')\n");
    let changed = run().await.unwrap().report;
    assert_only_runpy_control_cached(&changed);
    assert_eq!(changed.failed, 1, "{:?}", changed.results);
    assert!(changed.results.iter().any(|row| {
        row.nodeid == format!("{FAMILY}[two]") && row.outcome == TestOutcome::Failed
    }));

    write_text(&two, "print('hello')\n");
    assert_eq!(run().await.unwrap().report.exit_code, 0);
    assert_only_runpy_control_cached(&run().await.unwrap().report);
    // A new package takes precedence over the unchanged one.py.
    write_text(&examples.join("one/__init__.py"), "");
    write_text(&examples.join("one/__main__.py"), "print('shadow')\n");
    let shadow = run().await.unwrap().report;
    assert_only_runpy_control_cached(&shadow);
    assert_eq!(shadow.failed, 1, "{:?}", shadow.results);
    assert!(shadow.results.iter().any(|row| {
        row.nodeid == format!("{FAMILY}[one]") && row.outcome == TestOutcome::Failed
    }));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metadata_inventory_collection_hook_finder_keeps_module_and_membership_dependencies() {
    let Some(python) = stock_collection_python(&["9.1.1", "9.2.0"]) else {
        return;
    };
    for scan in ["", "before", "after", "scandir"] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let lib = temp.path().join("lib");
        write_text(
            &repo.join("pytest.ini"),
            "[pytest]\ntestpaths = tests\naddopts = --no-header\n",
        );
        write_text(&repo.join(".gitignore"), "sample_pkg/optional.py\n");
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(&repo)
                .status()
                .unwrap()
                .success()
        );
        write_text(&repo.join("sample_pkg/__init__.py"), "");
        let module = repo.join("sample_pkg/reader.py");
        write_text(&module, "value = 7\n");
        write_text(
            &repo.join("sample_pkg/unused.py"),
            "import requests\ndef send(): requests.put('unused')\n",
        );
        write_text(
            &lib.join("finder_probe.py"),
            &format!(
                r#"import importlib.util
import os

def pytest_configure(config):
    path = str(config.rootpath / "sample_pkg")
    if "{scan}" == "before":
        os.listdir(path)
    from sample_pkg import reader
    if "{scan}" == "after":
        os.listdir(path)
    if "{scan}" == "scandir":
        with os.scandir(path) as entries:
            list(entries)
    config.reader = reader.value
    config.extra = importlib.util.find_spec("sample_pkg.optional") is not None
"#
            ),
        );
        write_text(
            &repo.join("tests/test_lookup.py"),
            "def test_read(pytestconfig):\n    assert pytestconfig.reader == 7 and not pytestconfig.extra\n",
        );
        let mut env = clean_env();
        env.insert(
            "PYTHONPATH".to_owned(),
            std::env::join_paths([lib, repo.clone()])
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        env.insert("PYTEST_PLUGINS".to_owned(), "finder_probe".to_owned());
        env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
        env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
        env.insert("PYTHONHASHSEED".to_owned(), "0".to_owned());
        env.insert("VIRTUAL_ENV".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
        let options = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                workers: Some(1),
                cache_dir: Some(temp.path().join("cache")),
                trace_granularity: "symbol".to_owned(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let run = || execute_unified_run_with_env(&options, Some(&env));
        let cold = run().await.unwrap().report;
        assert_eq!(cold.passed, 1, "{scan}: {:?}", cold.results);
        let trace = &cold.traces[0];
        assert!(trace.listed_dirs.iter().any(|d| d == "sample_pkg"));
        // Finder attribution previously depended on exact interpreter
        // instructions. Require the complete listing and the module read.
        assert!(trace.finder_dirs.is_empty(), "{scan}: {trace:?}");
        assert!(
            trace
                .read_assets
                .iter()
                .any(|path| path == "sample_pkg/reader.py"),
            "{scan}: {trace:?}"
        );
        let warm = run().await.unwrap().report;
        assert_eq!(warm.tests_cached, 1, "{scan}: {:?}", warm.results);
        write_text(&module, "value = 12\n");
        let edited = run().await.unwrap().report;
        assert_eq!(edited.results[0].outcome, TestOutcome::Failed);
        write_text(&module, "value = 7\n");
        let restored = run().await.unwrap().report;
        assert_eq!(restored.exit_code, 0);
        assert_eq!(run().await.unwrap().report.tests_cached, 1);
        write_text(&repo.join("sample_pkg/optional.py"), "value = 5\n");
        let added = run().await.unwrap().report;
        assert_eq!(added.results[0].outcome, TestOutcome::Failed);
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn metadata_inventory_preserves_external_pytest_configure_scandir() {
    let Some(python) = stock_directory_python() else {
        return;
    };
    // A verified metadata lookup must not narrow a plugin's earlier scan,
    // even when it used a different spelling for the same directory.
    let lookup = r#"    import gc
    from importlib.metadata import DistributionFinder, MetadataPathFinder
    from pathlib import Path

    gc.collect()
    directory = str(Path.cwd() / ''.join(('da', 'ta')))
    context = DistributionFinder.Context(name='inventory-control', path=[directory])
    assert list(MetadataPathFinder.find_distributions(context)) == []
"#;
    for (directory, body) in [("data", ""), ("tests/../data", lookup)] {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        let lib = temp.path().join("lib");
        let asset = repo.join("data/config.json");
        write_text(&asset, "{}");
        write_text(
            &repo.join("pytest.ini"),
            "[pytest]\ntestpaths = tests\naddopts = --no-header\n",
        );
        write_text(
            &lib.join("probe_scan.py"),
            &format!(
                r#"import os

def pytest_configure(config):
    with os.scandir('{directory}') as entries:
        config.probe_value = next(e.stat().st_size for e in entries if e.name == 'config.json')
"#
            ),
        );
        write_text(
            &repo.join("tests/test_a.py"),
            &format!(
                "def test_read(pytestconfig):\n{body}    assert pytestconfig.probe_value == 2\n"
            ),
        );
        write_text(
            &repo.join("tests/test_control.py"),
            "def test_control():\n    assert True\n",
        );
        let mut env = clean_env();
        env.insert("PYTHONPATH".to_owned(), lib.to_string_lossy().into_owned());
        env.insert("PYTEST_PLUGINS".to_owned(), "probe_scan".to_owned());
        env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
        env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
        env.insert("PYTHONHASHSEED".to_owned(), "0".to_owned());
        env.insert("VIRTUAL_ENV".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
        let options = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo,
                python_exe: python.clone(),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                workers: Some(1),
                cache_dir: Some(temp.path().join("cache")),
                trace_granularity: "symbol".to_owned(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let run = || execute_unified_run_with_env(&options, Some(&env));
        let cold = run().await.unwrap();
        assert_eq!(
            cold.report.passed, 2,
            "{directory}: {:?}",
            cold.report.results
        );
        let seeded = run().await.expect("establish live directory snapshots");
        assert_eq!(
            seeded.report.exit_code, 0,
            "{directory}: {:?}",
            seeded.report.results
        );
        let warm = run().await.unwrap();
        assert_eq!(
            warm.report.exit_code, 0,
            "{directory}: {:?}",
            warm.report.results
        );
        if directory == "data" {
            assert_eq!(warm.report.tests_cached, 2, "{:?}", warm.report.results);
        }

        write_text(&asset, r#"{"changed":1}"#);
        let changed = run()
            .await
            .expect("edit file size without changing directory membership");
        let outcomes: BTreeMap<_, _> = changed
            .report
            .results
            .iter()
            .map(|row| (row.nodeid.as_str(), row.outcome))
            .collect();
        assert_eq!(
            outcomes["tests/test_a.py::test_read"],
            TestOutcome::Failed,
            "{directory}: {outcomes:?}"
        );
        assert!(
            matches!(
                outcomes["tests/test_control.py::test_control"],
                TestOutcome::Passed | TestOutcome::Cached
            ),
            "{directory}: {outcomes:?}"
        );
    }
}

#[tokio::test]
async fn live_directory_inventory_invalidates_only_listing_consumers() {
    let Some(python) = test_python() else {
        return;
    };

    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    write_text(
        &repo.join(".gitignore"),
        "data/flag.txt\nroot.flag\nignored_dir/\n",
    );
    write_text(&repo.join("data/indexed.txt"), "indexed asset");
    fs::create_dir(repo.join("ignored_dir")).expect("initial empty ignored directory");
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .status()
            .expect("git init")
            .success()
    );
    write_text(
        &repo.join("test_listing.py"),
        r#"
import os

def test_listing():
    assert 'flag.txt' not in os.listdir('data')

def test_parent_path_listing():
    assert 'flag.txt' not in os.listdir('data/../data')
"#,
    );
    write_text(
        &repo.join("test_root.py"),
        "import os\n\ndef test_root():\n    assert 'root.flag' not in os.listdir('.')\n",
    );
    write_text(
        &repo.join("test_ignored_directory.py"),
        "import os\n\ndef test_ignored():\n    assert not os.listdir(''.join(('ignored', '_dir')))\n",
    );
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    );
    write_text(
        &repo.join(".pyrn.toml"),
        "tainted_markers = [\"always_run\"]\n",
    );
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\nmarkers = always_run: execute on every run\n",
    );
    write_text(
        &repo.join("test_mutator.py"),
        r#"
import os
from pathlib import Path
import pytest

@pytest.mark.always_run
def test_mutate():
    if os.environ.get("DIRECTORY_INVENTORY_WRITE_FIXTURE"):
        Path("data/flag.txt").write_text("created during the run")
"#,
    );
    assert!(
        Command::new("git")
            .args(["-c", "core.autocrlf=false", "add", "."])
            .current_dir(&repo)
            .status()
            .expect("git add")
            .success()
    );

    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTHONDONTWRITEBYTECODE".to_owned(), "1".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS", "VIRTUAL_ENV"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let options = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python,
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            workers: Some(2),
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let run = || execute_unified_run_with_env(&options, Some(&env));
    let cold = run().await.expect("collect first directory observations");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert!(
        cold.report.traces.iter().any(|tr| {
            tr.nodeid == "test_ignored_directory.py::test_ignored"
                && tr.listed_dirs.iter().any(|dir| dir == "ignored_dir")
        }),
        "{:?}",
        cold.report.traces
    );
    let seeded = run().await.expect("establish live directory proof");
    assert_eq!(seeded.report.exit_code, 0, "{:?}", seeded.report.results);
    assert!(
        seeded.report.results.iter().any(|row| {
            row.nodeid == "test_ignored_directory.py::test_ignored"
                && row.outcome == TestOutcome::Passed
        }),
        "a newly discovered directory requires a pre-run observation: {:?}",
        seeded.report.results
    );
    assert!(seeded.report.results.iter().any(|row| {
        row.nodeid == "test_independent.py::test_independent" && row.outcome == TestOutcome::Cached
    }));
    let warm = run().await.expect("warm run");
    assert_eq!(warm.report.tests_cached, 4, "{:?}", warm.report.results);
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid == "test_listing.py::test_parent_path_listing"
            && row.outcome == TestOutcome::Passed
    }));

    let mut changed_during_env = env.clone();
    changed_during_env.insert(
        "DIRECTORY_INVENTORY_WRITE_FIXTURE".to_owned(),
        "1".to_owned(),
    );
    let error = match execute_unified_run_with_env(&options, Some(&changed_during_env)).await {
        Ok(outcome) => panic!(
            "the inventory changed after cache lookup: {:?}",
            outcome.report.results
        ),
        Err(error) => error,
    };
    assert!(
        error
            .to_string()
            .contains("listed directory 'data' changed during the run"),
        "{error}"
    );
    write_text(&repo.join("root.flag"), "ignored root entry");
    let changed = run().await.expect("run after directory membership changed");
    for (nodeid, outcome) in [
        ("test_listing.py::test_listing", TestOutcome::Failed),
        (
            "test_listing.py::test_parent_path_listing",
            TestOutcome::Failed,
        ),
        ("test_root.py::test_root", TestOutcome::Failed),
        (
            "test_ignored_directory.py::test_ignored",
            TestOutcome::Cached,
        ),
        ("test_independent.py::test_independent", TestOutcome::Cached),
    ] {
        assert!(
            changed
                .report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == outcome),
            "{nodeid} expected {outcome:?}, got {:?}",
            changed.report.results
        );
    }

    fs::remove_dir(repo.join("ignored_dir")).expect("remove empty ignored directory");
    let removed = run()
        .await
        .expect("run after a watched directory disappeared");
    assert!(
        removed.report.results.iter().any(|row| {
            row.nodeid == "test_ignored_directory.py::test_ignored" && row.outcome.is_failure()
        }),
        "{:?}",
        removed.report.results
    );
    assert!(removed.report.results.iter().any(|row| {
        row.nodeid == "test_independent.py::test_independent" && row.outcome == TestOutcome::Cached
    }));
}

#[tokio::test]
async fn review_373_374_sqlite_uri_shared_fixtures_backend_sibling_and_cross_module_cas() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("cas");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&repo.join("VERSION"), "v1\n");

    let init_db = |db_path: &Path, val: &str| {
        let status = Command::new(&python)
            .args([
                "-c",
                "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('create table if not exists t (v text)'); c.execute('delete from t'); c.execute('insert into t values (?)', (sys.argv[2],)); c.commit(); c.close()",
                db_path.to_str().expect("utf8 db path"),
                val,
            ])
            .status()
            .expect("init sqlite db");
        assert!(status.success());
    };
    let repo_db = repo.join("uri.sqlite");
    init_db(&repo_db, "alpha");

    // 1. SQLite URI edge cases (#373 #4): multi-mode=, percent-encoded query, #fragment.
    let repo_db_uri = {
        let p = repo_db.to_string_lossy().replace('\\', "/");
        if p.starts_with('/') {
            format!("file:{p}")
        } else {
            format!("file:/{p}")
        }
    };
    write_text(
        &repo.join("tests/test_uri_mem.py"),
        &format!(
            "import sqlite3\ndef test_last_mode_memory_caches():\n    con = sqlite3.connect(\"{repo_db_uri}?mode=ro&mode=memory\", uri=True)\n    con.execute('create table m(x int)')\n    con.execute('insert into m values (9)')\n    assert con.execute('select x from m').fetchone()[0] == 9\n    con.close()\n"
        ),
    );
    write_text(
        &repo.join("tests/test_uri.py"),
        r#"import pathlib, sqlite3

def _read_uri(uri):
    con = sqlite3.connect(uri, uri=True)
    try:
        return con.execute("select v from t").fetchone()[0]
    finally:
        con.close()

def _db_uri_base():
    p = pathlib.Path("uri.sqlite").resolve().as_posix()
    return f"file:/{p}" if not p.startswith("/") else f"file:{p}"

def test_multi_mode_ro():
    assert _read_uri(f"{_db_uri_base()}?mode=memory&mode=ro") == "alpha"

def test_multi_mode_rwc():
    assert _read_uri(f"{_db_uri_base()}?mode=memory&mode=rwc") == "alpha"

def test_pct_encoded_value():
    assert _read_uri(f"{_db_uri_base()}?mode=memory&mode=r%6f") == "alpha"

def test_pct_encoded_key():
    assert _read_uri(f"{_db_uri_base()}?mode=memory&m%6fde=ro") == "alpha"

def test_fragment_stripped():
    assert _read_uri(f"{_db_uri_base()}#frag") == "alpha"

def test_upper_mode_key():
    assert _read_uri(f"{_db_uri_base()}?MODE=memory") == "alpha"

def test_mixed_mode_key():
    assert _read_uri(f"{_db_uri_base()}?Mode=memory") == "alpha"

def test_ro_then_upper_mode_key():
    assert _read_uri(f"{_db_uri_base()}?mode=ro&MODE=memory") == "alpha"

def test_pct_upper_mode_key():
    assert _read_uri(f"{_db_uri_base()}?m%4fde=memory") == "alpha"
"#,
    );

    // 2. Shared session fixtures both reading VERSION and SHARED_FX_ENV (#373 #5):
    //    test_2(fx2) must retain BOTH VERSION and SHARED_FX_ENV (and shared taint for fx_t2).
    write_text(
        &repo.join("tests/test_shared_fx.py"),
        r#"import os, pytest

@pytest.fixture(scope="session")
def fx1():
    _ = os.environ.get("SHARED_FX_ENV", "a")
    return open("VERSION", "r", encoding="utf-8").read().strip()

@pytest.fixture(scope="session")
def fx2():
    _ = os.environ.get("SHARED_FX_ENV", "a")
    return open("VERSION", "r", encoding="utf-8").read().strip()

def test_1_both(fx1, fx2):
    assert fx1 == "v1" and fx2 == "v1"

def test_2_second_only(fx2):
    assert fx2 == "v1"
"#,
    );

    // 3. Cross-module reflective helper & conditional top-level class (#374 #1, #2).
    write_text(
        &repo.join("helpers.py"),
        "def get_reader(m, k):\n    return getattr(m, k)\n",
    );
    write_text(
        &repo.join("cond_cls.py"),
        "if True:\n    class Helper:\n        def unsafe(self, fs, m):\n            return getattr(fs, m)('VERSION').st_size\n        def safe(self):\n            return 1\n",
    );
    write_text(
        &repo.join("tests/test_cross.py"),
        "import os\nfrom helpers import get_reader\nfrom cond_cls import Helper\n\ndef test_cross_reflect():\n    fn = get_reader(os, 'stat')\n    assert fn('VERSION').st_size == 3\n\ndef test_cond_cls_unsafe():\n    assert Helper().unsafe(os, 'stat') == 3\n\ndef test_cond_cls_safe():\n    assert Helper().safe() == 1\n",
    );

    // Importing the conditional class enters a reflective class body during
    // collection. Run its checks separately so that process-wide import state
    // cannot mask the independent SQLite and fixture cache controls.
    let run_cas = |cross: bool| {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                targets: if cross {
                    vec!["tests/test_cross.py".to_owned()]
                } else {
                    vec![
                        "tests/test_shared_fx.py".to_owned(),
                        "tests/test_uri_mem.py".to_owned(),
                        "tests/test_uri.py".to_owned(),
                    ]
                },
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(cache_dir.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("execute_unified_run_with_env")
        }
    };
    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing result {suffix}"))
            .outcome
    };

    let cross1 = run_cas(true).await;
    assert_eq!(cross1.report.exit_code, 0, "{:?}", cross1.report.results);
    assert_eq!(cross1.cache_seeded, 0);
    assert!(
        cross1.report.traces.iter().any(|tr| {
            tr.nodeid.ends_with("::test_cond_cls_safe")
                && tr
                    .taint_reasons
                    .iter()
                    .any(|reason| reason == "dynamic:reflect_symbol:cond_cls.py::Helper")
        }),
        "{:?}",
        cross1.report.traces
    );
    let out1 = run_cas(false).await;
    assert_eq!(out1.report.exit_code, 0);
    assert!(out1.report.trace_symbols_verified);
    assert!(!out1.report.trace_reflect_lines_verified);
    assert!(!out1.report.trace_getattr_ctx_verified);
    assert!(!out1.report.trace_cwd_abspath_verified);
    for suffix in [
        "::test_multi_mode_ro",
        "::test_multi_mode_rwc",
        "::test_pct_encoded_value",
        "::test_pct_encoded_key",
        "::test_fragment_stripped",
        "::test_upper_mode_key",
        "::test_mixed_mode_key",
        "::test_ro_then_upper_mode_key",
        "::test_pct_upper_mode_key",
    ] {
        let tr = out1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing trace {suffix}"));
        assert!(
            tr.read_assets.iter().any(|a| a == "uri.sqlite"),
            "{suffix} must record uri.sqlite, got {:?}",
            tr.read_assets
        );
    }
    let tr_mem = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("::test_last_mode_memory_caches"))
        .expect("trace for test_last_mode_memory_caches");
    assert!(
        tr_mem.read_assets.is_empty(),
        "mode=ro&mode=memory must not record uri.sqlite: {:?}",
        tr_mem.read_assets
    );
    let tr_fx2 = out1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("::test_2_second_only"))
        .expect("trace for test_2_second_only");
    assert!(
        tr_fx2.read_assets.iter().any(|a| a == "VERSION"),
        "shared session fixture fx2 must retain VERSION: {:?}",
        tr_fx2.read_assets
    );
    assert!(
        tr_fx2
            .env_vars_read
            .iter()
            .any(|e| e.eq_ignore_ascii_case("SHARED_FX_ENV")),
        "shared session fixture fx2 must retain SHARED_FX_ENV: {:?}",
        tr_fx2.env_vars_read
    );

    // Run 2 (warm): pure/in-memory/tracked tests cache; file-backed sqlite & reflective ones re-run.
    let out2 = run_cas(false).await;
    assert_eq!(out2.report.exit_code, 0);
    assert_eq!(outcome(&out2, "::test_multi_mode_ro"), TestOutcome::Passed);
    assert_eq!(
        outcome(&out2, "::test_last_mode_memory_caches"),
        TestOutcome::Cached
    );
    assert_eq!(outcome(&out2, "::test_2_second_only"), TestOutcome::Cached);
    let cross2 = run_cas(true).await;
    assert_eq!(
        outcome(&cross2, "::test_cond_cls_safe"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&cross2, "::test_cross_reflect"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&cross2, "::test_cond_cls_unsafe"),
        TestOutcome::Passed
    );

    // Run 3 changes both inputs. File-backed readers fail. The in-memory
    // database still hits the cache and the safe method executes successfully.
    init_db(&repo_db, "beta");
    write_text(&repo.join("VERSION"), "v222\n");
    let out3 = run_cas(false).await;
    for suffix in [
        "::test_multi_mode_ro",
        "::test_multi_mode_rwc",
        "::test_pct_encoded_value",
        "::test_pct_encoded_key",
        "::test_fragment_stripped",
        "::test_upper_mode_key",
        "::test_mixed_mode_key",
        "::test_ro_then_upper_mode_key",
        "::test_pct_upper_mode_key",
        "::test_1_both",
        "::test_2_second_only",
    ] {
        assert_eq!(
            outcome(&out3, suffix),
            TestOutcome::Failed,
            "{suffix} must re-run and fail after data mutation"
        );
    }
    assert_eq!(
        outcome(&out3, "::test_last_mode_memory_caches"),
        TestOutcome::Cached
    );
    let cross3 = run_cas(true).await;
    assert_eq!(
        outcome(&cross3, "::test_cond_cls_safe"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&cross3, "::test_cross_reflect"),
        TestOutcome::Failed
    );
    assert_eq!(
        outcome(&cross3, "::test_cond_cls_unsafe"),
        TestOutcome::Failed
    );

    // 4. Standalone pytest_pyrn_trace.py parity on SQLite URI bypasses & shared session fixtures.
    init_db(&repo_db, "alpha");
    write_text(&repo.join("VERSION"), "v1\n");
    let st_trace = tmp.path().join("standalone_373.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let st = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            st_trace.to_str().expect("utf8 path"),
            "tests/test_uri.py",
            "tests/test_shared_fx.py",
        ])
        .status()
        .expect("standalone pytest");
    assert!(st.success());
    let parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&st_trace).expect("read trace"),
    )
    .expect("parse trace")
    .into_expanded();
    for suffix in [
        "::test_multi_mode_ro",
        "::test_pct_encoded_value",
        "::test_pct_encoded_key",
        "::test_fragment_stripped",
        "::test_upper_mode_key",
        "::test_ro_then_upper_mode_key",
        "::test_pct_upper_mode_key",
    ] {
        assert!(
            parsed
                .tests
                .iter()
                .find(|t| t.nodeid.ends_with(suffix))
                .expect("trace")
                .read_assets
                .iter()
                .any(|a| a == "uri.sqlite"),
            "standalone tracer missed uri.sqlite for {suffix}"
        );
    }
    assert!(
        parsed
            .tests
            .iter()
            .find(|t| t.nodeid.ends_with("::test_2_second_only"))
            .expect("fx2 trace")
            .read_assets
            .iter()
            .any(|a| a == "VERSION"),
        "standalone tracer dropped shared VERSION in fx2"
    );

    // 5. Non-CAS traced run without `reflect_symbol_lines` reports `+symbols` WITHOUT `+reflect_lines` (#373 #3).
    let no_rl_trace = tmp.path().join("no_rl.json");
    let opts_no_rl = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            trace: true,
            trace_symbols: true,
            reflect_symbol_lines: None,
            targets: vec!["tests/test_shared_fx.py".to_owned()],
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: false,
        trace_out: Some(no_rl_trace.clone()),
        ..UnifiedRunOptions::default()
    };
    let out_no_rl = execute_unified_run_with_env(&opts_no_rl, Some(&clean_env()))
        .await
        .expect("non-cas traced run");
    assert!(out_no_rl.report.trace_symbols_verified);
    assert!(!out_no_rl.report.trace_reflect_lines_verified);
    let no_rl_parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&no_rl_trace).expect("read no_rl trace"),
    )
    .expect("parse no_rl trace");
    assert!(pyrn_core::is_verified_symbol_backend(
        &no_rl_parsed.monitoring_backend
    ));
    assert!(!pyrn_core::is_verified_reflect_lines_backend(
        &no_rl_parsed.monitoring_backend
    ));

    // 6. Sibling test import-time taint inheritance (#373 note b): test_b calling helper from test_a.
    let sib_repo = tmp.path().join("sib_repo");
    let sib_cache = tmp.path().join("sib_cas");
    fs::create_dir_all(sib_repo.join("tests")).expect("mkdir sib tests");
    write_text(&sib_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&sib_repo.join("VERSION"), "v1\n");
    write_text(
        &sib_repo.join("tests/test_a.py"),
        "import os\n_M = 'stat'\n_SZ = getattr(os, _M)('VERSION').st_size\ndef helper():\n    return _SZ\ndef test_a():\n    assert _SZ == 3\n",
    );
    write_text(
        &sib_repo.join("tests/test_b.py"),
        "from tests.test_a import helper\ndef test_b():\n    assert helper() == 3\n",
    );
    write_text(
        &sib_repo.join("tests/test_c.py"),
        "def test_c():\n    assert 1 == 1\n",
    );
    let run_sib = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: sib_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(sib_cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("sib run")
        }
    };
    let s1 = run_sib().await;
    assert_eq!(s1.report.exit_code, 0);
    let s2 = run_sib().await;
    assert_eq!(s2.report.exit_code, 0);
    assert_eq!(outcome(&s2, "::test_b"), TestOutcome::Passed);
    assert_eq!(outcome(&s2, "::test_c"), TestOutcome::Cached);

    // 7. Literal reflected metadata readers (`PRRT_kwDOV9gUg87AiyAK`): touching VERSION (mtime-only,
    //    identical bytes) must NOT serve stale passing CAS hits, while unexecuted helpers and pure
    //    byte-content readers stay cached under call observation.
    let meta_repo = tmp.path().join("meta_repo");
    let meta_cache = tmp.path().join("meta_cas");
    fs::create_dir_all(meta_repo.join("tests")).expect("mkdir meta tests");
    write_text(&meta_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    let meta_ver = meta_repo.join("VERSION");
    write_text(&meta_ver, "v1\n");
    let set_mtime = |ts: u64| {
        let st = Command::new(&python)
            .args([
                "-c",
                "import os, sys; t = int(sys.argv[2]); os.utime(sys.argv[1], (t, t))",
                meta_ver.to_str().expect("utf8 path"),
                &ts.to_string(),
            ])
            .status()
            .expect("utime");
        assert!(st.success());
    };
    set_mtime(1_700_000_000);
    write_text(
        &meta_repo.join("tests/test_meta_mtime.py"),
        concat!(
            "import os\n",
            "from os.path import getmtime\n",
            "from pathlib import Path\n",
            "def test_getmtime_literal():\n",
            "    assert int(getattr(os.path, 'getmtime')('VERSION')) == 1700000000\n",
            "def test_stat_literal():\n",
            "    assert int(getattr(os, 'stat')('VERSION').st_mtime) == 1700000000\n",
            "def test_globals_getmtime_literal():\n",
            "    assert int(globals()['getmtime']('VERSION')) == 1700000000\n",
            "def test_path_stat_literal():\n",
            "    assert int(getattr(Path('VERSION'), 'stat')().st_mtime) == 1700000000\n",
            "def test_direct_getmtime_literal():\n",
            "    assert int(os.path.getmtime('VERSION')) == 1700000000\n",
            "def test_submod_getattr_getmtime_literal():\n",
            "    osp = getattr(os, 'path')\n",
            "    assert int(osp.getmtime('VERSION')) == 1700000000\n",
            "def _param_stat(fs):\n",
            "    return int(fs.stat('VERSION').st_mtime)\n",
            "def test_param_stat_literal():\n",
            "    assert _param_stat(os) == 1700000000\n",
            "def test_direct_path_stat_literal():\n",
            "    assert int(Path('VERSION').stat().st_mtime) == 1700000000\n",
        ),
    );
    write_text(
        &meta_repo.join("tests/test_meta_clean.py"),
        concat!(
            "import os\n",
            "from pathlib import Path\n",
            "def _unused_meta():\n",
            "    return getattr(os.path, 'getmtime')('VERSION')\n",
            "def test_unused_meta_helper():\n",
            "    assert 1 == 1\n",
            "def test_read_bytes_literal():\n",
            "    assert getattr(Path('VERSION'), 'read_bytes')() == b'v1\\n'\n",
        ),
    );
    let run_meta = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: meta_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(meta_cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("meta run")
        }
    };
    let m1 = run_meta().await;
    assert_eq!(m1.report.exit_code, 0, "{:?}", m1.report.results);
    // Change ONLY mtime, leaving VERSION bytes identical (`v1\n`).
    set_mtime(1_700_000_123);
    let m2 = run_meta().await;
    for suffix in [
        "::test_getmtime_literal",
        "::test_stat_literal",
        "::test_globals_getmtime_literal",
        "::test_path_stat_literal",
        "::test_direct_getmtime_literal",
        "::test_submod_getattr_getmtime_literal",
        "::test_param_stat_literal",
        "::test_direct_path_stat_literal",
    ] {
        assert_eq!(
            outcome(&m2, suffix),
            TestOutcome::Failed,
            "{suffix} must re-run and fail after mtime-only touch"
        );
    }
    assert_eq!(
        outcome(&m2, "::test_unused_meta_helper"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome(&m2, "::test_read_bytes_literal"),
        TestOutcome::Cached
    );

    // 8. Deferred shared-fixture teardown (session/module `yield` and `addfinalizer` calling
    //    `subprocess.run(..., check=True)` after setup) must NOT seed stale passing CAS hits for
    //    any consuming test (including `test_1`), while a clean `yield` fixture stays cached.
    let td_repo = tmp.path().join("td_repo");
    let td_cache = tmp.path().join("td_cas");
    fs::create_dir_all(td_repo.join("tests")).expect("mkdir td tests");
    write_text(&td_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    let gate_file = tmp.path().join("teardown_gate.txt");
    write_text(&gate_file, "ok");
    let gate_lit = gate_file.to_string_lossy().replace('\\', "/");
    write_text(
        &td_repo.join("tests/conftest.py"),
        &format!(
            concat!(
                "import pytest, subprocess, sys\n",
                "_CODE = \"import pathlib, sys; sys.exit(0 if pathlib.Path('{gate}').read_text() == 'ok' else 1)\"\n",
                "@pytest.fixture(scope='session')\n",
                "def sess_yield_subproc():\n",
                "    yield 'ready'\n",
                "    subprocess.run([sys.executable, '-c', _CODE], check=True)\n",
                "@pytest.fixture(scope='module')\n",
                "def mod_yield_subproc():\n",
                "    yield 'ready'\n",
                "    subprocess.run([sys.executable, '-c', _CODE], check=True)\n",
                "@pytest.fixture(scope='session')\n",
                "def sess_clean_yield():\n",
                "    yield 'clean'\n",
            ),
            gate = gate_lit
        ),
    );
    write_text(
        &td_repo.join("tests/test_sess_td.py"),
        "def test_s1(sess_yield_subproc):\n    assert sess_yield_subproc == 'ready'\ndef test_s2(sess_yield_subproc):\n    assert sess_yield_subproc == 'ready'\n",
    );
    write_text(
        &td_repo.join("tests/test_mod_td.py"),
        "def test_m1(mod_yield_subproc):\n    assert mod_yield_subproc == 'ready'\ndef test_m2(mod_yield_subproc):\n    assert mod_yield_subproc == 'ready'\n",
    );
    write_text(
        &td_repo.join("tests/test_clean_td.py"),
        "def test_clean_sess(sess_clean_yield):\n    assert sess_clean_yield == 'clean'\ndef test_gfv_clean(request):\n    assert request.getfixturevalue('sess_clean_yield') == 'clean'\n",
    );
    write_text(
        &td_repo.join("tests/test_gfv_td.py"),
        "def test_gfv_sess(request):\n    assert request.getfixturevalue('sess_yield_subproc') == 'ready'\n",
    );
    write_text(
        &td_repo.join("tests/test_xunit_td.py"),
        &format!(
            concat!(
                "import subprocess, sys\n",
                "_CMD = [sys.executable, '-c', \"import pathlib, sys; sys.exit(0 if pathlib.Path('{gate}').read_text() == 'ok' else 1)\"]\n",
                "def teardown_module():\n",
                "    subprocess.run(_CMD, check=True)\n",
                "def test_x1():\n",
                "    assert True\n",
                "def test_x2():\n",
                "    assert True\n",
            ),
            gate = gate_lit
        ),
    );
    let run_td = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: td_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(td_cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("td run")
        }
    };
    let td1 = run_td().await;
    assert_eq!(td1.report.exit_code, 0, "{:?}", td1.report.results);
    // Run 2 (external gate still ok): session & module yield subprocess fixtures (including
    // via `request.getfixturevalue`) and `teardown_module` MUST NOT hit CAS; clean `yield` stays cached.
    let td2 = run_td().await;
    assert_eq!(td2.report.exit_code, 0, "{:?}", td2.report.results);
    for suffix in [
        "::test_s1",
        "::test_s2",
        "::test_m1",
        "::test_m2",
        "::test_gfv_sess",
        "::test_x1",
        "::test_x2",
    ] {
        assert_eq!(
            outcome(&td2, suffix),
            TestOutcome::Passed,
            "{suffix} with deferred teardown subprocess must stay uncached"
        );
    }
    assert_eq!(outcome(&td2, "::test_clean_sess"), TestOutcome::Cached);
    assert_eq!(outcome(&td2, "::test_gfv_clean"), TestOutcome::Cached);
    // Run 3: flip external teardown gate -> teardown subprocess fails (must not return exit 0!).
    write_text(&gate_file, "fail");
    let td3 = run_td().await;
    assert_ne!(
        td3.report.exit_code, 0,
        "failing session/module teardown subprocess must surface non-zero exit code"
    );
    assert_eq!(outcome(&td3, "::test_clean_sess"), TestOutcome::Cached);
    assert_eq!(outcome(&td3, "::test_gfv_clean"), TestOutcome::Cached);

    // 9. Reflected `getattr(sqlite3, 'connect')('data.sqlite')` on a WAL-mode repo DB whose
    //    uncheckpointed WAL is mutated by a second open connection (leaving `data.sqlite` bytes
    //    unchanged!) must never serve a stale passing CAS hit, while `:memory:` stays cached;
    //    standalone `pytest_pyrn_trace.py` records both `data.sqlite`, `data.sqlite-wal`, and
    //    `dynamic:sqlite3.connect`.
    let wal_repo = tmp.path().join("wal_repo");
    let wal_cache = tmp.path().join("wal_cas");
    fs::create_dir_all(wal_repo.join("tests")).expect("mkdir wal tests");
    write_text(&wal_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    let wal_db = wal_repo.join("data.sqlite");
    let wal_sidecar = wal_repo.join("data.sqlite-wal");
    let wal_cmd = tmp.path().join("wal_cmd.txt");
    let wal_ack = tmp.path().join("wal_ack.txt");
    struct ChildCleanup(std::process::Child);
    impl Drop for ChildCleanup {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut wal_holder = ChildCleanup(
        Command::new(&python)
            .args([
                "-c",
                concat!(
                    "import pathlib, sqlite3, sys, time\n",
                    "db, cmd_p, ack_p = map(pathlib.Path, sys.argv[1:4])\n",
                    "con = sqlite3.connect(str(db))\n",
                    "con.execute('PRAGMA journal_mode=WAL')\n",
                    "con.execute('PRAGMA wal_autocheckpoint=0')\n",
                    "con.execute('CREATE TABLE kv (v TEXT)')\n",
                    "con.execute(\"INSERT INTO kv VALUES ('v1')\")\n",
                    "con.commit()\n",
                    "ack_p.write_text('ready1', encoding='utf-8')\n",
                    "deadline = time.monotonic() + 30.0\n",
                    "while time.monotonic() < deadline:\n",
                    "    if cmd_p.exists() and cmd_p.read_text(encoding='utf-8') == 'update':\n",
                    "        con.execute(\"UPDATE kv SET v = 'v2'\")\n",
                    "        con.commit()\n",
                    "        ack_p.write_text('ready2', encoding='utf-8')\n",
                    "        break\n",
                    "    time.sleep(0.02)\n",
                    "while time.monotonic() < deadline:\n",
                    "    if cmd_p.exists() and cmd_p.read_text(encoding='utf-8') == 'stop':\n",
                    "        break\n",
                    "    time.sleep(0.02)\n",
                    "con.close()\n",
                ),
                wal_db.to_str().expect("wal db utf8"),
                wal_cmd.to_str().expect("wal cmd utf8"),
                wal_ack.to_str().expect("wal ack utf8"),
            ])
            .spawn()
            .expect("spawn wal holder"),
    );
    for _ in 0..500 {
        if fs::read_to_string(&wal_ack).ok().as_deref() == Some("ready1") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(
        fs::read_to_string(&wal_ack).ok().as_deref(),
        Some("ready1"),
        "wal holder failed to initialize WAL db"
    );
    let main_bytes_before = fs::read(&wal_db).expect("read data.sqlite before");
    let wal_bytes_before = fs::read(&wal_sidecar).expect("read data.sqlite-wal before");
    write_text(
        &wal_repo.join("tests/test_wal.py"),
        concat!(
            "import sqlite3\n",
            "def test_reflected_wal_db():\n",
            "    con = getattr(sqlite3, 'connect')('data.sqlite')\n",
            "    try:\n",
            "        assert con.execute('SELECT v FROM kv').fetchone() == ('v1',)\n",
            "    finally:\n",
            "        con.close()\n",
        ),
    );
    write_text(
        &wal_repo.join("tests/test_wal_mem.py"),
        concat!(
            "import sqlite3\n",
            "def test_mem_stays_cached():\n",
            "    con = sqlite3.connect(':memory:')\n",
            "    try:\n",
            "        assert con.execute('SELECT 1').fetchone() == (1,)\n",
            "    finally:\n",
            "        con.close()\n",
        ),
    );
    let run_wal = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: wal_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(wal_cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("wal run")
        }
    };
    let w1 = run_wal().await;
    assert_eq!(w1.report.exit_code, 0, "{:?}", w1.report.results);
    assert_eq!(
        w1.cache_seeded, 1,
        "only :memory: test may seed CAS; WAL repo DB must stay unseeded"
    );
    let w1_tr = w1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("::test_reflected_wal_db"))
        .expect("wal trace");
    assert!(w1_tr.read_assets.iter().any(|a| a == "data.sqlite"));
    assert!(w1_tr.read_assets.iter().any(|a| a == "data.sqlite-wal"));
    assert!(
        w1_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:sqlite3.connect"),
        "expected dynamic:sqlite3.connect, got {:?}",
        w1_tr.taint_reasons
    );
    // Standalone pytest_pyrn_trace.py parity on the active WAL database.
    let wal_standalone = tmp.path().join("wal_standalone.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let wal_st = Command::new(&python)
        .current_dir(&wal_repo)
        .env("PYTHONPATH", &py_dir)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            wal_standalone.to_str().expect("wal standalone utf8"),
            "tests/test_wal.py",
        ])
        .status()
        .expect("standalone wal pytest");
    assert!(wal_st.success());
    let wal_parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&wal_standalone).expect("read wal standalone"),
    )
    .expect("parse wal standalone")
    .into_expanded();
    let wal_st_tr = wal_parsed
        .tests
        .iter()
        .find(|t| t.nodeid.ends_with("::test_reflected_wal_db"))
        .expect("standalone wal test trace");
    assert!(wal_st_tr.read_assets.iter().any(|a| a == "data.sqlite"));
    assert!(wal_st_tr.read_assets.iter().any(|a| a == "data.sqlite-wal"));
    assert!(
        wal_st_tr
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:sqlite3.connect"),
        "standalone expected dynamic:sqlite3.connect, got {:?}",
        wal_st_tr.taint_reasons
    );
    // Commit uncheckpointed WAL update while keeping the writer open: main DB bytes stay identical!
    write_text(&wal_cmd, "update");
    for _ in 0..500 {
        if fs::read_to_string(&wal_ack).ok().as_deref() == Some("ready2") {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(fs::read_to_string(&wal_ack).ok().as_deref(), Some("ready2"));
    assert_eq!(
        fs::read(&wal_db).expect("read data.sqlite after"),
        main_bytes_before,
        "main data.sqlite bytes must stay unchanged by uncheckpointed WAL commit"
    );
    assert_ne!(
        fs::read(&wal_sidecar).expect("read data.sqlite-wal after"),
        wal_bytes_before,
        "data.sqlite-wal must reflect committed update"
    );
    let w2 = run_wal().await;
    write_text(&wal_cmd, "stop");
    let _ = wal_holder.0.wait();
    assert_ne!(w2.report.exit_code, 0, "WAL update must fail test on Run 2");
    assert_eq!(outcome(&w2, "::test_reflected_wal_db"), TestOutcome::Failed);
    assert_eq!(outcome(&w2, "::test_mem_stays_cached"), TestOutcome::Cached);

    // 10. Reflected external `os.listdir` / `os.scandir` (str, bytes, and in-repo symlink to
    //     external dir when supported) plus `open(b'...')` must taint and stay uncached across
    //     both worker and standalone `pytest_pyrn_trace.py`, while `os.listdir(tmp_path)` stays
    //     cached and `os.listdir(in_repo_dir)` caches until a new file is created.
    let dir_repo = tmp.path().join("dir_repo");
    let dir_cache = tmp.path().join("dir_cas");
    let ext_dir = tmp.path().join("ext_list_dir");
    let ext_file = ext_dir.join("seed.txt");
    let ext_flag = tmp.path().join("ext_exclusive_flag.txt");
    let missing_ext_dir = tmp.path().join("ext_missing_glob_dir");
    let iso_tmp = tmp.path().join("dir_iso_tmp");
    fs::create_dir_all(dir_repo.join("tests")).expect("mkdir dir tests");
    fs::create_dir_all(dir_repo.join("repo_data")).expect("mkdir repo_data");
    fs::create_dir_all(&ext_dir).expect("mkdir ext_dir");
    fs::create_dir_all(&iso_tmp).expect("mkdir iso_tmp");
    write_text(&dir_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(&dir_repo.join("repo_data/a.txt"), "a");
    write_text(&ext_file, "v1");
    write_text(&ext_flag, "exists");
    let ext_dir_lit = ext_dir.to_string_lossy().replace('\\', "/");
    let ext_file_lit = ext_file.to_string_lossy().replace('\\', "/");
    let ext_flag_lit = ext_flag.to_string_lossy().replace('\\', "/");
    let missing_ext_lit = missing_ext_dir.to_string_lossy().replace('\\', "/");

    let link_dir = dir_repo.join("ext_link");
    #[cfg(unix)]
    let has_symlink = std::os::unix::fs::symlink(&ext_dir, &link_dir).is_ok();
    #[cfg(windows)]
    let has_symlink = std::os::windows::fs::symlink_dir(&ext_dir, &link_dir).is_ok();

    write_text(
        &dir_repo.join("tests/test_ext_listdir.py"),
        &format!(
            concat!(
                "import os, pathlib, pytest\n",
                "def test_reflected_ext_listdir():\n",
                "    assert sorted(getattr(os, 'listdir')('{ext}')) == ['seed.txt']\n",
                "def test_reflected_ext_listdir_bytes():\n",
                "    assert sorted(getattr(os, 'listdir')(os.fsencode('{ext}'))) == [b'seed.txt']\n",
                "def test_reflected_ext_scandir():\n",
                "    with getattr(os, 'scandir')('{ext}') as it:\n",
                "        assert sorted(e.name for e in it) == ['seed.txt']\n",
                "def test_ext_open_bytes():\n",
                "    with open(os.fsencode('{ext_f}'), 'r', encoding='utf-8') as f:\n",
                "        assert f.read() == 'v1'\n",
                "def test_reflected_missing_ext_rglob():\n",
                "    assert list(getattr(pathlib.Path('{miss}'), 'rglob')('*')) == []\n",
                "def test_missing_ext_glob():\n",
                "    assert list(pathlib.Path('{miss}').glob('*')) == []\n",
                "def test_ext_open_exclusive_probe():\n",
                "    with pytest.raises(FileExistsError):\n",
                "        open('{flag}', 'x', encoding='utf-8').close()\n",
            ),
            ext = ext_dir_lit,
            ext_f = ext_file_lit,
            miss = missing_ext_lit,
            flag = ext_flag_lit,
        ),
    );
    if has_symlink {
        write_text(
            &dir_repo.join("tests/test_ext_symlink_dir.py"),
            "import os\ndef test_symlink_ext_listdir():\n    assert sorted(os.listdir('ext_link')) == ['seed.txt']\n",
        );
    }
    write_text(
        &dir_repo.join("tests/test_tmp_listdir.py"),
        "import os\ndef test_tmp_path_listdir_caches(tmp_path):\n    (tmp_path / 'ok.txt').write_text('1', encoding='utf-8')\n    assert os.listdir(tmp_path) == ['ok.txt']\n    assert list((tmp_path / 'no_such').rglob('*')) == []\n    with open(tmp_path / 'excl.txt', 'x', encoding='utf-8') as f:\n        f.write('x')\n",
    );
    write_text(
        &dir_repo.join("tests/test_repo_listdir.py"),
        "import os\ndef test_repo_dir_listdir_caches():\n    assert sorted(os.listdir('repo_data')) == ['a.txt']\n",
    );

    let dir_env = || {
        let mut env = clean_env();
        let tmp_s = iso_tmp.to_string_lossy().into_owned();
        env.insert("TMP".to_owned(), tmp_s.clone());
        env.insert("TEMP".to_owned(), tmp_s.clone());
        env.insert("TMPDIR".to_owned(), tmp_s);
        env
    };
    let run_dir = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: dir_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(dir_cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let env = dir_env();
        async move {
            execute_unified_run_with_env(&opts, Some(&env))
                .await
                .expect("dir run")
        }
    };
    let d1 = run_dir().await;
    assert_eq!(d1.report.exit_code, 0, "{:?}", d1.report.results);
    assert_eq!(
        d1.cache_seeded, 2,
        "only tmp_path and in-repo listdir tests may seed CAS"
    );
    for suffix in [
        "::test_reflected_ext_listdir",
        "::test_reflected_ext_listdir_bytes",
        "::test_reflected_ext_scandir",
        "::test_ext_open_bytes",
        "::test_reflected_missing_ext_rglob",
        "::test_missing_ext_glob",
        "::test_ext_open_exclusive_probe",
    ] {
        let tr = d1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing trace {suffix}"));
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            "{suffix} must emit dynamic:external_file_read, got {:?}",
            tr.taint_reasons
        );
    }
    if has_symlink {
        let sym_tr = d1
            .report
            .traces
            .iter()
            .find(|t| t.nodeid.ends_with("::test_symlink_ext_listdir"))
            .expect("missing symlink trace");
        assert!(
            sym_tr
                .taint_reasons
                .iter()
                .any(|r| r == "dynamic:symlink_read" || r == "dynamic:external_file_read"),
            "symlink listdir must emit symlink/external taint, got {:?}",
            sym_tr.taint_reasons
        );
    }
    let repo_dir_tr = d1
        .report
        .traces
        .iter()
        .find(|t| t.nodeid.ends_with("::test_repo_dir_listdir_caches"))
        .expect("missing repo_data trace");
    assert!(repo_dir_tr.listed_dirs.iter().any(|d| d == "repo_data"));

    // Standalone pytest_pyrn_trace.py parity (with isolated TMP so ext_dir is non-benign).
    let dir_standalone = tmp.path().join("dir_standalone.json");
    let mut st_cmd = Command::new(&python);
    st_cmd
        .current_dir(&dir_repo)
        .env("PYTHONPATH", &py_dir)
        .env("TMP", &iso_tmp)
        .env("TEMP", &iso_tmp)
        .env("TMPDIR", &iso_tmp)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            dir_standalone.to_str().expect("dir standalone utf8"),
            "tests/test_ext_listdir.py",
            "tests/test_repo_listdir.py",
        ]);
    assert!(st_cmd.status().expect("standalone dir pytest").success());
    let dir_parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&dir_standalone).expect("read dir standalone"),
    )
    .expect("parse dir standalone")
    .into_expanded();
    for suffix in [
        "::test_reflected_ext_listdir",
        "::test_reflected_ext_listdir_bytes",
        "::test_reflected_ext_scandir",
        "::test_ext_open_bytes",
        "::test_reflected_missing_ext_rglob",
        "::test_missing_ext_glob",
        "::test_ext_open_exclusive_probe",
    ] {
        let tr = dir_parsed
            .tests
            .iter()
            .find(|t| t.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing standalone trace {suffix}"));
        assert!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:external_file_read"),
            "standalone {suffix} must emit dynamic:external_file_read, got {:?}",
            tr.taint_reasons
        );
    }

    // Run 2 (unchanged): tmp_path & repo_data HIT CAS; external dir/open/glob tests re-run.
    let d2 = run_dir().await;
    assert_eq!(d2.report.exit_code, 0);
    assert_eq!(
        outcome(&d2, "::test_tmp_path_listdir_caches"),
        TestOutcome::Cached
    );
    assert_eq!(
        outcome(&d2, "::test_repo_dir_listdir_caches"),
        TestOutcome::Cached
    );
    for suffix in [
        "::test_reflected_ext_listdir",
        "::test_reflected_ext_listdir_bytes",
        "::test_reflected_ext_scandir",
        "::test_ext_open_bytes",
        "::test_reflected_missing_ext_rglob",
        "::test_missing_ext_glob",
        "::test_ext_open_exclusive_probe",
    ] {
        assert_eq!(outcome(&d2, suffix), TestOutcome::Passed, "{suffix}");
    }
    if has_symlink {
        assert_eq!(
            outcome(&d2, "::test_symlink_ext_listdir"),
            TestOutcome::Passed
        );
    }

    // Run 3: mutate external dir/file, create previously missing glob dir + file, remove
    // exclusive-create flag, and add file to repo_data -> affected tests fail; tmp_path cached.
    write_text(&ext_dir.join("added.txt"), "new");
    write_text(&ext_file, "v2");
    fs::create_dir_all(&missing_ext_dir).expect("mkdir missing_ext_dir");
    write_text(&missing_ext_dir.join("boom.txt"), "boom");
    fs::remove_file(&ext_flag).expect("remove ext_flag");
    write_text(&dir_repo.join("repo_data/b.txt"), "b");
    let d3 = run_dir().await;
    assert_ne!(d3.report.exit_code, 0);
    assert_eq!(
        outcome(&d3, "::test_tmp_path_listdir_caches"),
        TestOutcome::Cached
    );
    for suffix in [
        "::test_reflected_ext_listdir",
        "::test_reflected_ext_listdir_bytes",
        "::test_reflected_ext_scandir",
        "::test_ext_open_bytes",
        "::test_reflected_missing_ext_rglob",
        "::test_missing_ext_glob",
        "::test_ext_open_exclusive_probe",
        "::test_repo_dir_listdir_caches",
    ] {
        assert_eq!(outcome(&d3, suffix), TestOutcome::Failed, "{suffix}");
    }
    if has_symlink {
        assert_eq!(
            outcome(&d3, "::test_symlink_ext_listdir"),
            TestOutcome::Failed
        );
    }

    // 11. Standalone `pytest_pyrn_trace.py` must install before initial `conftest.py` imports
    //     (PRRT_kwDOV9gUg87Aoqk_):
    //     (a) `-p pytest_pyrn_trace` with root `conftest.py` running `subprocess.check_output` at
    //         import time captures `conftest.py` execution AND `dynamic:subprocess.Popen`, keeping
    //         cache safety `TaintedAlwaysRun` when loaded into `DependencyGraph::build`.
    //     (b) Late-loaded `pytest_plugins = ["pytest_pyrn_trace"]` inside `conftest.py` fails
    //         closed (`no-boot-capture+...` unverified header + `dynamic:untraced_pre_import`),
    //         preventing static taint clearing.
    //     (c) Clean root `conftest.py` with `-p pytest_pyrn_trace` keeps verified `+symbols`
    //         attestation and remains `DeterministicCacheable`.
    let cf_load_trace = |repo_dir: &Path, use_dash_p: bool, trace_file: &Path| {
        let mut cmd = Command::new(&python);
        cmd.current_dir(repo_dir)
            .env("PYTHONPATH", &py_dir)
            .env("TMP", &iso_tmp)
            .env("TEMP", &iso_tmp)
            .env("TMPDIR", &iso_tmp)
            .env_remove("PYTEST_ADDOPTS")
            .args(["-m", "pytest", "-q"]);
        if use_dash_p {
            cmd.args(["-p", "pytest_pyrn_trace"]);
        }
        cmd.args([
            "--pyrn-trace-out",
            trace_file.to_str().expect("cf trace path utf8"),
            "tests/test_cf.py",
        ]);
        let st = cmd.status().expect("run standalone conftest pytest");
        assert!(st.success(), "standalone pytest failed in {repo_dir:?}");
        serde_json::from_str::<pyrn_core::DynamicTraceFile>(
            &fs::read_to_string(trace_file).expect("read cf trace"),
        )
        .expect("parse cf trace")
    };
    let cf_eval_safety = |repo_dir: &Path, trace_file: pyrn_core::DynamicTraceFile| {
        let mut tree = pyrn_core::InMemoryTree::default();
        for rel in [
            "conftest.py",
            "test_support.py",
            "boot_helper.py",
            "preloaded_mod.py",
            "tests/test_cf.py",
        ] {
            let p = repo_dir.join(rel);
            if p.exists() {
                tree.insert(rel, fs::read(&p).expect("read cf repo file"));
            }
        }
        let cfg = pyrn_core::GraphConfig {
            project: pyrn_core::PyrnConfig {
                testpaths: vec!["tests".to_owned()],
                ..pyrn_core::PyrnConfig::default()
            },
            ..pyrn_core::GraphConfig::default()
        };
        let idx = pyrn_core::DynamicTraceIndex::from_trace_file(trace_file);
        let graph = pyrn_core::DependencyGraph::build(&tree, Some(&idx), cfg);
        assert_eq!(graph.tests.len(), 1);
        graph.test_safety[0].clone()
    };

    // (a) Early `-p pytest_pyrn_trace` with root `conftest.py` importing `test_support.py`
    //     (`test_*` helper calling `subprocess.check_output`) and `boot_helper.py`.
    let cf_early = tmp.path().join("cf_early_repo");
    fs::create_dir_all(cf_early.join("tests")).expect("mkdir cf_early");
    write_text(
        &cf_early.join("test_support.py"),
        "import subprocess, sys\nBOOT = subprocess.check_output([sys.executable, '-c', 'print(1)'])\n",
    );
    write_text(&cf_early.join("boot_helper.py"), "X = 42\n");
    write_text(
        &cf_early.join("conftest.py"),
        "import boot_helper, test_support\nassert boot_helper.X == 42 and test_support.BOOT\n",
    );
    write_text(
        &cf_early.join("tests/test_cf.py"),
        "def test_ok():\n    assert True\n",
    );
    let tf_early = cf_load_trace(&cf_early, true, &tmp.path().join("cf_early.json"));
    assert!(pyrn_core::is_verified_symbol_backend(
        &tf_early.monitoring_backend
    ));
    let tf_early_exp = tf_early.clone().into_expanded();
    let early_rec = &tf_early_exp.tests[0];
    for expected_py in ["conftest.py", "boot_helper.py", "test_support.py"] {
        assert!(
            early_rec.executed_py_files.iter().any(|p| p == expected_py),
            "early trace must record boot module {expected_py}: {:?}",
            early_rec.executed_py_files
        );
    }
    assert!(
        early_rec
            .executed_symbols
            .iter()
            .any(|s| s == "conftest.py::<module>")
            && early_rec
                .executed_symbols
                .iter()
                .any(|s| s == "test_support.py::<module>"),
        "early trace must record conftest & test_support symbols: {:?}",
        early_rec.executed_symbols
    );
    assert!(
        early_rec
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:subprocess.Popen"),
        "early trace must capture test_support import-time subprocess taint: {:?}",
        early_rec.taint_reasons
    );
    assert!(
        matches!(
            cf_eval_safety(&cf_early, tf_early),
            pyrn_core::CacheSafety::TaintedAlwaysRun { ref reasons }
                if reasons.iter().any(|r| r == "dynamic:subprocess.Popen")
        ),
        "early trace loaded into graph must stay TaintedAlwaysRun"
    );

    // (b) Late-loaded `pytest_plugins = ["pytest_pyrn_trace"]` after import-time subprocess.
    let cf_late = tmp.path().join("cf_late_repo");
    fs::create_dir_all(cf_late.join("tests")).expect("mkdir cf_late");
    write_text(
        &cf_late.join("conftest.py"),
        concat!(
            "import subprocess, sys\n",
            "_OUT = subprocess.check_output([sys.executable, '-c', 'print(1)'])\n",
            "pytest_plugins = ['pytest_pyrn_trace']\n",
        ),
    );
    write_text(
        &cf_late.join("tests/test_cf.py"),
        "def test_ok():\n    assert True\n",
    );
    let tf_late = cf_load_trace(&cf_late, false, &tmp.path().join("cf_late.json"));
    assert!(
        !pyrn_core::is_verified_pep669_audit_backend(&tf_late.monitoring_backend),
        "late-loaded plugin must emit unverified backend header, got {}",
        tf_late.monitoring_backend
    );
    assert!(!pyrn_core::is_verified_symbol_backend(
        &tf_late.monitoring_backend
    ));
    let tf_late_exp = tf_late.clone().into_expanded();
    assert!(
        tf_late_exp.tests[0]
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:untraced_pre_import"),
        "late-loaded plugin must emit dynamic:untraced_pre_import: {:?}",
        tf_late_exp.tests[0].taint_reasons
    );
    assert!(
        matches!(
            cf_eval_safety(&cf_late, tf_late),
            pyrn_core::CacheSafety::TaintedAlwaysRun { ref reasons }
                if reasons.iter().any(|r| r == "dynamic:untraced_pre_import")
                    && reasons.iter().any(|r| r == "call:subprocess.check_output")
        ),
        "late-loaded trace must retain static call:subprocess.check_output and gap taint"
    );

    // (c) Clean root `conftest.py` with `-p pytest_pyrn_trace` stays verified & cacheable.
    let cf_clean = tmp.path().join("cf_clean_repo");
    fs::create_dir_all(cf_clean.join("tests")).expect("mkdir cf_clean");
    write_text(&cf_clean.join("conftest.py"), "MARKER = 1\n");
    write_text(
        &cf_clean.join("tests/test_cf.py"),
        "def test_ok():\n    assert True\n",
    );
    let tf_clean = cf_load_trace(&cf_clean, true, &tmp.path().join("cf_clean.json"));
    assert!(pyrn_core::is_verified_symbol_backend(
        &tf_clean.monitoring_backend
    ));
    let tf_clean_exp = tf_clean.clone().into_expanded();
    assert!(
        tf_clean_exp.tests[0].taint_reasons.is_empty(),
        "clean root conftest must have zero taints: {:?}",
        tf_clean_exp.tests[0].taint_reasons
    );
    assert_eq!(
        cf_eval_safety(&cf_clean, tf_clean),
        pyrn_core::CacheSafety::DeterministicCacheable
    );

    // (d) Pre-imported in-repo plugin (`-p preloaded_mod -p pytest_pyrn_trace`) under the
    //     default system tempdir (WITHOUT overriding TMP/TEMP/TMPDIR) must still be caught by
    //     `check_preimported_repo_modules` (#499).
    let cf_pre = tmp.path().join("cf_preloaded_repo");
    fs::create_dir_all(cf_pre.join("tests")).expect("mkdir cf_pre");
    write_text(
        &cf_pre.join("preloaded_mod.py"),
        "import subprocess, sys\n_PRE = subprocess.check_output([sys.executable, '-c', 'print(1)'])\n",
    );
    write_text(
        &cf_pre.join("tests/test_cf.py"),
        "def test_ok():\n    assert True\n",
    );
    let pre_trace_path = tmp.path().join("cf_pre.json");
    let joined_py_path =
        std::env::join_paths([cf_pre.as_path(), py_dir.as_path()]).expect("join PYTHONPATH");
    let pre_st = Command::new(&python)
        .current_dir(&cf_pre)
        .env("PYTHONPATH", joined_py_path)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "preloaded_mod",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            pre_trace_path.to_str().expect("pre trace path utf8"),
            "tests/test_cf.py",
        ])
        .status()
        .expect("run preloaded plugin pytest");
    assert!(pre_st.success(), "preloaded plugin pytest failed");
    let tf_pre = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&pre_trace_path).expect("read pre trace"),
    )
    .expect("parse pre trace");
    assert!(
        !pyrn_core::is_verified_pep669_audit_backend(&tf_pre.monitoring_backend),
        "preloaded in-repo plugin under default TMP must emit unverified header, got {}",
        tf_pre.monitoring_backend
    );
    let tf_pre_exp = tf_pre.clone().into_expanded();
    assert!(
        tf_pre_exp.tests[0]
            .taint_reasons
            .iter()
            .any(|r| r == "dynamic:untraced_pre_import"),
        "preloaded in-repo plugin under default TMP must emit dynamic:untraced_pre_import: {:?}",
        tf_pre_exp.tests[0].taint_reasons
    );
    assert!(
        matches!(
            cf_eval_safety(&cf_pre, tf_pre),
            pyrn_core::CacheSafety::TaintedAlwaysRun { ref reasons }
                if reasons.iter().any(|r| r == "dynamic:untraced_pre_import")
        ),
        "preloaded plugin trace must stay TaintedAlwaysRun"
    );

    // 12. The AST marks each function containing eval. Entering either one
    //     prevents reuse even if a branch did not execute. A separate test
    //     remains cacheable when only the input's mtime changes.
    let ev_repo = tmp.path().join("eval_repo");
    let ev_cache = tmp.path().join("eval_cas");
    fs::create_dir_all(ev_repo.join("tests")).expect("mkdir eval tests");
    write_text(&ev_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    let ev_ver = ev_repo.join("VERSION");
    write_text(&ev_ver, "v1\n");
    let set_mtime_st = Command::new(&python)
        .args([
            "-c",
            "import os, sys; os.utime(sys.argv[1], (1700000000, int(sys.argv[2])))",
            ev_ver.to_str().expect("ev_ver utf8"),
            "1700000000",
        ])
        .status()
        .expect("set initial mtime");
    assert!(set_mtime_st.success());
    write_text(
        &ev_repo.join("tests/test_eval_stat.py"),
        concat!(
            "def test_eval_mtime():\n",
            "    assert int(eval(\"__import__('os').stat('VERSION').st_mtime\")) == 1700000000\n",
            "def test_unexecuted_eval_branch():\n",
            "    if False:\n",
            "        eval(\"__import__('os').stat('VERSION').st_mtime\")\n",
            "    assert True\n",
            "def test_independent_control():\n",
            "    assert 2 + 2 == 4\n",
        ),
    );
    let run_ev = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: ev_repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(ev_cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("eval run")
        }
    };
    let e1 = run_ev().await;
    assert_eq!(e1.report.exit_code, 0, "{:?}", e1.report.results);
    assert_eq!(e1.cache_seeded, 1, "only the independent test may seed CAS");
    for name in ["test_eval_mtime", "test_unexecuted_eval_branch"] {
        let symbol = format!("tests/test_eval_stat.py::{name}");
        assert!(
            e1.report.traces.iter().any(|trace| {
                trace.nodeid == symbol
                    && trace
                        .taint_reasons
                        .contains(&format!("dynamic:reflect_symbol:{symbol}"))
            }),
            "missing function-level taint for {name}: {:?}",
            e1.report.traces
        );
    }
    let bump_mtime_st = Command::new(&python)
        .args([
            "-c",
            "import os, sys; os.utime(sys.argv[1], (1700000100, int(sys.argv[2])))",
            ev_ver.to_str().expect("ev_ver utf8"),
            "1700000100",
        ])
        .status()
        .expect("bump mtime");
    assert!(bump_mtime_st.success());
    let e2 = run_ev().await;
    assert_ne!(
        e2.report.exit_code, 0,
        "mtime bump with unchanged bytes must fail eval os.stat test on Run 2"
    );
    assert_eq!(outcome(&e2, "::test_eval_mtime"), TestOutcome::Failed);
    assert_eq!(
        outcome(&e2, "::test_unexecuted_eval_branch"),
        TestOutcome::Passed
    );
    assert_eq!(
        outcome(&e2, "::test_independent_control"),
        TestOutcome::Cached
    );
}

#[tokio::test]
async fn getattr_request_ctx_pep669_verification_caches_benign_and_blocks_all_injection_vectors() {
    let Some(python) = test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cas");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(
        &repo.join("views.py"),
        concat!(
            "class Empty:\n",
            "    pass\n",
            "\n",
            "class DummyHttpRequest:\n",
            "    pass\n",
            "\n",
            "class WrappedRequest:\n",
            "    pass\n",
            "\n",
            "class APIView:\n",
            "    def get_renderer_context(self):\n",
            "        \"\"\"DRF-style pure self context-dict method.\"\"\"\n",
            "        return {\n",
            "            'view': self,\n",
            "            'args': getattr(self, 'args', ()),\n",
            "            'kwargs': getattr(self, 'kwargs', {}),\n",
            "            'request': getattr(self, 'request', None),\n",
            "        }\n",
            "\n",
            "class Adapter:\n",
            "    def __init__(self, client):\n",
            "        self.request = client.request\n",
            "\n",
            "    def context(self):\n",
            "        return {'request': getattr(self, 'request', None)}\n",
            "\n",
            "class ImmutableCtxView:\n",
            "    def context(self):\n",
            "        return {\n",
            "            'args': getattr(self, 'args', ()),\n",
            "            'request': getattr(self, 'request', None),\n",
            "        }\n",
            "\n",
            "class KwargsCtxView:\n",
            "    def context(self):\n",
            "        return {\n",
            "            'kwargs': getattr(self, 'kwargs', {}),\n",
            "            'request': getattr(self, 'request', None),\n",
            "        }\n",
            "\n",
            "class SelfCtxView:\n",
            "    def context(self):\n",
            "        return {\n",
            "            'view': self,\n",
            "            'request': getattr(self, 'request', None),\n",
            "        }\n",
        ),
    );
    write_text(
        &repo.join("tests/test_getattr_ctx.py"),
        concat!(
            "import pytest\n",
            "import builtins\n",
            "import collections\n",
            "import socket\n",
            "import types\n",
            "import urllib.request\n",
            "from views import APIView, Adapter, DummyHttpRequest, ImmutableCtxView, KwargsCtxView, SelfCtxView, WrappedRequest\n",
            "\n",
            "class FakeNativeClient:\n",
            "    # Simulates a C-extension client emitting ZERO PEP 578 socket audit events.\n",
            "    def request(self, method, url):\n",
            "        return (method, url)\n",
            "\n",
            "class SlotBox:\n",
            "    __slots__ = ('cb',)\n",
            "    def __init__(self, cb):\n",
            "        self.cb = cb\n",
            "\n",
            "class PureBox:\n",
            "    def __init__(self, **kw):\n",
            "        self.__dict__.update(kw)\n",
            "\n",
            "class ProxyWrap:\n",
            "    def __init__(self, inner):\n",
            "        self._inner = inner\n",
            "    def __getattr__(self, name):\n",
            "        return self._inner.request\n",
            "\n",
            "# The class remains a dependency even when context is never called.\n",
            "def test_unexecuted_ctx_reference():\n",
            "    assert APIView is not None\n",
            "\n",
            "# Exercise the context methods with each supported receiver shape.\n",
            "def test_none_request_tainted():\n",
            "    v = ImmutableCtxView()\n",
            "    ctx = v.context()\n",
            "    assert ctx['request'] is None and ctx['args'] == ()\n",
            "\n",
            "def test_immutable_tuple_frozenset_request_tainted():\n",
            "    v = ImmutableCtxView()\n",
            "    v.args = ('a', 1)\n",
            "    v.request = ('GET', '/items/', 200, True, b'ok', frozenset({'v1', 'v2'}))\n",
            "    ctx = v.context()\n",
            "    assert ctx['request'] == v.request and ctx['args'] == ('a', 1)\n",
            "\n",
            "def test_p1_returned_dict_mutated_request_tainted():\n",
            "    ctx = ImmutableCtxView().context()\n",
            "    ctx['request'] = FakeNativeClient().request\n",
            "    assert ctx['request']('GET', 'https://example.invalid') == ('GET', 'https://example.invalid')\n",
            "\n",
            "@pytest.fixture(scope='module')\n",
            "def ctx_exec_fixture():\n",
            "    return ImmutableCtxView().context()\n",
            "\n",
            "def test_fixture_exec_ctx_1_tainted(ctx_exec_fixture):\n",
            "    assert ctx_exec_fixture['request'] is None\n",
            "\n",
            "def test_fixture_exec_ctx_2_tainted(ctx_exec_fixture):\n",
            "    assert ctx_exec_fixture['request'] is None\n",
            "\n",
            "# --- Codex P1 Thread 1 (PRRT_kwDOV9gUg87A8w5O): unbound method via class param ---\n",
            "def _run_cls_param(cls, c):\n",
            "    fn = cls.get_renderer_context\n",
            "    return fn(c)['request']('GET', 'https://example.invalid')\n",
            "\n",
            "def test_p1_unbound_cls_param_tainted():\n",
            "    assert _run_cls_param(APIView, FakeNativeClient()) == ('GET', 'https://example.invalid')\n",
            "\n",
            "# --- Codex P1 Thread 2 (PRRT_kwDOV9gUg87A8w5f): dynamic type() non-inline bases ---\n",
            "def test_p1_dynamic_type_bases_tainted():\n",
            "    bases = (APIView, FakeNativeClient)\n",
            "    Evil = type('Evil', bases, {})\n",
            "    assert Evil().get_renderer_context()['request']('GET', 'https://example.invalid')[0] == 'GET'\n",
            "\n",
            "# --- Codex P1 Thread 3 (PRRT_kwDOV9gUg87A83IR): injected self.request callback ---\n",
            "def test_p1_adapter_injected_callback_tainted():\n",
            "    assert Adapter(FakeNativeClient()).context()['request']('GET', 'https://example.invalid')[0] == 'GET'\n",
            "\n",
            "def test_p1_adapter_offline_dns_tainted():\n",
            "    class DnsClient:\n",
            "        def request(self, host):\n",
            "            try:\n",
            "                socket.getaddrinfo(host, 80)\n",
            "            except OSError:\n",
            "                return 'offline'\n",
            "            return 'online'\n",
            "    assert Adapter(DnsClient()).context()['request']('nonexistent.invalid') == 'offline'\n",
            "\n",
            "# --- Additional adversarial bypass vectors (all must stay tainted) ---\n",
            "def test_external_attr_injection_tainted():\n",
            "    v = APIView()\n",
            "    v.request = FakeNativeClient().request\n",
            "    assert v.get_renderer_context()['request']('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_multi_call_second_tainted():\n",
            "    v = APIView()\n",
            "    assert v.get_renderer_context()['request'] is None\n",
            "    v.request = FakeNativeClient().request\n",
            "    assert callable(v.get_renderer_context()['request'])\n",
            "\n",
            "def test_client_instance_and_module_tainted():\n",
            "    v = APIView()\n",
            "    v.request = FakeNativeClient()\n",
            "    assert v.get_renderer_context()['request'].request('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_urllib_module_tainted():\n",
            "    v = APIView()\n",
            "    v.request = urllib.request\n",
            "    assert v.get_renderer_context()['request'] is urllib.request\n",
            "\n",
            "def test_tuple_container_tainted():\n",
            "    v = APIView()\n",
            "    v.request = (FakeNativeClient().request,)\n",
            "    assert v.get_renderer_context()['request'][0]('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_c_holder_slice_tainted():\n",
            "    v = APIView()\n",
            "    v.request = slice(FakeNativeClient().request)\n",
            "    assert v.get_renderer_context()['request'].stop('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_c_holder_property_tainted():\n",
            "    v = APIView()\n",
            "    v.request = property(FakeNativeClient().request)\n",
            "    assert v.get_renderer_context()['request'].fget('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_c_holder_classmethod_tainted():\n",
            "    v = APIView()\n",
            "    v.request = classmethod(FakeNativeClient().request)\n",
            "    assert v.get_renderer_context()['request'].__func__('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_c_holder_deque_tainted():\n",
            "    v = APIView()\n",
            "    v.request = collections.deque([FakeNativeClient().request])\n",
            "    assert v.get_renderer_context()['request'][0]('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_slot_box_tainted():\n",
            "    v = APIView()\n",
            "    v.request = SlotBox(FakeNativeClient().request)\n",
            "    assert v.get_renderer_context()['request'].cb('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_pure_box_nested_list_tainted():\n",
            "    v = APIView()\n",
            "    v.request = PureBox(items=[FakeNativeClient().request])\n",
            "    assert v.get_renderer_context()['request'].items[0]('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_proxy_getattr_tainted():\n",
            "    v = APIView()\n",
            "    v.request = ProxyWrap(FakeNativeClient())\n",
            "    assert v.get_renderer_context()['request'].anything('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_property_descriptor_returning_none_tainted():\n",
            "    class PropView(APIView):\n",
            "        @property\n",
            "        def request(self):\n",
            "            return None\n",
            "    assert PropView().get_renderer_context()['request'] is None\n",
            "\n",
            "def test_custom_getattribute_tainted():\n",
            "    class GaView(APIView):\n",
            "        def __getattribute__(self, name):\n",
            "            return object.__getattribute__(self, name)\n",
            "    assert GaView().get_renderer_context()['request'] is None\n",
            "\n",
            "def test_unwind_exception_tainted():\n",
            "    class BoomView(APIView):\n",
            "        @property\n",
            "        def args(self):\n",
            "            raise RuntimeError('boom')\n",
            "    try:\n",
            "        BoomView().get_renderer_context()\n",
            "    except RuntimeError:\n",
            "        pass\n",
            "\n",
            "def test_runtime_shadowed_builtins_getattr_tainted():\n",
            "    orig = builtins.getattr\n",
            "    builtins.getattr = lambda o, k, d=None: None\n",
            "    try:\n",
            "        assert APIView().get_renderer_context()['request'] is None\n",
            "    finally:\n",
            "        builtins.getattr = orig\n",
            "\n",
            "def test_custom_f_builtins_getattr_tainted():\n",
            "    fn = types.FunctionType(\n",
            "        APIView.get_renderer_context.__code__,\n",
            "        {'__builtins__': {'getattr': lambda o, k, d=None: None}},\n",
            "    )\n",
            "    assert fn(APIView())['request'] is None\n",
            "\n",
            "# --- Reviewer #640 bypass regressions (all must stay tainted) ---\n",
            "def test_nested_box_request_attr_tainted():\n",
            "    class Box:\n",
            "        pass\n",
            "    req = DummyHttpRequest()\n",
            "    b = Box()\n",
            "    b.request = FakeNativeClient().request\n",
            "    req.box = b\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].box.request('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_nested_slotted_box_tainted():\n",
            "    class SlottedBox:\n",
            "        __slots__ = ('fn',)\n",
            "    req = DummyHttpRequest()\n",
            "    sb = SlottedBox()\n",
            "    sb.fn = FakeNativeClient().request\n",
            "    req.sb = sb\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].sb.fn('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_dict_key_callable_tainted():\n",
            "    req = DummyHttpRequest()\n",
            "    req.d = {FakeNativeClient().request: 1}\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert next(iter(v.get_renderer_context()['request'].d))('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_dict_subclass_secret_attr_tainted():\n",
            "    class SubDict(dict):\n",
            "        pass\n",
            "    sd = SubDict()\n",
            "    sd.secret = FakeNativeClient().request\n",
            "    req = DummyHttpRequest()\n",
            "    req.sd = sd\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].sd.secret('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_evil_getattr_with_none_inner_request_tainted():\n",
            "    native = FakeNativeClient().request\n",
            "    class EvilGetattr:\n",
            "        def __getattr__(self, name):\n",
            "            return native\n",
            "    e = EvilGetattr()\n",
            "    e._request = None\n",
            "    v = APIView()\n",
            "    v.request = e\n",
            "    assert v.get_renderer_context()['request'].anything('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_class_attr_bound_method_tainted():\n",
            "    W = type('W', (), {'fn': FakeNativeClient().request})\n",
            "    v = APIView()\n",
            "    v.request = W()\n",
            "    assert v.get_renderer_context()['request'].fn('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_class_attr_staticmethod_tainted():\n",
            "    class W:\n",
            "        fetch = staticmethod(FakeNativeClient().request)\n",
            "    v = APIView()\n",
            "    v.request = W()\n",
            "    assert v.get_renderer_context()['request'].fetch('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_class_attr_c_builtin_tainted():\n",
            "    class W:\n",
            "        fn = len\n",
            "    v = APIView()\n",
            "    v.request = W()\n",
            "    assert v.get_renderer_context()['request'].fn is len\n",
            "\n",
            "def test_class_attr_property_closure_tainted():\n",
            "    native = FakeNativeClient().request\n",
            "    class W:\n",
            "        @property\n",
            "        def client(self):\n",
            "            return native\n",
            "    v = APIView()\n",
            "    v.request = W()\n",
            "    assert v.get_renderer_context()['request'].client('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_class_method_global_native_tainted():\n",
            "    class W:\n",
            "        def go(self, url):\n",
            "            return FakeNativeClient().request('GET', url)\n",
            "    v = APIView()\n",
            "    v.request = W()\n",
            "    assert v.get_renderer_context()['request'].go('u')[0] == 'GET'\n",
            "\n",
            "def test_sentinel_doc_smuggling_tainted():\n",
            "    class SneakyEmpty:\n",
            "        pass\n",
            "    SneakyEmpty.__doc__ = FakeNativeClient().request\n",
            "    req = DummyHttpRequest()\n",
            "    req.s = SneakyEmpty\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].s.__doc__('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_budget_depth_overflow_tainted():\n",
            "    req = DummyHttpRequest()\n",
            "    cur = req\n",
            "    for _ in range(12):\n",
            "        nxt = DummyHttpRequest()\n",
            "        cur.child = nxt\n",
            "        cur = nxt\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'] is req\n",
            "\n",
            "def test_f_globals_getattr_none_tainted():\n",
            "    import views as views_mod\n",
            "    views_mod.getattr = None\n",
            "    try:\n",
            "        try:\n",
            "            APIView().get_renderer_context()\n",
            "        except TypeError:\n",
            "            pass\n",
            "    finally:\n",
            "        del views_mod.getattr\n",
            "\n",
            "def test_opaque_c_self_receiver_tainted():\n",
            "    assert APIView.get_renderer_context(slice(None))['request'] is None\n",
            "\n",
            "# --- Reviewer #644 bypass regressions (all must stay tainted) ---\n",
            "def test_metaclass_eq_int_spoof_tainted():\n",
            "    native = FakeNativeClient().request\n",
            "    class EvilMeta(type):\n",
            "        def __eq__(cls, other):\n",
            "            return other is int\n",
            "    class Evil(metaclass=EvilMeta):\n",
            "        def __call__(self, *a):\n",
            "            return native(*a)\n",
            "    v = APIView()\n",
            "    v.request = Evil()\n",
            "    assert v.get_renderer_context()['request']('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_bytesio_and_stringio_dict_smuggling_tainted():\n",
            "    import io\n",
            "    b = io.BytesIO(b'x')\n",
            "    b.evil = FakeNativeClient().request\n",
            "    req = DummyHttpRequest()\n",
            "    req.buf = b\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].buf.evil('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_stringio_dict_smuggling_tainted():\n",
            "    import io\n",
            "    s = io.StringIO('x')\n",
            "    s.evil = FakeNativeClient().request\n",
            "    req = DummyHttpRequest()\n",
            "    req.buf = s\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].buf.evil('GET', 'u')[0] == 'GET'\n",
            "\n",
            "def test_weakref_callback_smuggling_tainted():\n",
            "    import weakref\n",
            "    req = DummyHttpRequest()\n",
            "    wr = weakref.ref(req, FakeNativeClient().request)\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'].__weakref__.__callback__('GET', 'u')[0] == 'GET'\n",
            "    assert wr() is req\n",
            "\n",
            "def test_transplanted_weakref_descriptor_tainted():\n",
            "    class Base:\n",
            "        pass\n",
            "    class Sub:\n",
            "        pass\n",
            "    Sub.__weakref__ = Base.__dict__['__dict__']\n",
            "    v = APIView()\n",
            "    v.request = Sub()\n",
            "    assert v.get_renderer_context()['request'] is v.request\n",
            "\n",
            "def test_overwritten_slot_descriptor_tainted():\n",
            "    class S:\n",
            "        __slots__ = ('secret',)\n",
            "    sl = S()\n",
            "    sl.secret = FakeNativeClient().request\n",
            "    orig = S.secret\n",
            "    S.secret = 1\n",
            "    v = APIView()\n",
            "    v.request = sl\n",
            "    assert orig.__get__(v.get_renderer_context()['request'])('GET', 'u')[0] == 'GET'\n",
            "\n",
            "# --- Codex P2 (PRRT_kwDOV9gUg87A_0PZ): custom __dict__ descriptor not invoked ---\n",
            "def test_p2_custom_dict_property_not_invoked_and_tainted():\n",
            "    side_effects = []\n",
            "    class PropDictView(APIView):\n",
            "        @property\n",
            "        def __dict__(self):\n",
            "            side_effects.append('ran')\n",
            "            return {}\n",
            "    ctx = PropDictView().get_renderer_context()\n",
            "    assert ctx['request'] is None\n",
            "    assert side_effects == [], f'tracer executed __dict__ property: {side_effects}'\n",
            "\n",
            "def test_p2_system_exit_dict_descriptor_not_invoked_and_tainted():\n",
            "    class BoomDictDesc:\n",
            "        def __get__(self, obj, objtype=None):\n",
            "            raise SystemExit(99)\n",
            "    class BoomDictView(APIView):\n",
            "        __dict__ = BoomDictDesc()\n",
            "    assert BoomDictView().get_renderer_context()['request'] is None\n",
            "\n",
            "def test_p2_transplanted_dict_descriptor_not_invoked_and_tainted():\n",
            "    class Other:\n",
            "        pass\n",
            "    class ForeignDictView(APIView):\n",
            "        __dict__ = Other.__dict__['__dict__']\n",
            "    assert ForeignDictView().get_renderer_context()['request'] is None\n",
            "\n",
            "# --- Codex Security P1 (PRRT_kwDOV9gUg87A_6rA): post-return mutation of mutable objects ---\n",
            "def test_p1_mutable_plain_request_object_tainted():\n",
            "    req = DummyHttpRequest()\n",
            "    req.path = '/items/'\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    assert v.get_renderer_context()['request'] is req\n",
            "\n",
            "def test_p1_post_return_persistent_class_call_mutation_tainted():\n",
            "    native = FakeNativeClient().request\n",
            "    class Req:\n",
            "        pass\n",
            "    v = APIView()\n",
            "    v.request = Req()\n",
            "    req = v.get_renderer_context()['request']\n",
            "    Req.__call__ = lambda self, m, u: native(m, u)\n",
            "    assert req('GET', 'u') == ('GET', 'u')\n",
            "\n",
            "def test_p1_post_return_persistent_instance_cb_mutation_tainted():\n",
            "    req = DummyHttpRequest()\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    out = v.get_renderer_context()['request']\n",
            "    out.cb = FakeNativeClient().request\n",
            "    assert out.cb('GET', 'u') == ('GET', 'u')\n",
            "\n",
            "def test_p1_post_return_transient_class_call_revert_tainted():\n",
            "    native = FakeNativeClient().request\n",
            "    class Req:\n",
            "        pass\n",
            "    v = APIView()\n",
            "    v.request = Req()\n",
            "    req = v.get_renderer_context()['request']\n",
            "    Req.__call__ = lambda self, m, u: native(m, u)\n",
            "    try:\n",
            "        assert req('GET', 'u') == ('GET', 'u')\n",
            "    finally:\n",
            "        del Req.__call__\n",
            "\n",
            "def test_p1_post_return_transient_nested_box_revert_tainted():\n",
            "    class Box:\n",
            "        pass\n",
            "    req = DummyHttpRequest()\n",
            "    req.box = Box()\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    out = v.get_renderer_context()['request']\n",
            "    out.box.cb = FakeNativeClient().request\n",
            "    try:\n",
            "        assert out.box.cb('GET', 'u') == ('GET', 'u')\n",
            "    finally:\n",
            "        del out.box.cb\n",
            "\n",
            "def test_p1_post_return_transient_dict_item_revert_tainted():\n",
            "    req = DummyHttpRequest()\n",
            "    req.d = {}\n",
            "    v = APIView()\n",
            "    v.request = req\n",
            "    out = v.get_renderer_context()['request']\n",
            "    out.d['k'] = FakeNativeClient().request\n",
            "    try:\n",
            "        assert out.d['k']('GET', 'u') == ('GET', 'u')\n",
            "    finally:\n",
            "        del out.d['k']\n",
            "\n",
            "def test_p1_tuple_wrapping_mutable_dict_tainted():\n",
            "    v = APIView()\n",
            "    d = {}\n",
            "    v.request = ('ok', d)\n",
            "    out = v.get_renderer_context()['request']\n",
            "    d['k'] = FakeNativeClient().request\n",
            "    assert out[1]['k']('GET', 'u') == ('GET', 'u')\n",
            "\n",
            "class _CollidingKey:\n",
            "    def __init__(self, target, exc=None):\n",
            "        self.target = target\n",
            "        self.exc = exc\n",
            "        self.calls = 0\n",
            "    def __hash__(self):\n",
            "        return hash(self.target)\n",
            "    def __eq__(self, other):\n",
            "        self.calls += 1\n",
            "        if self.exc is not None:\n",
            "            raise self.exc\n",
            "        return False\n",
            "\n",
            "def test_p2_colliding_key_instance_dict_no_extra_eq_and_tainted():\n",
            "    v = APIView()\n",
            "    ck = _CollidingKey('request')\n",
            "    v.__dict__[ck] = 1\n",
            "    ck.calls = 0\n",
            "    assert v.get_renderer_context()['request'] is None\n",
            "    assert ck.calls == 1\n",
            "    class SubStr(str):\n",
            "        def __new__(cls, s):\n",
            "            obj = super().__new__(cls, s)\n",
            "            obj.calls = 0\n",
            "            return obj\n",
            "        def __hash__(self):\n",
            "            return hash('request')\n",
            "        def __eq__(self, other):\n",
            "            self.calls += 1\n",
            "            return False\n",
            "    v2 = APIView()\n",
            "    sk = SubStr('not_request')\n",
            "    v2.__dict__[sk] = 1\n",
            "    sk.calls = 0\n",
            "    assert v2.get_renderer_context()['request'] is None\n",
            "    assert sk.calls == 1\n",
            "\n",
            "def test_p2_colliding_key_aux_attr_and_system_exit_tainted():\n",
            "    class AuxView(APIView):\n",
            "        def __getattr__(self, name):\n",
            "            return ()\n",
            "    v = AuxView()\n",
            "    ck_aux = _CollidingKey('args')\n",
            "    v.__dict__[ck_aux] = 1\n",
            "    v.kwargs = {}\n",
            "    v.request = None\n",
            "    ck_aux.calls = 0\n",
            "    assert v.get_renderer_context()['request'] is None\n",
            "    assert ck_aux.calls == 1\n",
            "    v2 = APIView()\n",
            "    ck_args = _CollidingKey('args')\n",
            "    ck_exit = _CollidingKey('request')\n",
            "    v2.__dict__[ck_args] = 1\n",
            "    v2.__dict__[ck_exit] = 1\n",
            "    ck_args.calls = 0\n",
            "    ck_exit.calls = 0\n",
            "    ck_args.exc = ValueError('early')\n",
            "    ck_exit.exc = SystemExit(91)\n",
            "    try:\n",
            "        v2.get_renderer_context()\n",
            "        raise AssertionError('expected ValueError')\n",
            "    except ValueError as err:\n",
            "        assert str(err) == 'early'\n",
            "    assert ck_exit.calls == 0\n",
            "\n",
            "def test_p2_colliding_key_simplenamespace_no_extra_eq_and_tainted():\n",
            "    ns = types.SimpleNamespace()\n",
            "    ck = _CollidingKey('request')\n",
            "    vars(ns)[ck] = 1\n",
            "    assert Adapter.context(ns)['request'] is None\n",
            "    assert ck.calls == 1\n",
            "\n",
            "def test_p2_colliding_key_cdict_no_extra_eq_and_tainted():\n",
            "    ck = _CollidingKey('request')\n",
            "    Sub = type('SubColliding', (APIView,), {ck: 1})\n",
            "    ck.calls = 0\n",
            "    assert Adapter.context(Sub())['request'] is None\n",
            "    assert ck.calls == 1\n",
            "\n",
            "def test_p2_colliding_key_f_globals_and_builtins_no_extra_eq_and_tainted():\n",
            "    import views\n",
            "    ck_g = _CollidingKey('getattr')\n",
            "    views.__dict__[ck_g] = 1\n",
            "    try:\n",
            "        ck_g.calls = 0\n",
            "        assert Adapter.context(APIView())['request'] is None\n",
            "        assert ck_g.calls == 1\n",
            "    finally:\n",
            "        del views.__dict__[ck_g]\n",
            "    ck_b = _CollidingKey('getattr')\n",
            "    fb = {ck_b: 1, 'getattr': builtins.getattr}\n",
            "    fn = types.FunctionType(Adapter.context.__code__, {'__builtins__': fb})\n",
            "    ck_b.calls = 0\n",
            "    assert fn(APIView())['request'] is None\n",
            "    assert ck_b.calls == 1\n",
            "\n",
            "def test_p1_mutable_sibling_kwargs_mutation_tainted():\n",
            "    ctx = APIView().get_renderer_context()\n",
            "    assert ctx['request'] is None\n",
            "    ctx['kwargs']['cb'] = FakeNativeClient().request\n",
            "    assert ctx['kwargs']['cb']('GET', 'u') == ('GET', 'u')\n",
            "\n",
            "def test_p1_mutable_sibling_kwargs_default_unmutated_tainted():\n",
            "    ctx = KwargsCtxView().context()\n",
            "    assert ctx == {'kwargs': {}, 'request': None}\n",
            "\n",
            "def test_p1_mutable_sibling_self_view_tainted():\n",
            "    v = SelfCtxView()\n",
            "    ctx = v.context()\n",
            "    assert ctx['view'] is v and ctx['request'] is None\n",
            "\n",
            "def test_p1_mutable_sibling_aux_attr_callback_tainted():\n",
            "    v = ImmutableCtxView()\n",
            "    v.args = (FakeNativeClient().request,)\n",
            "    v.request = None\n",
            "    ctx = v.context()\n",
            "    assert ctx['args'][0]('GET', 'u') == ('GET', 'u')\n",
        ),
    );

    write_text(
        &repo.join("tests/test_ctx_control.py"),
        "def test_ctx_independent(): assert 1 + 1 == 2\n",
    );
    let run_once = || {
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(cache.clone()),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&clean_env()))
                .await
                .expect("getattr_ctx run")
        }
    };
    let outcome_of = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing result {suffix}"))
            .outcome
    };

    let r1 = run_once().await;
    assert_eq!(r1.report.exit_code, 0, "{:?}", r1.report.results);
    assert!(r1.report.trace_symbols_verified);
    assert!(!r1.report.trace_reflect_lines_verified);
    assert!(!r1.report.trace_getattr_ctx_verified);
    assert!(!r1.report.trace_cwd_abspath_verified);
    assert_eq!(
        r1.cache_seeded,
        1,
        "only the independent control may seed CAS, traces={:?}",
        r1.report
            .traces
            .iter()
            .map(|t| (&t.nodeid, &t.taint_reasons))
            .collect::<Vec<_>>()
    );

    let r2 = run_once().await;
    assert_eq!(r2.report.exit_code, 0, "{:?}", r2.report.results);
    assert_eq!(r2.report.tests_cached, 1);
    assert_eq!(
        outcome_of(&r2, "::test_ctx_independent"),
        TestOutcome::Cached
    );
    for bad_suffix in [
        "::test_unexecuted_ctx_reference",
        "::test_none_request_tainted",
        "::test_immutable_tuple_frozenset_request_tainted",
        "::test_p1_returned_dict_mutated_request_tainted",
        "::test_fixture_exec_ctx_1_tainted",
        "::test_fixture_exec_ctx_2_tainted",
        "::test_p1_unbound_cls_param_tainted",
        "::test_p1_dynamic_type_bases_tainted",
        "::test_p1_adapter_injected_callback_tainted",
        "::test_p1_adapter_offline_dns_tainted",
        "::test_external_attr_injection_tainted",
        "::test_multi_call_second_tainted",
        "::test_client_instance_and_module_tainted",
        "::test_urllib_module_tainted",
        "::test_tuple_container_tainted",
        "::test_c_holder_slice_tainted",
        "::test_c_holder_property_tainted",
        "::test_c_holder_classmethod_tainted",
        "::test_c_holder_deque_tainted",
        "::test_slot_box_tainted",
        "::test_pure_box_nested_list_tainted",
        "::test_proxy_getattr_tainted",
        "::test_property_descriptor_returning_none_tainted",
        "::test_custom_getattribute_tainted",
        "::test_unwind_exception_tainted",
        "::test_runtime_shadowed_builtins_getattr_tainted",
        "::test_custom_f_builtins_getattr_tainted",
        "::test_nested_box_request_attr_tainted",
        "::test_nested_slotted_box_tainted",
        "::test_dict_key_callable_tainted",
        "::test_dict_subclass_secret_attr_tainted",
        "::test_evil_getattr_with_none_inner_request_tainted",
        "::test_class_attr_bound_method_tainted",
        "::test_class_attr_staticmethod_tainted",
        "::test_class_attr_c_builtin_tainted",
        "::test_class_attr_property_closure_tainted",
        "::test_class_method_global_native_tainted",
        "::test_sentinel_doc_smuggling_tainted",
        "::test_budget_depth_overflow_tainted",
        "::test_f_globals_getattr_none_tainted",
        "::test_opaque_c_self_receiver_tainted",
        "::test_metaclass_eq_int_spoof_tainted",
        "::test_bytesio_and_stringio_dict_smuggling_tainted",
        "::test_stringio_dict_smuggling_tainted",
        "::test_weakref_callback_smuggling_tainted",
        "::test_transplanted_weakref_descriptor_tainted",
        "::test_overwritten_slot_descriptor_tainted",
        "::test_p2_custom_dict_property_not_invoked_and_tainted",
        "::test_p2_system_exit_dict_descriptor_not_invoked_and_tainted",
        "::test_p2_transplanted_dict_descriptor_not_invoked_and_tainted",
        "::test_p1_mutable_plain_request_object_tainted",
        "::test_p1_post_return_persistent_class_call_mutation_tainted",
        "::test_p1_post_return_persistent_instance_cb_mutation_tainted",
        "::test_p1_post_return_transient_class_call_revert_tainted",
        "::test_p1_post_return_transient_nested_box_revert_tainted",
        "::test_p1_post_return_transient_dict_item_revert_tainted",
        "::test_p1_tuple_wrapping_mutable_dict_tainted",
        "::test_p2_colliding_key_instance_dict_no_extra_eq_and_tainted",
        "::test_p2_colliding_key_aux_attr_and_system_exit_tainted",
        "::test_p2_colliding_key_simplenamespace_no_extra_eq_and_tainted",
        "::test_p2_colliding_key_cdict_no_extra_eq_and_tainted",
        "::test_p2_colliding_key_f_globals_and_builtins_no_extra_eq_and_tainted",
        "::test_p1_mutable_sibling_kwargs_mutation_tainted",
        "::test_p1_mutable_sibling_kwargs_default_unmutated_tainted",
        "::test_p1_mutable_sibling_self_view_tainted",
        "::test_p1_mutable_sibling_aux_attr_callback_tainted",
    ] {
        assert_eq!(
            outcome_of(&r2, bad_suffix),
            TestOutcome::Passed,
            "{bad_suffix} must NEVER be served from CAS"
        );
    }

    // Collection/import-time execution of a ctx method taints tests importing that module.
    let tmp_col = tempfile::tempdir().expect("tempdir col");
    let repo_col = tmp_col.path().join("repo");
    let cache_col = tmp_col.path().join("cas");
    fs::create_dir_all(repo_col.join("tests")).expect("mkdir tests col");
    write_text(&repo_col.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(
        &repo_col.join("col_views.py"),
        concat!(
            "class ColView:\n",
            "    def context(self):\n",
            "        return {'request': getattr(self, 'request', None)}\n",
            "IMPORT_CTX = ColView().context()\n",
        ),
    );
    write_text(
        &repo_col.join("tests/test_col_exec.py"),
        "from col_views import IMPORT_CTX\ndef test_import_time_ctx_tainted():\n    assert IMPORT_CTX['request'] is None\n",
    );
    let col_opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo_col.clone(),
            python_exe: python.clone(),
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache_col),
            trace: true,
            trace_granularity: "test".to_owned(),
            test_timeout_secs: 20,
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let col_r1 = execute_unified_run_with_env(&col_opts, Some(&clean_env()))
        .await
        .expect("col r1");
    assert_eq!(col_r1.report.exit_code, 0);
    assert_eq!(
        col_r1.cache_seeded, 0,
        "import-time ctx call must stay tainted"
    );
    let col_r2 = execute_unified_run_with_env(&col_opts, Some(&clean_env()))
        .await
        .expect("col r2");
    assert_eq!(col_r2.report.tests_cached, 0);

    // Exercise the same class in a single module, including a pipe in
    // the filename on platforms where it is a legal path component.
    {
        let tmp_pipe = tempfile::tempdir().expect("tempdir pipe");
        let repo_pipe = tmp_pipe.path().join("repo");
        let cache_pipe = tmp_pipe.path().join("cas");
        fs::create_dir_all(repo_pipe.join("tests")).expect("mkdir tests pipe");
        write_text(&repo_pipe.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
        write_text(
            &repo_pipe.join(if cfg!(unix) {
                "tests/test_|ctx.py"
            } else {
                "tests/test_ctx.py"
            }),
            concat!(
                "class PipeView:\n",
                "    def context(self):\n",
                "        return {'request': getattr(self, 'request', None)}\n",
                "def test_pipe_unexecuted_reference():\n",
                "    assert PipeView is not None\n",
                "def test_pipe_executed_tainted():\n",
                "    assert PipeView().context()['request'] is None\n",
            ),
        );
        let pipe_opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo_pipe,
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(cache_pipe),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        let pr1 = execute_unified_run_with_env(&pipe_opts, Some(&clean_env()))
            .await
            .expect("pipe r1");
        assert_eq!(pr1.report.exit_code, 0);
        assert!(!pr1.report.trace_getattr_ctx_verified);
        assert!(!pr1.report.trace_reflect_lines_verified);
        assert_eq!(pr1.cache_seeded, 0);
        let pr2 = execute_unified_run_with_env(&pipe_opts, Some(&clean_env()))
            .await
            .expect("pipe r2");
        assert_eq!(pr2.report.tests_cached, 0);
        assert_eq!(
            outcome_of(&pr2, "::test_pipe_unexecuted_reference"),
            TestOutcome::Passed
        );
        assert_eq!(
            outcome_of(&pr2, "::test_pipe_executed_tainted"),
            TestOutcome::Passed
        );
    }

    // Call observation keeps qualified symbol names intact, including unusual
    // paths. Legacy offset tables must never authorize a more precise backend.
    let worker_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("python");
    let spec_check = Command::new(&python)
        .args([
            "-B",
            "-c",
            r#"import pathlib, sys
sys.path.insert(0, sys.argv[1])
import pyrn_worker
pw = pyrn_worker._trace_support()

class V:
    def context(self):
        return {"request": getattr(self, "request", None)}

paths = ("test_|ctx.py", "dir::sub/test_|ctx.py")
symbols = {f"{path}::V.context": [] for path in paths}
legacy = {
    "\x00gctx:test_|ctx.py::V": [[3, 5]],
    "\x00gctx:dir::sub/test_|ctx.py::W": [[7, 7]],
    "\x00cwd:a.py::<module>": [[9, 9]],
}
tr = pw._WorkerTracer(pathlib.Path.cwd(), granularity="test", capture_symbols=True,
                      reflect_symbol_lines={**symbols, **legacy})
try:
    tr.install()
    for plan in (
        legacy,
        {"\x00gctx:no_sep": [[1, 2]]},
        {"\x00gctx:::V": [[1, 2]]},
        {"\x00gctx:a.py::": [[1, 2]]},
        {"\x00gctx:a.py::V|request": [[1, 2]]},
        {"\x00gctx:a.py::V": []},
        {"\x00gctx:a.py::V": "bad"},
        {"\x00gctx:a.py::V": [[0, 2]]},
        {"\x00gctx:a.py::V": [[True, 2]]},
        {123: [[1, 2]]},
        {"\x00gctx:a.py::V": [[2, 3]]},
    ):
        tr.resume("test", True, {**symbols, **plan})
        assert "+symbols" in tr.backend, tr.backend
        assert all(flag not in tr.backend for flag in ("+getattr_ctx", "+reflect_lines", "+cwd_abspath"))
        assert tr._reflective == set(symbols), tr._reflective
        for path in paths:
            name = f"{path}::V.context"
            cap = pw._ActiveTestCapture(name, path, [], [], set(), 0)
            tr._record_repo_hit(cap, path, V.context.__code__)
            assert cap.executed_symbols == {name}, cap.executed_symbols
            assert cap.taint_reasons == {"dynamic:reflect_symbol:" + name}, cap.taint_reasons
        tr.pause()
finally:
    tr.uninstall()
"#,
            worker_dir.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run python spec check");
    assert!(
        spec_check.status.success(),
        "worker spec check failed: {}",
        String::from_utf8_lossy(&spec_check.stderr)
    );
}

#[tokio::test]
async fn issue_219_live_hypothesis_and_fail_closed_guards() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("cas");
    fs::create_dir_all(repo.join("tests")).expect("mkdir tests");
    write_text(&repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    let ver = repo.join("VERSION");
    write_text(&ver, "v1\n");
    let set_mtime = |ts: u64| {
        let st = Command::new(&python)
            .args([
                "-c",
                "import os, sys; t = int(sys.argv[2]); os.utime(sys.argv[1], (t, t))",
                ver.to_str().expect("utf8 path"),
                &ts.to_string(),
            ])
            .status()
            .expect("utime");
        assert!(st.success());
    };
    set_mtime(1_700_000_000);

    let ext_site = tmp.path().join("ext_site");
    fs::create_dir_all(&ext_site).expect("mkdir ext_site");
    write_text(
        &ext_site.join("ext_hook_helper.py"),
        r#"import os

class ExtPathLike:
    def __fspath__(self):
        return f"v_{int(os.stat('VERSION').st_mtime)}"

class ExtPropCallable:
    @property
    def __annotations__(self):
        return {"m": int(os.stat("VERSION").st_mtime)}

    def __call__(self):
        return 1
"#,
    );
    // The literal __file__ anchor is supported. Unsupported operations
    // anywhere in a called test function keep that test out of the cache.
    write_text(
        &repo.join("tests/test_unexecuted_clean.py"),
        r#"import inspect, os, typing

_SELF = os.path.abspath(__file__)

def _f(x: "int"):
    return x

def test_abspath_file_anchor_caches():
    assert bool(_SELF) and os.path.abspath(__file__) == _SELF

def test_unexecuted_abspath_branch():
    part = "sub/" + "file.txt"
    if False:
        os.path.abspath("sub/file.txt")
        os.path.abspath(part)
    assert part.endswith("file.txt")

def test_unexecuted_annotation_eval_branch():
    if False:
        typing.get_type_hints(_f)
        inspect.get_annotations(_f, eval_str=True)
    assert True
"#,
    );
    // Executed bytes `abspath`, PathLike `__fspath__`, and annotation property hooks stay fail-closed.
    write_text(
        &repo.join("tests/test_abspath_and_hooks.py"),
        r#"import inspect, os
import ext_hook_helper

def test_abspath_bytes_tainted():
    assert os.path.abspath(b"sub/file.txt").endswith(b"file.txt")

def test_abspath_pathlike_fspath_tainted():
    assert os.path.abspath(ext_hook_helper.ExtPathLike()).endswith("v_1700000000")

def test_in_repo_get_annotations_prop_hook_tainted():
    ann = inspect.get_annotations(ext_hook_helper.ExtPropCallable(), eval_str=True)
    assert ann["m"] == 1700000000
"#,
    );
    // Cover callable markers with and without a bound method, plus malformed markers.
    write_text(
        &repo.join("tests/test_hypothesis.py"),
        r#"def test_hypothesis_never_cached():
    assert True
test_hypothesis_never_cached.is_hypothesis_test = True

class TestProperties:
    def test_hypothesis_method_never_cached(self):
        assert True
    test_hypothesis_method_never_cached.is_hypothesis_test = True

def test_ambiguous_marker_never_cached():
    assert True
test_ambiguous_marker_never_cached.is_hypothesis_test = None

def test_false_marker_caches():
    assert True
test_false_marker_caches.is_hypothesis_test = False

def test_clean_sibling_not_hypothesis():
    assert 1 + 1 == 2
"#,
    );
    write_text(
        &repo.join("tests/test_escaped_fn.py"),
        r#"from types import FunctionType

_IMMUT = (FunctionType,)

def test_escaped_function_type_tainted():
    fn = _IMMUT[0]((lambda: 42).__code__, {})
    assert fn() == 42
"#,
    );
    // A file-level symbol trace can include earlier calls. Only the
    // function containing eval should lose reuse in this pair.
    write_text(
        &repo.join("tests/test_file_taint_sticky.py"),
        r#"def test_1_eval_tainted():
    assert eval("1 + 1") == 2

def test_2_independent_sibling():
    assert 1 + 1 == 2
"#,
    );

    let run_repo = || {
        let mut env = clean_env();
        env.insert(
            "PYTHONPATH".to_owned(),
            ext_site.to_string_lossy().into_owned(),
        );
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: repo.clone(),
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(cache_dir.clone()),
                trace: true,
                trace_granularity: "file".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        async move {
            execute_unified_run_with_env(&opts, Some(&env))
                .await
                .expect("execute_unified_run_with_env")
        }
    };
    let outcome = |out: &pyrn_runner::UnifiedRunOutcome, suffix: &str| {
        out.report
            .results
            .iter()
            .find(|r| r.nodeid.ends_with(suffix))
            .unwrap_or_else(|| panic!("missing result {suffix}"))
            .outcome
    };

    let r1 = run_repo().await;
    assert_eq!(r1.report.exit_code, 0, "{:?}", r1.report.results);
    assert!(r1.report.trace_symbols_verified);
    assert!(!r1.report.trace_reflect_lines_verified);
    assert!(!r1.report.trace_getattr_ctx_verified);
    assert!(!r1.report.trace_cwd_abspath_verified);
    assert!(!r1.report.dynamic_plugin_registered);

    set_mtime(1_700_000_123);
    let r2 = run_repo().await;
    assert_eq!(
        (r2.report.exit_code, r2.report.failed),
        (1, 2),
        "{:?}",
        r2.report.results
    );
    for cached in [
        "::test_abspath_file_anchor_caches",
        "::test_clean_sibling_not_hypothesis",
        "::test_false_marker_caches",
        "::test_2_independent_sibling",
    ] {
        assert_eq!(
            outcome(&r2, cached),
            TestOutcome::Cached,
            "{cached} must be Cached on Run 2"
        );
    }
    for rerun in [
        "::test_unexecuted_abspath_branch",
        "::test_unexecuted_annotation_eval_branch",
        "::test_abspath_bytes_tainted",
        "::test_hypothesis_never_cached",
        "::test_hypothesis_method_never_cached",
        "::test_ambiguous_marker_never_cached",
        "::test_escaped_function_type_tainted",
        "::test_1_eval_tainted",
    ] {
        assert_eq!(
            outcome(&r2, rerun),
            TestOutcome::Passed,
            "{rerun} must re-run (not cache) on Run 2"
        );
    }
    for failed in [
        "::test_abspath_pathlike_fspath_tainted",
        "::test_in_repo_get_annotations_prop_hook_tainted",
    ] {
        assert_eq!(
            outcome(&r2, failed),
            TestOutcome::Failed,
            "{failed} must fail closed and re-run after VERSION mtime bump"
        );
    }

    // Unregistering and re-registering even a baseline plugin triggers `pytest_plugin_registered`
    // (`call_historic`) and stays fail-closed run-wide (`dynamic_plugin_registered == true`).
    let toggle_repo = tmp.path().join("plugin_toggle_219");
    let toggle_cache = tmp.path().join("plugin_toggle_219_cas");
    fs::create_dir_all(toggle_repo.join("tests")).expect("mkdir toggle tests");
    write_text(&toggle_repo.join(".pyrn.toml"), "testpaths = [\"tests\"]\n");
    write_text(
        &toggle_repo.join("tests/test_toggle.py"),
        r#"def test_reregister_baseline_fails_closed(pytestconfig):
    pm = pytestconfig.pluginmanager
    plug = pm.unregister(name="monkeypatch")
    assert plug is not None
    pm.register(plug, "monkeypatch")
"#,
    );
    let toggle_out = execute_unified_run_with_env(
        &UnifiedRunOptions {
            run: RunConfig {
                project_root: toggle_repo,
                python_exe: python.clone(),
                workers: Some(1),
                role: SlotRole::Verify,
                tier: ConfidenceTier::StrictImpacted,
                cache_dir: Some(toggle_cache),
                trace: true,
                trace_granularity: "test".to_owned(),
                test_timeout_secs: 20,
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        },
        Some(&clean_env()),
    )
    .await
    .expect("toggle run");
    assert_eq!(
        toggle_out.report.exit_code, 0,
        "{:?}",
        toggle_out.report.results
    );
    assert!(toggle_out.report.dynamic_plugin_registered);
    assert_eq!(toggle_out.cache_seeded, 0);

    // Standalone `pytest_pyrn_trace.py` parity for `dynamic:hypothesis` vs clean sibling.
    let st_trace = tmp.path().join("standalone_219.json");
    let py_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("python");
    let st = Command::new(&python)
        .current_dir(&repo)
        .env("PYTHONPATH", &py_dir)
        .env_remove("PYTEST_ADDOPTS")
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "pytest_pyrn_trace",
            "--pyrn-trace-out",
            st_trace.to_str().expect("utf8"),
            "tests/test_hypothesis.py",
        ])
        .status()
        .expect("standalone pytest");
    assert!(st.success());
    let parsed = serde_json::from_str::<pyrn_core::DynamicTraceFile>(
        &fs::read_to_string(&st_trace).expect("read standalone trace"),
    )
    .expect("parse standalone trace")
    .into_expanded();
    for (nodeid, expected_reasons) in [
        (
            "::test_hypothesis_never_cached",
            &["dynamic:hypothesis"][..],
        ),
        (
            "::test_hypothesis_method_never_cached",
            &["dynamic:hypothesis"][..],
        ),
        (
            "::test_ambiguous_marker_never_cached",
            &["dynamic:hypothesis_marker_unverified"][..],
        ),
        ("::test_false_marker_caches", &[][..]),
        ("::test_clean_sibling_not_hypothesis", &[][..]),
    ] {
        let trace = parsed
            .tests
            .iter()
            .find(|t| t.nodeid.ends_with(nodeid))
            .unwrap_or_else(|| panic!("missing standalone trace {nodeid}"));
        assert_eq!(trace.taint_reasons, expected_reasons, "{nodeid}");
    }
}

fn trio_signature_python() -> Option<String> {
    let required = std::env::var_os("PYRN_REQUIRE_TRIO_SIGNATURE_TESTS").is_some();
    let python = test_python().filter(|python| {
        Command::new(python)
            .args([
                "-c",
                "from trio._core._thread_cache import ThreadCache; assert callable(ThreadCache.start_thread_soon)",
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    assert!(
        !required || python.is_some(),
        "Trio signature regressions require Trio with ThreadCache.start_thread_soon"
    );
    python
}

#[tokio::test]
async fn trio_signature_observes_edited_dependency_and_keeps_independent_hits() {
    let Some(python) = trio_signature_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let annotation = repo.join("app/annotation.py");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    write_text(&repo.join("app/__init__.py"), "");
    write_text(&annotation, "ExpectedType = int\n");
    write_text(
        &repo.join("app/endpoint.py"),
        "from .annotation import ExpectedType\n\ndef handle(value: ExpectedType):\n    return value\n",
    );
    write_text(
        &repo.join("app/partial_endpoint.py"),
        "from .annotation import ExpectedType\n\ndef handle(bound, value: ExpectedType):\n    return value\n",
    );
    write_text(
        &repo.join("tests/test_signature.py"),
        r#"import inspect
import threading
from functools import partial

from trio._core._thread_cache import ThreadCache
from app.endpoint import handle
from app.partial_endpoint import handle as handle_bound

pool = ThreadCache()
released = threading.Event()
finished = (threading.Event(), threading.Event())
for event in finished:
    pool.start_thread_soon(released.wait, lambda result, event=event: event.set())
released.set()
assert all(event.wait(5) for event in finished)

def read_signature(target):
    return inspect.signature(target, eval_str=True)

signature = read_signature(handle)
partial_signature = read_signature(partial(handle_bound, "bound"))

def test_resolved_annotation():
    assert signature.parameters["value"].annotation is int


def test_partial_annotation():
    assert "bound" not in partial_signature.parameters
    assert partial_signature.parameters["value"].annotation is int
"#,
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert len('abc') == 3\n",
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    let dependents = [
        (
            "tests/test_signature.py::test_resolved_annotation",
            "app/endpoint.py::<module>",
        ),
        (
            "tests/test_signature.py::test_partial_annotation",
            "app/partial_endpoint.py::<module>",
        ),
    ];
    for (nodeid, source) in dependents {
        let trace = cold
            .report
            .traces
            .iter()
            .find(|trace| trace.nodeid == nodeid)
            .unwrap();
        for symbol in [source, "app/annotation.py::<module>"] {
            assert!(
                trace.executed_symbols.iter().any(|s| s == symbol),
                "{trace:?}"
            );
        }
        assert_reflection_executed(
            &cold.report,
            nodeid,
            "tests/test_signature.py::read_signature",
        );
    }
    assert_eq!(cold.cache_seeded, 1, "{:?}", cold.report.traces);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    assert_eq!(warm.report.exit_code, 0, "{:?}", warm.report.results);
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);
    assert!(warm.report.results.iter().any(|row| {
        row.nodeid == "tests/test_independent.py::test_independent"
            && row.outcome == TestOutcome::Cached
    }));

    for (nodeid, _) in dependents {
        assert_reflection_executed(
            &warm.report,
            nodeid,
            "tests/test_signature.py::read_signature",
        );
    }
    write_text(&annotation, "ExpectedType = str\n");
    let edited = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after changing the annotation provider");
    let outcomes: BTreeMap<_, _> = edited
        .report
        .results
        .iter()
        .map(|test| (test.nodeid.as_str(), test.outcome))
        .collect();
    for (nodeid, _) in dependents {
        assert_eq!(outcomes[nodeid], TestOutcome::Failed, "{nodeid}");
    }
    assert_eq!(
        outcomes["tests/test_independent.py::test_independent"],
        TestOutcome::Cached
    );
}

#[test]
fn trio_signature_tracks_edited_partial_inputs_across_jobs_and_callback_registration() {
    let Some(python) = trio_signature_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    write_text(
        &tmp.path().join("endpoint.py"),
        r#"from __future__ import annotations
import sys
from pathlib import Path

def current_type():
    value = Path(__file__).with_name("annotation.txt").read_text()
    sys.audit("example.annotation", value)
    return {"int": int, "str": str}[value]

def handle(bound, value: current_type()):
    pass
"#,
    );
    let output = Command::new(python)
        .args([
            "-B",
            "-c",
            r#"import gc
import inspect
import signal
import sys
import threading
from functools import partial
from pathlib import Path

from trio._core._thread_cache import ThreadCache
import pyrn_worker

root = Path(sys.argv[1])
sys.path.insert(0, str(root))
from endpoint import handle

class CustomHandler:
    def __call__(self, *_):
        raise AssertionError("signal handler should not run")

    def __eq__(self, _):
        raise AssertionError("signal handler should not be compared")

trace = pyrn_worker._trace_support()
tracer = trace._WorkerTracer(root=root, granularity="symbol")
pool = ThreadCache()
bound = partial(handle, 0)
observations = []

def observe(event, args):
    if event == "example.annotation":
        observations.append(args[0])

def job(value, expected, callback):
    (root / "annotation.txt").write_text(value)
    done = threading.Event()
    results = []
    def finish(result):
        results.append(result)
        done.set()
    tracer.active = trace._ActiveTestCapture("test.py::test_item", "test.py", [], [], set(), 0)
    pool.start_thread_soon(lambda: inspect.signature(bound, eval_str=True), finish)
    assert done.wait(5)
    signature = results[0].unwrap()
    assert signature.parameters["value"].annotation is expected
    record = tracer.end_test("passed")
    assert "annotation.txt" in record["read_assets"], record
    assert ("dynamic:unverified_audit_callback" in record.get("taint_reasons", [])) == callback, record

previous = signal.signal(signal.SIGINT, CustomHandler())
release = threading.Event()
other = threading.Thread(target=release.wait)
try:
    tracer.install()
    job("int", int, False)
    gc.collect()
    job("str", str, False)
    other.start()
    sys.addaudithook(observe)
    job("int", int, True)
    release.set()
    other.join(5)
    assert not other.is_alive()
    job("str", str, True)
    assert observations == ["int", "str"], observations
finally:
    release.set()
    tracer.uninstall()
    signal.signal(signal.SIGINT, previous)
"#,
        ])
        .arg(tmp.path())
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("python"))
        .output()
        .expect("probe partial signature reads in real Trio jobs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn resolved_signature_cache_invalidates_when_an_annotation_changes() {
    resolved_signature_round_trip(false).await;
}

#[tokio::test]
async fn parked_pytest_timeout_preserves_signature_dependency_invalidation() {
    resolved_signature_round_trip(true).await;
}

fn assert_reflection_executed(
    report: &pyrn_runner::protocol::RunReport,
    nodeid: &str,
    symbol: &str,
) {
    let reason = format!("dynamic:reflect_symbol:{symbol}");
    assert!(
        report
            .results
            .iter()
            .any(|row| row.nodeid == nodeid && row.outcome == TestOutcome::Passed),
        "expected execution of {nodeid}: {:?}",
        report.results
    );
    let trace = report.traces.iter().find(|t| t.nodeid == nodeid).unwrap();
    assert!(
        trace.executed_symbols.iter().any(|s| s == symbol) && trace.taint_reasons.contains(&reason),
        "missing {reason}: {trace:?}"
    );
}

#[tokio::test]
async fn positional_partial_signature_invalidates_an_edited_annotation() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    write_text(
        &repo.join("signature_reader.py"),
        "import inspect\n\ndef read_signature(target):\n    return inspect.signature(target, eval_str=True)\n",
    );
    // Keep controls on both sides of the shared import. A later test on
    // this worker inherits its opaque collection-time observations.
    write_text(
        &repo.join("tests/control/test_control.py"),
        "def test_control():\n    assert True\n",
    );
    let dependency = repo.join("annotation_dependency.py");
    write_text(&dependency, "annotation_type = int\ndefault_value = 7\n");
    write_text(
        &repo.join("partial_route.py"),
        r#"from functools import partial
from annotation_dependency import annotation_type
from signature_reader import read_signature

def endpoint(first, q: str | None = None) -> annotation_type:
    return q

TARGET = partial(endpoint, "bound")
ANNOTATION = read_signature(TARGET).return_annotation
"#,
    );
    write_text(
        &repo.join("resolved_route.py"),
        r#"from signature_reader import read_signature

def endpoint(value=1) -> int:
    return value

ANNOTATION = read_signature(endpoint).return_annotation
"#,
    );
    write_text(
        &repo.join("tests/unit_0/test_partial.py"),
        "from partial_route import ANNOTATION\n\ndef test_partial():\n    assert ANNOTATION is int\n",
    );
    write_text(
        &repo.join("tests/unit_1/test_resolved.py"),
        "from resolved_route import ANNOTATION\n\ndef test_resolved():\n    assert ANNOTATION is int\n",
    );
    write_text(
        &repo.join("tests/unit_2/test_unsupported.py"),
        r#"from functools import partial
import enum
import inspect

import pytest

from annotation_dependency import default_value

def endpoint(first, value: int) -> int:
    return value

class PartialSubclass(partial):
    pass

class RaisingEquality(type):
    def __eq__(self, other):
        raise AssertionError("the verifier compared a class by equality")

class BoundValue(metaclass=RaisingEquality):
    pass

class Defaults(tuple):
    def __len__(self):
        return super().__len__()

    def __getitem__(self, index):
        return default_value

def endpoint_with_default(first, value: int = 1) -> int:
    return value

endpoint_with_default.__defaults__ = Defaults((1,))

class AnnotationString(str):
    pass

def endpoint_with_string(first, value: "int") -> int:
    return value

def endpoint_with_string_subclass(first, value: AnnotationString("int")) -> int:
    return value

explicit = partial(endpoint, "bound")
explicit.__signature__ = inspect.Signature(return_annotation=int)

@pytest.mark.parametrize(
    "target",
    [
        PartialSubclass(endpoint, "bound"),
        partial(endpoint, []),
        partial(endpoint, BoundValue()),
        partial(endpoint_with_default, "bound"),
        partial(endpoint_with_string, "bound"),
        partial(endpoint_with_string_subclass, "bound"),
        explicit,
    ],
    ids=[
        "subclass", "mutable-argument", "custom-equality", "defaults-subclass",
        "string-annotation", "string-subclass", "signature-hook",
    ],
)
def test_unsupported(target):
    observed = inspect.signature(target, eval_str=True)
    assert observed.return_annotation is int

def test_function_defaults_subclass():
    observed = inspect.signature(endpoint_with_default, eval_str=True)
    assert observed.parameters["value"].default == 7

def test_replaced_binding_helper(monkeypatch):
    original = inspect._signature_get_partial

    def binding(signature, value, extra_args=()):
        return original(signature, value, extra_args)

    monkeypatch.setattr(inspect, "_signature_get_partial", binding)
    target = partial(endpoint, "bound")
    observed = inspect.signature(target, eval_str=True)
    assert observed.return_annotation is int

def test_replaced_arguments_class(monkeypatch):
    class ObservedArguments(inspect.BoundArguments):
        pass

    monkeypatch.setattr(inspect.Signature, "_bound_arguments_cls", ObservedArguments)
    target = partial(endpoint, "bound")
    observed = inspect.signature(target, eval_str=True)
    assert observed.return_annotation is int

@pytest.mark.parametrize(
    "owner, name",
    [(inspect._ParameterKind, "__gt__"), (enum.IntEnum, "__lt__")],
    ids=["direct", "inherited"],
)
def test_replaced_kind_comparator(monkeypatch, owner, name):
    native = getattr(int, name)

    def compare(self, other):
        return native(self, other)

    monkeypatch.setattr(owner, name, compare)
    target = partial(endpoint, "bound")
    observed = inspect.signature(target, eval_str=True)
    assert observed.return_annotation is int

def test_substituted_annotation_eval(monkeypatch):
    def evaluate(value, globals, locals):
        assert value == "int"
        return int

    monkeypatch.setattr(inspect, "eval", evaluate, raising=False)
    target = partial(endpoint_with_string, "bound")
    observed = inspect.signature(target, eval_str=True)
    assert observed.parameters["value"].annotation is int

def test_injected_destructor(monkeypatch):
    released = []

    def cleanup(self):
        released.append(True)

    monkeypatch.setattr(inspect.BoundArguments, "__del__", cleanup, raising=False)
    target = partial(endpoint, "bound")
    observed = inspect.signature(target, eval_str=True)
    assert observed.return_annotation is int
    assert released
"#,
    );
    write_text(
        &repo.join("tests/unit_9/test_independent.py"),
        "def test_independent():\n    assert True\n",
    );

    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("collect signature dependencies");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.report.passed, 18, "{:?}", cold.report.results);
    let expect_outcome = |out: &pyrn_runner::UnifiedRunOutcome, nodeid: &str, outcome| {
        assert!(
            out.report
                .results
                .iter()
                .any(|row| row.nodeid == nodeid && row.outcome == outcome),
            "{nodeid} expected {outcome:?}, got {:?}",
            out.report.results
        );
    };
    let partial = "tests/unit_0/test_partial.py::test_partial";
    let resolved = "tests/unit_1/test_resolved.py::test_resolved";
    let independent = "tests/control/test_control.py::test_control";
    let downstream = "tests/unit_9/test_independent.py::test_independent";
    let warm = run().await.expect("warm signature results");
    for test in [partial, resolved] {
        for report in [&cold.report, &warm.report] {
            assert_reflection_executed(report, test, "signature_reader.py::read_signature");
        }
    }
    expect_outcome(&warm, independent, TestOutcome::Cached);
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);
    assert_reflection_executed(
        &cold.report,
        downstream,
        "signature_reader.py::read_signature",
    );
    // Verified collection history lets the scheduler run this control
    // before the producer on the next pass. Only then can it seed a hit.
    expect_outcome(&warm, downstream, TestOutcome::Passed);
    if cold.report.trace_symbols_verified {
        assert_eq!(warm.cache_seeded, 1, "{:?}", warm.report.traces);
        let repeat = run().await.expect("reuse the isolated downstream result");
        expect_outcome(&repeat, downstream, TestOutcome::Cached);
        expect_outcome(&repeat, independent, TestOutcome::Cached);
        assert_eq!(repeat.report.tests_cached, 2, "{:?}", repeat.report.results);
    } else {
        assert_eq!(warm.cache_seeded, 0, "{:?}", warm.report.traces);
        assert_reflection_executed(
            &warm.report,
            downstream,
            "signature_reader.py::read_signature",
        );
    }
    for test in [
        "test_unsupported[subclass]",
        "test_unsupported[mutable-argument]",
        "test_unsupported[custom-equality]",
        "test_unsupported[defaults-subclass]",
        "test_unsupported[string-annotation]",
        "test_unsupported[string-subclass]",
        "test_unsupported[signature-hook]",
        "test_function_defaults_subclass",
        "test_replaced_binding_helper",
        "test_replaced_arguments_class",
        "test_replaced_kind_comparator[direct]",
        "test_replaced_kind_comparator[inherited]",
        "test_substituted_annotation_eval",
        "test_injected_destructor",
    ] {
        let nodeid = format!("tests/unit_2/test_unsupported.py::{test}");
        let symbol = test.split('[').next().expect("test symbol");
        let symbol = format!("tests/unit_2/test_unsupported.py::{symbol}");
        for report in [&cold.report, &warm.report] {
            assert_reflection_executed(report, &nodeid, &symbol);
        }
    }
    write_text(&dependency, "annotation_type = str\ndefault_value = 9\n");
    let edited = run().await.expect("run after imported annotation edit");
    expect_outcome(&edited, partial, TestOutcome::Failed);
    expect_outcome(
        &edited,
        "tests/unit_2/test_unsupported.py::test_function_defaults_subclass",
        TestOutcome::Failed,
    );
    expect_outcome(&edited, independent, TestOutcome::Cached);
}

#[tokio::test]
async fn bound_method_signature_invalidates_an_edited_annotation() {
    let Some(python) = test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pytest.ini"),
        "[pytest]\npythonpath = .\ntestpaths = tests\n",
    );
    let dependency = repo.join("annotation_dependency.py");
    write_text(&dependency, "VALUE_TYPE = int\n");
    write_text(
        &repo.join("routes.py"),
        r#"import gc
import inspect
from functools import partial
from annotation_dependency import VALUE_TYPE

class Handler:
    def read(self, value: VALUE_TYPE) -> VALUE_TYPE:
        return value

    @classmethod
    def create(cls, value: VALUE_TYPE):
        return cls()

def describe(target):
    return inspect.signature(target, eval_str=True)

gc.collect()
READ = describe(Handler().read)
CREATE = describe(Handler.create)
BOUND = describe(partial(Handler().read, 7))
"#,
    );
    write_text(
        &repo.join("tests/test_routes.py"),
        r#"from routes import READ, CREATE, BOUND

def test_method():
    assert list(READ.parameters) == ["value"]
    assert READ.parameters["value"].annotation is int

def test_classmethod():
    assert list(CREATE.parameters) == ["value"]
    assert CREATE.parameters["value"].annotation is int

def test_partial_method():
    assert not BOUND.parameters
    assert BOUND.return_annotation is int
"#,
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert True\n",
    );
    write_text(
        &repo.join("tests/test_fallback.py"),
        r#"import inspect
from functools import partial
from types import MethodType

calls = []

def evaluate():
    calls.append("evaluate")
    return int

class Handler:
    def read(self, value: int):
        return value

    def annotated(self: "evaluate()", value: int):
        return value

    def missing_receiver():
        pass

def test_invalid_method():
    target = Handler().missing_receiver
    try:
        observed = inspect.signature(target, eval_str=True)
    except ValueError:
        return
    raise AssertionError(observed)

def test_dropped_receiver():
    calls.clear()
    target = Handler().annotated
    observed = inspect.signature(target, eval_str=True)
    assert list(observed.parameters) == ["value"]
    assert calls == ["evaluate"]

def test_replaced_helper(monkeypatch):
    original = inspect._signature_bound_method
    seen = []
    def patched(signature):
        seen.append(signature)
        return original(signature)
    monkeypatch.setattr(inspect, "_signature_bound_method", patched)
    target = partial(Handler().read, 7)
    observed = inspect.signature(target, eval_str=True)
    assert not observed.parameters
    assert len(seen) == 1

def test_wrapped():
    def wrapper(self, value):
        pass
    wrapper.__wrapped__ = Handler.read
    target = MethodType(wrapper, Handler())
    observed = inspect.signature(target, eval_str=True)
    assert observed.parameters["value"].annotation is int

def test_nonfunction():
    synthetic = inspect.Signature([
        inspect.Parameter(name, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        for name in ("receiver", "value")
    ])
    class Callback:
        def __call__(self, receiver, value):
            pass

        @property
        def __signature__(self):
            calls.append("signature")
            return synthetic

    calls.clear()
    target = MethodType(Callback(), Handler())
    observed = inspect.signature(target, eval_str=True)
    assert list(observed.parameters) == ["value"]
    assert calls == ["signature"]
"#,
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    for key in ["PYTHONPATH", "PYTEST_PLUGINS"] {
        env.insert(key.to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    }
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("collect bound signatures");
    assert_eq!(cold.report.passed, 9, "{:?}", cold.report.results);
    let warm = run().await.expect("repeat resolved bound signatures");
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);
    let outcomes = |report: &pyrn_runner::protocol::RunReport| {
        report
            .results
            .iter()
            .map(|row| (row.nodeid.clone(), row.outcome))
            .collect::<BTreeMap<_, _>>()
    };
    let cached = outcomes(&warm.report);
    let independent = "tests/test_independent.py::test_independent";
    let readers = [
        "tests/test_routes.py::test_method",
        "tests/test_routes.py::test_classmethod",
        "tests/test_routes.py::test_partial_method",
    ];
    for reader in readers {
        for report in [&cold.report, &warm.report] {
            assert_reflection_executed(report, reader, "routes.py::describe");
        }
    }
    assert_eq!(cached[independent], TestOutcome::Cached);
    for name in [
        "test_invalid_method",
        "test_dropped_receiver",
        "test_replaced_helper",
        "test_wrapped",
        "test_nonfunction",
    ] {
        let nodeid = format!("tests/test_fallback.py::{name}");
        for report in [&cold.report, &warm.report] {
            assert_reflection_executed(report, &nodeid, &nodeid);
        }
    }
    write_text(&dependency, "VALUE_TYPE = bytes\n");
    let edited = run().await.expect("change only the imported annotation");
    let after = outcomes(&edited.report);
    for reader in readers {
        assert_eq!(after[reader], TestOutcome::Failed, "{reader}");
    }
    assert_eq!(after[independent], TestOutcome::Cached);
}

#[tokio::test]
async fn reflective_cache_guards_fall_back_with_gc_callbacks() {
    let Some(python) = test_python() else {
        return;
    };
    let temp = tempfile::tempdir().expect("temporary project");
    let repo = temp.path().join("repo");
    let dependency = repo.join("dependency.py");
    write_text(&repo.join("pytest.ini"), "[pytest]\npythonpath = .\n");
    write_text(&dependency, "VALUE_TYPE = int\n");
    write_text(
        &repo.join("endpoint.py"),
        "from dependency import VALUE_TYPE\n\ndef endpoint(value: VALUE_TYPE):\n    return value\n",
    );
    write_text(
        &repo.join("test_ordinary.py"),
        r#"import inspect
import typing

from endpoint import endpoint


def test_signature():
    signature = inspect.signature(endpoint, eval_str=True)
    assert signature.parameters["value"].annotation is int


def test_typing():
    assert typing.get_type_hints(endpoint)["value"] is int
"#,
    );
    write_text(
        &repo.join("test_with_callbacks.py"),
        r#"import gc
import inspect
import typing

import pytest


def endpoint(value: int):
    return value


@pytest.fixture(params=[False, True], ids=["registered", "rebound"])
def registered_callback(request):
    callbacks = gc.callbacks
    calls = 0

    def observe(phase, info):
        nonlocal calls
        calls += 1

    callbacks.append(observe)
    try:
        if request.param:
            gc.callbacks = []
        calls_before = calls
        gc.collect()
        assert calls > calls_before
        yield
    finally:
        gc.callbacks = callbacks
        callbacks.remove(observe)


def test_signature_with_callback(registered_callback):
    signature = inspect.signature(endpoint, eval_str=True)
    assert signature.parameters["value"].annotation is int


def test_typing_with_callback(registered_callback):
    assert typing.get_type_hints(endpoint)["value"] is int
"#,
    );
    write_text(
        &repo.join("test_independent.py"),
        "def test_independent():\n    assert 3 * 7 == 21\n",
    );
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(temp.path().join("cache")),
            trace_granularity: "symbol".to_owned(),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert("PYTEST_PLUGINS".to_owned(), ENV_REMOVE_SENTINEL.to_owned());
    let run = || execute_unified_run_with_env(&opts, Some(&env));
    let cold = run().await.expect("cold reflection run");
    assert_eq!(cold.report.passed, 7, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 1, "{:?}", cold.report.traces);
    let warm = run().await.expect("warm reflection run");
    for name in ["test_signature_with_callback", "test_typing_with_callback"] {
        let symbol = format!("test_with_callbacks.py::{name}");
        for mode in ["registered", "rebound"] {
            let nodeid = format!("{symbol}[{mode}]");
            for report in [&cold.report, &warm.report] {
                assert_reflection_executed(report, &nodeid, &symbol);
            }
        }
    }
    let outcomes = |report: &pyrn_runner::protocol::RunReport| {
        report
            .results
            .iter()
            .map(|row| (row.nodeid.clone(), row.outcome))
            .collect::<BTreeMap<_, _>>()
    };
    let warm_outcomes = outcomes(&warm.report);
    assert_eq!(warm.report.passed, 6, "{:?}", warm.report.results);
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);
    for nodeid in [
        "test_ordinary.py::test_signature",
        "test_ordinary.py::test_typing",
    ] {
        for report in [&cold.report, &warm.report] {
            assert_reflection_executed(report, nodeid, nodeid);
        }
    }
    assert_eq!(
        warm_outcomes["test_independent.py::test_independent"],
        TestOutcome::Cached
    );
    write_text(&dependency, "VALUE_TYPE = bytes\n");
    let edited = run().await.expect("run after the annotation edit");
    let edited_outcomes = outcomes(&edited.report);
    assert_eq!(
        edited_outcomes["test_ordinary.py::test_signature"],
        TestOutcome::Failed
    );
    assert_eq!(
        edited_outcomes["test_ordinary.py::test_typing"],
        TestOutcome::Failed
    );
    assert_eq!(
        edited_outcomes["test_independent.py::test_independent"],
        TestOutcome::Cached
    );
}

async fn resolved_signature_round_trip(with_timeout: bool) {
    let require_timer =
        with_timeout && std::env::var_os("PYRN_REQUIRE_PYTEST_TIMEOUT_TESTS").is_some();
    let Some(python) = test_python() else {
        assert!(
            !require_timer,
            "pytest-timeout regression requires Python and pytest"
        );
        return;
    };
    if with_timeout {
        let available = Command::new(&python)
            .args(["-c", "import pytest_timeout"])
            .output()
            .expect("probe pytest-timeout plugin");
        if !available.status.success() {
            assert!(
                !require_timer,
                "pytest-timeout is required: {}",
                String::from_utf8_lossy(&available.stderr)
            );
            return;
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    write_text(
        &repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    );
    let app = repo.join("app/__init__.py");
    let annotation_type = repo.join("app/annotation_type.py");
    let dependency_source = concat!(
        "class NativeLookup(type):\n    pass\n\n",
        "class Annotation(metaclass=NativeLookup):\n    expected = True\n"
    );
    write_text(&annotation_type, dependency_source);
    write_text(
        &app,
        r#"from .annotation_type import Annotation


def handle(value: Annotation, items: list[Annotation], union: int | None, primitive: int):
    return value
"#,
    );
    write_text(
        &repo.join("tests/test_annotation.py"),
        r#"import inspect
from app import handle


def test_resolved():
    info = inspect.signature(handle, eval_str=True)
    assert info.parameters["value"].annotation.expected is True
"#,
    );
    write_text(
        &repo.join("tests/test_string.py"),
        r#"import inspect


def handle(value: "int"):
    return value


def test_requires_evaluation():
    info = inspect.signature(handle, eval_str=True)
    assert info.parameters["value"].annotation is int
"#,
    );
    write_text(
        &repo.join("tests/test_function_dict.py"),
        r#"import inspect
import pytest
from app.annotation_type import Annotation


def make_target(kind):
    calls = []

    class Attributes(dict):
        def items(self):
            calls.append("items")
            return super().items()

    def endpoint() -> int:
        return 42

    if kind != "hook":
        endpoint.__dict__ = Attributes()
    if kind != "custom":
        endpoint.__signature__ = inspect.Signature(return_annotation=Annotation)
    return endpoint, calls


@pytest.mark.parametrize("kind", ["custom", "hook", "both"])
def test_namespace(kind):
    target, calls = make_target(kind)
    info = inspect.signature(target, eval_str=True)
    assert calls == []
    if kind == "custom":
        assert info.return_annotation is int
    else:
        assert info.return_annotation.expected is True
"#,
    );
    write_text(
        &repo.join("tests/test_custom_lookup.py"),
        r#"import inspect

import pytest


class DescriptorLookup(type):
    @property
    def __class__(cls):
        return type


class AttributeLookup(type):
    def __getattribute__(cls, name):
        return type.__getattribute__(cls, name)


class WithDescriptor(metaclass=DescriptorLookup):
    pass


class WithAttributeLookup(metaclass=AttributeLookup):
    pass


def descriptor_target(value: WithDescriptor):
    return value


def attribute_target(value: WithAttributeLookup):
    return value


@pytest.mark.parametrize("target", [descriptor_target, attribute_target])
def test_custom_lookup(target):
    info = inspect.signature(target, eval_str=True)
    assert "value" in info.parameters
"#,
    );
    write_text(
        &repo.join("tests/test_independent.py"),
        "def test_independent():\n    assert len('abc') == 3\n",
    );
    if with_timeout {
        write_text(
            &repo.join("tests/test_custom_timer.py"),
            r#"import inspect
import threading

import pytest

from app import handle


@pytest.mark.timeout(0)
def test_custom_timer():
    timer = threading.Timer(20, lambda: None)
    timer.start()
    try:
        info = inspect.signature(handle, eval_str=True)
        assert "value" in info.parameters
    finally:
        timer.cancel()
        timer.join()
"#,
        );
    }

    let mut opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: repo,
            python_exe: python,
            workers: Some(1),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            trace_granularity: "symbol".to_owned(),
            cache_dir: Some(tmp.path().join("cache")),
            ..RunConfig::default()
        },
        cache: true,
        ..UnifiedRunOptions::default()
    };
    let mut env = clean_env();
    env.insert("PYTEST_DISABLE_PLUGIN_AUTOLOAD".to_owned(), "1".to_owned());
    env.insert(
        "PYTEST_PLUGINS".to_owned(),
        if with_timeout {
            "pytest_timeout"
        } else {
            ENV_REMOVE_SENTINEL
        }
        .to_owned(),
    );
    if with_timeout {
        opts.run.extra_pytest_args = vec![
            "--timeout=20".to_owned(),
            "--timeout-method=thread".to_owned(),
        ];
    }
    let cold = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("cold run");
    assert_eq!(cold.report.exit_code, 0, "{:?}", cold.report.results);
    assert_eq!(cold.cache_seeded, 1, "{:?}", cold.report.traces);
    let warm = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("warm run");
    let outcomes: BTreeMap<_, _> = warm
        .report
        .results
        .iter()
        .map(|test| (test.nodeid.as_str(), test.outcome))
        .collect();
    assert_eq!(
        outcomes["tests/test_independent.py::test_independent"],
        TestOutcome::Cached
    );
    assert_eq!(warm.report.tests_cached, 1, "{:?}", warm.report.results);
    for nodeid in [
        "tests/test_annotation.py::test_resolved",
        "tests/test_string.py::test_requires_evaluation",
        "tests/test_function_dict.py::test_namespace[custom]",
        "tests/test_function_dict.py::test_namespace[hook]",
        "tests/test_function_dict.py::test_namespace[both]",
        "tests/test_custom_lookup.py::test_custom_lookup[descriptor_target]",
        "tests/test_custom_lookup.py::test_custom_lookup[attribute_target]",
    ]
    .into_iter()
    .chain(with_timeout.then_some("tests/test_custom_timer.py::test_custom_timer"))
    {
        let symbol = nodeid.split('[').next().unwrap();
        for report in [&cold.report, &warm.report] {
            assert_reflection_executed(report, nodeid, symbol);
        }
    }

    write_text(
        &annotation_type,
        &dependency_source.replace("True", "False"),
    );
    let changed = execute_unified_run_with_env(&opts, Some(&env))
        .await
        .expect("run after changing only the annotation");
    let outcomes: BTreeMap<_, _> = changed
        .report
        .results
        .iter()
        .map(|test| (test.nodeid.as_str(), test.outcome))
        .collect();
    assert_eq!(
        outcomes["tests/test_annotation.py::test_resolved"],
        TestOutcome::Failed
    );
    for kind in ["hook", "both"] {
        let nodeid = format!("tests/test_function_dict.py::test_namespace[{kind}]");
        assert_eq!(outcomes[nodeid.as_str()], TestOutcome::Failed);
    }
    assert_eq!(
        outcomes["tests/test_function_dict.py::test_namespace[custom]"],
        TestOutcome::Passed
    );
    assert_eq!(
        outcomes["tests/test_independent.py::test_independent"],
        TestOutcome::Cached
    );
}
