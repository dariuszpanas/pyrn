use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pyrn_core::DynamicTraceIndex;
use serde_json::Value;

use super::{cli_targets_tests::find_test_python, config_authority_tests::git_ok};

const CLIENT: &str = "test_mixed.py::test_client";
const PLAIN: &str = "test_mixed.py::test_plain";
const OTHER: &str = "test_other.py::test_other";

// Build a real, offline pytest environment independent of the parent's
// installed pytest11 entry points. Use exactly the installed pytest version.
fn isolated_pytest(dir: &Path) -> Option<PathBuf> {
    let output = Command::new(find_test_python()?)
        .args([
            "-B",
            "-c",
            r#"from importlib.util import find_spec
from pathlib import Path
import os, shutil, sys, venv

if sys.version_info < (3, 12) or sys.implementation.name != "cpython":
    sys.exit(77)
root = Path(sys.argv[1])
venv.EnvBuilder(with_pip=False, symlinks=os.name != 'nt').create(root)
site = next(root.glob('**/site-packages'))
for name in ('py', 'pytest', '_pytest', 'pluggy', 'packaging', 'iniconfig', 'pygments',
             'colorama', 'typing_extensions', 'exceptiongroup', 'tomli'):
    spec = find_spec(name)
    if spec is not None and spec.origin:
        src = Path(spec.origin)
        if src.name == '__init__.py':
            shutil.copytree(src.parent, site / name, ignore=shutil.ignore_patterns('__pycache__'))
        else:
            shutil.copyfile(src, site / src.name)
from importlib.metadata import distribution
for name in ('pytest', 'pluggy', 'packaging', 'iniconfig', 'pygments'):
    package = distribution(name)
    dest = site / f'{name}-{package.version}.dist-info'
    dest.mkdir()
    (dest / 'METADATA').write_text(package.read_text('METADATA'), encoding='utf8')
"#,
        ])
        .arg(dir)
        .output()
        .unwrap();
    if output.status.code() == Some(77) {
        return None;
    }
    assert!(output.status.success(), "{output:?}");
    Some(dir.join(if cfg!(windows) {
        "Scripts/python.exe"
    } else {
        "bin/python"
    }))
}

fn command(bin: &Path, root: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.current_dir(root)
        .env_remove("PYTEST_PLUGINS")
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_DISABLE_PLUGIN_AUTOLOAD")
        .env_remove("PYTHONPATH");
    cmd
}

fn output(cmd: &mut Command, status: i32) -> Output {
    let result = cmd.output().unwrap();
    assert_eq!(result.status.code(), Some(status), "{cmd:?} {result:?}");
    result
}

#[test]
fn fixture_import_evidence_matches_pytest_through_cache_and_plugin_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let Some(python) = isolated_pytest(&tmp.path().join("env")) else {
        return;
    };
    let root = tmp.path().join("repo");
    fs::create_dir_all(&root).unwrap();
    let root = root.as_path();
    let binary = Path::new(env!("CARGO_BIN_EXE_pyrn"));
    let trace = tmp.path().join("trace.json");
    let report = tmp.path().join("report.json");
    let provider = root.join("values.py");
    let original = "OFFSET = 40\ndef add(x): return x + OFFSET\n";
    let changed = "OFFSET = 410\ndef add(x): return x + OFFSET\n";
    let failing = "OFFSET = 1\ndef add(x): return x + OFFSET\n";
    fs::write(&provider, original).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\npythonpath = .\n").unwrap();
    fs::write(root.join(".gitignore"), "__pycache__/\n.pytest_cache/\n").unwrap();
    fs::write(root.join("provider.py"), "from wrapper import number\n").unwrap();
    fs::write(
        root.join("wrapper.py"),
        "from values import add\ndef number(): return add(2)\n",
    )
    .unwrap();
    fs::write(root.join("conftest.py"), "import pytest\nfrom provider import number\n@pytest.fixture\ndef client():\n    return number()\n").unwrap();
    fs::write(
        root.join("test_mixed.py"),
        "def test_client(client): assert client >= 40\ndef test_plain(): assert True\n",
    )
    .unwrap();
    fs::write(
        root.join("test_other.py"),
        "def test_other(): assert True\n",
    )
    .unwrap();
    git_ok(root, &["init", "-q"]);
    git_ok(root, &["add", "."]);
    git_ok(
        root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "baseline",
        ],
    );

    let plan = |with_python: bool, traced: bool| {
        let mut cmd = command(binary, root);
        cmd.args(["plan", "--json", "--base", "HEAD"]);
        if with_python {
            cmd.arg("--python").arg(&python);
        }
        if traced {
            cmd.arg("--trace-in").arg(&trace);
        }
        serde_json::from_slice::<Value>(&output(&mut cmd, 0).stdout).unwrap()
    };
    let run = |mode: &str, cache: bool, tia: bool, status: i32| {
        let mut cmd = command(binary, root);
        cmd.args(["run", "--python"])
            .arg(&python)
            .args(["-w", "1", "--trace-granularity", mode, "--trace-out"])
            .arg(&trace)
            .arg("--json-out")
            .arg(&report)
            .arg("--cache-dir")
            .arg(tmp.path().join(format!("cache-{mode}")));
        if cache {
            cmd.arg("--cache");
        }
        if tia {
            cmd.args(["--base", "HEAD"]);
        }
        output(&mut cmd, status);
        serde_json::from_slice::<Value>(&fs::read(&report).unwrap()).unwrap()
    };
    let pytest = |status| {
        let result = output(
            command(&python, root).args(["-m", "pytest", "-q", "-p", "no:cacheprovider"]),
            status,
        );
        String::from_utf8(result.stdout).unwrap()
    };
    assert!(pytest(0).contains("3 passed"));
    for mode in ["file", "symbol"] {
        fs::write(&provider, original).unwrap();
        for cache in [false, true] {
            assert_eq!(run(mode, cache, false, 0)["passed"], 3);
            let index = DynamicTraceIndex::load_json(&trace).unwrap();
            let plain = &index.by_nodeid[PLAIN];
            assert!(
                plain.verified_fixture_imports.contains("values.py"),
                "{plain:?}"
            );
            assert!(!plain.executed_py_files.iter().any(|p| p == "values.py"));
            assert!(
                index.by_nodeid[CLIENT]
                    .executed_py_files
                    .iter()
                    .any(|p| p == "values.py")
            );
            fs::write(&provider, changed).unwrap();
            assert_eq!(plan(false, true)["selected_nodeids_count"], 3);
            for traced in [false, true] {
                let p = plan(true, traced);
                assert_eq!(p["selected_nodeids_count"], 1, "{mode} {p}");
                assert_eq!(
                    p["impact"]["selected_nodeids_by_file"]["test_mixed.py"],
                    serde_json::json!([CLIENT])
                );
            }
            if !cache {
                fs::write(&provider, original).unwrap();
            }
        }
        let partial = run(mode, true, true, 0);
        assert_eq!(partial["results"].as_array().unwrap().len(), 1, "{partial}");
        assert_eq!(partial["results"][0]["nodeid"], CLIENT);
        let index = DynamicTraceIndex::load_json(&trace).unwrap();
        for id in [CLIENT, PLAIN, OTHER] {
            assert!(index.by_nodeid.contains_key(id), "{index:?}");
        }
        let repeat = run(mode, true, false, 0);
        for id in [PLAIN, OTHER] {
            assert!(
                repeat["results"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|row| row["nodeid"] == id && row["outcome"] == "cached"),
                "{repeat}"
            );
        }
        fs::write(&provider, failing).unwrap();
        let fail = run(mode, true, true, 1);
        assert_eq!(fail["results"].as_array().unwrap().len(), 1, "{fail}");
        assert_eq!(fail["results"][0]["nodeid"], CLIENT);
        let reference = pytest(1);
        assert!(
            reference.contains(CLIENT) && reference.contains("1 failed, 2 passed"),
            "{reference}"
        );
    }

    // An ordinary per-item read of the same source overrides the inherited
    // loader observation. Replay under the empty inventory to isolate this
    // evidence from the broader current-plugin guard.
    for (plugin, body, expected) in [
        (
            "item_reader",
            "def pytest_runtest_setup(item):\n    if item.name == 'test_plain':\n        assert open('values.py').read()\n",
            2,
        ),
        (
            "shared_reader",
            "def pytest_configure(config):\n    assert open('values.py').read()\n",
            3,
        ),
    ] {
        fs::write(&provider, original).unwrap();
        fs::write(tmp.path().join(format!("{plugin}.py")), body).unwrap();
        output(
            command(binary, root)
                .args(["run", "--python"])
                .arg(&python)
                .args(["-w", "1", "--trace-out"])
                .arg(&trace)
                .arg("--cache-dir")
                .arg(tmp.path().join("reader-cache"))
                .env("PYTHONPATH", tmp.path())
                .env("PYTEST_PLUGINS", plugin),
            0,
        );
        let read = DynamicTraceIndex::load_json(&trace).unwrap();
        assert!(
            !read.by_nodeid[PLAIN]
                .verified_fixture_imports
                .contains("values.py")
        );
        assert!(
            read.by_nodeid[PLAIN]
                .read_assets
                .iter()
                .any(|p| p == "values.py")
        );
        assert_eq!(
            read.by_nodeid[OTHER]
                .verified_fixture_imports
                .contains("values.py"),
            expected == 2
        );
        fs::write(&provider, changed).unwrap();
        assert_eq!(plan(true, true)["selected_nodeids_count"], expected);
    }

    // Install a real entry point after warm runs. A collection-time request
    // reaches a sibling file with no parameters, even for a fixture-local import.
    fs::write(root.join("conftest.py"), "import pytest\n@pytest.fixture\ndef client():\n    from provider import number\n    assert number() >= 40\n    return number()\n").unwrap();
    fs::write(&provider, original).unwrap();
    git_ok(root, &["add", "."]);
    git_ok(
        root,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-qm",
            "local import",
        ],
    );
    assert_eq!(run("file", true, false, 0)["passed"], 3);
    fs::write(&provider, failing).unwrap();
    assert_eq!(plan(true, true)["selected_nodeids_count"], 1);
    let site = output(
        command(&python, root).args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('purelib'))",
        ]),
        0,
    );
    let site = PathBuf::from(String::from_utf8(site.stdout).unwrap().trim());
    assert!(
        site.canonicalize()
            .unwrap()
            .starts_with(tmp.path().join("env").canonicalize().unwrap())
    );
    let metadata = site.join("requests_plugin-1.0.dist-info");
    fs::create_dir(&metadata).unwrap();
    fs::write(
        metadata.join("entry_points.txt"),
        "[pytest11]\nrequests_plugin = requests_plugin\n",
    )
    .unwrap();
    fs::write(
        metadata.join("METADATA"),
        "Name: requests_plugin\nVersion: 1.0\n",
    )
    .unwrap();
    fs::write(site.join("requests_plugin.py"), "def pytest_collection_modifyitems(items):\n    for item in items:\n        if 'client' not in item.fixturenames: item.fixturenames.append('client')\n").unwrap();
    assert_eq!(plan(true, true)["selected_nodeids_count"], 3);
    let impacted = run("file", true, true, 1);
    let reference = pytest(1);
    let plugins = ["-p", "no:requests_plugin", "-p", "requests_plugin"];
    let explicit_reference = output(
        command(&python, root)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args(["-m", "pytest", "-q"])
            .args(plugins),
        1,
    );
    output(
        command(binary, root)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .args(["run", "--python"])
            .arg(&python)
            .args(["-w", "1", "--base", "HEAD", "--json-out"])
            .arg(&report)
            .arg("--cache-dir")
            .arg(tmp.path().join("cache-file"))
            .arg("--")
            .args(plugins),
        1,
    );
    let explicit: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    for id in [CLIENT, PLAIN, OTHER] {
        assert!(reference.contains(id), "{reference}");
        assert!(
            String::from_utf8_lossy(&explicit_reference.stdout).contains(id),
            "{explicit_reference:?}"
        );
        assert!(
            explicit["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["nodeid"] == id && r["outcome"] == "error"),
            "{explicit}"
        );
        assert!(
            impacted["results"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["nodeid"] == id && r["outcome"] == "error"),
            "{impacted}"
        );
    }
}
