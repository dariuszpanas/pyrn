//! Compare collector skips and late class hooks with a fresh pytest process.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use super::cli_targets_tests::find_test_python;

fn clean(root: &Path, exe: &str) -> Command {
    let mut command = Command::new(exe);
    command
        .current_dir(root)
        .env_remove("PYTEST_PLUGINS")
        .env_remove("PYTEST_ADDOPTS")
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
    command
}

fn compare(root: &Path, python: &str, args: &[&str], expected: i32) -> Value {
    let native = clean(root, python)
        .args(["-B", "-m", "pytest", "-q", "--junitxml=native.xml"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(native.status.code(), Some(expected), "{native:?}");
    let actual = clean(root, env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--python",
            python,
            "-w",
            "2",
            "--json",
            "--json-out=report.json",
            "--junitxml=run.xml",
        ])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(actual.status.code(), Some(expected), "{actual:?}");
    let report: Value =
        serde_json::from_slice(&fs::read(root.join("report.json")).unwrap()).unwrap();
    let stdout: Value = serde_json::from_slice(&actual.stdout).unwrap();
    assert_eq!(stdout["receipt"]["tests_skipped"], report["skipped"]);
    let check = clean(root, python)
        .args(["-c", r#"from xml.etree import ElementTree as ET
def inventory(path):
    suite = ET.parse(path).find("testsuite")
    cases = sorted((c.get("classname"), c.get("name"), c.find("skipped") is not None) for c in suite.findall("testcase"))
    return suite.get("tests"), suite.get("skipped"), cases
native = inventory("native.xml")
actual = inventory("run.xml")
assert native == actual, (native, actual)
"#])
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");
    report
}

#[test]
fn module_skips_count_once_without_inventing_items_or_masking_empty_exit() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(root.join("test_optional.py"), "import pytest\npytest.importorskip('pyrn_missing_optional_module', reason='optional library absent')\n").unwrap();
    fs::write(root.join("test_skip.py"), "import pytest\npytest.skip('feature <off> & unavailable', allow_module_level=True)\ndef test_hidden(): assert False\n").unwrap();
    fs::write(root.join("test_live.py"), "import pytest\ndef test_live(): pass\n@pytest.mark.skip(reason='ordinary item')\ndef test_item(): pass\n").unwrap();
    let report = compare(root, &python, &[], 0);
    assert_eq!(report["total_collected"], 2);
    assert_eq!(report["passed"], 1);
    assert_eq!(report["skipped"], 3);
    assert_eq!(
        report["collection_skips"]["test_optional.py"],
        "optional library absent"
    );
    assert_eq!(
        report["collection_skips"]["test_skip.py"],
        "feature <off> & unavailable"
    );
    for args in [
        &["test_skip.py"][..],
        &["--collect-only", "test_skip.py"][..],
    ] {
        let skipped = compare(root, &python, args, 5);
        assert_eq!(skipped["total_collected"], 0);
        assert_eq!(skipped["skipped"], 1);
        assert!(skipped["results"].as_array().unwrap().is_empty());
        assert!(
            fs::read_to_string(root.join("run.xml"))
                .unwrap()
                .contains("feature &lt;off&gt; &amp; unavailable")
        );
    }
    // A named item under a skipped module remains a usage error, without
    // adding a second, synthetic case to the JUnit inventory.
    let missing = compare(root, &python, &["test_skip.py::test_hidden"], 4);
    assert_eq!(missing["skipped"], 1);
    assert_eq!(
        missing["collection_errors"][0],
        "ERROR: not found: test_skip.py::test_hidden"
    );
}

#[test]
fn dynamically_decorated_single_class_has_one_lifetime_and_every_item() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::write(
        root.join("decorate.py"),
        r#"def attach(cls):
    def start(owner):
        owner.seen = []
        with open("events", "a") as f:
            f.write("start ")
    def finish(owner):
        with open("events", "a") as f:
            f.write("finish ")
        assert owner.seen == list(range(30))
    cls.setup_class = classmethod(start)
    cls.teardown_class = classmethod(finish)
    return cls
"#,
    )
    .unwrap();
    let mut suite = String::from("from decorate import attach\n\n@attach\nclass TestDynamic:\n");
    for i in 0..30 {
        suite.push_str(&format!(
            "    def test_case_{i:02}(self): self.seen.append({i})\n"
        ));
    }
    fs::write(root.join("test_dynamic.py"), suite).unwrap();
    let report = compare(root, &python, &[], 0);
    assert_eq!(report["passed"], 30);
    assert_eq!(report["total_collected"], 30);
    assert!(
        report["schedule_diagnostics"]["scheduled_units"]
            .as_u64()
            .unwrap()
            > 1,
        "{report}"
    );
    let workers: BTreeSet<_> = report["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["worker_id"].as_str().unwrap())
        .collect();
    assert_eq!(workers.len(), 1);
    assert_eq!(
        fs::read_to_string(root.join("events")).unwrap(),
        "start finish start finish "
    );
}
