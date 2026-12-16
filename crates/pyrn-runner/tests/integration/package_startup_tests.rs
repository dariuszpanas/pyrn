//! A stdlib digest computed during import cannot register a pytest fixture.
//! Confirm the grouping decision before any worker can refine it at startup.

use std::fs;
use std::path::Path;

use pyrn_runner::{RunConfig, UnifiedRunOptions, discover_test_files, execute_unified_run};

const HELPER: &str = r#"import hashlib as hashes
labels = {}
for i in range(3):
    name = f"entry-{i:02d}"
    value = hashes.blake2b(name.encode()).digest()
    labels[name] = value

def ready():
    return len(labels) == 3
"#;
const CONFTEST: &str = "import pytest\nfrom registry import ready\n@pytest.fixture(autouse=True)\ndef check(): assert ready()\n";

fn suite(root: &Path, package: bool) {
    let tests = root.join("tests");
    fs::create_dir_all(&tests).unwrap();
    if package {
        fs::write(tests.join("__init__.py"), "").unwrap();
    }
    fs::write(root.join("registry.py"), HELPER).unwrap();
    fs::write(tests.join("conftest.py"), CONFTEST).unwrap();
    fs::write(tests.join("test_plain.py"), "def test_plain(): pass\n").unwrap();
    fs::write(
        tests.join("test_dynamic.py"),
        "def test_dynamic(): assert eval('True')\n",
    )
    .unwrap();
}

fn assert_grouping(root: &Path, grouped: bool) {
    let files = discover_test_files(root, &[], None, &Default::default()).unwrap();
    assert_eq!(files.len(), 2);
    for file in files {
        assert_eq!(!file.package_fixture_roots.is_empty(), grouped, "{file:?}");
    }
}

#[test]
fn ambiguous_receivers_and_factory_inputs_still_require_startup_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    suite(root, true);
    assert_grouping(root, false);
    for source in [
        HELPER.replace("name.encode()", "factory()"),
        HELPER.replace("labels = {}", "hashes.blake2b = factory\nlabels = {}"),
        HELPER.replace("labels = {}", "hashes = other\nlabels = {}"),
        HELPER.replace("labels = {}", "for hashes in factories: pass\nlabels = {}"),
        HELPER.replace("hashes.blake2b", "hashes.custom"),
        HELPER.replace("hashes.blake2b", "other.blake2b"),
    ] {
        fs::write(root.join("registry.py"), source).unwrap();
        assert_grouping(root, true);
    }
    fs::write(root.join("registry.py"), HELPER).unwrap();
    fs::write(root.join("hashlib.py"), "def blake2b(data): pass\n").unwrap();
    assert_grouping(root, true);
}

#[tokio::test]
async fn mixed_digest_package_preserves_independent_hits_and_real_fixture_lifetimes() {
    for package in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("repo");
        suite(&root, package);
        assert_grouping(&root, false);
        let opts = UnifiedRunOptions {
            run: RunConfig {
                project_root: root.clone(),
                python_exe: std::env::var("PYRN_TEST_PYTHON")
                    .unwrap_or_else(|_| if cfg!(windows) { "python" } else { "python3" }.into()),
                workers: Some(2),
                cache_dir: Some(tmp.path().join("cache")),
                env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
                ..RunConfig::default()
            },
            cache: true,
            ..UnifiedRunOptions::default()
        };
        for (passed, cached) in [(2, 0), (1, 1)] {
            let r = execute_unified_run(&opts).await.unwrap().report;
            assert_eq!(
                (r.exit_code, r.passed, r.tests_cached),
                (0, passed, cached),
                "{r:?}"
            );
        }
        fs::write(root.join("registry.py"), HELPER.replace("== 3", "== 4")).unwrap();
        let changed = execute_unified_run(&opts).await.unwrap().report;
        assert_eq!(
            (changed.exit_code, changed.tests_cached),
            (1, 0),
            "{changed:?}"
        );
        if !package {
            continue;
        }
        fs::write(root.join("registry.py"), HELPER).unwrap();
        fs::write(
            root.join("tests/conftest.py"),
            r#"import pytest
from registry import ready

@pytest.fixture(autouse=True, scope="package")
def check():
    assert ready()
    with open("events", "a") as f:
        f.write("setup ")
        yield
        f.write("done ")
"#,
        )
        .unwrap();
        assert_grouping(&root, true);
        for expected in ["setup done ", "setup done setup done "] {
            let r = execute_unified_run(&opts).await.unwrap().report;
            assert_eq!((r.exit_code, r.passed, r.tests_cached), (0, 2, 0), "{r:?}");
            assert_eq!(fs::read_to_string(root.join("events")).unwrap(), expected);
        }
    }
}
