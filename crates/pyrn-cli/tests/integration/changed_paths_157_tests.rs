//! End-to-end CLI regression tests for issue #157:
//! - `pyrn plan --changed` and `pyrn run --tia --changed` normalize `//`, `/./`, absolute repo
//!   paths, CWD-relative paths, and Windows/macOS path casing so modified failing tests are
//!   selected and executed instead of being misclassified as `Deleted` (`0` tests).

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates = Vec::new();
    if let Ok(venv) = std::env::var("VIRTUAL_ENV") {
        let base = PathBuf::from(venv);
        for rel in [
            Path::new("Scripts").join("python.exe"),
            Path::new("bin").join("python"),
        ] {
            let cand = base.join(rel);
            if cand.is_file() {
                candidates.push(cand.to_string_lossy().into_owned());
            }
        }
    }
    candidates.push("python".to_owned());
    candidates.push("python3".to_owned());
    for cand in candidates {
        if (cand.contains('\\') || cand.contains('/')) && !Path::new(&cand).is_file() {
            continue;
        }
        let ok = Command::new(&cand)
            .args(["-c", "import pytest"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand);
        }
    }
    None
}

#[test]
fn cli_plan_and_run_tia_normalize_changed_paths_and_catch_failing_test_edits() {
    let bin = env!("CARGO_BIN_EXE_pyrn");
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join("tests/test_billing.py"),
        "def test_invoice():\n    assert 1 == 2\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_other.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let abs_billing = root.join("tests").join("test_billing.py");
    #[allow(unused_mut)]
    let mut raw_variants = vec![
        "tests/./test_billing.py".to_owned(),
        "tests//test_billing.py".to_owned(),
        abs_billing.to_string_lossy().into_owned(),
    ];
    #[cfg(any(windows, target_os = "macos"))]
    raw_variants.push(r"Tests\Test_Billing.py".to_owned());

    for raw in &raw_variants {
        let out = Command::new(bin)
            .args([
                "plan",
                "--repo",
                &root.to_string_lossy(),
                "--json",
                "--changed",
                raw,
            ])
            .output()
            .expect("pyrn plan --changed");
        assert!(
            out.status.success(),
            "plan failed for {raw}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let payload: Value =
            serde_json::from_slice(&out.stdout).expect("parse pyrn plan json output");
        assert_eq!(
            payload["selected_files"],
            serde_json::json!(["tests/test_billing.py"]),
            "expected test_billing.py selected for {raw}: {payload}"
        );
    }

    if let Some(py) = find_test_python() {
        let run_out = Command::new(bin)
            .args([
                "run",
                "--repo",
                &root.to_string_lossy(),
                "--tia",
                "--json",
                "--python",
                &py,
                "--workers",
                "1",
                "--changed",
                "tests/./test_billing.py",
            ])
            .output()
            .expect("pyrn run --tia --changed tests/./test_billing.py");
        assert_eq!(
            run_out.status.code(),
            Some(1),
            "failing test_billing.py must execute and fail (not exit 0 with 0 tests): {}",
            String::from_utf8_lossy(&run_out.stdout)
        );
        let run_json: Value =
            serde_json::from_slice(&run_out.stdout).expect("parse pyrn run json output");
        assert_eq!(run_json["receipt"]["tests_failed"], 1);
        assert_eq!(run_json["receipt"]["tests_passed"], 0);
    }

    // Verify `pyrn plan --changed` preserves OS symlink parent-segment semantics on both relative
    // (`link/../test_x.py`) and absolute (`<repo>/link/../test_x.py`) paths when both `test_x.py`
    // and `other/test_x.py` exist.
    fs::create_dir_all(root.join("other/nested")).unwrap();
    fs::write(
        root.join("other/test_x.py"),
        "def test_x():\n    assert False\n",
    )
    .unwrap();
    fs::write(root.join("test_x.py"), "def test_x():\n    assert True\n").unwrap();
    let link_created = {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("other/nested"), root.join("link")).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_dir(root.join("other/nested"), root.join("link")).is_ok()
        }
        #[cfg(not(any(unix, windows)))]
        {
            false
        }
    };
    if link_created {
        let root_canon = fs::canonicalize(root).unwrap();
        let os_target = fs::canonicalize(root.join("link").join("..").join("test_x.py")).unwrap();
        let expected = os_target
            .strip_prefix(&root_canon)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for sym_raw in [
            "link/../test_x.py".to_owned(),
            format!("{}/link/../test_x.py", root.to_string_lossy()),
        ] {
            let out = Command::new(bin)
                .args([
                    "plan",
                    "--repo",
                    &root.to_string_lossy(),
                    "--json",
                    "--changed",
                    &sym_raw,
                ])
                .output()
                .expect("pyrn plan --changed via symlink parent segment");
            assert!(
                out.status.success(),
                "{:?}",
                String::from_utf8_lossy(&out.stderr)
            );
            let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
            assert_eq!(payload["selected_files"], serde_json::json!([expected]));
        }
    }
}
