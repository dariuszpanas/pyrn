//! End-to-end CLI tests for `--backend=auto|pyrn|pytest`, `.pyrn.toml` `[runner].backend`,
//! and interactive/inspection flag passthrough (`--markers`, `--fixtures`, `--pdb`, `-- --trace`).

use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.trim().is_empty()
    {
        return Some(p);
    }
    for cand in ["python", "python3"] {
        if Command::new(cand)
            .args(["-c", "import pytest"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
        {
            return Some(cand.to_owned());
        }
    }
    None
}

fn pyrn_cmd(cwd: &Path, cache: &Path, python: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pyrn"));
    cmd.current_dir(cwd)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env_remove("PYTEST_ADDOPTS")
        .env_remove("PYTEST_PLUGINS")
        .env("PYRN_PYTHON", python)
        .env("PYRN_CACHE_DIR", cache);
    cmd
}

#[test]
fn cli_auto_backend_selects_pytest_for_tiny_cold_suite_and_reports_explicit_backends() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\ntestpaths = tests\n").unwrap();
    fs::write(
        repo.join("tests/test_tiny.py"),
        "def test_1(): assert 1 == 1\ndef test_2(): assert 2 == 2\ndef test_3(): assert 3 == 3\n",
    )
    .unwrap();

    // 1. Default `--backend=auto` on 1 file (3 cases) -> selects native `pytest`.
    let auto_json = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert!(auto_json.status.success(), "{auto_json:?}");
    let doc: Value = serde_json::from_slice(&auto_json.stdout).unwrap();
    assert_eq!(doc["backend"], "pytest", "{doc}");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["receipt"]["tests_passed"], 3);
    assert!(
        doc["receipt"]["summary"]
            .as_str()
            .unwrap()
            .contains("mode=pytest"),
        "{doc}"
    );

    // 2. Explicit `--backend=pyrn` on 1 file -> runs PyRN workers and reports `pyrn` backend.
    let pyrn_json = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--backend=pyrn", "--json"])
        .output()
        .unwrap();
    assert!(pyrn_json.status.success(), "{pyrn_json:?}");
    let doc: Value = serde_json::from_slice(&pyrn_json.stdout).unwrap();
    assert_eq!(doc["backend"], "pyrn", "{doc}");
    assert_eq!(doc["receipt"]["tests_passed"], 3);
    assert!(
        doc["receipt"]["summary"]
            .as_str()
            .unwrap()
            .contains("mode=cold"),
        "{doc}"
    );

    // 3. Explicit `--backend=pytest` reports `pytest` clearly in human output, NDJSON, and JUnit XML.
    let junit_path = tmp.path().join("junit.xml");
    let pytest_plain = pyrn_cmd(&repo, &cache, &python)
        .args([
            "--plain",
            "run",
            "--backend=pytest",
            "--junitxml",
            junit_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(pytest_plain.status.success(), "{pytest_plain:?}");
    let stdout = String::from_utf8_lossy(&pytest_plain.stdout);
    assert!(stdout.contains("pytest"), "{stdout}");
    assert!(stdout.contains("3 passed"), "{stdout}");
    let xml = fs::read_to_string(&junit_path).unwrap();
    assert!(xml.contains("tests=\"3\""), "{xml}");
    assert!(xml.contains("test_1"), "{xml}");

    let pytest_ndjson = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--backend=pytest", "--ndjson"])
        .output()
        .unwrap();
    assert!(pytest_ndjson.status.success(), "{pytest_ndjson:?}");
    let events: Vec<Value> = String::from_utf8_lossy(&pytest_ndjson.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid NDJSON line"))
        .collect();
    assert_eq!(events[0]["type"], "run_started", "{events:?}");
    assert_eq!(events[0]["mode"], "pytest", "{events:?}");
    assert_eq!(events.last().unwrap()["type"], "run_finished", "{events:?}");
    assert_eq!(events.last().unwrap()["passed"], 3, "{events:?}");

    // 4. Adding 2 more files (total 3) makes `--backend=auto` switch to PyRN workers,
    // while `--backend=pytest` stays on native pytest.
    fs::write(repo.join("tests/test_b.py"), "def test_b(): pass\n").unwrap();
    fs::write(repo.join("tests/test_c.py"), "def test_c(): pass\n").unwrap();
    let auto_3 = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert!(auto_3.status.success(), "{auto_3:?}");
    let doc: Value = serde_json::from_slice(&auto_3.stdout).unwrap();
    assert_eq!(doc["backend"], "pyrn", "{doc}");
    assert_eq!(doc["receipt"]["tests_passed"], 5);

    let explicit_3 = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--backend=pytest", "--json"])
        .output()
        .unwrap();
    assert!(explicit_3.status.success(), "{explicit_3:?}");
    let doc: Value = serde_json::from_slice(&explicit_3.stdout).unwrap();
    assert_eq!(doc["backend"], "pytest", "{doc}");
    assert_eq!(doc["receipt"]["tests_passed"], 5);
}

#[test]
fn cli_interactive_and_inspection_flags_preserve_pytest_parity() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\nmarkers =\n    custom_tag: custom marker description\n",
    )
    .unwrap();
    fs::write(
        repo.join("conftest.py"),
        "import pytest\n\n@pytest.fixture\ndef sample_custom_fixture():\n    '''Custom fixture doc.'''\n    return 42\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_ok.py"),
        "def test_pass(sample_custom_fixture):\n    assert sample_custom_fixture == 42\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_fail.py"),
        "def test_fail():\n    assert False\n",
    )
    .unwrap();

    // 1. `--markers` and `-- --markers`
    for args in [&["run", "--markers"][..], &["run", "--", "--markers"]] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("custom_tag"),
            "{out:?}"
        );
    }

    // 2. `--fixtures` and `-- --fixtures`
    for args in [&["run", "--fixtures"][..], &["run", "--", "--fixtures"]] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("sample_custom_fixture"),
            "{out:?}"
        );
    }

    // 3. `--pdb` / `-- --pdb` on a passing test exits 0 natively without blocking.
    for args in [
        &["run", "--pdb", "test_ok.py"][..],
        &["run", "--", "--pdb", "test_ok.py"],
    ] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    }

    // 4. `-- --pdb` on a failing test accepts interactive pdb stdin (`c\n` -> exit 1, `q\n` -> exit 2)
    // matching vanilla `python -m pytest --pdb` parity.
    for (input, expected_code) in [("c\n", 1), ("q\n", 2)] {
        let mut child = pyrn_cmd(&repo, &cache, &python)
            .args(["run", "--", "--pdb", "test_fail.py"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let pdb_out = child.wait_with_output().unwrap();
        assert_eq!(
            pdb_out.status.code(),
            Some(expected_code),
            "input={input:?}: {pdb_out:?}"
        );
        assert!(
            String::from_utf8_lossy(&pdb_out.stdout).contains("(Pdb)"),
            "{pdb_out:?}"
        );
    }

    // 5. `-- --trace` enters pdb at test start and exits cleanly when fed `c\n`.
    let mut trace_child = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--", "--trace", "test_ok.py"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    trace_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"c\n")
        .unwrap();
    let trace_out = trace_child.wait_with_output().unwrap();
    assert_eq!(trace_out.status.code(), Some(0), "{trace_out:?}");

    // 6. `--backend=pyrn` explicitly rejects `--pdb`, `-- --trace`, and `--fixtures` with exit code 2.
    for args in [
        &["run", "--backend=pyrn", "--pdb", "test_ok.py"][..],
        &["run", "--backend=pyrn", "--", "--trace", "test_ok.py"],
        &["run", "--backend=pyrn", "--fixtures"],
    ] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
    }

    // 7. Interactive `--pdb` forwards `--junitxml` (from CLI and `addopts`) and `--lf`,
    // while explicitly rejecting incompatible CLI flags (`--receipt-out`, `--metrics-kv`, `--cov`,
    // and `--markers --junitxml`).
    let cli_junit = repo.join("reports/pdb-junit.xml");
    let junit_out = pyrn_cmd(&repo, &cache, &python)
        .args([
            "run",
            "--pdb",
            "--junitxml",
            cli_junit.to_str().unwrap(),
            "test_ok.py",
        ])
        .output()
        .unwrap();
    assert!(junit_out.status.success(), "{junit_out:?}");
    let junit_xml = fs::read_to_string(&cli_junit).expect("pdb junit xml written");
    assert!(junit_xml.contains("test_ok"), "{junit_xml}");

    for bad_args in [
        &["run", "--pdb", "--receipt-out", "r.json", "test_ok.py"][..],
        &["run", "--pdb", "--metrics-kv", "test_ok.py"][..],
        &["run", "--pdb", "--cov-sysmon", "test_ok.py"][..],
        &["run", "--markers", "--junitxml", "m.xml"][..],
    ] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(bad_args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad_args:?}: {out:?}");
    }

    // Repos with `--cov` and `--junitxml` in `addopts` still run `--markers` smoothly and write
    // the configured JUnit report on `--pdb`.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\naddopts = --cov=app --junitxml=from-ini.xml\nmarkers =\n    custom_tag: custom test marker\n",
    )
    .unwrap();
    let markers_with_ini = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--markers"])
        .output()
        .unwrap();
    assert!(markers_with_ini.status.success(), "{markers_with_ini:?}");
    assert!(
        String::from_utf8_lossy(&markers_with_ini.stdout).contains("custom_tag"),
        "{markers_with_ini:?}"
    );
    let pdb_with_ini = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--pdb", "test_ok.py"])
        .output()
        .unwrap();
    assert!(pdb_with_ini.status.success(), "{pdb_with_ini:?}");
    let ini_junit = fs::read_to_string(repo.join("from-ini.xml")).expect("addopts junit written");
    assert!(ini_junit.contains("test_ok"), "{ini_junit}");

    // 8. Interactive `--pdb --lf --lfnf=none` shares PyRN's `LastFailedStore` after a failing
    // `--backend=pyrn` run.
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    let pyrn_fail = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--backend=pyrn"])
        .output()
        .unwrap();
    assert_eq!(pyrn_fail.status.code(), Some(1), "{pyrn_fail:?}");
    let mut pdb_lf_child = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--pdb", "--lf", "--lfnf=none"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    pdb_lf_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"c\n")
        .unwrap();
    let pdb_lf_out = pdb_lf_child.wait_with_output().unwrap();
    assert_eq!(pdb_lf_out.status.code(), Some(1), "{pdb_lf_out:?}");
    let pdb_lf_stdout = String::from_utf8_lossy(&pdb_lf_out.stdout);
    assert!(
        pdb_lf_stdout.contains("1 failed") && !pdb_lf_stdout.contains("1 passed"),
        "expected --pdb --lf to run only test_fail from PyRN LastFailedStore: {pdb_lf_stdout}"
    );
}

#[test]
fn cli_pyrn_toml_backend_config_and_incompatible_flags() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join(".pyrn.toml"), "[runner]\nbackend = \"pytest\"\n").unwrap();
    for i in 0..3 {
        fs::write(
            repo.join(format!("tests/test_{i}.py")),
            format!("def test_{i}(): assert True\n"),
        )
        .unwrap();
    }

    // `pyrn config show --json` exposes configured `backend`.
    let show = pyrn_cmd(&repo, &cache, &python)
        .args(["config", "show", "--json"])
        .output()
        .unwrap();
    assert!(show.status.success(), "{show:?}");
    let show_doc: Value = serde_json::from_slice(&show.stdout).unwrap();
    assert_eq!(show_doc["config"]["backend"], "pytest");

    // Default `pyrn run --json` inherits `[runner].backend = "pytest"`.
    let inherited = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert!(inherited.status.success(), "{inherited:?}");
    let doc: Value = serde_json::from_slice(&inherited.stdout).unwrap();
    assert_eq!(doc["backend"], "pytest", "{doc}");

    // Explicit `--backend=pyrn` overrides `.pyrn.toml`.
    let overridden = pyrn_cmd(&repo, &cache, &python)
        .args(["run", "--backend=pyrn", "--json"])
        .output()
        .unwrap();
    assert!(overridden.status.success(), "{overridden:?}");
    let doc: Value = serde_json::from_slice(&overridden.stdout).unwrap();
    assert_eq!(doc["backend"], "pyrn", "{doc}");

    // `--backend=pytest` rejects PyRN-only execution flags (`--daemon`, `--cache`, `--tia`, `--trace`).
    for flag in ["--daemon", "--cache", "--tia", "--trace"] {
        let out = pyrn_cmd(&repo, &cache, &python)
            .args(["run", "--backend=pytest", flag])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{flag}: {out:?}");
    }
}

#[test]
fn cli_native_pytest_sanitizes_explicit_override_ini_addopts_coverage() {
    let Some(python) = find_test_python() else {
        return;
    };
    if !Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(repo.join("pkg")).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("pkg/__init__.py"),
        "def double(n: int) -> int:\n    return n * 2\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_pkg.py"),
        "from pkg import double\n\ndef test_double():\n    assert double(21) == 42\n",
    )
    .unwrap();

    let xml_path = repo.join("cov.xml");
    let out = pyrn_cmd(&repo, &cache, &python)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "run",
            "--backend=pytest",
            "-o",
            "addopts=--cov=pkg --cov-report=xml:cov.xml",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["backend"], "pytest", "{doc}");
    assert_eq!(doc["receipt"]["tests_passed"], 1, "{doc}");
    let xml = fs::read_to_string(&xml_path).expect("cov.xml written by built-in coverage");
    assert!(xml.contains("pkg"), "{xml}");
}

#[test]
fn cli_native_pytest_crash_recovers_junit_and_lf() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("test_crash.py"),
        r#"import os

def test_a_fails():
    if os.environ.get("FIX_FAILURES") == "1":
        assert True
        return
    assert False, "earlier failure"

def test_b_crashes():
    if os.environ.get("FIX_FAILURES") == "1":
        assert True
        return
    os._exit(7)

def test_c_unreached():
    assert True
"#,
    )
    .unwrap();

    let junit_path = repo.join("junit.xml");
    let crash_out = pyrn_cmd(&repo, &cache, &python)
        .args([
            "run",
            "--backend=pytest",
            "--junitxml",
            junit_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(crash_out.status.code(), Some(7), "{crash_out:?}");
    let doc: Value = serde_json::from_slice(&crash_out.stdout).unwrap();
    assert_eq!(doc["backend"], "pytest", "{doc}");
    assert_eq!(doc["exit_code"], 7, "{doc}");
    assert_eq!(doc["receipt"]["tests_failed"], 2, "{doc}");
    assert!(
        doc["metrics_kv"]
            .as_str()
            .is_some_and(|s| s.contains("tests_crashed=1")),
        "{doc}"
    );

    let junit = fs::read_to_string(&junit_path).expect("junit.xml written on crash");
    assert!(junit.contains("test_a_fails"), "{junit}");
    assert!(junit.contains("earlier failure"), "{junit}");
    assert!(junit.contains("test_b_crashes"), "{junit}");
    assert!(!junit.contains("test_c_unreached"), "{junit}");

    let lf_out = pyrn_cmd(&repo, &cache, &python)
        .env("FIX_FAILURES", "1")
        .args(["run", "--backend=pytest", "--lf", "--lfnf=none", "--json"])
        .output()
        .unwrap();
    assert!(lf_out.status.success(), "{lf_out:?}");
    let lf_doc: Value = serde_json::from_slice(&lf_out.stdout).unwrap();
    assert_eq!(lf_doc["receipt"]["tests_passed"], 2, "{lf_doc}");
}

fn write_counting_python_wrapper(dir: &Path, real_python: &str, log_path: &Path) -> String {
    #[cfg(windows)]
    {
        let shim = dir.join("py_cli_count.cmd");
        fs::write(
            &shim,
            format!(
                "@echo off\r\necho hit>>\"{}\"\r\n\"{real_python}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
                log_path.display()
            ),
        )
        .unwrap();
        shim.to_string_lossy().into_owned()
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let shim = dir.join("py_cli_count.sh");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\necho hit >> \"{}\"\nexec \"{real_python}\" \"$@\"\n",
                log_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o755)).unwrap();
        shim.to_string_lossy().into_owned()
    }
}

#[test]
fn cli_auto_tiny_run_spawns_single_python_process_and_enforces_runtime_floor() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let cache = tmp.path().join("cache");
    let log_path = tmp.path().join("invocations.log");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("pytest.ini"), "[pytest]\n").unwrap();
    fs::write(
        repo.join("conftest.py"),
        "from pathlib import Path\nPath('conftest_loaded').touch()\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_control.py"),
        "from pathlib import Path\nPath('collected').touch()\ndef test_pass():\n    assert True\n",
    )
    .unwrap();

    let wrapper = write_counting_python_wrapper(tmp.path(), &python, &log_path);

    // 1. Tiny `--backend=auto` run spawns ONLY ONE Python invocation (no upfront probe).
    let ok_run = pyrn_cmd(&repo, &cache, &wrapper)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert!(ok_run.status.success(), "{ok_run:?}");
    let doc: Value = serde_json::from_slice(&ok_run.stdout).unwrap();
    assert_eq!(doc["ok"], true, "{doc}");
    assert_eq!(doc["backend"], "pytest", "{doc}");
    assert_eq!(doc["receipt"]["tests_passed"], 1, "{doc}");
    let invocations = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(
        invocations, 1,
        "expected tiny --backend=auto run to spawn 1 Python process, got {invocations}"
    );

    let reset = || {
        let _ = fs::remove_file(repo.join("collected"));
        let _ = fs::remove_file(repo.join("conftest_loaded"));
        let _ = fs::remove_file(&log_path);
    };

    // 2. Unsupported pytest 8.3.5 in `--backend=auto` fails with exit 2, JSON `ok: false`,
    //    exact runtime floor message, zero collection, and only 1 Python invocation.
    reset();
    let old_pytest_dir = tmp.path().join("old_pytest");
    fs::create_dir_all(&old_pytest_dir).unwrap();
    fs::write(
        old_pytest_dir.join("sitecustomize.py"),
        "import pytest\npytest.__version__ = '8.3.5'\n",
    )
    .unwrap();

    let bad_auto = pyrn_cmd(&repo, &cache, &wrapper)
        .env("PYTHONPATH", &old_pytest_dir)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_auto.status.code(), Some(2), "{bad_auto:?}");
    let bad_doc: Value = serde_json::from_slice(&bad_auto.stdout).unwrap();
    assert_eq!(bad_doc["ok"], false, "{bad_doc}");
    assert_eq!(bad_doc["exit_code"], 2, "{bad_doc}");
    let err_msg = bad_doc["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("Python >= 3.12")
            && err_msg.contains("pytest >= 8.4")
            && err_msg.contains("pytest 8.3.5")
            && err_msg.contains("pip install"),
        "unexpected error: {bad_doc}"
    );
    assert!(!repo.join("collected").exists(), "test file was imported");
    assert!(
        !repo.join("conftest_loaded").exists(),
        "conftest.py was imported"
    );
    let invocations = fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .count();
    assert_eq!(invocations, 1, "expected 1 invocation, got {invocations}");

    // 3. Explicit `--backend=pytest` remains free of the PyRN worker floor.
    let explicit_ok = pyrn_cmd(&repo, &cache, &wrapper)
        .env("PYTHONPATH", &old_pytest_dir)
        .args(["run", "--backend=pytest", "--json"])
        .output()
        .unwrap();
    assert!(explicit_ok.status.success(), "{explicit_ok:?}");
    let explicit_doc: Value = serde_json::from_slice(&explicit_ok.stdout).unwrap();
    assert_eq!(explicit_doc["ok"], true, "{explicit_doc}");
    assert_eq!(explicit_doc["backend"], "pytest", "{explicit_doc}");

    // 4. Missing `pytest` package fails with exit 2 and zero collection in `--backend=auto`.
    reset();
    let missing_pytest_dir = tmp.path().join("missing_pytest");
    fs::create_dir_all(&missing_pytest_dir).unwrap();
    fs::write(
        missing_pytest_dir.join("pytest.py"),
        "raise ModuleNotFoundError(\"No module named 'pytest'\")\n",
    )
    .unwrap();
    let missing_out = pyrn_cmd(&repo, &cache, &wrapper)
        .env("PYTHONPATH", &missing_pytest_dir)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(2), "{missing_out:?}");
    let missing_doc: Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    assert_eq!(missing_doc["ok"], false, "{missing_doc}");
    assert_eq!(missing_doc["exit_code"], 2, "{missing_doc}");
    assert!(
        missing_doc["error"]
            .as_str()
            .is_some_and(|s| s.contains("pytest unavailable")),
        "{missing_doc}"
    );
    assert!(!repo.join("collected").exists());
    assert!(!repo.join("conftest_loaded").exists());

    // 5. Broken/nonexistent Python binary in `--backend=auto --json` exits 2 with JSON error.
    reset();
    let bad_bin = tmp
        .path()
        .join("no_such_python_cli_589")
        .to_string_lossy()
        .into_owned();
    let bad_bin_out = pyrn_cmd(&repo, &cache, &bad_bin)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_bin_out.status.code(), Some(2), "{bad_bin_out:?}");
    let bad_bin_doc: Value = serde_json::from_slice(&bad_bin_out.stdout).unwrap();
    assert_eq!(bad_bin_doc["ok"], false, "{bad_bin_doc}");
    assert_eq!(bad_bin_doc["exit_code"], 2, "{bad_bin_doc}");
    assert!(
        bad_bin_doc["error"]
            .as_str()
            .is_some_and(|s| s.contains("Python unavailable")),
        "{bad_bin_doc}"
    );

    // 6. Larger suite (3 files -> `Auto` selects PyRN workers) still enforces the runtime floor
    //    before spawning workers or importing any test file.
    reset();
    fs::write(
        repo.join("test_two.py"),
        "from pathlib import Path\nPath('collected_2').touch()\ndef test_two(): assert True\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_three.py"),
        "from pathlib import Path\nPath('collected_3').touch()\ndef test_three(): assert True\n",
    )
    .unwrap();
    let bad_pyrn_auto = pyrn_cmd(&repo, &cache, &wrapper)
        .env("PYTHONPATH", &old_pytest_dir)
        .args(["run", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_pyrn_auto.status.code(), Some(2), "{bad_pyrn_auto:?}");
    let bad_pyrn_doc: Value = serde_json::from_slice(&bad_pyrn_auto.stdout).unwrap();
    assert_eq!(bad_pyrn_doc["ok"], false, "{bad_pyrn_doc}");
    assert_eq!(bad_pyrn_doc["exit_code"], 2, "{bad_pyrn_doc}");
    assert!(
        bad_pyrn_doc["error"]
            .as_str()
            .is_some_and(|s| s.contains("pytest 8.3.5")),
        "{bad_pyrn_doc}"
    );
    assert!(!repo.join("collected").exists());
    assert!(!repo.join("collected_2").exists());
    assert!(!repo.join("collected_3").exists());
    assert!(!repo.join("conftest_loaded").exists());

    // 7. Tiny `--backend=auto --cov-sysmon` rejected on unsupported runtime preserves existing
    //    `--cov-out` data intact, while a supported run replaces it.
    let _ = fs::remove_file(repo.join("test_two.py"));
    let _ = fs::remove_file(repo.join("test_three.py"));
    let cov_file = tmp.path().join("cli_existing.coverage");
    let cov_sentinel = b"cli-existing-coverage-sentinel";
    fs::write(&cov_file, cov_sentinel).unwrap();
    let bad_cov_auto = pyrn_cmd(&repo, &cache, &wrapper)
        .env("PYTHONPATH", &old_pytest_dir)
        .args([
            "run",
            "--cov-sysmon",
            "--cov-out",
            cov_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_cov_auto.status.code(), Some(2), "{bad_cov_auto:?}");
    let bad_cov_doc: Value = serde_json::from_slice(&bad_cov_auto.stdout).unwrap();
    assert_eq!(bad_cov_doc["ok"], false, "{bad_cov_doc}");
    assert_eq!(bad_cov_doc["exit_code"], 2, "{bad_cov_doc}");
    assert_eq!(
        fs::read(&cov_file).unwrap(),
        cov_sentinel,
        "rejected auto --cov-sysmon run must preserve existing coverage file"
    );
    if Command::new(&python)
        .args(["-c", "import coverage"])
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let ok_cov_auto = pyrn_cmd(&repo, &cache, &python)
            .args([
                "run",
                "--cov-sysmon",
                "--cov-out",
                cov_file.to_str().unwrap(),
                "--json",
            ])
            .output()
            .unwrap();
        assert!(ok_cov_auto.status.success(), "{ok_cov_auto:?}");
        assert_ne!(
            fs::read(&cov_file).unwrap(),
            cov_sentinel,
            "supported auto --cov-sysmon run must replace stale coverage file"
        );
    }
}
