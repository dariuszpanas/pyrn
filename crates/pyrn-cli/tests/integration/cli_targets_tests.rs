use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) fn find_test_python() -> Option<String> {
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
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if ok {
            return Some(cand);
        }
    }
    None
}

#[test]
fn cli_module_path_helper_keeps_external_plugin_reads() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path().join("repo");
    fs::create_dir_all(root.join("resources")).unwrap();
    fs::write(
        root.join("test_assets.py"),
        "from pathlib import Path\ndef assets(): return Path('resources')\ndef test_title():\n    assert (assets() / 'title.txt').read_text()\n",
    )
    .unwrap();
    fs::write(root.join("resources/title.txt"), "Title").unwrap();
    fs::write(root.join("resources/extra.txt"), "updated").unwrap();
    fs::write(
        work.path().join("asset_plugin.py"),
        "def pytest_runtest_setup(item):\n    assert (item.module.assets() / 'extra.txt').read_text() == 'original', 'unexpected plugin input'\n",
    )
    .unwrap();
    let command = |disable_autoload: bool, plugin: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pyrn"));
        cmd.current_dir(&root)
            .env("PYTHONPATH", work.path())
            .env_remove("PYTEST_PLUGINS")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_DISABLE_PLUGIN_AUTOLOAD");
        if disable_autoload {
            cmd.env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
        }
        if plugin {
            cmd.env("PYTEST_PLUGINS", "asset_plugin");
        }
        cmd
    };
    for (disabled, plugin, expected) in [(true, false, 0), (true, true, 1), (false, false, 1)] {
        let result = command(disabled, plugin)
            .args(["plan", "--json", "--changed", "resources/extra.txt"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        let plan: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(plan["selected_nodeids_count"], expected, "{plan}");
    }
    let Some(python) = find_test_python() else {
        return;
    };
    let result = command(true, true)
        .args([
            "--plain",
            "run",
            "--python",
            &python,
            "--changed",
            "resources/extra.txt",
            "-w",
            "1",
            "--cache-dir",
        ])
        .arg(work.path().join("cache"))
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(!result.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("unexpected plugin input") || stderr.contains("unexpected plugin input"),
        "{stdout}\n{stderr}"
    );
}

#[test]
fn cli_plan_exposes_only_proven_fixture_consumers_when_plugins_are_disabled() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    fs::write(root.join("provider.py"), "VALUE = 1\n").unwrap();
    fs::write(root.join("conftest.py"),
        "import pytest\n@pytest.fixture\ndef client():\n    from provider import VALUE\n    return VALUE\n").unwrap();
    fs::write(
        root.join("test_mixed.py"),
        "def test_client(client):\n    assert client\n\ndef test_other():\n    assert True\n",
    )
    .unwrap();
    let plan = |disabled: bool, json: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pyrn"));
        cmd.current_dir(root)
            .args(["--plain", "plan", "--changed", "provider.py"])
            .env_remove("PYTEST_PLUGINS")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_DISABLE_PLUGIN_AUTOLOAD");
        if disabled {
            cmd.env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1");
        }
        if json {
            cmd.arg("--json");
        }
        let result = cmd.output().unwrap();
        assert!(result.status.success(), "{result:?}");
        String::from_utf8(result.stdout).unwrap()
    };
    let json: serde_json::Value = serde_json::from_str(&plan(true, true)).unwrap();
    assert_eq!(json["selected_nodeids_count"], 1);
    assert_eq!(
        json["impact"]["selected_nodeids_by_file"]["test_mixed.py"],
        serde_json::json!(["test_mixed.py::test_client"])
    );
    let text = plan(true, false);
    assert!(text.contains("test_mixed.py::test_client"), "{text}");
    let broad: serde_json::Value = serde_json::from_str(&plan(false, true)).unwrap();
    assert_eq!(broad["selected_nodeids_count"], 2);
    assert!(broad["impact"].get("selected_nodeids_by_file").is_none());
}

#[test]
fn cli_exits_with_code_2_on_nonexistent_target_and_malformed_nodeid() {
    let repo = tempfile::tempdir().expect("temp repo");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_sample.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");

    let missing = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "tests/does_not_exist.py",
        ])
        .output()
        .expect("run pyrn with missing target");
    assert_eq!(missing.status.code(), Some(2), "{missing:?}");
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("does not exist"),
        "expected actionable error on stderr, got: {stderr}"
    );

    let malformed = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "tests/test_sample.py::",
        ])
        .output()
        .expect("run pyrn with malformed nodeid");
    assert_eq!(malformed.status.code(), Some(2), "{malformed:?}");
    let mal_stderr = String::from_utf8_lossy(&malformed.stderr);
    assert!(
        mal_stderr.contains("empty nodeid selector"),
        "expected malformed selector error on stderr, got: {mal_stderr}"
    );
}

#[test]
fn cli_empty_selection_guard_exits_5_on_non_tia_and_0_on_tia_zero_impact() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache = tempfile::tempdir().expect("temp cache");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(repo.path().join("README.md"), "# docs\n").unwrap();
    fs::write(
        repo.path().join("tests/test_sample.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. `-k nonexistent --fail-on-empty` -> exits 5 with structured JSON metadata.
    let k_fail = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "-k",
            "nonexistent_selector",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("run -k nonexistent --fail-on-empty");
    assert_eq!(k_fail.status.code(), Some(5), "{k_fail:?}");
    let parsed: serde_json::Value =
        serde_json::from_slice(&k_fail.stdout).expect("valid json output");
    assert_eq!(parsed["exit_code"], 5);
    assert_eq!(parsed["ok"], false);
    assert_eq!(parsed["empty_selection"], true);
    assert!(
        parsed["receipt"]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("no_tests_collected=true"))
    );

    // 2. `-m nonexistent --no-tests-exit-code 5` -> exits 5 and warns in human output.
    let m_fail = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "-m",
            "nonexistent_marker",
            "--no-tests-exit-code",
            "5",
        ])
        .output()
        .expect("run -m nonexistent --no-tests-exit-code 5");
    assert_eq!(m_fail.status.code(), Some(5), "{m_fail:?}");
    let m_stdout = String::from_utf8_lossy(&m_fail.stdout);
    assert!(
        m_stdout.contains("NO TESTS COLLECTED") && m_stdout.contains("no tests collected"),
        "expected empty-selection diagnostic warning, got: {m_stdout}"
    );

    // 3. Legitimate `--tia` 0-impact run (`--changed README.md`) with `--fail-on-empty` still exits 0!
    let tia_zero = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "README.md",
            "--fail-on-empty",
        ])
        .output()
        .expect("run --tia --changed README.md --fail-on-empty");
    assert_eq!(
        tia_zero.status.code(),
        Some(0),
        "0-impact TIA run must stay exit 0 even with --fail-on-empty: {tia_zero:?}"
    );
    let tia_stdout = String::from_utf8_lossy(&tia_zero.stdout);
    assert!(
        tia_stdout.contains("0 impacted tests"),
        "expected TIA 0-impact notice, got: {tia_stdout}"
    );
}

#[test]
fn cli_junitxml_emits_valid_parseable_xml_including_cached_runs() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache = tempfile::tempdir().expect("temp cache");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_xml_suite.py"),
        concat!(
            "import pytest\n\n",
            "def test_pass_cached():\n",
            "    assert 2 + 2 == 4\n\n",
            "@pytest.mark.skip(reason='skip <reason> & quote \"')\n",
            "def test_skipped_case():\n",
            "    assert False\n\n",
            "@pytest.mark.xfail(reason='expected <fail>')\n",
            "def test_xfail_case():\n",
            "    assert False\n\n",
            "class TestDemo:\n",
            "    @pytest.mark.parametrize('expr', ['a<b&c'])\n",
            "    def test_fail_special(self, expr):\n",
            "        assert expr == 'other'\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();
    let junit_run1 = cache.path().join("out/run1/junit.xml");
    let junit_run2 = cache.path().join("out/run2/junit.xml");

    // Run 1 with `--cache`: seeds passing test_pass_cached and writes JUnit XML.
    let out1 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "-w",
            "1",
            "--junitxml",
            junit_run1.to_str().unwrap(),
            "--junit-suite-name",
            "pyrn-ci",
        ])
        .output()
        .expect("run 1 with junitxml");
    assert_eq!(out1.status.code(), Some(1), "{out1:?}");
    assert!(junit_run1.is_file());

    // Run 2 with `--cache`: test_pass_cached is served from CAS and STILL appears in JUnit XML!
    let out2 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "-w",
            "1",
            "--junitxml",
            junit_run2.to_str().unwrap(),
            "--junit-suite-name",
            "pyrn-ci",
        ])
        .output()
        .expect("run 2 with junitxml");
    assert_eq!(out2.status.code(), Some(1), "{out2:?}");
    assert!(junit_run2.is_file());

    // Parse BOTH XML files with Python's strict stdlib `xml.etree.ElementTree` to verify schema & counts!
    let verify = Command::new(&python)
        .args([
            "-c",
            concat!(
                "import sys, xml.etree.ElementTree as ET; ",
                "t1 = ET.parse(sys.argv[1]).getroot().find('testsuite'); ",
                "assert t1.attrib['name'] == 'pyrn-ci'; ",
                "assert (t1.attrib['tests'], t1.attrib['failures'], t1.attrib['errors'], t1.attrib['skipped']) == ('4', '1', '0', '2'), t1.attrib; ",
                "t2 = ET.parse(sys.argv[2]).getroot().find('testsuite'); ",
                "assert (t2.attrib['tests'], t2.attrib['failures'], t2.attrib['errors'], t2.attrib['skipped']) == ('4', '1', '0', '2'), t2.attrib; ",
                "props = [p.attrib for p in t2.findall('.//property')]; ",
                "assert {'name': 'pyrn.outcome', 'value': 'cached'} in props, props; ",
                "print('JUNIT_OK')"
            ),
            junit_run1.to_str().unwrap(),
            junit_run2.to_str().unwrap(),
        ])
        .output()
        .expect("parse junit xml with Python ElementTree");
    assert!(
        verify.status.success(),
        "Python XML parse verification failed: stdout={} stderr={}",
        String::from_utf8_lossy(&verify.stdout),
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn cli_cov_branch_reports_fail_under_and_cache_guard_exit_codes() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping CLI coverage test: no Python with pytest found");
        return;
    };
    let check = Command::new(&python)
        .args([
            "-c",
            "import coverage, sys; assert sys.version_info >= (3, 12)",
        ])
        .status();
    if !check.is_ok_and(|s| s.success()) {
        eprintln!("skipping CLI coverage test: coverage or Python 3.12+ unavailable");
        return;
    }

    let repo = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let pkg = repo.path().join("pkg");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(pkg.join("__init__.py"), "").unwrap();
    fs::write(
        pkg.join("calc.py"),
        "def sign(x):\n    if x >= 0:\n        return 1\n    return -1\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_calc.py"),
        "from pkg.calc import sign\n\ndef test_pos():\n    assert sign(5) == 1\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. `--cache` + `--cov-report` fails fast with exit code 2 and actionable guidance.
    let guard = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "--cache",
            "--cov-report",
            "term-missing",
        ])
        .output()
        .expect("run cache + cov guard");
    assert_eq!(guard.status.code(), Some(2), "{guard:?}");
    let guard_err = String::from_utf8_lossy(&guard.stderr);
    assert!(
        guard_err.contains("--allow-partial-cov"),
        "expected safeguard guidance in stderr, got: {guard_err}"
    );

    // 2. `--cov-branch --cov-report term-missing --cov-report xml:cov.xml --cov-fail-under 99 --json`
    //    exits 1 while emitting valid JSON and writing cov.xml.
    let fail_out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--cov-source",
            "pkg",
            "--cov-branch",
            "--cov-report",
            "term-missing",
            "--cov-report",
            "xml:cov.xml",
            "--cov-fail-under",
            "99",
            "--json",
        ])
        .output()
        .expect("run cov fail-under");
    assert_eq!(fail_out.status.code(), Some(1), "{fail_out:?}");
    assert!(repo.path().join("cov.xml").is_file());
    let parsed: serde_json::Value =
        serde_json::from_slice(&fail_out.stdout).expect("valid --json output under --cov-report");
    assert_eq!(parsed["ok"], serde_json::json!(false));
    assert_eq!(parsed["exit_code"], serde_json::json!(1));
    assert!(
        parsed["coverage_threshold_error"]
            .as_str()
            .is_some_and(|s| s.contains("99")),
        "expected coverage_threshold_error in {parsed}"
    );
    assert!(
        parsed["coverage_term_report"]
            .as_str()
            .is_some_and(|s| s.contains("Branch") && !s.contains("Coverage Report")),
        "expected raw branch table in {parsed}"
    );

    // 3. A narrow terminal keeps the full branch table without side borders.
    let pass_out = Command::new(bin)
        .env("TERMINAL_WIDTH", "40")
        .args([
            "--plain",
            "run",
            "--role",
            "verify",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--cov-source",
            "pkg",
            "--cov-branch",
            "--cov-report",
            "term-missing",
            "--cov-report",
            "json:cov.json",
            "--cov-fail-under",
            "50",
        ])
        .output()
        .expect("run cov pass");
    assert_eq!(pass_out.status.code(), Some(0), "{pass_out:?}");
    let pass_stdout = String::from_utf8_lossy(&pass_out.stdout);
    assert!(
        pass_stdout.contains("-- Coverage Report --"),
        "expected unwrapped Coverage Report section heading in stdout:\n{pass_stdout}"
    );
    assert!(
        pass_stdout
            .lines()
            .any(|line| line.contains("calc.py") && !line.trim_start().starts_with('|')),
        "expected coverage table rows to render verbatim without panel borders:\n{pass_stdout}"
    );
    let cov_json: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(repo.path().join("cov.json")).expect("read cov.json"),
    )
    .expect("parse cov.json");
    assert_eq!(cov_json["meta"]["branch_coverage"], serde_json::json!(true));
}

#[test]
fn implicit_run_keeps_root_help_and_displays_run_help_after_a_target() {
    for (args, expected) in [
        (vec!["--plain", "--help"], "pyrn [run]"),
        (
            vec!["--plain", "help", "cache", "stats"],
            "pyrn cache status",
        ),
        (vec!["--plain", "tests/sample.py", "--help"], "--durations"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains(expected), "{help}");
    }
}

#[test]
fn implicit_run_forwards_verbosity_targets_keywords_and_durations() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let invoke = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .current_dir(repo.path())
            .env("PYRN_PYTHON", &python)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_PLUGINS")
            .env("TERMINAL_WIDTH", "140")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    fs::write(
        repo.path().join("test_default.py"),
        r#"from pathlib import Path
import pytest

@pytest.mark.parametrize("value", range(7))
def test_duration(value):
    Path(f"executed-{value}").touch()
"#,
    )
    .unwrap();
    invoke(&[]);
    assert!(
        repo.path().join("executed-0").is_file(),
        "bare pyrn must execute tests"
    );
    let all = invoke(&["--plain", "-q", "--durations=0", "--progress", "off"]);
    assert!(all.contains("Slowest tests"), "{all}");
    for value in 0..7 {
        assert!(all.contains(&format!("test_duration[{value}]")), "{all}");
    }
    let off = invoke(&["--plain", "--top-slow", "0", "--progress", "off"]);
    assert!(!off.contains("Diagnostics"), "{off}");

    fs::write(
        repo.path().join("test_verbose.py"),
        r#"def test_selected(pytestconfig):
    assert pytestconfig.option.verbose == 2

def test_single(pytestconfig):
    assert pytestconfig.option.verbose == 1

def test_other():
    assert False
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("test_unwanted.py"),
        "def test_selected_elsewhere(): assert False\n",
    )
    .unwrap();
    for args in [
        ["test_verbose.py", "-k", "selected", "-vv", "--json"],
        ["-k", "single", "test_verbose.py", "-v", "--json"],
    ] {
        let json: serde_json::Value = serde_json::from_str(&invoke(&args)).unwrap();
        assert_eq!(json["receipt"]["tests_total"], 1, "{json}");
        assert_eq!(json["resource_budget"]["selected_workers"], 1, "{json}");
        assert_eq!(json["resource_budget"]["scheduled_units"], 1, "{json}");
    }
}

#[test]
fn run_help_explains_how_to_stream_each_test_in_a_terminal() {
    let output = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args(["--plain", "run", "--help"])
        .env("TERMINAL_WIDTH", "140")
        .output()
        .expect("run --help");
    assert!(output.status.success(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    let progress = help
        .lines()
        .find(|s| s.contains("--progress MODE"))
        .unwrap();
    let verbose = help.lines().find(|s| s.contains("-v, --verbose")).unwrap();
    assert!(progress.contains("-v --progress log"), "{progress}");
    assert!(verbose.contains("--progress log"), "{verbose}");
}

#[test]
fn cli_non_tty_plain_json_ndjson_emit_zero_progress_escapes() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping CLI progress suppression test: no Python with pytest found");
        return;
    };

    let repo = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_clean_stdio.py"),
        "def test_one():\n    assert 1 == 1\n\ndef test_two():\n    assert 2 == 2\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // Non-TTY piped execution under default, --plain, --json, and --ndjson MUST emit zero `\r` or ANSI escapes on stderr.
    let modes: &[(&str, &[&str], bool)] = &[
        ("default-piped", &["run"], true),
        ("plain", &["--plain", "run"], true),
        ("log", &["run", "--progress=log"], true),
        ("off", &["run", "--progress=off"], false),
        ("quiet", &["run", "-q", "--progress=log"], false),
        (
            "capture-no",
            &["run", "--capture=no", "--progress=log"],
            false,
        ),
        ("json", &["run", "--json", "--progress=log"], false),
        ("ndjson", &["run", "--ndjson", "--progress=log"], false),
    ];
    for (label, prefix, show_progress) in modes {
        let mut args: Vec<&str> = prefix.to_vec();
        args.extend([
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
        ]);
        let out = Command::new(bin)
            .args(&args)
            .env_remove("CI")
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap_or_else(|e| panic!("failed mode {label}: {e}"));
        assert_eq!(out.status.code(), Some(0), "{label}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            stderr.contains("pyrn ["),
            *show_progress,
            "{label}: {stderr}"
        );
        if *show_progress {
            assert!(stderr.contains("completed, 0 failed"), "{label}: {stderr}");
            assert!(!stderr.contains("::test_one"), "{label}: {stderr}");
        }
        assert!(
            !stderr.contains('\r') && !stderr.contains("\x1b["),
            "mode {label} leaked progress control characters to stderr: {stderr:?}"
        );
        if *label == "json" {
            let parsed: serde_json::Value =
                serde_json::from_slice(&out.stdout).expect("valid --json stdout");
            assert_eq!(parsed["ok"], serde_json::json!(true));
        }
        if *label == "ndjson" {
            let stdout = String::from_utf8_lossy(&out.stdout);
            for line in stdout.lines().filter(|l| !l.trim().is_empty()) {
                let _: serde_json::Value = serde_json::from_str(line).expect("valid --ndjson line");
            }
        }
    }
}

#[test]
fn cli_redirected_verbose_rows_obey_only_explicit_widths() {
    let Some(python) = find_test_python() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    let param = "a_long_parameter_".repeat(10);
    fs::write(
        repo.join("tests/test_rows.py"),
        format!("import pytest\n@pytest.mark.parametrize('n', [1], ids=['{param}'])\ndef test_row(n):\n    assert n == 1\n"),
    )
    .unwrap();
    let id = format!("tests/test_rows.py::test_row[{param}]");
    for progress in ["log", "off"] {
        for narrow in [false, true] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_pyrn"));
            cmd.args([
                "--plain",
                "run",
                "-v",
                "--top-slow=0",
                "--progress",
                progress,
                "-w",
                "1",
                "--python",
                &python,
                "--repo",
            ])
            .arg(&repo)
            .arg("--cache-dir")
            .arg(work.path().join(format!("cache-{progress}-{narrow}")))
            .env("GITHUB_ACTIONS", "true")
            .env_remove("TERMINAL_WIDTH")
            .env_remove("COLUMNS");
            if narrow {
                cmd.env("TERMINAL_WIDTH", "0").env("COLUMNS", "64");
            }
            let out = cmd.output().unwrap();
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stdout}\n{stderr}");
            let rows = if progress == "log" { &stderr } else { &stdout };
            let first = rows
                .lines()
                .find(|s| s.starts_with("tests/test_rows.py::"))
                .unwrap_or_else(|| panic!("{stdout}\n{stderr}"));
            if narrow {
                assert_eq!(first.len(), 64, "{rows}");
                assert!(rows.replace("\n  ", "").contains(&id), "{rows}");
            } else {
                assert!(first.starts_with(&format!("{id} PASSED (")), "{rows}");
                assert!(
                    first.ends_with(if progress == "log" { "ms) 100%" } else { "ms)" }),
                    "{rows}"
                );
                assert_eq!(stdout.matches(&id).count() + stderr.matches(&id).count(), 1);
            }
        }
    }
}

#[test]
fn cli_actions_verbose_streams_completed_test_and_heartbeat_before_release() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    let Some(python) = find_test_python() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_gate.py"),
        r#"from pathlib import Path
import time

def test_first():
    pass

def test_gate():
    root = Path(__file__).resolve().parents[2]
    (root / "waiting").touch()
    deadline = time.monotonic() + 40
    while not (root / "release").exists():
        assert time.monotonic() < deadline
        time.sleep(0.05)
    assert False, "deliberate failure after release"
"#,
    )
    .unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "-v",
            "--top-slow=0",
            "-w",
            "1",
            "--python",
            &python,
            "--repo",
        ])
        .arg(&repo)
        .args(["--cache-dir"])
        .arg(work.path().join("cache"))
        .env("GITHUB_ACTIONS", "true")
        .env("TERMINAL_WIDTH", "160")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut log = String::new();
        loop {
            let start = log.len();
            if reader.read_line(&mut log).unwrap() == 0 {
                break;
            }
            let line = &log[start..];
            if line.ends_with('\n') {
                tx.send(line.to_owned()).unwrap();
            }
        }
        log
    });
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut passed = false;
    let mut updates = 0;
    let mut blocked = false;
    while let Ok(line) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        passed |= line.starts_with("tests/test_gate.py::test_first PASSED")
            && line.trim_end().ends_with(" 50%");
        if line.contains("1 completed, 0 failed") {
            updates += 1;
            if passed && updates >= 2 && work.path().join("waiting").is_file() {
                blocked = true;
                break;
            }
        }
    }
    // Always unblock the worker before asserting, even if no update arrived.
    fs::write(work.path().join("release"), "").unwrap();
    let output = child.wait_with_output().unwrap();
    let log = reader.join().unwrap();
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(blocked, "{log}\n{summary}");
    assert_eq!(output.status.code(), Some(1), "{log}\n{summary}");
    assert_eq!(log.matches("::test_first PASSED").count(), 1, "{log}");
    assert!(
        log.lines().any(
            |line| line.starts_with("tests/test_gate.py::test_gate FAILED")
                && line.ends_with(" 100%")
        ),
        "{log}"
    );
    assert!(!log.contains(['\r', '\x1b']), "{log:?}");
    assert!(!summary.contains("::test_first"), "{summary}");
    assert!(
        summary.contains("deliberate failure after release"),
        "{summary}"
    );
}

#[test]
fn cli_cov_alias_no_cov_append_report_none_and_coverage_file_env() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping CLI coverage parity test: no Python with pytest found");
        return;
    };
    let check = Command::new(&python)
        .args(["-c", "import coverage"])
        .status();
    if !check.is_ok_and(|s| s.success()) {
        eprintln!("skipping CLI coverage parity test: coverage unavailable");
        return;
    }

    let repo = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let pkg = repo.path().join("pkg");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&pkg).unwrap();
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(pkg.join("__init__.py"), "").unwrap();
    fs::write(pkg.join("a.py"), "def fa():\n    return 1\n").unwrap();
    fs::write(pkg.join("b.py"), "def fb():\n    return 2\n").unwrap();
    fs::write(
        tests_dir.join("test_a.py"),
        "from pkg.a import fa\ndef test_fa():\n    assert fa() == 1\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_b.py"),
        "from pkg.b import fb\ndef test_fb():\n    assert fb() == 2\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();
    let cov_env_path = cache.path().join("env.coverage");

    // 1. Ambient `COVERAGE_FILE` MUST NOT enable coverage on a plain non-coverage run.
    let plain_run = Command::new(bin)
        .env("COVERAGE_FILE", &cov_env_path)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "tests/test_a.py",
        ])
        .output()
        .expect("plain run");
    assert_eq!(plain_run.status.code(), Some(0), "{plain_run:?}");
    assert!(
        !cov_env_path.exists(),
        "COVERAGE_FILE must not trigger coverage when no --cov* flag is passed"
    );

    // 2. `--cov=pkg --cov-report= --cov-fail-under=0` honors `COVERAGE_FILE` and suppresses term output.
    let phase1 = Command::new(bin)
        .env("COVERAGE_FILE", &cov_env_path)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--cov=pkg",
            "--cov-report=",
            "--cov-fail-under=0",
            "tests/test_a.py",
        ])
        .output()
        .expect("phase1");
    assert_eq!(phase1.status.code(), Some(0), "{phase1:?}");
    assert!(
        cov_env_path.is_file(),
        "expected merged coverage data at COVERAGE_FILE"
    );
    let p1_out = String::from_utf8_lossy(&phase1.stdout);
    assert!(
        !p1_out.contains("Coverage Report"),
        "expected --cov-report= to suppress Coverage Report heading:\n{p1_out}"
    );

    // 3. Phase 2 with `--cov=pkg --cov-append --cov-report=term --cov-fail-under=95` combines into COVERAGE_FILE and passes.
    let phase2 = Command::new(bin)
        .env("COVERAGE_FILE", &cov_env_path)
        .env("TERMINAL_WIDTH", "140")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--cov=pkg",
            "--cov-append",
            "--cov-report=term",
            "--cov-fail-under=95",
            "tests/test_b.py",
        ])
        .output()
        .expect("phase2");
    assert_eq!(phase2.status.code(), Some(0), "{phase2:?}");
    let p2_out = String::from_utf8_lossy(&phase2.stdout);
    let (summary, rest) = p2_out
        .split_once("+- Coverage Report ")
        .expect("framed coverage");
    let (coverage, _) = rest
        .split_once("+- Diagnostics ")
        .expect("diagnostics after coverage");
    assert!(summary.contains("pyrn run · agent"), "{p2_out}");
    assert!(
        coverage
            .lines()
            .any(|line| line.starts_with("| TOTAL") && line.ends_with('|')),
        "{p2_out}"
    );
    assert!(
        coverage.contains("a.py") && coverage.contains("b.py"),
        "{p2_out}"
    );

    // 4. `--no-cov` overrides `--cov=pkg` and writes no coverage output.
    let nocov_path = cache.path().join("nocov.coverage");
    let nocov = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--cov=pkg",
            "--cov-out",
            nocov_path.to_str().unwrap(),
            "--no-cov",
            "tests/test_a.py",
        ])
        .output()
        .expect("nocov");
    assert_eq!(nocov.status.code(), Some(0), "{nocov:?}");
    assert!(!nocov_path.exists());
}

#[test]
fn cli_interspersed_flags_quiet_durations_warnings_override_ini_and_live_stdout() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping CLI ergonomics test: no Python with pytest found");
        return;
    };

    let repo = tempfile::tempdir().expect("tempdir");
    let cache = tempfile::tempdir().expect("cache");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_ergonomics.py"),
        concat!(
            "import warnings\n\n",
            "def test_live_print():\n",
            "    print('PYRN_LIVE_STDOUT_SENTINEL')\n",
            "    assert True\n\n",
            "def test_emits_warning():\n",
            "    warnings.warn('probe warning', UserWarning)\n",
            "    assert True\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Flags AFTER targets (`-v`, `-n 1`, `-k`) work natively!
    let after_targets = Command::new(bin)
        .args([
            "--plain",
            "run",
            "tests/test_ergonomics.py",
            "-k",
            "test_live_print",
            "-v",
            "--progress=off",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("flags after targets");
    assert_eq!(after_targets.status.code(), Some(0), "{after_targets:?}");
    let out_after = String::from_utf8_lossy(&after_targets.stdout);
    assert!(
        out_after.contains("tests/test_ergonomics.py::test_live_print PASSED"),
        "expected -v line when -v follows target:\n{out_after}"
    );
    assert!(
        out_after.contains("Diagnostics"),
        "default run should show Diagnostics panel:\n{out_after}"
    );

    // 2. `-q` suppresses Diagnostics panel; `-q --durations=1` re-enables Diagnostics cleanly.
    let quiet_run = Command::new(bin)
        .args([
            "--plain",
            "run",
            "tests/test_ergonomics.py",
            "-q",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("quiet run");
    assert_eq!(quiet_run.status.code(), Some(0), "{quiet_run:?}");
    let out_quiet = String::from_utf8_lossy(&quiet_run.stdout);
    assert!(
        !out_quiet.contains("Diagnostics"),
        "expected -q to suppress Diagnostics panel:\n{out_quiet}"
    );

    let quiet_dur = Command::new(bin)
        .args([
            "--plain",
            "run",
            "tests/test_ergonomics.py",
            "-q",
            "--durations=1",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("quiet durations");
    assert_eq!(quiet_dur.status.code(), Some(0), "{quiet_dur:?}");
    assert!(String::from_utf8_lossy(&quiet_dur.stdout).contains("Diagnostics"));

    // 3. `-s` streams live stdout from passing tests in human mode, while `--json` remains valid JSON.
    let live_s = Command::new(bin)
        .args([
            "--plain",
            "run",
            "tests/test_ergonomics.py::test_live_print",
            "-s",
            "-q",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("-s human run");
    assert_eq!(live_s.status.code(), Some(0), "{live_s:?}");
    let out_live = String::from_utf8_lossy(&live_s.stdout);
    assert!(
        out_live.contains("PYRN_LIVE_STDOUT_SENTINEL"),
        "expected -s to stream passing test stdout:\n{out_live}"
    );

    let live_json = Command::new(bin)
        .args([
            "run",
            "tests/test_ergonomics.py::test_live_print",
            "-s",
            "--json",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("-s json run");
    assert_eq!(live_json.status.code(), Some(0), "{live_json:?}");
    let parsed: serde_json::Value =
        serde_json::from_slice(&live_json.stdout).expect("-s --json must remain valid JSON");
    assert_eq!(parsed["ok"], serde_json::json!(true));

    // 4. `-W error` and `-o filterwarnings=error` both escalate warnings to test failures.
    let warn_w = Command::new(bin)
        .args([
            "--plain",
            "run",
            "tests/test_ergonomics.py::test_emits_warning",
            "-W",
            "error::UserWarning",
            "-q",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("-W error");
    assert_eq!(warn_w.status.code(), Some(1), "{warn_w:?}");

    let warn_o = Command::new(bin)
        .args([
            "--plain",
            "run",
            "tests/test_ergonomics.py::test_emits_warning",
            "-o",
            "filterwarnings=error::UserWarning",
            "-q",
            "-n",
            "1",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
        ])
        .output()
        .expect("-o filterwarnings");
    assert_eq!(warn_o.status.code(), Some(1), "{warn_o:?}");
}

#[test]
fn cli_pytest_warnings_group_in_terminal_and_keep_each_case_in_json() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let report = cache.path().join("report.json");
    fs::write(
        repo.path().join("test_api.py"),
        concat!(
            "import pytest, warnings\n",
            "@pytest.mark.parametrize('case', [1, 2])\n",
            "@pytest.mark.filterwarnings('ignore::UserWarning')\n",
            "def test_api(case):\n",
            "    warnings.warn('old API', DeprecationWarning)\n",
            "    warnings.warn('ignored message', UserWarning)\n",
        ),
    )
    .unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .current_dir(repo.path())
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_PLUGINS")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTHONWARNINGS")
            .args([
                "--plain",
                "run",
                "-w",
                "1",
                "--python",
                &python,
                "--cache-dir",
            ])
            .arg(cache.path())
            .arg("--json-out")
            .arg(&report)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };

    let terminal = run(&[]);
    for text in [
        "Pytest warnings (2)",
        "test_api.py:5 (2 times)",
        "DeprecationWarning: old API",
    ] {
        assert!(terminal.contains(text), "{terminal}");
    }
    assert!(!terminal.contains("ignored message"), "{terminal}");

    let json: serde_json::Value = serde_json::from_str(&run(&["--json"])).unwrap();
    let detailed: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(json["warnings"], detailed["warnings"]);
    let rows = json["warnings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{json}");
    for (row, case) in rows.iter().zip([1, 2]) {
        assert_eq!(row["when"], "runtest");
        assert_eq!(row["nodeid"], format!("test_api.py::test_api[{case}]"));
        assert_eq!(row["filename"], "test_api.py");
        assert_eq!(row["lineno"], 5);
        assert_eq!(row["category"], "DeprecationWarning");
        assert_eq!(row["message"], "old API");
        assert_eq!(row["count"], 1);
    }

    let hidden = run(&["--disable-warnings"]);
    assert!(hidden.contains("Pytest warnings (2)"), "{hidden}");
    assert!(!hidden.contains("old API"), "{hidden}");
    let detailed: serde_json::Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    assert_eq!(detailed["warnings_suppressed"], true);
    assert_eq!(detailed["warnings"], json["warnings"]);
    let filtered: serde_json::Value =
        serde_json::from_str(&run(&["--disable-warnings", "--json", "-W", "ignore"])).unwrap();
    let filtered_file: serde_json::Value =
        serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
    for value in [filtered, filtered_file] {
        assert!(value.get("warnings").is_none(), "{value}");
        assert!(value.get("warnings_suppressed").is_none(), "{value}");
    }
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\naddopts = --disable-warnings\n",
    )
    .unwrap();
    let configured = run(&[]);
    assert!(configured.contains("Pytest warnings (2)"), "{configured}");
    assert!(!configured.contains("old API"), "{configured}");
}

#[test]
fn cli_plan_suggests_symbol_tracing_for_shared_dynamic_asset_reads() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("README.md"), "notes").unwrap();
    fs::write(
        root.join("service.py"),
        "from pathlib import Path\ndef show(name):\n    return Path(name).read_text()\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/conftest.py"),
        "import pytest\nfrom service import show\n@pytest.fixture\ndef reader():\n    return show\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_read.py"),
        "def test_read(reader):\n    assert reader('README.md')\n",
    )
    .unwrap();
    let plan = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args(["--plain", "plan", "--repo"])
        .arg(root)
        .args(["--changed", "README.md"])
        .output()
        .unwrap();
    assert!(plan.status.success(), "{plan:?}");
    let out = String::from_utf8_lossy(&plan.stdout);
    let words = out
        .replace('|', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for text in [
        "service.py",
        "--trace-granularity symbol",
        "--trace-out",
        "--trace-in",
    ] {
        assert!(
            words.contains(text),
            "missing {text} in plan output:\n{out}"
        );
    }
}

#[test]
fn cli_plan_surfaces_dynamic_import_modules_and_honors_tia_exclude_and_exempt_flags() {
    let repo = tempfile::tempdir().expect("tempdir");
    let root = repo.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::create_dir_all(root.join("deploy")).unwrap();

    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(root.join("src/__init__.py"), "").unwrap();
    fs::write(
        root.join("src/math_utils.py"),
        "def add(a, b):\n    return a + b\n",
    )
    .unwrap();
    fs::write(
        root.join("src/plugins.py"),
        "import importlib\n\ndef load_plugin(name):\n    return importlib.import_module(name)\n",
    )
    .unwrap();
    fs::write(root.join("deploy/custom.cfg"), "mode = prod\n").unwrap();
    fs::write(
        root.join("tests/test_math.py"),
        "from src.math_utils import add\n\ndef test_add():\n    assert add(1, 2) == 3\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_plugins.py"),
        "from src.plugins import load_plugin\n\ndef test_plug():\n    assert callable(load_plugin)\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = root.to_str().unwrap();

    // 1. Human `pyrn plan` names the offending dynamic-import module, trigger reason, affected
    //    test count, actionable `--exempt-dynamic-import` hint, and per-file selection reasons!
    let plan_txt = Command::new(bin)
        .args([
            "--plain",
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "src/math_utils.py",
        ])
        .output()
        .expect("pyrn plan text");
    assert_eq!(plan_txt.status.code(), Some(0), "{plan_txt:?}");
    let out_txt = String::from_utf8_lossy(&plan_txt.stdout);
    let collapsed = out_txt
        .replace('|', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        collapsed.contains("Dynamic imports"),
        "expected Dynamic imports row in plan output:\n{out_txt}"
    );
    assert!(
        collapsed.contains("src/plugins.py") && collapsed.contains("import_module"),
        "expected offending module and trigger reason in plan output:\n{out_txt}"
    );
    assert!(
        collapsed.contains("--exempt-dynamic-import src/plugins.py"),
        "expected actionable exemption hint in plan output:\n{out_txt}"
    );
    assert!(
        collapsed.contains("dynamic_import_suspect:src/math_utils.py via src/plugins.py"),
        "expected per-file selection reason naming importer:\n{out_txt}"
    );

    // 2. `--exempt-dynamic-import src/plugins.py` removes speculative fan-out in `pyrn plan --json`.
    let plan_exempt = Command::new(bin)
        .args([
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "src/math_utils.py",
            "--exempt-dynamic-import",
            "src/plugins.py",
            "--json",
        ])
        .output()
        .expect("pyrn plan exempt json");
    assert_eq!(plan_exempt.status.code(), Some(0), "{plan_exempt:?}");
    let parsed_exempt: serde_json::Value =
        serde_json::from_slice(&plan_exempt.stdout).expect("parse exempt json");
    assert_eq!(
        parsed_exempt["selected_files"],
        serde_json::json!(["tests/test_math.py"])
    );
    assert!(
        parsed_exempt["impact"]
            .get("dynamic_import_sources")
            .is_none()
            || parsed_exempt["impact"]["dynamic_import_sources"] == serde_json::json!([]),
        "expected no dynamic_import_sources after exemption: {parsed_exempt}"
    );

    // 3. `--tia-exclude deploy/**` skips unmapped config changes without `FullVerified` fallback
    //    and renders the `Excluded` row in human mode and `excluded_changed_files` in JSON!
    let plan_excl = Command::new(bin)
        .args([
            "--plain",
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "deploy/custom.cfg",
            "--tia-exclude",
            "deploy/**",
        ])
        .output()
        .expect("pyrn plan tia-exclude");
    assert_eq!(plan_excl.status.code(), Some(0), "{plan_excl:?}");
    let out_excl = String::from_utf8_lossy(&plan_excl.stdout);
    assert!(
        out_excl.contains("Excluded") && out_excl.contains("deploy/custom.cfg"),
        "expected Excluded row naming deploy/custom.cfg:\n{out_excl}"
    );
    assert!(
        out_excl.contains("0/2 files"),
        "expected 0 selected files when only excluded path changed:\n{out_excl}"
    );

    // 4. `pyrn config init` + `pyrn config show` expose `tia_exclude` and `exempt_dynamic_imports`.
    let init_out = Command::new(bin)
        .args(["--plain", "config", "init", "--repo", repo_s])
        .output()
        .expect("pyrn config init");
    assert_eq!(init_out.status.code(), Some(0), "{init_out:?}");
    let cfg_toml = fs::read_to_string(root.join(".pyrn.toml")).expect("read .pyrn.toml");
    assert!(cfg_toml.contains("tia_exclude = []"), "{cfg_toml}");
    assert!(
        cfg_toml.contains("exempt_dynamic_imports = []"),
        "{cfg_toml}"
    );

    let show_out = Command::new(bin)
        .args(["--plain", "config", "show", "--repo", repo_s])
        .output()
        .expect("pyrn config show");
    assert_eq!(show_out.status.code(), Some(0), "{show_out:?}");
    let show_txt = String::from_utf8_lossy(&show_out.stdout);
    assert!(
        show_txt.contains("tia_exclude") && show_txt.contains("exempt_dynamic"),
        "expected tia_exclude & exempt_dynamic in config show:\n{show_txt}"
    );

    // 5. `pyrn run --tia` also honors `--exempt-dynamic-import` and `--tia-exclude` end-to-end!
    if let Some(python) = find_test_python() {
        let cache = tempfile::tempdir().expect("cache");
        let run_exempt = Command::new(bin)
            .args([
                "run",
                "--repo",
                repo_s,
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "-w",
                "1",
                "--tia",
                "--changed",
                "src/math_utils.py",
                "--exempt-dynamic-import",
                "src/plugins.py",
                "--json",
            ])
            .output()
            .expect("pyrn run --tia --exempt-dynamic-import");
        assert_eq!(run_exempt.status.code(), Some(0), "{run_exempt:?}");
        let parsed_run: serde_json::Value =
            serde_json::from_slice(&run_exempt.stdout).expect("parse run json");
        assert_eq!(parsed_run["ok"], serde_json::json!(true));
        assert_eq!(
            parsed_run["impact"]["impacted_test_files"],
            serde_json::json!(1)
        );
        assert_eq!(
            parsed_run["impact"]["impacted"][0]["test_file"],
            serde_json::json!("tests/test_math.py")
        );

        // `pyrn run --tia --tia-exclude` must also skip excluded changed paths even when a
        // zero-static test file (e.g. inherited unittest.TestCase with no local `def test_*`)
        // references the excluded path!
        fs::write(
            root.join("src/cfg_base.py"),
            "import unittest\nclass CfgBase(unittest.TestCase):\n    def test_cfg(self):\n        assert open('deploy/custom.cfg').read()\n",
        )
        .unwrap();
        fs::write(
            root.join("tests/test_zero_static_cfg.py"),
            "from src.cfg_base import CfgBase\nclass CfgSuite(CfgBase):\n    pass\n",
        )
        .unwrap();
        let run_excl = Command::new(bin)
            .args([
                "run",
                "--repo",
                repo_s,
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "-w",
                "1",
                "--tia",
                "--changed",
                "deploy/custom.cfg",
                "--tia-exclude",
                "deploy/**",
                "--json",
            ])
            .output()
            .expect("pyrn run --tia --tia-exclude");
        assert_eq!(run_excl.status.code(), Some(0), "{run_excl:?}");
        let parsed_excl: serde_json::Value =
            serde_json::from_slice(&run_excl.stdout).expect("parse excl run json");
        assert_eq!(parsed_excl["ok"], serde_json::json!(true));
        assert_eq!(
            parsed_excl["impact"]["excluded_changed_files"],
            serde_json::json!(["deploy/custom.cfg"])
        );
        assert_eq!(
            parsed_excl["impact"]["impacted_test_files"],
            serde_json::json!(0)
        );
        assert_eq!(
            parsed_excl["receipt"]["tests_selected"],
            serde_json::json!(0)
        );
        assert_eq!(parsed_excl["receipt"]["tests_total"], serde_json::json!(0));
    }
}

#[test]
fn cli_tia_disjoint_filter_empty_is_zero_impact_and_full_or_unfiltered_fails_closed() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache = tempfile::tempdir().expect("temp cache");
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    let base_pyproject = concat!(
        "[tool.pytest.ini_options]\n",
        "testpaths = [\"tests\"]\n",
        "pythonpath = [\".\"]\n",
        "markers = [\n",
        "    \"lane_b: tooling lane tests\",\n",
        "    \"nonexistent_lane: unused marker\",\n",
        "]\n",
    );
    fs::write(repo.path().join("pyproject.toml"), base_pyproject).unwrap();
    fs::write(repo.path().join("README.md"), "# docs\n").unwrap();
    fs::write(repo.path().join("src/__init__.py"), "").unwrap();
    fs::write(repo.path().join("src/shared.py"), "SHARED = 1\n").unwrap();
    fs::write(
        repo.path().join("src/lane_a.py"),
        "from src.shared import SHARED\ndef val_a():\n    return SHARED + 1\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("src/lane_b.py"),
        "from src.shared import SHARED\ndef val_b():\n    return SHARED + 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_lane_a.py"),
        "from src.lane_a import val_a\n\ndef test_lane_a_ok():\n    assert val_a() == 2\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_lane_b.py"),
        "import pytest\nfrom src.lane_b import val_b\n\n@pytest.mark.lane_b\ndef test_lane_b_ok():\n    assert val_b() == 3\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. Disjoint `--tia --changed src/lane_a.py -m lane_b --fail-on-empty` across
    //    `--json`, `--receipt-out`, `--ndjson`, human `--plain`, `--collect-only`,
    //    `--allow-empty`, `--backend=auto`, and `--backend=pyrn`.
    let receipt_path = cache.path().join("disjoint_receipt.json");
    for backend in ["auto", "pyrn"] {
        let out = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo_s,
                "--python",
                &python,
                "--cache-dir",
                cache_s,
                "-w",
                "1",
                "--backend",
                backend,
                "--tia",
                "--changed",
                "src/lane_a.py",
                "-m",
                "lane_b",
                "--fail-on-empty",
                "--receipt-out",
                receipt_path.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("disjoint -m TIA run");
        assert_eq!(
            out.status.code(),
            Some(0),
            "backend={backend} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: serde_json::Value =
            serde_json::from_slice(&out.stdout).expect("parse disjoint -m json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["exit_code"], 0);
        assert_eq!(parsed["empty_selection"], false);
        assert_eq!(parsed["impact"]["impacted_test_files"], 1);
        assert_eq!(parsed["impact"]["total_test_files"], 2);
        assert_eq!(parsed["receipt"]["verdict"], "pass");
        assert_eq!(parsed["receipt"]["tests_total"], 0);
        let summary = parsed["receipt"]["summary"]
            .as_str()
            .expect("receipt summary");
        assert!(
            summary.starts_with("pass ") && !summary.contains("no_tests_collected=true"),
            "backend={backend}: passing disjoint TIA zero-impact summary must omit no_tests_collected=true: {summary}"
        );
        let receipt_file: serde_json::Value =
            serde_json::from_slice(&fs::read(&receipt_path).unwrap()).expect("valid receipt file");
        assert_eq!(receipt_file["verdict"], "pass");
        assert_eq!(receipt_file["tests_total"], 0);
        assert!(
            receipt_file["summary"]
                .as_str()
                .is_some_and(|s| s.starts_with("pass ") && !s.contains("no_tests_collected=true")),
            "backend={backend}: receipt file summary must omit no_tests_collected=true: {receipt_file}"
        );
    }

    // `--allow-empty` must also keep `empty_selection: false` on disjoint TIA runs.
    let allow_empty = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "lane_b",
            "--allow-empty",
            "--json",
        ])
        .output()
        .expect("disjoint -m TIA --allow-empty");
    assert_eq!(allow_empty.status.code(), Some(0), "{allow_empty:?}");
    let allow_json: serde_json::Value = serde_json::from_slice(&allow_empty.stdout).unwrap();
    assert_eq!(allow_json["ok"], true);
    assert_eq!(allow_json["empty_selection"], false);

    // Human output must report PASSED + clear TIA zero-impact filter message, not NO TESTS COLLECTED.
    let human = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "lane_b",
            "--fail-on-empty",
        ])
        .output()
        .expect("disjoint -m TIA human output");
    assert_eq!(human.status.code(), Some(0), "{human:?}");
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(
        human_stdout.contains("PASSED")
            && human_stdout
                .contains("0 impacted tests matching filter (1 deselected; nothing to run)"),
        "expected green TIA zero-impact filter summary, got:\n{human_stdout}"
    );
    assert!(
        !human_stdout.contains("NO TESTS COLLECTED")
            && !human_stdout.contains("no tests collected"),
        "must not emit empty-selection warning on disjoint TIA lane:\n{human_stdout}"
    );

    // `--ndjson` must emit `run_finished` with `verdict: "pass"` and `exit_code: 0`.
    let ndjson = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "lane_b",
            "--fail-on-empty",
            "--ndjson",
        ])
        .output()
        .expect("disjoint -m TIA ndjson");
    assert_eq!(ndjson.status.code(), Some(0), "{ndjson:?}");
    let ndjson_events: Vec<serde_json::Value> = String::from_utf8_lossy(&ndjson.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid ndjson line"))
        .collect();
    let finished = ndjson_events
        .iter()
        .find(|e| e["type"] == "run_finished")
        .expect("run_finished event present");
    assert_eq!(finished["verdict"], "pass");
    assert_eq!(finished["exit_code"], 0);

    // `--collect-only` must also exit 0 with `empty_selection: false` and clear TIA notice.
    let co_human = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "lane_b",
            "--collect-only",
            "--fail-on-empty",
        ])
        .output()
        .expect("disjoint -m TIA --collect-only");
    assert_eq!(co_human.status.code(), Some(0), "{co_human:?}");
    let co_stdout = String::from_utf8_lossy(&co_human.stdout);
    assert!(
        co_stdout.contains("0 impacted tests matching filter (1 deselected; nothing to run)")
            && !co_stdout.contains("no tests collected"),
        "expected clean collect-only TIA zero-impact notice:\n{co_stdout}"
    );

    // 2. Disjoint `-k lane_b` filter -> exits 0, `ok: true`, `empty_selection: false`.
    let k_out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-k",
            "lane_b",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("disjoint -k TIA run");
    assert_eq!(k_out.status.code(), Some(0), "{k_out:?}");
    let k_json: serde_json::Value = serde_json::from_slice(&k_out.stdout).unwrap();
    assert_eq!(k_json["ok"], true);
    assert_eq!(k_json["empty_selection"], false);

    // 3. Disjoint filter via `PYTEST_ADDOPTS="-m lane_b"` and `pyproject.toml` `addopts = ["-m", "lane_b"]`.
    let env_addopts = Command::new(bin)
        .env("PYTEST_ADDOPTS", "-m lane_b")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("disjoint PYTEST_ADDOPTS TIA run");
    assert_eq!(env_addopts.status.code(), Some(0), "{env_addopts:?}");
    let env_json: serde_json::Value = serde_json::from_slice(&env_addopts.stdout).unwrap();
    assert_eq!(env_json["ok"], true);
    assert_eq!(env_json["empty_selection"], false);

    fs::write(
        repo.path().join("pyproject.toml"),
        format!("{base_pyproject}addopts = [\"-m\", \"lane_b\"]\n"),
    )
    .unwrap();
    let cfg_addopts = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("disjoint addopts TIA run");
    assert_eq!(cfg_addopts.status.code(), Some(0), "{cfg_addopts:?}");
    let cfg_json: serde_json::Value = serde_json::from_slice(&cfg_addopts.stdout).unwrap();
    assert_eq!(cfg_json["ok"], true);
    assert_eq!(cfg_json["empty_selection"], false);
    fs::write(repo.path().join("pyproject.toml"), base_pyproject).unwrap();

    // 4. `--tia --cache` warm empty-collection cache hit stays exit 0 with `empty_selection: false`.
    for pass in 1..=2 {
        let cached_run = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo_s,
                "--python",
                &python,
                "--cache-dir",
                cache_s,
                "-w",
                "1",
                "--tia",
                "--cache",
                "--changed",
                "src/lane_a.py",
                "-m",
                "lane_b",
                "--fail-on-empty",
                "--json",
            ])
            .output()
            .expect("disjoint --tia --cache run");
        assert_eq!(
            cached_run.status.code(),
            Some(0),
            "pass={pass} stdout={} stderr={}",
            String::from_utf8_lossy(&cached_run.stdout),
            String::from_utf8_lossy(&cached_run.stderr)
        );
        let parsed: serde_json::Value = serde_json::from_slice(&cached_run.stdout).unwrap();
        assert_eq!(parsed["ok"], true, "pass={pass}");
        assert_eq!(parsed["empty_selection"], false, "pass={pass}");
    }

    // 5. `--tia --changed README.md` (0 impacted files) stays exit 0.
    let zero_files = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "README.md",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("0-file TIA run");
    assert_eq!(zero_files.status.code(), Some(0), "{zero_files:?}");
    let zero_json: serde_json::Value = serde_json::from_slice(&zero_files.stdout).unwrap();
    assert_eq!(zero_json["ok"], true);
    assert_eq!(zero_json["empty_selection"], false);

    // 6. `--tia --changed src/lane_a.py -m nonexistent_lane --tier full --fail-on-empty` -> exits 5!
    let full_tier = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "nonexistent_lane",
            "--tier",
            "full",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("full-tier TIA empty run");
    assert_eq!(full_tier.status.code(), Some(5), "{full_tier:?}");
    let full_json: serde_json::Value = serde_json::from_slice(&full_tier.stdout).unwrap();
    assert_eq!(full_json["ok"], false);
    assert_eq!(full_json["exit_code"], 5);
    assert_eq!(full_json["empty_selection"], true);

    // 7. Non-TIA `-m nonexistent_lane --fail-on-empty` -> stays exit 5!
    let non_tia = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "-m",
            "nonexistent_lane",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("non-TIA empty run");
    assert_eq!(non_tia.status.code(), Some(5), "{non_tia:?}");
    let non_tia_json: serde_json::Value = serde_json::from_slice(&non_tia.stdout).unwrap();
    assert_eq!(non_tia_json["ok"], false);
    assert_eq!(non_tia_json["empty_selection"], true);

    // 8. `--tia` where ALL test files are impacted (`src/shared.py` -> 2/2 files)
    //    and `-m nonexistent_lane --fail-on-empty` -> stays exit 5!
    let all_impacted = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/shared.py",
            "-m",
            "nonexistent_lane",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("all-files-impacted TIA empty run");
    assert_eq!(all_impacted.status.code(), Some(5), "{all_impacted:?}");
    let all_json: serde_json::Value = serde_json::from_slice(&all_impacted.stdout).unwrap();
    assert_eq!(all_json["ok"], false);
    assert_eq!(all_json["exit_code"], 5);
    assert_eq!(all_json["empty_selection"], true);
    assert_eq!(all_json["impact"]["impacted_test_files"], 2);
    assert_eq!(all_json["impact"]["total_test_files"], 2);

    // 9. Collection / usage error (`-m "((invalid"`) under disjoint TIA -> stays exit 4!
    let usage_err = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "((invalid",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("invalid marker expression under TIA");
    assert_eq!(usage_err.status.code(), Some(4), "{usage_err:?}");

    // 10. TIA full-fallback PR (`--base main` editing an unmapped tracked file) with empty `-m`
    //     must escalate to `full_verified` and fail closed with exit 5!
    let git_ok = |dir: &Path, args: &[&str]| {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .expect("run git");
        assert!(status.success(), "git {args:?} failed in {}", dir.display());
    };
    fs::write(repo.path().join("unmapped_runtime.cfg"), "mode=v1\n").unwrap();
    git_ok(repo.path(), &["init", "-q", "-b", "main"]);
    git_ok(repo.path(), &["config", "user.email", "ci@example.com"]);
    git_ok(repo.path(), &["config", "user.name", "CI"]);
    git_ok(repo.path(), &["add", "."]);
    git_ok(repo.path(), &["commit", "-qm", "base"]);
    fs::write(repo.path().join("unmapped_runtime.cfg"), "mode=v2\n").unwrap();
    let fallback_empty = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--base",
            "main",
            "-m",
            "nonexistent_lane",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("TIA full-fallback empty run");
    assert_eq!(fallback_empty.status.code(), Some(5), "{fallback_empty:?}");
    let fallback_json: serde_json::Value = serde_json::from_slice(&fallback_empty.stdout).unwrap();
    assert_eq!(fallback_json["ok"], false);
    assert_eq!(fallback_json["empty_selection"], true);
    assert_eq!(fallback_json["impact"]["effective_tier"], "full_verified");
    assert!(
        fallback_json["receipt"]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("no_tests_collected=true")),
        "failing empty fallback receipt must keep no_tests_collected=true: {fallback_json}"
    );
    fs::write(repo.path().join("unmapped_runtime.cfg"), "mode=v1\n").unwrap();

    // 11. Impacted file with module-level skip (0 collected, 0 deselected):
    //     - WITHOUT `-m`/`-k` -> stays fail-closed (exit 5)!
    //     - WITH `-m lane_b` -> treated as zero-impact filtered TIA lane (exit 0)!
    fs::write(
        repo.path().join("tests/test_lane_a.py"),
        concat!(
            "import pytest\n",
            "from src.lane_a import val_a\n",
            "pytest.skip('optional runtime', allow_module_level=True)\n",
            "def test_lane_a_ok():\n",
            "    assert val_a() == 2\n",
        ),
    )
    .unwrap();
    let unfiltered_skip = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("unfiltered module-skipped impacted file");
    assert_eq!(
        unfiltered_skip.status.code(),
        Some(5),
        "unfiltered empty impacted file must fail closed: {unfiltered_skip:?}"
    );
    let filtered_skip = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "src/lane_a.py",
            "-m",
            "lane_b",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("filtered module-skipped impacted file");
    assert_eq!(
        filtered_skip.status.code(),
        Some(0),
        "filtered TIA lane with module-skipped impacted file must exit 0: {filtered_skip:?}"
    );

    // 12. 0-test repository `--tia -m lane_b --fail-on-empty` -> stays exit 5!
    let empty_repo = tempfile::tempdir().expect("empty repo");
    fs::create_dir_all(empty_repo.path().join("tests")).unwrap();
    fs::write(
        empty_repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(empty_repo.path().join("app.py"), "X = 1\n").unwrap();
    let empty_repo_run = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            empty_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-w",
            "1",
            "--tia",
            "--changed",
            "app.py",
            "-m",
            "lane_b",
            "--fail-on-empty",
            "--json",
        ])
        .output()
        .expect("0-test repo TIA -m run");
    assert_eq!(empty_repo_run.status.code(), Some(5), "{empty_repo_run:?}");
    let empty_repo_json: serde_json::Value =
        serde_json::from_slice(&empty_repo_run.stdout).unwrap();
    assert_eq!(empty_repo_json["ok"], false);
    assert_eq!(empty_repo_json["empty_selection"], true);
}
