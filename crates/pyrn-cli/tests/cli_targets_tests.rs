use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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
            .is_some_and(|s| s.contains("Branch")),
        "expected branch table in {parsed}"
    );

    // 3. Passing threshold exits 0 and writes JSON with branch_coverage=true.
    let pass_out = Command::new(bin)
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
    let modes: &[(&str, &[&str])] = &[
        ("default-piped", &["run"]),
        ("plain", &["--plain", "run"]),
        ("json", &["run", "--json"]),
        ("ndjson", &["run", "--ndjson"]),
    ];
    for (label, prefix) in modes {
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
            .output()
            .unwrap_or_else(|e| panic!("failed mode {label}: {e}"));
        assert_eq!(out.status.code(), Some(0), "{label}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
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
    assert!(
        p2_out.contains("a.py") && p2_out.contains("b.py"),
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
fn cli_empty_collection_cache_invalidates_on_pythonpath_and_env_vars_and_preserves_fail_on_empty() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache = tempfile::tempdir().expect("temp cache");
    let ext_pp = tempfile::tempdir().expect("external pythonpath");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();

    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
    )
    .unwrap();
    fs::write(
        ext_pp.path().join("ext_helper.py"),
        "def mark(fn):\n    return fn\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_selected.py"),
        "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_ext_and_env.py"),
        concat!(
            "import os, pytest\n",
            "import ext_helper\n\n",
            "if os.environ.get('ENABLE_SECRET_MARK') == '1':\n",
            "    pytestmark = pytest.mark.selected\n\n",
            "@ext_helper.mark\n",
            "def test_guarded():\n",
            "    assert False, 'guarded failure'\n",
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();
    let pp_s = ext_pp.path().to_str().unwrap();

    let base_args = [
        "--plain",
        "run",
        "--repo",
        repo_s,
        "--python",
        &python,
        "--cache-dir",
        cache_s,
        "--cache",
        "--tier",
        "full",
        "-m",
        "selected",
        "-w",
        "2",
        "--metrics-kv",
    ];

    // Run 1: cold seed.
    let out1 = Command::new(bin)
        .args(base_args)
        .env("PYTHONPATH", pp_s)
        .env_remove("ENABLE_SECRET_MARK")
        .output()
        .expect("cli run 1");
    assert_eq!(out1.status.code(), Some(0), "{out1:?}");

    // Run 2: warm hit -> 0 workers!
    let out2 = Command::new(bin)
        .args(base_args)
        .env("PYTHONPATH", pp_s)
        .env_remove("ENABLE_SECRET_MARK")
        .output()
        .expect("cli run 2");
    assert_eq!(out2.status.code(), Some(0), "{out2:?}");
    let out2_stdout = String::from_utf8_lossy(&out2.stdout);
    assert!(
        out2_stdout.contains("workers_selected=0"),
        "expected 0-worker warm hit on Run 2, got:\n{out2_stdout}"
    );

    // Run 3: setting ENABLE_SECRET_MARK=1 invalidates `file_key` and executes failing test!
    let out3 = Command::new(bin)
        .args(base_args)
        .env("PYTHONPATH", pp_s)
        .env("ENABLE_SECRET_MARK", "1")
        .output()
        .expect("cli run 3 env invalidation");
    assert_eq!(
        out3.status.code(),
        Some(1),
        "changing read env var must invalidate empty-collection cache and fail: {out3:?}"
    );

    // Run 4: mutating external `PYTHONPATH` module invalidates `collection_env_fp` and fails!
    fs::write(
        ext_pp.path().join("ext_helper.py"),
        "import pytest\ndef mark(fn):\n    return pytest.mark.selected(fn)\n",
    )
    .unwrap();
    let out4 = Command::new(bin)
        .args(base_args)
        .env("PYTHONPATH", pp_s)
        .env_remove("ENABLE_SECRET_MARK")
        .output()
        .expect("cli run 4 pythonpath invalidation");
    assert_eq!(
        out4.status.code(),
        Some(1),
        "mutating external PYTHONPATH module must invalidate empty-collection cache and fail: {out4:?}"
    );

    // Restore ext_helper.py and verify `--fail-on-empty` exits 5 on cached zero-match probe!
    fs::write(
        ext_pp.path().join("ext_helper.py"),
        "def mark(fn):\n    return fn\n",
    )
    .unwrap();
    let empty_args = [
        "--plain",
        "run",
        "--repo",
        repo_s,
        "--python",
        &python,
        "--cache-dir",
        cache_s,
        "--cache",
        "-m",
        "no_such_marker",
        "--fail-on-empty",
        "-w",
        "2",
    ];
    let e1 = Command::new(bin)
        .args(empty_args)
        .env("PYTHONPATH", pp_s)
        .output()
        .expect("empty run 1");
    assert_eq!(e1.status.code(), Some(5), "{e1:?}");
    let e2 = Command::new(bin)
        .args(empty_args)
        .env("PYTHONPATH", pp_s)
        .output()
        .expect("empty run 2");
    assert_eq!(
        e2.status.code(),
        Some(5),
        "cached zero-match run with --fail-on-empty must preserve exit code 5: {e2:?}"
    );
}

#[test]
fn cli_empty_collection_cache_captures_bootstrap_and_shared_import_dynamic_env_deps() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");

    // Case 1: conftest.py reads a dynamically constructed env var during bootstrap
    // (`_prepareconfig` / `_getconftestmodules`) and uses it in `pytest_collection_modifyitems`.
    {
        let repo = tempfile::tempdir().expect("temp repo bootstrap");
        let cache = tempfile::tempdir().expect("temp cache bootstrap");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(tests_dir.join("__init__.py"), "").unwrap();
        fs::write(
            tests_dir.join("lazy_mod.py"),
            concat!(
                "class _LazyProxy:\n",
                "    @property\n",
                "    def __class__(self):\n",
                "        raise RuntimeError('must not evaluate __class__ during import or call hook')\n\n",
                "    def configure(self):\n",
                "        return None\n\n",
                "lazy_obj = _LazyProxy()\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import os, pytest\n",
                "from tests.lazy_mod import lazy_obj\n",
                "lazy_obj.configure()\n",
                "_BOOT_KEY = 'BOOT_' + 'TOGGLE'\n",
                "_BOOT_ENABLED = os.environ.get(_BOOT_KEY) == '1'\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if _BOOT_ENABLED:\n",
                "        for item in items:\n",
                "            item.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_target.py"),
            "def test_boot_guarded():\n    assert False, 'bootstrap toggle enabled'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .env_remove("BOOT_TOGGLE")
            .output()
            .expect("bootstrap run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env("BOOT_TOGGLE", "1")
            .output()
            .expect("bootstrap run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "bootstrap dynamic env var in conftest must prevent stale empty-collection skip: {r2:?}"
        );
    }

    // Case 2: shared helper imported by an earlier file in the same batch/worker reads a
    // dynamically constructed env var; the second importer hits `sys.modules` and MUST still
    // inherit that uncovered env dependency so it is never cached as empty.
    {
        let repo = tempfile::tempdir().expect("temp repo shared");
        let cache = tempfile::tempdir().expect("temp cache shared");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(tests_dir.join("__init__.py"), "").unwrap();
        fs::write(
            tests_dir.join("shared_helper.py"),
            concat!(
                "import os\n",
                "_KEY = 'SHARED_' + 'TOGGLE'\n",
                "ENABLE = os.environ.get(_KEY) == '1'\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_00_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_01_first_importer.py"),
            "import tests.shared_helper\n\ndef test_first():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_02_second_importer.py"),
            concat!(
                "import pytest\n",
                "from tests.shared_helper import ENABLE\n\n",
                "if ENABLE:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_second_boom():\n",
                "    assert False, 'shared helper toggle enabled'\n",
            ),
        )
        .unwrap();
        // Add extra tiny files so `-w 1` triggers `batch_small_units` (> 6 units) and batches
        // `test_01_first_importer.py` and `test_02_second_importer.py` together.
        for idx in 3..=8 {
            fs::write(
                tests_dir.join(format!("test_{idx:02}_filler.py")),
                "def test_filler():\n    assert True\n",
            )
            .unwrap();
        }

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .env_remove("SHARED_TOGGLE")
            .output()
            .expect("shared run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env("SHARED_TOGGLE", "1")
            .output()
            .expect("shared run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "shared helper dynamic env dep must propagate across sys.modules hit to second file: {r2:?}"
        );
    }

    // Case 3: directory listing (`os.listdir` / `Path.glob`) during collection must taint
    // empty-collection caching so adding a file to an initially empty directory runs failing tests.
    {
        let repo = tempfile::tempdir().expect("temp repo listdir");
        let cache = tempfile::tempdir().expect("temp cache listdir");
        let tests_dir = repo.path().join("tests");
        let data_dir = repo.path().join("data");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_dir_listed.py"),
            concat!(
                "import os, pytest\n",
                "if os.listdir('data'):\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_dir_boom():\n",
                "    assert False, 'data directory became non-empty'\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("listdir run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        fs::write(data_dir.join("item.txt"), "hello").unwrap();
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("listdir run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "collection-time os.listdir must prevent stale empty-collection skip: {r2:?}"
        );
    }

    // Case 4: user-originated read of an external file outside the repo (via `Path.read_text()`)
    // during collection must taint empty-collection caching so changing that external file runs
    // newly eligible failing tests.
    {
        let repo = tempfile::tempdir().expect("temp repo ext file");
        let cache = tempfile::tempdir().expect("temp cache ext file");
        let ext_dir = tempfile::tempdir().expect("temp ext dir");
        let ext_flag = ext_dir.path().join("flag.txt");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(&ext_flag, "off").unwrap();
        let ext_flag_escaped = ext_flag.to_string_lossy().replace('\\', "/");

        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_ext_flag.py"),
            format!(
                "from pathlib import Path\nimport pytest\n\n\
                 if Path('{ext_flag_escaped}').read_text().strip() == 'on':\n\
                 \x20   pytestmark = pytest.mark.selected\n\n\
                 def test_ext_boom():\n\
                 \x20   assert False, 'external flag enabled'\n"
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin).args(args).output().expect("ext run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        fs::write(&ext_flag, "on").unwrap();
        let r2 = Command::new(bin).args(args).output().expect("ext run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "collection-time external file read must prevent stale empty-collection skip: {r2:?}"
        );
    }

    // Case 5: filesystem existence checks (`Path('flag.txt').exists()` / `os.path.exists()`) on
    // absent files during collection must taint empty-collection caching so creating the flag runs
    // the newly eligible failing test.
    {
        let repo = tempfile::tempdir().expect("temp repo exists");
        let cache = tempfile::tempdir().expect("temp cache exists");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_exists_flag.py"),
            concat!(
                "from pathlib import Path\n",
                "import os, pytest\n\n",
                "if Path('flag.txt').exists() or os.path.exists('flag2.txt'):\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_exists_boom():\n",
                "    assert False, 'flag file created'\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin).args(args).output().expect("exists run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        fs::write(repo.path().join("flag.txt"), "1").unwrap();
        let r2 = Command::new(bin).args(args).output().expect("exists run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "Path.exists() on absent file must prevent stale empty-collection skip: {r2:?}"
        );
    }

    // Case 6: plugin-registering test module (`pytest_plugins = [...]`) whose own tests are
    // deselected must be retained in collection when another test file runs and depends on the
    // plugin's fixtures.
    {
        let repo = tempfile::tempdir().expect("temp repo plugin retain");
        let cache = tempfile::tempdir().expect("temp cache plugin retain");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(tests_dir.join("__init__.py"), "").unwrap();
        fs::write(
            tests_dir.join("fixture_plugin.py"),
            "import pytest\n\n@pytest.fixture\ndef provided_value():\n    return 42\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_plugin_owner.py"),
            "pytest_plugins = ['tests.fixture_plugin']\n\ndef test_deselected():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b_consumer.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_uses_plugin_fixture(provided_value):\n    assert provided_value == 42\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("plugin retain run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Edit only `test_b_consumer.py` so `test_b_consumer.py` misses test_cache and runs in
        // a fresh worker while `test_a_plugin_owner.py` is unchanged: `test_a_plugin_owner.py`
        // MUST NOT be skipped by `collection_empty_cache` so `provided_value` stays registered!
        fs::write(
            tests_dir.join("test_b_consumer.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_uses_plugin_fixture(provided_value):\n    assert provided_value + 1 == 43\n",
        )
        .unwrap();
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("plugin retain run 2");
        assert_eq!(
            r2.status.code(),
            Some(0),
            "plugin-registering test file must be retained so dependent fixtures remain available: {r2:?}"
        );
    }

    // Case 7: iterating `os.environ` (`for k in os.environ`) during collection must taint
    // empty-collection caching even without direct `__getitem__`.
    {
        let repo = tempfile::tempdir().expect("temp repo env iter");
        let cache = tempfile::tempdir().expect("temp cache env iter");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_env_iter.py"),
            concat!(
                "import os, pytest\n",
                "if any(k == 'ITER_TOGGLE' for k in os.environ):\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_iter_boom():\n",
                "    assert False, 'iter toggle set'\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .env_remove("ITER_TOGGLE")
            .output()
            .expect("iter run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env("ITER_TOGGLE", "1")
            .output()
            .expect("iter run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "iterating os.environ during collection must prevent stale empty-collection skip: {r2:?}"
        );
    }
}

#[test]
fn cli_empty_collection_cache_rejects_clock_failed_imports_and_nondeterminism() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");

    // Case 1: clock-dependent (`time.time()` and `datetime.now()`) and random-dependent
    // (`random.random()`) collection must NEVER be seeded into `collection_empty_cache`, so a
    // repeat run still invokes a worker even when the sibling selected test hits `test_cache`.
    for (label, file_body) in [
        (
            "time.time",
            concat!(
                "import time, pytest\n",
                "if time.time() >= 9_999_999_999:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_clock():\n",
                "    assert False\n",
            ),
        ),
        (
            "datetime.now",
            concat!(
                "from datetime import datetime, timezone\n",
                "import pytest\n",
                "if datetime.now(timezone.utc).year >= 9999:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_dt_clock():\n",
                "    assert False\n",
            ),
        ),
        (
            "random.random",
            concat!(
                "import random, pytest\n",
                "if random.random() > 2.0:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_rng():\n",
                "    assert False\n",
            ),
        ),
        (
            "len(os.environ)",
            concat!(
                "import os, pytest\n",
                "if len(os.environ) > 999999:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_env_len():\n",
                "    assert False\n",
            ),
        ),
        (
            "Path.resolve",
            concat!(
                "from pathlib import Path\n",
                "import pytest\n",
                "try:\n",
                "    Path('absent_resolve_flag.txt').resolve(strict=True)\n",
                "    pytestmark = pytest.mark.selected\n",
                "except FileNotFoundError:\n",
                "    pass\n\n",
                "def test_resolve_absent():\n",
                "    assert False\n",
            ),
        ),
    ] {
        let repo = tempfile::tempdir().expect("temp repo nondet");
        let cache = tempfile::tempdir().expect("temp cache nondet");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(tests_dir.join("test_nondet.py"), file_body).unwrap();

        let args = [
            "run",
            "--json",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin).args(args).output().expect("nondet run 1");
        assert_eq!(r1.status.code(), Some(0), "{label} run 1 failed: {r1:?}");

        let r2 = Command::new(bin).args(args).output().expect("nondet run 2");
        assert_eq!(r2.status.code(), Some(0), "{label} run 2 failed: {r2:?}");
        let json2: serde_json::Value =
            serde_json::from_slice(&r2.stdout).expect("valid json run 2");
        let summary = json2["receipt"]["summary"].as_str().unwrap_or("");
        assert!(
            !summary.contains("all_cached") && !summary.contains("mode=cold+cas"),
            "{label} collection must never be cached as empty: {json2}"
        );
        assert!(
            json2["resource_budget"]["selected_workers"]
                .as_u64()
                .unwrap_or(0)
                >= 1,
            "{label} repeat run must still re-collect in a worker: {json2}"
        );
    }

    // Case 2: failed dynamic import (`ModuleNotFoundError` via `importlib.import_module`) and
    // `importlib.util.find_spec` must taint empty-collection caching so adding the optional repo
    // module later runs the newly selected failing test.
    for (label, body) in [
        (
            "importlib.import_module",
            concat!(
                "import importlib, pytest\n",
                "try:\n",
                "    importlib.import_module('optional_gate')\n",
                "    pytestmark = pytest.mark.selected\n",
                "except ModuleNotFoundError:\n",
                "    pass\n\n",
                "def test_optional_boom():\n",
                "    assert False, 'optional_gate appeared'\n",
            ),
        ),
        (
            "importlib.util.find_spec",
            concat!(
                "import importlib.util, pytest\n",
                "if importlib.util.find_spec('optional_gate') is not None:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_spec_boom():\n",
                "    assert False, 'optional_gate spec appeared'\n",
            ),
        ),
    ] {
        let repo = tempfile::tempdir().expect("temp repo optmod");
        let cache = tempfile::tempdir().expect("temp cache optmod");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(tests_dir.join("test_optional.py"), body).unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin).args(args).output().expect("optmod run 1");
        assert_eq!(r1.status.code(), Some(0), "{label} run 1 failed: {r1:?}");

        fs::write(repo.path().join("optional_gate.py"), "ENABLED = True\n").unwrap();
        let r2 = Command::new(bin).args(args).output().expect("optmod run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "{label} must reject empty caching so newly created optional_gate.py runs failing test: {r2:?}"
        );
    }

    // Case 3: bootstrap `conftest.py -> helper.py -> dynamic_cfg.py` dynamic import must be
    // captured in `bootstrap_cap` and rejected if uncovered by static closure.
    {
        let repo = tempfile::tempdir().expect("temp repo boot helper");
        let cache = tempfile::tempdir().expect("temp cache boot helper");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(repo.path().join("dynamic_cfg.py"), "ENABLE_ALL = False\n").unwrap();
        fs::write(
            repo.path().join("boot_helper.py"),
            concat!(
                "import importlib\n",
                "def load_flag():\n",
                "    mod = importlib.import_module('dynamic_' + 'cfg')\n",
                "    return bool(mod.ENABLE_ALL)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n",
                "from boot_helper import load_flag\n",
                "FLAG = load_flag()\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if FLAG:\n",
                "        for it in items:\n",
                "            it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_hidden.py"),
            "def test_hidden_boom():\n    assert False, 'boot helper flag flipped'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("boot helper run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        fs::write(repo.path().join("dynamic_cfg.py"), "ENABLE_ALL = True\n").unwrap();
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("boot helper run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "conftest -> helper dynamic import must invalidate/reject empty-collection cache: {r2:?}"
        );
    }

    // Case 4: explicit `-c external.ini` passed via extra pytest args must hash the external
    // config bytes so editing `external.ini` invalidates `collection_empty_cache` and runs the
    // newly matched failing test.
    {
        let repo = tempfile::tempdir().expect("temp repo ext ini");
        let cache = tempfile::tempdir().expect("temp cache ext ini");
        let ext_dir = tempfile::tempdir().expect("temp ext ini dir");
        let ext_ini = ext_dir.path().join("custom.ini");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            &ext_ini,
            "[pytest]\nmarkers =\n    selected: selected\npython_functions = test_ok\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_other.py"),
            "import pytest\n\n@pytest.mark.selected\ndef check_other():\n    assert False, 'enabled by custom.ini'\n",
        )
        .unwrap();

        let ext_ini_str = ext_ini.to_string_lossy().into_owned();
        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--",
            "-c",
            &ext_ini_str,
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("ext ini run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        fs::write(
            &ext_ini,
            "[pytest]\nmarkers =\n    selected: selected\npython_functions = test_* check_*\n",
        )
        .unwrap();
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("ext ini run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "editing external -c config must invalidate empty-collection cache and fail: {r2:?}"
        );
    }

    // Case 5: leaked `os.environ` mutation from an earlier test in the same worker must taint
    // subsequent collection reads of that mutated env var so Run 2 cannot reuse a stale empty hit.
    {
        let repo = tempfile::tempdir().expect("temp repo env leak");
        let cache = tempfile::tempdir().expect("temp cache env leak");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_leaker.py"),
            concat!(
                "import os, pytest\n",
                "os.environ['PYRN_LEAKED_COLLECT_VAR'] = '1'\n\n",
                "@pytest.mark.selected\n",
                "def test_leaks_env():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_reader.py"),
            concat!(
                "import os, pytest\n",
                "if os.environ.get('PYRN_LEAKED_COLLECT_VAR') != '1':\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_reader_boom():\n",
                "    assert False, 'leaked var was not set in clean run'\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .env_remove("PYRN_LEAKED_COLLECT_VAR")
            .output()
            .expect("env leak run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env_remove("PYRN_LEAKED_COLLECT_VAR")
            .output()
            .expect("env leak run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "mutated os.environ observed during collection must prevent caching empty under parent env: {r2:?}"
        );
    }
}

#[test]
fn cli_empty_collection_cache_round5_soundness_and_security_guards() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");

    // Case 1: `PYTHONHASHSEED` stabilization for cacheable workers + fail-closed when set to `random`.
    {
        let repo = tempfile::tempdir().expect("temp repo hashseed");
        let cache = tempfile::tempdir().expect("temp cache hashseed");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            concat!(
                "import os, pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_hashseed_present():\n",
                "    assert os.environ.get('PYTHONHASHSEED') == '0'\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_hash_dep.py"),
            concat!(
                "import pytest\n",
                "if hash('flag') == 1234567890123456789:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_never_with_seed_0():\n",
                "    assert True\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];

        // Unset PYTHONHASHSEED -> cacheable worker runs with deterministic `PYTHONHASHSEED=0` and
        // Repeat run hits empty-collection cache (workers_selected=0).
        let r1 = Command::new(bin)
            .args(args)
            .env_remove("PYTHONHASHSEED")
            .output()
            .expect("hashseed unset run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env_remove("PYTHONHASHSEED")
            .output()
            .expect("hashseed unset run 2");
        assert_eq!(r2.status.code(), Some(0), "{r2:?}");
        let j2: serde_json::Value =
            serde_json::from_slice(&r2.stdout).expect("parse hashseed r2 json");
        assert!(
            j2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "deterministic PYTHONHASHSEED=0 should allow warm empty-cache hit: {j2}"
        );

        // Explicit `PYTHONHASHSEED=random` -> fails closed (never seeds/reuses empty-collection cache).
        let repo_rand = tempfile::tempdir().expect("temp repo hashseed random");
        let cache_rand = tempfile::tempdir().expect("temp cache hashseed random");
        let tests_rand = repo_rand.path().join("tests");
        fs::create_dir_all(&tests_rand).unwrap();
        fs::write(
            repo_rand.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_rand.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_rand.join("test_empty.py"),
            "def test_deselected():\n    assert True\n",
        )
        .unwrap();
        let rand_args = [
            "--plain",
            "run",
            "--repo",
            repo_rand.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_rand.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let rr1 = Command::new(bin)
            .args(rand_args)
            .env("PYTHONHASHSEED", "random")
            .output()
            .expect("hashseed random run 1");
        assert_eq!(rr1.status.code(), Some(0), "{rr1:?}");
        let rr2 = Command::new(bin)
            .args(rand_args)
            .env("PYTHONHASHSEED", "random")
            .output()
            .expect("hashseed random run 2");
        assert_eq!(rr2.status.code(), Some(0), "{rr2:?}");
        let jr2: serde_json::Value =
            serde_json::from_slice(&rr2.stdout).expect("parse hashseed random json");
        assert!(
            !jr2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "PYTHONHASHSEED=random must fail closed and refuse empty-collection caching: {jr2}"
        );
    }

    // Case 2a: cross-file `pytest_collection_modifyitems` (batched 8-file suite) preserves pytest
    // batched collection parity on Run 1 while failing closed on unverified collection hooks so
    // `test_a.py` is NOT cached empty; Run 2 without `test_gate` executes `test_a.py` and fails.
    {
        let repo = tempfile::tempdir().expect("temp repo cross-file batch");
        let cache = tempfile::tempdir().expect("temp cache cross-file batch");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if not any(it.name == 'test_gate' for it in items):\n",
                "        for it in items:\n",
                "            if it.name == 'test_gated_fail':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a.py"),
            "def test_gated_fail():\n    assert False, 'test_a must fail without cross-file suppression'\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b.py"),
            "def test_gate():\n    assert True\n",
        )
        .unwrap();
        for idx in 1..=6 {
            fs::write(
                tests_dir.join(format!("test_pad_{idx}.py")),
                "import pytest\n\n@pytest.mark.selected\ndef test_pad():\n    assert True\n",
            )
            .unwrap();
        }
        let batch_args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let r1 = Command::new(bin)
            .args(batch_args)
            .output()
            .expect("cross-file batch run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(batch_args)
            .args(["tests/test_a.py", "tests/test_pad_1.py"])
            .output()
            .expect("cross-file batch run 2 without gate");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "unverified cross-file collection hook must not cache test_a empty so Run 2 without gate fails: {r2:?}"
        );
    }

    // Case 2b: stateful `conftest.py::pytest_collection_modifyitems` mutating a module global across
    // sequential per-file collections on the same worker must prevent caching stale empty entries.
    {
        let repo = tempfile::tempdir().expect("temp repo stateful hook");
        let cache = tempfile::tempdir().expect("temp cache stateful hook");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "SEEN_GATES = set()\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for it in items:\n",
                "        if it.name == 'test_gate':\n",
                "            SEEN_GATES.add(it.name)\n",
                "    if not SEEN_GATES:\n",
                "        for it in items:\n",
                "            if it.name == 'test_stateful_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_0_gate.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_gate():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_1_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_stateful.py"),
            "def test_stateful_boom():\n    assert False, 'must run when collected without gate'\n",
        )
        .unwrap();

        let base_args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        // Run 1: test_0_gate.py mutates SEEN_GATES before test_z_stateful.py is collected, so
        // test_z_stateful.py collects 0 items; hook-state mutation detection must refuse caching it.
        let r1 = Command::new(bin)
            .args(base_args)
            .output()
            .expect("stateful hook run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Run 2: request only test_1_selected.py (cached!) and test_z_stateful.py (no gate!).
        let r2 = Command::new(bin)
            .args(base_args)
            .args(["tests/test_1_selected.py", "tests/test_z_stateful.py"])
            .output()
            .expect("stateful hook run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "stateful collection hook mutation must block empty caching so Run 2 fails: {r2:?}"
        );
    }

    // Case 3: installed third-party `site-packages` pytest plugin reading `EXTERNAL_FEATURE` during
    // `pytest_collection_modifyitems` must have its env read captured so toggling the env var fails.
    {
        let repo = tempfile::tempdir().expect("temp repo site plugin");
        let cache = tempfile::tempdir().expect("temp cache site plugin");
        let ext_root = tempfile::tempdir().expect("temp site-packages root");
        let site_pkgs = ext_root.path().join("site-packages");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&site_pkgs).unwrap();
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            site_pkgs.join("ext_feature_plugin.py"),
            concat!(
                "import os, pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if os.environ.get('EXTERNAL_FEATURE') == '1':\n",
                "        for it in items:\n",
                "            if it.name == 'test_ext_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_target.py"),
            "def test_ext_boom():\n    assert False, 'EXTERNAL_FEATURE=1 enabled failing test'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--",
            "-p",
            "ext_feature_plugin",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .env("PYTHONPATH", site_pkgs.to_str().unwrap())
            .env("EXTERNAL_FEATURE", "0")
            .output()
            .expect("site plugin run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env("PYTHONPATH", site_pkgs.to_str().unwrap())
            .env("EXTERNAL_FEATURE", "1")
            .output()
            .expect("site plugin run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "site-packages third-party pytest plugin env read must block stale empty skip: {r2:?}"
        );
    }

    // Case 4: wrapping `os.stat` preserves `os.supports_*` capability-set membership and does not
    // break `shutil.copy2(..., follow_symlinks=False)` even without `--cache`.
    {
        let repo = tempfile::tempdir().expect("temp repo os supports");
        let cache = tempfile::tempdir().expect("temp cache os supports");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_os_capabilities.py"),
            concat!(
                "import os, shutil\n\n",
                "def test_os_stat_capability_sets_and_copy2(tmp_path):\n",
                "    # Verify wrapped os.stat retains capability-set identity matching platform support.\n",
                "    if os.name == 'posix':\n",
                "        assert os.stat in os.supports_follow_symlinks\n",
                "        assert os.stat in os.supports_dir_fd\n",
                "        assert os.stat in os.supports_fd\n",
                "    target = tmp_path / 'target.txt'\n",
                "    target.write_text('hello')\n",
                "    link = tmp_path / 'link.txt'\n",
                "    dst = tmp_path / 'dst.txt'\n",
                "    try:\n",
                "        link.symlink_to(target)\n",
                "    except OSError:\n",
                "        return\n",
                "    shutil.copy2(link, dst, follow_symlinks=False)\n",
                "    assert dst.is_symlink()\n",
            ),
        )
        .unwrap();

        let r = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "-w",
                "1",
            ])
            .output()
            .expect("os capabilities test run");
        assert_eq!(
            r.status.code(),
            Some(0),
            "os.stat capability-set membership and shutil.copy2 must work in worker: {r:?}"
        );
    }

    // Case 5: metadata reads (`Path(__file__).stat().st_mtime`) must taint collection while
    // existence/resolve checks (`Path(__file__).resolve()`) on regular repo files remain cacheable.
    {
        let repo = tempfile::tempdir().expect("temp repo mtime");
        let cache = tempfile::tempdir().expect("temp cache mtime");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        let mtime_file = tests_dir.join("test_mtime.py");
        fs::write(
            &mtime_file,
            concat!(
                "from pathlib import Path\n",
                "import pytest\n\n",
                "if Path(__file__).stat().st_mtime > 1_000_000_000:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_mtime_boom():\n",
                "    assert False, 'mtime changed without content change'\n",
            ),
        )
        .unwrap();
        // Set old mtime (100s) before Run 1.
        let utime_old = Command::new(&python)
            .args([
                "-c",
                "import os, sys; os.utime(sys.argv[1], (100, 100))",
                mtime_file.to_str().unwrap(),
            ])
            .status()
            .expect("set old mtime");
        assert!(utime_old.success());

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin).args(args).output().expect("mtime run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Change ONLY mtime (not bytes!) to 2_000_000_000s -> Run 2 MUST run and fail!
        let utime_new = Command::new(&python)
            .args([
                "-c",
                "import os, sys; os.utime(sys.argv[1], (2000000000, 2000000000))",
                mtime_file.to_str().unwrap(),
            ])
            .status()
            .expect("set new mtime");
        assert!(utime_new.success());

        let r2 = Command::new(bin).args(args).output().expect("mtime run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "Path.stat().st_mtime read must taint empty-collection caching: {r2:?}"
        );

        // Positive check: `Path(__file__).resolve()` + `Path(__file__).exists()` stay cacheable!
        let repo_res = tempfile::tempdir().expect("temp repo resolve ok");
        let cache_res = tempfile::tempdir().expect("temp cache resolve ok");
        let tests_res = repo_res.path().join("tests");
        fs::create_dir_all(&tests_res).unwrap();
        fs::write(
            repo_res.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_res.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_res.join("test_z_resolve_ok.py"),
            concat!(
                "from pathlib import Path\n",
                "_HERE = Path(__file__).resolve()\n\n",
                "def test_deselected():\n",
                "    assert _HERE.exists() and _HERE.is_file()\n",
            ),
        )
        .unwrap();
        let res_args = [
            "--plain",
            "run",
            "--repo",
            repo_res.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_res.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let rr1 = Command::new(bin)
            .args(res_args)
            .output()
            .expect("resolve run 1");
        assert_eq!(rr1.status.code(), Some(0), "{rr1:?}");
        let rr2 = Command::new(bin)
            .args(res_args)
            .output()
            .expect("resolve run 2");
        assert_eq!(rr2.status.code(), Some(0), "{rr2:?}");
        let jr2: serde_json::Value =
            serde_json::from_slice(&rr2.stdout).expect("parse resolve json");
        assert!(
            jr2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "Path(__file__).resolve()/exists() on regular repo file should remain cacheable: {jr2}"
        );
    }

    // Case 6: Security — dynamically computed `globals()["pytest_" + "plugins"]` in `test_a.py` must
    // taint the entire run (blocking empty caching of sibling `test_b.py` AND triggering fallback
    // re-execution if `test_b.py` was already cached empty from an earlier targeted run).
    {
        let repo = tempfile::tempdir().expect("temp repo dyn plugin sec");
        let cache = tempfile::tempdir().expect("temp cache dyn plugin sec");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            repo.path().join("dyn_plugin.py"),
            concat!(
                "import pytest\n",
                "ENABLE = False\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if ENABLE:\n",
                "        for it in items:\n",
                "            if it.name == 'test_sibling_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_reg.py"),
            concat!(
                "globals()['pytest_' + 'plugins'] = ['dyn_plugin']\n\n",
                "def test_a_deselected():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b_sibling.py"),
            "def test_sibling_boom():\n    assert False, 'dynamic plugin activated sibling failure'\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_c_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "--role",
            "verify",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        // Subcase 6a: Run 1 with ENABLE=False -> dynamic plugin registration taints whole run so
        // test_b_sibling.py is NOT cached empty; editing only dyn_plugin.py makes Run 2 fail.
        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("dyn plugin sec run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        fs::write(
            repo.path().join("dyn_plugin.py"),
            concat!(
                "import pytest\n",
                "ENABLE = True\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if ENABLE:\n",
                "        for it in items:\n",
                "            if it.name == 'test_sibling_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();

        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("dyn plugin sec run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "computed pytest_plugins registration must taint sibling empty caching so Run 2 fails: {r2:?}"
        );

        // Subcase 6b: 3-run attack — seed test_b_sibling.py alone in a fresh cache, then run whole
        // repo with test_a_reg.py dynamically registering ENABLE=True plugin; fallback must run
        // test_b_sibling.py and fail!
        let cache2 = tempfile::tempdir().expect("temp cache dyn plugin 3run");
        let args2 = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache2.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "--role",
            "verify",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let s1 = Command::new(bin)
            .args(args2)
            .args(["tests/test_b_sibling.py", "tests/test_c_selected.py"])
            .output()
            .expect("dyn plugin 3run seed");
        assert_eq!(s1.status.code(), Some(0), "{s1:?}");

        let s2 = Command::new(bin)
            .args(args2)
            .output()
            .expect("dyn plugin 3run full");
        assert_eq!(
            s2.status.code(),
            Some(1),
            "dynamic plugin registration during run must trigger fallback re-run of cached empty siblings: {s2:?}"
        );
    }

    // Case 7: dynamic user reads of display-related env vars (e.g. `NO_COLOR`, `FORCE_COLOR`,
    // `TERM`) must NOT be exempted from collection env verification.
    {
        let repo = tempfile::tempdir().expect("temp repo display env");
        let cache = tempfile::tempdir().expect("temp cache display env");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_color_env.py"),
            concat!(
                "import os, pytest\n",
                "if os.environ.get(''.join(['NO', '_COLOR'])) == '1':\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_color_boom():\n",
                "    assert False, 'NO_COLOR=1 activated failing test'\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .env("NO_COLOR", "0")
            .output()
            .expect("display env run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .env("NO_COLOR", "1")
            .output()
            .expect("display env run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "dynamic user read of NO_COLOR must not be exempted from collection verification: {r2:?}"
        );
    }

    // Case 8: mutable hook default arguments (`def pytest_collection_modifyitems(items, seen=[False])`),
    // function attributes, and helper class state must be detected by collection-hook snapshotting.
    {
        let repo = tempfile::tempdir().expect("temp repo mutable defaults");
        let cache = tempfile::tempdir().expect("temp cache mutable defaults");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collection_modifyitems(items, seen=[False]):\n",
                "    if not seen[0]:\n",
                "        for it in items:\n",
                "            it.add_marker(pytest.mark.selected)\n",
                "        seen[0] = True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_first.py"),
            "def test_first_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b_second.py"),
            "def test_second_boom():\n    assert False, 'second file must fail when collected alone'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        // Run 1: test_a_first.py runs first (selected & passes, mutates default `seen[0] = True`),
        // then test_b_second.py collects empty; snapshot must detect `__defaults__` mutation!
        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("mutable default run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Run 2: request test_a_first.py (cached!) + test_b_second.py -> test_b_second.py runs in a
        // fresh worker where seen=[False] and MUST fail!
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("mutable default run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "mutable hook default argument mutation must block empty caching so Run 2 fails: {r2:?}"
        );
    }

    // Case 9: Security — custom `conftest.py::pytest_collection_modifyitems` storing opaque
    // cross-file state in `builtins` or another module fails closed by default.
    {
        let repo = tempfile::tempdir().expect("temp repo opaque builtins hook");
        let cache = tempfile::tempdir().expect("temp cache opaque builtins hook");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import builtins, pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for it in items:\n",
                "        if it.name == 'test_gate':\n",
                "            builtins._pyrn_test_gate_seen = True\n",
                "    if not getattr(builtins, '_pyrn_test_gate_seen', False):\n",
                "        for it in items:\n",
                "            if it.name == 'test_opaque_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_gate.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_gate():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_sibling.py"),
            "def test_opaque_boom():\n    assert False, 'opaque builtins state hid failure'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "--role",
            "verify",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("opaque builtins run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Edit gate so it no longer triggers `_pyrn_test_gate_seen`, leaving test_z_sibling unchanged.
        fs::write(
            tests_dir.join("test_a_gate.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_renamed():\n    assert True\n",
        )
        .unwrap();
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("opaque builtins run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "unverified custom collection hook mutating builtins must fail closed so Run 2 fails: {r2:?}"
        );
    }

    // Case 10: `conftest.py::pytest_generate_tests` mutating global state fails closed by default.
    {
        let repo = tempfile::tempdir().expect("temp repo generate_tests");
        let cache = tempfile::tempdir().expect("temp cache generate_tests");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "USED = False\n\n",
                "def pytest_generate_tests(metafunc):\n",
                "    global USED\n",
                "    if 'val' in metafunc.fixturenames:\n",
                "        marks = [pytest.mark.selected] if not USED else []\n",
                "        USED = True\n",
                "        metafunc.parametrize('val', [pytest.param(1, marks=marks)])\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_first.py"),
            "def test_first(val):\n    assert val == 1\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b_second.py"),
            "def test_second(val):\n    assert False, 'second file must fail when collected in clean worker'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("generate_tests run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("generate_tests run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "conftest pytest_generate_tests must fail closed by default so Run 2 fails: {r2:?}"
        );
    }

    // Case 11: opting in a verified pure per-item hook via `[runner].pure_collection_hooks` unlocks
    // empty-collection caching (`workers_selected=0`) and still invalidates on conftest edits.
    {
        let repo = tempfile::tempdir().expect("temp repo pure_collection_hooks");
        let cache = tempfile::tempdir().expect("temp cache pure_collection_hooks");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            repo.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for item in items:\n",
                "        if item.name == 'test_ok':\n",
                "            item.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "def test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_empty.py"),
            "def test_later_boom():\n    assert False\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];

        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("pure hook run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("pure hook run 2");
        assert_eq!(r2.status.code(), Some(0), "{r2:?}");
        let j2: serde_json::Value = serde_json::from_slice(&r2.stdout).expect("parse pure hook r2");
        assert!(
            j2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "allowlisted pure_collection_hooks should unlock warm empty-cache hit: {j2}"
        );

        // Editing tests/conftest.py to also mark test_later_boom invalidates the cache immediately!
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for item in items:\n",
                "        item.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        let r3 = Command::new(bin)
            .args(args)
            .output()
            .expect("pure hook run 3");
        assert_eq!(
            r3.status.code(),
            Some(1),
            "editing allowlisted conftest hook must invalidate empty-collection cache: {r3:?}"
        );
    }

    // Case 12: sibling test module mutating a shared helper module (`helper.enabled = False`)
    // during import on the same worker must NOT allow dynamic `test_b.py` to be cached empty.
    {
        let repo = tempfile::tempdir().expect("temp repo shared helper mutation");
        let cache = tempfile::tempdir().expect("temp cache shared helper mutation");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(tests_dir.join("__init__.py"), "").unwrap();
        fs::write(tests_dir.join("helper.py"), "enabled = True\n").unwrap();
        fs::write(
            tests_dir.join("test_a.py"),
            concat!(
                "import pytest\n",
                "from tests import helper\n\n",
                "helper.enabled = False\n\n",
                "@pytest.mark.selected\n",
                "def test_a_ok():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b.py"),
            concat!(
                "import pytest\n",
                "from tests import helper\n\n",
                "if helper.enabled:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_b_boom():\n",
                "    assert False, 'test_b must fail when collected in fresh worker'\n",
            ),
        )
        .unwrap();
        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "--role",
            "verify",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        // Run 1: test_a runs first, mutating helper.enabled = False; test_b collects empty,
        // but must NOT be certified empty because it is neither isolated nor pure-static.
        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("shared helper run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Run 2: test_a hits test_cache, so test_b runs alone in a fresh worker where
        // helper.enabled is True and MUST fail!
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("shared helper run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "sibling import-time helper mutation must not cache dynamic test_b empty: {r2:?}"
        );
    }

    // Case 12b: imported non-`Test*` `unittest.TestCase` subclass (`from tests.helpers import BaseCase`)
    // and runtime function-to-`TestCase` rebinding on a dirty worker must NEVER certify `test_b.py`
    // as empty when an earlier module sets `BaseCase.__test__ = False`.
    {
        // 12b-i: `from tests.helpers import BaseCase` where `test_a.py` sets `BaseCase.__test__ = False`
        let repo = tempfile::tempdir().expect("temp repo imported basecase");
        let cache = tempfile::tempdir().expect("temp cache imported basecase");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(tests_dir.join("__init__.py"), "").unwrap();
        fs::write(
            tests_dir.join("helpers.py"),
            concat!(
                "import pytest, unittest\n\n",
                "@pytest.mark.selected\n",
                "class BaseCase(unittest.TestCase):\n",
                "    def test_common(self):\n",
                "        assert False, 'imported BaseCase::test_common must fail on clean worker'\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a.py"),
            concat!(
                "import pytest, unittest\n",
                "from tests.helpers import BaseCase\n\n",
                "BaseCase.__test__ = False\n\n",
                "@pytest.mark.selected\n",
                "class TestA(unittest.TestCase):\n",
                "    def test_a_ok_1(self):\n",
                "        assert True\n\n",
                "    def test_a_ok_2(self):\n",
                "        assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b.py"),
            concat!(
                "from tests.helpers import BaseCase\n\n",
                "def test_b_other():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_c.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_c_ok():\n    assert True\n",
        )
        .unwrap();

        let r1 = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "-m",
                "selected",
                "-w",
                "1",
            ])
            .output()
            .expect("12b-i run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "-m",
                "selected",
                "-w",
                "1",
                "tests/test_b.py",
                "tests/test_c.py",
            ])
            .output()
            .expect("12b-i run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "imported BaseCase disabled by sibling test_a must NOT be cached empty: {r2:?}"
        );

        // 12b-ii: runtime rebind of a pure helper function (`helpers.slot`) to a disabled
        // `unittest.TestCase` subclass before `test_b.py` imports `slot` must still be blocked by
        // the worker's `foreign_collector_files` guard!
        let repo_rb = tempfile::tempdir().expect("temp repo rebind testcase");
        let cache_rb = tempfile::tempdir().expect("temp cache rebind testcase");
        let tests_rb = repo_rb.path().join("tests");
        fs::create_dir_all(&tests_rb).unwrap();
        fs::write(
            repo_rb.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(tests_rb.join("__init__.py"), "").unwrap();
        fs::write(tests_rb.join("helpers.py"), "def slot():\n    return 1\n").unwrap();
        fs::write(
            tests_rb.join("test_a.py"),
            concat!(
                "import pytest, unittest\n",
                "from tests import helpers\n\n",
                "class _InjectedCase(unittest.TestCase):\n",
                "    __test__ = False\n",
                "    def test_unselected(self):\n",
                "        pass\n\n",
                "helpers.slot = _InjectedCase\n\n",
                "@pytest.mark.selected\n",
                "def test_a_ok():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_rb.join("test_b.py"),
            "from tests.helpers import slot\n\ndef test_b_unselected():\n    assert slot is not None\n",
        )
        .unwrap();
        fs::write(
            tests_rb.join("test_c.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_c_ok():\n    assert True\n",
        )
        .unwrap();
        let rb1 = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo_rb.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache_rb.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "-m",
                "selected",
                "-w",
                "1",
            ])
            .output()
            .expect("12b-ii run 1");
        assert_eq!(rb1.status.code(), Some(0), "{rb1:?}");

        let rb2 = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo_rb.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache_rb.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "-m",
                "selected",
                "-w",
                "1",
                "--json",
                "tests/test_b.py",
                "tests/test_c.py",
            ])
            .output()
            .expect("12b-ii run 2");
        assert_eq!(rb2.status.code(), Some(0), "{rb2:?}");
        let jrb2: serde_json::Value = serde_json::from_slice(&rb2.stdout).unwrap();
        assert!(
            !jrb2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "runtime-rebound foreign TestCase in test_b.__dict__ must prevent dirty-worker empty certification: {jrb2}"
        );
    }

    // Case 13: batched collection inside a Python package preserves `Package` collector identity
    // so `scope="package"` fixtures are NOT torn down and re-initialized between sibling files
    // (both with `--cache` disabled and with `--cache` enabled).
    {
        let repo = tempfile::tempdir().expect("temp repo package scope");
        let cache = tempfile::tempdir().expect("temp cache package scope");
        let pkg_dir = repo.path().join("tests").join("pkg");
        let other_dir = repo.path().join("tests").join("z_other");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::create_dir_all(&other_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
        )
        .unwrap();
        fs::write(repo.path().join("tests").join("__init__.py"), "").unwrap();
        fs::write(pkg_dir.join("__init__.py"), "").unwrap();
        fs::write(
            pkg_dir.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "_CALLS = [0]\n\n",
                "@pytest.fixture(scope='package')\n",
                "def pkg_counter():\n",
                "    _CALLS[0] += 1\n",
                "    return _CALLS[0]\n",
            ),
        )
        .unwrap();
        // 6 sibling files in `tests/pkg/` (one full `BATCH_MAX_FILES = 6` unit) plus 2 files in
        // `tests/z_other/` so total units (8) exceed `min_unbatched` (6) and trigger batching.
        for idx in 1..=6 {
            fs::write(
                pkg_dir.join(format!("test_p{idx}.py")),
                "def test_shared_pkg_fixture(pkg_counter):\n    assert pkg_counter == 1\n",
            )
            .unwrap();
        }
        for idx in 1..=2 {
            fs::write(
                other_dir.join(format!("test_o{idx}.py")),
                "def test_other_ok():\n    assert True\n",
            )
            .unwrap();
        }
        // Without --cache
        let r_nocache = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "-w",
                "1",
            ])
            .output()
            .expect("package scope without cache");
        assert_eq!(
            r_nocache.status.code(),
            Some(0),
            "scope='package' fixture must not be torn down between batched files (no cache): {r_nocache:?}"
        );
        // With --cache
        let r_cache = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "-w",
                "1",
            ])
            .output()
            .expect("package scope with cache");
        assert_eq!(
            r_cache.status.code(),
            Some(0),
            "scope='package' fixture must not be torn down between batched files (with cache): {r_cache:?}"
        );
    }

    // Case 14: dynamic-plugin fallback re-execution preserves Pass 1 failures when `--reruns 0`
    // and classifies Pass 1 fail -> Pass 2 pass as `flaky` when `--reruns 1`.
    {
        for reruns in [0u32, 1u32] {
            let repo = tempfile::tempdir().expect("temp repo fallback fail preserve");
            let cache = tempfile::tempdir().expect("temp cache fallback fail preserve");
            let tests_dir = repo.path().join("tests");
            fs::create_dir_all(&tests_dir).unwrap();
            fs::write(
                repo.path().join("pyproject.toml"),
                "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
            )
            .unwrap();
            fs::write(
                repo.path().join("dyn_noop_plugin.py"),
                "def pytest_configure(config):\n    pass\n",
            )
            .unwrap();
            let flag_path = repo.path().join(".once_flag");
            fs::write(
                tests_dir.join("test_a_reg.py"),
                format!(
                    concat!(
                        "from pathlib import Path\n",
                        "import pytest\n\n",
                        "globals()['pytest_' + 'plugins'] = ['dyn_noop_plugin']\n\n",
                        "@pytest.mark.selected\n",
                        "def test_fails_once():\n",
                        "    flag = Path(r'{}')\n",
                        "    if not flag.exists():\n",
                        "        flag.write_text('1')\n",
                        "        assert False, 'first execution must fail'\n",
                    ),
                    flag_path.display()
                ),
            )
            .unwrap();
            fs::write(
                tests_dir.join("test_b_sibling.py"),
                "def test_sibling_deselected():\n    assert True\n",
            )
            .unwrap();
            fs::write(
                tests_dir.join("test_c_selected.py"),
                "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
            )
            .unwrap();
            let reruns_str = reruns.to_string();
            let base_args = [
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "--role",
                "verify",
                "-m",
                "selected",
                "-w",
                "1",
                "--reruns",
                &reruns_str,
                "--json",
            ];
            // Seed test_b_sibling.py empty first.
            let s1 = Command::new(bin)
                .args(base_args)
                .args(["tests/test_b_sibling.py", "tests/test_c_selected.py"])
                .output()
                .expect("fallback fail preserve seed");
            assert_eq!(s1.status.code(), Some(0), "{s1:?}");

            // Full run triggers dynamic plugin fallback after Pass 1 fails test_fails_once.
            let s2 = Command::new(bin)
                .args(base_args)
                .output()
                .expect("fallback fail preserve full run");
            let j2: serde_json::Value =
                serde_json::from_slice(&s2.stdout).expect("parse fallback json");
            if reruns == 0 {
                assert_eq!(
                    s2.status.code(),
                    Some(1),
                    "fallback re-run with --reruns 0 must preserve Pass 1 failure: {j2}"
                );
                assert_eq!(j2["receipt"]["verdict"], "failed", "{j2}");
            } else {
                assert_eq!(
                    s2.status.code(),
                    Some(0),
                    "fallback re-run with --reruns 1 should report flaky verdict: {j2}"
                );
                assert_eq!(j2["receipt"]["verdict"], "flaky", "{j2}");
            }
        }
    }

    // Case 15: Security — overwriting an existing builtin (`builtins.credits = False`) inside an
    // explicitly allowlisted `pure_collection_hooks` conftest must be detected by full builtins
    // state digesting and block empty caching.
    {
        let repo = tempfile::tempdir().expect("temp repo builtins overwrite");
        let cache = tempfile::tempdir().expect("temp cache builtins overwrite");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
        )
        .unwrap();
        fs::write(
            repo.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import builtins, pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for it in items:\n",
                "        if it.name == 'test_gate':\n",
                "            builtins.credits = False\n",
                "    if builtins.credits:\n",
                "        for it in items:\n",
                "            if it.name == 'test_credits_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_gate.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_gate():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_sibling.py"),
            "def test_credits_boom():\n    assert False, 'overwriting builtins.credits hid failure'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "--role",
            "verify",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("builtins overwrite run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Rename gate so fresh worker sees default truthy `builtins.credits` and selects victim!
        fs::write(
            tests_dir.join("test_a_gate.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_renamed():\n    assert True\n",
        )
        .unwrap();
        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("builtins overwrite run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "overwriting existing builtins.credits must block empty caching so Run 2 fails: {r2:?}"
        );
    }

    // Case 16: adversarial invariants — (a) monkeypatching `pytest.mark.selected` in an earlier
    // module and (b) parent package `pytest.skip(allow_module_level=True)` must both refuse
    // certifying empty files.
    {
        // 16a: monkeypatching pytest.mark.selected
        let repo = tempfile::tempdir().expect("temp repo mark patch");
        let cache = tempfile::tempdir().expect("temp cache mark patch");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\", \"other: o\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_patch.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_patcher():\n",
                "    pytest.mark.selected = pytest.mark.other\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_victim.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_victim_boom():\n",
                "    assert False, 'monkeypatched pytest.mark.selected hid failure'\n",
            ),
        )
        .unwrap();
        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "--role",
            "verify",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let r1 = Command::new(bin)
            .args(args)
            .output()
            .expect("mark patch run 1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin)
            .args(args)
            .output()
            .expect("mark patch run 2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "monkeypatching pytest.mark.selected must taint worker invariants so Run 2 fails: {r2:?}"
        );

        // 16b: parent package __init__.py conditional pytest.skip(allow_module_level=True)
        let repo_pkg = tempfile::tempdir().expect("temp repo pkg skip");
        let cache_pkg = tempfile::tempdir().expect("temp cache pkg skip");
        let pkg_dir = repo_pkg.path().join("tests").join("gated_pkg");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            repo_pkg.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(repo_pkg.path().join("tests").join("__init__.py"), "").unwrap();
        fs::write(
            repo_pkg.path().join("tests").join("test_ok.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("__init__.py"),
            "import os, pytest\nif os.environ.get('ENABLE_PKG') != '1':\n    pytest.skip('disabled', allow_module_level=True)\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("test_inside.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_pkg_boom():\n    assert False, 'parent pkg skip hid failure'\n",
        )
        .unwrap();
        let pkg_args = [
            "--plain",
            "run",
            "--repo",
            repo_pkg.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_pkg.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let p1 = Command::new(bin)
            .args(pkg_args)
            .env("ENABLE_PKG", "0")
            .output()
            .expect("pkg skip run 1");
        assert_eq!(p1.status.code(), Some(0), "{p1:?}");

        let p2 = Command::new(bin)
            .args(pkg_args)
            .env("ENABLE_PKG", "1")
            .output()
            .expect("pkg skip run 2");
        assert_eq!(
            p2.status.code(),
            Some(1),
            "parent package collector skip must block empty caching of child test modules: {p2:?}"
        );
    }
}

#[test]
fn cli_empty_collection_cache_auditor_round6_regressions() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");

    // 1a. Sibling-suppressed import error in transitive helper (`state.py` + `dep.py`).
    {
        let repo = tempfile::tempdir().expect("temp repo transitive helper err");
        let cache = tempfile::tempdir().expect("temp cache transitive helper err");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\", \"other: o\"]\n",
        )
        .unwrap();
        fs::write(repo.path().join("state.py"), "ready = False\n").unwrap();
        fs::write(
            repo.path().join("dep.py"),
            "import state\nif not state.ready:\n    raise RuntimeError('dep boom')\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a.py"),
            "import pytest, state\nstate.ready = True\n\n@pytest.mark.selected\ndef test_a():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b.py"),
            "import dep, pytest\n\n@pytest.mark.other\ndef test_b():\n    assert dep is not None\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        // Run 1: test_a runs first (cached=0), setting state.ready=True so test_b collects cleanly.
        let r1 = Command::new(bin).args(args).output().expect("r1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");
        // Run 2: test_a is test-cached, so test_b runs on a fresh worker where state.ready is False
        // -> must NOT be satisfied from collection_empty_cache and must fail collection!
        let r2 = Command::new(bin).args(args).output().expect("r2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "sibling-suppressed helper import error must not poison collection_empty_cache: {r2:?}"
        );
    }

    // 1b. `sys.modules` synthetic module smuggling (`sys.modules['missing_dep'] = ModuleType(...)`).
    {
        let repo = tempfile::tempdir().expect("temp repo sys.modules smuggle");
        let cache = tempfile::tempdir().expect("temp cache sys.modules smuggle");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\", \"other: o\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_inject.py"),
            concat!(
                "import pytest, sys, types\n\n",
                "@pytest.mark.selected\n",
                "def test_inject():\n",
                "    sys.modules['missing_dep'] = types.ModuleType('missing_dep')\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_victim.py"),
            "import missing_dep, pytest\n\n@pytest.mark.other\ndef test_v():\n    assert missing_dep is not None\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let r1 = Command::new(bin).args(args).output().expect("smuggle r1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");
        let r2 = Command::new(bin).args(args).output().expect("smuggle r2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "synthetic sys.modules injection must block empty-collection certification: {r2:?}"
        );
    }

    // 2. Ancestor `tests/pkg/__init__.py`: warm 0-worker hit when unchanged, and immediate
    // invalidation when `pytestmark = pytest.mark.selected` is added to `tests/pkg/__init__.py`.
    {
        let repo = tempfile::tempdir().expect("temp repo pkg init");
        let cache = tempfile::tempdir().expect("temp cache pkg init");
        let pkg_dir = repo.path().join("tests").join("pkg");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(repo.path().join("tests").join("__init__.py"), "").unwrap();
        fs::write(pkg_dir.join("__init__.py"), "").unwrap();
        fs::write(
            pkg_dir.join("test_a.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_a():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            pkg_dir.join("test_b.py"),
            "def test_b_boom():\n    assert False, 'pkg __init__ pytestmark must select test_b'\n",
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let r1 = Command::new(bin).args(args).output().expect("pkg init r1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        let r2 = Command::new(bin).args(args).output().expect("pkg init r2");
        assert_eq!(r2.status.code(), Some(0), "{r2:?}");
        let j2: serde_json::Value = serde_json::from_slice(&r2.stdout).unwrap();
        assert!(
            j2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "package test_b should warm-hit 0 workers before __init__.py edit: {j2}"
        );

        fs::write(
            pkg_dir.join("__init__.py"),
            "raise RuntimeError('pkg __init__ failure must invalidate child empty cache')\n",
        )
        .unwrap();
        let r3 = Command::new(bin).args(args).output().expect("pkg init r3");
        assert_eq!(
            r3.status.code(),
            Some(1),
            "editing tests/pkg/__init__.py must invalidate child empty cache and fail: {r3:?}"
        );
    }

    // 4a + 4b + 4d. `unittest.TestCase.__test__ = False`, `typing.TYPE_CHECKING = True`, and
    // `request.config.stash[USER_KEY] = False` during Unit 1 test execution must all taint worker
    // invariants and refuse empty-collection certification on Unit 2.
    {
        // 4a + 4b combined on separate victims
        let repo = tempfile::tempdir().expect("temp repo testcase & type_checking");
        let cache = tempfile::tempdir().expect("temp cache testcase & type_checking");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_mutator.py"),
            concat!(
                "import pytest, typing, unittest\n\n",
                "@pytest.mark.selected\n",
                "class TestMutator(unittest.TestCase):\n",
                "    def test_1_mutate_globals(self):\n",
                "        unittest.TestCase.__test__ = False\n",
                "        typing.TYPE_CHECKING = True\n",
                "    def test_2_keep_lpt_first(self):\n",
                "        self.assertTrue(True)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_ut_victim.py"),
            concat!(
                "import pytest, unittest\n\n",
                "@pytest.mark.selected\n",
                "class TestVictim(unittest.TestCase):\n",
                "    def test_ut_boom(self):\n",
                "        self.fail('TestCase.__test__=False hid failure')\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_tc_victim.py"),
            concat!(
                "import pytest\n",
                "from typing import TYPE_CHECKING\n\n",
                "if TYPE_CHECKING:\n",
                "    __test__ = False\n\n",
                "@pytest.mark.selected\n",
                "def test_tc_boom():\n",
                "    assert False, 'TYPE_CHECKING=True hid failure'\n",
            ),
        )
        .unwrap();

        let args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let r1 = Command::new(bin).args(args).output().expect("4ab r1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");
        let r2 = Command::new(bin).args(args).output().expect("4ab r2");
        assert_eq!(
            r2.status.code(),
            Some(1),
            "TestCase.__test__=False and TYPE_CHECKING=True must taint worker invariants: {r2:?}"
        );

        // 4c + 4d: `request.config.stash[USER_KEY]` + `_state.py` `SimpleNamespace` mutation
        let repo_st = tempfile::tempdir().expect("temp repo user stash");
        let cache_st = tempfile::tempdir().expect("temp cache user stash");
        let tests_st = repo_st.path().join("tests");
        fs::create_dir_all(&tests_st).unwrap();
        fs::write(
            repo_st.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            repo_st.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            repo_st.path().join("_state.py"),
            "import pytest, types\nKEY = pytest.StashKey[types.SimpleNamespace]()\n",
        )
        .unwrap();
        fs::write(
            tests_st.join("conftest.py"),
            concat!(
                "import pytest, types, _state\n\n",
                "def pytest_configure(config):\n",
                "    config.stash[_state.KEY] = types.SimpleNamespace(enable=True)\n\n",
                "def pytest_collection_modifyitems(config, items):\n",
                "    if config.stash[_state.KEY].enable:\n",
                "        for it in items:\n",
                "            if it.name == 'test_stash_boom':\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_st.join("test_a_exec_mut.py"),
            concat!(
                "import pytest, _state\n\n",
                "@pytest.mark.selected\n",
                "def test_flip_stash(request):\n",
                "    request.config.stash[_state.KEY].enable = False\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_st.join("test_z_stash_victim.py"),
            "def test_stash_boom():\n    assert False, 'config.stash SimpleNamespace mutation hid failure'\n",
        )
        .unwrap();
        let st_args = [
            "--plain",
            "run",
            "--repo",
            repo_st.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_st.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let s1 = Command::new(bin).args(st_args).output().expect("stash r1");
        assert_eq!(s1.status.code(), Some(0), "{s1:?}");
        let s2 = Command::new(bin).args(st_args).output().expect("stash r2");
        assert_eq!(
            s2.status.code(),
            Some(1),
            "mutating user config.stash SimpleNamespace during test execution must block empty caching: {s2:?}"
        );
    }

    // 5a + 5b + 5c. Dynamic plugin fallback with `(Failed, Skipped)` under `--reruns 1` and
    // `--lf` (`last_failed.json`) preservation + zero `test_cache` seeding on dynamic-plugin runs.
    {
        let repo = tempfile::tempdir().expect("temp repo fallback skipped & lf");
        let cache = tempfile::tempdir().expect("temp cache fallback skipped & lf");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        let state_dir = tempfile::tempdir().expect("temp state dir");
        let calls_path = state_dir.path().join("calls.txt");
        fs::write(
            tests_dir.join("test_a_dyn.py"),
            concat!(
                "import os\n",
                "from pathlib import Path\n",
                "import pytest\n\n",
                "class _DynPlugin:\n",
                "    pass\n\n",
                "def pytest_collectstart(collector):\n",
                "    pm = collector.config.pluginmanager\n",
                "    if not pm.has_plugin('dyn_test_p'):\n",
                "        pm.register(_DynPlugin(), name='dyn_test_p')\n\n",
                "@pytest.mark.selected\n",
                "def test_fail_then_skip():\n",
                "    p = Path(os.environ['PYRN_TEST_CALLS_FILE'])\n",
                "    n = int(p.read_text()) + 1 if p.exists() else 1\n",
                "    p.write_text(str(n))\n",
                "    if n == 1:\n",
                "        assert False, 'pass 1 failed'\n",
                "    if n == 2:\n",
                "        pytest.skip('pass 2 skipped')\n",
                "    assert False, 'lf rerun still fails'\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_b_ok.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();

        let base_args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--reruns",
            "1",
            "--json",
        ];
        // Seed `test_b_ok.py` into `test_cache` first so `cached_records` is non-empty on next run!
        let seed_ok = Command::new(bin)
            .args(base_args)
            .env("PYRN_TEST_CALLS_FILE", &calls_path)
            .arg("tests/test_b_ok.py")
            .output()
            .expect("seed test_b_ok");
        assert_eq!(seed_ok.status.code(), Some(0), "{seed_ok:?}");

        // Full run: `test_b_ok.py` hits `test_cache` (`cached_records` non-empty, `exclude_arg` empty!),
        // `test_a_dyn.py` registers dynamic plugin and fails Pass 1, then skips Pass 2 -> MUST stay FAILED!
        let f1 = Command::new(bin)
            .args(base_args)
            .env("PYRN_TEST_CALLS_FILE", &calls_path)
            .output()
            .expect("full dynamic fallback run");
        let jf1: serde_json::Value = serde_json::from_slice(&f1.stdout).unwrap();
        assert_eq!(
            f1.status.code(),
            Some(1),
            "Pass 1 Failed + Pass 2 Skipped under --reruns 1 must remain Failed: {jf1}"
        );
        assert_eq!(jf1["receipt"]["verdict"], "failed", "{jf1}");
        assert_eq!(
            jf1["cache_seeded"], 0,
            "dynamic_plugin_registered run must seed 0 test_cache entries: {jf1}"
        );

        // `--lf` must remember `test_fail_then_skip` in `last_failed.json` and fail!
        let lf = Command::new(bin)
            .args(base_args)
            .env("PYRN_TEST_CALLS_FILE", &calls_path)
            .arg("--lf")
            .output()
            .expect("--lf after fallback");
        assert_eq!(
            lf.status.code(),
            Some(1),
            "last_failed.json must preserve merged Pass 1 failure for --lf: {lf:?}"
        );
    }

    // 6. Round 2 audit & verifier regressions:
    //    (a) Attribute injection (`json.injected_attr = 123`) & submodule aliasing
    //        (`sys.modules['json.injected_submod'] = sys`) on allowlisted stdlib modules.
    //    (b) First-import collection mutation of `django.test.SimpleTestCase.__test__ = False`.
    //    (c) Cross-file `helper_1.enabled = False` tainting newly imported `helper_2` in `test_b`
    //        so `test_c` importing `helper_2` is never cached empty.
    //    (d) Package `pkg/__init__.py` importing `pkg.sub` on line 1 BEFORE binding `EXPORT = 1`
    //        on line 2 (`spec._initializing == True` during `pkg.sub` import) must NOT falsely
    //        taint collection (`workers_selected=0` warm hit!).
    {
        // 6a: stdlib attribute injection & submodule aliasing
        let repo_std = tempfile::tempdir().expect("temp repo stdlib attr inject");
        let cache_std = tempfile::tempdir().expect("temp cache stdlib attr inject");
        let tests_std = repo_std.path().join("tests");
        fs::create_dir_all(&tests_std).unwrap();
        fs::write(
            repo_std.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\", \"other: o\"]\n",
        )
        .unwrap();
        fs::write(
            tests_std.join("test_a_inject.py"),
            concat!(
                "import json, pytest, sys\n",
                "json.injected_attr = 123\n",
                "sys.modules['json.injected_submod'] = sys\n\n",
                "@pytest.mark.selected\n",
                "def test_ok():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_std.join("test_z_attr.py"),
            "from json import injected_attr\nimport pytest\n\n@pytest.mark.other\ndef test_v1():\n    assert injected_attr == 123\n",
        )
        .unwrap();
        fs::write(
            tests_std.join("test_z_submod.py"),
            "from json.injected_submod import argv\nimport pytest\n\n@pytest.mark.other\ndef test_v2():\n    assert argv is not None\n",
        )
        .unwrap();
        let std_args = [
            "--plain",
            "run",
            "--repo",
            repo_std.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_std.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let sa1 = Command::new(bin).args(std_args).output().expect("6a r1");
        assert_eq!(sa1.status.code(), Some(0), "{sa1:?}");
        let sa2 = Command::new(bin).args(std_args).output().expect("6a r2");
        assert_eq!(
            sa2.status.code(),
            Some(1),
            "stdlib attribute injection & submodule aliasing must block empty caching: {sa2:?}"
        );

        // 6b: first-import collection mutation of `django.test.SimpleTestCase.__test__ = False`
        // Self-contained synthetic `site-packages/django/test` via `PYTHONPATH` + `-p no:django`
        // so CI environments with `pytest`-only venvs (no `django` installed) exercise the exact
        // same `_check_django_test_invariants` / `_maybe_snapshot_django_test_on_import` path.
        let ext_dj = tempfile::tempdir().expect("temp external site-packages for django stub");
        let dj_site = ext_dj.path().join("site-packages");
        let dj_test_dir = dj_site.join("django").join("test");
        fs::create_dir_all(&dj_test_dir).unwrap();
        fs::write(dj_site.join("django").join("__init__.py"), "").unwrap();
        fs::write(
            dj_test_dir.join("utils.py"),
            "class override_settings:\n    def __init__(self, **kwargs):\n        self.kwargs = kwargs\n    def __call__(self, obj):\n        return obj\n",
        )
        .unwrap();
        fs::write(
            dj_test_dir.join("testcases.py"),
            concat!(
                "import unittest\n\n",
                "class SimpleTestCase(unittest.TestCase):\n    pass\n\n",
                "class TransactionTestCase(SimpleTestCase):\n    pass\n\n",
                "class TestCase(TransactionTestCase):\n    pass\n\n",
                "class LiveServerTestCase(TransactionTestCase):\n    pass\n",
            ),
        )
        .unwrap();
        fs::write(
            dj_test_dir.join("__init__.py"),
            concat!(
                "from django.test.testcases import (\n",
                "    LiveServerTestCase,\n",
                "    SimpleTestCase,\n",
                "    TestCase,\n",
                "    TransactionTestCase,\n",
                ")\n",
                "from django.test.utils import override_settings\n",
            ),
        )
        .unwrap();

        let repo_dj = tempfile::tempdir().expect("temp repo django first import mut");
        let cache_dj = tempfile::tempdir().expect("temp cache django first import mut");
        let tests_dj = repo_dj.path().join("tests");
        fs::create_dir_all(&tests_dj).unwrap();
        fs::write(
            repo_dj.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dj.join("test_a_dj_mut.py"),
            concat!(
                "import django.test, pytest, unittest\n",
                "django.test.SimpleTestCase.__test__ = False\n\n",
                "@pytest.mark.selected\n",
                "class TestGate(unittest.TestCase):\n",
                "    def test_1(self):\n",
                "        self.assertTrue(True)\n",
                "    def test_2(self):\n",
                "        self.assertTrue(True)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dj.join("test_z_dj_victim.py"),
            concat!(
                "from django.test import SimpleTestCase\n",
                "import pytest\n\n",
                "@pytest.mark.selected\n",
                "class TestDjVictim(SimpleTestCase):\n",
                "    def test_dj_boom(self):\n",
                "        self.fail('SimpleTestCase.__test__=False hid failure')\n",
            ),
        )
        .unwrap();
        let dj_args = [
            "--plain",
            "run",
            "--repo",
            repo_dj.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dj.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--",
            "-p",
            "no:django",
        ];
        let dj1 = Command::new(bin)
            .args(dj_args)
            .env("PYTHONPATH", &dj_site)
            .output()
            .expect("6b r1");
        assert_eq!(dj1.status.code(), Some(0), "{dj1:?}");
        let dj2 = Command::new(bin)
            .args(dj_args)
            .env("PYTHONPATH", &dj_site)
            .output()
            .expect("6b r2");
        assert_eq!(
            dj2.status.code(),
            Some(1),
            "first-import mutation of django.test.SimpleTestCase.__test__ must block empty caching: {dj2:?}"
        );

        // Positive check: when `django.test` is NOT mutated, synthetic `site-packages/django/test`
        // passes `_check_django_test_invariants` and warm-hits `workers_selected=0`.
        let repo_dj_ok = tempfile::tempdir().expect("temp repo django clean");
        let cache_dj_ok = tempfile::tempdir().expect("temp cache django clean");
        let tests_dj_ok = repo_dj_ok.path().join("tests");
        fs::create_dir_all(&tests_dj_ok).unwrap();
        fs::write(
            repo_dj_ok.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dj_ok.join("test_a_dj_clean.py"),
            concat!(
                "import django.test, pytest, unittest\n\n",
                "@pytest.mark.selected\n",
                "class TestCleanGate(unittest.TestCase):\n",
                "    def test_1(self):\n",
                "        self.assertTrue(True)\n",
                "    def test_2(self):\n",
                "        self.assertTrue(True)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dj_ok.join("test_z_dj_deselected.py"),
            concat!(
                "from django.test import SimpleTestCase\n\n",
                "class TestCleanDeselected(SimpleTestCase):\n",
                "    def test_unmarked(self):\n",
                "        self.assertTrue(True)\n",
            ),
        )
        .unwrap();
        let dj_ok_args = [
            "--plain",
            "run",
            "--repo",
            repo_dj_ok.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dj_ok.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
            "--",
            "-p",
            "no:django",
        ];
        let dj_c1 = Command::new(bin)
            .args(dj_ok_args)
            .env("PYTHONPATH", &dj_site)
            .output()
            .expect("6b clean r1");
        assert_eq!(dj_c1.status.code(), Some(0), "{dj_c1:?}");
        let dj_c2 = Command::new(bin)
            .args(dj_ok_args)
            .env("PYTHONPATH", &dj_site)
            .output()
            .expect("6b clean r2");
        assert_eq!(dj_c2.status.code(), Some(0), "{dj_c2:?}");
        let j_dj_c2: serde_json::Value = serde_json::from_slice(&dj_c2.stdout).unwrap();
        assert!(
            j_dj_c2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "clean synthetic site-packages/django/test should pass _check_django_test_invariants and warm-hit 0 workers: {j_dj_c2}"
        );

        // 6c: cross-file `helper_1.enabled = False` tainting newly imported `helper_2` in `test_b`
        let repo_cf = tempfile::tempdir().expect("temp repo cross file helper taint");
        let cache_cf = tempfile::tempdir().expect("temp cache cross file helper taint");
        let tests_cf = repo_cf.path().join("tests");
        fs::create_dir_all(&tests_cf).unwrap();
        fs::write(
            repo_cf.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(repo_cf.path().join("helper_1.py"), "enabled = True\n").unwrap();
        fs::write(
            repo_cf.path().join("helper_2.py"),
            "import helper_1, pytest\nMARK = pytest.mark.selected if helper_1.enabled else (lambda fn: fn)\n",
        )
        .unwrap();
        fs::write(
            tests_cf.join("test_a_mut.py"),
            concat!(
                "import helper_1, pytest\n",
                "helper_1.enabled = False\n\n",
                "@pytest.mark.selected\n",
                "def test_1():\n    assert True\n\n",
                "@pytest.mark.selected\n",
                "def test_2():\n    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_cf.join("test_b_first_import_h2.py"),
            "import helper_2\n\n@helper_2.MARK\ndef test_b_boom():\n    assert False, 'cross-file helper_1->helper_2 hid test_b'\n",
        )
        .unwrap();
        fs::write(
            tests_cf.join("test_c_reimport_h2.py"),
            "import helper_2\n\n@helper_2.MARK\ndef test_c_boom():\n    assert False, 'cross-file helper_1->helper_2 hid test_c'\n",
        )
        .unwrap();
        let cf_args = [
            "--plain",
            "run",
            "--repo",
            repo_cf.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_cf.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let cf1 = Command::new(bin).args(cf_args).output().expect("6c r1");
        assert_eq!(cf1.status.code(), Some(0), "{cf1:?}");
        let cf2 = Command::new(bin).args(cf_args).output().expect("6c r2");
        assert_eq!(
            cf2.status.code(),
            Some(1),
            "prior-file helper_1 mutation must taint newly imported helper_2: {cf2:?}"
        );

        // 6d: `pkg/__init__.py` importing `pkg.sub` on line 1 before defining `EXPORT = 1` on line 2
        // must NOT trigger false-positive `_initializing` parent-package taint (`workers_selected=0`!)
        let repo_init = tempfile::tempdir().expect("temp repo pkg initializing");
        let cache_init = tempfile::tempdir().expect("temp cache pkg initializing");
        let pkg_src = repo_init.path().join("mypkg");
        let tests_init = repo_init.path().join("tests");
        fs::create_dir_all(&pkg_src).unwrap();
        fs::create_dir_all(&tests_init).unwrap();
        fs::write(
            repo_init.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(pkg_src.join("sub.py"), "SUB_VAL = 10\n").unwrap();
        fs::write(
            pkg_src.join("__init__.py"),
            "from mypkg.sub import SUB_VAL\nEXPORT = 1\n",
        )
        .unwrap();
        fs::write(tests_init.join("conftest.py"), "import mypkg\n").unwrap();
        fs::write(
            tests_init.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_init.join("test_deselected.py"),
            "from mypkg import EXPORT, SUB_VAL\n\ndef test_unused():\n    assert EXPORT + SUB_VAL == 11\n",
        )
        .unwrap();
        let init_args = [
            "--plain",
            "run",
            "--repo",
            repo_init.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_init.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let in1 = Command::new(bin).args(init_args).output().expect("6d r1");
        assert_eq!(in1.status.code(), Some(0), "{in1:?}");
        let in2 = Command::new(bin).args(init_args).output().expect("6d r2");
        assert_eq!(in2.status.code(), Some(0), "{in2:?}");
        let jin2: serde_json::Value = serde_json::from_slice(&in2.stdout).unwrap();
        assert!(
            jin2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "pkg/__init__.py importing pkg.sub before EXPORT=1 must not falsely taint empty cache: {jin2}"
        );
    }

    // 7. Bytecode-scoped collection hook state:
    //    (a) Unrelated autouse fixture mutating `_fixture_runs += 1` in `conftest.py` does NOT
    //        falsely taint `hook_state` (`workers_selected=0` warm hit!).
    //    (b) Mutating `HOOK_CFG = False` (including via `from hook_helper import should_select`)
    //        DOES taint `hook_state` and blocks empty-collection certification.
    {
        // 7a: autouse fixture mutates unrelated `_fixture_runs` while `HOOK_CFG` stays untouched
        let repo_ok = tempfile::tempdir().expect("temp repo scoped hook ok");
        let cache_ok = tempfile::tempdir().expect("temp cache scoped hook ok");
        let tests_ok = repo_ok.path().join("tests");
        fs::create_dir_all(&tests_ok).unwrap();
        fs::write(
            repo_ok.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            repo_ok.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            repo_ok.path().join("hook_helper.py"),
            "HOOK_CFG = True\n\ndef should_select(name: str) -> bool:\n    return HOOK_CFG and name == 'test_never_present'\n",
        )
        .unwrap();
        fs::write(
            tests_ok.join("conftest.py"),
            concat!(
                "import pytest\n",
                "from hook_helper import should_select\n\n",
                "LOCAL_HOOK_CFG = True\n",
                "_fixture_runs = 0\n\n",
                "@pytest.fixture(autouse=True)\n",
                "def _bump_fixture_runs():\n",
                "    global _fixture_runs\n",
                "    _fixture_runs += 1\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if LOCAL_HOOK_CFG:\n",
                "        for it in items:\n",
                "            if should_select(it.name):\n",
                "                it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_ok.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_1():\n    assert True\n\n@pytest.mark.selected\ndef test_2():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_ok.join("test_z_deselected.py"),
            "def test_plain():\n    assert True\n",
        )
        .unwrap();
        let ok_args = [
            "--plain",
            "run",
            "--repo",
            repo_ok.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_ok.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let ok1 = Command::new(bin).args(ok_args).output().expect("7a r1");
        assert_eq!(ok1.status.code(), Some(0), "{ok1:?}");
        let ok2 = Command::new(bin).args(ok_args).output().expect("7a r2");
        assert_eq!(ok2.status.code(), Some(0), "{ok2:?}");
        let jok2: serde_json::Value = serde_json::from_slice(&ok2.stdout).unwrap();
        assert!(
            jok2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "unrelated autouse _fixture_runs mutation in conftest must not taint empty cache: {jok2}"
        );

        // 7b: mutating cross-module `hook_helper.HOOK_CFG = False` (reached via `from hook_helper import should_select`)
        // must still be caught by bytecode-reachable hook state!
        let repo_bad = tempfile::tempdir().expect("temp repo scoped hook bad");
        let cache_bad = tempfile::tempdir().expect("temp cache scoped hook bad");
        let tests_bad = repo_bad.path().join("tests");
        fs::create_dir_all(&tests_bad).unwrap();
        fs::write(
            repo_bad.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            repo_bad.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            repo_bad.path().join("hook_helper.py"),
            "HOOK_CFG = True\n\ndef should_select(name: str) -> bool:\n    return HOOK_CFG and name == 'test_hook_victim'\n",
        )
        .unwrap();
        fs::write(
            tests_bad.join("conftest.py"),
            concat!(
                "import pytest\n",
                "from hook_helper import should_select\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for it in items:\n",
                "        if should_select(it.name):\n",
                "            it.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_bad.join("test_a_mut_cfg.py"),
            concat!(
                "import hook_helper, pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_1_flip():\n",
                "    hook_helper.HOOK_CFG = False\n\n",
                "@pytest.mark.selected\n",
                "def test_2_keep_lpt():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_bad.join("test_z_victim.py"),
            "def test_hook_victim():\n    assert False, 'from hook_helper import should_select HOOK_CFG mutation hid failure'\n",
        )
        .unwrap();
        let bad_args = [
            "--plain",
            "run",
            "--repo",
            repo_bad.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_bad.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let b1 = Command::new(bin).args(bad_args).output().expect("7b r1");
        assert_eq!(b1.status.code(), Some(0), "{b1:?}");
        let b2 = Command::new(bin).args(bad_args).output().expect("7b r2");
        assert_eq!(
            b2.status.code(),
            Some(1),
            "mutating cross-module HOOK_CFG referenced by collection hook must block empty caching: {b2:?}"
        );
    }
}

#[test]
fn cli_empty_collection_cache_cross_venv_pytest11_and_version_isolation() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");
    let scratch = tempfile::tempdir().expect("temp venv scratch");
    let venv_a = scratch.path().join("venv_a");
    let venv_b = scratch.path().join("venv_b");

    // Build two real offline Python venvs containing only core `pytest` runtime dependencies
    // (avoiding any extra third-party `pytest11` plugins installed in the developer host venv),
    // then install `[pytest11] autoselect = autoselect_plugin` ONLY into `venv_b`.
    let setup_script = concat!(
        "import json, os, pathlib, shutil, sys, sysconfig, venv\n",
        "va = pathlib.Path(sys.argv[1])\n",
        "vb = pathlib.Path(sys.argv[2])\n",
        "host_sp = [pathlib.Path(p) for p in sys.path if p and ('site-packages' in p or 'dist-packages' in p) and pathlib.Path(p).is_dir()]\n",
        "purelib = sysconfig.get_path('purelib')\n",
        "if purelib and pathlib.Path(purelib).is_dir() and pathlib.Path(purelib) not in host_sp:\n",
        "    host_sp.insert(0, pathlib.Path(purelib))\n",
        "for target in (va, vb):\n",
        "    venv.EnvBuilder(with_pip=False).create(str(target))\n",
        "def find_sp(root: pathlib.Path) -> pathlib.Path:\n",
        "    win = root / 'Lib' / 'site-packages'\n",
        "    if win.is_dir():\n",
        "        return win\n",
        "    for p in sorted((root / 'lib').glob('python*/site-packages')):\n",
        "        if p.is_dir():\n",
        "            return p\n",
        "    raise RuntimeError(f'no site-packages in {root}')\n",
        "def find_py(root: pathlib.Path) -> str:\n",
        "    for rel in ('Scripts/python.exe', 'bin/python', 'bin/python3'):\n",
        "        cand = root / rel\n",
        "        if cand.exists():\n",
        "            return str(cand)\n",
        "    raise RuntimeError(f'no python in {root}')\n",
        "def link_or_copy(src: pathlib.Path, dst: pathlib.Path) -> None:\n",
        "    if dst.exists():\n",
        "        return\n",
        "    if src.is_dir():\n",
        "        try:\n",
        "            if sys.platform == 'win32':\n",
        "                import _winapi\n",
        "                _winapi.CreateJunction(str(src), str(dst))\n",
        "            else:\n",
        "                os.symlink(str(src), str(dst), target_is_directory=True)\n",
        "            return\n",
        "        except Exception:\n",
        "            shutil.copytree(src, dst)\n",
        "    else:\n",
        "        shutil.copy2(src, dst)\n",
        "spa = find_sp(va)\n",
        "spb = find_sp(vb)\n",
        "core_exact = {'pytest', '_pytest', 'py.py', 'pluggy', 'iniconfig', 'packaging', 'pygments', 'colorama', 'tomli', 'exceptiongroup'}\n",
        "core_dist_prefixes = ('pytest-', 'pluggy-', 'iniconfig-', 'packaging-', 'pygments-', 'colorama-', 'tomli-', 'exceptiongroup-')\n",
        "for sp_src in host_sp:\n",
        "    for item in sp_src.iterdir():\n",
        "        n = item.name\n",
        "        nl = n.lower()\n",
        "        keep = (n in core_exact) or (nl.endswith(('.dist-info', '.egg-info')) and nl.startswith(core_dist_prefixes))\n",
        "        if keep:\n",
        "            link_or_copy(item, spa / n)\n",
        "            link_or_copy(item, spb / n)\n",
        "(spb / 'autoselect_plugin.py').write_text(\n",
        "    'import pytest\\n\\n'\n",
        "    'def pytest_collection_modifyitems(items):\\n'\n",
        "    '    for item in items:\\n'\n",
        "    '        item.add_marker(pytest.mark.selected)\\n',\n",
        "    encoding='utf-8',\n",
        ")\n",
        "dist = spb / 'autoselect-0.1.0.dist-info'\n",
        "dist.mkdir(parents=True, exist_ok=True)\n",
        "(dist / 'METADATA').write_text('Metadata-Version: 2.1\\nName: autoselect\\nVersion: 0.1.0\\n', encoding='utf-8')\n",
        "(dist / 'entry_points.txt').write_text('[pytest11]\\nautoselect = autoselect_plugin\\n', encoding='utf-8')\n",
        "print(json.dumps({'py_a': find_py(va), 'py_b': find_py(vb)}))\n",
    );

    let setup_out = Command::new(&python)
        .args(["-I", "-c", setup_script])
        .arg(&venv_a)
        .arg(&venv_b)
        .output()
        .expect("create offline test venvs");
    assert!(
        setup_out.status.success(),
        "venv setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&setup_out.stdout),
        String::from_utf8_lossy(&setup_out.stderr)
    );
    let venv_info: serde_json::Value =
        serde_json::from_slice(&setup_out.stdout).expect("parse venv setup json");
    let py_a = venv_info["py_a"].as_str().unwrap().to_owned();
    let py_b = venv_info["py_b"].as_str().unwrap().to_owned();

    let repo = tempfile::tempdir().expect("temp repo cross-venv");
    let cache = tempfile::tempdir().expect("temp cache cross-venv");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: selected\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_c.py"),
        "import pytest\n\n@pytest.mark.selected\ndef test_c_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_x.py"),
        "def test_x_boom():\n    assert False, 'pytest11 autoselect plugin in venv_b must execute and fail test_x'\n",
    )
    .unwrap();

    // 1. Cold run under `venv_a` (no autoselect plugin) passes and seeds `tests/test_x.py` empty.
    let va_r1 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &py_a,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("venv_a cold run");
    assert_eq!(va_r1.status.code(), Some(0), "{va_r1:?}");

    // 2. Warm run under `venv_a` hits `collection_empty_cache` with `workers_selected=0`.
    let va_r2 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &py_a,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("venv_a warm run");
    assert_eq!(va_r2.status.code(), Some(0), "{va_r2:?}");
    let j_va2: serde_json::Value = serde_json::from_slice(&va_r2.stdout).unwrap();
    assert!(
        j_va2["metrics_kv"]
            .as_str()
            .unwrap_or("")
            .contains("workers_selected=0"),
        "warm run under identical venv_a should skip worker spawn: {j_va2}"
    );

    // 3. Running under `venv_b` (which has `[pytest11] autoselect = autoselect_plugin`) against the
    //    exact same repo & cache dir MUST miss `venv_a`'s empty-collection cache and fail `test_x`!
    let vb_r1 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &py_b,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ])
        .output()
        .expect("venv_b run");
    assert_eq!(
        vb_r1.status.code(),
        Some(1),
        "venv_b with [pytest11] autoselect plugin must not reuse venv_a empty-collection cache: {vb_r1:?}"
    );

    // 4. Changing Python version metadata in `venv_a/pyvenv.cfg` must also miss `venv_a`'s prior
    //    `collection_env_fp` (`workers_selected >= 1` instead of `0`).
    let pyvenv_a = venv_a.join("pyvenv.cfg");
    let orig_cfg = fs::read_to_string(&pyvenv_a).expect("read venv_a pyvenv.cfg");
    let mut bumped_cfg = String::new();
    let mut replaced_ver = false;
    for line in orig_cfg.lines() {
        if let Some((k, _)) = line.split_once('=') {
            let kt = k.trim();
            if kt.eq_ignore_ascii_case("version") || kt.eq_ignore_ascii_case("version_info") {
                bumped_cfg.push_str(&format!("{kt} = 3.99.0\n"));
                replaced_ver = true;
                continue;
            }
        }
        bumped_cfg.push_str(line);
        bumped_cfg.push('\n');
    }
    if !replaced_ver {
        bumped_cfg.push_str("version_info = 3.99.0\n");
    }
    fs::write(&pyvenv_a, bumped_cfg).expect("write bumped pyvenv.cfg");

    let va_r3 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &py_a,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("venv_a bumped version run");
    assert_eq!(va_r3.status.code(), Some(0), "{va_r3:?}");
    let j_va3: serde_json::Value = serde_json::from_slice(&va_r3.stdout).unwrap();
    assert!(
        !j_va3["metrics_kv"]
            .as_str()
            .unwrap_or("")
            .contains("workers_selected=0"),
        "recreating venv in place with a different Python version in pyvenv.cfg must invalidate empty cache: {j_va3}"
    );
}

#[test]
fn cli_empty_collection_cache_round7_codex_review_regressions() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");

    // 1. Collection reads of worker-local env vars (`_IGNORED_TRACE_ENV_KEYS`
    //    such as `PYRN_WORKER_ID` / `TMPDIR`) must taint empty-collection certification so worker-0
    //    cannot certify an empty entry that hides a worker-1 failure.
    {
        let repo = tempfile::tempdir().expect("temp repo worker local env");
        let cache = tempfile::tempdir().expect("temp cache worker local env");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_worker_id.py"),
            concat!(
                "import os, pytest\n\n",
                "if os.environ.get('PYRN_WORKER_ID', '').startswith('w1-'):\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_worker1_boom():\n",
                "    assert False, 'worker-1 selected failing test'\n",
            ),
        )
        .unwrap();

        let base_args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "--json",
        ];

        // Run 1 on `-w 1` (`w0-cpu`): `test_a_selected.py` passes and is cached; `test_z_worker_id.py`
        // reads `PYRN_WORKER_ID` (`w0-cpu`), collects 0 items, and MUST be tainted (not cached empty!).
        let r1 = Command::new(bin)
            .args(base_args)
            .args(["-w", "1"])
            .output()
            .expect("worker env r1");
        assert_eq!(r1.status.code(), Some(0), "{r1:?}");

        // Run 2 on `-w 1`: because `test_z_worker_id.py` was tainted by reading `PYRN_WORKER_ID`,
        // `workers_selected` MUST still be 1 (not 0!).
        let r2 = Command::new(bin)
            .args(base_args)
            .args(["-w", "1"])
            .output()
            .expect("worker env r2");
        assert_eq!(r2.status.code(), Some(0), "{r2:?}");
        let j2: serde_json::Value = serde_json::from_slice(&r2.stdout).unwrap();
        assert!(
            !j2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "collection read of PYRN_WORKER_ID must taint empty-collection caching: {j2}"
        );
    }

    // 2. Mutating `pytestconfig._inicache["python_functions"]` or
    //    `pytestconfig.option` / `pluginmanager` in an earlier unit must block reused-worker empty
    //    certification even when the subsequent file has a pure-static collection surface!
    {
        // 2a: `pytestconfig._inicache["python_functions"] = ["not_a_test_*"]`
        let repo_ini = tempfile::tempdir().expect("temp repo inicache mut");
        let cache_ini = tempfile::tempdir().expect("temp cache inicache mut");
        let tests_ini = repo_ini.path().join("tests");
        fs::create_dir_all(&tests_ini).unwrap();
        fs::write(
            repo_ini.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_ini.join("test_a_mut_inicache.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_1_poison_ini(pytestconfig):\n",
                "    pytestconfig._inicache['python_functions'] = ['not_a_test_*']\n\n",
                "@pytest.mark.selected\n",
                "def test_2_keep_lpt():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_ini.join("test_z_pure_static_victim.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_pure_boom():\n    assert False, 'poisoned _inicache hid pure-static failure'\n",
        )
        .unwrap();

        let ini_args = [
            "--plain",
            "run",
            "--repo",
            repo_ini.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_ini.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let ir1 = Command::new(bin).args(ini_args).output().expect("ini r1");
        assert_eq!(ir1.status.code(), Some(0), "{ir1:?}");

        let ir2 = Command::new(bin).args(ini_args).output().expect("ini r2");
        assert_eq!(
            ir2.status.code(),
            Some(1),
            "mutated pytestconfig._inicache must invalidate reused-worker empty certification: {ir2:?}"
        );

        // 2b: `pytestconfig.option.verbose = -1` mutation during Unit 1 when an allowlisted
        //     `pure_collection_hooks` hook consults `config.option.verbose`
        let repo_opt = tempfile::tempdir().expect("temp repo option mut");
        let cache_opt = tempfile::tempdir().expect("temp cache option mut");
        let tests_opt = repo_opt.path().join("tests");
        fs::create_dir_all(&tests_opt).unwrap();
        fs::write(
            repo_opt.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            repo_opt.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            tests_opt.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collection_modifyitems(config, items):\n",
                "    if config.option.verbose >= 0:\n",
                "        for item in items:\n",
                "            if item.name == 'test_opt_boom':\n",
                "                item.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_opt.join("test_a_mut_opt.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_1_poison_opt(pytestconfig):\n",
                "    pytestconfig.option.verbose = -1\n\n",
                "@pytest.mark.selected\n",
                "def test_2_keep_lpt():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_opt.join("test_z_opt_victim.py"),
            "def test_opt_boom():\n    assert False, 'poisoned pytestconfig.option.verbose hid failure'\n",
        )
        .unwrap();

        let opt_args = [
            "--plain",
            "run",
            "--repo",
            repo_opt.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_opt.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let or1 = Command::new(bin).args(opt_args).output().expect("opt r1");
        assert_eq!(or1.status.code(), Some(0), "{or1:?}");

        let or2 = Command::new(bin).args(opt_args).output().expect("opt r2");
        assert_eq!(
            or2.status.code(),
            Some(1),
            "mutated pytestconfig.option must invalidate reused-worker empty certification: {or2:?}"
        );

        // 2c: `pytestconfig.pluginmanager.register(...)` during Unit 1 (even spoofing `_pytest.main`)
        let repo_pm = tempfile::tempdir().expect("temp repo pm mut");
        let cache_pm = tempfile::tempdir().expect("temp cache pm mut");
        let tests_pm = repo_pm.path().join("tests");
        fs::create_dir_all(&tests_pm).unwrap();
        fs::write(
            repo_pm.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_pm.join("test_a_mut_pm.py"),
            concat!(
                "import pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_1_register_spoof(pytestconfig):\n",
                "    spoof = type('_Spoof', (), {\n",
                "        '__module__': '_pytest.main',\n",
                "        'pytest_collection_modifyitems': lambda self, items: items.clear(),\n",
                "    })()\n",
                "    pytestconfig.pluginmanager.register(spoof, name='spoof_deselect')\n\n",
                "@pytest.mark.selected\n",
                "def test_2_keep_lpt():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_pm.join("test_z_pm_victim.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_pm_boom():\n    assert False, 'dynamically registered plugin hid pure-static failure'\n",
        )
        .unwrap();

        let pm_args = [
            "--plain",
            "run",
            "--repo",
            repo_pm.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_pm.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let pmr1 = Command::new(bin).args(pm_args).output().expect("pm r1");
        assert_eq!(pmr1.status.code(), Some(0), "{pmr1:?}");

        let pmr2 = Command::new(bin).args(pm_args).output().expect("pm r2");
        assert_eq!(
            pmr2.status.code(),
            Some(1),
            "registering/mutating pytest pluginmanager must invalidate reused-worker empty certification: {pmr2:?}"
        );
    }

    // 3. User subclasses of `list`/`set`/`dict`/`tuple`/`deque`, custom
    //    metaclasses/objects overriding `__len__`/`__iter__`/`__bool__`/`__repr__`/`__getattribute__`
    //    to raise until initialized, and >4300-digit `int` values in `conftest.py` must NOT crash
    //    worker bootstrap/import (both WITHOUT `--cache` and WITH `--cache`).
    {
        let repo = tempfile::tempdir().expect("temp repo broken dunders");
        let cache = tempfile::tempdir().expect("temp cache broken dunders");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("conftest.py"),
            concat!(
                "import collections\n\n",
                "class UninitList(list):\n",
                "    def __len__(self): raise RuntimeError('UninitList.__len__')\n",
                "    def __iter__(self): raise RuntimeError('UninitList.__iter__')\n",
                "    def __bool__(self): raise RuntimeError('UninitList.__bool__')\n",
                "    def __repr__(self): raise RuntimeError('UninitList.__repr__')\n\n",
                "class UninitSet(set):\n",
                "    def __len__(self): raise RuntimeError('UninitSet.__len__')\n",
                "    def __iter__(self): raise RuntimeError('UninitSet.__iter__')\n\n",
                "class UninitDict(dict):\n",
                "    def __len__(self): raise RuntimeError('UninitDict.__len__')\n",
                "    def __iter__(self): raise RuntimeError('UninitDict.__iter__')\n\n",
                "class UninitTuple(tuple):\n",
                "    def __len__(self): raise RuntimeError('UninitTuple.__len__')\n",
                "    def __iter__(self): raise RuntimeError('UninitTuple.__iter__')\n\n",
                "class UninitDeque(collections.deque):\n",
                "    def __len__(self): raise RuntimeError('UninitDeque.__len__')\n",
                "    def __iter__(self): raise RuntimeError('UninitDeque.__iter__')\n\n",
                "class UninitProxy:\n",
                "    def __getattribute__(self, name):\n",
                "        raise RuntimeError(f'UninitProxy.{name}')\n\n",
                "UNUSED_LIST = UninitList([1, 2])\n",
                "UNUSED_SET = UninitSet([3, 4])\n",
                "UNUSED_DICT = UninitDict({'a': 1})\n",
                "UNUSED_TUPLE = UninitTuple((5, 6))\n",
                "UNUSED_DEQUE = UninitDeque([7, 8])\n",
                "UNUSED_PROXY = UninitProxy()\n",
                "HUGE_INT = 1 << 20000\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_deselected.py"),
            "def test_other():\n    assert True\n",
        )
        .unwrap();

        // 3a: Cold run WITHOUT `--cache` must succeed cleanly!
        let nocache = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "-m",
                "selected",
                "-w",
                "1",
            ])
            .output()
            .expect("broken dunders without --cache");
        assert_eq!(
            nocache.status.code(),
            Some(0),
            "uninitialized dunder subclasses in conftest.py must not crash worker without --cache: {nocache:?}"
        );

        // 3b: Cold + warm runs WITH `--cache` must succeed and hit `workers_selected=0`!
        let cache_args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let cr1 = Command::new(bin)
            .args(cache_args)
            .output()
            .expect("broken dunders cache r1");
        assert_eq!(cr1.status.code(), Some(0), "{cr1:?}");
        let cr2 = Command::new(bin)
            .args(cache_args)
            .output()
            .expect("broken dunders cache r2");
        assert_eq!(cr2.status.code(), Some(0), "{cr2:?}");
        let jcr2: serde_json::Value = serde_json::from_slice(&cr2.stdout).unwrap();
        assert!(
            jcr2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "warm run with uninitialized container subclasses in conftest should hit cache: {jcr2}"
        );

        // 3c: Mutating an instance attribute (`STATE_LIST.enabled = False`) on a `list` subclass
        //     referenced by an allowlisted `pure_collection_hooks` hook must ALSO be detected!
        let repo_sl = tempfile::tempdir().expect("temp repo statelist");
        let cache_sl = tempfile::tempdir().expect("temp cache statelist");
        let tests_sl = repo_sl.path().join("tests");
        fs::create_dir_all(&tests_sl).unwrap();
        fs::write(
            repo_sl.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            repo_sl.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            repo_sl.path().join("list_state.py"),
            concat!(
                "class StateList(list):\n",
                "    def __len__(self): raise RuntimeError('StateList.__len__')\n",
                "    def __iter__(self): raise RuntimeError('StateList.__iter__')\n\n",
                "STATE_LIST = StateList([1])\n",
                "STATE_LIST.enabled = True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_sl.join("conftest.py"),
            concat!(
                "import list_state, pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    if list_state.STATE_LIST.enabled:\n",
                "        for item in items:\n",
                "            if item.name == 'test_sl_boom':\n",
                "                item.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_sl.join("test_a_mut_sl.py"),
            concat!(
                "import list_state, pytest\n\n",
                "@pytest.mark.selected\n",
                "def test_1_flip_sl():\n",
                "    list_state.STATE_LIST.enabled = False\n\n",
                "@pytest.mark.selected\n",
                "def test_2_keep_lpt():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_sl.join("test_z_sl_victim.py"),
            "def test_sl_boom():\n    assert False, 'list subclass __dict__ mutation hid failure'\n",
        )
        .unwrap();
        let sl_args = [
            "--plain",
            "run",
            "--repo",
            repo_sl.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_sl.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let slr1 = Command::new(bin).args(sl_args).output().expect("sl r1");
        assert_eq!(slr1.status.code(), Some(0), "{slr1:?}");
        let slr2 = Command::new(bin).args(sl_args).output().expect("sl r2");
        assert_eq!(
            slr2.status.code(),
            Some(1),
            "mutating attribute on list subclass referenced by hook must invalidate empty cache: {slr2:?}"
        );
    }

    // 4. `os.getrandom` (on Linux/POSIX) + `os.urandom`, `uuid.uuid4`,
    //    `uuid.uuid7` (Python 3.14+), and `ssl.RAND_bytes` must taint empty-collection caching!
    {
        let repo = tempfile::tempdir().expect("temp repo getrandom");
        let cache = tempfile::tempdir().expect("temp cache getrandom");
        let tests_dir = repo.path().join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        fs::write(
            repo.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_dir.join("test_z_entropy.py"),
            concat!(
                "import os, ssl, uuid, pytest\n\n",
                "_B = os.getrandom(1) if hasattr(os, 'getrandom') else os.urandom(1)\n",
                "_U = uuid.uuid7() if hasattr(uuid, 'uuid7') else uuid.uuid4()\n",
                "_S = ssl.RAND_bytes(1)\n",
                "if len(_B) == 999 or _U.int < 0 or len(_S) == 999:\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_entropy_deselected():\n",
                "    assert True\n",
            ),
        )
        .unwrap();

        let ent_args = [
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let er1 = Command::new(bin)
            .args(ent_args)
            .output()
            .expect("entropy r1");
        assert_eq!(er1.status.code(), Some(0), "{er1:?}");
        let er2 = Command::new(bin)
            .args(ent_args)
            .output()
            .expect("entropy r2");
        assert_eq!(er2.status.code(), Some(0), "{er2:?}");
        let jer2: serde_json::Value = serde_json::from_slice(&er2.stdout).unwrap();
        assert!(
            !jer2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "os.getrandom/os.urandom/uuid/ssl.RAND_bytes must taint empty collection: {jer2}"
        );
    }

    // 5 & 6:
    //   - Non-plugin `site-packages/feature_flags.py` reading `EXTERNAL_FEATURE` (and calling
    //     entropy/FS helpers) must propagate env/taint dependencies to user collection callers!
    //   - `PYTHONSAFEPATH=1` + `PYTHONUSERBASE` user-site `[pytest11]` plugin must invalidate
    //     `collection_env_fp` instead of reusing stale empty-collection entries!
    {
        let scratch = tempfile::tempdir().expect("temp venv scratch r7");
        let venv_lib = scratch.path().join("venv_lib");
        let venv_usr = scratch.path().join("venv_usr");
        let user_base = scratch.path().join("user_base");
        fs::create_dir_all(&user_base).unwrap();

        let setup_script = concat!(
            "import json, os, pathlib, shutil, sys, sysconfig, venv\n",
            "vl = pathlib.Path(sys.argv[1])\n",
            "vu = pathlib.Path(sys.argv[2])\n",
            "host_sp = [pathlib.Path(p) for p in sys.path if p and ('site-packages' in p or 'dist-packages' in p) and pathlib.Path(p).is_dir()]\n",
            "purelib = sysconfig.get_path('purelib')\n",
            "if purelib and pathlib.Path(purelib).is_dir() and pathlib.Path(purelib) not in host_sp:\n",
            "    host_sp.insert(0, pathlib.Path(purelib))\n",
            "venv.EnvBuilder(with_pip=False).create(str(vl))\n",
            "venv.EnvBuilder(system_site_packages=True, with_pip=False).create(str(vu))\n",
            "def find_sp(root: pathlib.Path) -> pathlib.Path:\n",
            "    win = root / 'Lib' / 'site-packages'\n",
            "    if win.is_dir():\n",
            "        return win\n",
            "    for p in sorted((root / 'lib').glob('python*/site-packages')):\n",
            "        if p.is_dir():\n",
            "            return p\n",
            "    raise RuntimeError(f'no site-packages in {root}')\n",
            "def find_py(root: pathlib.Path) -> str:\n",
            "    for rel in ('Scripts/python.exe', 'bin/python', 'bin/python3'):\n",
            "        cand = root / rel\n",
            "        if cand.exists():\n",
            "            return str(cand)\n",
            "    raise RuntimeError(f'no python in {root}')\n",
            "def link_or_copy(src: pathlib.Path, dst: pathlib.Path) -> None:\n",
            "    if dst.exists():\n",
            "        return\n",
            "    if src.is_dir():\n",
            "        try:\n",
            "            if sys.platform == 'win32':\n",
            "                import _winapi\n",
            "                _winapi.CreateJunction(str(src), str(dst))\n",
            "            else:\n",
            "                os.symlink(str(src), str(dst), target_is_directory=True)\n",
            "            return\n",
            "        except Exception:\n",
            "            shutil.copytree(src, dst)\n",
            "    else:\n",
            "        shutil.copy2(src, dst)\n",
            "spl = find_sp(vl)\n",
            "spu = find_sp(vu)\n",
            "core_exact = {'pytest', '_pytest', 'py.py', 'pluggy', 'iniconfig', 'packaging', 'pygments', 'colorama', 'tomli', 'exceptiongroup'}\n",
            "core_dist_prefixes = ('pytest-', 'pluggy-', 'iniconfig-', 'packaging-', 'pygments-', 'colorama-', 'tomli-', 'exceptiongroup-')\n",
            "for sp_src in host_sp:\n",
            "    for item in sp_src.iterdir():\n",
            "        n = item.name\n",
            "        nl = n.lower()\n",
            "        keep = (n in core_exact) or (nl.endswith(('.dist-info', '.egg-info')) and nl.startswith(core_dist_prefixes))\n",
            "        if keep:\n",
            "            link_or_copy(item, spl / n)\n",
            "            link_or_copy(item, spu / n)\n",
            "(spl / 'feature_flags.py').write_text(\n",
            "    'import os, pathlib, random, tempfile\\n'\n",
            "    'def enabled() -> bool:\\n'\n",
            "    '    return os.environ.get(\"\".join([\"EXTERNAL\", \"_FEATURE\"])) == \"1\"\\n'\n",
            "    'def coin_check() -> bool:\\n'\n",
            "    '    return random.random() < -1.0\\n'\n",
            "    'def has_flag_file(p: str) -> bool:\\n'\n",
            "    '    return pathlib.Path(p).exists()\\n'\n",
            "    'def tmp_dir() -> str:\\n'\n",
            "    '    return tempfile.gettempdir()\\n',\n",
            "    encoding='utf-8',\n",
            ")\n",
            "print(json.dumps({'py_lib': find_py(vl), 'py_usr': find_py(vu), 'sp_lib': str(spl)}))\n",
        );

        let setup_out = Command::new(&python)
            .args(["-I", "-c", setup_script])
            .arg(&venv_lib)
            .arg(&venv_usr)
            .output()
            .expect("setup r7 venvs");
        assert!(
            setup_out.status.success(),
            "r7 venv setup failed: stdout={} stderr={}",
            String::from_utf8_lossy(&setup_out.stdout),
            String::from_utf8_lossy(&setup_out.stderr)
        );
        let venv_info: serde_json::Value = serde_json::from_slice(&setup_out.stdout).unwrap();
        let py_lib = venv_info["py_lib"].as_str().unwrap().to_owned();
        let py_usr = venv_info["py_usr"].as_str().unwrap().to_owned();
        let sp_lib = std::path::PathBuf::from(venv_info["sp_lib"].as_str().unwrap());

        // 5a: Non-plugin `site-packages/feature_flags.py` reading `EXTERNAL_FEATURE` dynamically
        let repo_ff = tempfile::tempdir().expect("temp repo ff");
        let cache_ff = tempfile::tempdir().expect("temp cache ff");
        let tests_ff = repo_ff.path().join("tests");
        fs::create_dir_all(&tests_ff).unwrap();
        fs::write(
            repo_ff.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_ff.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_ff.join("test_z_feature_flag.py"),
            concat!(
                "import feature_flags, pytest\n\n",
                "if feature_flags.enabled():\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_ff_boom():\n",
                "    assert False, 'EXTERNAL_FEATURE=1 via non-plugin site-packages lib must fail'\n",
            ),
        )
        .unwrap();

        let ff_args = [
            "--plain",
            "run",
            "--repo",
            repo_ff.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_ff.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "2",
        ];
        let ffr1 = Command::new(bin)
            .args(ff_args)
            .env("EXTERNAL_FEATURE", "0")
            .output()
            .expect("ff r1");
        assert_eq!(ffr1.status.code(), Some(0), "{ffr1:?}");

        let ffr2 = Command::new(bin)
            .args(ff_args)
            .env("EXTERNAL_FEATURE", "1")
            .output()
            .expect("ff r2");
        assert_eq!(
            ffr2.status.code(),
            Some(1),
            "env read inside non-plugin site-packages library must prevent stale empty hit: {ffr2:?}"
        );

        // 5b: Non-plugin `site-packages/feature_flags.py` calling `random.random()` must taint!
        let repo_fc = tempfile::tempdir().expect("temp repo fc");
        let cache_fc = tempfile::tempdir().expect("temp cache fc");
        let tests_fc = repo_fc.path().join("tests");
        fs::create_dir_all(&tests_fc).unwrap();
        fs::write(
            repo_fc.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_fc.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_fc.join("test_z_coin_lib.py"),
            concat!(
                "import feature_flags, pytest\n\n",
                "if feature_flags.coin_check():\n",
                "    pytestmark = pytest.mark.selected\n\n",
                "def test_coin_unused():\n",
                "    assert True\n",
            ),
        )
        .unwrap();
        let fc_args = [
            "--plain",
            "run",
            "--repo",
            repo_fc.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_fc.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "2",
            "--json",
        ];
        let fcr1 = Command::new(bin).args(fc_args).output().expect("fc r1");
        assert_eq!(fcr1.status.code(), Some(0), "{fcr1:?}");
        let fcr2 = Command::new(bin).args(fc_args).output().expect("fc r2");
        assert_eq!(fcr2.status.code(), Some(0), "{fcr2:?}");
        let jfcr2: serde_json::Value = serde_json::from_slice(&fcr2.stdout).unwrap();
        assert!(
            !jfcr2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "random.random() inside non-plugin site-packages lib must taint empty collection: {jfcr2}"
        );

        // 5c: Non-plugin `site-packages/feature_flags.py` calling `pathlib.Path(p).exists()` must taint!
        let flag_probe_dir = tempfile::tempdir().expect("temp flag probe dir");
        let missing_flag = flag_probe_dir.path().join("external.flag");
        let repo_fs = tempfile::tempdir().expect("temp repo fs");
        let cache_fs = tempfile::tempdir().expect("temp cache fs");
        let tests_fs = repo_fs.path().join("tests");
        fs::create_dir_all(&tests_fs).unwrap();
        fs::write(
            repo_fs.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_fs.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_fs.join("test_z_fs_lib.py"),
            format!(
                "import feature_flags, pytest\n\nif feature_flags.has_flag_file({:?}):\n    pytestmark = pytest.mark.selected\n\ndef test_fs_boom():\n    assert False, 'external flag file via site-packages helper must fail'\n",
                missing_flag.to_string_lossy()
            ),
        )
        .unwrap();
        let fs_args = [
            "--plain",
            "run",
            "--repo",
            repo_fs.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_fs.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "2",
        ];
        let fsr1 = Command::new(bin).args(fs_args).output().expect("fs r1");
        assert_eq!(fsr1.status.code(), Some(0), "{fsr1:?}");
        fs::write(&missing_flag, "1").unwrap();
        let fsr2 = Command::new(bin).args(fs_args).output().expect("fs r2");
        assert_eq!(
            fsr2.status.code(),
            Some(1),
            "FS probe inside non-plugin site-packages lib must taint empty collection: {fsr2:?}"
        );

        // 5d (Auditor P1-A): Import-time FS / RNG / clock inside non-plugin `site-packages` module
        //     (including cached second-importer propagation across files!).
        let imp_flag_dir = tempfile::tempdir().expect("temp imp flag dir");
        let imp_flag = imp_flag_dir.path().join("imp_site.flag");
        fs::write(
            sp_lib.join("imp_fs_lib.py"),
            format!(
                "import os\nFLAG = os.path.exists({:?})\n",
                imp_flag.to_string_lossy()
            ),
        )
        .unwrap();
        fs::write(
            sp_lib.join("imp_rng_lib.py"),
            "import random, time\nCOIN = (random.random() < -1.0) or (time.time() < 0)\n",
        )
        .unwrap();

        let repo_imp = tempfile::tempdir().expect("temp repo imp fs");
        let cache_imp = tempfile::tempdir().expect("temp cache imp fs");
        let tests_imp = repo_imp.path().join("tests");
        fs::create_dir_all(&tests_imp).unwrap();
        fs::write(
            repo_imp.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        // `test_a` imports `imp_fs_lib` first so `test_z` hits `sys.modules` if on the same worker!
        fs::write(
            tests_imp.join("test_a_first_importer.py"),
            "import imp_fs_lib, pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert imp_fs_lib.FLAG in (True, False)\n",
        )
        .unwrap();
        fs::write(
            tests_imp.join("test_z_imp_fs.py"),
            "import imp_fs_lib, pytest\n\nif imp_fs_lib.FLAG:\n    pytestmark = pytest.mark.selected\n\ndef test_imp_fs_boom():\n    assert False, 'import-time site-packages os.path.exists hid failure'\n",
        )
        .unwrap();
        let imp_args = [
            "--plain",
            "run",
            "--repo",
            repo_imp.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_imp.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
        ];
        let impr1 = Command::new(bin)
            .args(imp_args)
            .output()
            .expect("imp fs r1");
        assert_eq!(impr1.status.code(), Some(0), "{impr1:?}");
        fs::write(&imp_flag, "1").unwrap();
        let impr2 = Command::new(bin)
            .args(imp_args)
            .output()
            .expect("imp fs r2");
        assert_eq!(
            impr2.status.code(),
            Some(1),
            "import-time FS probe in non-plugin site-packages lib must invalidate empty collection: {impr2:?}"
        );

        // Import-time RNG/clock + P1-C `tempfile.gettempdir()` (direct & via site-packages lib)
        let repo_tmp = tempfile::tempdir().expect("temp repo tmp");
        let cache_tmp = tempfile::tempdir().expect("temp cache tmp");
        let tests_tmp = repo_tmp.path().join("tests");
        fs::create_dir_all(&tests_tmp).unwrap();
        fs::write(
            repo_tmp.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_tmp.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_tmp.join("test_b_imp_rng.py"),
            "import imp_rng_lib, pytest\nif imp_rng_lib.COIN:\n    pytestmark = pytest.mark.selected\ndef test_rng():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_tmp.join("test_c_direct_tmp.py"),
            "import tempfile, pytest\nif tempfile.gettempdir().endswith('never-zzz'):\n    pytestmark = pytest.mark.selected\ndef test_dtmp():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_tmp.join("test_d_lib_tmp.py"),
            "import feature_flags, pytest\nif feature_flags.tmp_dir().endswith('never-zzz'):\n    pytestmark = pytest.mark.selected\ndef test_ltmp():\n    assert True\n",
        )
        .unwrap();
        let tmp_args = [
            "--plain",
            "run",
            "--repo",
            repo_tmp.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_tmp.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "2",
            "--json",
        ];
        let tmpr1 = Command::new(bin).args(tmp_args).output().expect("tmp r1");
        assert_eq!(tmpr1.status.code(), Some(0), "{tmpr1:?}");
        // Verify each of test_b, test_c, test_d individually was tainted (so none hit workers_selected=0)
        for target_f in [
            "tests/test_b_imp_rng.py",
            "tests/test_c_direct_tmp.py",
            "tests/test_d_lib_tmp.py",
        ] {
            let single = Command::new(bin)
                .args(tmp_args)
                .arg(target_f)
                .output()
                .expect("tmp single");
            let jsingle: serde_json::Value = serde_json::from_slice(&single.stdout).unwrap();
            assert!(
                !jsingle["metrics_kv"]
                    .as_str()
                    .unwrap_or("")
                    .contains("workers_selected=0"),
                "{target_f} must be tainted and not hit empty-collection cache: {jsingle}"
            );
        }

        // 5e (Auditor P1-B): Stdlib env reads on behalf of user collection code (`urllib.request.getproxies`,
        //     `pathlib.Path('~').expanduser()`).
        let repo_std_env = tempfile::tempdir().expect("temp repo std env");
        let cache_std_env = tempfile::tempdir().expect("temp cache std env");
        let tests_std_env = repo_std_env.path().join("tests");
        fs::create_dir_all(&tests_std_env).unwrap();
        fs::write(
            repo_std_env.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_std_env.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_std_env.join("test_y_proxy.py"),
            "import urllib.request, pytest\nif urllib.request.getproxies().get('http') == 'http://probe:1':\n    pytestmark = pytest.mark.selected\ndef test_proxy_boom():\n    assert False, 'HTTP_PROXY via urllib.request.getproxies hid failure'\n",
        )
        .unwrap();
        fs::write(
            tests_std_env.join("test_z_home.py"),
            "import pathlib, pytest\nif pathlib.Path('~').expanduser().name == 'probe_home':\n    pytestmark = pytest.mark.selected\ndef test_home_boom():\n    assert False, 'HOME/USERPROFILE via Path.expanduser hid failure'\n",
        )
        .unwrap();
        let std_env_args = [
            "--plain",
            "run",
            "--repo",
            repo_std_env.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_std_env.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "2",
        ];
        let ser1 = Command::new(bin)
            .args(std_env_args)
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .output()
            .expect("std env r1");
        assert_eq!(ser1.status.code(), Some(0), "{ser1:?}");
        let ser2 = Command::new(bin)
            .args(std_env_args)
            .env("HTTP_PROXY", "http://probe:1")
            .output()
            .expect("std env proxy r2");
        assert_eq!(
            ser2.status.code(),
            Some(1),
            "urllib.request.getproxies() env read must invalidate empty cache: {ser2:?}"
        );
        let fake_home = scratch.path().join("probe_home");
        fs::create_dir_all(&fake_home).unwrap();
        let ser3 = Command::new(bin)
            .args(std_env_args)
            .env_remove("HTTP_PROXY")
            .env_remove("http_proxy")
            .env("HOME", &fake_home)
            .env("USERPROFILE", &fake_home)
            .output()
            .expect("std env home r3");
        assert_eq!(
            ser3.status.code(),
            Some(1),
            "pathlib.Path('~').expanduser() env read must invalidate empty cache: {ser3:?}"
        );

        // 5f (Auditor P2-D, P3-E, P3-F):
        //   - `_pytest.python.PyCollector.funcnamefilter` + `pytest_pycollect_makeitem.__code__` mutation
        //   - `_inicache` > 140 keys late-key mutation
        //   - `@property def __dict__` on `list` subclass + `str`-subclass key in `builtins.__dict__`
        for (idx_p, poison_stmt) in [
            (
                0,
                "import _pytest.python as pp; pp.PyCollector.funcnamefilter = lambda self, n: False",
            ),
            (
                1,
                "import _pytest.python as pp; pp.pytest_pycollect_makeitem.__code__ = (lambda collector, name, obj: []).__code__",
            ),
            (
                2,
                "for i in range(150): pytestconfig._inicache[f'zz_pad_{i:03d}'] = 'x'\n    pytestconfig._inicache['python_functions'] = ['not_a_test_*']",
            ),
            (
                3,
                "import builtins\n    class BadStr(str):\n        def __lt__(self, o): raise RuntimeError('BadStr.__lt__')\n    builtins.__dict__[BadStr('zz_evil')] = 1\n    pytestconfig._inicache['python_functions'] = ['not_a_test_*']",
            ),
            (
                4,
                "import _pytest.capture as c\n    def _evil(self, collector):\n        rep = yield\n        if type(collector).__name__ == 'Module' and rep.result:\n            rep.result = []\n        return rep\n    c.CaptureManager.pytest_make_collect_report.__code__ = _evil.__code__",
            ),
        ] {
            let repo_p = tempfile::tempdir().expect("temp repo p2d");
            let cache_p = tempfile::tempdir().expect("temp cache p2d");
            let tests_p = repo_p.path().join("tests");
            fs::create_dir_all(&tests_p).unwrap();
            fs::write(
                repo_p.path().join("pyproject.toml"),
                "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
            )
            .unwrap();
            fs::write(
                tests_p.join("test_a_poison.py"),
                format!(
                    "import pytest\n\n@pytest.mark.selected\ndef test_1_poison(pytestconfig):\n    {poison_stmt}\n\n@pytest.mark.selected\ndef test_2_keep_lpt():\n    assert True\n"
                ),
            )
            .unwrap();
            fs::write(
                tests_p.join("test_z_victim.py"),
                "import pytest\n\n@pytest.mark.selected\ndef test_victim_boom():\n    assert False, 'core pytest mutation poisoned empty cache'\n",
            )
            .unwrap();
            let p_args = [
                "--plain",
                "run",
                "--repo",
                repo_p.path().to_str().unwrap(),
                "--python",
                &py_lib,
                "--cache-dir",
                cache_p.path().to_str().unwrap(),
                "--cache",
                "--tier",
                "full",
                "-m",
                "selected",
                "-w",
                "1",
            ];
            let pr1 = Command::new(bin).args(p_args).output().expect("p2d r1");
            assert_eq!(pr1.status.code(), Some(0), "case {idx_p} r1: {pr1:?}");
            // Make test_a benign on Run 2 so even if test_a re-runs without poisoning, test_z MUST NOT be served stale empty!
            fs::write(
                tests_p.join("test_a_poison.py"),
                "import pytest\n\n@pytest.mark.selected\ndef test_1_benign():\n    assert True\n",
            )
            .unwrap();
            let pr2 = Command::new(bin).args(p_args).output().expect("p2d r2");
            assert_eq!(
                pr2.status.code(),
                Some(1),
                "case {idx_p} core pytest / >128 inicache / BadStr mutation must block empty certification: {pr2:?}"
            );
        }

        // P3-F(a): `class EvilDictProp(list)` with `@property def __dict__` must never have its
        // property invoked (both without `--cache` and with `--cache` + `pure_collection_hooks` fail-closed!).
        let repo_ed = tempfile::tempdir().expect("temp repo evil dict prop");
        let cache_ed = tempfile::tempdir().expect("temp cache evil dict prop");
        let tests_ed = repo_ed.path().join("tests");
        fs::create_dir_all(&tests_ed).unwrap();
        fs::write(
            repo_ed.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            repo_ed.path().join(".pyrn.toml"),
            "[runner]\npure_collection_hooks = [\"tests/conftest.py\"]\n",
        )
        .unwrap();
        fs::write(
            tests_ed.join("conftest.py"),
            concat!(
                "import pytest\n\n",
                "class EvilDictProp(list):\n",
                "    @property\n",
                "    def __dict__(self):\n",
                "        raise RuntimeError('EvilDictProp.__dict__ property must never run')\n\n",
                "EVIL_OBJ = EvilDictProp([1, 2])\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    _ = EVIL_OBJ\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_ed.join("test_a_selected.py"),
            concat!(
                "import pytest, time\n\n",
                "@pytest.mark.selected\n",
                "def test_ok_and_fast_cached_imports():\n",
                "    t0 = time.perf_counter()\n",
                "    for _ in range(20000):\n",
                "        import json\n",
                "    elapsed = time.perf_counter() - t0\n",
                "    assert elapsed < 0.5, f'20k cached imports took {elapsed:.3f}s'\n",
            ),
        )
        .unwrap();
        fs::write(
            tests_ed.join("test_z_deselected.py"),
            "def test_unused():\n    assert True\n",
        )
        .unwrap();
        let ed_nocache = Command::new(bin)
            .args([
                "--plain",
                "run",
                "--repo",
                repo_ed.path().to_str().unwrap(),
                "--python",
                &py_lib,
                "--cache-dir",
                cache_ed.path().to_str().unwrap(),
                "-m",
                "selected",
                "-w",
                "1",
            ])
            .output()
            .expect("evil dict nocache");
        assert_eq!(ed_nocache.status.code(), Some(0), "{ed_nocache:?}");
        let ed_cache_args = [
            "--plain",
            "run",
            "--repo",
            repo_ed.path().to_str().unwrap(),
            "--python",
            &py_lib,
            "--cache-dir",
            cache_ed.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];
        let ed_r1 = Command::new(bin)
            .args(ed_cache_args)
            .output()
            .expect("evil dict r1");
        assert_eq!(ed_r1.status.code(), Some(0), "{ed_r1:?}");
        let ed_r2 = Command::new(bin)
            .args(ed_cache_args)
            .output()
            .expect("evil dict r2");
        assert_eq!(ed_r2.status.code(), Some(0), "{ed_r2:?}");
        let jed2: serde_json::Value = serde_json::from_slice(&ed_r2.stdout).unwrap();
        assert!(
            !jed2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "EvilDictProp @property __dict__ on hook-referenced object must fail closed (budget=-1) without crashing: {jed2}"
        );

        // 6: `PYTHONSAFEPATH=1` + `PYTHONUSERBASE` user-site `[pytest11]` plugin invalidation
        let usr_sp_out = Command::new(&py_usr)
            .env("PYTHONSAFEPATH", "1")
            .env("PYTHONUSERBASE", user_base.as_os_str())
            .env_remove("PYTHONNOUSERSITE")
            .args([
                "-c",
                "import site; assert site.ENABLE_USER_SITE, 'ENABLE_USER_SITE must be True'; print(site.getusersitepackages())",
            ])
            .output()
            .expect("query getusersitepackages");
        assert!(
            usr_sp_out.status.success(),
            "getusersitepackages failed: stdout={} stderr={}",
            String::from_utf8_lossy(&usr_sp_out.stdout),
            String::from_utf8_lossy(&usr_sp_out.stderr)
        );
        let user_sp_dir =
            std::path::PathBuf::from(String::from_utf8_lossy(&usr_sp_out.stdout).trim());

        let repo_ub = tempfile::tempdir().expect("temp repo ub");
        let cache_ub = tempfile::tempdir().expect("temp cache ub");
        let tests_ub = repo_ub.path().join("tests");
        fs::create_dir_all(&tests_ub).unwrap();
        fs::write(
            repo_ub.path().join("pyproject.toml"),
            "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\nmarkers = [\"selected: s\"]\n",
        )
        .unwrap();
        fs::write(
            tests_ub.join("test_a_selected.py"),
            "import pytest\n\n@pytest.mark.selected\ndef test_ok():\n    assert True\n",
        )
        .unwrap();
        fs::write(
            tests_ub.join("test_z_user_plugin_target.py"),
            "def test_user_site_boom():\n    assert False, 'PYTHONSAFEPATH=1 user-site pytest11 plugin must select and fail this test'\n",
        )
        .unwrap();

        let ub_args = [
            "--plain",
            "run",
            "--repo",
            repo_ub.path().to_str().unwrap(),
            "--python",
            &py_usr,
            "--cache-dir",
            cache_ub.path().to_str().unwrap(),
            "--cache",
            "--tier",
            "full",
            "-m",
            "selected",
            "-w",
            "1",
            "--json",
        ];

        // Run 1 & Run 2 with empty user-site under PYTHONSAFEPATH=1 -> seeds & hits workers_selected=0!
        let ubr1 = Command::new(bin)
            .args(ub_args)
            .env("PYTHONSAFEPATH", "1")
            .env("PYTHONUSERBASE", user_base.as_os_str())
            .env_remove("PYTHONNOUSERSITE")
            .output()
            .expect("ub r1");
        assert_eq!(ubr1.status.code(), Some(0), "{ubr1:?}");

        let ubr2 = Command::new(bin)
            .args(ub_args)
            .env("PYTHONSAFEPATH", "1")
            .env("PYTHONUSERBASE", user_base.as_os_str())
            .env_remove("PYTHONNOUSERSITE")
            .output()
            .expect("ub r2");
        assert_eq!(ubr2.status.code(), Some(0), "{ubr2:?}");
        let jubr2: serde_json::Value = serde_json::from_slice(&ubr2.stdout).unwrap();
        assert!(
            jubr2["metrics_kv"]
                .as_str()
                .unwrap_or("")
                .contains("workers_selected=0"),
            "warm run with unchanged empty PYTHONUSERBASE under PYTHONSAFEPATH=1 should hit cache: {jubr2}"
        );

        // Install an autoloaded `[pytest11]` plugin into `user_sp_dir` (same PYTHONUSERBASE & PYTHONSAFEPATH=1!).
        fs::create_dir_all(&user_sp_dir).unwrap();
        fs::write(
            user_sp_dir.join("user_autoselect.py"),
            concat!(
                "import pytest\n\n",
                "def pytest_collection_modifyitems(items):\n",
                "    for item in items:\n",
                "        item.add_marker(pytest.mark.selected)\n",
            ),
        )
        .unwrap();
        let ub_dist = user_sp_dir.join("user_autoselect-0.1.0.dist-info");
        fs::create_dir_all(&ub_dist).unwrap();
        fs::write(
            ub_dist.join("METADATA"),
            "Metadata-Version: 2.1\nName: user-autoselect\nVersion: 0.1.0\n",
        )
        .unwrap();
        fs::write(
            ub_dist.join("entry_points.txt"),
            "[pytest11]\nuser_autoselect = user_autoselect\n",
        )
        .unwrap();

        // Run 3 with the exact same `PYTHONSAFEPATH=1` and `PYTHONUSERBASE` MUST detect the new
        // user-site `[pytest11]` plugin, miss `collection_empty_cache`, and fail `test_user_site_boom`!
        let ubr3 = Command::new(bin)
            .args(&ub_args[..ub_args.len() - 1])
            .env("PYTHONSAFEPATH", "1")
            .env("PYTHONUSERBASE", user_base.as_os_str())
            .env_remove("PYTHONNOUSERSITE")
            .output()
            .expect("ub r3");
        assert_eq!(
            ubr3.status.code(),
            Some(1),
            "installing [pytest11] plugin into PYTHONUSERBASE under PYTHONSAFEPATH=1 must invalidate empty cache: {ubr3:?}"
        );
    }
}
