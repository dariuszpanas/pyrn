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
fn cli_marker_prefilter_fails_closed_for_env_plugins_and_pytest11() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping CLI env-plugin marker prefilter test: no Python with pytest found");
        return;
    };

    let repo = tempfile::tempdir().expect("repo");
    let cache = tempfile::tempdir().expect("cache");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    // Unmarked failing test that must NOT be pre-filtered out when an env plugin attaches a marker!
    fs::write(
        tests_dir.join("test_unmarked.py"),
        "def test_must_run_and_fail():\n    assert False, 'selected by external plugin'\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    // 1. External plugin loaded via `PYTEST_PLUGINS` + `PYTHONPATH`
    let ext_plug_dir = tempfile::tempdir().expect("ext plugin dir");
    fs::write(
        ext_plug_dir.path().join("ext_marker_plug.py"),
        "def pytest_collection_modifyitems(items):\n    for item in items:\n        item.add_marker('selected')\n",
    )
    .unwrap();
    let out_env_plug = Command::new(bin)
        .env("PYTHONPATH", ext_plug_dir.path())
        .env("PYTEST_PLUGINS", "ext_marker_plug")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "selected",
            "--json",
        ])
        .output()
        .expect("pyrn with PYTEST_PLUGINS");
    assert_eq!(
        out_env_plug.status.code(),
        Some(1),
        "PYTEST_PLUGINS plugin adding 'selected' must fail closed and run the failing test: stdout={} stderr={}",
        String::from_utf8_lossy(&out_env_plug.stdout),
        String::from_utf8_lossy(&out_env_plug.stderr),
    );
    let j1: serde_json::Value = serde_json::from_slice(&out_env_plug.stdout).expect("json");
    assert_eq!(j1["receipt"]["tests_failed"], 1, "{j1}");

    // 2. Installed `pytest11` entry point on `PYTHONPATH`
    let site_dir = tempfile::tempdir().expect("site dir");
    let dist_info = site_dir.path().join("ep_marker_plug-0.1.0.dist-info");
    fs::create_dir_all(&dist_info).unwrap();
    fs::write(
        dist_info.join("METADATA"),
        "Metadata-Version: 2.1\nName: ep-marker-plug\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        dist_info.join("entry_points.txt"),
        "[pytest11]\nep_marker = ep_marker_plug\n",
    )
    .unwrap();
    fs::write(
        site_dir.path().join("ep_marker_plug.py"),
        "def pytest_collection_modifyitems(items):\n    for item in items:\n        item.add_marker('ep_selected')\n",
    )
    .unwrap();
    let out_ep = Command::new(bin)
        .env("PYTHONPATH", site_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "ep_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with pytest11 entry point");
    assert_eq!(
        out_ep.status.code(),
        Some(1),
        "installed pytest11 entry point adding 'ep_selected' must fail closed and run the failing test: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ep.stdout),
        String::from_utf8_lossy(&out_ep.stderr),
    );
    let j2: serde_json::Value = serde_json::from_slice(&out_ep.stdout).expect("json");
    assert_eq!(j2["receipt"]["tests_failed"], 1, "{j2}");

    // 3. External imported decorator (`from shared_test_support import selected`) + inline `exec()`
    let ext_support_dir = tempfile::tempdir().expect("ext support");
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nselected = pytest.mark.selected\n",
    )
    .unwrap();
    fs::remove_file(tests_dir.join("test_unmarked.py")).unwrap();
    fs::write(
        tests_dir.join("test_ext_dec.py"),
        "from shared_test_support import selected\n\n@selected\ndef test_from_ext():\n    assert False, 'external decorator must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_exec_mark.py"),
        "exec('import pytest\\npytestmark = pytest.mark.selected')\n\ndef test_from_exec():\n    assert False, 'exec marker must run'\n",
    )
    .unwrap();
    let out_ext = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "selected",
            "--json",
        ])
        .output()
        .expect("pyrn with external decorator and exec");
    assert_eq!(
        out_ext.status.code(),
        Some(1),
        "external decorator and exec() markers must fail closed and execute both tests: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ext.stdout),
        String::from_utf8_lossy(&out_ext.stderr),
    );
    let j3: serde_json::Value = serde_json::from_slice(&out_ext.stdout).expect("json");
    assert_eq!(j3["receipt"]["tests_failed"], 2, "{j3}");

    // 4. Class-level `pytestmark = selected` AND `conftest.py` delegating to external helper
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nselected = pytest.mark.selected\n\ndef mark_items(items):\n    for item in items:\n        if 'test_hook_target.py' in item.nodeid:\n            item.add_marker('hook_selected')\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_class_pm.py"),
        "from shared_test_support import selected\n\nclass TestGroup:\n    pytestmark = selected\n\n    def test_cls_pm(self):\n        assert False, 'class-level pytestmark must run'\n",
    )
    .unwrap();
    let out_cls = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "selected",
            "--json",
        ])
        .output()
        .expect("pyrn with class-level pytestmark");
    assert_eq!(out_cls.status.code(), Some(1), "{out_cls:?}");
    let j4: serde_json::Value = serde_json::from_slice(&out_cls.stdout).expect("json");
    assert_eq!(j4["receipt"]["tests_failed"], 3, "{j4}");

    fs::write(
        tests_dir.join("conftest.py"),
        "from shared_test_support import mark_items\n\ndef pytest_collection_modifyitems(items):\n    mark_items(items)\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_hook_target.py"),
        "def test_marked_by_ext_helper():\n    assert False, 'external conftest helper must run'\n",
    )
    .unwrap();
    let out_hook = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "hook_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with external conftest helper");
    assert_eq!(out_hook.status.code(), Some(1), "{out_hook:?}");
    let j5: serde_json::Value = serde_json::from_slice(&out_hook.stdout).expect("json");
    assert_eq!(j5["receipt"]["tests_failed"], 1, "{j5}");

    // 5. Parametrize argument carrier (`@pytest.mark.parametrize("x", CASES)`),
    //    ambient `PYTEST_ADDOPTS=-p no:...` + config `addopts = "-p no:..."` NOT suppressing
    //    autoloaded pytest11 inspection, and autoloaded pytest11 plugin delegating to an
    //    external helper module (`from shared_helper import mark_items`).
    fs::remove_file(tests_dir.join("conftest.py")).unwrap();
    fs::remove_file(tests_dir.join("test_hook_target.py")).unwrap();
    fs::remove_file(tests_dir.join("test_ext_dec.py")).unwrap();
    fs::remove_file(tests_dir.join("test_exec_mark.py")).unwrap();
    fs::remove_file(tests_dir.join("test_class_pm.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nCASES = [pytest.param(1, marks=pytest.mark.param_selected)]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_param_carrier.py"),
        "import pytest\nfrom shared_test_support import CASES\n\n@pytest.mark.parametrize('x', CASES)\ndef test_from_param(x):\n    assert False, 'external parametrize mark must run'\n",
    )
    .unwrap();
    let out_param = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "param_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with external parametrize carrier");
    assert_eq!(out_param.status.code(), Some(1), "{out_param:?}");
    let j6: serde_json::Value = serde_json::from_slice(&out_param.stdout).expect("json");
    assert_eq!(j6["receipt"]["tests_failed"], 1, "{j6}");

    // Ambient `PYTEST_ADDOPTS='-p no:ep_marker'` and config-file `addopts = "-p no:ep_marker"`
    // do NOT take effect in workers (`WorkerSandbox` strips `PYTEST_ADDOPTS` and `pyrn_worker.py`
    // passes `-o addopts=`), so the autoloaded `ep_marker` plugin must NOT be skipped!
    fs::remove_file(tests_dir.join("test_param_carrier.py")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\naddopts = \"-p no:ep_marker\"\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_unmarked.py"),
        "def test_ambient_addopts_cannot_hide_plugin():\n    assert False, 'ep_marker still runs in worker'\n",
    )
    .unwrap();
    let out_addopts = Command::new(bin)
        .env("PYTHONPATH", site_dir.path())
        .env("PYTEST_ADDOPTS", "-p no:ep_marker")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "ep_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with ambient PYTEST_ADDOPTS=-p no:ep_marker");
    assert_eq!(
        out_addopts.status.code(),
        Some(1),
        "ambient PYTEST_ADDOPTS / config addopts must not hide autoloaded pytest11 plugin: stdout={} stderr={}",
        String::from_utf8_lossy(&out_addopts.stdout),
        String::from_utf8_lossy(&out_addopts.stderr),
    );
    let j7: serde_json::Value = serde_json::from_slice(&out_addopts.stdout).expect("json");
    assert_eq!(j7["receipt"]["tests_failed"], 1, "{j7}");

    // Autoloaded pytest11 plugin delegating `pytest_collection_modifyitems` to an external helper.
    let helper_site = tempfile::tempdir().expect("helper site dir");
    let helper_dist = helper_site.path().join("ep_helper_plug-0.1.0.dist-info");
    fs::create_dir_all(&helper_dist).unwrap();
    fs::write(
        helper_dist.join("METADATA"),
        "Metadata-Version: 2.1\nName: ep-helper-plug\nVersion: 0.1.0\n",
    )
    .unwrap();
    fs::write(
        helper_dist.join("entry_points.txt"),
        "[pytest11]\nep_helper = ep_helper_plug\n",
    )
    .unwrap();
    fs::write(
        helper_site.path().join("shared_helper.py"),
        "def mark_items(items):\n    for item in items:\n        item.add_marker('delegated_ep')\n",
    )
    .unwrap();
    fs::write(
        helper_site.path().join("ep_helper_plug.py"),
        "from shared_helper import mark_items\n\ndef pytest_collection_modifyitems(items):\n    mark_items(items)\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    let out_helper_ep = Command::new(bin)
        .env("PYTHONPATH", helper_site.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "delegated_ep",
            "--json",
        ])
        .output()
        .expect("pyrn with pytest11 delegating to external helper");
    assert_eq!(
        out_helper_ep.status.code(),
        Some(1),
        "autoloaded pytest11 plugin delegating to external helper must fail closed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_helper_ep.stdout),
        String::from_utf8_lossy(&out_helper_ep.stderr),
    );
    let j8: serde_json::Value = serde_json::from_slice(&out_helper_ep.stdout).expect("json");
    assert_eq!(j8["receipt"]["tests_failed"], 1, "{j8}");

    // 6. Default-argument decorator marker, test-module `pytest_generate_tests` referencing
    //    external `CASES`, and externally imported collectable `test_selected` function.
    fs::remove_file(tests_dir.join("test_unmarked.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nCASES = [pytest.param(1, marks=pytest.mark.r5_selected)]\n\n@pytest.mark.r5_selected\ndef test_reexported():\n    assert False, 'imported test must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_default_arg.py"),
        "import pytest\n\ndef marked(fn, marker=pytest.mark.r5_selected):\n    return marker(fn)\n\n@marked\ndef test_default_marker():\n    assert False, 'default-arg marker must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_gen_ext.py"),
        "from shared_test_support import CASES\n\ndef pytest_generate_tests(metafunc):\n    if 'x' in metafunc.fixturenames:\n        metafunc.parametrize('x', CASES)\n\ndef test_gen_case(x):\n    assert False, 'pytest_generate_tests external CASES must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_reexport_fn.py"),
        "from shared_test_support import test_reexported\n",
    )
    .unwrap();
    let out_r5 = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r5_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with default-arg marker, pytest_generate_tests, and re-exported test");
    assert_eq!(
        out_r5.status.code(),
        Some(1),
        "default-arg marker, pytest_generate_tests, and imported test must all execute and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_r5.stdout),
        String::from_utf8_lossy(&out_r5.stderr),
    );
    let j9: serde_json::Value = serde_json::from_slice(&out_r5.stdout).expect("json");
    assert_eq!(j9["receipt"]["tests_failed"], 3, "{j9}");

    // 7. Imported parametrized fixture (`from shared_test_support import value`),
    //    imported autouse fixture, and aliased `@pt.fixture(params=CASES)` decorator.
    fs::remove_file(tests_dir.join("test_default_arg.py")).unwrap();
    fs::remove_file(tests_dir.join("test_gen_ext.py")).unwrap();
    fs::remove_file(tests_dir.join("test_reexport_fn.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nCASES = [pytest.param(1, marks=pytest.mark.r6_selected)]\n\n@pytest.fixture(params=CASES)\ndef ext_value(request):\n    return request.param\n\n@pytest.fixture(autouse=True, params=CASES)\ndef ext_autouse(request):\n    return request.param\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_imported_fx.py"),
        "from shared_test_support import ext_value\n\ndef test_uses_ext_value(ext_value):\n    assert False, 'imported parametrized fixture must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_imported_autouse_fx.py"),
        "from shared_test_support import ext_autouse\n\ndef test_uses_autouse():\n    assert False, 'imported autouse fixture must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_aliased_pt_fx.py"),
        "import pytest as pt\nfrom shared_test_support import CASES\n\n@pt.fixture(params=CASES)\ndef local_fx(request):\n    return request.param\n\ndef test_uses_pt_fx(local_fx):\n    assert False, 'aliased pt.fixture(params=CASES) must run'\n",
    )
    .unwrap();
    let out_r6 = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r6_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with imported fixtures and aliased pt.fixture");
    assert_eq!(
        out_r6.status.code(),
        Some(1),
        "imported fixtures and aliased pt.fixture(params=CASES) must execute and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_r6.stdout),
        String::from_utf8_lossy(&out_r6.stderr),
    );
    let j10: serde_json::Value = serde_json::from_slice(&out_r6.stdout).expect("json");
    assert_eq!(j10["receipt"]["tests_failed"], 3, "{j10}");

    // 8. Dynamically imported marker carriers (`importlib.import_module` and `__import__`)
    //    with `PYTEST_DISABLE_PLUGIN_AUTOLOAD=1`.
    fs::remove_file(tests_dir.join("test_imported_fx.py")).unwrap();
    fs::remove_file(tests_dir.join("test_imported_autouse_fx.py")).unwrap();
    fs::remove_file(tests_dir.join("test_aliased_pt_fx.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nselected = pytest.mark.r7_selected\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_dyn_importlib.py"),
        "from importlib import import_module\n\nselected = import_module('shared_test_support').selected\n\n@selected\ndef test_from_import_module():\n    assert False, 'import_module carrier must run'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_dyn_dunder.py"),
        "selected = __import__('shared_test_support').selected\n\n@selected\ndef test_from_dunder_import():\n    assert False, '__import__ carrier must run'\n",
    )
    .unwrap();
    let out_r7 = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r7_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with dynamically imported marker carriers");
    assert_eq!(
        out_r7.status.code(),
        Some(1),
        "dynamically imported marker carriers must execute and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_r7.stdout),
        String::from_utf8_lossy(&out_r7.stderr),
    );
    let j11: serde_json::Value = serde_json::from_slice(&out_r7.stdout).expect("json");
    assert_eq!(j11["receipt"]["tests_failed"], 2, "{j11}");

    // 9. Class keyword arguments (`class TestGroup(MarkerBase, marker=pytest.mark.r8_selected)`
    //    and nested class keyword arguments) via `__init_subclass__`.
    fs::remove_file(tests_dir.join("test_dyn_importlib.py")).unwrap();
    fs::remove_file(tests_dir.join("test_dyn_dunder.py")).unwrap();
    fs::write(
        tests_dir.join("test_class_kw.py"),
        "import pytest\n\nclass MarkerBase:\n    def __init_subclass__(cls, marker=None, **kwargs):\n        super().__init_subclass__(**kwargs)\n        if marker is not None:\n            cls.pytestmark = marker\n\nclass TestGroup(MarkerBase, marker=pytest.mark.r8_selected):\n    def test_top_kw(self):\n        assert False, 'class keyword marker must run'\n\nclass TestOuter:\n    class TestInner(MarkerBase, marker=pytest.mark.r8_selected):\n        def test_nested_kw(self):\n            assert False, 'nested class keyword marker must run'\n",
    )
    .unwrap();
    let out_r8 = Command::new(bin)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r8_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with class keyword markers");
    assert_eq!(
        out_r8.status.code(),
        Some(1),
        "class keyword markers must execute and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_r8.stdout),
        String::from_utf8_lossy(&out_r8.stderr),
    );
    let j12: serde_json::Value = serde_json::from_slice(&out_r8.stdout).expect("json");
    assert_eq!(j12["receipt"]["tests_failed"], 2, "{j12}");

    // 10. Imported `MarkGenerator` constructor (`from pytest import MarkGenerator`) AND
    //     a gitignored root `conftest.py` (excluded from `InMemoryTree::load_from_fs`, but
    //     still loaded by pytest workers).
    fs::remove_file(tests_dir.join("test_class_kw.py")).unwrap();
    fs::write(
        tests_dir.join("test_mark_gen.py"),
        "from pytest import MarkGenerator\n\nmarks = MarkGenerator()\n\n@marks.r9_selected\ndef test_from_mark_gen():\n    assert False, 'MarkGenerator marker must run'\n",
    )
    .unwrap();
    let out_mg = Command::new(bin)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r9_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with MarkGenerator");
    assert_eq!(out_mg.status.code(), Some(1), "{out_mg:?}");
    let j13: serde_json::Value = serde_json::from_slice(&out_mg.stdout).expect("json");
    assert_eq!(j13["receipt"]["tests_failed"], 1, "{j13}");

    // Initialize a git repo with `.gitignore` ignoring root `conftest.py` so `InMemoryTree`
    // omits it while pytest workers still load it.
    fs::remove_file(tests_dir.join("test_mark_gen.py")).unwrap();
    let _ = Command::new("git")
        .args(["init", "-q"])
        .current_dir(repo.path())
        .status();
    fs::write(repo.path().join(".gitignore"), "conftest.py\n").unwrap();
    fs::write(
        repo.path().join("conftest.py"),
        "def pytest_collection_modifyitems(items):\n    for item in items:\n        item.add_marker('ignored_cf_selected')\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_unmarked_ignored_cf.py"),
        "def test_selected_by_gitignored_conftest():\n    assert False, 'gitignored conftest must fail closed and run'\n",
    )
    .unwrap();
    let out_ignored_cf = Command::new(bin)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "ignored_cf_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with gitignored root conftest.py");
    assert_eq!(
        out_ignored_cf.status.code(),
        Some(1),
        "gitignored root conftest.py must fail closed and run the failing test: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ignored_cf.stdout),
        String::from_utf8_lossy(&out_ignored_cf.stderr),
    );
    let j14: serde_json::Value = serde_json::from_slice(&out_ignored_cf.stdout).expect("json");
    assert_eq!(j14["receipt"]["tests_failed"], 1, "{j14}");

    // 11. Dynamic `pytest_plugins = get_plugins()` in `test_a.py` must bypass pre-filtering
    //     globally so unmarked failing `test_b.py` still runs, AND explicit `-c custom.ini`
    //     setting `python_functions = check_*` must bypass pre-filtering.
    fs::remove_file(repo.path().join("conftest.py")).unwrap();
    fs::remove_file(repo.path().join(".gitignore")).unwrap();
    fs::remove_file(tests_dir.join("test_unmarked_ignored_cf.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("mark_plugin.py"),
        "def pytest_collection_modifyitems(items):\n    for item in items:\n        item.add_marker('dyn_plug_selected')\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_a.py"),
        "def get_plugins():\n    return ['mark_plugin']\n\npytest_plugins = get_plugins()\n\ndef test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_b.py"),
        "def test_other_file_must_fail():\n    assert False, 'dynamic pytest_plugins from test_a must run test_b'\n",
    )
    .unwrap();
    let out_dyn_plug = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "dyn_plug_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with dynamic pytest_plugins in test_a.py");
    assert_eq!(
        out_dyn_plug.status.code(),
        Some(1),
        "dynamic pytest_plugins in test_a.py must fail closed globally and run test_b.py: stdout={} stderr={}",
        String::from_utf8_lossy(&out_dyn_plug.stdout),
        String::from_utf8_lossy(&out_dyn_plug.stderr),
    );
    let j15: serde_json::Value = serde_json::from_slice(&out_dyn_plug.stdout).expect("json");
    assert_eq!(j15["receipt"]["tests_failed"], 1, "{j15}");

    // Explicit `-c custom.ini` setting `python_functions = check_*` with an external decorator.
    fs::remove_file(tests_dir.join("test_a.py")).unwrap();
    fs::remove_file(tests_dir.join("test_b.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nselected = pytest.mark.custom_ini_selected\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("custom.ini"),
        "[pytest]\ntestpaths = tests\npython_functions = check_*\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_custom_fn.py"),
        "from shared_test_support import selected\n\n@selected\ndef check_one():\n    assert False, 'custom.ini python_functions must not be dropped'\n",
    )
    .unwrap();
    let out_cfg = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-c",
            "custom.ini",
            "-n",
            "1",
            "-m",
            "custom_ini_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with -c custom.ini");
    assert_eq!(
        out_cfg.status.code(),
        Some(1),
        "explicit -c custom.ini must bypass pre-filter and run check_one: stdout={} stderr={}",
        String::from_utf8_lossy(&out_cfg.stdout),
        String::from_utf8_lossy(&out_cfg.stderr),
    );
    let j16: serde_json::Value = serde_json::from_slice(&out_cfg.stdout).expect("json");
    assert_eq!(j16["receipt"]["tests_failed"], 1, "{j16}");

    // 12. Pytest 9 native `pytest.toml` AND `-o python_functions=test*` override must both
    //     fail closed so non-`test_*` decorated functions execute and fail.
    fs::remove_file(repo.path().join("custom.ini")).unwrap();
    fs::write(
        tests_dir.join("test_custom_fn.py"),
        "from shared_test_support import selected\n\n@selected\ndef testfoo():\n    assert False, '-o python_functions=test* must not drop testfoo'\n",
    )
    .unwrap();
    let out_o_fn = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-o",
            "python_functions=test*",
            "-n",
            "1",
            "-m",
            "custom_ini_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with -o python_functions=test*");
    assert_eq!(
        out_o_fn.status.code(),
        Some(1),
        "-o python_functions=test* must bypass pre-filter and run testfoo: stdout={} stderr={}",
        String::from_utf8_lossy(&out_o_fn.stdout),
        String::from_utf8_lossy(&out_o_fn.stderr),
    );
    let j17: serde_json::Value = serde_json::from_slice(&out_o_fn.stdout).expect("json");
    assert_eq!(j17["receipt"]["tests_failed"], 1, "{j17}");

    fs::remove_file(repo.path().join("pyproject.toml")).unwrap();
    fs::write(
        repo.path().join("pytest.toml"),
        "[pytest]\ntestpaths = [\"tests\"]\npython_functions = [\"check_*\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_custom_fn.py"),
        "from shared_test_support import selected\n\n@selected\ndef check_from_pytest_toml():\n    assert False, 'pytest.toml python_functions must not drop check_from_pytest_toml'\n",
    )
    .unwrap();
    let out_pt_toml = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "custom_ini_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with pytest.toml");
    assert_eq!(
        out_pt_toml.status.code(),
        Some(1),
        "pytest.toml must bypass pre-filter and run check_from_pytest_toml: stdout={} stderr={}",
        String::from_utf8_lossy(&out_pt_toml.stdout),
        String::from_utf8_lossy(&out_pt_toml.stderr),
    );
    let j18: serde_json::Value = serde_json::from_slice(&out_pt_toml.stdout).expect("json");
    assert_eq!(j18["receipt"]["tests_failed"], 1, "{j18}");

    // 13. Nested `tests/conftest.py` + `tests/pytest.ini` (with no root pytest config):
    //     worker seed dir selects `tests/pytest.ini`, so pre-filter must fail closed and run
    //     `check_from_nested_ini`.
    fs::remove_file(repo.path().join("pytest.toml")).unwrap();
    fs::write(tests_dir.join("conftest.py"), "").unwrap();
    fs::write(
        tests_dir.join("pytest.ini"),
        "[pytest]\npython_functions = check_*\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_custom_fn.py"),
        "from shared_test_support import selected\n\n@selected\ndef check_from_nested_ini():\n    assert False, 'nested tests/pytest.ini must not drop check_from_nested_ini'\n",
    )
    .unwrap();
    let out_nested_ini = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "custom_ini_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with nested tests/pytest.ini");
    assert_eq!(
        out_nested_ini.status.code(),
        Some(1),
        "nested tests/pytest.ini must fail closed and run check_from_nested_ini: stdout={} stderr={}",
        String::from_utf8_lossy(&out_nested_ini.stdout),
        String::from_utf8_lossy(&out_nested_ini.stderr),
    );
    let j19: serde_json::Value = serde_json::from_slice(&out_nested_ini.stdout).expect("json");
    assert_eq!(j19["receipt"]["tests_failed"], 1, "{j19}");

    // 14. Parent-directory implicit `pytest.ini` above a project root that has no local
    //     pytest config: pytest walks upward and selects the parent `pytest.ini`, so
    //     pre-filtering must fail closed and execute `check_from_parent_ini`.
    let parent_dir = tempfile::tempdir().expect("parent dir");
    fs::write(
        parent_dir.path().join("pytest.ini"),
        "[pytest]\npython_functions = check_*\n",
    )
    .unwrap();
    let child_repo = parent_dir.path().join("child_proj");
    let child_tests = child_repo.join("tests");
    fs::create_dir_all(&child_tests).unwrap();
    fs::write(
        child_tests.join("test_parent_cfg.py"),
        "from shared_test_support import selected\n\n@selected\ndef check_from_parent_ini():\n    assert False, 'parent pytest.ini must not drop check_from_parent_ini'\n",
    )
    .unwrap();
    let out_parent_ini = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            child_repo.to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "custom_ini_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with parent-directory pytest.ini");
    assert_eq!(
        out_parent_ini.status.code(),
        Some(1),
        "parent pytest.ini above project root must fail closed and run check_from_parent_ini: stdout={} stderr={}",
        String::from_utf8_lossy(&out_parent_ini.stdout),
        String::from_utf8_lossy(&out_parent_ini.stderr),
    );
    let j20: serde_json::Value = serde_json::from_slice(&out_parent_ini.stdout).expect("json");
    assert_eq!(j20["receipt"]["tests_failed"], 1, "{j20}");

    // 15. Arbitrarily named subclass of an aliased external `unittest.TestCase` AND marker
    //     expressions supplied through function return/parameter annotations must be retained
    //     and fail under `-m r14_selected` with plugin autoload disabled.
    fs::remove_file(tests_dir.join("pytest.ini")).unwrap();
    fs::remove_file(tests_dir.join("conftest.py")).unwrap();
    fs::remove_file(tests_dir.join("test_custom_fn.py")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import unittest\nimport pytest\n\n@pytest.mark.r14_selected\nclass MarkedBase(unittest.TestCase):\n    def test_from_base(self):\n        assert False, 'unresolved base unittest class must not be dropped'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_plain_ok.py"),
        "def test_ok() -> 'pkg.Model':\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_unnamed_base.py"),
        "from shared_test_support import MarkedBase as Base\n\nclass Example(Base):\n    pass\n",
    )
    .unwrap();
    let out_unnamed_base = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r14_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with arbitrarily named unittest subclass");
    assert_eq!(
        out_unnamed_base.status.code(),
        Some(1),
        "arbitrarily named unittest subclass of aliased external base must run and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_unnamed_base.stdout),
        String::from_utf8_lossy(&out_unnamed_base.stderr),
    );
    let j21: serde_json::Value = serde_json::from_slice(&out_unnamed_base.stdout).expect("json");
    assert!(
        j21["receipt"]["tests_failed"].as_u64().unwrap_or(0) >= 1,
        "{j21}"
    );

    fs::remove_file(tests_dir.join("test_unnamed_base.py")).unwrap();
    fs::write(
        tests_dir.join("test_ann_return.py"),
        "import pytest\n\ndef marked(fn):\n    return fn.__annotations__['return'](fn)\n\n@marked\ndef test_failure() -> pytest.mark.r14_selected:\n    assert False, 'return annotation marker must not be dropped'\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_ann_param.py"),
        "import pytest\n\ndef marked_param(fn):\n    return fn.__annotations__['x'](fn)\n\n@marked_param\ndef test_param_failure(x: pytest.mark.r14_selected = None):\n    assert False, 'param annotation marker must not be dropped'\n",
    )
    .unwrap();
    let out_ann = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r14_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with annotation-derived markers");
    assert_eq!(
        out_ann.status.code(),
        Some(1),
        "function return/param annotation markers must run and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ann.stdout),
        String::from_utf8_lossy(&out_ann.stderr),
    );
    let j22: serde_json::Value = serde_json::from_slice(&out_ann.stdout).expect("json");
    assert_eq!(j22["receipt"]["tests_failed"], 2, "{j22}");

    // 16. Malformed marker-call arguments (`-m 'selected(broken)'`) AND `--strict-markers`
    //     with an unknown marker on an unmarked suite must surface pytest's UsageError rather
    //     than silently returning an empty report.
    fs::remove_file(tests_dir.join("test_ann_return.py")).unwrap();
    fs::remove_file(tests_dir.join("test_ann_param.py")).unwrap();
    let out_bad_expr = Command::new(bin)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "selected(broken)",
            "--json",
        ])
        .output()
        .expect("pyrn with malformed marker-call expr");
    assert!(
        !out_bad_expr.status.success() && out_bad_expr.status.code() != Some(5),
        "malformed -m 'selected(broken)' must surface pytest UsageError (not exit 0 or 5): status={:?} stdout={} stderr={}",
        out_bad_expr.status.code(),
        String::from_utf8_lossy(&out_bad_expr.stdout),
        String::from_utf8_lossy(&out_bad_expr.stderr),
    );
    let j23: serde_json::Value = serde_json::from_slice(&out_bad_expr.stdout).expect("json");
    assert_eq!(j23["ok"], false, "{j23}");
    assert_eq!(j23["receipt"]["verdict"], "failed", "{j23}");
    assert!(
        j23["receipt"]["crash_capsule"]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("UsageError") && s.contains("expected =")),
        "malformed -m must record pytest UsageError in crash_capsule: {j23}"
    );

    let out_strict_unknown = Command::new(bin)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "unknown_strict_marker",
            "--json",
            "--",
            "--strict-markers",
        ])
        .output()
        .expect("pyrn with --strict-markers unknown marker");
    assert!(
        !out_strict_unknown.status.success() && out_strict_unknown.status.code() != Some(5),
        "--strict-markers with unknown marker must surface pytest UsageError: status={:?} stdout={} stderr={}",
        out_strict_unknown.status.code(),
        String::from_utf8_lossy(&out_strict_unknown.stdout),
        String::from_utf8_lossy(&out_strict_unknown.stderr),
    );
    let j24: serde_json::Value = serde_json::from_slice(&out_strict_unknown.stdout).expect("json");
    assert_eq!(j24["ok"], false, "{j24}");
    assert_eq!(j24["receipt"]["verdict"], "failed", "{j24}");
    assert!(
        j24["receipt"]["crash_capsule"]["summary"]
            .as_str()
            .is_some_and(|s| s.contains("UsageError") && s.contains("Unknown marker")),
        "--strict-markers unknown marker must record pytest UsageError in crash_capsule: {j24}"
    );

    // 17. Reflective `@getattr(pytest, "mark").r15_selected` AND multiline INI
    //     `python_functions =\n    check_*` must both retain and fail the marked tests even
    //     when another file is retained under `-m r15_selected`.
    fs::write(
        tests_dir.join("test_kept_peer.py"),
        "import pytest\n\n@pytest.mark.r15_selected\ndef test_peer_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_getattr_mark.py"),
        "import pytest\n\n@getattr(pytest, 'mark').r15_selected\ndef test_getattr_failure():\n    assert False, 'getattr(pytest, mark) must not be dropped'\n",
    )
    .unwrap();
    let out_ga = Command::new(bin)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r15_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with getattr(pytest, mark)");
    assert_eq!(
        out_ga.status.code(),
        Some(1),
        "getattr(pytest, 'mark').r15_selected must run and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ga.stdout),
        String::from_utf8_lossy(&out_ga.stderr),
    );
    let j25: serde_json::Value = serde_json::from_slice(&out_ga.stdout).expect("json");
    assert_eq!(j25["receipt"]["tests_failed"], 1, "{j25}");

    fs::remove_file(tests_dir.join("test_getattr_mark.py")).unwrap();
    fs::remove_file(repo.path().join("pyproject.toml")).unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\ntestpaths = tests\npython_functions =\n    check_*\n",
    )
    .unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "import pytest\nselected = pytest.mark.r15_selected\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_ml_ini.py"),
        "import shared_test_support\n\n@shared_test_support.selected\ndef check_multiline_ini_failure():\n    assert False, 'multiline python_functions must not be dropped'\n",
    )
    .unwrap();
    let out_ml_ini = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r15_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with multiline python_functions in pytest.ini");
    assert_eq!(
        out_ml_ini.status.code(),
        Some(1),
        "multiline python_functions in pytest.ini must fail closed and run check_multiline_ini_failure: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ml_ini.stdout),
        String::from_utf8_lossy(&out_ml_ini.stderr),
    );
    let j26: serde_json::Value = serde_json::from_slice(&out_ml_ini.stdout).expect("json");
    assert_eq!(j26["receipt"]["tests_failed"], 1, "{j26}");

    // 18. `support = pytest.importorskip("shared_test_support")` + `@support.selected` must
    //     retain and execute the marked failing test even when another file is retained.
    fs::remove_file(repo.path().join("pytest.ini")).unwrap();
    fs::remove_file(tests_dir.join("test_ml_ini.py")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_importorskip_carrier.py"),
        "import pytest\n\nsupport = pytest.importorskip('shared_test_support')\n\n@support.selected\ndef test_importorskip_failure():\n    assert False, 'pytest.importorskip carrier must not be dropped'\n",
    )
    .unwrap();
    let out_ios = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r15_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with pytest.importorskip carrier");
    assert_eq!(
        out_ios.status.code(),
        Some(1),
        "pytest.importorskip carrier must run and fail: stdout={} stderr={}",
        String::from_utf8_lossy(&out_ios.stdout),
        String::from_utf8_lossy(&out_ios.stderr),
    );
    let j27: serde_json::Value = serde_json::from_slice(&out_ios.stdout).expect("json");
    assert_eq!(j27["receipt"]["tests_failed"], 1, "{j27}");

    // 19. Unpacked `pytest_plugins, = ("mark_plugin",)` in one candidate must fail closed
    //     globally so an unmarked failing peer file is NOT dropped while another file matches.
    fs::remove_file(tests_dir.join("test_importorskip_carrier.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("unpacked_mark_plugin.py"),
        "import pytest\n\ndef pytest_collection_modifyitems(items):\n    for item in items:\n        if 'test_z_unmarked_peer' in item.nodeid:\n            item.add_marker(pytest.mark.r15_selected)\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_a_unpacked_plugins.py"),
        "pytest_plugins, = ('unpacked_mark_plugin',)\n\ndef test_holder():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_z_unmarked_peer.py"),
        "def test_z_unmarked_peer_failure():\n    assert False, 'unpacked pytest_plugins must fail closed globally'\n",
    )
    .unwrap();
    let out_unpacked = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r15_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with unpacked pytest_plugins");
    assert_eq!(
        out_unpacked.status.code(),
        Some(1),
        "unpacked pytest_plugins must fail closed globally and run unmarked peer test: stdout={} stderr={}",
        String::from_utf8_lossy(&out_unpacked.stdout),
        String::from_utf8_lossy(&out_unpacked.stderr),
    );
    let j28: serde_json::Value = serde_json::from_slice(&out_unpacked.stdout).expect("json");
    assert_eq!(j28["receipt"]["tests_failed"], 1, "{j28}");

    // 20. Unresolved wildcard import (`from shared_test_support import *`) exporting
    //     `pytest_plugins = ['unpacked_mark_plugin']` must fail closed globally so an unmarked
    //     failing peer file is retained and fails under `-m r15_selected`.
    fs::remove_file(tests_dir.join("test_a_unpacked_plugins.py")).unwrap();
    fs::write(
        ext_support_dir.path().join("shared_test_support.py"),
        "pytest_plugins = ['unpacked_mark_plugin']\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_a_wildcard_plugins.py"),
        "from shared_test_support import *\n\ndef test_holder():\n    assert True\n",
    )
    .unwrap();
    let out_wc_plug = Command::new(bin)
        .env("PYTHONPATH", ext_support_dir.path())
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .args([
            "--plain",
            "run",
            "--repo",
            repo_s,
            "--python",
            &python,
            "--cache-dir",
            cache_s,
            "-n",
            "1",
            "-m",
            "r15_selected",
            "--json",
        ])
        .output()
        .expect("pyrn with unresolved wildcard pytest_plugins");
    assert_eq!(
        out_wc_plug.status.code(),
        Some(1),
        "unresolved wildcard importing pytest_plugins must fail closed globally: stdout={} stderr={}",
        String::from_utf8_lossy(&out_wc_plug.stdout),
        String::from_utf8_lossy(&out_wc_plug.stderr),
    );
    let j29: serde_json::Value = serde_json::from_slice(&out_wc_plug.stdout).expect("json");
    assert_eq!(j29["receipt"]["tests_failed"], 1, "{j29}");
}
