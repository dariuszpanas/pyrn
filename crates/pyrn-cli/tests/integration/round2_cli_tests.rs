use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

fn python_has_coverage(python: &str) -> bool {
    Command::new(python)
        .args(["-c", "import coverage"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

fn parse_json_stdout(stdout: &[u8]) -> serde_json::Value {
    let text = String::from_utf8_lossy(stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|e| {
        panic!("expected valid JSON stdout ({e}), got:\n{text}");
    })
}

fn pyrn_bin() -> &'static str {
    env!("CARGO_BIN_EXE_pyrn")
}

#[test]
fn nested_alternate_config_owns_coverage_gate_and_junit_across_option_sources() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    let unit = root.join("unit");
    fs::create_dir_all(unit.join("lib")).unwrap();
    fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();
    // A same-named file in the inferred parent must never lower the gate.
    fs::write(
        root.join("alternate.ini"),
        "[pytest]\naddopts=--junitxml=parent.xml\n",
    )
    .unwrap();
    let coverage = python_has_coverage(&python);
    let options = if coverage {
        "--cov=lib --cov-report= --cov-fail-under=99"
    } else {
        ""
    };
    fs::write(
        unit.join("alternate.ini"),
        format!("[pytest]\naddopts=--junitxml=local.xml {options}\n"),
    )
    .unwrap();
    fs::write(
        unit.join("lib/__init__.py"),
        "VALUE = 1\ndef missed():\n    return 0\n",
    )
    .unwrap();
    fs::write(
        unit.join("test_local.py"),
        "import lib\ndef test_local(): assert lib.VALUE == 1\n",
    )
    .unwrap();
    let run = |env: &str, flags: &[&str]| {
        Command::new(pyrn_bin())
            .current_dir(&unit)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env("PYTEST_ADDOPTS", env)
            .env_remove("COVERAGE_FILE")
            .args([
                "run",
                "--json",
                "-w",
                "1",
                "--python",
                &python,
                "--cache-dir",
            ])
            .arg(tmp.path().join("cache"))
            .args(flags)
            .output()
            .unwrap()
    };
    for (env, flags) in [
        ("-c alternate.ini", &[][..]),
        ("", &["--", "-c", "alternate.ini"]),
        ("-c ../alternate.ini", &["-c", "alternate.ini"]),
        (
            "",
            &[
                "-c",
                "../alternate.ini",
                "--",
                "--config-file=alternate.ini",
            ],
        ),
    ] {
        let output = run(env, flags);
        assert_eq!(
            output.status.code(),
            Some(i32::from(coverage)),
            "{output:?}"
        );
        let result = parse_json_stdout(&output.stdout);
        assert_eq!(result["receipt"]["tests_passed"], 1, "{result}");
        assert_eq!(
            result["coverage_threshold_error"].is_string(),
            coverage,
            "{result}"
        );
        assert!(!unit.join("parent.xml").exists() && !root.join("parent.xml").exists());
        let report = unit.join("local.xml");
        assert!(fs::read_to_string(&report).unwrap().contains("test_local"));
        fs::remove_file(report).unwrap();
    }

    // An explicit --repo instead makes its directory the invocation base.
    fs::write(root.join("test_root.py"), "def test_root(): pass\n").unwrap();
    let out = run("-c alternate.ini", &["--repo", "..", "test_root.py"]);
    assert!(out.status.success(), "{out:?}");
    assert!(
        fs::read_to_string(root.join("parent.xml"))
            .unwrap()
            .contains("test_root")
    );
}

#[test]
fn cli_reporting_merges_worker_results_and_appends_coverage_sources() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("unit")).unwrap();
    fs::create_dir(repo.join("test")).unwrap();
    fs::create_dir(repo.join("lib")).unwrap();
    fs::write(repo.join("test/__init__.py"), "VALUE = 42\n").unwrap();
    fs::write(
        repo.join("lib/__init__.py"),
        "VALUE = 7\ndef missed():\n    return 5\n",
    )
    .unwrap();
    fs::write(
        repo.join("test_outside.py"),
        "def test_outside(): assert False\n",
    )
    .unwrap();
    for name in ["one", "two"] {
        fs::write(
            repo.join(format!("unit/test_{name}.py")),
            format!("import test, lib\ndef test_{name}(): assert test.VALUE + lib.VALUE == 49\n"),
        )
        .unwrap();
    }
    let run = |flags: &[&str], expected: i32| {
        let out = Command::new(pyrn_bin())
            .current_dir(&repo)
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("COVERAGE_FILE")
            .args([
                "run",
                "-w",
                "2",
                "--python",
                &python,
                "--json",
                "--cache-dir",
            ])
            .arg(tmp.path().join("cache"))
            .args(flags)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
        let result = parse_json_stdout(&out.stdout);
        assert_eq!(result["receipt"]["tests_passed"], 2, "{result}");
        result
    };
    fs::write(repo.join("pytest.ini"),
        "[pytest]\ntestpaths = unit\naddopts = --cov=lib --cov-context test --cov-precision=2 --no-cov-on-fail\n"
    ).unwrap();
    run(&["--", "--no-cov", "--junitxml=merged.xml"], 0);
    let xml = fs::read_to_string(repo.join("merged.xml")).unwrap();
    assert_eq!(xml.matches("<testcase ").count(), 2, "{xml}");
    assert!(xml.contains("test_one") && xml.contains("test_two"));
    assert!(!repo.join(".coverage").exists());
    if !python_has_coverage(&python) {
        return;
    }
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = unit\naddopts = --cov=lib --cov-fail-under=99\n",
    )
    .unwrap();
    let failed = run(&["--cov", "test", "--", "--cov-report=json:total.json"], 1);
    assert!(failed["coverage_threshold_error"].is_string(), "{failed}");
    let coverage = parse_json_stdout(&fs::read(repo.join("total.json")).unwrap());
    let measured = coverage["files"].as_object().unwrap();
    for package in ["lib", "test"] {
        assert!(
            measured
                .keys()
                .any(|p| Path::new(p) == Path::new(package).join("__init__.py")),
            "{measured:?}"
        );
    }
    run(&["--cov-reset", "--", "--cov=test", "--cov-report="], 0);
    run(&["--cov", ".", "--cov-fail-under=0"], 0);

    // lib has 2/3 lines covered. Including the tests would push it above
    // 80%, hiding the failure if an empty CI variable became a bare --cov.
    fs::write(
        repo.join("pytest.ini"),
        "[pytest]\ntestpaths = unit\naddopts = --cov=lib --cov-fail-under=80 --cov-report=json:gate.json --junitxml=gate.xml\n",
    )
    .unwrap();
    let empty = run(&["--cov="], 1);
    assert!(empty["coverage_threshold_error"].is_string(), "{empty}");
    let gate = parse_json_stdout(&fs::read(repo.join("gate.json")).unwrap());
    let files = gate["files"].as_object().unwrap();
    assert_eq!(files.len(), 1, "{gate}");
    assert_eq!(
        Path::new(files.keys().next().unwrap()),
        Path::new("lib").join("__init__.py")
    );
    run(&["--cov"], 0);
    fs::remove_file(repo.join("gate.json")).unwrap();
    fs::remove_file(repo.join("gate.xml")).unwrap();
    run(&["--", "--cov-reset"], 0);
    assert!(!repo.join("gate.json").exists());
    assert_eq!(
        fs::read_to_string(repo.join("gate.xml"))
            .unwrap()
            .matches("<testcase ")
            .count(),
        2
    );
    let missing = run(
        &["--cov-reset", "--cov=pyrn_nonexistent_coverage_source"],
        1,
    );
    assert!(
        missing["coverage_threshold_error"]
            .as_str()
            .is_some_and(|error| error.contains("total of 0")),
        "{missing}"
    );
    assert!(!repo.join("gate.json").exists());
}

fn find_files_named(root: &Path, name: &str, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(root) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            find_files_named(&p, name, out);
        } else if p.file_name().is_some_and(|n| n == name) {
            out.push(p);
        }
    }
}

#[test]
fn detailed_json_reports_cache_hits_and_dependency_reruns() {
    let Some(python) = find_test_python() else {
        return;
    };
    if !Command::new(&python)
        .args([
            "-c",
            "import sys; raise SystemExit(not hasattr(sys, 'monitoring'))",
        ])
        .status()
        .expect("check sys.monitoring support")
        .success()
    {
        return;
    }

    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let dependency = repo.path().join("dependency.py");
    let report_path = state.path().join("reports/run.json");
    fs::write(&dependency, "def expected():\n    return 42\n").unwrap();
    fs::write(
        repo.path().join("test_dependency.py"),
        "from dependency import expected\n\ndef test_dependency():\n    assert expected() == 42\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_independent.py"),
        "def test_independent():\n    assert 2 + 2 == 4\n",
    )
    .unwrap();

    let run = || {
        let output = Command::new(pyrn_bin())
            .args(["run", "--repo"])
            .arg(repo.path())
            .args(["--python", &python, "--cache-dir"])
            .arg(state.path())
            .args([
                "--role",
                "verify",
                "--tier",
                "strict",
                "--cache",
                "--trace-granularity",
                "symbol",
                "-w",
                "1",
                "--json",
                "--json-out",
            ])
            .arg(&report_path)
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_PLUGINS")
            .env_remove("PYTEST_ADDOPTS")
            .output()
            .expect("run pyrn");
        let report = parse_json_stdout(&fs::read(&report_path).expect("detailed run report"));
        (output.status.code(), report)
    };

    let (exit, cold) = run();
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"].as_u64(), Some(2));
    assert_eq!(cold["cas_reads_bypassed"].as_bool(), Some(false));
    assert!(cold.get("impact").is_none());
    assert!(cold.get("full_fallback_reasons").is_none());
    assert!(cold["traces"].as_array().unwrap().iter().any(|trace| {
        trace["nodeid"] == "test_dependency.py::test_dependency"
            && trace["executed_py_files"]
                .as_array()
                .is_some_and(|files| files.iter().any(|file| file == "dependency.py"))
    }));

    let report_alias = state.path().join("report-alias.json");
    fs::hard_link(&report_path, &report_alias).unwrap();

    let (exit, warm) = run();
    assert_eq!(exit, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"].as_u64(), Some(2));
    assert!(warm.get("traces").is_none());

    fs::write(&dependency, "def expected():\n    return 420\n").unwrap();
    #[cfg(windows)]
    let (exit, changed) = {
        use std::os::windows::fs::OpenOptionsExt;

        let layout = pyrn_runner::CacheLayout::prepare(
            Some(state.path()),
            pyrn_runner::SlotRole::Verify,
            repo.path(),
            &python,
            "",
        )
        .expect("locate the existing CLI worker script");
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&layout.worker_script)
            .expect("temporarily hold the published worker script");
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                drop(reader);
            });
            run()
        })
    };
    #[cfg(not(windows))]
    let (exit, changed) = run();
    assert_eq!(exit, Some(1), "{changed}");
    assert_eq!(changed["tests_cached"].as_u64(), Some(1));
    assert_eq!(changed["failed"].as_u64(), Some(1));
    assert_eq!(
        fs::read(report_alias).unwrap(),
        fs::read(report_path).unwrap()
    );
    let results = changed["results"].as_array().unwrap();
    assert!(results.iter().any(|row| {
        row["nodeid"] == "test_dependency.py::test_dependency" && row["outcome"] == "failed"
    }));
    assert!(results.iter().any(|row| {
        row["nodeid"] == "test_independent.py::test_independent" && row["outcome"] == "cached"
    }));
}

fn run_scoped_fixture_suite(
    python: &str,
    repo: &Path,
    state: &Path,
    workers: &str,
    shard_module_fixtures: &str,
) -> (Option<i32>, serde_json::Value) {
    run_scoped_fixture_suite_with_args(python, repo, state, workers, shard_module_fixtures, &[])
}

fn run_scoped_fixture_suite_with_args(
    python: &str,
    repo: &Path,
    state: &Path,
    workers: &str,
    shard_module_fixtures: &str,
    extra_args: &[&str],
) -> (Option<i32>, serde_json::Value) {
    let report_path = state.join("run.json");
    let output = Command::new(pyrn_bin())
        .current_dir(repo)
        .args(["run", "--python", python, "-w", workers, "--role", "verify"])
        .args([
            "--tier",
            "strict",
            "--cache",
            "--trace-granularity",
            "symbol",
        ])
        .args(["--test-timeout", "20", "--cache-dir"])
        .arg(state)
        .args(["--json", "--json-out"])
        .arg(&report_path)
        .args(extra_args)
        .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
        .env("PYRN_SHARD_MODULE_FIXTURES", shard_module_fixtures)
        .env_remove("PYTEST_PLUGINS")
        .env_remove("PYTEST_ADDOPTS")
        .output()
        .expect("run pyrn with a parametrized fixture scope");
    let report = parse_json_stdout(&fs::read(&report_path).unwrap_or_else(|error| {
        panic!(
            "missing run report ({error}). stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    }));
    (output.status.code(), report)
}

#[test]
fn python_startup_dependency_edits_invalidate_cached_results() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join("sitecustomize.py"),
        "import sys\nfrom startup_input import VALUE\nsys.fixture_startup_setting = VALUE\n",
    )
    .unwrap();
    let input = repo.path().join("startup_input.py");
    fs::write(&input, "VALUE = 'before'\n").unwrap();
    fs::write(
        repo.path().join("test_setting.py"),
        "import sys\n\ndef test_setting():\n    assert sys.fixture_startup_setting == 'before'\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_other.py"),
        "def test_other():\n    assert True\n",
    )
    .unwrap();

    let run = || {
        let path = state.path().join("run.json");
        let result = Command::new(pyrn_bin())
            .current_dir(repo.path())
            .args(["run", "--python", &python, "-w", "2", "--role", "verify"])
            .args([
                "--tier",
                "strict",
                "--cache",
                "--trace-granularity",
                "symbol",
            ])
            .arg("--cache-dir")
            .arg(state.path())
            .args(["--json", "--json-out"])
            .arg(&path)
            .env("PYTHONPATH", repo.path())
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_PLUGINS")
            .output()
            .unwrap();
        let report = fs::read(&path)
            .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&result.stderr)));
        (result.status.code(), parse_json_stdout(&report))
    };
    let (exit, cold) = run();
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"], 2, "{cold}");
    let (exit, warm) = run();
    assert_eq!(exit, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"], 2, "{warm}");

    fs::write(&input, "VALUE = 'changed'\n").unwrap();
    let (exit, edited) = run();
    assert_eq!(exit, Some(1), "{edited}");
    assert_eq!(edited["tests_cached"], 0, "{edited}");
    assert!(edited["results"].as_array().unwrap().iter().any(|row| {
        row["nodeid"] == "test_setting.py::test_setting" && row["outcome"] == "failed"
    }));
}

#[test]
fn warm_trace_rebuild_retains_cached_dependency_witnesses() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        "tainted_markers = [\"always_run\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\nmarkers = always_run: execute on every run\n",
    )
    .unwrap();
    let dependency = repo.path().join("trace_input.py");
    fs::write(&dependency, "VALUE = 'before'\n").unwrap();
    fs::write(
        repo.path().join("test_dependent.py"),
        "from trace_input import VALUE\n\ndef test_dependent():\n    assert VALUE == 'before', 'trace input changed'\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_independent.py"),
        "import pytest\n\n@pytest.mark.parametrize('value', range(270))\ndef test_independent(value):\n    assert value >= 0\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_fresh.py"),
        "import pytest\n\n@pytest.mark.always_run\ndef test_fresh():\n    assert True\n",
    )
    .unwrap();

    // Verify `--cache` without `--trace` skips unusable tracing on permanently tainted
    // `test_fresh.py` while keeping full warm CAS hits on `test_dependent` and `test_independent`.
    let cache_only_state = tempfile::tempdir().unwrap();
    let (status, cache_cold) =
        run_scoped_fixture_suite(&python, repo.path(), cache_only_state.path(), "4", "0");
    assert_eq!(status, Some(0), "{cache_cold}");
    assert_eq!(cache_cold["passed"], 272, "{cache_cold}");
    assert_eq!(
        cache_cold["traces"].as_array().unwrap().len(),
        271,
        "{cache_cold}"
    );
    let (status, cache_warm) =
        run_scoped_fixture_suite(&python, repo.path(), cache_only_state.path(), "4", "0");
    assert_eq!(status, Some(0), "{cache_warm}");
    assert_eq!(cache_warm["tests_cached"], 2, "{cache_warm}");
    assert_eq!(cache_warm["passed"], 1, "{cache_warm}");
    assert!(
        cache_warm["traces"].as_array().is_none_or(Vec::is_empty),
        "{cache_warm}"
    );

    // Explicit `--trace` exercises the warm trace-index rebuild path across all 272 tests.
    let run = || {
        run_scoped_fixture_suite_with_args(
            &python,
            repo.path(),
            state.path(),
            "4",
            "0",
            &["--trace"],
        )
    };
    let (status, cold) = run();
    assert_eq!(status, Some(0), "{cold}");
    assert_eq!(cold["passed"], 272, "{cold}");
    assert_eq!(cold["traces"].as_array().unwrap().len(), 272, "{cold}");

    let (status, warm) = run();
    assert_eq!(status, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"], 2, "{warm}");
    assert_eq!(warm["passed"], 1, "{warm}");
    assert_eq!(warm["traces"].as_array().unwrap().len(), 1, "{warm}");

    fs::write(&dependency, "VALUE = 'after'\n").unwrap();
    let (status, changed) = run();
    assert_eq!(status, Some(1), "{changed}");
    assert_eq!(changed["tests_cached"], 1, "{changed}");
    assert_eq!(changed["failed"], 1, "{changed}");
    let results = changed["results"].as_array().unwrap();
    assert!(
        results.iter().any(|row| {
            row["nodeid"] == "test_independent.py::test_independent" && row["outcome"] == "cached"
        }),
        "{changed}"
    );
    assert!(
        results.iter().any(|row| {
            row["nodeid"] == "test_dependent.py::test_dependent"
                && row["outcome"] == "failed"
                && row["longrepr"]
                    .as_str()
                    .is_some_and(|text| text.contains("trace input changed"))
        }),
        "{changed}"
    );
}

#[test]
fn computed_parametrization_scope_keeps_fixture_together_and_checks_dependency() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let dependency = repo.path().join("fixture_inputs.py");
    fs::write(
        &dependency,
        "WORKER_SCOPE = 'module'\nEXPECTED_STEPS = 64\n",
    )
    .unwrap();
    let mut shared = String::from(
        r#"import pytest
from fixture_inputs import EXPECTED_STEPS, WORKER_SCOPE

pytestmark = pytest.mark.parametrize(
    "bucket", [None], indirect=True, scope=WORKER_SCOPE,
)

@pytest.fixture
def bucket(request):
    seen = []
    yield seen
    assert len(seen) == EXPECTED_STEPS, f"saw {len(seen)} of {EXPECTED_STEPS} steps"
"#,
    );
    for index in 0..64 {
        shared.push_str(&format!(
            "\ndef test_step_{index:02}(bucket):\n    bucket.append({index})\n"
        ));
    }
    fs::write(repo.path().join("test_shared.py"), shared).unwrap();
    fs::write(
        repo.path().join("test_function_scope.py"),
        r#"import pytest

@pytest.mark.parametrize("value", list(range(48)), scope="function")
def test_value(value):
    assert value >= 0
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();
    let run = |shard_module_fixtures| {
        run_scoped_fixture_suite(
            &python,
            repo.path(),
            state.path(),
            "4",
            shard_module_fixtures,
        )
    };
    let (exit, cold) = run("0");
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"].as_u64(), Some(113));
    let worker_count = |report: &serde_json::Value, file: &str| {
        report["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                row["nodeid"].as_str().unwrap().starts_with(file) && row["outcome"] != "cached"
            })
            .map(|row| row["worker_id"].as_str().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    };
    assert_eq!(worker_count(&cold, "test_shared.py::"), 1);
    assert!(worker_count(&cold, "test_function_scope.py::") > 1);

    let (exit, opt_in) = run("1");
    assert_eq!(exit, Some(0), "{opt_in}");
    assert_eq!(opt_in["tests_cached"].as_u64(), Some(0));
    assert_eq!(worker_count(&opt_in, "test_shared.py::"), 1);

    let (exit, warm) = run("1");
    assert_eq!(exit, Some(0), "{warm}");
    assert!(warm["results"].as_array().unwrap().iter().any(|row| {
        row["nodeid"]
            .as_str()
            .unwrap()
            .starts_with("test_shared.py::test_step_00")
            && row["outcome"] == "cached"
    }));

    fs::write(
        &dependency,
        "WORKER_SCOPE = 'module'\nEXPECTED_STEPS = 640\n",
    )
    .unwrap();
    let (exit, changed) = run("1");
    assert_eq!(exit, Some(1), "{changed}");
    assert_eq!(worker_count(&changed, "test_shared.py::"), 1);
    let cases = changed["results"].as_array().unwrap();
    assert!(
        cases.iter().any(|row| {
            row["nodeid"]
                .as_str()
                .unwrap()
                .starts_with("test_shared.py::")
                && row["outcome"] == "error"
                && row["longrepr"]
                    .as_str()
                    .is_some_and(|message| message.contains("saw 64 of 640 steps"))
        }),
        "{changed}"
    );
    assert!(cases.iter().any(|row| {
        row["nodeid"] == "test_independent.py::test_independent" && row["outcome"] == "cached"
    }));
}

#[test]
fn parametrization_package_scope_keeps_files_on_the_fixture_owner() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    for name in ["dependent", "independent"] {
        let package = repo.path().join(name);
        fs::create_dir(&package).unwrap();
        fs::write(package.join("__init__.py"), "").unwrap();
        fs::write(
            package.join("fixture_inputs.py"),
            "def expected():\n    return ['a', 'b']\n",
        )
        .unwrap();
        fs::write(
            package.join("conftest.py"),
            r#"import pytest
from .fixture_inputs import expected

@pytest.fixture
def bucket(request):
    seen = []
    yield seen
    assert sorted(seen) == expected(), "shared package fixture saw different cases"
"#,
        )
        .unwrap();
        for (file, scope) in [("a", "'package'"), ("b", "PACKAGE_SCOPE")] {
            fs::write(
                package.join(format!("test_{file}.py")),
                format!(
                    r#"import pytest

PACKAGE_SCOPE = "package"

@pytest.mark.parametrize("bucket", [None], indirect=True, scope={scope})
def test_add(bucket):
    bucket.append("{file}")
"#,
                ),
            )
            .unwrap();
        }
    }
    let run = || run_scoped_fixture_suite(&python, repo.path(), state.path(), "4", "0");
    let (exit, cold) = run();
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"].as_u64(), Some(4));
    assert_eq!(cold["schedule_diagnostics"]["package_grouped_files"], 4);
    assert_eq!(
        cold["schedule_diagnostics"]["package_fixture_roots"],
        serde_json::json!(["dependent", "independent"]),
    );

    let (exit, warm) = run();
    assert_eq!(exit, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"].as_u64(), Some(4));

    fs::write(
        repo.path().join("dependent/fixture_inputs.py"),
        "def expected():\n    return ['a', 'changed']\n",
    )
    .unwrap();
    let (exit, changed) = run();
    assert_eq!(exit, Some(1), "{changed}");
    let results = changed["results"].as_array().unwrap();
    assert!(
        results.iter().any(|row| {
            row["nodeid"].as_str().unwrap().starts_with("dependent/")
                && row["outcome"] == "error"
                && row["longrepr"].as_str().is_some_and(|message| {
                    message.contains("shared package fixture saw different cases")
                })
        }),
        "{changed}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|row| {
                row["nodeid"].as_str().unwrap().starts_with("independent/")
                    && row["outcome"] == "cached"
            })
            .count(),
        2,
    );
}

#[test]
fn root_package_fixture_keeps_files_together_and_checks_dependency() {
    let Some(python) = find_test_python() else {
        return;
    };
    for (fixture_marker, parametrize) in [
        ("@pytest.fixture(scope=\"package\")", ""),
        (
            "@pytest.fixture",
            "@pytest.mark.parametrize(\"bucket\", [None], indirect=True, scope=\"package\")\n",
        ),
    ] {
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("root_package");
        let state = parent.path().join("state");
        fs::create_dir_all(repo.join("examples")).unwrap();
        fs::write(repo.join("__init__.py"), "").unwrap();
        let dependency = repo.join("fixture_inputs.py");
        fs::write(&dependency, "VALUE = 'before'\n").unwrap();
        fs::write(
            repo.join("conftest.py"),
            format!(
                r#"import pytest

{fixture_marker}
def bucket(request):
    from .fixture_inputs import VALUE

    assert request.scope == "package"
    labels = []
    yield labels, VALUE
    assert sorted(labels) == ["a", "b"], "root package fixture saw different cases"
"#,
            ),
        )
        .unwrap();
        for (file, label) in [("test_a.py", "a"), ("examples/test_b.py", "b")] {
            fs::write(
                repo.join(file),
                format!(
                    r#"import pytest

{parametrize}def test_add(bucket):
    labels, value = bucket
    labels.append("{label}")
    assert value == "before", "root fixture input changed"
"#,
                ),
            )
            .unwrap();
        }
        fs::write(
            repo.join("examples/test_other.py"),
            "def test_independent():\n    assert True\n",
        )
        .unwrap();

        let run = || run_scoped_fixture_suite(&python, &repo, &state, "4", "0");
        let (exit, cold) = run();
        assert_eq!(exit, Some(0), "{cold}");
        assert_eq!(cold["passed"], 3);
        assert_eq!(cold["schedule_diagnostics"]["package_grouped_files"], 2);
        assert_eq!(
            cold["schedule_diagnostics"]["package_fixture_roots"],
            serde_json::json!(["."]),
        );

        let (exit, warm) = run();
        assert_eq!(exit, Some(0), "{warm}");
        assert_eq!(warm["tests_cached"], 3);

        fs::write(&dependency, "VALUE = 'after'\n").unwrap();
        let (exit, changed) = run();
        assert_eq!(exit, Some(1), "{changed}");
        let results = changed["results"].as_array().unwrap();
        assert_eq!(results.len(), 3, "{changed}");
        for row in results {
            if row["nodeid"] == "examples/test_other.py::test_independent" {
                assert_eq!(row["outcome"], "cached", "{changed}");
            } else {
                assert_eq!(row["outcome"], "failed", "{changed}");
                assert!(
                    row["longrepr"]
                        .as_str()
                        .is_some_and(|text| text.contains("root fixture input changed")),
                    "{changed}"
                );
            }
        }
    }
}

#[test]
fn root_and_nested_package_initializer_hooks_share_execution_and_cache() {
    let Some(python) = find_test_python() else {
        return;
    };
    for at_root in [true, false] {
        let parent = tempfile::tempdir().unwrap();
        let repo = parent.path().join("initializer_suite");
        let state = parent.path().join("state");
        let package_name = if at_root { "" } else { "managed" };
        let package = repo.join(package_name);
        fs::create_dir_all(package.join("nested")).unwrap();
        fs::write(package.join("nested/__init__.py"), "").unwrap();
        let hooks = r#"
def setup_module():
    from . import seen
    from .seed import VALUE
    seen[:] = [VALUE]

def teardown_module():
    from . import seen
    assert sorted(seen[1:]) == ["a", "b"], f"package lifecycle saw {seen!r}"
"#;
        let init = if at_root {
            format!("seen = []\n{hooks}")
        } else {
            fs::write(package.join("hooks.py"), hooks).unwrap();
            "seen = []\nfrom .hooks import setup_module as setUpModule\nfrom .hooks import teardown_module as tearDownModule\n".to_owned()
        };
        fs::write(package.join("__init__.py"), init).unwrap();
        let dependency = package.join("seed.py");
        fs::write(&dependency, "VALUE = 'before'\n").unwrap();
        let member_dependency = package.join("member_input.py");
        fs::write(&member_dependency, "TOKEN = 'before'\n").unwrap();
        for (file, package_import, label) in
            [("test_a.py", ".", "a"), ("nested/test_b.py", "..", "b")]
        {
            let member_check = if label == "a" {
                "    from .member_input import TOKEN\n    assert TOKEN == 'before'\n"
            } else {
                ""
            };
            fs::write(
                package.join(file),
                format!(
                    r#"from {package_import} import seen

def test_package():
    seen.append("{label}")
    assert seen[0] == "before", "package initializer input changed"
{member_check}
"#,
                ),
            )
            .unwrap();
        }
        if !at_root {
            fs::write(
                repo.join("test_independent.py"),
                "def test_independent():\n    assert True\n",
            )
            .unwrap();
        }
        let run = |args: &[&str]| {
            run_scoped_fixture_suite_with_args(&python, &repo, &state, "4", "1", args)
        };
        let total = if at_root { 2 } else { 3 };
        let (exit, cold) = run(&[]);
        assert_eq!(exit, Some(0), "{cold}");
        assert_eq!(cold["passed"], total, "{cold}");
        assert_eq!(cold["schedule_diagnostics"]["package_grouped_files"], 2);
        assert_eq!(
            cold["schedule_diagnostics"]["package_fixture_roots"],
            serde_json::json!([if at_root { "." } else { package_name }]),
        );
        let (exit, warm) = run(&[]);
        assert_eq!(exit, Some(0), "{warm}");
        assert_eq!(warm["tests_cached"], total, "{warm}");

        if !at_root {
            fs::write(&member_dependency, "TOKEN = 'after'\n").unwrap();
            let (exit, impacted) = run(&["--changed", "managed/member_input.py"]);
            assert_eq!(exit, Some(1), "{impacted}");
            assert_eq!(impacted["failed"], 1, "{impacted}");
            assert_eq!(impacted["passed"], 1, "{impacted}");
            assert_eq!(impacted["errors"], 0, "{impacted}");
            assert_eq!(impacted["tests_cached"], 0, "{impacted}");
            assert_eq!(
                impacted["results"].as_array().unwrap().len(),
                2,
                "{impacted}"
            );
            fs::write(&member_dependency, "TOKEN = 'before'\n").unwrap();
        }

        let target = package.join("nested/test_b.py");
        let (exit, subset) = run(&[target.to_str().unwrap()]);
        assert_eq!(exit, Some(1), "{subset}");
        assert_eq!(subset["tests_cached"], 0, "{subset}");
        assert!(
            subset["results"].as_array().unwrap().iter().any(|row| {
                row["longrepr"]
                    .as_str()
                    .is_some_and(|text| text.contains("package lifecycle saw"))
            }),
            "{subset}"
        );

        fs::write(&dependency, "VALUE = 'after'\n").unwrap();
        let (exit, changed) = run(&[]);
        assert_eq!(exit, Some(1), "{changed}");
        let results = changed["results"].as_array().unwrap();
        assert_eq!(results.len(), total, "{changed}");
        for row in results {
            if row["nodeid"] == "test_independent.py::test_independent" {
                assert_eq!(row["outcome"], "cached", "{changed}");
            } else {
                assert_eq!(row["outcome"], "failed", "{changed}");
                assert!(
                    row["longrepr"]
                        .as_str()
                        .is_some_and(|text| text.contains("package initializer input changed")),
                    "{changed}"
                );
            }
        }
    }
}

#[test]
fn package_fixture_teardown_sees_all_consumers_after_a_dependency_edit() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let package = repo.path().join("managed");
    fs::create_dir_all(package.join("nested")).unwrap();
    fs::write(package.join("__init__.py"), "").unwrap();
    fs::write(package.join("nested/__init__.py"), "").unwrap();
    fs::write(
        package.join("conftest.py"),
        r#"
import pytest

@pytest.fixture(scope="package")
def shared_state():
    seen = []
    yield seen
    assert not ("edited" in seen and "b" in seen), f"package fixture checked {seen!r}"
"#,
    )
    .unwrap();
    let dependency = package.join("seed.py");
    fs::write(&dependency, "VALUE = 'original'\n").unwrap();
    fs::write(
        package.join("test_a.py"),
        r#"
def test_a(shared_state):
    from .seed import VALUE

    shared_state.append(VALUE)
"#,
    )
    .unwrap();
    fs::write(
        package.join("nested/test_b.py"),
        "def test_b(shared_state):\n    shared_state.append('b')\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();

    let run = |args: &[&str]| {
        run_scoped_fixture_suite_with_args(&python, repo.path(), state.path(), "4", "0", args)
    };
    let (exit, cold) = run(&[]);
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"], 3, "{cold}");
    assert_eq!(cold["schedule_diagnostics"]["package_grouped_files"], 2);
    let (exit, warm) = run(&[]);
    assert_eq!(exit, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"], 3, "{warm}");

    fs::write(&dependency, "VALUE = 'edited'\n").unwrap();
    let (exit, edited) = run(&[]);
    assert_eq!(exit, Some(1), "{edited}");
    assert_eq!(edited["errors"], 1, "{edited}");
    assert_eq!(edited["tests_cached"], 1, "{edited}");
    let rows = edited["results"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{edited}");
    assert!(rows.iter().any(|row| {
        row["nodeid"] == "test_independent.py::test_independent" && row["outcome"] == "cached"
    }));
    assert!(
        rows.iter().any(|row| {
            row["nodeid"] == "managed/test_a.py::test_a" && row["outcome"] == "passed"
        })
    );
    assert!(rows.iter().any(|row| {
        row["longrepr"]
            .as_str()
            .is_some_and(|text| text.contains("package fixture checked"))
    }));

    let (exit, impacted) = run(&["--changed", "managed/seed.py"]);
    assert_eq!(exit, Some(1), "{impacted}");
    assert_eq!(
        impacted["results"].as_array().unwrap().len(),
        2,
        "{impacted}"
    );
    assert_eq!(impacted["errors"], 1, "{impacted}");
    assert_eq!(impacted["tests_cached"], 0, "{impacted}");
}

#[test]
fn module_fixture_cache_misses_rerun_selected_consumers() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let dependency = repo.path().join("shared_input.py");
    fs::write(&dependency, "VALID = True\n").unwrap();
    fs::write(
        repo.path().join(".pyrn.toml"),
        "tainted_markers = [\"always_run\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\nmarkers = always_run: execute on every run\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("conftest.py"),
        r#"
import pytest

@pytest.fixture(scope="module")
def shared_state():
    seen = []
    yield seen
    assert sorted(seen) == ["a", "b"], f"module fixture saw {seen!r}"
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("test_dependency.py"),
        r#"
def test_a(shared_state):
    from shared_input import VALID
    shared_state.append("a")
    assert VALID

def test_b(shared_state):
    shared_state.append("b")
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("test_tainted.py"),
        r#"
import pytest

def test_a(shared_state):
    shared_state.append("a")

@pytest.mark.always_run
def test_b(shared_state):
    shared_state.append("b")

def test_independent_neighbor():
    assert True
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("test_independent.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();

    let run = || run_scoped_fixture_suite(&python, repo.path(), state.path(), "4", "0");
    let (exit, cold) = run();
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"], 6, "{cold}");
    let (exit, warm) = run();
    assert_eq!(exit, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"], 4, "{warm}");
    assert_eq!(warm["passed"], 2, "{warm}");

    fs::write(&dependency, "VALID = False\n").unwrap();
    let (exit, edited) = run();
    assert_eq!(exit, Some(1), "{edited}");
    assert_eq!(edited["failed"], 1, "{edited}");
    assert_eq!(edited["errors"], 0, "{edited}");
    assert_eq!(edited["tests_cached"], 2, "{edited}");
    let rows = edited["results"].as_array().unwrap();
    assert_eq!(rows.len(), 6, "{edited}");
    for (nodeid, outcome) in [
        ("test_dependency.py::test_a", "failed"),
        ("test_dependency.py::test_b", "passed"),
        ("test_independent.py::test_independent", "cached"),
        ("test_tainted.py::test_independent_neighbor", "cached"),
    ] {
        assert!(
            rows.iter()
                .any(|row| row["nodeid"] == nodeid && row["outcome"] == outcome),
            "{edited}"
        );
    }
}

#[test]
fn root_conftest_fixture_survives_work_units_and_checks_dependency() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let dependency = repo.path().join("fixture_inputs.py");
    fs::write(&dependency, "VALUE = 'before'\n").unwrap();
    fs::write(
        repo.path().join("conftest.py"),
        r#"import pytest

calls = []

def fixture_scope(fixture_name, config):
    return "package"

@pytest.fixture(scope=fixture_scope)
def bucket(request):
    from fixture_inputs import VALUE
    assert type(request.node).__name__ == "Session"
    calls.append(1)
    return VALUE, len(calls)
"#,
    )
    .unwrap();
    for file in ["test_a.py", "test_b.py"] {
        fs::write(
            repo.path().join(file),
            "def test_fixture(bucket):\n    assert bucket == ('before', 1)\n",
        )
        .unwrap();
    }
    fs::write(
        repo.path().join("test_other.py"),
        "def test_independent():\n    assert True\n",
    )
    .unwrap();

    let run = || run_scoped_fixture_suite(&python, repo.path(), state.path(), "1", "0");
    let (exit, cold) = run();
    assert_eq!(exit, Some(0), "{cold}");
    assert_eq!(cold["passed"], 3);
    assert_eq!(cold["worker_stats"][0]["units_run"], 3, "{cold}");

    let (exit, warm) = run();
    assert_eq!(exit, Some(0), "{warm}");
    assert_eq!(warm["tests_cached"], 3);

    fs::write(&dependency, "VALUE = 'after'\n").unwrap();
    let (exit, changed) = run();
    assert_eq!(exit, Some(1), "{changed}");
    let results: std::collections::BTreeMap<_, _> = changed["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["nodeid"].as_str().unwrap(),
                item["outcome"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        results,
        std::collections::BTreeMap::from([
            ("test_a.py::test_fixture", "failed"),
            ("test_b.py::test_fixture", "failed"),
            ("test_other.py::test_independent", "cached"),
        ]),
        "{changed}"
    );
}

#[test]
fn r2_03_maxfail_parametrize_does_not_poison_cas() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_param.py"),
        r#"import pytest

@pytest.mark.parametrize("x", [1, 2, 3])
def test_seq(x):
    assert x != 2
"#,
    )
    .unwrap();

    // Run 1: `-x --cache` stops at x=2 (x=1 passed, x=2 failed, x=3 never ran).
    let r1 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "-x",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(1));
    let j1 = parse_json_stdout(&r1.stdout);
    assert_eq!(
        j1["cache_seeded"].as_u64(),
        Some(0),
        "aborted parametrized family must not seed CAS: {j1}"
    );

    // Run 2: full `--cache` run must still fail (cannot serve stale passing hit).
    let r2 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(1));
    let j2 = parse_json_stdout(&r2.stdout);
    assert_eq!(j2["receipt"]["tests_cached"].as_u64(), Some(0));
}

#[test]
fn r2_04_session_teardown_error_does_not_poison_cas() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/conftest.py"),
        r#"import pytest

@pytest.fixture(scope="session")
def broken_session():
    yield "ok"
    raise RuntimeError("session teardown boom")
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_sess.py"),
        r#"def test_uses_session(broken_session):
    assert broken_session == "ok"
"#,
    )
    .unwrap();

    // Run 1: session teardown raises -> must fail and must NOT seed CAS.
    let r1 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(
        r1.status.code(),
        Some(0),
        "session teardown failure must fail"
    );
    let j1 = parse_json_stdout(&r1.stdout);
    assert_eq!(
        j1["cache_seeded"].as_u64(),
        Some(0),
        "session teardown error must block CAS seeding: {j1}"
    );

    // Run 2: repeating `--cache` must still fail (zero cached hits).
    let r2 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "-w",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_ne!(
        r2.status.code(),
        Some(0),
        "second --cache run must still fail"
    );
    let j2 = parse_json_stdout(&r2.stdout);
    assert_eq!(j2["receipt"]["tests_cached"].as_u64(), Some(0));
}

#[test]
fn r2_19_tia_coverage_requires_allow_partial_cov() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    if !python_has_coverage(&python) {
        eprintln!("skipping: coverage not installed");
        return;
    }
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("pkg")).unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(repo.path().join("pkg/__init__.py"), "").unwrap();
    fs::write(repo.path().join("pkg/mod_a.py"), "def f():\n    return 1\n").unwrap();
    fs::write(
        repo.path().join("tests/test_a.py"),
        "from pkg.mod_a import f\n\ndef test_f():\n    assert f() == 1\n",
    )
    .unwrap();

    let blocked = Command::new(pyrn_bin())
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--tia",
            "--changed",
            "pkg/mod_a.py",
            "--cov=pkg",
        ])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&blocked.stderr);
    assert!(
        stderr.contains("--allow-partial-cov"),
        "expected --allow-partial-cov guidance, got:\n{stderr}"
    );

    let allowed = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--tia",
            "--changed",
            "pkg/mod_a.py",
            "--cov=pkg",
            "--cov-report=",
            "--allow-partial-cov",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&allowed.stderr)
    );
}

#[test]
fn r2_32_and_r2_46_corrupt_cas_recovery_cache_aliases_config_init_and_doctor() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npython_files = [\"check_*.py\", \"test_*.py\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    // `config init` must preserve custom `python_files` from `pyproject.toml`.
    let init = Command::new(pyrn_bin())
        .args([
            "config",
            "init",
            "--repo",
            repo.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));
    let pyrn_toml = fs::read_to_string(repo.path().join(".pyrn.toml")).unwrap();
    assert!(
        pyrn_toml.contains("check_*.py"),
        "config init clobbered custom python_files:\n{pyrn_toml}"
    );

    // Seed CAS cache first so `cas_cache.sqlite3` exists on disk.
    let seed = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(seed.status.code(), Some(0));

    // `cache stats` alias displays empty-collection stats in human mode.
    let stats_out = Command::new(pyrn_bin())
        .args([
            "--plain",
            "cache",
            "stats",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(stats_out.status.code(), Some(0));
    let stats_txt = String::from_utf8_lossy(&stats_out.stdout);
    assert!(
        stats_txt.contains("Empty-collect"),
        "expected empty-collection row in cache status:\n{stats_txt}"
    );
    assert!(
        stats_txt.contains("not tracked (read-only lock-free CAS lookups)"),
        "expected honest untracked cache-hits label in cache status:\n{stats_txt}"
    );
    assert!(
        stats_txt.contains("per static AST nodeid"),
        "expected static AST nodeid accounting note in cache status:\n{stats_txt}"
    );
    assert!(
        !stats_txt.contains("Cache hits     0 cumulative hits")
            && !stats_txt.contains("0 cumulative hits across"),
        "cache status must not display misleading zero cumulative hits label:\n{stats_txt}"
    );

    // Corrupt every `cas_cache.sqlite3` in the cache dir.
    let mut cas_dbs = Vec::new();
    find_files_named(cache.path(), "cas_cache.sqlite3", &mut cas_dbs);
    assert!(!cas_dbs.is_empty(), "expected cas_cache.sqlite3 to exist");
    for db in &cas_dbs {
        fs::write(db, b"NOT A VALID SQLITE DATABASE".repeat(100)).unwrap();
    }

    // `cache status`, `cache prune --max-age-days 0`, `run --cache`, and `cache clear` must recover cleanly.
    let status_rec = Command::new(pyrn_bin())
        .args([
            "cache",
            "status",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(status_rec.status.code(), Some(0));

    // Re-corrupt and verify `cache prune --max-age-days 0` recovers.
    for db in &cas_dbs {
        fs::write(db, b"NOT A VALID SQLITE DATABASE".repeat(100)).unwrap();
    }
    let prune_rec = Command::new(pyrn_bin())
        .args([
            "cache",
            "prune",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--max-age-days",
            "0",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(prune_rec.status.code(), Some(0));

    // Re-corrupt and verify `run --cache` recovers.
    for db in &cas_dbs {
        fs::write(db, b"NOT A VALID SQLITE DATABASE".repeat(100)).unwrap();
    }
    let run_rec = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(run_rec.status.code(), Some(0));

    // `cache clear` removes the DB cleanly.
    let clear_out = Command::new(pyrn_bin())
        .args([
            "cache",
            "clear",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(clear_out.status.code(), Some(0));
    let clear_j = parse_json_stdout(&clear_out.stdout);
    assert_eq!(clear_j["cleared"].as_bool(), Some(true));

    // `doctor` exits non-zero and sets `"ok": false` when Python is missing.
    let bad_doc = Command::new(pyrn_bin())
        .args([
            "doctor",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            "nonexistent_python_binary_for_r2_46",
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_doc.status.code(), Some(1));
    let bad_doc_j = parse_json_stdout(&bad_doc.stdout);
    assert_eq!(bad_doc_j["ok"].as_bool(), Some(false));
}

#[test]
fn r2_33_relative_python_with_repo_from_different_cwd() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let parent = tempfile::tempdir().unwrap();
    let repo = parent.path().join("proj");
    let cache = parent.path().join("cache");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::create_dir_all(repo.join("bin")).unwrap();
    fs::write(
        repo.join("tests/test_a.py"),
        "def test_a():\n    assert True\n",
    )
    .unwrap();

    #[cfg(windows)]
    let (shim_rel, shim_path) = {
        let p = repo.join("bin").join("py_shim.cmd");
        fs::write(&p, format!("@echo off\r\n\"{python}\" %*\r\n")).unwrap();
        ("bin\\py_shim.cmd", p)
    };
    #[cfg(not(windows))]
    let (shim_rel, shim_path) = {
        use std::os::unix::fs::PermissionsExt;
        let p = repo.join("bin").join("py_shim.sh");
        fs::write(&p, format!("#!/bin/sh\nexec \"{python}\" \"$@\"\n")).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        ("bin/py_shim.sh", p)
    };
    assert!(shim_path.is_file());

    // Invoke both `doctor` and uncached `run` from `parent` (cwd != repo).
    let doc = Command::new(pyrn_bin())
        .current_dir(parent.path())
        .args([
            "doctor",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            shim_rel,
            "--cache-dir",
            cache.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        doc.status.code(),
        Some(0),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc.stderr)
    );
    let doc_j = parse_json_stdout(&doc.stdout);
    assert!(doc_j["doctor"]["python_version"].is_string());
    assert!(doc_j["doctor"]["pytest_version"].is_string());

    let run = Command::new(pyrn_bin())
        .current_dir(parent.path())
        .args([
            "run",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            shim_rel,
            "--cache-dir",
            cache.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        run.status.code(),
        Some(0),
        "run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

#[test]
fn r2_40_exit_code_parity_nonexistent_nodeid_invalid_marker_and_collection_error() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_syntax_bad.py"),
        "def test_broken(:\n    pass\n",
    )
    .unwrap();

    // 1. Nonexistent explicit nodeid in an existing file -> exit code 4 (not 0).
    let missing_nodeid = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "tests/test_ok.py::test_does_not_exist",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        missing_nodeid.status.code(),
        Some(4),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&missing_nodeid.stdout),
        String::from_utf8_lossy(&missing_nodeid.stderr)
    );

    // 2. Invalid `-m` expression -> exit code 4.
    let bad_marker = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-m",
            "(((",
            "tests/test_ok.py",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        bad_marker.status.code(),
        Some(4),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&bad_marker.stdout),
        String::from_utf8_lossy(&bad_marker.stderr)
    );

    // 3. Collection error (SyntaxError) -> exit code 2.
    let collect_err = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "tests/test_syntax_bad.py",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        collect_err.status.code(),
        Some(2),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&collect_err.stdout),
        String::from_utf8_lossy(&collect_err.stderr)
    );
}

#[test]
fn r2_42_r2_43_and_r2_44_deselect_bare_cov_xfail_xpass_ndjson_junit_and_json_out() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_outcomes.py"),
        r#"import pytest

def test_pass():
    assert True

@pytest.mark.skip(reason="explicit skip note")
def test_skip():
    assert True

@pytest.mark.xfail(reason="expected issue")
def test_xfail():
    assert False

@pytest.mark.xfail(reason="surprise pass")
def test_xpass():
    assert True
"#,
    )
    .unwrap();

    // 1. Human output displays xfailed & xpassed; receipt/JUnit/NDJSON schemas include them cleanly.
    let junit_path = repo.path().join("out/junit.xml");
    let receipt_path = repo.path().join("out/receipt.json");
    let human = Command::new(pyrn_bin())
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--top-slow",
            "0",
            "--junitxml",
            junit_path.to_str().unwrap(),
            "--receipt-out",
            receipt_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(human.status.code(), Some(0));
    let human_s = String::from_utf8_lossy(&human.stdout);
    assert!(human_s.contains("xfailed"), "missing xfailed:\n{human_s}");
    assert!(human_s.contains("xpassed"), "missing xpassed:\n{human_s}");

    let receipt_j: serde_json::Value =
        serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    assert_eq!(receipt_j["tests_xfailed"].as_u64(), Some(1));
    assert_eq!(receipt_j["tests_xpassed"].as_u64(), Some(1));

    let junit_xml = fs::read_to_string(&junit_path).unwrap();
    assert!(
        junit_xml.contains("message=\"explicit skip note\""),
        "JUnit skip message was not cleaned:\n{junit_xml}"
    );
    assert!(
        !junit_xml.contains("Skipped: explicit skip note')"),
        "raw Python skip tuple leaked into JUnit XML:\n{junit_xml}"
    );

    // 2. `--ndjson --metrics-kv` emits pure valid JSONL with xfailed/xpassed/errors on `run_finished`.
    let ndjson = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--ndjson",
            "--metrics-kv",
        ])
        .output()
        .unwrap();
    assert_eq!(ndjson.status.code(), Some(0));
    let ndjson_s = String::from_utf8_lossy(&ndjson.stdout);
    let mut finished = None;
    for line in ndjson_s.lines().filter(|l| !l.trim().is_empty()) {
        let parsed: serde_json::Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("corrupt NDJSON line ({e}): {line}"));
        if parsed["type"] == "run_finished" {
            finished = Some(parsed);
        }
    }
    let finished = finished.expect("expected run_finished NDJSON event");
    assert_eq!(finished["xfailed"].as_u64(), Some(1));
    assert_eq!(finished["xpassed"].as_u64(), Some(1));
    assert_eq!(finished["errors"].as_u64(), Some(0));

    // 3. First-class `--deselect` skips the specified test.
    let desel = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--deselect",
            "tests/test_outcomes.py::test_xpass",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(desel.status.code(), Some(0));
    let desel_j = parse_json_stdout(&desel.stdout);
    assert_eq!(desel_j["receipt"]["tests_xpassed"].as_u64(), Some(0));
    assert_eq!(desel_j["receipt"]["tests_total"].as_u64(), Some(3));

    // 4. Bare `--cov` does not swallow positional target `tests/test_outcomes.py::test_pass`.
    if python_has_coverage(&python) {
        let bare_cov = Command::new(pyrn_bin())
            .args([
                "run",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
                "--cov",
                "tests/test_outcomes.py::test_pass",
                "--cov-report=",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            bare_cov.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&bare_cov.stderr)
        );
        let bare_cov_j = parse_json_stdout(&bare_cov.stdout);
        assert_eq!(bare_cov_j["receipt"]["tests_total"].as_u64(), Some(1));
    }

    // 5. `--json-out` includes `impact` and `full_fallback_reasons` under `--tia`.
    let json_out_path = repo.path().join("out/report.json");
    let tia_out = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--tia",
            "--changed",
            "pyproject.toml",
            "--json-out",
            json_out_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(tia_out.status.code(), Some(0));
    let file_j: serde_json::Value =
        serde_json::from_slice(&fs::read(&json_out_path).unwrap()).unwrap();
    assert!(file_j.get("impact").is_some(), "missing impact: {file_j}");
    assert!(file_j.get("cas_reads_bypassed").is_none());
    assert_eq!(
        file_j["full_fallback_reasons"],
        file_j["impact"]["full_fallback_reasons"]
    );
    assert!(
        file_j["full_fallback_reasons"]
            .as_array()
            .is_some_and(|a| !a.is_empty()),
        "missing non-empty full_fallback_reasons: {file_j}"
    );
}

#[test]
fn r2_49_trace_export_prunes_deleted_and_renamed_tests() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_keep.py"),
        "def test_old_name():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_deleted.py"),
        "def test_gone():\n    assert True\n",
    )
    .unwrap();

    let trace1 = repo.path().join("traces/t1.json");
    let r1 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--trace-out",
            trace1.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(0));

    // Delete `tests/test_deleted.py` and rename `test_old_name` -> `test_new_name`.
    fs::remove_file(repo.path().join("tests/test_deleted.py")).unwrap();
    fs::write(
        repo.path().join("tests/test_keep.py"),
        "def test_new_name():\n    assert True\n",
    )
    .unwrap();

    let trace2 = repo.path().join("traces/t2.json");
    let r2 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--trace-in",
            trace1.to_str().unwrap(),
            "--trace-out",
            trace2.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(0));

    let exported: serde_json::Value = serde_json::from_slice(&fs::read(&trace2).unwrap()).unwrap();
    let nodeids: Vec<&str> = exported["tests"]
        .as_array()
        .expect("tests array")
        .iter()
        .filter_map(|t| t["nodeid"].as_str())
        .collect();
    assert!(
        nodeids.contains(&"tests/test_keep.py::test_new_name"),
        "missing renamed test in trace export: {nodeids:?}"
    );
    assert!(
        !nodeids.contains(&"tests/test_keep.py::test_old_name"),
        "stale renamed test was not pruned: {nodeids:?}"
    );
    assert!(
        !nodeids.contains(&"tests/test_deleted.py::test_gone"),
        "deleted file test was not pruned: {nodeids:?}"
    );
}

#[test]
fn r2_02_daemon_untraced_run_does_not_poison_cold_cas() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_dyn_env.py"),
        r#"import os

def test_secret_env():
    assert os.environ.get("PYRN_R2_02_GATE", "ok") == "ok"
"#,
    )
    .unwrap();

    // Start warm daemon in the background.
    let mut daemon_child = Command::new(pyrn_bin())
        .args([
            "daemon",
            "start",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-w",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    struct DaemonGuard<'a> {
        child: &'a mut std::process::Child,
        repo: &'a Path,
        python: &'a str,
        cache: &'a Path,
    }
    impl Drop for DaemonGuard<'_> {
        fn drop(&mut self) {
            let _ = Command::new(pyrn_bin())
                .args([
                    "daemon",
                    "stop",
                    "--repo",
                    self.repo.to_str().unwrap(),
                    "--python",
                    self.python,
                    "--cache-dir",
                    self.cache.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let _guard = DaemonGuard {
        child: &mut daemon_child,
        repo: repo.path(),
        python: &python,
        cache: cache.path(),
    };

    // Wait for daemon readiness.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while Instant::now() < deadline {
        let st = Command::new(pyrn_bin())
            .args([
                "daemon",
                "status",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        if st.success() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(ready, "daemon failed to become ready in time");

    // Step 1: untraced `--daemon` run imports modules before tracing starts.
    let r1 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--daemon",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(0));

    // Step 2: `--daemon --cache` on the already-untraced daemon MUST NOT seed CAS.
    let r2 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--daemon",
            "--cache",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(0));
    let j2 = parse_json_stdout(&r2.stdout);
    assert_eq!(
        j2["cache_seeded"].as_u64(),
        Some(0),
        "daemon with prior untraced runs must not seed CAS: {j2}"
    );

    // Step 3: cold `--cache` with breaking env var MUST fail (not serve poisoned pass).
    let r3 = Command::new(pyrn_bin())
        .env("PYRN_R2_02_GATE", "broken")
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--cache",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r3.status.code(),
        Some(1),
        "cold --cache must fail with broken env var"
    );
}

#[test]
fn r2_50_action_yml_windows_extra_args_preserves_backslashes() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python found");
        return;
    };
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let action_yml = manifest_dir.join("../../action.yml");
    let text = fs::read_to_string(&action_yml).expect("read action.yml");

    // Verify `action.yml` uses backslash-preserving `shlex` splitting on Windows.
    assert!(
        text.contains("lex.escape = \"\""),
        "action.yml must disable backslash escape stripping on Windows"
    );
    let script = r#"
import json, shlex

def split_extra_args(raw, is_windows):
    if is_windows:
        lex = shlex.shlex(raw, posix=True)
        lex.whitespace_split = True
        lex.escape = ""
        lex.commenters = ""
        return list(lex)
    return shlex.split(raw)

res = split_extra_args(r'--basetemp=C:\temp\pytest_out -k "foo bar" --opt="C:\dir with space\x"', True)
print(json.dumps(res))
"#;
    let out = Command::new(&python).args(["-c", script]).output().unwrap();
    assert!(out.status.success());
    let parsed: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        parsed,
        vec![
            r"--basetemp=C:\temp\pytest_out",
            "-k",
            "foo bar",
            r"--opt=C:\dir with space\x",
        ]
    );
}

#[test]
fn r2_40_maxfail_with_multiple_explicit_nodeids_does_not_misclassify_unexecuted_as_not_found() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_a.py"),
        "def test_fail():\n    assert False\n\ndef test_ok():\n    assert True\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_b.py"),
        "def test_later():\n    assert True\n",
    )
    .unwrap();

    // 1. Same-file multiple explicit selectors + `--maxfail=1`: must exit 1 (`Failed`), NOT 4.
    let rep1_path = repo.path().join("out/rep1.json");
    let r1 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--maxfail=1",
            "-w",
            "1",
            "--json-out",
            rep1_path.to_str().unwrap(),
            "--json",
            "tests/test_a.py::test_fail",
            "tests/test_a.py::test_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r1.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&r1.stdout),
        String::from_utf8_lossy(&r1.stderr)
    );
    let rep1: serde_json::Value = serde_json::from_slice(&fs::read(&rep1_path).unwrap()).unwrap();
    assert!(
        rep1["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "aborted --maxfail run must not emit fake not-found errors: {rep1}"
    );

    // 2. Cross-file multiple explicit selectors + `-x`: must exit 1 (`Failed`), NOT 4.
    let rep2_path = repo.path().join("out/rep2.json");
    let r2 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-x",
            "-w",
            "1",
            "--json-out",
            rep2_path.to_str().unwrap(),
            "--json",
            "tests/test_a.py::test_fail",
            "tests/test_b.py::test_later",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r2.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&r2.stdout),
        String::from_utf8_lossy(&r2.stderr)
    );
    let rep2: serde_json::Value = serde_json::from_slice(&fs::read(&rep2_path).unwrap()).unwrap();
    assert!(
        rep2["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "aborted -x run must not emit fake not-found errors: {rep2}"
    );

    // 3. `-x` with a genuinely nonexistent explicit nodeid (0 failures) must still exit 4.
    let r3 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-x",
            "-w",
            "1",
            "--json",
            "tests/test_a.py::test_missing_for_real",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r3.status.code(),
        Some(4),
        "genuinely nonexistent selector under -x must still exit 4"
    );
}

#[test]
fn r2_43_cold_ndjson_streams_events_incrementally_before_run_finished() {
    use std::io::{BufRead, BufReader};

    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/test_stream.py"),
        r#"import time

def test_01_fast():
    assert True

def test_02_slow():
    time.sleep(1.5)
    assert True
"#,
    )
    .unwrap();

    let mut child = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--ndjson",
            "-w",
            "1",
            "tests/test_stream.py",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().expect("piped stdout");
    let reader = BufReader::new(stdout);
    let mut started_at: Option<Instant> = None;
    let mut fast_finished_at: Option<Instant> = None;
    let mut finished_at: Option<Instant> = None;
    let mut finished_events: Vec<serde_json::Value> = Vec::new();

    for line_res in reader.lines() {
        let line = line_res.expect("read ndjson line");
        if line.trim().is_empty() {
            continue;
        }
        let ev: serde_json::Value =
            serde_json::from_str(&line).unwrap_or_else(|e| panic!("invalid NDJSON ({e}): {line}"));
        let now = Instant::now();
        match ev["type"].as_str() {
            Some("run_started") => {
                started_at.get_or_insert(now);
            }
            Some("test_finished") => {
                if ev["nodeid"]
                    .as_str()
                    .is_some_and(|n| n.ends_with("::test_01_fast"))
                {
                    fast_finished_at.get_or_insert(now);
                }
            }
            Some("run_finished") => {
                finished_at.get_or_insert(now);
                finished_events.push(ev);
            }
            _ => {}
        }
    }

    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    let started_t = started_at.expect("expected live run_started event");
    let fast_t = fast_finished_at.expect("expected live test_finished for test_01_fast");
    let done_t = finished_at.expect("expected final run_finished event");
    assert_eq!(
        finished_events.len(),
        1,
        "must emit exactly one run_finished event: {finished_events:?}"
    );
    assert_eq!(finished_events[0]["passed"].as_u64(), Some(2));
    assert_eq!(finished_events[0]["errors"].as_u64(), Some(0));
    assert_eq!(finished_events[0]["xfailed"].as_u64(), Some(0));
    assert_eq!(finished_events[0]["xpassed"].as_u64(), Some(0));
    assert!(
        fast_t >= started_t,
        "test_01_fast must arrive after run_started"
    );
    let delta = done_t.saturating_duration_since(fast_t);
    assert!(
        delta >= Duration::from_millis(500),
        "expected test_01_fast NDJSON event to stream incrementally before test_02_slow finished (delta={delta:?})"
    );
}

#[test]
fn r2_40_config_addopts_filter_on_explicit_nodeid_exits_5_without_not_found() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pytest.ini"),
        "[pytest]\naddopts = -k other\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n",
    )
    .unwrap();

    // 1. Existing explicit nodeid deselected by `pytest.ini` `addopts = -k other` with
    //    `--fail-on-empty` must return exit code 5 (no tests ran) with ZERO `ERROR: not found`.
    let rep_path = repo.path().join("out/rep_addopts.json");
    let r1 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--fail-on-empty",
            "-w",
            "1",
            "--json-out",
            rep_path.to_str().unwrap(),
            "--json",
            "tests/test_ok.py::test_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r1.status.code(),
        Some(5),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&r1.stdout),
        String::from_utf8_lossy(&r1.stderr)
    );
    let rep1: serde_json::Value = serde_json::from_slice(&fs::read(&rep_path).unwrap()).unwrap();
    assert!(
        rep1["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "deselected explicit nodeid must not emit ERROR: not found: {rep1}"
    );

    // 2. Also verify `pyproject.toml` `addopts = ["-m", "slow"]` with `--fail-on-empty`
    //    exits 5 without misclassifying as exit 4 (`ERROR: not found`).
    fs::remove_file(repo.path().join("pytest.ini")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\naddopts = [\"-m\", \"slow\"]\n",
    )
    .unwrap();
    let rep2_path = repo.path().join("out/rep_marker.json");
    let r2 = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--fail-on-empty",
            "-w",
            "1",
            "--json-out",
            rep2_path.to_str().unwrap(),
            "--json",
            "tests/test_ok.py::test_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r2.status.code(),
        Some(5),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&r2.stdout),
        String::from_utf8_lossy(&r2.stderr)
    );
    let rep2: serde_json::Value = serde_json::from_slice(&fs::read(&rep2_path).unwrap()).unwrap();
    assert!(
        rep2["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "marker-filtered explicit nodeid must not emit ERROR: not found: {rep2}"
    );

    // 3. Also verify `PYTEST_ADDOPTS=-k other` with `--fail-on-empty` exits 5 with zero not-found.
    fs::remove_file(repo.path().join("pyproject.toml")).unwrap();
    let rep3_path = repo.path().join("out/rep_env_addopts.json");
    let r3 = Command::new(pyrn_bin())
        .env("PYTEST_ADDOPTS", "-k other")
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--fail-on-empty",
            "-w",
            "1",
            "--json-out",
            rep3_path.to_str().unwrap(),
            "--json",
            "tests/test_ok.py::test_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r3.status.code(),
        Some(5),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&r3.stdout),
        String::from_utf8_lossy(&r3.stderr)
    );
    let rep3: serde_json::Value = serde_json::from_slice(&fs::read(&rep3_path).unwrap()).unwrap();
    assert!(
        rep3["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "PYTEST_ADDOPTS-deselected explicit nodeid must not emit ERROR: not found: {rep3}"
    );
}

#[test]
fn r2_40_plugin_collection_modifyitems_deselect_explicit_nodeid_exits_5_cold_and_daemon() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping: no Python with pytest found");
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("tests/conftest.py"),
        r#"def pytest_collection_modifyitems(config, items):
    keep = []
    deselected = []
    for item in items:
        if item.name == "test_ok":
            deselected.append(item)
        else:
            keep.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = keep
"#,
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_ok.py"),
        "def test_ok():\n    assert True\n\ndef test_other():\n    assert True\n",
    )
    .unwrap();

    // 1. Cold mode: plugin deselects explicit `tests/test_ok.py::test_ok` -> exits 5, no not-found.
    let rep_cold_path = repo.path().join("out/rep_plugin_cold.json");
    let cold = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--fail-on-empty",
            "-w",
            "1",
            "--json-out",
            rep_cold_path.to_str().unwrap(),
            "--json",
            "tests/test_ok.py::test_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        cold.status.code(),
        Some(5),
        "cold stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&cold.stdout),
        String::from_utf8_lossy(&cold.stderr)
    );
    let rep_cold: serde_json::Value =
        serde_json::from_slice(&fs::read(&rep_cold_path).unwrap()).unwrap();
    assert_eq!(rep_cold["deselected"].as_u64(), Some(1));
    assert!(
        rep_cold["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "plugin-deselected explicit nodeid (cold) must not emit ERROR: not found: {rep_cold}"
    );

    // 2. Genuinely nonexistent explicit selector in the same repo must still exit 4.
    let missing = Command::new(pyrn_bin())
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--fail-on-empty",
            "-w",
            "1",
            "--json",
            "tests/test_ok.py::test_truly_missing",
        ])
        .output()
        .unwrap();
    assert_eq!(
        missing.status.code(),
        Some(4),
        "truly missing explicit selector must still exit 4: {}",
        String::from_utf8_lossy(&missing.stdout)
    );

    // 3. Daemon mode: plugin deselects explicit `tests/test_ok.py::test_ok` -> exits 5, no not-found.
    let mut daemon_child = Command::new(pyrn_bin())
        .args([
            "daemon",
            "start",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-w",
            "1",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    struct DaemonStopGuard<'a> {
        child: &'a mut std::process::Child,
        repo: &'a Path,
        python: &'a str,
        cache: &'a Path,
    }
    impl Drop for DaemonStopGuard<'_> {
        fn drop(&mut self) {
            let _ = Command::new(pyrn_bin())
                .args([
                    "daemon",
                    "stop",
                    "--repo",
                    self.repo.to_str().unwrap(),
                    "--python",
                    self.python,
                    "--cache-dir",
                    self.cache.to_str().unwrap(),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
    let _guard = DaemonStopGuard {
        child: &mut daemon_child,
        repo: repo.path(),
        python: &python,
        cache: cache.path(),
    };

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut ready = false;
    while Instant::now() < deadline {
        let st = Command::new(pyrn_bin())
            .args([
                "daemon",
                "status",
                "--repo",
                repo.path().to_str().unwrap(),
                "--python",
                &python,
                "--cache-dir",
                cache.path().to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap();
        if st.success() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(ready, "daemon failed to become ready in time");

    let rep_daemon_path = repo.path().join("out/rep_plugin_daemon.json");
    let daemon_run = Command::new(pyrn_bin())
        .args([
            "run",
            "--daemon",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--fail-on-empty",
            "--json-out",
            rep_daemon_path.to_str().unwrap(),
            "--json",
            "tests/test_ok.py::test_ok",
        ])
        .output()
        .unwrap();
    assert_eq!(
        daemon_run.status.code(),
        Some(5),
        "daemon stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&daemon_run.stdout),
        String::from_utf8_lossy(&daemon_run.stderr)
    );
    let rep_daemon: serde_json::Value =
        serde_json::from_slice(&fs::read(&rep_daemon_path).unwrap()).unwrap();
    assert_eq!(rep_daemon["deselected"].as_u64(), Some(1));
    assert!(
        rep_daemon["collection_errors"]
            .as_array()
            .is_some_and(Vec::is_empty),
        "plugin-deselected explicit nodeid (daemon) must not emit ERROR: not found: {rep_daemon}"
    );
}

#[test]
fn cache_status_clarifies_untracked_and_recorded_hits_without_breaking_json() {
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();

    // Initialize the cache DB and locate its exact path via `--json`.
    let init = Command::new(pyrn_bin())
        .args([
            "cache",
            "status",
            "--repo",
            repo.path().to_str().unwrap(),
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));
    let init_json: serde_json::Value = serde_json::from_slice(&init.stdout).unwrap();
    let db_path = PathBuf::from(init_json["cas_db_path"].as_str().unwrap());

    // Seed a passing entry and perform a read-only hit lookup (`record_hits = true` is ignored).
    let mut cas = pyrn_core::CasTestCache::open(&db_path).unwrap();
    cas.put_passing_batch(&[pyrn_core::CachedTestEntry {
        cache_key: "a".repeat(64),
        role: pyrn_core::SlotRole::Agent,
        project_fp: "proj-fp-1".to_owned(),
        env_fingerprint: "env-fp-1".to_owned(),
        nodeid: "tests/test_param.py::test_cases".to_owned(),
        outcome: "passed".to_owned(),
        duration_ms: 1.5,
        commit_sha: "abc1234".to_owned(),
        witness_128b: "w".repeat(32),
        confidence_tier: "strict_impacted".to_owned(),
        created_at_epoch_s: 1_700_000_000,
        hit_count: 0,
    }])
    .unwrap();
    let hits = cas
        .lookup_passing_hits(
            pyrn_core::SlotRole::Agent,
            "proj-fp-1",
            "env-fp-1",
            &["a".repeat(64)],
            true,
        )
        .unwrap();
    assert_eq!(hits.len(), 1);
    drop(cas);

    // Human output must explain hit counting honestly and note static AST nodeid units.
    let plain_out = Command::new(pyrn_bin())
        .args([
            "--plain",
            "cache",
            "status",
            "--repo",
            repo.path().to_str().unwrap(),
            "--cache-dir",
            cache.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(plain_out.status.code(), Some(0));
    let plain_txt = String::from_utf8_lossy(&plain_out.stdout);
    assert!(
        plain_txt.contains("per static AST nodeid"),
        "expected static AST nodeid label:\n{plain_txt}"
    );
    assert!(
        plain_txt.contains("1 distinct project(s)"),
        "expected distinct project count row:\n{plain_txt}"
    );
    assert!(
        plain_txt.contains("not tracked (read-only lock-free CAS lookups)"),
        "expected untracked hit-counter explanation:\n{plain_txt}"
    );
    assert!(
        !plain_txt.contains("0 cumulative hits across"),
        "must not print misleading zero cumulative hits:\n{plain_txt}"
    );

    // JSON schema preserves `stats.total_hits` and `stats.distinct_projects`,
    // and marks `stats.hits_tracked: false` so untracked reads are distinct from zero hits.
    let json_out = Command::new(pyrn_bin())
        .args([
            "cache",
            "status",
            "--repo",
            repo.path().to_str().unwrap(),
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(json_out.status.code(), Some(0));
    let json_val: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(json_val["command"].as_str(), Some("cache.status"));
    assert_eq!(json_val["stats"]["total_entries"].as_i64(), Some(1));
    assert_eq!(json_val["stats"]["total_hits"].as_i64(), Some(0));
    assert_eq!(json_val["stats"]["hits_tracked"].as_bool(), Some(false));
    assert_eq!(json_val["stats"]["distinct_projects"].as_i64(), Some(1));

    // Pre-existing non-zero `hit_count` rows are still surfaced with a clear caveat.
    let mut cas = pyrn_core::CasTestCache::open(&db_path).unwrap();
    cas.put_passing_batch(&[pyrn_core::CachedTestEntry {
        cache_key: "b".repeat(64),
        role: pyrn_core::SlotRole::Agent,
        project_fp: "proj-fp-2".to_owned(),
        env_fingerprint: "env-fp-1".to_owned(),
        nodeid: "tests/test_other.py::test_ok".to_owned(),
        outcome: "passed".to_owned(),
        duration_ms: 2.0,
        commit_sha: "def5678".to_owned(),
        witness_128b: "w".repeat(32),
        confidence_tier: "strict_impacted".to_owned(),
        created_at_epoch_s: 1_700_000_000,
        hit_count: 7,
    }])
    .unwrap();
    drop(cas);

    let recorded_out = Command::new(pyrn_bin())
        .args([
            "--plain",
            "cache",
            "status",
            "--repo",
            repo.path().to_str().unwrap(),
            "--cache-dir",
            cache.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(recorded_out.status.code(), Some(0));
    let recorded_txt = String::from_utf8_lossy(&recorded_out.stdout);
    assert!(
        recorded_txt.contains("2 distinct project(s)"),
        "expected updated project count:\n{recorded_txt}"
    );
    assert!(
        recorded_txt.contains("7 recorded (not incremented on read-only CAS lookups)"),
        "expected recorded-hits caveat:\n{recorded_txt}"
    );

    // Pre-existing recorded hit_count rows stay visible in JSON with `hits_tracked: false`.
    let recorded_json_out = Command::new(pyrn_bin())
        .args([
            "cache",
            "status",
            "--repo",
            repo.path().to_str().unwrap(),
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(recorded_json_out.status.code(), Some(0));
    let recorded_json: serde_json::Value =
        serde_json::from_slice(&recorded_json_out.stdout).unwrap();
    assert_eq!(recorded_json["stats"]["total_hits"].as_i64(), Some(7));
    assert_eq!(
        recorded_json["stats"]["hits_tracked"].as_bool(),
        Some(false)
    );
}
