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

fn query_python_version(python: &str) -> String {
    let out = Command::new(python)
        .args([
            "-c",
            "import sys; print('.'.join(map(str, sys.version_info[:3])))",
        ])
        .output()
        .expect("query python version");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_sample_git_repo(root: &Path) {
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join(".gitignore"),
        "__pycache__/\n*.pyc\n.pytest_cache/\n",
    )
    .unwrap();
    fs::write(
        root.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    fs::write(root.join("mod_a.py"), "def fn_a():\n    return 'A'\n").unwrap();
    fs::write(root.join("mod_b.py"), "def fn_b():\n    return 'B'\n").unwrap();
    fs::write(
        root.join("tests/test_a.py"),
        "from mod_a import fn_a\n\ndef test_a():\n    assert fn_a() == 'A'\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_b.py"),
        "from mod_b import fn_b\n\ndef test_b():\n    assert fn_b() == 'B'\n",
    )
    .unwrap();

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci@example.com"][..],
        &["config", "user.name", "CI"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .args(args)
            .current_dir(root)
            .status()
            .expect("run git");
        assert!(st.success(), "git {args:?} failed");
    }
}

fn find_bash_exe() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for cand in [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
        ] {
            let p = PathBuf::from(cand);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let p = PathBuf::from("/bin/bash");
        p.is_file().then_some(p)
    }
}

fn extract_execute_step_script(action_yml: &str) -> String {
    let marker = "    - name: Execute pyrn\n";
    let start = action_yml
        .find(marker)
        .expect("Execute pyrn step present in action.yml");
    let after_step = &action_yml[start..];
    let run_marker = "      run: |\n";
    let run_start = after_step
        .find(run_marker)
        .expect("run block present in Execute pyrn step")
        + run_marker.len();
    let rest = &after_step[run_start..];
    let mut lines = Vec::new();
    for line in rest.lines() {
        if let Some(stripped) = line.strip_prefix("        ") {
            lines.push(stripped);
        } else if line.is_empty() {
            lines.push("");
        } else {
            break;
        }
    }
    lines.join("\n") + "\n"
}

#[test]
fn cli_trace_out_implies_trace_and_records_real_python_version() {
    let Some(python) = find_test_python() else {
        return;
    };
    let expected_py_ver = query_python_version(&python);
    let repo = tempfile::tempdir().expect("temp repo");
    let out_dir = tempfile::tempdir().expect("temp out");
    init_sample_git_repo(repo.path());

    let trace_out = out_dir.path().join("auto_trace.json");
    let bin = env!("CARGO_BIN_EXE_pyrn");
    let out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "-w",
            "1",
            "--trace-out",
            trace_out.to_str().unwrap(),
        ])
        .output()
        .expect("run pyrn with --trace-out only");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        trace_out.is_file(),
        "--trace-out must auto-enable --trace and write the JSON file"
    );

    let parsed: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&trace_out).unwrap()).unwrap();
    assert_eq!(
        parsed["python_version"].as_str(),
        Some(expected_py_ver.as_str()),
        "python_version should match probed interpreter version, not hardcoded 3.12"
    );
    let tests = parsed["tests"].as_array().unwrap();
    assert_eq!(tests.len(), 2, "expected 2 traced tests, got: {tests:?}");
}

#[test]
fn cli_trace_in_missing_errors_consistently_in_plan_and_run() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let out_dir = tempfile::tempdir().expect("temp out");
    init_sample_git_repo(repo.path());

    let missing = out_dir.path().join("does_not_exist.json");
    let bin = env!("CARGO_BIN_EXE_pyrn");

    let plan_res = Command::new(bin)
        .args([
            "--plain",
            "plan",
            "--repo",
            repo.path().to_str().unwrap(),
            "--changed",
            "mod_a.py",
            "--trace-in",
            missing.to_str().unwrap(),
        ])
        .output()
        .expect("plan with missing trace-in");
    assert_eq!(plan_res.status.code(), Some(2));

    let run_tia_res = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--tia",
            "--changed",
            "mod_a.py",
            "--trace-in",
            missing.to_str().unwrap(),
            "-w",
            "1",
        ])
        .output()
        .expect("run --tia with missing trace-in");
    assert_eq!(
        run_tia_res.status.code(),
        Some(2),
        "run --tia must fail with exit 2 on missing --trace-in, got: {run_tia_res:?}"
    );
    assert!(
        String::from_utf8_lossy(&run_tia_res.stderr).contains("load dynamic traces"),
        "expected clear error message on stderr: {}",
        String::from_utf8_lossy(&run_tia_res.stderr)
    );

    let run_plain_res = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--trace-in",
            missing.to_str().unwrap(),
            "-w",
            "1",
        ])
        .output()
        .expect("run with missing trace-in");
    assert_eq!(run_plain_res.status.code(), Some(2));
}

#[test]
fn cli_trace_granularity_validation_rejects_unknown_values() {
    let repo = tempfile::tempdir().expect("temp repo");
    init_sample_git_repo(repo.path());
    let bin = env!("CARGO_BIN_EXE_pyrn");

    let bad = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--trace",
            "--trace-granularity",
            "bogus",
        ])
        .output()
        .expect("run with invalid trace-granularity");
    assert_eq!(bad.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("invalid --trace-granularity") && stderr.contains("symbol"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn cli_trace_granularity_symbol_records_shared_helper_across_tests_in_same_file() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let out_dir = tempfile::tempdir().expect("temp out");
    init_sample_git_repo(repo.path());
    fs::write(
        repo.path().join("tests/test_multi.py"),
        "from mod_a import fn_a\nfrom mod_b import fn_b\n\n\
         def test_first():\n    assert fn_a() == 'A'\n\n\
         def test_second():\n    assert fn_a() == 'A'\n    assert fn_b() == 'B'\n",
    )
    .unwrap();

    let trace_out = out_dir.path().join("trace_symbol.json");
    let bin = env!("CARGO_BIN_EXE_pyrn");
    let out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "-w",
            "1",
            "--trace-granularity",
            "symbol",
            "--trace-out",
            trace_out.to_str().unwrap(),
            "tests/test_multi.py",
        ])
        .output()
        .expect("run pyrn with --trace-granularity symbol");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let raw_trace_json = fs::read_to_string(&trace_out).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&raw_trace_json).unwrap();
    assert_eq!(
        parsed["schema_version"].as_u64(),
        Some(2),
        "trace output must use schema_version 2: {parsed}"
    );
    // Shared `mod_a.py` and `mod_a.py::fn_a` are deduplicated into `file_shared`.
    let shared_multi = &parsed["file_shared"]["tests/test_multi.py"];
    assert!(
        shared_multi["executed_py_files"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("mod_a.py"))),
        "shared mod_a.py should be factored into file_shared: {parsed}"
    );

    // Expanding through `DynamicTraceIndex` restores full per-test files & symbols losslessly.
    let idx = pyrn_core::DynamicTraceIndex::from_json_str(&raw_trace_json)
        .expect("parse v2 trace via DynamicTraceIndex");
    let first = idx
        .by_nodeid
        .values()
        .find(|t| t.nodeid.ends_with("::test_first"))
        .expect("missing trace for ::test_first");
    let second = idx
        .by_nodeid
        .values()
        .find(|t| t.nodeid.ends_with("::test_second"))
        .expect("missing trace for ::test_second");

    assert!(
        first.executed_py_files.iter().any(|f| f == "mod_a.py"),
        "test_first must record mod_a.py: {:?}",
        first.executed_py_files
    );
    assert!(
        second.executed_py_files.iter().any(|f| f == "mod_a.py")
            && second.executed_py_files.iter().any(|f| f == "mod_b.py"),
        "test_second must record both shared mod_a.py and mod_b.py: {:?}",
        second.executed_py_files
    );
    assert!(
        first.executed_symbols.iter().any(|s| s == "mod_a.py::fn_a"),
        "test_first must record mod_a.py::fn_a symbol: {:?}",
        first.executed_symbols
    );
    assert!(
        second
            .executed_symbols
            .iter()
            .any(|s| s == "mod_a.py::fn_a")
            && second
                .executed_symbols
                .iter()
                .any(|s| s == "mod_b.py::fn_b"),
        "test_second must record both mod_a.py::fn_a and mod_b.py::fn_b symbols: {:?}",
        second.executed_symbols
    );
}

#[test]
fn cli_trace_out_merges_trace_in_on_incremental_tia_and_cached_runs() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let out_dir = tempfile::tempdir().expect("temp out");
    let cache_dir = tempfile::tempdir().expect("temp cache");
    init_sample_git_repo(repo.path());

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let run1_trace = out_dir.path().join("run1.json");
    let r1 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--trace-out",
            run1_trace.to_str().unwrap(),
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("run 1");
    assert_eq!(r1.status.code(), Some(0), "{r1:?}");
    let d1: serde_json::Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert!(run1_trace.is_file());
    let t1: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&run1_trace).unwrap()).unwrap();
    assert_eq!(t1["tests"].as_array().unwrap().len(), 2);

    // Run 2: repeat `--cache --trace-out` with no changes (100% cache hit when CAS is active).
    let run2_trace = out_dir.path().join("run2_cached.json");
    let r2 = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--trace-out",
            run2_trace.to_str().unwrap(),
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("run 2");
    assert_eq!(r2.status.code(), Some(0), "{r2:?}");
    assert!(
        run2_trace.is_file(),
        "--trace-out must still be written on 100% cached run"
    );
    let t2: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&run2_trace).unwrap()).unwrap();
    assert_eq!(
        t2["tests"].as_array().unwrap().len(),
        2,
        "100% cached run must preserve all 2 traced tests (seeded={})",
        d1["cache_seeded"]
    );

    // Edit only `mod_a.py`, run incremental `--tia --base HEAD --trace-in run1.json --trace-out inc.json`.
    fs::write(
        repo.path().join("mod_a.py"),
        "def fn_a():\n    return 'A'\n\ndef helper_a():\n    return 1\n",
    )
    .unwrap();
    let inc_trace = out_dir.path().join("inc.json");
    let r_inc = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--tia",
            "--base",
            "HEAD",
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "--trace-in",
            run1_trace.to_str().unwrap(),
            "--trace-out",
            inc_trace.to_str().unwrap(),
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("incremental tia run");
    assert_eq!(r_inc.status.code(), Some(0), "{r_inc:?}");
    assert!(inc_trace.is_file());
    let t_inc: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&inc_trace).unwrap()).unwrap();
    let inc_nodeids: Vec<&str> = t_inc["tests"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|v| v["nodeid"].as_str())
        .collect();
    assert!(
        inc_nodeids.contains(&"tests/test_a.py::test_a")
            && inc_nodeids.contains(&"tests/test_b.py::test_b"),
        "incremental --trace-out must merge executed test_a with preserved test_b from --trace-in, got: {inc_nodeids:?}"
    );
}

#[test]
fn cli_cache_fail_closed_warns_on_stderr_without_breaking_json() {
    let Some(python) = find_test_python() else {
        return;
    };
    let base_prefix_out = Command::new(&python)
        .args(["-c", "import sys; print(sys.base_prefix)"])
        .output()
        .expect("query sys.base_prefix");
    assert!(base_prefix_out.status.success(), "{base_prefix_out:?}");
    let base_prefix = String::from_utf8_lossy(&base_prefix_out.stdout)
        .trim()
        .to_owned();

    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("temp cache");
    init_sample_git_repo(repo.path());

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "-w",
            "1",
            "--json",
        ])
        .env("PYTHONHOME", &base_prefix)
        .output()
        .expect("run with PYTHONHOME fail-closed");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pyrn warning: --cache disabled (fail-closed)"),
        "expected diagnostic warning on stderr, got: {stderr}"
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must remain valid JSON");
    assert_eq!(parsed["cache_seeded"].as_u64(), Some(0));
}

#[test]
fn cli_changed_trims_trailing_carriage_return() {
    let repo = tempfile::tempdir().expect("temp repo");
    init_sample_git_repo(repo.path());
    let bin = env!("CARGO_BIN_EXE_pyrn");

    let plan_out = Command::new(bin)
        .args([
            "--plain",
            "plan",
            "--repo",
            repo.path().to_str().unwrap(),
            "--changed",
            "mod_a.py\r",
            "--json",
        ])
        .output()
        .expect("plan with CR in --changed");
    assert_eq!(plan_out.status.code(), Some(0), "{plan_out:?}");
    let d: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(
        d["impact"]["effective_tier"].as_str(),
        Some("strict_impacted")
    );
    assert_eq!(
        d["selected_files"].as_array().unwrap(),
        &vec![serde_json::json!("tests/test_a.py")]
    );
}

#[test]
fn action_yml_schema_and_portability_invariants() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let action_text = fs::read_to_string(repo_root.join("action.yml")).expect("read action.yml");

    assert!(
        !action_text.starts_with('\u{feff}'),
        "action.yml must be UTF-8 without BOM"
    );
    assert!(
        !action_text.contains(",,"),
        "action.yml must not use Bash 4+ ${{VAR,,}} syntax (breaks macOS Bash 3.2)"
    );
    for required_input in [
        "  trace:",
        "  trace-out:",
        "  trace-in:",
        "  trace-granularity:",
        "  trace-symbols:",
        "  no-cov:",
        "  capture:",
        "  pythonwarnings:",
        "  last-failed:",
        "  last-failed-no-failures:",
        "  failed-first:",
        "  commit-sha:",
        "  show-failures:",
        "  no-fast-path:",
        "  no-shard-heavy:",
        "  no-sqlite-template:",
        "  all-files:",
    ] {
        assert!(
            action_text.contains(required_input),
            "action.yml missing input: {required_input}"
        );
    }
    assert!(
        action_text.contains("  trace-path:"),
        "action.yml missing trace-path output"
    );
    assert!(
        action_text.contains("5 no tests collected"),
        "action.yml exit-code output description should document exit code 5"
    );
    assert!(
        action_text.contains("executed = max(0, total - cached)"),
        "action.yml fast-path-pct must divide by executed tests (total - cached)"
    );
    for path_var in [
        "to_native_path \"$PYRN_INPUT_REPO\"",
        "to_native_path \"$PYRN_INPUT_PYTHON\"",
        "to_native_path \"$PYRN_INPUT_CONFIG_FILE\"",
        "to_native_path \"$STAGE_COV\"",
        "to_native_path \"$PYRN_INPUT_COV_CONFIG\"",
        "to_native_path \"$PYRN_INPUT_CACHE_DIR\"",
        "to_native_path \"$STAGE_JSON\"",
        "to_native_path \"$STAGE_JUNIT\"",
        "to_native_path \"$STAGE_TRACE\"",
        "to_native_path \"$PYRN_INPUT_TRACE_IN\"",
        "to_native_path \"$STAGE_RECEIPT\"",
    ] {
        assert!(
            action_text.contains(path_var),
            "action.yml missing to_native_path wrapper for {path_var}"
        );
    }
}

#[test]
fn action_yml_execute_step_runs_end_to_end_with_trace_quoting_targets_and_crlf() {
    let (Some(python), Some(bash)) = (find_test_python(), find_bash_exe()) else {
        return;
    };
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().unwrap().parent().unwrap();
    let action_text = fs::read_to_string(repo_root.join("action.yml")).expect("read action.yml");
    let script = extract_execute_step_script(&action_text);

    let repo = tempfile::tempdir().expect("temp repo");
    let work = tempfile::tempdir().expect("temp work");
    init_sample_git_repo(repo.path());
    fs::write(
        repo.path().join("tests/test_param.py"),
        "import pytest\n\n@pytest.mark.parametrize('msg', ['hello world', 'other'])\ndef test_msg(msg):\n    assert len(msg) > 0\n",
    )
    .unwrap();

    let script_file = work.path().join("execute.sh");
    fs::write(&script_file, &script).unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let py_posix = python.replace('\\', "/");
    let bin_posix = bin.replace('\\', "/");
    let repo_posix = repo.path().to_str().unwrap().replace('\\', "/");
    let runner_temp = work.path().join("runner_temp");
    fs::create_dir_all(&runner_temp).unwrap();
    let runner_temp_posix = runner_temp.to_str().unwrap().replace('\\', "/");

    let base_env = |cmd_name: &str, gh_out: &Path| -> Command {
        let mut c = Command::new(&bash);
        c.arg(&script_file)
            .current_dir(work.path())
            .env("PYRN_BIN", &bin_posix)
            .env("RUNNER_TEMP", &runner_temp_posix)
            .env("GITHUB_OUTPUT", gh_out.to_str().unwrap().replace('\\', "/"))
            .env("PYRN_INPUT_COMMAND", cmd_name)
            .env("PYRN_INPUT_REPO", &repo_posix)
            .env("PYRN_INPUT_PYTHON", &py_posix)
            .env("PYRN_INPUT_WORKERS", "1")
            .env("PYRN_INPUT_ROLE", "verify")
            .env("PYRN_INPUT_TIER", "strict")
            .env("PYRN_INPUT_MARKERS", "")
            .env("PYRN_INPUT_KEYWORD", "")
            .env("PYRN_INPUT_CONFIG_FILE", "")
            .env("PYRN_INPUT_IGNORE", "")
            .env("PYRN_INPUT_IGNORE_GLOB", "")
            .env("PYRN_INPUT_COLLECT_ONLY", "false")
            .env("PYRN_INPUT_FAIL_ON_EMPTY", "false")
            .env("PYRN_INPUT_NO_TESTS_EXIT_CODE", "")
            .env("PYRN_INPUT_TARGETS", "")
            .env("PYRN_INPUT_COV_SYSMON", "false")
            .env("PYRN_INPUT_COV_BRANCH", "false")
            .env("PYRN_INPUT_COV_APPEND", "false")
            .env("PYRN_INPUT_COV_OUT", "")
            .env("PYRN_INPUT_COV_SOURCE", "")
            .env("PYRN_INPUT_COV_INCLUDE", "")
            .env("PYRN_INPUT_COV_OMIT", "")
            .env("PYRN_INPUT_COV_CONFIG", "")
            .env("PYRN_INPUT_COV_REPORT", "")
            .env("PYRN_INPUT_COV_FAIL_UNDER", "")
            .env("PYRN_INPUT_ALLOW_PARTIAL_COV", "false")
            .env("PYRN_INPUT_NO_COV", "false")
            .env("PYRN_INPUT_TIA", "false")
            .env("PYRN_INPUT_BASE", "")
            .env("PYRN_INPUT_CHANGED", "")
            .env("PYRN_INPUT_TRACE", "false")
            .env("PYRN_INPUT_TRACE_OUT", "")
            .env("PYRN_INPUT_TRACE_IN", "")
            .env("PYRN_INPUT_TRACE_GRANULARITY", "")
            .env("PYRN_INPUT_TRACE_SYMBOLS", "false")
            .env("PYRN_INPUT_CACHE", "false")
            .env("PYRN_INPUT_CACHE_DIR", "")
            .env("PYRN_INPUT_COMMIT_SHA", "")
            .env("PYRN_INPUT_RERUNS", "0")
            .env("PYRN_INPUT_EXITFIRST", "false")
            .env("PYRN_INPUT_MAXFAIL", "")
            .env("PYRN_INPUT_LAST_FAILED", "false")
            .env("PYRN_INPUT_LAST_FAILED_NO_FAILURES", "")
            .env("PYRN_INPUT_FAILED_FIRST", "false")
            .env("PYRN_INPUT_TEST_TIMEOUT", "60")
            .env("PYRN_INPUT_METRICS_KV", "false")
            .env("PYRN_INPUT_METRICS_PREFIX", "")
            .env("PYRN_INPUT_RECEIPT_OUT", "")
            .env("PYRN_INPUT_JSON_OUT", "")
            .env("PYRN_INPUT_JUNITXML", "")
            .env("PYRN_INPUT_JUNIT_SUITE_NAME", "")
            .env("PYRN_INPUT_PLAIN", "true")
            .env("PYRN_INPUT_TB", "")
            .env("PYRN_INPUT_VERBOSE", "")
            .env("PYRN_INPUT_QUIET", "false")
            .env("PYRN_INPUT_NO_CAPTURE", "false")
            .env("PYRN_INPUT_CAPTURE", "")
            .env("PYRN_INPUT_OVERRIDE_INI", "")
            .env("PYRN_INPUT_PYTHONWARNINGS", "")
            .env("PYRN_INPUT_TOP_SLOW", "")
            .env("PYRN_INPUT_SHOW_FAILURES", "")
            .env("PYRN_INPUT_NO_FAST_PATH", "false")
            .env("PYRN_INPUT_NO_SHARD_HEAVY", "false")
            .env("PYRN_INPUT_NO_SQLITE_TEMPLATE", "false")
            .env("PYRN_INPUT_ALL_FILES", "false")
            .env("PYRN_INPUT_EXTRA_ARGS", "")
            .env("PYRN_INPUT_STEP_SUMMARY", "false");
        c
    };

    // 1. Run with `trace-out`, parametrized target containing a space, and multiline quoted `extra-args`.
    let gh_out1 = work.path().join("gh_out1.txt");
    let trace_path = work.path().join("action_trace.json");
    let trace_posix = trace_path.to_str().unwrap().replace('\\', "/");
    let res1 = base_env("run", &gh_out1)
        .env("PYRN_INPUT_TRACE_OUT", &trace_posix)
        .env(
            "PYRN_INPUT_TARGETS",
            "tests/test_param.py::test_msg[hello world]\r\n",
        )
        .env(
            "PYRN_INPUT_EXTRA_ARGS",
            "-v\r\n-k \"test_msg and not other\"\r\n",
        )
        .output()
        .expect("execute action run step");
    assert_eq!(
        res1.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&res1.stdout),
        String::from_utf8_lossy(&res1.stderr)
    );
    assert!(trace_path.is_file(), "action trace-out file must exist");
    let out1_txt = fs::read_to_string(&gh_out1).unwrap();
    assert!(
        !out1_txt.contains('\r'),
        "GITHUB_OUTPUT must not contain trailing carriage returns on Windows: {out1_txt:?}"
    );
    assert!(
        out1_txt.contains("verdict=pass\n") && out1_txt.contains("passed=1\n"),
        "parametrized space target + multiline extra-args must run exactly 1 test: {out1_txt}"
    );
    assert!(
        out1_txt.contains(&format!("trace-path={trace_posix}\n")),
        "trace-path output missing: {out1_txt}"
    );
    assert!(
        out1_txt.contains("coverage-path=\n"),
        "coverage-path must be empty when cov-out is unset: {out1_txt}"
    );

    // 2. Plan with CRLF `changed`, `trace-in`, and unrelated `cov-out` (coverage-path must stay empty!).
    let gh_out2 = work.path().join("gh_out2.txt");
    let res2 = base_env("plan", &gh_out2)
        .env("PYRN_INPUT_CHANGED", "mod_a.py\r\n")
        .env("PYRN_INPUT_TRACE_IN", &trace_posix)
        .env("PYRN_INPUT_COV_OUT", ".coverage")
        .output()
        .expect("execute action plan step");
    assert_eq!(
        res2.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&res2.stdout),
        String::from_utf8_lossy(&res2.stderr)
    );
    let out2_txt = fs::read_to_string(&gh_out2).unwrap();
    assert!(
        out2_txt.contains("coverage-path=\n"),
        "command: plan must NOT emit non-empty coverage-path: {out2_txt}"
    );
    let stdout2 = String::from_utf8_lossy(&res2.stdout);
    assert!(
        stdout2.contains("strict_impacted"),
        "CRLF in changed must not cause full_verified fallback: {stdout2}"
    );

    // 3. Unmatched quoting in `extra-args` (e.g. literal apostrophe) must fail with exit 2,
    //    NOT be silently dropped by process substitution.
    let gh_out3 = work.path().join("gh_out3.txt");
    let res3 = base_env("run", &gh_out3)
        .env("PYRN_INPUT_EXTRA_ARGS", "-W ignore:can't:UserWarning")
        .output()
        .expect("execute action with malformed extra-args");
    assert_eq!(
        res3.status.code(),
        Some(2),
        "unmatched extra-args quoting must fail with exit 2, got stdout={} stderr={}",
        String::from_utf8_lossy(&res3.stdout),
        String::from_utf8_lossy(&res3.stderr)
    );
    assert!(
        String::from_utf8_lossy(&res3.stderr).contains("Invalid extra-args quoting"),
        "expected actionable quoting error on stderr: {}",
        String::from_utf8_lossy(&res3.stderr)
    );
    let out3_txt = fs::read_to_string(&gh_out3).unwrap();
    assert!(
        out3_txt.contains("exit-code=2\n"),
        "GITHUB_OUTPUT must record exit-code=2 on extra-args parse failure: {out3_txt}"
    );

    // 4. Unmatched quoting in `targets` must also fail with exit 2.
    let gh_out4 = work.path().join("gh_out4.txt");
    let res4 = base_env("run", &gh_out4)
        .env("PYRN_INPUT_TARGETS", "\"tests/unclosed.py")
        .output()
        .expect("execute action with malformed targets");
    assert_eq!(
        res4.status.code(),
        Some(2),
        "unmatched targets quoting must fail with exit 2, got stdout={} stderr={}",
        String::from_utf8_lossy(&res4.stdout),
        String::from_utf8_lossy(&res4.stderr)
    );
    assert!(
        String::from_utf8_lossy(&res4.stderr).contains("Invalid targets quoting"),
        "expected actionable targets quoting error on stderr: {}",
        String::from_utf8_lossy(&res4.stderr)
    );
}

#[test]
fn cli_cache_run_respects_gitignore_for_directory_discovery_and_runs_explicit_target() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let cache_dir = tempfile::tempdir().expect("temp cache");
    init_sample_git_repo(repo.path());

    // Ignore generated test file in `.gitignore`: directory discovery under `--cache` must
    // exclude it consistently with uncached runs, while explicitly targeting the file must still
    // execute it.
    fs::write(
        repo.path().join(".gitignore"),
        "__pycache__/\n*.pyc\n.pytest_cache/\ntests/test_generated.py\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_generated.py"),
        "def test_generated_item():\n    assert True\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let dir_out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "-w",
            "1",
            "--json",
        ])
        .output()
        .expect("run pyrn --cache directory discovery with gitignored test");
    assert_eq!(
        dir_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&dir_out.stdout),
        String::from_utf8_lossy(&dir_out.stderr)
    );
    let dir_parsed: serde_json::Value = serde_json::from_slice(&dir_out.stdout).unwrap();
    assert_eq!(
        dir_parsed["receipt"]["tests_passed"].as_u64(),
        Some(2),
        "expected only tracked test_a + test_b to execute during directory discovery, got: {dir_parsed}"
    );

    let explicit_out = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "-w",
            "1",
            "--json",
            "tests/test_generated.py",
        ])
        .output()
        .expect("run pyrn --cache with explicit gitignored test target");
    assert_eq!(
        explicit_out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&explicit_out.stdout),
        String::from_utf8_lossy(&explicit_out.stderr)
    );
    let explicit_parsed: serde_json::Value = serde_json::from_slice(&explicit_out.stdout).unwrap();
    assert_eq!(
        explicit_parsed["receipt"]["tests_passed"].as_u64(),
        Some(1),
        "expected explicit gitignored target tests/test_generated.py to execute under --cache, got: {explicit_parsed}"
    );
}

#[test]
fn cli_trace_out_never_persists_raw_env_values_and_deduplicates_file_shared() {
    check_trace_env_export(false);
}

#[test]
fn cli_redact_trace_env_hides_names_in_both_exports_and_keeps_cache_dependencies() {
    check_trace_env_export(true);
}

fn check_trace_env_export(redact: bool) {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().expect("temp repo");
    let out_dir = tempfile::tempdir().expect("temp out");
    let cache_dir = tempfile::tempdir().expect("temp cache");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        repo.path().join("tests/test_secret_env.py"),
        concat!(
            "import os\n",
            "import pytest\n\n",
            "@pytest.mark.parametrize('n', [1, 2, 3, 4])\n",
            "def test_reads_secret(n):\n",
            "    assert os.environ.get('PYRN_TEST_SECRET_KEY') is not None\n",
            "    assert os.environ.get('PYRN_TEST_UNSET_KEY') is None\n",
            "    assert n > 0\n",
        ),
    )
    .unwrap();

    let secret_val = "TOP_SECRET_CREDENTIAL_VALUE_987654321";
    let trace_out = out_dir.path().join("secret_trace.json");
    let json_out = out_dir.path().join("report.json");
    let bin = env!("CARGO_BIN_EXE_pyrn");
    let mut command = Command::new(bin);
    command.args(["--plain", "run"]);
    if redact {
        command.arg("--redact-trace-env");
    }
    let out = command
        .env("PYRN_TEST_SECRET_KEY", secret_val)
        .args([
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache",
            "--cache-dir",
            cache_dir.path().to_str().unwrap(),
            "-w",
            "1",
            "--trace-out",
            trace_out.to_str().unwrap(),
            "--json-out",
            json_out.to_str().unwrap(),
        ])
        .output()
        .expect("run pyrn with secret env var and --trace-out");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let trace_text = fs::read_to_string(&trace_out).expect("read trace_out");
    let detailed = fs::read_to_string(&json_out).unwrap();
    for export in [&trace_text, &detailed] {
        assert!(!export.contains(secret_val));
        assert_eq!(export.contains("PYRN_TEST_SECRET_KEY"), !redact);
        assert_eq!(export.contains("PYRN_TEST_UNSET_KEY"), !redact);
        assert_eq!(export.contains("env_vars_read"), !redact);
        assert_eq!(export.contains("dynamic:redacted_env_v1"), redact);
    }
    let parsed: serde_json::Value = serde_json::from_str(&trace_text).unwrap();
    assert_eq!(parsed["schema_version"].as_u64(), Some(2));
    let shared = &parsed["file_shared"]["tests/test_secret_env.py"];
    assert_eq!(shared["env_vars_read"].is_array(), !redact);

    let idx = pyrn_core::DynamicTraceIndex::from_json_str(&trace_text).unwrap();
    assert_eq!(idx.trace_count, 4);
    for tr in idx.by_nodeid.values() {
        assert_eq!(tr.env_vars_read.contains("PYRN_TEST_SECRET_KEY"), !redact);
        assert_eq!(tr.env_vars_read.contains("PYRN_TEST_UNSET_KEY"), !redact);
        assert_eq!(
            tr.taint_reasons
                .iter()
                .any(|r| r == "dynamic:redacted_env_v1"),
            redact
        );
    }

    // Also verify the persisted `dynamic_traces.json` inside `cache_dir` never leaks raw values!
    fn find_files_named(
        dir: &std::path::Path,
        target_name: &str,
        out: &mut Vec<std::path::PathBuf>,
    ) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    find_files_named(&p, target_name, out);
                } else if p.file_name().and_then(|n| n.to_str()) == Some(target_name) {
                    out.push(p);
                }
            }
        }
    }
    let mut persisted_paths = Vec::new();
    find_files_named(
        cache_dir.path(),
        "dynamic_traces.json",
        &mut persisted_paths,
    );
    assert!(
        !persisted_paths.is_empty(),
        "expected persisted dynamic_traces.json under cache_dir"
    );
    for p in persisted_paths {
        let persisted_text = fs::read_to_string(&p).unwrap();
        assert!(persisted_text.contains("PYRN_TEST_SECRET_KEY"));
        assert!(!persisted_text.contains("dynamic:redacted_env_v1"));
        assert!(
            !persisted_text.contains(secret_val),
            "persisted dynamic_traces.json must NEVER contain raw environment values!"
        );
    }
}
