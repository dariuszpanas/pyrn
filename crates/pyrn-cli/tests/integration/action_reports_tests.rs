//! End-to-end tests for GitHub Action (`action.yml`) report freshness and summary/output publication (#119).

use std::collections::BTreeMap;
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
            .args(["-c", "import pytest, coverage"])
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

fn extract_step_script(action_yml: &str, step_name: &str) -> String {
    let marker = format!("    - name: {step_name}\n");
    let start = action_yml
        .find(&marker)
        .unwrap_or_else(|| panic!("{step_name} step present in action.yml"));
    let after_step = &action_yml[start..];
    let run_marker = "      run: |\n";
    let run_start = after_step
        .find(run_marker)
        .unwrap_or_else(|| panic!("run block present in {step_name} step"))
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

// Exercise the metadata defaults that GitHub supplies, independently of the
// Bash step's fallback values for callers invoking its script directly.
fn action_input_default(input: &str) -> &'static str {
    let mut lines = include_str!("../../../../action.yml").lines();
    let key = format!("  {input}:");
    assert!(lines.any(|line| line == key), "missing input {input}");
    lines
        .take_while(|line| line.starts_with("    "))
        .find_map(|line| line.strip_prefix("    default: "))
        .unwrap_or_else(|| panic!("missing default for {input}"))
        .trim_matches('"')
}

fn to_posix(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

fn parse_github_output(path: &Path) -> BTreeMap<String, String> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    map
}

#[test]
fn action_defaults_to_its_package_version_and_honors_an_override() {
    let Some(bash) = find_bash_exe() else {
        eprintln!("skipping action version test: bash not found");
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let checkout = work.path().join("action checkout");
    fs::create_dir(&checkout).unwrap();
    fs::write(
        checkout.join("pyproject.toml"),
        include_str!("../../../../pyproject.toml"),
    )
    .unwrap();
    fs::write(
        work.path().join("pyproject.toml"),
        "[project]\nversion = \"99.0.0\"\n",
    )
    .unwrap();
    let script_path = work.path().join("resolve_version.sh");
    fs::write(
        &script_path,
        extract_step_script(
            include_str!("../../../../action.yml"),
            "Resolve pyrn version and display banner",
        ),
    )
    .unwrap();
    let gh_out = work.path().join("github_output");
    let run = |version: &str| {
        fs::write(&gh_out, "").unwrap();
        Command::new(&bash)
            .arg(&script_path)
            .current_dir(work.path())
            .env("GITHUB_OUTPUT", to_posix(&gh_out))
            .env("PYRN_ACTION_PATH", &checkout)
            .env("PYRN_INPUT_VERSION", version)
            .env("PYRN_INPUT_COMMAND", "run")
            .env("PYRN_INPUT_ROLE", "verify")
            .env("PYRN_INPUT_WORKERS", "1")
            .env("PYRN_INPUT_PLAIN", "true")
            .output()
            .unwrap()
    };
    for (input, expected) in [("", env!("CARGO_PKG_VERSION")), ("v0.4.0", "0.4.0")] {
        let result = run(input);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            parse_github_output(&gh_out)
                .get("version")
                .map(String::as_str),
            Some(expected)
        );
    }
    assert_eq!(run("main").status.code(), Some(2));
    assert!(parse_github_output(&gh_out).is_empty());
    fs::remove_file(checkout.join("pyproject.toml")).unwrap();
    assert_eq!(run("").status.code(), Some(2));
    assert!(parse_github_output(&gh_out).is_empty());
}

struct ActionHarness {
    bash: PathBuf,
    script_path: PathBuf,
    pyrn_bin: String,
    python: String,
    runner_temp: PathBuf,
}

impl ActionHarness {
    fn new(work_dir: &Path, python: String) -> Option<Self> {
        let bash = find_bash_exe()?;
        let action_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("action.yml");
        let action_yml = fs::read_to_string(&action_path).expect("read action.yml");
        let script = extract_step_script(&action_yml, "Execute pyrn");
        let script_path = work_dir.join("execute_pyrn.sh");
        fs::write(&script_path, script).unwrap();
        let runner_temp = work_dir.join("runner_temp");
        fs::create_dir_all(&runner_temp).unwrap();
        Some(Self {
            bash,
            script_path,
            pyrn_bin: env!("CARGO_BIN_EXE_pyrn").replace('\\', "/"),
            python: python.replace('\\', "/"),
            runner_temp,
        })
    }

    fn cmd(
        &self,
        command: &str,
        repo: &Path,
        gh_out: &Path,
        gh_summary: &Path,
        extra_env: &[(&str, &str)],
    ) -> Command {
        fs::write(gh_out, "").unwrap();
        fs::write(gh_summary, "").unwrap();
        let mut c = Command::new(&self.bash);
        c.arg(&self.script_path)
            .env("PYRN_BIN", &self.pyrn_bin)
            .env("RUNNER_TEMP", to_posix(&self.runner_temp))
            .env("GITHUB_OUTPUT", to_posix(gh_out))
            .env("GITHUB_STEP_SUMMARY", to_posix(gh_summary))
            .env("PYRN_INPUT_COMMAND", command)
            .env("PYRN_INPUT_REPO", to_posix(repo))
            .env("PYRN_INPUT_PYTHON", &self.python)
            .env("PYRN_INPUT_WORKERS", "1")
            .env("PYRN_INPUT_ROLE", "verify")
            .env("PYRN_INPUT_TIER", "strict")
            .env("PYRN_INPUT_PLAIN", "true")
            .env("PYRN_INPUT_STEP_SUMMARY", "true")
            .env("PYRN_INPUT_TARGETS", "")
            .env("PYRN_INPUT_MARKERS", "")
            .env("PYRN_INPUT_KEYWORD", "")
            .env("PYRN_INPUT_CONFIG_FILE", "")
            .env("PYRN_INPUT_IGNORE", "")
            .env("PYRN_INPUT_IGNORE_GLOB", "")
            .env("PYRN_INPUT_COLLECT_ONLY", "false")
            .env("PYRN_INPUT_FAIL_ON_EMPTY", "false")
            .env("PYRN_INPUT_NO_TESTS_EXIT_CODE", "")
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
            .env("PYRN_INPUT_TRACE_GRANULARITY", "file")
            .env("PYRN_INPUT_TRACE_SYMBOLS", "false")
            .env("PYRN_INPUT_CACHE", "false")
            .env("PYRN_INPUT_CACHE_DIR", "")
            .env("PYRN_INPUT_COMMIT_SHA", "")
            .env("PYRN_INPUT_RERUNS", "0")
            .env("PYRN_INPUT_EXITFIRST", "false")
            .env("PYRN_INPUT_MAXFAIL", "0")
            .env("PYRN_INPUT_LAST_FAILED", "false")
            .env("PYRN_INPUT_LAST_FAILED_NO_FAILURES", "")
            .env("PYRN_INPUT_FAILED_FIRST", "false")
            .env("PYRN_INPUT_TEST_TIMEOUT", "")
            .env("PYRN_INPUT_METRICS_KV", "false")
            .env("PYRN_INPUT_METRICS_PREFIX", "")
            .env("PYRN_INPUT_RECEIPT_OUT", "")
            .env("PYRN_INPUT_JSON_OUT", "")
            .env("PYRN_INPUT_JUNITXML", "")
            .env("PYRN_INPUT_JUNIT_SUITE_NAME", "")
            .env("PYRN_INPUT_TB", "")
            .env("PYRN_INPUT_PROGRESS", action_input_default("progress"))
            .env("PYRN_INPUT_VERBOSE", action_input_default("verbose"))
            .env("PYRN_INPUT_QUIET", action_input_default("quiet"))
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
            .env("PYRN_INPUT_EXTRA_ARGS", "");
        for &(k, v) in extra_env {
            c.env(k, v);
        }
        c
    }
}

#[test]
fn action_plan_only_forwards_explicit_python_to_supported_versions() {
    let work = tempfile::tempdir().unwrap();
    let root = work.path();
    let Some(harness) = ActionHarness::new(root, String::new()) else {
        return;
    };
    let fake = root.join("pyrn.sh");
    fs::write(
        &fake,
        "#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" > \"$ARGS_FILE\"\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let args = root.join("args.txt");
    for (version, python, expected) in [
        ("0.6.0", "custom python", false),
        ("0.7.0", "", false),
        ("0.7.0", "custom python", true),
        ("0.10.0", "custom python", true),
        ("1.0.0", "custom python", true),
    ] {
        let output = harness
            .cmd(
                "plan",
                root,
                &root.join("out"),
                &root.join("summary"),
                &[
                    ("PYRN_VERSION", version),
                    ("PYRN_INPUT_PYTHON", python),
                    ("PYRN_BIN", &to_posix(&fake)),
                    ("ARGS_FILE", &to_posix(&args)),
                ],
            )
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let text = fs::read_to_string(&args).unwrap();
        let mut lines = text.lines();
        assert!(lines.any(|arg| arg == "plan"), "{text}");
        let forwarded = lines
            .find(|arg| *arg == "--python")
            .and_then(|_| lines.next());
        assert_eq!(forwarded, expected.then_some(python), "{version}: {text}");
    }
}

fn seed_stale_reports(out_dir: &Path) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    fs::create_dir_all(out_dir).unwrap();
    let receipt = out_dir.join("receipt.json");
    let junit = out_dir.join("junit.xml");
    let trace = out_dir.join("trace.json");
    let cov = out_dir.join(".coverage");
    let json_out = out_dir.join("report.json");
    fs::write(
        &receipt,
        r#"{"verdict":"pass","tests_total":99,"tests_passed":99,"tests_failed":0,"tests_cached":0,"tests_skipped":0,"wall_ms":12,"fast_path_tests":99}"#,
    )
    .unwrap();
    fs::write(&junit, "<testsuite name='stale' tests='99'/>").unwrap();
    fs::write(&trace, r#"{"schema_version":2,"tests":[]}"#).unwrap();
    fs::write(&cov, b"stale-coverage-bytes").unwrap();
    fs::write(&json_out, r#"{"stale":true}"#).unwrap();
    (receipt, junit, trace, cov, json_out)
}

fn assert_no_stale_outputs(outputs: &BTreeMap<String, String>, summary: &str, expected_exit: &str) {
    assert_eq!(
        outputs.get("exit-code").map(String::as_str),
        Some(expected_exit),
        "outputs={outputs:?}"
    );
    for key in [
        "verdict",
        "passed",
        "failed",
        "cached",
        "skipped",
        "wall-ms",
        "fast-path-pct",
        "receipt-path",
        "coverage-path",
        "junitxml-path",
        "trace-path",
    ] {
        assert_eq!(
            outputs.get(key).map(String::as_str),
            Some(""),
            "output '{key}' must be empty on early failure (no stale values): {outputs:?}"
        );
    }
    assert!(
        !summary.contains("| Verdict |") && !summary.contains("99"),
        "summary must not display stale pass table: {summary}"
    );
    assert!(
        summary.contains(&format!("**ERROR** (exit `{expected_exit}`)")),
        "summary should show ERROR header for exit {expected_exit}: {summary}"
    );
}

#[test]
fn action_rejects_stale_reports_on_missing_target_malformed_config_startup_and_interrupt() {
    let Some(python) = find_test_python() else {
        return;
    };
    let work = tempfile::tempdir().expect("work dir");
    let Some(harness) = ActionHarness::new(work.path(), python) else {
        return;
    };

    let repo = work.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(repo.join("mod_ok.py"), "def ok():\n    return 1\n").unwrap();
    fs::write(
        repo.join("tests/test_ok.py"),
        "from mod_ok import ok\n\ndef test_ok():\n    assert ok() == 1\n",
    )
    .unwrap();

    let out_dir = work.path().join("out");
    let gh_out = work.path().join("gh_out.txt");
    let gh_summary = work.path().join("gh_summary.md");

    // 0. Baseline passing invocation produces all 5 fresh reports.
    let receipt = out_dir.join("receipt.json");
    let junit = out_dir.join("junit.xml");
    let trace = out_dir.join("trace.json");
    let cov = out_dir.join(".coverage");
    let json_out = out_dir.join("report.json");
    let receipt_s = to_posix(&receipt);
    let junit_s = to_posix(&junit);
    let trace_s = to_posix(&trace);
    let cov_s = to_posix(&cov);
    let json_s = to_posix(&json_out);

    let pass_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_COV_SOURCE", "mod_ok"),
                ("PYRN_INPUT_COV_REPORT", "none"),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("baseline passing run");
    assert_eq!(
        pass_res.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&pass_res.stdout),
        String::from_utf8_lossy(&pass_res.stderr)
    );
    let pass_out = parse_github_output(&gh_out);
    assert_eq!(pass_out.get("verdict").map(String::as_str), Some("pass"));
    assert_eq!(pass_out.get("passed").map(String::as_str), Some("1"));
    assert_eq!(
        pass_out.get("receipt-path").map(String::as_str),
        Some(receipt_s.as_str())
    );
    assert_eq!(
        pass_out.get("junitxml-path").map(String::as_str),
        Some(junit_s.as_str())
    );
    assert_eq!(
        pass_out.get("trace-path").map(String::as_str),
        Some(trace_s.as_str())
    );
    assert_eq!(
        pass_out.get("coverage-path").map(String::as_str),
        Some(cov_s.as_str())
    );
    assert!(
        receipt.is_file()
            && junit.is_file()
            && trace.is_file()
            && cov.is_file()
            && json_out.is_file()
    );
    let pass_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    let pass_cov_field = pass_json["coverage_file"]
        .as_str()
        .expect("json-out coverage_file present");
    assert!(
        !pass_cov_field.contains("pyrn-stage-") && Path::new(pass_cov_field).is_file(),
        "json-out coverage_file must point to the published coverage artifact, not the deleted staging dir: {pass_cov_field}"
    );
    assert_eq!(
        fs::canonicalize(pass_cov_field).unwrap(),
        fs::canonicalize(&cov).unwrap(),
        "json-out coverage_file must resolve to the published cov-out file"
    );

    // 1. Missing target reusing all explicit report paths must NOT publish stale pass evidence.
    seed_stale_reports(&out_dir);
    let missing_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_TARGETS", "does-not-exist.py"),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_COV_SOURCE", "mod_ok"),
                ("PYRN_INPUT_COV_REPORT", "none"),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("missing target run");
    assert_eq!(missing_res.status.code(), Some(2));
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        "2",
    );
    assert!(
        !receipt.exists()
            && !junit.exists()
            && !trace.exists()
            && !cov.exists()
            && !json_out.exists(),
        "stale report files must be cleared when invocation produces no reports"
    );

    // 2. Malformed `.pyrn.toml` configuration (under `--tia` with `allow-partial-cov` so the
    //    partial-coverage guard does not mask config parsing) must exit 2 and NOT publish stale reports.
    seed_stale_reports(&out_dir);
    fs::write(repo.join(".pyrn.toml"), "invalid = [unclosed\n").unwrap();
    let bad_cfg_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_TIA", "true"),
                ("PYRN_INPUT_ALLOW_PARTIAL_COV", "true"),
                ("PYRN_INPUT_CHANGED", "mod_ok.py"),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("malformed config run");
    let _ = fs::remove_file(repo.join(".pyrn.toml"));
    assert_eq!(
        bad_cfg_res.status.code(),
        Some(2),
        "malformed .pyrn.toml must exit 2, stderr={}",
        String::from_utf8_lossy(&bad_cfg_res.stderr)
    );
    let bad_cfg_stderr = String::from_utf8_lossy(&bad_cfg_res.stderr);
    assert!(
        bad_cfg_stderr.contains("invalid pyrn configuration"),
        "expected invalid pyrn configuration diagnostic on stderr, got: {bad_cfg_stderr}"
    );
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        "2",
    );
    assert!(
        !receipt.exists()
            && !junit.exists()
            && !trace.exists()
            && !cov.exists()
            && !json_out.exists(),
        "stale report files must be cleared on malformed .pyrn.toml"
    );

    // 2b. Early input validation failure (malformed quoting in `targets`) must NOT publish stale reports.
    seed_stale_reports(&out_dir);
    let bad_quote_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_TARGETS", "\"tests/unclosed.py"),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("bad quoting run");
    assert_eq!(bad_quote_res.status.code(), Some(2));
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        "2",
    );
    assert!(
        !receipt.exists()
            && !junit.exists()
            && !trace.exists()
            && !cov.exists()
            && !json_out.exists(),
        "early validation failure must clear stale report files"
    );

    // 3. Startup failure (nonexistent Python interpreter) must NOT publish stale reports.
    seed_stale_reports(&out_dir);
    let bad_py = to_posix(&work.path().join("no-such-python"));
    let bad_py_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_PYTHON", &bad_py),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("bad python run");
    assert_ne!(bad_py_res.status.code(), Some(0));
    let bad_py_code = bad_py_res.status.code().unwrap().to_string();
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        &bad_py_code,
    );

    // 4. Interrupted execution (simulated via wrapper binary exiting 130 without writing reports).
    seed_stale_reports(&out_dir);
    let fake_bin = work.path().join("fake_interrupt_pyrn.sh");
    fs::write(&fake_bin, "#!/usr/bin/env bash\nexit 130\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let fake_bin_s = to_posix(&fake_bin);
    let int_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_BIN", &fake_bin_s),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("interrupted run");
    assert_eq!(int_res.status.code(), Some(130));
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        "130",
    );

    // 5. `cov-append: true` and `trace-in == trace-out` must NOT publish stale outputs on startup
    //    failure AND must preserve pre-existing input files on disk.
    seed_stale_reports(&out_dir);
    let orig_cov = fs::read(&cov).unwrap();
    let orig_trace = fs::read(&trace).unwrap();
    let preserve_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_TARGETS", "does-not-exist.py"),
                ("PYRN_INPUT_COV_APPEND", "true"),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_TRACE_IN", &trace_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
            ],
        )
        .output()
        .expect("preserve-input startup failure run");
    assert_eq!(preserve_res.status.code(), Some(2));
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        "2",
    );
    assert_eq!(
        fs::read(&cov).unwrap(),
        orig_cov,
        "cov-append pre-existing coverage file must stay intact on early failure"
    );
    assert_eq!(
        fs::read(&trace).unwrap(),
        orig_trace,
        "trace-in == trace-out pre-existing file must stay intact on early failure"
    );

    // 6. `command: plan` failing early (missing trace-in) must NOT publish stale receipt-path.
    seed_stale_reports(&out_dir);
    let missing_trace = to_posix(&work.path().join("no-trace.json"));
    let plan_err_res = harness
        .cmd(
            "plan",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_CHANGED", "mod_ok.py"),
                ("PYRN_INPUT_TRACE_IN", &missing_trace),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
            ],
        )
        .output()
        .expect("failing plan run");
    assert_eq!(plan_err_res.status.code(), Some(2));
    assert_no_stale_outputs(
        &parse_github_output(&gh_out),
        &fs::read_to_string(&gh_summary).unwrap(),
        "2",
    );
    assert!(!receipt.exists(), "stale plan receipt must be removed");
}

#[test]
fn action_defaults_stream_test_timings_and_percentages_before_completion() {
    use std::io::{BufRead, BufReader};

    assert_eq!(action_input_default("progress"), "auto");
    assert_eq!(action_input_default("verbose"), "1");
    let Some(python) = find_test_python() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let Some(harness) = ActionHarness::new(work.path(), python) else {
        return;
    };
    let repo = work.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("tests/test_progress.py"),
        r#"from pathlib import Path
import time

def test_first():
    pass

def test_last():
    gate = Path(__file__).resolve().parents[2] / "first-line-seen"
    deadline = time.monotonic() + 15
    while not gate.exists():
        assert time.monotonic() < deadline, "first outcome did not arrive during execution"
        time.sleep(0.05)
"#,
    )
    .unwrap();
    let gh_out = work.path().join("gh_out.txt");
    let mut child = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &work.path().join("summary.md"),
            &[
                ("GITHUB_ACTIONS", "true"),
                ("PYRN_INPUT_PLAIN", action_input_default("plain")),
                ("PYRN_INPUT_METRICS_KV", action_input_default("metrics-kv")),
                ("PYRN_INPUT_TARGETS", "tests/test_progress.py"),
                ("TERMINAL_WIDTH", "160"),
            ],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let gate = work.path().join("first-line-seen");
    let reader = std::thread::spawn(move || {
        let mut reader = BufReader::new(stderr);
        let mut log = String::new();
        loop {
            let start = log.len();
            if reader.read_line(&mut log).unwrap() == 0 {
                return log;
            }
            let row = &log[start..];
            if row.starts_with("tests/test_progress.py::test_first PASSED (")
                && row.ends_with("ms) 50%\n")
            {
                fs::write(&gate, "").unwrap();
            }
        }
    });
    let output = child.wait_with_output().unwrap();
    let log = reader.join().unwrap();
    let summary = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{log}\n{summary}");
    assert_eq!(log.matches("::test_first PASSED").count(), 1, "{log}");
    assert!(
        log.lines().any(|line| {
            line.starts_with("tests/test_progress.py::test_last PASSED (")
                && line.ends_with("ms) 100%")
        }),
        "{log}"
    );
    assert!(!log.contains(['\r', '\x1b']), "{log:?}");
    assert!(!summary.contains("::test_first PASSED"), "{summary}");
    assert!(summary.contains("PYRN_METRIC"), "{summary}");
    assert_eq!(
        parse_github_output(&gh_out)
            .get("passed")
            .map(String::as_str),
        Some("2")
    );
}

#[test]
fn action_forwards_progress_and_preserves_outputs() {
    let Some(python) = find_test_python() else {
        return;
    };
    let work = tempfile::tempdir().unwrap();
    let Some(harness) = ActionHarness::new(work.path(), python) else {
        return;
    };
    let repo = work.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(repo.join("tests/test_progress.py"), "def test_ok(): pass\n").unwrap();
    let gh_out = work.path().join("gh_out.txt");
    let gh_summary = work.path().join("gh_summary.md");
    for (mode, verbose, quiet) in [
        ("auto", "0", "false"),
        ("auto", "1", "true"),
        ("log", "2", "false"),
        ("off", "1", "false"),
        ("invalid", "1", "false"),
    ] {
        let output = harness
            .cmd(
                "run",
                &repo,
                &gh_out,
                &gh_summary,
                &[
                    ("GITHUB_ACTIONS", "true"),
                    ("PYRN_INPUT_TARGETS", "tests/test_progress.py"),
                    ("PYRN_INPUT_PROGRESS", mode),
                    ("PYRN_INPUT_VERBOSE", verbose),
                    ("PYRN_INPUT_QUIET", quiet),
                    ("TERMINAL_WIDTH", "160"),
                ],
            )
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        let summary = String::from_utf8_lossy(&output.stdout);
        let outputs = parse_github_output(&gh_out);
        if mode == "invalid" {
            assert_eq!(output.status.code(), Some(2), "{log}");
            assert!(log.contains("Invalid progress input"), "{log}");
            assert_no_stale_outputs(&outputs, &fs::read_to_string(&gh_summary).unwrap(), "2");
            continue;
        }
        assert!(output.status.success(), "{mode} {log}\n{summary}");
        let progress = mode != "off" && quiet != "true";
        assert_eq!(log.contains("pyrn ["), progress, "{mode} {log}");
        assert_eq!(
            log.contains("::test_ok PASSED"),
            progress && verbose != "0",
            "{mode} {log}"
        );
        assert_eq!(
            summary.contains("::test_ok PASSED"),
            mode == "off",
            "{mode} {summary}"
        );
        assert_eq!(outputs.get("exit-code").map(String::as_str), Some("0"));
        assert_eq!(outputs.get("passed").map(String::as_str), Some("1"));
    }
}

#[test]
fn action_preserves_current_reports_for_deterministic_test_failures_and_collection_errors() {
    let Some(python) = find_test_python() else {
        return;
    };
    let work = tempfile::tempdir().expect("work dir");
    let Some(harness) = ActionHarness::new(work.path(), python) else {
        return;
    };

    let repo = work.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(repo.join("mod_fail.py"), "def val():\n    return 2\n").unwrap();
    fs::write(
        repo.join("tests/test_fail.py"),
        "from mod_fail import val\n\ndef test_fails():\n    assert val() == 1\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_broken_syntax.py"),
        "def test_broken(:\n    pass\n",
    )
    .unwrap();

    let out_dir = work.path().join("out");
    let gh_out = work.path().join("gh_out.txt");
    let gh_summary = work.path().join("gh_summary.md");

    // 1. Deterministic test failure (exit 1) replaces stale pass reports with current failure reports.
    let (receipt, junit, trace, cov, json_out) = seed_stale_reports(&out_dir);
    let receipt_s = to_posix(&receipt);
    let junit_s = to_posix(&junit);
    let trace_s = to_posix(&trace);
    let cov_s = to_posix(&cov);
    let json_s = to_posix(&json_out);

    let fail_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_TARGETS", "tests/test_fail.py"),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_COV_OUT", &cov_s),
                ("PYRN_INPUT_COV_SOURCE", "mod_fail"),
                ("PYRN_INPUT_COV_REPORT", "none"),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("deterministic failure run");
    assert_eq!(
        fail_res.status.code(),
        Some(1),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&fail_res.stdout),
        String::from_utf8_lossy(&fail_res.stderr)
    );
    let fail_out = parse_github_output(&gh_out);
    assert_eq!(fail_out.get("exit-code").map(String::as_str), Some("1"));
    assert_eq!(fail_out.get("verdict").map(String::as_str), Some("failed"));
    assert_eq!(fail_out.get("passed").map(String::as_str), Some("0"));
    assert_eq!(fail_out.get("failed").map(String::as_str), Some("1"));
    assert_eq!(
        fail_out.get("receipt-path").map(String::as_str),
        Some(receipt_s.as_str())
    );
    assert_eq!(
        fail_out.get("junitxml-path").map(String::as_str),
        Some(junit_s.as_str())
    );
    assert_eq!(
        fail_out.get("trace-path").map(String::as_str),
        Some(trace_s.as_str())
    );
    assert_eq!(
        fail_out.get("coverage-path").map(String::as_str),
        Some(cov_s.as_str())
    );
    let fail_summary = fs::read_to_string(&gh_summary).unwrap();
    assert!(
        fail_summary.contains("**FAIL** (exit `1`)") && fail_summary.contains("`failed`"),
        "expected current FAIL summary: {fail_summary}"
    );
    assert!(
        !fail_summary.contains("| 99 |"),
        "must not leak stale counts: {fail_summary}"
    );
    let junit_txt = fs::read_to_string(&junit).unwrap();
    assert!(
        junit_txt.contains("test_fails") && !junit_txt.contains("stale"),
        "JUnit XML must contain current failure: {junit_txt}"
    );
    let fail_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    assert!(
        fail_json.get("stale").is_none(),
        "json-out must be freshly written: {fail_json}"
    );
    let fail_cov_field = fail_json["coverage_file"]
        .as_str()
        .expect("failing run json-out coverage_file present");
    assert!(
        !fail_cov_field.contains("pyrn-stage-") && Path::new(fail_cov_field).is_file(),
        "failing run json-out coverage_file must point to published coverage file: {fail_cov_field}"
    );
    assert_eq!(
        fs::canonicalize(fail_cov_field).unwrap(),
        fs::canonicalize(&cov).unwrap(),
    );

    // 2. Collection error (exit 2) replaces stale pass reports with current config_error reports.
    seed_stale_reports(&out_dir);
    let collect_res = harness
        .cmd(
            "run",
            &repo,
            &gh_out,
            &gh_summary,
            &[
                ("PYRN_INPUT_TARGETS", "tests/test_broken_syntax.py"),
                ("PYRN_INPUT_RECEIPT_OUT", &receipt_s),
                ("PYRN_INPUT_JUNITXML", &junit_s),
                ("PYRN_INPUT_TRACE_OUT", &trace_s),
                ("PYRN_INPUT_JSON_OUT", &json_s),
            ],
        )
        .output()
        .expect("collection error run");
    assert_eq!(
        collect_res.status.code(),
        Some(2),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&collect_res.stdout),
        String::from_utf8_lossy(&collect_res.stderr)
    );
    let collect_out = parse_github_output(&gh_out);
    assert_eq!(collect_out.get("exit-code").map(String::as_str), Some("2"));
    assert_eq!(
        collect_out.get("verdict").map(String::as_str),
        Some("config_error")
    );
    assert_eq!(collect_out.get("passed").map(String::as_str), Some("0"));
    assert_eq!(
        collect_out.get("receipt-path").map(String::as_str),
        Some(receipt_s.as_str())
    );
    assert_eq!(
        collect_out.get("junitxml-path").map(String::as_str),
        Some(junit_s.as_str())
    );
    assert_eq!(
        collect_out.get("trace-path").map(String::as_str),
        Some(trace_s.as_str())
    );
    assert_eq!(
        collect_out.get("coverage-path").map(String::as_str),
        Some("")
    );
    let collect_summary = fs::read_to_string(&gh_summary).unwrap();
    assert!(
        collect_summary.contains("**ERROR** (exit `2`)")
            && collect_summary.contains("`config_error`")
            && !collect_summary.contains("| 99 |"),
        "expected current config_error summary: {collect_summary}"
    );
    let collect_junit = fs::read_to_string(&junit).unwrap();
    assert!(
        !collect_junit.contains("stale"),
        "JUnit XML must reflect current collection error: {collect_junit}"
    );
}
