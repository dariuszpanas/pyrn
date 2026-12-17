#![forbid(unsafe_code)]

use serde_json::Value;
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

fn pct(part: f64, total: f64) -> f64 {
    if total > 0.0 {
        (part / total) * 100.0
    } else {
        0.0
    }
}

fn extract_option_help(help: &str, flag: &str) -> String {
    let mut lines = help.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim_matches('|').trim();
        if let Some(rest) = trimmed.strip_prefix(flag)
            && (rest.is_empty() || rest.starts_with(' '))
        {
            let mut joined = vec![rest.trim().to_owned()];
            while let Some(next_line) = lines.peek() {
                let next_trimmed = next_line.trim_matches('|').trim();
                if next_trimmed.is_empty()
                    || next_trimmed.starts_with('-')
                    || next_trimmed.starts_with('+')
                {
                    break;
                }
                joined.push(next_trimmed.to_owned());
                lines.next();
            }
            return joined
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
        }
    }
    panic!("option `{flag}` not found in help output:\n{help}");
}

fn assert_diagnostics_match_report(stdout: &str, report: &Value) {
    assert!(
        stdout.contains("Summed test phase time"),
        "expected 'Summed test phase time' heading in diagnostics:\n{stdout}"
    );
    assert!(
        !stdout.contains("CPU breakdown"),
        "legacy 'CPU breakdown' heading must not appear:\n{stdout}"
    );

    let results = report["results"]
        .as_array()
        .expect("results array in json-out");
    let setup_ms: f64 = results
        .iter()
        .map(|r| r["setup_ms"].as_f64().unwrap_or(0.0))
        .sum();
    let call_ms: f64 = results
        .iter()
        .map(|r| r["call_ms"].as_f64().unwrap_or(0.0))
        .sum();
    let teardown_ms: f64 = results
        .iter()
        .map(|r| r["teardown_ms"].as_f64().unwrap_or(0.0))
        .sum();
    let total_phase_ms = setup_ms + call_ms + teardown_ms;

    let expected_phases = format!(
        "setup {:.2}s ({:.1}%) · call {:.2}s ({:.1}%) · teardown {:.2}s ({:.1}%)",
        setup_ms / 1000.0,
        pct(setup_ms, total_phase_ms),
        call_ms / 1000.0,
        pct(call_ms, total_phase_ms),
        teardown_ms / 1000.0,
        pct(teardown_ms, total_phase_ms),
    );
    assert!(
        stdout.contains(&expected_phases),
        "expected phase totals `{expected_phases}` in:\n{stdout}"
    );

    let worker_stats = report["worker_stats"]
        .as_array()
        .expect("worker_stats array in json-out");
    let active: Vec<(&str, f64)> = worker_stats
        .iter()
        .filter(|w| {
            w["units_run"].as_u64().unwrap_or(0) > 0 || w["tests_run"].as_u64().unwrap_or(0) > 0
        })
        .map(|w| {
            (
                w["worker_id"].as_str().unwrap_or("-"),
                w["wall_active_ms"].as_f64().unwrap_or(0.0),
            )
        })
        .collect();

    let (median_ms, max_ms, straggler_id, tail_skew_ms, efficiency_pct) = if active.is_empty() {
        (0.0, 0.0, "-", 0.0, 0.0)
    } else {
        let mut sorted: Vec<f64> = active.iter().map(|(_, ms)| *ms).collect();
        sorted.sort_by(f64::total_cmp);
        let mid = sorted.len() / 2;
        let median_ms = if sorted.len().is_multiple_of(2) {
            (sorted[mid - 1] + sorted[mid]) / 2.0
        } else {
            sorted[mid]
        };
        let (straggler_id, max_ms) = active
            .iter()
            .copied()
            .max_by(|a, b| a.1.total_cmp(&b.1).then_with(|| b.0.cmp(a.0)))
            .expect("active workers non-empty");
        let tail_skew_ms = (max_ms - median_ms).max(0.0);
        let wall_ms = report["wall_ms"].as_u64().unwrap_or(0);
        let efficiency_pct = if wall_ms > 0 {
            let sum_active: f64 = active.iter().map(|(_, ms)| *ms).sum();
            (sum_active / (wall_ms as f64 * active.len() as f64)) * 100.0
        } else {
            0.0
        };
        (
            median_ms,
            max_ms,
            straggler_id,
            tail_skew_ms,
            efficiency_pct,
        )
    };

    let expected_balance = format!(
        "active={} · median {:.2}s · max {:.2}s ({}) · tail_skew {:.2}s · efficiency {:.1}%",
        active.len(),
        median_ms / 1000.0,
        max_ms / 1000.0,
        straggler_id,
        tail_skew_ms / 1000.0,
        efficiency_pct,
    );
    assert!(
        stdout.contains(&expected_balance),
        "expected worker balance `{expected_balance}` in:\n{stdout}"
    );
}

#[test]
fn run_help_clarifies_experimental_best_effort_cache_semantics() {
    for width in ["96", "140"] {
        let output = Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .args(["--plain", "run", "--help"])
            .env("TERMINAL_WIDTH", width)
            .output()
            .expect("run --help");
        assert!(output.status.success(), "{output:?}");
        let help = String::from_utf8(output.stdout).expect("utf8 help");
        let cache_help = extract_option_help(&help, "--cache");
        assert!(
            cache_help.contains("experimental") && cache_help.contains("best-effort"),
            "expected experimental/best-effort wording in --cache help (width={width}): {cache_help}"
        );
        assert!(
            cache_help.contains("mutate plugins"),
            "expected plugin mutation caveat in --cache help (width={width}): {cache_help}"
        );
        assert!(
            cache_help.contains("os.getcwd()") && cache_help.contains("os.environ"),
            "expected startup cwd/environ caveat in --cache help (width={width}): {cache_help}"
        );
        assert!(
            cache_help.contains("session finalization"),
            "expected session finalization caveat in --cache help (width={width}): {cache_help}"
        );
    }
}

#[test]
fn cli_diagnostics_renders_summed_phase_time_and_true_worker_balance_median() {
    let Some(python) = find_test_python() else {
        eprintln!("skipping CLI diagnostics test: no Python with pytest found");
        return;
    };

    let repo = tempfile::tempdir().expect("temp repo");
    let cache = tempfile::tempdir().expect("temp cache");
    let tests_dir = repo.path().join("tests");
    fs::create_dir_all(&tests_dir).unwrap();
    fs::write(
        repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_fast.py"),
        "def test_fast():\n    assert 1 + 1 == 2\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_medium.py"),
        "import time\n\ndef test_medium():\n    time.sleep(0.15)\n    assert True\n",
    )
    .unwrap();
    fs::write(
        tests_dir.join("test_slow.py"),
        "import time\n\ndef test_slow():\n    time.sleep(0.60)\n    assert True\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = repo.path().to_str().unwrap();
    let cache_s = cache.path().to_str().unwrap();

    let run_case = |workers: &str, width: &str, json_name: &str, targets: &[&str]| {
        let json_path = cache.path().join(json_name);
        let mut cmd = Command::new(bin);
        cmd.env("PYTEST_DISABLE_PLUGIN_AUTOLOAD", "1")
            .env_remove("PYTEST_ADDOPTS")
            .env_remove("PYTEST_PLUGINS")
            .env("TERMINAL_WIDTH", width)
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
                workers,
                "--progress",
                "off",
                "--json-out",
                json_path.to_str().unwrap(),
            ])
            .args(targets);
        let output = cmd.output().expect("run pyrn");
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
        let report: Value =
            serde_json::from_str(&fs::read_to_string(&json_path).expect("read json-out"))
                .expect("parse json-out");
        (stdout, report)
    };

    // Even active worker count (2): skewed fast + slow files must report non-zero tail_skew
    // against the averaged median rather than the upper-middle value.
    let (stdout_even, report_even) = run_case(
        "2",
        "140",
        "even.json",
        &["tests/test_fast.py", "tests/test_slow.py"],
    );
    assert_diagnostics_match_report(&stdout_even, &report_even);
    let active_even: Vec<f64> = report_even["worker_stats"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["units_run"].as_u64().unwrap_or(0) > 0 || w["tests_run"].as_u64().unwrap_or(0) > 0
        })
        .map(|w| w["wall_active_ms"].as_f64().unwrap_or(0.0))
        .collect();
    assert_eq!(active_even.len(), 2, "{report_even}");
    assert!(
        (active_even[0] - active_even[1]).abs() >= 20.0,
        "expected measurable skew between fast and slow workers: {active_even:?}"
    );
    assert!(
        !stdout_even.contains("tail_skew 0.00s"),
        "even-count skewed workers must report non-zero tail_skew:\n{stdout_even}"
    );

    // Odd active worker count (3): median is exact middle worker duration.
    let (stdout_odd, report_odd) = run_case(
        "3",
        "140",
        "odd.json",
        &[
            "tests/test_fast.py",
            "tests/test_medium.py",
            "tests/test_slow.py",
        ],
    );
    assert_diagnostics_match_report(&stdout_odd, &report_odd);
    let active_odd = report_odd["worker_stats"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|w| {
            w["units_run"].as_u64().unwrap_or(0) > 0 || w["tests_run"].as_u64().unwrap_or(0) > 0
        })
        .count();
    assert_eq!(active_odd, 3, "{report_odd}");

    // Single active worker at standard 80-column width keeps the updated heading unwrapped.
    let (stdout_single, report_single) =
        run_case("2", "80", "single.json", &["tests/test_fast.py"]);
    assert!(
        stdout_single.contains("Summed test phase time"),
        "expected unwrapped 'Summed test phase time' at 80 cols:\n{stdout_single}"
    );
    assert!(
        !stdout_single.contains("CPU breakdown"),
        "legacy 'CPU breakdown' heading must not appear:\n{stdout_single}"
    );
    let collapsed_single = stdout_single
        .lines()
        .map(|line| line.trim_matches('|').trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert_diagnostics_match_report(&collapsed_single, &report_single);
}
