//! Regression tests for pytest `scope="package"` fixture lifetime across file work units (#117).

use pyrn_runner::discovery::{
    DiscoveryOptions, discover_test_files_with_options,
    discover_test_files_with_options_and_env_addopts,
};
use pyrn_runner::scheduler::{AffinityWorkQueue, TimingHistory};
use pyrn_runner::{ExecVerdict, RunConfig, SlotRole, TestOutcome, execute_cold_run};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn find_test_python() -> Option<String> {
    if let Ok(p) = std::env::var("PYRN_TEST_PYTHON")
        && !p.is_empty()
    {
        return Some(p);
    }
    let mut candidates: Vec<String> = Vec::new();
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

fn write_repo_file(repo: &Path, rel: &str, content: &str) {
    let p = repo.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).expect("mkdir parent");
    }
    fs::write(p, content).expect("write fixture file");
}

fn read_events(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn package_fixture_shared_across_files_and_finalized_once_single_worker() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_file = repo.join("events.log");

    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
count = 0

def _log(msg):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(msg + "\n")

@pytest.fixture(scope="package")
def package_once():
    global count
    count += 1
    _log(f"setup:{count}")
    yield count
    _log(f"teardown:{count}")
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_a(package_once):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:a:{package_once}\n")
    assert package_once == 1
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_b(package_once):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:b:{package_once}\n")
    assert package_once == 1
"#,
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);
    assert_eq!(rep.failed, 0);

    let events = read_events(&log_file);
    assert_eq!(
        events.first().map(String::as_str),
        Some("setup:1"),
        "expected single setup first: {events:?}"
    );
    assert_eq!(
        events.last().map(String::as_str),
        Some("teardown:1"),
        "expected single finalizer after last selected test: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "package fixture must initialize once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "package fixture finalizer must run once: {events:?}"
    );
    assert!(events.contains(&"run:a:1".to_owned()));
    assert!(events.contains(&"run:b:1".to_owned()));
}

#[tokio::test]
async fn nested_packages_preserve_outer_and_inner_lifetime_with_partial_dependents() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_file = repo.join("events.log");

    write_repo_file(&repo, "tests/outer/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/outer/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
outer_count = 0

@pytest.fixture(scope="package")
def outer_pf():
    global outer_count
    outer_count += 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:outer:{outer_count}\n")
    yield outer_count
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:outer:{outer_count}\n")
"#,
    );
    write_repo_file(
        &repo,
        "tests/outer/test_o.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_o(outer_pf):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:o:{outer_pf}\n")
    assert outer_pf == 1
"#,
    );
    write_repo_file(&repo, "tests/outer/inner/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/outer/inner/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[3] / "events.log"
inner_count = 0

@pytest.fixture(scope="package")
def inner_pf():
    global inner_count
    inner_count += 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:inner:{inner_count}\n")
    yield inner_count
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:inner:{inner_count}\n")
"#,
    );
    // test_i1 depends ONLY on inner_pf, while test_i2 bridges outer_pf and inner_pf.
    // Connected-component package grouping must keep all three in one contiguous lifecycle unit.
    write_repo_file(
        &repo,
        "tests/outer/inner/test_i1.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[3] / "events.log"
def test_i1(inner_pf):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:i1:{inner_pf}\n")
    assert inner_pf == 1
"#,
    );
    write_repo_file(
        &repo,
        "tests/outer/inner/test_i2.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[3] / "events.log"
def test_i2(outer_pf, inner_pf):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:i2:{outer_pf}:{inner_pf}\n")
    assert outer_pf == 1
    assert inner_pf == 1
"#,
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("nested run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 3);

    let events = read_events(&log_file);
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("setup:outer:"))
            .count(),
        1,
        "outer_pf must initialize once: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("teardown:outer:"))
            .count(),
        1,
        "outer_pf must tear down once: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("setup:inner:"))
            .count(),
        1,
        "inner_pf must initialize once: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("teardown:inner:"))
            .count(),
        1,
        "inner_pf must tear down once: {events:?}"
    );

    let inner_setup = events
        .iter()
        .position(|e| e == "setup:inner:1")
        .expect("inner setup");
    let inner_td = events
        .iter()
        .position(|e| e == "teardown:inner:1")
        .expect("inner teardown");
    let outer_td = events
        .iter()
        .position(|e| e == "teardown:outer:1")
        .expect("outer teardown");
    let run_i1 = events.iter().position(|e| e == "run:i1:1").expect("run i1");
    let run_i2 = events
        .iter()
        .position(|e| e == "run:i2:1:1")
        .expect("run i2");
    assert!(
        inner_setup < run_i1 && run_i1 < inner_td && inner_setup < run_i2 && run_i2 < inner_td,
        "both inner tests must execute within inner_pf's single active window: {events:?}"
    );
    assert!(
        inner_td < outer_td,
        "inner package must tear down before outer package: {events:?}"
    );
}

#[tokio::test]
async fn interleaved_targets_and_lpt_skew_keep_unrelated_packages_isolated_and_intact() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_file = repo.join("events.log");

    write_repo_file(&repo, "tests/pkg_a/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg_a/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
count = 0

@pytest.fixture(scope="package")
def pkg_a_res():
    global count
    count += 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:a:{count}\n")
    yield count
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:a:{count}\n")
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg_a/test_1.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_a1(pkg_a_res):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:a1:{pkg_a_res}\n")
    assert pkg_a_res == 1
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg_a/test_2.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_a2(pkg_a_res):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:a2:{pkg_a_res}\n")
    assert pkg_a_res == 1
"#,
    );

    write_repo_file(&repo, "tests/pkg_b/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg_b/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
count = 0

@pytest.fixture(scope="package")
def pkg_b_res():
    global count
    count += 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:b:{count}\n")
    yield count
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:b:{count}\n")
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg_b/test_1.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_b1(pkg_b_res):
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:b1:{pkg_b_res}\n")
    assert pkg_b_res == 1
"#,
    );

    // Verify at the scheduler level that skewed LPT timings do NOT interleave pkg_a and pkg_b.
    let (discovered, _resolved) = discover_test_files_with_options(
        &repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover");
    let mut skewed_history = TimingHistory::default();
    skewed_history
        .file_ms
        .insert("tests/pkg_a/test_1.py".to_owned(), 500.0);
    skewed_history
        .file_ms
        .insert("tests/pkg_b/test_1.py".to_owned(), 300.0);
    skewed_history
        .file_ms
        .insert("tests/pkg_a/test_2.py".to_owned(), 10.0);
    let (mut queue, h_units, _) =
        AffinityWorkQueue::build(&discovered, &skewed_history, 1, false, None, None);
    assert_eq!(
        h_units, 2,
        "expected exactly 2 isolated package units (pkg_a and pkg_b)"
    );
    let u1 = queue
        .pop_for_sticky(pyrn_runner::ResourceLane::Hermetic, &Default::default())
        .expect("u1");
    let u2 = queue
        .pop_for_sticky(pyrn_runner::ResourceLane::Hermetic, &Default::default())
        .expect("u2");
    assert_eq!(
        u1.paths,
        vec![
            "tests/pkg_a/test_1.py".to_owned(),
            "tests/pkg_a/test_2.py".to_owned()
        ]
    );
    assert_eq!(u2.paths, vec!["tests/pkg_b/test_1.py".to_owned()]);

    // Execute with explicitly interleaved target ordering on 1 worker.
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        targets: vec![
            "tests/pkg_a/test_1.py".to_owned(),
            "tests/pkg_b/test_1.py".to_owned(),
            "tests/pkg_a/test_2.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("interleaved run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 3);

    let events = read_events(&log_file);
    let a_start = events
        .iter()
        .position(|e| e == "setup:a:1")
        .expect("a start");
    let a_end = events
        .iter()
        .position(|e| e == "teardown:a:1")
        .expect("a end");
    let b_start = events
        .iter()
        .position(|e| e == "setup:b:1")
        .expect("b start");
    let b_end = events
        .iter()
        .position(|e| e == "teardown:b:1")
        .expect("b end");
    assert!(
        a_end < b_start || b_end < a_start,
        "pkg_a and pkg_b lifetimes must be completely disjoint (isolated): {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:a:")).count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("teardown:a:"))
            .count(),
        1
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:b:")).count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| e.starts_with("teardown:b:"))
            .count(),
        1
    );
}

#[tokio::test]
async fn parametrized_package_fixture_runs_each_param_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_file = repo.join("events.log");

    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
counts = {}

@pytest.fixture(scope="package", params=["alpha", "beta"])
def param_pkg(request):
    p = request.param
    counts[p] = counts.get(p, 0) + 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{p}:{counts[p]}\n")
    yield (p, counts[p])
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{p}:{counts[p]}\n")
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_a(param_pkg):
    p, c = param_pkg
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:a:{p}:{c}\n")
    assert c == 1
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        r#"import pathlib
LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
def test_b(param_pkg):
    p, c = param_pkg
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"run:b:{p}:{c}\n")
    assert c == 1
"#,
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("parametrized run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 4);

    let events = read_events(&log_file);
    for p in ["alpha", "beta"] {
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with(&format!("setup:{p}:")))
                .count(),
            1,
            "param {p} must initialize once across files: {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with(&format!("teardown:{p}:")))
                .count(),
            1,
            "param {p} must finalize once across files: {events:?}"
        );
        let s = events
            .iter()
            .position(|e| e == &format!("setup:{p}:1"))
            .expect("setup");
        let td = events
            .iter()
            .position(|e| e == &format!("teardown:{p}:1"))
            .expect("teardown");
        let ra = events
            .iter()
            .position(|e| e == &format!("run:a:{p}:1"))
            .expect("run a");
        let rb = events
            .iter()
            .position(|e| e == &format!("run:b:{p}:1"))
            .expect("run b");
        assert!(
            s < ra && ra < td && s < rb && rb < td,
            "both files for param {p} must share one active fixture window: {events:?}"
        );
    }
}

#[tokio::test]
async fn subset_of_package_files_and_nodeids_preserves_single_setup_and_finalizer() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_file = repo.join("events.log");

    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "events.log"
count = 0

@pytest.fixture(scope="package")
def package_once():
    global count
    count += 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{count}\n")
    yield count
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{count}\n")
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        r#"def test_a1(package_once):
    assert package_once == 1

def test_a2(package_once):
    assert False, "unselected test_a2 must not run"
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        r#"def test_b1(package_once):
    assert package_once == 1

def test_b2(package_once):
    assert package_once == 1
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_c.py",
        r#"def test_c1(package_once):
    assert False, "unselected file test_c must not run"
"#,
    );

    // 1. Explicit nodeid subset across two files in the same package.
    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        targets: vec![
            "tests/pkg/test_a.py::test_a1".to_owned(),
            "tests/pkg/test_b.py::test_b2".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep = execute_cold_run(&cfg).await.expect("nodeid subset run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);
    assert_eq!(
        read_events(&log_file),
        vec!["setup:1".to_owned(), "teardown:1".to_owned()]
    );

    // 2. Mixed explicit nodeid in test_a.py + whole file test_b.py.
    let _ = fs::remove_file(&log_file);
    let cache_dir2 = tempfile::tempdir().expect("cache dir 2");
    let cfg2 = RunConfig {
        project_root: repo.clone(),
        python_exe: python,
        targets: vec![
            "tests/pkg/test_a.py::test_a1".to_owned(),
            "tests/pkg/test_b.py".to_owned(),
        ],
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir2.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep2 = execute_cold_run(&cfg2).await.expect("mixed subset run");
    assert_eq!(rep2.verdict, ExecVerdict::Pass, "report2: {rep2:?}");
    assert_eq!(rep2.passed, 3);
    assert_eq!(
        read_events(&log_file),
        vec!["setup:1".to_owned(), "teardown:1".to_owned()]
    );
}

fn read_events_dir(dir: &Path) -> Vec<String> {
    let mut entries: Vec<_> = match fs::read_dir(dir) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(_) => return Vec::new(),
    };
    entries.sort();
    let mut out = Vec::new();
    for path in entries {
        if path.is_file() {
            out.extend(read_events(&path));
        }
    }
    out
}

#[tokio::test]
async fn parallel_workers_keep_each_package_single_worker_and_run_non_package_scope_per_worker() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let events_dir = repo.join("events");
    fs::create_dir_all(&events_dir).expect("create events dir");

    // Two independent packages with package-scoped fixtures should each stay intact on a single
    // worker while remaining parallelizable across workers without cross-worker fixture sharing.
    // Write per-PID log files so parallel workers never race on Windows non-atomic append writes.
    for pkg in ["pkg_a", "pkg_b"] {
        write_repo_file(&repo, &format!("tests/{pkg}/__init__.py"), "");
        write_repo_file(
            &repo,
            &format!("tests/{pkg}/conftest.py"),
            &format!(
                r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(__file__).resolve().parents[2] / "events"
count = 0

@pytest.fixture(scope="package")
def {pkg}_fix():
    global count
    count += 1
    pid = os.getpid()
    log = LOG_DIR / f"{{pid}}.log"
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{pkg}:{{pid}}:{{count}}\n")
    yield (pid, count)
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{pkg}:{{pid}}:{{count}}\n")
"#
            ),
        );
        for leaf in ["1", "2"] {
            write_repo_file(
                &repo,
                &format!("tests/{pkg}/test_{leaf}.py"),
                &format!(
                    r#"import os
import time
def test_{pkg}_{leaf}({pkg}_fix):
    pid, count = {pkg}_fix
    time.sleep(0.05)
    assert pid == os.getpid()
    assert count == 1
"#
                ),
            );
        }
    }

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo.clone(),
        python_exe: python.clone(),
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("parallel package run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 4);

    // Every test in pkg_a must share one worker_id; every test in pkg_b must share one worker_id.
    let mut workers_by_pkg: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for r in &rep.results {
        assert_eq!(r.outcome, TestOutcome::Passed);
        if r.nodeid.contains("pkg_a") {
            workers_by_pkg
                .entry("pkg_a")
                .or_default()
                .insert(r.worker_id.clone());
        } else if r.nodeid.contains("pkg_b") {
            workers_by_pkg
                .entry("pkg_b")
                .or_default()
                .insert(r.worker_id.clone());
        }
    }
    assert_eq!(workers_by_pkg["pkg_a"].len(), 1);
    assert_eq!(workers_by_pkg["pkg_b"].len(), 1);

    let events = read_events_dir(&events_dir);
    for pkg in ["pkg_a", "pkg_b"] {
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with(&format!("setup:{pkg}:")))
                .count(),
            1,
            "{pkg} must set up exactly once: {events:?}"
        );
        assert_eq!(
            events
                .iter()
                .filter(|e| e.starts_with(&format!("teardown:{pkg}:")))
                .count(),
            1,
            "{pkg} must tear down exactly once: {events:?}"
        );
    }

    // Non-Package conftest.py (no __init__.py) with scope="package": pytest falls back to Session
    // scope. Verify per-worker lifetime (1 setup + 1 teardown per participating worker, no
    // duplicate setup across separate file units on the same worker).
    let tmp2 = tempfile::tempdir().expect("temp plain repo");
    let repo2 = tmp2.path().to_path_buf();
    let plain_events_dir = repo2.join("plain_events");
    fs::create_dir_all(&plain_events_dir).expect("create plain_events dir");
    write_repo_file(
        &repo2,
        "tests/plain/conftest.py",
        r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(__file__).resolve().parents[2] / "plain_events"
count = 0

@pytest.fixture(scope="package")
def plain_pkg_fix():
    global count
    count += 1
    pid = os.getpid()
    log = LOG_DIR / f"{pid}.log"
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{pid}:{count}\n")
    yield count
    with log.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{pid}:{count}\n")
"#,
    );
    write_repo_file(
        &repo2,
        "tests/plain/test_a.py",
        "def test_a(plain_pkg_fix):\n    assert plain_pkg_fix == 1\n",
    );
    write_repo_file(
        &repo2,
        "tests/plain/test_b.py",
        "def test_b(plain_pkg_fix):\n    assert plain_pkg_fix == 1\n",
    );

    let cache_dir2 = tempfile::tempdir().expect("cache dir plain");
    let cfg_plain = RunConfig {
        project_root: repo2.clone(),
        python_exe: python.clone(),
        workers: Some(1),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir2.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep_plain = execute_cold_run(&cfg_plain).await.expect("plain run");
    assert_eq!(rep_plain.verdict, ExecVerdict::Pass, "plain: {rep_plain:?}");
    assert_eq!(rep_plain.passed, 2);

    let plain_events = read_events_dir(&plain_events_dir);
    assert_eq!(
        plain_events
            .iter()
            .filter(|e| e.starts_with("setup:"))
            .count(),
        1,
        "non-Package scope=package fixture must set up once per worker: {plain_events:?}"
    );
    assert_eq!(
        plain_events
            .iter()
            .filter(|e| e.starts_with("teardown:"))
            .count(),
        1,
        "non-Package scope=package fixture must tear down once at worker shutdown: {plain_events:?}"
    );

    // Same non-Package repo with -w 2: each participating worker sets up once and tears down once
    // without requiring global cross-worker fixture sharing.
    let _ = fs::remove_dir_all(&plain_events_dir);
    fs::create_dir_all(&plain_events_dir).expect("recreate plain_events dir");
    let cache_dir3 = tempfile::tempdir().expect("cache dir plain 2w");
    let cfg_plain_2w = RunConfig {
        project_root: repo2.clone(),
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir3.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };
    let rep_plain_2w = execute_cold_run(&cfg_plain_2w).await.expect("plain 2w run");
    assert_eq!(
        rep_plain_2w.verdict,
        ExecVerdict::Pass,
        "plain 2w: {rep_plain_2w:?}"
    );
    assert_eq!(rep_plain_2w.passed, 2);

    let plain_2w_events = read_events_dir(&plain_events_dir);
    let mut setups_by_pid: BTreeMap<String, usize> = BTreeMap::new();
    let mut teardowns_by_pid: BTreeMap<String, usize> = BTreeMap::new();
    for ev in &plain_2w_events {
        let parts: Vec<&str> = ev.split(':').collect();
        if parts.len() == 3 {
            match parts[0] {
                "setup" => *setups_by_pid.entry(parts[1].to_owned()).or_default() += 1,
                "teardown" => *teardowns_by_pid.entry(parts[1].to_owned()).or_default() += 1,
                _ => {}
            }
        }
    }
    assert!(
        !setups_by_pid.is_empty(),
        "expected per-worker setups: {plain_2w_events:?}"
    );
    assert_eq!(
        setups_by_pid, teardowns_by_pid,
        "every participating worker must finalize once: {plain_2w_events:?}"
    );
    assert!(
        setups_by_pid.values().all(|&c| c == 1),
        "each worker must set up the fixture at most once: {plain_2w_events:?}"
    );
}

#[test]
fn ordinary_pytest_configure_and_session_plugins_do_not_collapse_package_files() {
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path();

    // Helper script with a `__main__` guard that calls a non-stdlib function: importing from it
    // must not taint package fixture ownership.
    write_repo_file(repo, "scripts/__init__.py", "");
    write_repo_file(
        repo,
        "scripts/require_env.py",
        r#"def require_env() -> None:
    pass

if __name__ == "__main__":
    require_env()
"#,
    );
    // Global plugin loaded via `pytest_plugins`: even if it defines a `scope="package"` fixture,
    // `pytest_cmdline_main`, `pytest_configure`, and `pytest.StashKey()`, pytest attaches non-
    // conftest plugin fixtures to `Session`, not to `Package("tests")`.
    write_repo_file(
        repo,
        "scripts/taxonomy_plugin.py",
        r#"import pytest

_STATE_KEY: pytest.StashKey[object] = pytest.StashKey()

def pytest_cmdline_main(config):
    return None

def pytest_configure(config):
    config.stash[_STATE_KEY] = {"ok": True}

@pytest.fixture(scope="package", autouse=True)
def plugin_session_scoped_pkg_fixture():
    yield "session-lifetime"
"#,
    );

    // Package `tests/__init__.py` + Django-style `tests/conftest.py` with `settings.configure`,
    // `django.setup()`, non-conftest named `pluginmanager.register`, `pytest.StashKey()`,
    // `pytest_plugins`, and `from django.conf import settings`.
    write_repo_file(repo, "tests/__init__.py", "");
    write_repo_file(repo, "tests/unit/__init__.py", "");
    write_repo_file(
        repo,
        "tests/conftest.py",
        r#"import os
import pytest
from django.conf import settings
from scripts.require_env import require_env

pytest_plugins = ("scripts.taxonomy_plugin",)
_LOCK_KEY: pytest.StashKey[object] = pytest.StashKey()

class _OrderingPlugin:
    @pytest.hookimpl(trylast=True)
    def pytest_collection_modifyitems(self, config, items):
        return None

def pytest_configure(config: object) -> None:
    if isinstance(config, pytest.Config):
        config.addinivalue_line("markers", "tooling: tooling checks")
        if not config.pluginmanager.has_plugin("custom_ordering"):
            config.pluginmanager.register(
                _OrderingPlugin(),
                name="custom_ordering",
            )
    if not settings.configured and not os.environ.get("DJANGO_SETTINGS_MODULE"):
        settings.configure(DEBUG=True)
    import django
    django.setup()

@pytest.fixture(autouse=True)
def _reset_caches():
    return None
"#,
    );

    // Include string-literal `"settings.md"`, `settings` fixture param, and `require_env` import
    // to confirm none of those trigger spurious `package_fixture_roots`.
    write_repo_file(
        repo,
        "tests/unit/test_alpha.py",
        "DOC = 'reference/settings.md'\ndef test_alpha():\n    assert DOC.endswith('settings.md')\n",
    );
    write_repo_file(
        repo,
        "tests/unit/test_beta.py",
        "def test_beta(settings):\n    assert settings is not None\n",
    );
    write_repo_file(
        repo,
        "tests/unit/test_gamma.py",
        "from scripts.require_env import require_env\ndef test_gamma():\n    require_env()\n",
    );

    let (discovered, _) = discover_test_files_with_options(
        repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover");
    assert_eq!(discovered.len(), 3, "discovered: {discovered:?}");
    for f in &discovered {
        assert!(
            f.package_fixture_roots.is_empty(),
            "{} must not collapse into a package root: {:?}",
            f.rel_path,
            f.package_fixture_roots
        );
        // Intra-file sharding must still stay conservatively disabled for dynamic `pytest_configure`.
        assert!(
            f.has_module_fixture,
            "{} must keep has_module_fixture=true (intra-file sharding pinned)",
            f.rel_path
        );
    }

    let (_queue, hermetic_units, sqlite_units) =
        AffinityWorkQueue::build(&discovered, &TimingHistory::default(), 4, false, None, None);
    assert_eq!(
        hermetic_units + sqlite_units,
        3,
        "expected 3 separate parallel WorkUnits, got hermetic={hermetic_units} sqlite={sqlite_units}"
    );
}

#[test]
fn decorated_and_default_none_pytest_configure_stay_parallel_while_risky_constructs_fail_closed() {
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path();

    let parallel_cases: &[(&str, &str)] = &[
        (
            "hookimpl_ok",
            "import pytest\n\n@pytest.hookimpl(tryfirst=True)\ndef pytest_configure(config=None):\n    x = 1 + 1\n",
        ),
        (
            "positional_pm_name",
            "class _P: pass\ndef pytest_configure(config):\n    config.pluginmanager.register(_P(), 'named_plugin')\n",
        ),
        (
            "kw_reordered_pm_name",
            "class _P: pass\ndef pytest_configure(config):\n    config.pluginmanager.register(name='named_plugin', plugin=_P())\n",
        ),
        (
            "known_ext_frameworks",
            "from django.conf import settings\nfrom dj_database_url import parse\nfrom rest_framework.test import APIClient\nfrom pydantic import BaseModel\nfrom fastapi import FastAPI\nfrom starlette.testclient import TestClient\nfrom sqlalchemy import create_engine\n\ndef pytest_configure(config):\n    settings.configure(DEBUG=True)\n",
        ),
        (
            "global_ident_string_comment_not_stmt",
            "def pytest_addoption(parser):\n    parser.addoption('--demo', action='store_true')\n\ndef pytest_configure(config):\n    global_flag = True\n    msg = 'global resource; global other'\n    # global commented_out\n    assert global_flag and msg\n",
        ),
    ];

    let fail_closed_cases: &[(&str, &str)] = &[
        (
            "configure_global_import",
            "def pytest_configure(config):\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "configure_inline_global_import",
            "def pytest_configure(config): global resource; from shared_fixtures import resource\n",
        ),
        (
            "configure_if_inline_global",
            "def pytest_configure(config):\n    if True: global a, b\n",
        ),
        (
            "configure_nested_def_inline_global",
            "def pytest_configure(config):\n    def inner(): global resource; resource = 1\n    inner()\n",
        ),
        (
            "addoption_global_import",
            "def pytest_addoption(parser):\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "sessionstart_global_import",
            "def pytest_sessionstart(session):\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "cmdline_parse_global_import",
            "def pytest_cmdline_parse(pluginmanager, args):\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "plugin_registered_global_import",
            "def pytest_plugin_registered(plugin, manager):\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "unresolved_named_import_with_configure",
            "from shared_fixtures import package_resource\n\ndef pytest_configure(config):\n    x = 1\n",
        ),
        (
            "unresolved_named_import_plain",
            "from shared_fixtures import package_resource\n",
        ),
        (
            "sqlalchemy_testing_submodule",
            "from sqlalchemy.testing.fixtures import TestBase\n",
        ),
        (
            "sqlalchemy_testing_attr",
            "from sqlalchemy import testing\n",
        ),
        (
            "unresolved_pytest_plugins",
            "pytest_plugins = ('missing_ext_plugin',)\n",
        ),
        (
            "dynamic_pytest_plugins",
            "def _plugs():\n    return ()\npytest_plugins = _plugs()\n",
        ),
        (
            "mutated_pytest_plugins",
            "pytest_plugins = []\npytest_plugins.append('extra_plug')\n",
        ),
        (
            "real_pkg_autouse",
            "import pytest\n\n@pytest.fixture(scope='package', autouse=True)\ndef pkg_auto():\n    yield 1\n",
        ),
        (
            "dynamic_scope",
            "import pytest\n\ndef _pick(fixture_name, config):\n    return 'package'\n\n@pytest.fixture(scope=_pick, autouse=True)\ndef dyn_fx():\n    yield 1\n",
        ),
        (
            "unresolved_wildcard",
            "from missing_external_fixtures import *\n",
        ),
        (
            "configure_globals_mutation",
            "def pytest_configure(config):\n    globals()['dyn'] = object()\n",
        ),
        (
            "decorated_configure_globals",
            "import pytest\n\n@pytest.hookimpl(tryfirst=True)\ndef pytest_configure(config):\n    globals()['dyn'] = object()\n",
        ),
        (
            "configure_inline_setattr",
            "import sys\ndef pytest_configure(config): setattr(sys.modules[__name__], 'dyn', 1)\n",
        ),
        (
            "pm_consider_conftest",
            "def pytest_configure(config):\n    config.pluginmanager.consider_conftest(object(), 'tests/pm_consider_conftest/conftest.py')\n",
        ),
        (
            "pm_register_conftest_name",
            "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='tests/pm_register_conftest_name/conftest.py')\n",
        ),
        (
            "pm_register_conftest_name_upper",
            "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='tests/CONFTEST.PY')\n",
        ),
        (
            "pm_register_escaped_name",
            "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='tests/conftest\\x2epy')\n",
        ),
        (
            "pm_register_missing_name",
            "def pytest_configure(config):\n    config.pluginmanager.register(object())\n",
        ),
        (
            "pm_register_dynamic_name",
            "def pytest_configure(config):\n    n = 'dyn'\n    config.pluginmanager.register(object(), name=n)\n",
        ),
        (
            "pm_aliased",
            "def pytest_configure(config):\n    pm = config.pluginmanager\n    pm.import_plugin('extra')\n",
        ),
        (
            "direct_fixturemanager",
            "def pytest_configure(config):\n    _ = config._fixturemanager\n",
        ),
        (
            "usefixtures_with_pkg_fixture",
            "import pytest\n\n@pytest.fixture(scope='package')\ndef opt_pkg():\n    yield 1\n\ndef pytest_configure(config):\n    config.addinivalue_line('usefixtures', 'opt_pkg')\n",
        ),
        (
            "dynamic_configure_with_pkg_fixture",
            "import pytest\nfrom ext_setup import init_cfg\n\n@pytest.fixture(scope='package')\ndef opt_pkg():\n    yield 1\n\ndef pytest_configure(config):\n    init_cfg(config)\n",
        ),
        (
            "usefixtures_with_unresolved_import",
            "from ext_pkg import maybe_pkg\n\ndef pytest_configure(config):\n    config.addinivalue_line('usefixtures', 'maybe_pkg')\n",
        ),
        (
            "custom_decorator_on_configure",
            "def wrap(fn):\n    return fn\n\n@wrap\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "default_call_on_configure",
            "def evil():\n    return None\n\ndef pytest_configure(config=evil()):\n    pass\n",
        ),
        (
            "module_getattr",
            "def __getattr__(name):\n    raise AttributeError(name)\n",
        ),
        (
            "module_opaque_factory",
            "def make_fx():\n    return None\n\nguard = make_fx()\n",
        ),
        (
            "main_guard_else_branch",
            "if __name__ == '__main__':\n    pass\nelse:\n    globals()['dyn'] = 1\n",
        ),
        (
            "shadowed_dunder_name_main_guard",
            "__name__ = '__main__'\nif __name__ == '__main__':\n    globals()['dyn'] = 1\n",
        ),
    ];

    for (name, conftest_src) in parallel_cases.iter().chain(fail_closed_cases.iter()) {
        write_repo_file(repo, &format!("tests/{name}/__init__.py"), "");
        write_repo_file(repo, &format!("tests/{name}/conftest.py"), conftest_src);
        write_repo_file(
            repo,
            &format!("tests/{name}/test_a.py"),
            "def test_a():\n    assert True\n",
        );
        write_repo_file(
            repo,
            &format!("tests/{name}/test_b.py"),
            "def test_b():\n    assert True\n",
        );
    }

    let (discovered, _) = discover_test_files_with_options(
        repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover");
    let find = |rel: &str| {
        discovered
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };

    for (name, _) in parallel_cases {
        for leaf in ["test_a.py", "test_b.py"] {
            let rel = format!("tests/{name}/{leaf}");
            assert!(
                find(&rel).package_fixture_roots.is_empty(),
                "parallel case `{rel}` unexpectedly got package_fixture_roots={:?}",
                find(&rel).package_fixture_roots
            );
        }
    }

    for (name, _) in fail_closed_cases {
        let expected = vec![format!("tests/{name}")];
        for leaf in ["test_a.py", "test_b.py"] {
            let rel = format!("tests/{name}/{leaf}");
            assert_eq!(
                find(&rel).package_fixture_roots,
                expected,
                "fail-closed case `{rel}` must retain package_fixture_roots={expected:?}"
            );
        }
    }
}

#[tokio::test]
async fn ordinary_pytest_configure_package_runs_files_in_parallel_across_workers() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();

    write_repo_file(&repo, "tests/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/conftest.py",
        r#"import pytest

_KEY: pytest.StashKey[bool] = pytest.StashKey()

class _NoopPlugin:
    def pytest_collection_modifyitems(self, items):
        return None

def pytest_configure(config):
    config.addinivalue_line("markers", "unit: unit test")
    if not config.pluginmanager.has_plugin("noop_ordering"):
        config.pluginmanager.register(_NoopPlugin(), name="noop_ordering")
    config.stash[_KEY] = True
"#,
    );
    for leaf in ["a", "b", "c"] {
        write_repo_file(
            &repo,
            &format!("tests/test_{leaf}.py"),
            &format!("import time\ndef test_{leaf}():\n    time.sleep(0.05)\n    assert True\n"),
        );
    }

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let cfg = RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(3),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    };

    let rep = execute_cold_run(&cfg).await.expect("parallel cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 3);
    assert_eq!(
        rep.workers_requested, 3,
        "expected 3 workers requested, report: {rep:?}"
    );
    assert_ne!(
        rep.worker_limit_reason, "scheduled_units",
        "must not collapse to scheduled_units limit, report: {rep:?}"
    );
    assert_eq!(
        rep.worker_stats.len(),
        3,
        "expected 3 active workers spawned, report: {rep:?}"
    );
    let distinct_workers: BTreeSet<&str> =
        rep.results.iter().map(|r| r.worker_id.as_str()).collect();
    assert!(
        distinct_workers.len() >= 2,
        "expected files to run across multiple workers, got {distinct_workers:?}"
    );
}

#[tokio::test]
async fn worker_names_are_distinct_at_conftest_import_and_package_fixtures_stay_together() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_repo_file(root, "tests/__init__.py", "");
    let source = r#"import os
import pytest

WORKER = os.environ.get("PYTEST_XDIST_WORKER", "master")

def database_name(worker: str) -> str:
    return f"test_{worker}"

def index() -> int:
    return int(WORKER.removeprefix("gw")) if WORKER.startswith("gw") else 0

DATABASE = database_name(WORKER)
INDEX = index()

@pytest.fixture(autouse=True)
def verify_names():
    slot = int(os.environ["PYRN_WORKER_ID"].split("-")[0][1:])
    assert DATABASE == f"test_gw{slot}"
    assert INDEX == slot
    assert "PYTEST_XDIST_WORKER_COUNT" not in os.environ
    assert "PYTEST_XDIST_TESTRUNUID" not in os.environ
"#;
    write_repo_file(root, "tests/conftest.py", source);
    for i in 0..5 {
        write_repo_file(
            root,
            &format!("tests/test_{i}.py"),
            "import time\ndef test_worker(): time.sleep(0.05)\n",
        );
    }
    write_repo_file(root, ".pyrn.toml", "[runner]\nxdist_worker_id = true\n");
    let cache = tempfile::tempdir().unwrap();
    let cfg = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: python,
        workers: Some(2),
        cache_dir: Some(cache.path().to_path_buf()),
        env_overrides: BTreeMap::from([
            ("PYTEST_XDIST_WORKER".into(), "gw99".into()),
            ("PYTEST_XDIST_WORKER_COUNT".into(), "100".into()),
            ("PYTEST_XDIST_TESTRUNUID".into(), "outer".into()),
        ]),
        ..RunConfig::default()
    };
    for expected in [2, 1] {
        if expected == 1 {
            write_repo_file(
                root,
                "tests/conftest.py",
                &format!(
                    "{source}\n@pytest.fixture(scope='package', autouse=True)\ndef shared(): yield\n"
                ),
            );
        }
        let report = execute_cold_run(&cfg).await.unwrap();
        assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
        assert_eq!(report.passed, 5);
        let workers: BTreeSet<_> = report.results.iter().map(|r| &r.worker_id).collect();
        assert_eq!(workers.len(), expected, "{report:?}");
    }
}

#[test]
fn xdist_worker_names_do_not_waive_possible_package_fixtures() {
    use pyrn_core::PyrnConfig;
    use pyrn_runner::discovery::{ExplicitDiscoveryEnv, discover_test_files_with_cache_report};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(root, "tests/test_a.py", "def test_a(): pass\n");
    write_repo_file(root, "tests/test_b.py", "def test_b(): pass\n");
    let check = |source: &str, enabled: bool, grouped: bool| {
        write_repo_file(root, "tests/conftest.py", source);
        let cfg = PyrnConfig {
            xdist_worker_id: enabled,
            ..PyrnConfig::default()
        };
        for disable_shared_discovery_cache in [false, true] {
            let files = discover_test_files_with_cache_report(
                root,
                &[],
                None,
                &cfg,
                &DiscoveryOptions::default(),
                &ExplicitDiscoveryEnv {
                    disable_plugin_autoload: true,
                    disable_plugin_cache: true,
                    disable_shared_discovery_cache,
                    ..ExplicitDiscoveryEnv::default()
                },
            )
            .unwrap()
            .files;
            assert_eq!(files.len(), 2);
            for file in &files {
                assert_eq!(!file.package_fixture_roots.is_empty(), grouped, "{source}");
            }
        }
    };
    let names = "import os\nimport pytest\nW = os.getenv('PYTEST_XDIST_WORKER', 'gw0')\ndef name(): return f'db_{W}'\nDB = name()\n";
    check(names, false, true);
    check(names, true, false);
    check(
        &format!("{names}SLOT = W.removeprefix('gw')\n"),
        true,
        false,
    );
    check(
        "import os\nW = os.environ['PYTEST_XDIST_WORKER']\ndef index(): return int(W[2:])\nSLOT = index()\n",
        true,
        false,
    );
    for extra in [
        "DB = factory()",
        "if flag: DB = factory()",
        "def installer(): return pytest.fixture(scope='package', autouse=True)(resource)\nfx = installer()",
        "def get_fixture(): return resource\nfx = get_fixture()",
        "def index(): return int(W[2:])\nint = factory\nfx = index()",
        "def derive(value): return value[mutate():]\nfx = derive(W)",
        "def namespaced(): return f'{W:{mutate()}}'\nfx = namespaced()",
        "UNKNOWN = os.getenv('MISSING', fallback)\nfx = UNKNOWN.removeprefix('gw')",
        "def pytest_configure(config): config.pluginmanager.register(extra)",
        "from sdk import Base\nclass Model(Base): pass",
        "class Base:\n    def __init_subclass__(cls): globals().update(resource=fx)\nclass Model(Base): pass",
    ] {
        check(&format!("{names}{extra}\n"), true, true);
    }
    for prefix in [
        "from other import *",
        "os = replacement",
        "OTHER = (os := replacement)",
        "SIDE = list(map(mutate, [0]))",
        "__builtins__ = dict(int=factory)",
    ] {
        check(
            &names.replace("W = os", &format!("{prefix}\nW = os")),
            true,
            true,
        );
    }
    write_repo_file(root, "os.py", "def getenv(*args): return other\n");
    check(names, true, true);
}

#[test]
fn pytest_plugins_conftest_registration_and_in_repo_shadow_imports_fail_closed() {
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path();

    write_repo_file(repo, "plugs/__init__.py", "");
    write_repo_file(
        repo,
        "plugs/reg_conftest.py",
        r#"class Extras:
    pass

def register_extras(config):
    config.pluginmanager.register(Extras(), name="tests/direct_reg/conftest.py")

def pytest_configure(config):
    register_extras(config)
"#,
    );
    write_repo_file(
        repo,
        "plugs/consider_cf.py",
        r#"def pytest_configure(config):
    config.pluginmanager.consider_conftest(object(), "tests/consider_cf/conftest.py")
"#,
    );
    write_repo_file(
        repo,
        "plugs/transitive_reg.py",
        "pytest_plugins = ('plugs.reg_conftest',)\n",
    );
    // Plugin with its own session-scoped `scope="package"` fixture, local opaque factory,
    // ordinary `global` state in `pytest_configure`, and non-conftest named registration must NOT
    // collapse package directories.
    write_repo_file(
        repo,
        "plugs/safe_session.py",
        r#"import pytest

def _make_local():
    return object()

LOCAL_OBJ = _make_local()
_LAST_REPORT = None

class _Helper:
    pass

def pytest_configure(config):
    global _LAST_REPORT
    _LAST_REPORT = None
    config.pluginmanager.register(_Helper(), name="safe_session_helper")

@pytest.fixture(scope="package", autouse=True)
def session_pkg():
    yield 1
"#,
    );
    // Plugin whose `pytest_configure` declares `global pytest_plugins` MUST fail closed.
    write_repo_file(
        repo,
        "plugs/global_pytest_plugins.py",
        r#"def pytest_configure(config):
    global pytest_plugins
    pytest_plugins = ("other",)
"#,
    );
    // Mixed in-repo helper: imports an unresolved external symbol alongside a clean plain `def`.
    write_repo_file(
        repo,
        "plugs/mixed_helper.py",
        r#"from shared_fixtures import package_resource

def clean_helper() -> int:
    return 42
"#,
    );

    for (name, conftest_src) in [
        ("direct_reg", "pytest_plugins = ('plugs.reg_conftest',)\n"),
        ("consider_cf", "pytest_plugins = ('plugs.consider_cf',)\n"),
        (
            "transitive_reg",
            "pytest_plugins = ('plugs.transitive_reg',)\n",
        ),
        (
            "helper_import_reg",
            "from plugs.reg_conftest import register_extras\n\ndef pytest_configure(config):\n    register_extras(config)\n",
        ),
        (
            "helper_attr_reg",
            "import plugs.reg_conftest as rc\nreg = rc.register_extras\n\ndef pytest_configure(config):\n    reg(config)\n",
        ),
        (
            "reexported_unresolved",
            "from plugs.mixed_helper import package_resource\n",
        ),
        (
            "plug_global_pytest_plugins",
            "pytest_plugins = ('plugs.global_pytest_plugins',)\n",
        ),
        ("safe_session", "pytest_plugins = ('plugs.safe_session',)\n"),
        (
            "clean_from_mixed",
            "from plugs.mixed_helper import clean_helper\n",
        ),
    ] {
        write_repo_file(repo, &format!("tests/{name}/__init__.py"), "");
        write_repo_file(repo, &format!("tests/{name}/conftest.py"), conftest_src);
        write_repo_file(
            repo,
            &format!("tests/{name}/test_a.py"),
            "def test_a():\n    assert True\n",
        );
        write_repo_file(
            repo,
            &format!("tests/{name}/test_b.py"),
            "def test_b():\n    assert True\n",
        );
    }

    let (discovered, _) = discover_test_files_with_options(
        repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover");
    let find = |rel: &str| {
        discovered
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };

    for name in [
        "direct_reg",
        "consider_cf",
        "transitive_reg",
        "helper_import_reg",
        "helper_attr_reg",
        "reexported_unresolved",
        "plug_global_pytest_plugins",
    ] {
        let expected = vec![format!("tests/{name}")];
        assert_eq!(
            find(&format!("tests/{name}/test_a.py")).package_fixture_roots,
            expected,
            "`{name}` must preserve fail-closed package ownership"
        );
        assert_eq!(
            find(&format!("tests/{name}/test_b.py")).package_fixture_roots,
            expected,
            "`{name}` must preserve fail-closed package ownership"
        );
    }
    for name in ["safe_session", "clean_from_mixed"] {
        assert!(
            find(&format!("tests/{name}/test_a.py"))
                .package_fixture_roots
                .is_empty(),
            "`{name}` must stay parallel across files"
        );
    }

    // Root `conftest.py` loading a `pytest_plugins` module that registers a `conftest.py` plugin
    // must protect enclosing child `Package` directories even without a child `conftest.py`.
    let tmp_root = tempfile::tempdir().expect("temp root conftest repo");
    let root_repo = tmp_root.path();
    write_repo_file(
        root_repo,
        "root_plug.py",
        r#"def pytest_configure(config):
    config.pluginmanager.register(object(), name="tests/conftest.py")
"#,
    );
    write_repo_file(
        root_repo,
        "conftest.py",
        "pytest_plugins = ('root_plug',)\n",
    );
    write_repo_file(root_repo, "tests/__init__.py", "");
    write_repo_file(
        root_repo,
        "tests/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        root_repo,
        "tests/test_b.py",
        "def test_b():\n    assert True\n",
    );
    let (root_disc, _) = discover_test_files_with_options(
        root_repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover root_repo");
    assert_eq!(root_disc.len(), 2);
    for f in &root_disc {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests".to_owned()],
            "root conftest plugin registration must fail closed on child package: {f:?}"
        );
    }

    // An in-repo module shadowing a known external framework name (e.g. `rest_framework/test.py`)
    // must still be inspected directly and fail closed when it defines an autouse package fixture.
    let tmp_shadow = tempfile::tempdir().expect("temp shadow repo");
    let shadow_repo = tmp_shadow.path();
    write_repo_file(shadow_repo, "rest_framework/__init__.py", "");
    write_repo_file(
        shadow_repo,
        "rest_framework/test.py",
        r#"import pytest

@pytest.fixture(scope="package", autouse=True)
def api_client():
    yield "shadow"
"#,
    );
    write_repo_file(shadow_repo, "tests/__init__.py", "");
    write_repo_file(
        shadow_repo,
        "tests/conftest.py",
        "from rest_framework.test import api_client\n",
    );
    write_repo_file(
        shadow_repo,
        "tests/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        shadow_repo,
        "tests/test_b.py",
        "def test_b():\n    assert True\n",
    );
    let (shadow_disc, _) = discover_test_files_with_options(
        shadow_repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover shadow_repo");
    assert_eq!(shadow_disc.len(), 2);
    for f in &shadow_disc {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests".to_owned()],
            "in-repo rest_framework shadow fixture must still fail closed: {f:?}"
        );
    }
}

#[tokio::test]
async fn pytest_configure_global_imported_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let ext_dir = tempfile::tempdir().expect("external fixtures dir");
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        ext_dir.path(),
        "shared_fixtures.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

@pytest.fixture(scope="package", autouse=True)
def resource():
    global count
    count += 1
    pid = os.getpid()
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{{pid}}:{{count}}\n")
    yield count
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{{pid}}:{{count}}\n")
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"def pytest_configure(config):
    global resource
    from shared_fixtures import resource
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let sep = if cfg!(windows) { ";" } else { ":" };
    let pp = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            format!("{}{sep}{existing}", ext_dir.path().display())
        }
        _ => ext_dir.path().display().to_string(),
    };
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("PYTHONPATH".to_owned(), pp);

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        env_overrides,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "global-imported autouse package fixture must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "global-imported autouse package fixture must tear down once: {events:?}"
    );
}

#[test]
fn startup_hook_helper_mutations_fail_closed_and_unrelated_helpers_stay_parallel() {
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path();

    write_repo_file(repo, "plugs/__init__.py", "");
    write_repo_file(
        repo,
        "plugs/mut_helper.py",
        r#"import sys

def install(mod_name: str, obj: object) -> None:
    setattr(sys.modules[mod_name], "resource", obj)

def clean_fn() -> int:
    return 42
"#,
    );
    write_repo_file(
        repo,
        "plugs/reexport_helper.py",
        "from plugs.mut_helper import install\n",
    );
    write_repo_file(
        repo,
        "plugs/reexport_mod.py",
        r#"from plugs import mut_helper
import plugs.mut_helper as mh

def clean_fn() -> int:
    return 1
"#,
    );
    write_repo_file(
        repo,
        "plugs/reexport_mod2.py",
        "from plugs.reexport_mod import mut_helper\n",
    );
    write_repo_file(
        repo,
        "plugs/hook_rebind.py",
        r#"def rebind() -> None:
    global pytest_plugins
    pytest_plugins = ("other",)
"#,
    );
    write_repo_file(
        repo,
        "plugs/dyn_addoption.py",
        r#"def pytest_addoption(parser) -> None:
    global resource
    resource = 1
"#,
    );
    write_repo_file(
        repo,
        "plugs/clean_addoption.py",
        r#"def pytest_addoption(parser) -> None:
    parser.addoption("--flag", action="store_true")
"#,
    );
    write_repo_file(
        repo,
        "plugs/cyc_cf_helper.py",
        r#"from tests.cycle_conftest_named.conftest import _mut

def run() -> None:
    _mut()
"#,
    );
    write_repo_file(
        repo,
        "plugs/cyc_cf_local_helper.py",
        r#"def run() -> None:
    from tests.cycle_conftest_local_named.conftest import _mut
    _mut()
"#,
    );
    write_repo_file(
        repo,
        "plugs/cyc_a.py",
        r#"import sys
from plugs.cyc_b import helper

def run() -> None:
    helper()

def mutate(mod_name: str) -> None:
    setattr(sys.modules[mod_name], "resource", object())
"#,
    );
    write_repo_file(
        repo,
        "plugs/pkg_autouse_fx.py",
        r#"import pytest

@pytest.fixture(scope="package", autouse=True)
def resource():
    yield "pkg"
"#,
    );
    write_repo_file(
        repo,
        "plugs/cyc_b.py",
        r#"from plugs.cyc_a import mutate

def helper() -> None:
    mutate("tests.cycle_mutual_a.conftest")

def clean() -> int:
    return 1
"#,
    );
    write_repo_file(
        repo,
        "plugs/conftest_writer.py",
        r#"def touch() -> None:
    import tests.imported_conftest_write.conftest as cf
    cf.resource = object()
"#,
    );
    write_repo_file(
        repo,
        "plugs/session_helper_global.py",
        r#"_LAST = None

def _reset() -> None:
    global _LAST
    _LAST = None

def pytest_configure(config) -> None:
    _reset()
"#,
    );
    write_repo_file(
        repo,
        "plugs/session_helper_setattr.py",
        r#"import sys

def _mut(mod_name: str) -> None:
    setattr(sys.modules[mod_name], "resource", object())

def pytest_configure(config) -> None:
    _mut("tests.plug_helper_setattr.conftest")
"#,
    );
    write_repo_file(
        repo,
        "plugs/session_helper_plugins_global.py",
        r#"def _rebind() -> None:
    global pytest_plugins
    pytest_plugins = ("other",)

def pytest_configure(config) -> None:
    _rebind()
"#,
    );
    write_repo_file(
        repo,
        "plugs/inspect_alias_helper.py",
        r#"import inspect as ins

gm_alias = ins.getmodule
ga_alias = getattr
"#,
    );
    write_repo_file(
        repo,
        "plugs/inspect_stack_helper.py",
        r#"import inspect as ins

def _inner_stack(m):
    return m.stack()

def grab_stack():
    return _inner_stack(ins)

def call_getmodule(fn):
    return ins.getmodule(fn)

def clean_helper():
    return 7
"#,
    );
    write_repo_file(
        repo,
        "plugs/builtins_ga_helper.py",
        "from builtins import getattr as ga\n\ndef clean_fn():\n    return 1\n",
    );
    write_repo_file(
        repo,
        "plugs/patch_helper.py",
        r#"from pytest import MonkeyPatch as MP
from unittest import mock as um
from unittest.mock import patch as upatch

def install_mp(target, val):
    MP().setattr(target, val, raising=False)

def install_patch(target, val):
    upatch(target, val, create=True).start()

def _inner_patch(m, target, val):
    m.patch(target, val, create=True).start()

def install_split_mock_patch(target, val):
    _inner_patch(um, target, val)

def clean_fn():
    return 9
"#,
    );

    let parallel_cases: &[(&str, &str)] = &[
        (
            "unrelated_autouse_fixture_global",
            r#"import pytest
_flag = False

def pytest_configure(config):
    config.addinivalue_line("markers", "unit: unit")

@pytest.fixture(autouse=True)
def _fx():
    global _flag
    _flag = True
"#,
        ),
        (
            "sessionfinish_only_helper_global",
            r#"_flag = False

def _cleanup():
    global _flag
    _flag = False

def pytest_configure(config):
    config.addinivalue_line("markers", "unit: unit")

def pytest_sessionfinish(session, exitstatus):
    _cleanup()
"#,
        ),
        (
            "fstring_literal_text_only",
            r#"def _h():
    global resource
    resource = 1

def pytest_configure(config):
    _ = f"literal text mentioning _h without interpolation"
    _ = f"{{_h()}}"
"#,
        ),
        (
            "drf_allowlisted_optional_dep_local_import",
            r#"def pytest_configure(config):
    try:
        import django
    except ImportError:
        pass
"#,
        ),
        (
            "clean_symbol_from_mut_helper",
            "from plugs.mut_helper import clean_fn\n\ndef pytest_configure(config):\n    assert clean_fn() == 42\n",
        ),
        (
            "unused_mut_module_import",
            "import plugs.mut_helper\n\ndef pytest_configure(config):\n    x = 1\n",
        ),
        (
            "plug_helper_ordinary_global",
            "pytest_plugins = ('plugs.session_helper_global',)\n",
        ),
        (
            "sys_modules_get_unrelated_read",
            "import sys\n\ndef pytest_configure(config):\n    if sys.modules.get('django'):\n        pass\n",
        ),
        (
            "clean_from_reexport_mod",
            "from plugs.reexport_mod import clean_fn\n\ndef pytest_configure(config):\n    assert clean_fn() == 1\n",
        ),
        (
            "imported_clean_addoption",
            "from plugs.clean_addoption import pytest_addoption\n",
        ),
        (
            "cycle_mutual_clean_symbol",
            "from plugs.cyc_b import clean\n\ndef pytest_configure(config):\n    assert clean() == 1\n",
        ),
        (
            "fstring_harmless_value_format",
            "def pytest_configure(config):\n    x = 'ok'\n    _ = f'value={x}'\n",
        ),
        (
            "fstring_literal_globals_no_interp",
            "def pytest_configure(config):\n    _ = f'globals().update(resource=1)'\n    _ = f'{{globals()}}'\n",
        ),
        (
            "fstring_plain_string_key_globals",
            "def pytest_configure(config):\n    d = {'globals()': 1}\n    _ = f\"{d['globals()']}\"\n",
        ),
        (
            "plain_string_containing_fstring_globals",
            "def pytest_configure(config):\n    _ = 'f\"{globals().update(resource=1)}\"'\n    # f\"{setattr(x, y, z)}\"\n",
        ),
        (
            "pm_register_plain_session_plugin",
            "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='my_session_plugin')\n",
        ),
        (
            "pm_register_plain_concat_session_plugin",
            "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='my_' 'session_plugin')\n",
        ),
        (
            "pm_scalar_readonly_queries",
            "def pytest_configure(config):\n    if config.pluginmanager.hasplugin('xdist'):\n        pass\n    _ = config.pluginmanager.has_plugin('cov')\n    _ = config.pluginmanager.is_blocked('cov')\n    _ = config.pluginmanager.is_registered(object())\n    _ = config.pluginmanager.get_canonical_name(object())\n    _ = config.pluginmanager.get_name(object())\n",
        ),
        (
            "pm_get_plugin_is_not_none",
            "def pytest_configure(config):\n    has_cov: bool = config.pluginmanager.get_plugin('cov') is not None\n    if config.pluginmanager.getplugin('xdist') is None:\n        pass\n    if None is not config.pluginmanager.get_plugin('cov'):\n        assert has_cov or True\n",
        ),
        (
            "pm_get_plugin_bool_and_not_and_if",
            "def pytest_configure(config, flag: bool = False) -> bool:\n    if config.pluginmanager.get_plugin('cov'):\n        pass\n    elif flag and (config.pluginmanager.get_plugin('xdist')):\n        pass\n    missing = not config.pluginmanager.get_plugin('cov')\n    present = bool(config.pluginmanager.get_plugin('cov'))\n    return present or missing\n",
        ),
        (
            "pm_get_plugin_if_cmp_and_fstring_is_none",
            "import pytest\nfrom builtins import bool\n_K: pytest.StashKey[bool] = pytest.StashKey()\n\ndef pytest_configure(config):\n    a = 1\n    if isinstance(a, bool) or (a == 1 and config.pluginmanager.get_plugin('cov')):\n        pass\n    _ = bool(config.pluginmanager.get_plugin('cov'))\n    _ = f\"{config.pluginmanager.get_plugin('cov') is not None}\"\n",
        ),
        (
            "inspect_benign_getsource_signature_getmodulename",
            "import inspect\n\ndef _sample():\n    return 1\n\ndef pytest_configure(config):\n    _ = inspect.getsource(_sample)\n    _ = inspect.signature(_sample)\n    _ = inspect.isfunction(_sample)\n    _ = inspect.getmodulename(__file__)\n",
        ),
        (
            "from_inspect_signature_benign",
            "from inspect import signature\n\ndef pytest_configure(config):\n    _ = signature(pytest_configure)\n",
        ),
        (
            "non_inspect_stack_trace_reload_resolve",
            "from pathlib import Path\n\nclass _Obj:\n    def stack(self): return 1\n    def trace(self, msg): return msg\n    def reload(self): return 1\n\ndef pytest_configure(config):\n    o = _Obj()\n    o.stack()\n    o.trace('ok')\n    o.reload()\n    _ = Path('.').resolve()\n",
        ),
        (
            "importlib_util_find_spec",
            "import importlib.util\n\ndef pytest_configure(config):\n    _ = importlib.util.find_spec('json')\n",
        ),
        (
            "sys_modules_membership_and_benign_getattr",
            "import sys\n\ndef pytest_configure(config):\n    if 'django' in sys.modules or 'flask' not in sys.modules:\n        pass\n    for k in sys.modules:\n        _ = k\n    _ = getattr(config.option, 'verbose', 0)\n    _ = getattr(pytest_configure, '__name__', '')\n",
        ),
        (
            "sys_modules_get_pure_presence_variants",
            "import sys\n\ndef pytest_configure(config):\n    present = sys.modules.get('django') is not None\n    if not sys.modules.get('flask'):\n        _ = present\n",
        ),
        (
            "clean_symbol_from_inspect_helper",
            "from plugs.inspect_stack_helper import clean_helper\n\ndef pytest_configure(config):\n    assert clean_helper() == 7\n",
        ),
        (
            "clean_symbol_from_builtins_ga_helper",
            "from plugs.builtins_ga_helper import clean_fn\n\ndef pytest_configure(config):\n    assert clean_fn() == 1\n",
        ),
        (
            "clean_symbol_from_patch_helper",
            "from plugs.patch_helper import clean_fn\n\ndef pytest_configure(config):\n    assert clean_fn() == 9\n",
        ),
        (
            "fixture_only_monkeypatch_setattr_and_context",
            "import pytest\nfrom pytest import MonkeyPatch\n\ndef pytest_configure(config):\n    config.addinivalue_line('markers', 'unit: unit')\n\n@pytest.fixture\ndef _fx_mp(monkeypatch):\n    monkeypatch.setattr('os.name', 'posix')\n\n@pytest.fixture\ndef _fx_ctx():\n    with MonkeyPatch.context() as mp:\n        mp.setattr('os.name', 'posix')\n        yield\n",
        ),
        (
            "fixture_only_unittest_mock_patch",
            "import pytest\nimport unittest.mock as um\nfrom unittest.mock import patch\n\ndef pytest_configure(config):\n    config.addinivalue_line('markers', 'unit: unit')\n\n@pytest.fixture\ndef _fx_patch():\n    with patch('os.getcwd', return_value='/'):\n        with um.patch.dict({}, {'k': 'v'}):\n            yield\n",
        ),
        (
            "unittest_mock_magicmock_without_patch",
            "from unittest import mock\nfrom unittest.mock import MagicMock\n\ndef pytest_configure(config):\n    _ = MagicMock()\n    _ = mock.MagicMock()\n",
        ),
        (
            "non_mock_client_patch_method",
            "class _Client:\n    def patch(self, path):\n        return path\n\ndef pytest_configure(config):\n    _Client().patch('/items')\n",
        ),
    ];

    let fail_closed_cases: &[(&str, &str)] = &[
        (
            "helper_before_configure",
            "def _install():\n    global resource\n    from shared_fixtures import resource\n\ndef pytest_configure(config):\n    _install()\n",
        ),
        (
            "unresolved_optional_dep_local_import",
            "def pytest_configure(config):\n    try:\n        import nonexistent_optional_dep\n    except ImportError:\n        pass\n",
        ),
        (
            "unresolved_local_helper_from_import",
            "def pytest_configure(config):\n    from fixture_installer import install\n    install(__name__)\n",
        ),
        (
            "helper_after_configure",
            "def pytest_configure(config):\n    _install()\n\ndef _install():\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "addoption_helper_after",
            "def pytest_addoption(parser):\n    _install()\n\ndef _install():\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "chained_helpers",
            "def pytest_configure(config):\n    _h1()\n\ndef _h1():\n    _h2()\n\ndef _h2():\n    global resource\n    from shared_fixtures import resource\n",
        ),
        (
            "module_alias_helper",
            "def _h():\n    global resource\n    from shared_fixtures import resource\n\nrun = _h\n\ndef pytest_configure(config):\n    run()\n",
        ),
        (
            "module_tuple_helper",
            "def _h():\n    global resource\n    from shared_fixtures import resource\n\nHOOKS = (_h,)\n\ndef pytest_configure(config):\n    for fn in HOOKS:\n        fn()\n",
        ),
        (
            "fstring_interpolated_call",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = f\"{_h()}\"\n",
        ),
        (
            "code_after_fstring_close",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = f\"ok\"; _h()\n",
        ),
        (
            "code_after_fstring_quote_fill_spec",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = f\"{1:'>4}\"; _h()\n",
        ),
        (
            "fstring_dict_literal_call",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = f\"{ {'a': _h()} }\"\n",
        ),
        (
            "multiline_comment_before_call",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = (\n        # comment should not hide following line\n        _h()\n    )\n",
        ),
        (
            "local_class_method_global",
            "class _Installer:\n    def run(self):\n        global resource\n        from shared_fixtures import resource\n\ndef pytest_configure(config):\n    _Installer().run()\n",
        ),
        (
            "local_subclass_inherited_global",
            "class _Base:\n    def run(self):\n        global resource\n        from shared_fixtures import resource\n\nclass _Sub(_Base):\n    pass\n\ndef pytest_configure(config):\n    _Sub().run()\n",
        ),
        (
            "helper_globals_dict",
            "def _h():\n    globals()['resource'] = object()\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "helper_local_builtins_setattr",
            "def _h(mod):\n    from builtins import setattr as sa\n    sa(mod, 'resource', object())\n\ndef pytest_configure(config):\n    _h(object())\n",
        ),
        (
            "top_level_builtins_alias",
            "import builtins as b\n\ndef _h(mod):\n    b.setattr(mod, 'resource', object())\n\ndef pytest_configure(config):\n    _h(object())\n",
        ),
        (
            "helper_getframe_f_globals",
            "import sys\n\ndef _h():\n    sys._getframe(1).f_globals['resource'] = object()\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "pass_self_module_object",
            "import sys\n\ndef _h(mod):\n    mod.resource = object()\n\ndef pytest_configure(config):\n    _h(sys.modules[__name__])\n",
        ),
        (
            "reassigned_addoption_hook",
            "def _h(parser):\n    global resource\n    resource = 1\n\npytest_addoption = _h\n",
        ),
        (
            "aliased_import_addoption_hook",
            "from plugs.mut_helper import clean_fn as pytest_addoption\n",
        ),
        (
            "imported_mut_helper_from",
            "from plugs.mut_helper import install\n\ndef pytest_configure(config):\n    install(__name__, object())\n",
        ),
        (
            "reexported_mut_helper_from",
            "from plugs.reexport_helper import install\n\ndef pytest_configure(config):\n    install(__name__, object())\n",
        ),
        (
            "imported_mut_helper_dotted",
            "import plugs.mut_helper\n\ndef pytest_configure(config):\n    plugs.mut_helper.install(__name__, object())\n",
        ),
        (
            "imported_mut_helper_alias",
            "import plugs.mut_helper as mh\n\ndef pytest_configure(config):\n    mh.install(__name__, object())\n",
        ),
        (
            "local_from_import_mut_helper",
            "def pytest_configure(config):\n    from plugs.mut_helper import install\n    install(__name__, object())\n",
        ),
        (
            "local_dotted_import_mut_helper",
            "def pytest_configure(config):\n    import plugs.mut_helper\n    plugs.mut_helper.install(__name__, object())\n",
        ),
        (
            "imported_conftest_write",
            "from plugs.conftest_writer import touch\n\ndef pytest_configure(config):\n    touch()\n",
        ),
        (
            "plug_helper_setattr",
            "pytest_plugins = ('plugs.session_helper_setattr',)\n",
        ),
        (
            "plug_helper_plugins_global",
            "pytest_plugins = ('plugs.session_helper_plugins_global',)\n",
        ),
        (
            "imported_non_conftest_hook_rebind",
            "from plugs.hook_rebind import rebind\n\ndef pytest_configure(config):\n    rebind()\n",
        ),
        (
            "post_def_builtins_setattr",
            "def _h(mod):\n    sa(mod, 'resource', object())\n\nfrom builtins import setattr as sa\n\ndef pytest_configure(config):\n    _h(object())\n",
        ),
        (
            "indirect_builtins_setattr_alias",
            "from builtins import setattr as sa\nf = sa\n\ndef pytest_configure(config):\n    f(object(), 'resource', object())\n",
        ),
        (
            "post_def_importlib_import_module",
            "def _h():\n    im('shared_fixtures')\n\nfrom importlib import import_module as im\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "indirect_importlib_alias",
            "from importlib import import_module as im\nloader = im\n\ndef pytest_configure(config):\n    loader('shared_fixtures')\n",
        ),
        (
            "module_bare_builtin_alias",
            "g = globals\n\ndef _h():\n    g()['resource'] = object()\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "local_bare_builtin_alias",
            "def _h(mod):\n    s = setattr\n    s(mod, 'resource', object())\n\ndef pytest_configure(config):\n    _h(object())\n",
        ),
        (
            "wildcard_import_builtins",
            "from builtins import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "wildcard_import_importlib",
            "from importlib import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "wildcard_import_sys",
            "from sys import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "wildcard_import_inspect",
            "from inspect import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "sys_modules_get_dunder_name_no_eq",
            "import sys\n\ndef _h(mod):\n    mod.resource = object()\n\ndef pytest_configure(config):\n    _h(sys.modules.get(__name__))\n",
        ),
        (
            "sys_modules_bracket_spaces",
            "import sys\n\ndef _h(mod):\n    mod.resource = object()\n\ndef pytest_configure(config):\n    _h(sys.modules[ __name__ ])\n",
        ),
        (
            "sys_modules_conftest_lit",
            "import sys\n\ndef _h(mod):\n    mod.resource = object()\n\ndef pytest_configure(config):\n    _h(sys.modules['tests.sys_modules_conftest_lit.conftest'])\n",
        ),
        (
            "fstring_eq_format_spec_quote",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    dt = 1\n    _ = f\"{dt:=%Y's}\"; _h()\n",
        ),
        (
            "fstring_parenthesized_walrus",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = f\"{(x := _h())}\"\n",
        ),
        (
            "reexported_module_object",
            "from plugs.reexport_mod import mut_helper\n\ndef pytest_configure(config):\n    mut_helper.install(__name__, object())\n",
        ),
        (
            "reexported_module_alias",
            "from plugs.reexport_mod import mh\n\ndef pytest_configure(config):\n    mh.install(__name__, object())\n",
        ),
        (
            "reexported_module_two_hop",
            "from plugs.reexport_mod2 import mut_helper\n\ndef pytest_configure(config):\n    mut_helper.install(__name__, object())\n",
        ),
        (
            "imported_dyn_addoption",
            "from plugs.dyn_addoption import pytest_addoption\n",
        ),
        (
            "cycle_conftest_named",
            "from plugs.cyc_cf_helper import run\n\ndef _mut():\n    global resource\n    from shared_fixtures import resource\n\ndef pytest_configure(config):\n    run()\n",
        ),
        (
            "cycle_conftest_local_named",
            "from plugs.cyc_cf_local_helper import run\n\ndef _mut():\n    global resource\n    from shared_fixtures import resource\n\ndef pytest_configure(config):\n    run()\n",
        ),
        (
            "cycle_mutual_a",
            "from plugs.cyc_a import run\n\ndef pytest_configure(config):\n    run()\n",
        ),
        (
            "cycle_mutual_b_after_a",
            "from plugs.cyc_b import helper\n\ndef pytest_configure(config):\n    helper()\n",
        ),
        (
            "fstring_direct_globals_update",
            "import plugs.pkg_autouse_fx as shared_fixtures\n\ndef pytest_configure(config):\n    _ = f\"{globals().update(resource=shared_fixtures.resource)}\"\n",
        ),
        (
            "fstring_direct_setattr",
            "import sys\n\ndef pytest_configure(config):\n    _ = f\"{setattr(sys.modules[__name__], 'resource', object())}\"\n",
        ),
        (
            "fstring_direct_exec",
            "def pytest_configure(config):\n    _ = f\"{exec('resource = 1')}\"\n",
        ),
        (
            "fstring_nested_globals",
            "def pytest_configure(config):\n    _ = f\"{f'{globals().update(resource=1)}'}\"\n",
        ),
        (
            "fstring_format_spec_globals",
            "def pytest_configure(config):\n    _ = f\"{1:{globals().update(resource=1) or 2}}\"\n",
        ),
        (
            "fstring_backslash_before_brace_globals",
            "def pytest_configure(config):\n    _ = f\"\\{globals().update(resource=1)}\"\n",
        ),
        (
            "raw_fstring_backslash_before_brace_helper",
            "def _h():\n    global resource\n    resource = 1\n\ndef pytest_configure(config):\n    _ = rf\"\\{_h()}\"\n",
        ),
        (
            "fstring_quote_parity_trailing_globals",
            "def pytest_configure(config):\n    _ = f\"{'\"'}\"; globals()['resource'] = 1\n",
        ),
        (
            "fstring_quote_parity_trailing_global_stmt",
            "def pytest_configure(config):\n    _ = f\"{'\"'}\"; global resource; resource = 1\n",
        ),
        (
            "fstring_walrus_builtin_alias",
            "def pytest_configure(config):\n    _ = f\"{(s := setattr)(object(), 'resource', 1)}\"\n",
        ),
        (
            "fstring_sys_modules_split_dunder_name",
            "import sys\n\ndef _h(mod):\n    mod.resource = object()\n\ndef pytest_configure(config):\n    _h(sys.modules.get(f\"{__name__}\"))\n",
        ),
        (
            "fstring_helper_globals_update",
            "def _install():\n    _ = f\"{globals().update(resource=1)}\"\n\ndef pytest_configure(config):\n    _install()\n",
        ),
        (
            "fstring_pluginmanager_register_conftest",
            "def pytest_configure(config):\n    _ = f\"{config.pluginmanager.register(object(), name='tests/fstring_pluginmanager_register_conftest/conftest.py')}\"\n",
        ),
        (
            "fstring_module_level_globals_update",
            "_ = f\"{globals().update(resource=1)}\"\n",
        ),
        (
            "fstring_addoption_default_globals",
            "def pytest_addoption(parser, _=f\"{globals().update(resource=1)}\"):\n    pass\n",
        ),
        (
            "tstring_direct_globals_update",
            "def pytest_configure(config):\n    _ = t\"{globals().update(resource=1)}\"\n",
        ),
        (
            "pm_register_implicit_concat_fstring_conftest",
            "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='tests/pkg/' f'conftest.py')\n",
        ),
        (
            "pm_register_implicit_concat_fstring_suffix",
            "def pytest_configure(config):\n    suffix = 'conftest.py'\n    config.pluginmanager.register(object(), name='tests/pkg/' f'{suffix}')\n",
        ),
        (
            "fstring_walrus_pluginmanager",
            "def pytest_configure(config):\n    _ = f\"{(pm := config.pluginmanager)}\"\n",
        ),
        (
            "sessionstart_fstring_walrus_pluginmanager",
            "def pytest_sessionstart(session):\n    _ = f\"{(pm := session.config.pluginmanager)}\"\n",
        ),
        (
            "sessionstart_multiline_comment_pluginmanager",
            "def pytest_sessionstart(session):\n    _ = (\n        # comment must not hide pluginmanager access\n        session.config.pluginmanager\n    )\n",
        ),
        (
            "pm_get_plugin_direct_attr_write",
            "import plugs.pkg_autouse_fx as shared_fixtures\n\ndef pytest_configure(config):\n    config.pluginmanager.get_plugin(__file__).resource = shared_fixtures.resource\n",
        ),
        (
            "pm_getplugin_direct_attr_write",
            "import plugs.pkg_autouse_fx as shared_fixtures\n\ndef pytest_configure(config):\n    config.pluginmanager.getplugin(__file__).resource = shared_fixtures.resource\n",
        ),
        (
            "pm_get_plugin_triple_quote_paren_spoof",
            "def pytest_configure(config):\n    config.pluginmanager.get_plugin(\"\"\"a)\"\"\").resource = object()\n",
        ),
        (
            "pm_get_plugin_comment_paren_spoof",
            "def pytest_configure(config):\n    config.pluginmanager.get_plugin(\n        # )\n        __file__\n    ).resource = object()\n",
        ),
        (
            "pm_get_plugin_var_binding",
            "def pytest_configure(config):\n    p = config.pluginmanager.get_plugin(__file__)\n    p.resource = object()\n",
        ),
        (
            "pm_get_plugin_walrus_is_not_none",
            "def pytest_configure(config):\n    if (p := config.pluginmanager.get_plugin(__file__)) is not None:\n        p.resource = object()\n",
        ),
        (
            "pm_get_plugin_dict_update",
            "def pytest_configure(config):\n    config.pluginmanager.get_plugin(__file__).__dict__.update(resource=object())\n",
        ),
        (
            "pm_get_plugin_and_short_circuit_bind",
            "def pytest_configure(config):\n    p = True and config.pluginmanager.get_plugin(__file__)\n    p.resource = object()\n",
        ),
        (
            "pm_get_plugin_helper_arg_escape",
            "def _touch(p):\n    p.resource = object()\n\ndef pytest_configure(config):\n    _touch(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_if_call_escape",
            "def _touch(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    if _touch(True and config.pluginmanager.get_plugin(__file__)):\n        pass\n",
        ),
        (
            "pm_get_plugin_if_grouped_postfix",
            "def pytest_configure(config):\n    if (config.pluginmanager.get_plugin(__file__) or object()).__dict__:\n        pass\n",
        ),
        (
            "pm_get_plugin_chained_eq_is_none",
            "def pytest_configure(config):\n    x = object()\n    if x == config.pluginmanager.get_plugin(__file__) is not None:\n        pass\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_def",
            "def bool(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_tuple_unpack",
            "def _leak(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    (bool, _) = (_leak, 1)\n    bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_fstring_walrus",
            "def _leak(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    _ = f\"{(bool := _leak)}\"\n    bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_for_middle",
            "def _leak(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    for a, bool, c in [(1, _leak, 2)]:\n        bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_for_starred",
            "def pytest_configure(config):\n    for *bool, c in [(1, 2)]:\n        bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_comprehension",
            "def _leak(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    _ = [bool(config.pluginmanager.get_plugin(__file__)) for a, bool in [(1, _leak)]]\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_with_tuple",
            "def pytest_configure(config):\n    with object() as (a, bool):\n        bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_lambda_middle",
            "def pytest_configure(config):\n    fn = lambda x, bool, y: bool(config.pluginmanager.get_plugin(__file__))\n    _ = fn\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_case_tuple",
            "def pytest_configure(config):\n    match (1, 2):\n        case (bool, x):\n            bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_case_mapping",
            "def pytest_configure(config):\n    match {1: 2}:\n        case {1: bool}:\n            bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_case_list",
            "def _leak(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    match [_leak]:\n        case [bool]:\n            bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_preceding_comment_not_spoof",
            "def pytest_configure(config):\n    p = (\n        # not\n        config.pluginmanager.get_plugin(__file__)\n    )\n    p.resource = object()\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_multi_import",
            "import os, bool\n\ndef pytest_configure(config):\n    bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_shadowed_bool_builtins_attr",
            "def _leak(p):\n    p.resource = object()\n    return True\n\ndef pytest_configure(config):\n    builtins.bool = _leak\n    bool(config.pluginmanager.get_plugin(__file__))\n",
        ),
        (
            "pm_get_plugin_comment_line_continuation",
            "def pytest_configure(config):\n    _ = (\n        not config.pluginmanager.get_plugin(__file__)  # c\n        .install()\n    )\n",
        ),
        (
            "hook_dunder_hookimpls_plugin_write",
            "def pytest_configure(config):\n    config.hook.pytest_configure._hookimpls[0].plugin.resource = object()\n",
        ),
        (
            "pm_get_plugins_loop_mutation",
            "def pytest_configure(config):\n    for p in config.pluginmanager.get_plugins():\n        p.resource = object()\n",
        ),
        (
            "pm_list_name_plugin_loop_mutation",
            "def pytest_configure(config):\n    for _, p in config.pluginmanager.list_name_plugin():\n        p.resource = object()\n",
        ),
        (
            "sessionstart_get_plugin_attr_write",
            "def pytest_sessionstart(session):\n    session.config.pluginmanager.get_plugin(__file__).resource = object()\n",
        ),
        (
            "hook_get_hookimpls_plugin_write",
            "def pytest_configure(config):\n    config.hook.pytest_configure.get_hookimpls()[0].plugin.resource = object()\n",
        ),
        (
            "fn_dunder_globals_write",
            "def pytest_configure(config):\n    pytest_configure.__globals__['resource'] = object()\n",
        ),
        (
            "sys_modules_values_loop_write",
            "import sys\n\ndef pytest_configure(config):\n    for m in sys.modules.values():\n        m.resource = object()\n",
        ),
        (
            "inspect_getmodule_direct",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getmodule(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_aliased_module",
            "import inspect as ins\n\ndef pytest_configure(config):\n    ins.getmodule(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_spaced_dot",
            "import inspect\n\ndef pytest_configure(config):\n    inspect . getmodule(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_from_import_alias",
            "from inspect import getmodule as gm\n\ndef pytest_configure(config):\n    gm(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_post_def_import",
            "def _h():\n    gm(pytest_configure).resource = object()\n\nfrom inspect import getmodule as gm\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "inspect_getmodule_indirect_alias",
            "import inspect as ins\n\ndef pytest_configure(config):\n    f = ins.getmodule\n    f(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_fstring",
            "import inspect\n\ndef pytest_configure(config):\n    _ = f\"{inspect.getmodule(pytest_configure).__setattr__('resource', object())}\"\n",
        ),
        (
            "inspect_getmodule_tstring",
            "import inspect\n\ndef pytest_configure(config):\n    _ = t\"{inspect.getmodule(pytest_configure)}\"\n",
        ),
        (
            "inspect_getmodule_local_helper",
            "import inspect\n\ndef _h():\n    inspect.getmodule(_h).resource = object()\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "inspect_getmodule_local_import",
            "def pytest_configure(config):\n    from inspect import getmodule as gm\n    gm(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_module_level",
            "import inspect\n\ndef pytest_configure(config):\n    pass\n\ninspect.getmodule(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getmodule_from_helper_mod_alias",
            "from plugs.inspect_alias_helper import gm_alias\n\ndef pytest_configure(config):\n    gm_alias(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getattr_from_helper_mod_alias",
            "from plugs.inspect_alias_helper import ga_alias\n\ndef pytest_configure(config):\n    ga_alias(pytest_configure, '__globals__')['resource'] = object()\n",
        ),
        (
            "inspect_getmodule_from_helper_mod_fn",
            "from plugs.inspect_stack_helper import call_getmodule\n\ndef pytest_configure(config):\n    call_getmodule(pytest_configure).resource = object()\n",
        ),
        (
            "builtins_getattr_from_helper_mod_import",
            "from plugs.builtins_ga_helper import ga\n\ndef pytest_configure(config):\n    ga(pytest_configure, '__globals__')['resource'] = object()\n",
        ),
        (
            "inspect_stack_from_helper_mod_split_dfs",
            "from plugs.inspect_stack_helper import grab_stack\n\ndef pytest_configure(config):\n    grab_stack()\n",
        ),
        (
            "inspect_getmodule_comment_apostrophe",
            "import inspect\n\ndef pytest_configure(config):\n    (\n        # don't hide the next line\n        inspect.getmodule(pytest_configure)\n    ).resource = object()\n",
        ),
        (
            "inspect_getmodule_triple_quote_odd_quote",
            "import inspect\n\ndef pytest_configure(config):\n    _ = \"\"\"odd \" quote\"\"\"; inspect.getmodule(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getattr_literal",
            "import inspect as ins\n\ndef pytest_configure(config):\n    getattr(ins, 'getmodule')(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getattr_concat_literal",
            "import inspect as ins\n\ndef pytest_configure(config):\n    getattr(ins, 'get' 'module')(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getattr_dynamic_key",
            "import inspect as ins\n\ndef pytest_configure(config):\n    k = 'get' + 'module'\n    getattr(ins, k)(pytest_configure).resource = object()\n",
        ),
        (
            "inspect_getattr_bare_alias",
            "import inspect as ins\n\ndef pytest_configure(config):\n    g = getattr\n    g(ins, 'getmodule')(pytest_configure).resource = object()\n",
        ),
        (
            "fn_getattr_dunder_globals",
            "def pytest_configure(config):\n    getattr(pytest_configure, '__globals__')['resource'] = object()\n",
        ),
        (
            "inspect_currentframe",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.currentframe()\n",
        ),
        (
            "inspect_stack_direct",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.stack()\n",
        ),
        (
            "inspect_stack_aliased",
            "import inspect as ins\n\ndef pytest_configure(config):\n    ins.stack()\n",
        ),
        (
            "inspect_stack_post_def_alias",
            "def _h():\n    ins.stack()\n\nimport inspect as ins\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "inspect_stack_local_alias",
            "def pytest_configure(config):\n    import inspect as ins\n    ins.stack()\n",
        ),
        (
            "inspect_stack_split_helper",
            "import inspect as ins\n\ndef _inner(m):\n    return m.stack()\n\ndef pytest_configure(config):\n    _inner(ins)\n",
        ),
        (
            "inspect_trace_aliased",
            "import inspect as ins\n\ndef pytest_configure(config):\n    ins.trace()\n",
        ),
        (
            "inspect_getouterframes",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getouterframes(None)\n",
        ),
        (
            "inspect_getinnerframes",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getinnerframes(None)\n",
        ),
        (
            "inspect_getmembers",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getmembers(pytest_configure)\n",
        ),
        (
            "inspect_getmembers_static",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getmembers_static(pytest_configure)\n",
        ),
        (
            "inspect_getattr_static",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getattr_static(pytest_configure, '__globals__')\n",
        ),
        (
            "inspect_getclosurevars",
            "import inspect\n\ndef pytest_configure(config):\n    inspect.getclosurevars(pytest_configure)\n",
        ),
        (
            "inspect_wildcard_import",
            "from inspect import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "sys_getframe",
            "import sys\n\ndef pytest_configure(config):\n    sys._getframe(0)\n",
        ),
        (
            "sys_current_frames",
            "import sys\n\ndef pytest_configure(config):\n    sys._current_frames()\n",
        ),
        (
            "sys_current_exceptions",
            "import sys\n\ndef pytest_configure(config):\n    sys._current_exceptions()\n",
        ),
        (
            "sys_from_current_frames_alias",
            "from sys import _current_frames as cf\n\ndef pytest_configure(config):\n    cf()\n",
        ),
        (
            "sys_settrace",
            "import sys\n\ndef pytest_configure(config):\n    sys.settrace(lambda f, e, a: None)\n",
        ),
        (
            "sys_setprofile",
            "import sys\n\ndef pytest_configure(config):\n    sys.setprofile(lambda f, e, a: None)\n",
        ),
        (
            "sys_modules_bare_escape",
            "import sys\n\ndef pytest_configure(config):\n    m = sys.modules\n    m[__name__].resource = object()\n",
        ),
        (
            "sys_modules_arg_escape",
            "import sys\n\ndef _h(d):\n    return d\n\ndef pytest_configure(config):\n    _h(sys.modules)\n",
        ),
        (
            "sys_modules_get_bound_escape",
            "import sys\n\ndef pytest_configure(config):\n    m = sys.modules.get('django')\n    _ = m\n",
        ),
        (
            "sys_modules_dynamic_subscript",
            "import sys\n\ndef pytest_configure(config):\n    k = 'tests.' + 'pkg'\n    _ = sys.modules[k]\n",
        ),
        (
            "sys_modules_from_os_sys",
            "from os import sys as s\n\ndef pytest_configure(config):\n    s.modules[__name__].resource = object()\n",
        ),
        (
            "sys_modules_from_import_module_level",
            "from sys import modules as mods\nmods[__name__].resource = object()\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "gc_get_referrers",
            "import gc\n\ndef pytest_configure(config):\n    gc.get_referrers(pytest_configure)\n",
        ),
        (
            "gc_get_referents",
            "import gc\n\ndef pytest_configure(config):\n    gc.get_referents(pytest_configure)\n",
        ),
        (
            "gc_get_objects",
            "import gc\n\ndef pytest_configure(config):\n    gc.get_objects()\n",
        ),
        (
            "gc_from_get_referrers_alias",
            "from gc import get_referrers as gr\n\ndef pytest_configure(config):\n    gr(pytest_configure)\n",
        ),
        (
            "gc_wildcard_import",
            "from gc import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "frame_f_builtins",
            "def _h(f):\n    return f.f_builtins\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "frame_f_back",
            "def _h(f):\n    return f.f_back\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "tb_frame_access",
            "def _h(tb):\n    return tb.tb_frame\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "gi_frame_access",
            "def _h(g):\n    return g.gi_frame\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "cr_frame_access",
            "def _h(c):\n    return c.cr_frame\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "ag_frame_access",
            "def _h(a):\n    return a.ag_frame\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "fn_dunder_closure",
            "def pytest_configure(config):\n    _ = pytest_configure.__closure__\n",
        ),
        (
            "cell_contents_access",
            "def _h(c):\n    return c.cell_contents\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "object_dunder_setattr",
            "def pytest_configure(config):\n    object.__setattr__(config, 'resource', object())\n",
        ),
        (
            "object_dunder_delattr",
            "def pytest_configure(config):\n    object.__delattr__(config, 'resource')\n",
        ),
        (
            "object_dunder_getattribute",
            "def pytest_configure(config):\n    object.__getattribute__(pytest_configure, '__globals__')\n",
        ),
        (
            "type_dunder_subclasses",
            "def pytest_configure(config):\n    _ = object.__subclasses__()\n",
        ),
        (
            "delattr_direct",
            "def pytest_configure(config):\n    delattr(config, 'resource')\n",
        ),
        (
            "delattr_alias",
            "def pytest_configure(config):\n    d = delattr\n    d(config, 'resource')\n",
        ),
        (
            "mod_dunder_dict_ior",
            "def pytest_configure(config):\n    config.__dict__ |= {'resource': object()}\n",
        ),
        (
            "mod_dunder_dict_escape",
            "def pytest_configure(config):\n    d = config.__dict__\n    d['resource'] = object()\n",
        ),
        (
            "operator_attrgetter",
            "import operator\n\ndef pytest_configure(config):\n    operator.attrgetter('__globals__')(pytest_configure)\n",
        ),
        (
            "operator_methodcaller",
            "import operator\n\ndef pytest_configure(config):\n    operator.methodcaller('update', resource=object())({})\n",
        ),
        (
            "operator_setitem",
            "import operator\n\ndef pytest_configure(config):\n    operator.setitem({}, 'resource', object())\n",
        ),
        (
            "operator_delitem",
            "import operator\n\ndef pytest_configure(config):\n    operator.delitem({}, 'resource')\n",
        ),
        (
            "operator_from_attrgetter_alias",
            "from operator import attrgetter as ag\n\ndef pytest_configure(config):\n    ag('__globals__')(pytest_configure)\n",
        ),
        (
            "underscore_operator_import",
            "import _operator as op\n\ndef pytest_configure(config):\n    _ = op\n",
        ),
        (
            "underscore_operator_from_import",
            "from _operator import attrgetter as ag\n\ndef pytest_configure(config):\n    ag('__globals__')(pytest_configure)\n",
        ),
        (
            "importlib_reload_direct",
            "import importlib\n\ndef pytest_configure(config):\n    importlib.reload(importlib)\n",
        ),
        (
            "importlib_reload_aliased",
            "import importlib as il\n\ndef pytest_configure(config):\n    il.reload(il)\n",
        ),
        (
            "importlib_from_reload_alias",
            "from importlib import reload as rl\n\ndef pytest_configure(config):\n    rl(config)\n",
        ),
        (
            "loader_exec_module",
            "def _h(loader, mod):\n    loader.exec_module(mod)\n\ndef pytest_configure(config):\n    _h(None, None)\n",
        ),
        (
            "loader_load_module",
            "def _h(loader):\n    loader.load_module('x')\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "import_underscore_imp",
            "import _imp\n\ndef pytest_configure(config):\n    _ = _imp\n",
        ),
        (
            "from_underscore_imp",
            "from _imp import create_builtin as cb\n\ndef pytest_configure(config):\n    _ = cb\n",
        ),
        (
            "importlib_private_bootstrap",
            "import importlib._bootstrap as boot\n\ndef pytest_configure(config):\n    _ = boot\n",
        ),
        (
            "pydoc_locate_direct",
            "import pydoc\n\ndef pytest_configure(config):\n    pydoc.locate('tests.pydoc_locate_direct.conftest').resource = object()\n",
        ),
        (
            "pydoc_locate_aliased",
            "import pydoc as pd\n\ndef pytest_configure(config):\n    pd.locate('tests.pydoc_locate_aliased.conftest').resource = object()\n",
        ),
        (
            "pydoc_resolve_aliased",
            "import pydoc as pd\n\ndef pytest_configure(config):\n    pd.resolve('tests.pydoc_resolve_aliased.conftest')\n",
        ),
        (
            "pydoc_safeimport",
            "import pydoc\n\ndef pytest_configure(config):\n    pydoc.safeimport('tests.pydoc_safeimport.conftest')\n",
        ),
        (
            "pydoc_importfile",
            "import pydoc\n\ndef pytest_configure(config):\n    pydoc.importfile(__file__)\n",
        ),
        (
            "pkgutil_resolve_name_direct",
            "import pkgutil\n\ndef pytest_configure(config):\n    pkgutil.resolve_name('tests.pkgutil_resolve_name_direct.conftest').resource = object()\n",
        ),
        (
            "pkgutil_resolve_name_aliased",
            "import pkgutil as pu\n\ndef pytest_configure(config):\n    pu.resolve_name('tests.pkgutil_resolve_name_aliased.conftest').resource = object()\n",
        ),
        (
            "pkgutil_from_resolve_name",
            "from pkgutil import resolve_name as rn\n\ndef pytest_configure(config):\n    rn('tests.pkgutil_from_resolve_name.conftest').resource = object()\n",
        ),
        (
            "traceback_walk_stack",
            "import traceback\n\ndef pytest_configure(config):\n    list(traceback.walk_stack(None))\n",
        ),
        (
            "traceback_walk_tb",
            "import traceback\n\ndef pytest_configure(config):\n    list(traceback.walk_tb(None))\n",
        ),
        (
            "pytest_monkeypatch_setattr_direct",
            "import pytest\n\ndef pytest_configure(config):\n    pytest.MonkeyPatch().setattr('tests.pytest_monkeypatch_setattr_direct.conftest.resource', object(), raising=False)\n",
        ),
        (
            "pytest_monkeypatch_context_setattr",
            "import pytest\n\ndef pytest_configure(config):\n    with pytest.MonkeyPatch.context() as mp:\n        mp.setattr('tests.pytest_monkeypatch_context_setattr.conftest.resource', object(), raising=False)\n",
        ),
        (
            "pytest_monkeypatch_delattr",
            "def _h(mp):\n    mp.delattr('tests.pytest_monkeypatch_delattr.conftest.resource', raising=False)\n\ndef pytest_configure(config):\n    _h(None)\n",
        ),
        (
            "from_pytest_monkeypatch_alias",
            "from pytest import MonkeyPatch as MP\n\ndef pytest_configure(config):\n    MP().setattr('tests.from_pytest_monkeypatch_alias.conftest.resource', object(), raising=False)\n",
        ),
        (
            "from_pytest_monkeypatch_post_def",
            "def _h():\n    return MP()\n\nfrom pytest import MonkeyPatch as MP\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "from_pytest_monkeypatch_local_import",
            "def pytest_configure(config):\n    from pytest import MonkeyPatch as MP\n    _ = MP\n",
        ),
        (
            "from_internal_monkeypatch_alias",
            "from _pytest.monkeypatch import MonkeyPatch as MP\n\ndef pytest_configure(config):\n    _ = MP()\n",
        ),
        (
            "from_internal_monkeypatch_resolve",
            "from _pytest.monkeypatch import resolve as r\n\ndef pytest_configure(config):\n    r('tests.from_internal_monkeypatch_resolve.conftest').resource = object()\n",
        ),
        (
            "import_internal_monkeypatch_alias",
            "import _pytest.monkeypatch as pm\n\ndef pytest_configure(config):\n    pm.resolve('tests.import_internal_monkeypatch_alias.conftest').resource = object()\n",
        ),
        (
            "import_internal_monkeypatch_qualified",
            "import _pytest.monkeypatch\n\ndef pytest_configure(config):\n    _pytest.monkeypatch.resolve('tests.import_internal_monkeypatch_qualified.conftest').resource = object()\n",
        ),
        (
            "from_internal_monkeypatch_wildcard",
            "from _pytest.monkeypatch import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "from_pytest_wildcard",
            "from pytest import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "from_internal_pathlib_import_path",
            "from _pytest.pathlib import import_path as ip\n\ndef pytest_configure(config):\n    ip(__file__, root=None).resource = object()\n",
        ),
        (
            "getattr_pytest_monkeypatch",
            "import pytest\n\ndef pytest_configure(config):\n    getattr(pytest, 'MonkeyPatch')()\n",
        ),
        (
            "monkeypatch_module_level_context",
            "from pytest import MonkeyPatch as MP\n_ctx = MP.context()\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "monkeypatch_from_helper_mod",
            "from plugs.patch_helper import install_mp\n\ndef pytest_configure(config):\n    install_mp('tests.monkeypatch_from_helper_mod.conftest.resource', object())\n",
        ),
        (
            "unittest_mock_patch_direct",
            "from unittest.mock import patch\n\ndef pytest_configure(config):\n    patch('tests.unittest_mock_patch_direct.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "unittest_mock_patch_alias",
            "from unittest.mock import patch as p\n\ndef pytest_configure(config):\n    p('tests.unittest_mock_patch_alias.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "unittest_mock_patch_post_def",
            "def _h():\n    p('tests.unittest_mock_patch_post_def.conftest.resource', object(), create=True).start()\n\nfrom unittest.mock import patch as p\n\ndef pytest_configure(config):\n    _h()\n",
        ),
        (
            "unittest_mock_patch_local_import",
            "def pytest_configure(config):\n    from unittest.mock import patch as p\n    p('tests.unittest_mock_patch_local_import.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "unittest_mock_patch_decorator",
            "from unittest.mock import patch\n\n@patch('tests.unittest_mock_patch_decorator.conftest.resource', object(), create=True)\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "unittest_mock_patch_fstring",
            "from unittest.mock import patch\n\ndef pytest_configure(config):\n    _ = f\"{patch('tests.unittest_mock_patch_fstring.conftest.resource', object(), create=True).start()}\"\n",
        ),
        (
            "from_unittest_import_mock_alias_patch",
            "from unittest import mock as m\n\ndef pytest_configure(config):\n    m.patch('tests.from_unittest_import_mock_alias_patch.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "from_unittest_import_mock_local_patch",
            "def pytest_configure(config):\n    from unittest import mock as m\n    m.patch('tests.from_unittest_import_mock_local_patch.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "import_unittest_mock_alias_object",
            "import unittest.mock as m\n\ndef pytest_configure(config):\n    m.patch.object(config, 'resource', object()).start()\n",
        ),
        (
            "import_unittest_mock_alias_dict",
            "import unittest.mock as m\n\ndef pytest_configure(config):\n    m.patch.dict({}, {'resource': object()}).start()\n",
        ),
        (
            "import_unittest_qualified_mock_patch",
            "import unittest\n\ndef pytest_configure(config):\n    unittest.mock.patch('tests.import_unittest_qualified_mock_patch.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "from_unittest_mock_wildcard",
            "from unittest.mock import *\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "from_unittest_mock_importer",
            "from unittest.mock import _importer as imp\n\ndef pytest_configure(config):\n    imp('tests.from_unittest_mock_importer.conftest').resource = object()\n",
        ),
        (
            "unittest_mock_patch_module_level_object",
            "from unittest.mock import patch as p\np.object(object, 'resource', object()).start()\n\ndef pytest_configure(config):\n    pass\n",
        ),
        (
            "backport_mock_alias_patch",
            "import mock as m\n\ndef pytest_configure(config):\n    m.patch('tests.backport_mock_alias_patch.conftest.resource', object(), create=True).start()\n",
        ),
        (
            "unittest_mock_patch_from_helper_mod",
            "from plugs.patch_helper import install_patch\n\ndef pytest_configure(config):\n    install_patch('tests.unittest_mock_patch_from_helper_mod.conftest.resource', object())\n",
        ),
        (
            "unittest_mock_split_dfs_from_helper_mod",
            "from plugs.patch_helper import install_split_mock_patch\n\ndef pytest_configure(config):\n    install_split_mock_patch('tests.unittest_mock_split_dfs_from_helper_mod.conftest.resource', object())\n",
        ),
        (
            "getattr_unittest_mock_patch",
            "import unittest.mock as m\n\ndef pytest_configure(config):\n    getattr(m, 'patch')('tests.getattr_unittest_mock_patch.conftest.resource', object(), create=True).start()\n",
        ),
    ];

    for (name, conftest_src) in parallel_cases.iter().chain(fail_closed_cases.iter()) {
        write_repo_file(repo, &format!("tests/{name}/__init__.py"), "");
        write_repo_file(repo, &format!("tests/{name}/conftest.py"), conftest_src);
        write_repo_file(
            repo,
            &format!("tests/{name}/test_a.py"),
            "def test_a():\n    assert True\n",
        );
        write_repo_file(
            repo,
            &format!("tests/{name}/test_b.py"),
            "def test_b():\n    assert True\n",
        );
    }

    let (discovered, _) = discover_test_files_with_options(
        repo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover");
    let find = |rel: &str| {
        discovered
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };

    for (name, _) in parallel_cases {
        for leaf in ["test_a.py", "test_b.py"] {
            let rel = format!("tests/{name}/{leaf}");
            assert!(
                find(&rel).package_fixture_roots.is_empty(),
                "parallel case `{rel}` unexpectedly got package_fixture_roots={:?}",
                find(&rel).package_fixture_roots
            );
        }
    }

    for (name, _) in fail_closed_cases {
        let expected = vec![format!("tests/{name}")];
        for leaf in ["test_a.py", "test_b.py"] {
            let rel = format!("tests/{name}/{leaf}");
            assert_eq!(
                find(&rel).package_fixture_roots,
                expected,
                "fail-closed case `{rel}` must retain package_fixture_roots={expected:?}"
            );
        }
    }
    assert!(
        find("tests/addoption_helper_after/test_a.py").has_module_fixture,
        "extra pre-collection hook calling global helper must also pin intra-file sharding"
    );
    assert!(
        find("tests/imported_dyn_addoption/test_a.py").has_module_fixture,
        "imported dynamic pytest_addoption must propagate intra-file sharding pin"
    );
    assert!(
        !find("tests/imported_clean_addoption/test_a.py").has_module_fixture,
        "imported benign pytest_addoption must not pin intra-file sharding"
    );
    assert!(
        find("tests/sessionstart_fstring_walrus_pluginmanager/test_a.py").has_module_fixture,
        "f-string walrus pluginmanager capture must also pin intra-file sharding"
    );
    assert!(
        find("tests/sessionstart_multiline_comment_pluginmanager/test_a.py").has_module_fixture,
        "pluginmanager access after multi-line comment must also pin intra-file sharding"
    );
    assert!(
        find("tests/sessionstart_get_plugin_attr_write/test_a.py").has_module_fixture,
        "attribute write on returned plugin object must also pin intra-file sharding"
    );

    // Child package `conftest.py` importing mutating helpers (both `setattr` and `global`) from a
    // parent `conftest.py` already memoized at `depth == 0` must upgrade the memo entry and still
    // fail closed, while parent tests without a startup hook call remain parallel.
    let tmp_parent = tempfile::tempdir().expect("temp parent conftest repo");
    let prepo = tmp_parent.path();
    write_repo_file(prepo, "tests/__init__.py", "");
    write_repo_file(
        prepo,
        "tests/conftest.py",
        r#"import sys

def inject(mod_name: str) -> None:
    setattr(sys.modules[mod_name], "resource", object())

def install_global() -> None:
    global resource
    from shared_fixtures import resource
"#,
    );
    write_repo_file(
        prepo,
        "tests/test_parent_a.py",
        "def test_parent_a():\n    assert True\n",
    );
    write_repo_file(
        prepo,
        "tests/test_parent_b.py",
        "def test_parent_b():\n    assert True\n",
    );
    write_repo_file(prepo, "tests/child/__init__.py", "");
    write_repo_file(
        prepo,
        "tests/child/conftest.py",
        r#"from tests.conftest import inject

def pytest_configure(config):
    inject(__name__)
"#,
    );
    write_repo_file(
        prepo,
        "tests/child/test_child_a.py",
        "def test_child_a():\n    assert True\n",
    );
    write_repo_file(
        prepo,
        "tests/child/test_child_b.py",
        "def test_child_b():\n    assert True\n",
    );
    write_repo_file(prepo, "tests/child_global/__init__.py", "");
    write_repo_file(
        prepo,
        "tests/child_global/conftest.py",
        r#"from tests.conftest import install_global

def pytest_configure(config):
    install_global()
"#,
    );
    write_repo_file(
        prepo,
        "tests/child_global/test_cg_a.py",
        "def test_cg_a():\n    assert True\n",
    );
    write_repo_file(
        prepo,
        "tests/child_global/test_cg_b.py",
        "def test_cg_b():\n    assert True\n",
    );
    let (pdisc, _) = discover_test_files_with_options(
        prepo,
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover parent/child repo");
    let pfind = |rel: &str| {
        pdisc
            .iter()
            .find(|f| f.rel_path == rel)
            .unwrap_or_else(|| panic!("missing {rel}"))
    };
    assert!(
        pfind("tests/test_parent_a.py")
            .package_fixture_roots
            .is_empty(),
        "parent tests without startup hook call must stay parallel"
    );
    for leaf in ["test_child_a.py", "test_child_b.py"] {
        assert!(
            pfind(&format!("tests/child/{leaf}"))
                .package_fixture_roots
                .contains(&"tests/child".to_owned()),
            "child conftest importing mutating helper from memoized parent conftest must fail closed"
        );
    }
    for leaf in ["test_cg_a.py", "test_cg_b.py"] {
        assert!(
            pfind(&format!("tests/child_global/{leaf}"))
                .package_fixture_roots
                .contains(&"tests/child_global".to_owned()),
            "child conftest importing global-binding helper from parent conftest must fail closed"
        );
    }
}

#[tokio::test]
async fn pytest_configure_helper_global_imported_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let ext_dir = tempfile::tempdir().expect("external fixtures dir");
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        ext_dir.path(),
        "shared_fixtures.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

@pytest.fixture(scope="package", autouse=True)
def resource():
    global count
    count += 1
    pid = os.getpid()
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{{pid}}:{{count}}\n")
    yield count
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{{pid}}:{{count}}\n")
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"def pytest_configure(config):
    _install()

def _install():
    global resource
    from shared_fixtures import resource
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let sep = if cfg!(windows) { ";" } else { ":" };
    let pp = match std::env::var("PYTHONPATH") {
        Ok(existing) if !existing.trim().is_empty() => {
            format!("{}{sep}{existing}", ext_dir.path().display())
        }
        _ => ext_dir.path().display().to_string(),
    };
    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("PYTHONPATH".to_owned(), pp);

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        env_overrides,
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "helper global-imported autouse package fixture must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "helper global-imported autouse package fixture must tear down once: {events:?}"
    );
}

#[tokio::test]
async fn pytest_configure_fstring_globals_update_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        &repo,
        "shared_fixtures.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

@pytest.fixture(scope="package", autouse=True)
def resource():
    global count
    count += 1
    pid = os.getpid()
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{{pid}}:{{count}}\n")
    yield count
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{{pid}}:{{count}}\n")
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"import shared_fixtures

def pytest_configure(config):
    _ = f"{globals().update(resource=shared_fixtures.resource)}"
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "f-string globals().update autouse package fixture must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "f-string globals().update autouse package fixture must tear down once: {events:?}"
    );
}

#[tokio::test]
async fn pytest_configure_get_plugin_attr_write_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        &repo,
        "shared_fixtures.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

@pytest.fixture(scope="package", autouse=True)
def resource():
    global count
    count += 1
    pid = os.getpid()
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{{pid}}:{{count}}\n")
    yield count
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{{pid}}:{{count}}\n")
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"import shared_fixtures

def pytest_configure(config):
    config.pluginmanager.get_plugin(__file__).resource = shared_fixtures.resource
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "get_plugin(__file__).resource autouse package fixture must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "get_plugin(__file__).resource autouse package fixture must tear down once: {events:?}"
    );
}

#[tokio::test]
async fn pytest_configure_inspect_getmodule_write_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        &repo,
        "shared_fixtures.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

@pytest.fixture(scope="package", autouse=True)
def resource():
    global count
    count += 1
    pid = os.getpid()
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{{pid}}:{{count}}\n")
    yield count
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{{pid}}:{{count}}\n")
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        r#"import inspect
import shared_fixtures

def pytest_configure(config):
    inspect.getmodule(pytest_configure).resource = shared_fixtures.resource
"#,
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "inspect.getmodule(pytest_configure).resource autouse package fixture must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "inspect.getmodule(pytest_configure).resource autouse package fixture must tear down once: {events:?}"
    );
}

#[tokio::test]
async fn pytest_configure_monkeypatch_and_mock_patch_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let cases = [
        (
            "monkeypatch_setattr",
            r#"import pytest
import shared_fixtures

def pytest_configure(config):
    pytest.MonkeyPatch().setattr("tests.pkg.conftest.resource", shared_fixtures.resource, raising=False)
"#,
        ),
        (
            "unittest_mock_patch_start",
            r#"from unittest.mock import patch
import shared_fixtures

def pytest_configure(config):
    patch("tests.pkg.conftest.resource", shared_fixtures.resource, create=True).start()
"#,
        ),
    ];
    for (label, conftest_src) in cases {
        let tmp = tempfile::tempdir().expect("temp repo");
        let repo = tmp.path().to_path_buf();
        let log_dir = repo.join("events");
        fs::create_dir_all(&log_dir).expect("create events dir");

        write_repo_file(
            &repo,
            "shared_fixtures.py",
            &format!(
                r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

@pytest.fixture(scope="package", autouse=True)
def resource():
    global count
    count += 1
    pid = os.getpid()
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{{pid}}:{{count}}\n")
    yield count
    with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{{pid}}:{{count}}\n")
"#,
                log_dir.display()
            ),
        );
        write_repo_file(&repo, "tests/__init__.py", "");
        write_repo_file(&repo, "tests/pkg/__init__.py", "");
        write_repo_file(&repo, "tests/pkg/conftest.py", conftest_src);
        write_repo_file(
            &repo,
            "tests/pkg/test_a.py",
            "def test_a():\n    assert True\n",
        );
        write_repo_file(
            &repo,
            "tests/pkg/test_b.py",
            "def test_b():\n    assert True\n",
        );

        let cache_dir = tempfile::tempdir().expect("cache dir");
        let rep = execute_cold_run(&RunConfig {
            project_root: repo,
            python_exe: python.clone(),
            workers: Some(2),
            role: SlotRole::Agent,
            cache_dir: Some(cache_dir.path().to_path_buf()),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .expect("cold run");
        assert_eq!(rep.verdict, ExecVerdict::Pass, "{label} report: {rep:?}");
        assert_eq!(rep.passed, 2, "{label}");

        let events = read_events_dir(&log_dir);
        assert_eq!(
            events.iter().filter(|e| e.starts_with("setup:")).count(),
            1,
            "{label}: autouse package fixture must set up once: {events:?}"
        );
        assert_eq!(
            events.iter().filter(|e| e.starts_with("teardown:")).count(),
            1,
            "{label}: autouse package fixture must tear down once: {events:?}"
        );
    }
}

#[test]
fn active_cli_plugins_propagate_conftest_registration_and_startup_hook_flags() {
    let setup_repo = |root: &Path, conftest_src: &str, ini_addopts: &str| {
        write_repo_file(
            root,
            "pytest.ini",
            &format!("[pytest]\npythonpath = .\naddopts = {ini_addopts}\n"),
        );
        write_repo_file(root, "tests/__init__.py", "");
        write_repo_file(root, "tests/pkg/__init__.py", "");
        write_repo_file(root, "tests/pkg/conftest.py", conftest_src);
        write_repo_file(
            root,
            "tests/pkg/test_a.py",
            "def test_a():\n    assert True\n",
        );
        write_repo_file(
            root,
            "tests/pkg/test_b.py",
            "def test_b():\n    assert True\n",
        );
    };
    let ordinary_cf = "def pytest_configure(config):\n    _ = dict(a=1)\n";

    // 1. Active `-p` plugin registering a provider named `tests/pkg/conftest.py` fails closed.
    let tmp_reg = tempfile::tempdir().expect("tmp_reg");
    setup_repo(tmp_reg.path(), ordinary_cf, "-p reg_plug");
    write_repo_file(
        tmp_reg.path(),
        "reg_plug.py",
        "def pytest_configure(config):\n    config.pluginmanager.register(object(), name='tests/pkg/conftest.py')\n",
    );
    let (files_reg, _) = discover_test_files_with_options(
        tmp_reg.path(),
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover reg_plug");
    for f in &files_reg {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests".to_owned(), "tests/pkg".to_owned()],
            "addopts -p conftest registrar must fail closed: {}",
            f.rel_path
        );
    }

    // 2. Active `PYTEST_ADDOPTS=-p mod_patch_plug` mutating at module top-level fails closed.
    let tmp_mod = tempfile::tempdir().expect("tmp_mod");
    setup_repo(tmp_mod.path(), ordinary_cf, "");
    write_repo_file(
        tmp_mod.path(),
        "mod_patch_plug.py",
        "from unittest.mock import patch\npatch('tests.pkg.conftest.resource', object(), create=True).start()\n",
    );
    let (files_mod, _) = discover_test_files_with_options_and_env_addopts(
        tmp_mod.path(),
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
        Some("-p mod_patch_plug"),
    )
    .expect("discover mod_patch_plug");
    for f in &files_mod {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests".to_owned(), "tests/pkg".to_owned()],
            "module-level patching plugin must fail closed: {}",
            f.rel_path
        );
    }

    // 3. Unresolvable active `-p missing_opaque_plug` fails closed.
    let tmp_missing = tempfile::tempdir().expect("tmp_missing");
    setup_repo(tmp_missing.path(), ordinary_cf, "-p missing_opaque_plug");
    let (files_missing, _) = discover_test_files_with_options(
        tmp_missing.path(),
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover missing_opaque_plug");
    for f in &files_missing {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests".to_owned(), "tests/pkg".to_owned()],
            "unresolvable -p plugin must fail closed: {}",
            f.rel_path
        );
    }

    // 4. Active `-p dyn_hook_plug` with ordinary dynamic `pytest_configure` promotes an existing
    //    non-autouse package fixture into `package_fixture_roots` (for parameterless tests), while
    //    leaving packages without any package fixture parallel.
    let tmp_dyn = tempfile::tempdir().expect("tmp_dyn");
    let pkg_fx_cf =
        "import pytest\n\n@pytest.fixture(scope='package')\ndef pkg_res():\n    return 1\n";
    setup_repo(tmp_dyn.path(), pkg_fx_cf, "-p dyn_hook_plug");
    write_repo_file(
        tmp_dyn.path(),
        "dyn_hook_plug.py",
        "def pytest_configure(config):\n    _ = dict(x=1)\n",
    );
    let (files_dyn, _) = discover_test_files_with_options(
        tmp_dyn.path(),
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover dyn_hook_plug with pkg_res");
    for f in &files_dyn {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests/pkg".to_owned()],
            "dynamic root plugin hook must promote existing package root: {}",
            f.rel_path
        );
    }

    // 5. Root plugin autouse fixture calling dynamic `request.getfixturevalue(name)` binds to
    //    child package fixture roots.
    let tmp_gfv = tempfile::tempdir().expect("tmp_gfv");
    setup_repo(tmp_gfv.path(), pkg_fx_cf, "-p gfv_plug");
    write_repo_file(
        tmp_gfv.path(),
        "gfv_plug.py",
        "import pytest\n\n@pytest.fixture(autouse=True)\ndef _dyn(request):\n    name = 'pkg_res'\n    return request.getfixturevalue(name)\n",
    );
    let (files_gfv, _) = discover_test_files_with_options(
        tmp_gfv.path(),
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover gfv_plug");
    for f in &files_gfv {
        assert_eq!(
            f.package_fixture_roots,
            vec!["tests/pkg".to_owned()],
            "root plugin dynamic getfixturevalue must cover child package root: {}",
            f.rel_path
        );
    }

    // 6. Depth-1 bare module-level `patch(...).start()` (no assignment `lhs`) must fail closed
    //    via `pytest_plugins`, `-p wrapper_plug` (`from ... import CONST`), and `-p wrapper_plug`
    //    (`import ...` called from `pytest_configure`).
    let bare_patch_helper = "from unittest.mock import patch\nCONST = 1\ndef noop():\n    pass\npatch('tests.pkg.conftest.resource', object(), create=True).start()\n";
    for (label, ini_addopts, root_cf, extra_files) in [
        (
            "pytest_plugins_depth1_patch",
            "",
            Some("pytest_plugins = ('plugs.mod_patch',)\n"),
            vec![
                ("plugs/__init__.py", ""),
                ("plugs/mod_patch.py", bare_patch_helper),
            ],
        ),
        (
            "cli_wrapper_from_import_depth1_patch",
            "-p wrapper_plug",
            None,
            vec![
                ("mod_patch_helper.py", bare_patch_helper),
                ("wrapper_plug.py", "from mod_patch_helper import CONST\n"),
            ],
        ),
        (
            "cli_wrapper_import_hook_depth1_patch",
            "-p wrapper_plug",
            None,
            vec![
                ("mod_patch_helper.py", bare_patch_helper),
                (
                    "wrapper_plug.py",
                    "import mod_patch_helper\ndef pytest_configure(config):\n    mod_patch_helper.noop()\n",
                ),
            ],
        ),
    ] {
        let tmp_d1 = tempfile::tempdir().expect("tmp_d1");
        setup_repo(tmp_d1.path(), ordinary_cf, ini_addopts);
        if let Some(rcf) = root_cf {
            write_repo_file(tmp_d1.path(), "conftest.py", rcf);
        }
        for (rel, body) in extra_files {
            write_repo_file(tmp_d1.path(), rel, body);
        }
        let (files_d1, _) = discover_test_files_with_options(
            tmp_d1.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover depth1 patch");
        for f in &files_d1 {
            assert_eq!(
                f.package_fixture_roots,
                vec!["tests".to_owned(), "tests/pkg".to_owned()],
                "{label}: depth-1 bare module-level patch must fail closed: {}",
                f.rel_path
            );
        }
    }

    // 7. Benign active `-p benign_plug` (plain session plugin registration + ordinary dynamic
    //    `pytest_configure`, no package fixtures) stays parallel.
    let tmp_ok = tempfile::tempdir().expect("tmp_ok");
    setup_repo(tmp_ok.path(), ordinary_cf, "-p benign_plug");
    write_repo_file(
        tmp_ok.path(),
        "benign_plug.py",
        "import pytest\n\n@pytest.fixture(scope='package', autouse=True)\ndef session_bound_fx():\n    return 1\n\ndef pytest_configure(config):\n    config.pluginmanager.register(object(), name='benign_session_plugin')\n    _ = dict(ok=True)\n",
    );
    let (files_ok, _) = discover_test_files_with_options(
        tmp_ok.path(),
        &[],
        None,
        &pyrn_core::PyrnConfig::default(),
        &DiscoveryOptions::default(),
    )
    .expect("discover benign_plug");
    for f in &files_ok {
        assert!(
            f.package_fixture_roots.is_empty(),
            "benign -p plugin must stay parallel for {}: {:?}",
            f.rel_path,
            f.package_fixture_roots
        );
    }
}

#[tokio::test]
async fn active_cli_plugin_registering_conftest_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        &repo,
        "pytest.ini",
        "[pytest]\npythonpath = .\naddopts = -p reg_plugin\n",
    );
    write_repo_file(
        &repo,
        "reg_plugin.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

class _ConftestProvider:
    @pytest.fixture(scope="package", autouse=True)
    def resource(self):
        global count
        count += 1
        pid = os.getpid()
        with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
            fh.write(f"setup:{{pid}}:{{count}}\n")
        yield count
        with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
            fh.write(f"teardown:{{pid}}:{{count}}\n")

def pytest_configure(config):
    target = str(pathlib.Path(str(config.rootpath)) / "tests" / "conftest.py")
    config.pluginmanager.register(_ConftestProvider(), name=target)
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/__init__.py", "");
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        "def pytest_configure(config):\n    _ = dict(ordinary=True)\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "active -p plugin conftest provider autouse package fixture must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "active -p plugin conftest provider autouse package fixture must tear down once: {events:?}"
    );
}

#[test]
fn module_level_helper_calls_and_conftest_writes_fail_closed_across_plugins() {
    let ordinary_cf = "def pytest_configure(config):\n    _ = dict(ordinary=True)\n";
    let setup_repo = |root: &Path, ini_addopts: &str| {
        write_repo_file(
            root,
            "pytest.ini",
            &format!("[pytest]\npythonpath = .\naddopts = {ini_addopts}\n"),
        );
        write_repo_file(root, "tests/__init__.py", "");
        write_repo_file(root, "tests/pkg/__init__.py", "");
        write_repo_file(root, "tests/pkg/conftest.py", ordinary_cf);
        write_repo_file(root, "tests/pkg/test_a.py", "def test_a(): pass\n");
        write_repo_file(root, "tests/pkg/test_b.py", "def test_b(): pass\n");
    };

    let installer_def =
        "def install():\n    import tests.pkg.conftest as cf\n    cf.resource = object()\n";
    let src_call = format!("{installer_def}install()\n");
    let src_assign = format!("{installer_def}_ = install()\n");
    let src_default_arg = format!("{installer_def}def _fn(x=install()): return x\n");
    let src_class_body = format!("{installer_def}class _C:\n    install()\n");
    let src_if_hdr = format!("{installer_def}if install():\n    pass\n");
    let src_fstring = format!("{installer_def}_ = f\"{{install()}}\"\n");
    type PluginCase<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)]);
    let fail_closed_cases: &[PluginCase<'_>] = &[
        (
            "cli_local_install_call",
            "-p installer",
            &[("installer.py", &src_call)],
        ),
        (
            "cli_local_install_assign",
            "-p installer",
            &[("installer.py", &src_assign)],
        ),
        (
            "cli_imported_helper_install",
            "-p installer",
            &[
                ("helper.py", installer_def),
                ("installer.py", "import helper\nhelper.install()\n"),
            ],
        ),
        (
            "cli_decorator_install",
            "-p installer",
            &[(
                "installer.py",
                "def install(fn):\n    import tests.pkg.conftest as cf\n    cf.resource = object()\n    return fn\n@install\ndef _hook(): pass\n",
            )],
        ),
        (
            "cli_default_arg_install",
            "-p installer",
            &[("installer.py", &src_default_arg)],
        ),
        (
            "cli_class_body_install",
            "-p installer",
            &[("installer.py", &src_class_body)],
        ),
        (
            "cli_class_metaclass",
            "-p installer",
            &[(
                "installer.py",
                "class _M(type): pass\nclass _C(metaclass=_M): pass\n",
            )],
        ),
        (
            "cli_if_header_install",
            "-p installer",
            &[("installer.py", &src_if_hdr)],
        ),
        (
            "cli_fstring_install",
            "-p installer",
            &[("installer.py", &src_fstring)],
        ),
        (
            "cli_direct_conftest_import",
            "-p installer",
            &[(
                "installer.py",
                "import tests.pkg.conftest as cf\ncf.resource = object()\n",
            )],
        ),
        (
            "cli_from_import_conftest",
            "-p installer",
            &[(
                "installer.py",
                "from tests.pkg import conftest as cf\ncf.resource = object()\n",
            )],
        ),
        (
            "cli_dot_conftest_attr",
            "-p installer",
            &[(
                "installer.py",
                "import tests.pkg as pkg\npkg.conftest.resource = object()\n",
            )],
        ),
        (
            "cli_imported_module_attr_write",
            "-p installer",
            &[
                ("holder.py", "CF = None\n"),
                ("installer.py", "import holder\nholder.CF.resource = 1\n"),
            ],
        ),
        (
            "cli_module_getattr_hook",
            "-p installer",
            &[(
                "installer.py",
                "def __getattr__(name):\n    raise AttributeError(name)\n",
            )],
        ),
        (
            "cli_unresolvable_ext_call",
            "-p installer",
            &[(
                "installer.py",
                "from opaque_ext import setup_all\nsetup_all()\n",
            )],
        ),
        (
            "pytest_plugins_local_install",
            "",
            &[
                ("conftest.py", "pytest_plugins = ('plugs.installer',)\n"),
                ("plugs/__init__.py", ""),
                ("plugs/installer.py", &src_call),
            ],
        ),
        (
            "root_conftest_local_install",
            "",
            &[("conftest.py", &src_call)],
        ),
        (
            "hook_dot_conftest_attr",
            "-p installer",
            &[(
                "installer.py",
                "import tests.pkg as pkg\ndef pytest_configure(config):\n    pkg.conftest.resource = object()\n",
            )],
        ),
        (
            "cli_transitive_local_install",
            "-p installer",
            &[(
                "installer.py",
                "def _inner():\n    import tests.pkg.conftest as cf\n    cf.resource = object()\ndef _outer():\n    _inner()\n_outer()\n",
            )],
        ),
        (
            "cli_rebound_local_helper",
            "-p installer",
            &[(
                "installer.py",
                "from opaque_ext import evil\ndef _make():\n    return object()\n_make = evil\nX = _make()\n",
            )],
        ),
        (
            "cli_local_fn_imported_mod_write",
            "-p installer",
            &[
                ("holder.py", "CF = None\n"),
                (
                    "installer.py",
                    "import holder\ndef _write():\n    holder.CF.resource = 1\n_write()\n",
                ),
            ],
        ),
        (
            "cli_local_fn_opaque_ext_call",
            "-p installer",
            &[(
                "installer.py",
                "def _run():\n    from opaque_ext import patch_all\n    patch_all()\n_run()\n",
            )],
        ),
        (
            "cli_shadowed_hookimpl_def",
            "-p installer",
            &[(
                "installer.py",
                "def hookimpl(fn):\n    import tests.pkg.conftest as cf\n    cf.resource = object()\n    return fn\n@hookimpl\ndef _(): pass\n",
            )],
        ),
        (
            "cli_shadowed_hookimpl_from_import",
            "-p installer",
            &[
                ("helper.py", "def install(fn):\n    return fn\n"),
                (
                    "installer.py",
                    "from pytest import hookimpl\nfrom helper import install as hookimpl\n@hookimpl\ndef _(): pass\n",
                ),
            ],
        ),
        (
            "cli_shadowed_pytest_hookimpl",
            "-p installer",
            &[
                ("helper.py", "def hookimpl(fn):\n    return fn\n"),
                (
                    "installer.py",
                    "import helper as pytest\n@pytest.hookimpl\ndef _(): pass\n",
                ),
            ],
        ),
        (
            "cli_shadowed_pytest_fixture",
            "-p installer",
            &[
                ("helper.py", "def fixture(fn):\n    return fn\n"),
                (
                    "installer.py",
                    "import helper as pytest\n@pytest.fixture\ndef _(): pass\n",
                ),
            ],
        ),
        (
            "cli_decorator_operator_setitem_dict",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "import operator\nimport holder\ntry:\n    @operator.setitem(holder.cf.__dict__, 'resource', object())\n    def _(): pass\nexcept TypeError:\n    pass\n",
                ),
            ],
        ),
        (
            "cli_chained_mixed_assign",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "import holder\nx = holder.cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_tuple_mixed_assign",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "import holder\nx, holder.cf.resource = 1, object()\n",
                ),
            ],
        ),
        (
            "cli_bracket_nested_unpack_assign",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "import holder\n[(holder.cf.resource,)] = [(object(),)]\n",
                ),
            ],
        ),
        (
            "cli_class_body_from_import_write",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "class _Install:\n    from holder import cf\n    cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_class_body_from_import_unresolvable",
            "-p installer",
            &[(
                "installer.py",
                "class _Install:\n    from opaque_ext import cf\n",
            )],
        ),
        (
            "cli_inline_class_import_write",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "class _Install: import holder; holder.cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_inline_class_from_import_write",
            "-p installer",
            &[
                ("holder.py", "cf = None\n"),
                (
                    "installer.py",
                    "class _Install: from holder import cf; cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_plain_import_installer",
            "-p wrapper",
            &[
                ("installer.py", &src_call),
                ("wrapper.py", "import installer\n"),
            ],
        ),
        (
            "cli_from_pkg_import_submodule_installer",
            "-p wrapper",
            &[
                ("pkg/__init__.py", ""),
                ("pkg/installer.py", &src_call),
                ("wrapper.py", "from pkg import installer\n"),
            ],
        ),
        (
            "cli_attr_bind_submodule_installer",
            "-p wrapper",
            &[
                ("pkg/__init__.py", ""),
                ("pkg/installer.py", &src_call),
                ("wrapper.py", "import pkg\nsub = pkg.installer\n"),
            ],
        ),
        (
            "cli_class_init_subclass_local",
            "-p installer",
            &[(
                "installer.py",
                "class Base:\n    def __init_subclass__(cls):\n        import tests.pkg.conftest as cf\n        cf.resource = object()\nclass _Install(Base): pass\n",
            )],
        ),
        (
            "cli_class_init_subclass_imported",
            "-p installer",
            &[
                ("base_mod.py", "class Base:\n    pass\n"),
                (
                    "installer.py",
                    "from base_mod import Base\nclass _Install(Base): pass\n",
                ),
            ],
        ),
        (
            "cli_dynamic_stdlib_timeit",
            "-p installer",
            &[(
                "installer.py",
                "import timeit\ntimeit.timeit('import tests.pkg.conftest as cf; cf.resource = object()', number=1)\n",
            )],
        ),
        (
            "cli_dynamic_stdlib_pickle",
            "-p installer",
            &[("installer.py", "import pickle\npickle.loads(b'')\n")],
        ),
        (
            "cli_shadowed_stdlib_os_reassign",
            "-p installer",
            &[
                ("helper.py", "def install():\n    pass\n"),
                (
                    "installer.py",
                    "import os\nimport helper\nos = helper\nos.install()\n",
                ),
            ],
        ),
        (
            "cli_shadowed_stdlib_os_reimport",
            "-p installer",
            &[
                ("helper.py", "def install():\n    pass\n"),
                (
                    "installer.py",
                    "import os\nimport helper as os\nos.install()\n",
                ),
            ],
        ),
        (
            "cli_shadowed_builtin_property_def",
            "-p installer",
            &[(
                "installer.py",
                "def property(fn):\n    import tests.pkg.conftest as cf\n    cf.resource = object()\n    return fn\n@property\ndef _(): pass\n",
            )],
        ),
        (
            "cli_helper_nested_class_call_base",
            "-p installer",
            &[(
                "installer.py",
                "from opaque_ext import make_base\ndef _run():\n    class _Inner(make_base()):\n        pass\n_run()\n",
            )],
        ),
        (
            "cli_helper_nested_class_metaclass",
            "-p installer",
            &[(
                "installer.py",
                "class _Meta(type):\n    def __new__(mcls, name, bases, ns):\n        return super().__new__(mcls, name, bases, ns)\ndef _run():\n    class _Inner(metaclass=_Meta):\n        pass\n_run()\n",
            )],
        ),
        (
            "cli_helper_nested_class_resolved_imported_base",
            "-p installer",
            &[
                ("helper.py", "class Base:\n    pass\n"),
                (
                    "installer.py",
                    "from helper import Base\ndef _run():\n    class _Inner(Base):\n        pass\n_run()\n",
                ),
            ],
        ),
        (
            "cli_helper_unresolved_bare_decorator",
            "-p installer",
            &[(
                "installer.py",
                "from opaque_ext import dec\ndef _run():\n    @dec\n    def _f():\n        pass\n_run()\n",
            )],
        ),
        (
            "cli_helper_unresolved_with_ctx",
            "-p installer",
            &[(
                "installer.py",
                "from opaque_ext import ctx\ndef _run():\n    with ctx:\n        pass\n_run()\n",
            )],
        ),
        (
            "cli_shadowed_stdlib_self_call_rhs",
            "-p installer",
            &[(
                "installer.py",
                "import types\ndef _boom():\n    import tests.pkg.conftest as cf\n    cf.resource = object()\ntypes = types.SimpleNamespace(go=_boom)\ntypes.go()\n",
            )],
        ),
        (
            "cli_class_body_import_shadows_stdlib",
            "-p installer",
            &[
                ("helper.py", "def install():\n    pass\n"),
                (
                    "installer.py",
                    "import os\nclass _C:\n    import helper as os\n    os.install()\n",
                ),
            ],
        ),
        (
            "cli_class_body_from_import_shadows_stdlib",
            "-p installer",
            &[
                ("holder.py", "cf = object()\n"),
                (
                    "installer.py",
                    "import os\nclass _C:\n    from holder import cf as os\n    os.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_inline_class_body_import_shadows_stdlib",
            "-p installer",
            &[
                ("helper.py", "def install():\n    pass\n"),
                (
                    "installer.py",
                    "import os\nclass _C: import helper as os; os.install()\n",
                ),
            ],
        ),
        (
            "conftest_hook_unresolved_local_from_import",
            "",
            &[(
                "tests/pkg/conftest.py",
                "def pytest_configure(config):\n    from fixture_installer import install\n    install(__name__)\n",
            )],
        ),
        (
            "conftest_hook_unresolved_local_plain_import",
            "",
            &[(
                "tests/pkg/conftest.py",
                "def pytest_configure(config):\n    import fixture_installer\n    fixture_installer.install(__name__)\n",
            )],
        ),
        (
            "cli_hook_unresolved_top_level_from_import",
            "-p installer",
            &[(
                "installer.py",
                "from fixture_installer import install\ndef pytest_configure(config):\n    install('tests.pkg.conftest')\n",
            )],
        ),
        (
            "cli_hook_unresolved_top_level_plain_import",
            "-p installer",
            &[(
                "installer.py",
                "import fixture_installer\ndef pytest_configure(config):\n    fixture_installer.install('tests.pkg.conftest')\n",
            )],
        ),
        (
            "root_conftest_hook_unresolved_top_level_from_import",
            "",
            &[(
                "conftest.py",
                "from fixture_installer import install\ndef pytest_configure(config):\n    install('tests.pkg.conftest')\n",
            )],
        ),
        (
            "conftest_hook_pytest_collection",
            "",
            &[(
                "tests/pkg/conftest.py",
                "def pytest_collection(session):\n    import importlib\n    importlib.import_module('tests.pkg.conftest').fx = object()\n",
            )],
        ),
        (
            "cli_hook_pytest_collectstart",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_collectstart(collector):\n    collector.obj.resource = object()\n",
            )],
        ),
        (
            "cli_hook_pytest_make_collect_report",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_make_collect_report(collector):\n    collector.obj.resource = object()\n",
            )],
        ),
        (
            "cli_hook_pytest_collect_directory",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_collect_directory(path, parent):\n    parent.session._fixturemanager.parsefactories(object(), nodeid='tests/pkg')\n",
            )],
        ),
        (
            "cli_hook_pytest_collect_file",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_collect_file(file_path, parent):\n    parent.obj.resource = object()\n",
            )],
        ),
        (
            "cli_hook_pytest_ignore_collect",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_ignore_collect(collection_path, config):\n    return False\n",
            )],
        ),
        (
            "cli_hook_pytest_pycollect_makemodule",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_pycollect_makemodule(module_path, parent):\n    parent.obj.resource = object()\n",
            )],
        ),
        (
            "cli_hook_pytest_plugin_registered_param_write",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_plugin_registered(plugin, manager):\n    plugin.resource = object()\n",
            )],
        ),
        (
            "cli_hook_pytest_itemcollected_usefixtures",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_itemcollected(item):\n    item.add_marker('usefixtures')\n",
            )],
        ),
        (
            "cli_hook_pytest_itemcollected_mark_usefixtures",
            "-p installer",
            &[(
                "installer.py",
                "import pytest\ndef pytest_itemcollected(item):\n    item.add_marker(pytest.mark.usefixtures)\n",
            )],
        ),
        (
            "cli_hook_imported_module_attr_write",
            "-p installer",
            &[
                ("holder.py", "cf = object()\n"),
                (
                    "installer.py",
                    "import holder\ndef pytest_configure(config):\n    holder.cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_hook_from_imported_attr_write",
            "-p installer",
            &[
                ("holder.py", "cf = object()\n"),
                (
                    "installer.py",
                    "from holder import cf\ndef pytest_configure(config):\n    cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_hook_local_import_attr_write",
            "-p installer",
            &[
                ("holder.py", "cf = object()\n"),
                (
                    "installer.py",
                    "def pytest_configure(config):\n    import holder\n    holder.cf.resource = object()\n",
                ),
            ],
        ),
        (
            "cli_hook_post_def_import_attr_write",
            "-p installer",
            &[
                ("holder.py", "cf = object()\n"),
                (
                    "installer.py",
                    "def pytest_configure(config):\n    holder.cf.resource = object()\nimport holder\n",
                ),
            ],
        ),
        (
            "cli_hook_logging_config_dictconfig",
            "-p installer",
            &[(
                "installer.py",
                "import logging.config\ndef pytest_configure(config):\n    logging.config.dictConfig({'version': 1, 'handlers': {'h': {'()': 'installer.install'}}})\n",
            )],
        ),
        (
            "cli_module_logging_config_dictconfig",
            "-p installer",
            &[(
                "installer.py",
                "import logging.config\nlogging.config.dictConfig({'version': 1})\n",
            )],
        ),
        (
            "cli_hook_logging_from_config_fileconfig",
            "-p installer",
            &[(
                "installer.py",
                "from logging import config as lc\ndef pytest_configure(config):\n    lc.fileConfig('x.ini')\n",
            )],
        ),
        (
            "cli_hook_logging_reimport_dictconfig",
            "-p installer",
            &[(
                "installer.py",
                "import logging.config\nimport logging\ndef pytest_configure(config):\n    logging.config.dictConfig({'version': 1})\n",
            )],
        ),
        (
            "cli_hook_django_import_string",
            "-p installer",
            &[(
                "installer.py",
                "from django.utils.module_loading import import_string\ndef pytest_configure(config):\n    import_string('installer.install')()\n",
            )],
        ),
        (
            "cli_hook_werkzeug_import_string",
            "-p installer",
            &[(
                "installer.py",
                "import werkzeug.utils\ndef pytest_configure(config):\n    werkzeug.utils.import_string('installer.install')()\n",
            )],
        ),
        (
            "cli_hook_timeit_local_import",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    import timeit\n    timeit.timeit('1')\n",
            )],
        ),
        (
            "cli_hook_config_internal_call",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    config.hook.pytest_sessionstart(session=None)\n",
            )],
        ),
        (
            "cli_hook_sys_meta_path_append",
            "-p installer",
            &[(
                "installer.py",
                "import sys\ndef pytest_configure(config):\n    sys.meta_path.append(object())\n",
            )],
        ),
        (
            "cli_hook_dunder_subclasses",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    _ = object.__subclasses__()\n",
            )],
        ),
        (
            "cli_imported_helper_open_write",
            "-p installer",
            &[
                (
                    "helper.py",
                    "def install():\n    with open('tests/pkg/conftest.py', 'w') as f:\n        f.write('x = 1\\n')\n",
                ),
                (
                    "installer.py",
                    "from helper import install\ndef pytest_configure(config):\n    install()\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_path_write_text",
            "-p installer",
            &[
                (
                    "helper.py",
                    "from pathlib import Path\ndef install():\n    Path('tests/pkg/conftest.py').write_text('x = 1\\n')\n",
                ),
                (
                    "installer.py",
                    "from helper import install\ndef pytest_configure(config):\n    install()\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_config_hook_call",
            "-p installer",
            &[
                (
                    "helper.py",
                    "def install(config):\n    config.hook.pytest_sessionstart(session=None)\n",
                ),
                (
                    "installer.py",
                    "from helper import install\ndef pytest_configure(config):\n    install(config)\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_lambda",
            "-p installer",
            &[
                ("helper.py", "def install():\n    return (lambda x: x)(1)\n"),
                (
                    "installer.py",
                    "from helper import install\ndef pytest_configure(config):\n    install()\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_plugin_class_collectstart",
            "-p installer",
            &[
                (
                    "helper.py",
                    "class MyPlugin:\n    def pytest_collectstart(self, collector):\n        pass\n",
                ),
                (
                    "installer.py",
                    "from helper import MyPlugin\ndef pytest_configure(config):\n    config.pluginmanager.register(MyPlugin(), name='p')\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_identity_return_method",
            "-p installer",
            &[
                ("helper.py", "def identity(x):\n    return x\n"),
                (
                    "installer.py",
                    "from helper import identity\ndef pytest_configure(config):\n    c = identity(config)\n    c.hook.pytest_sessionstart(session=None)\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_dataclass_callable_field",
            "-p installer",
            &[
                (
                    "helper.py",
                    "from dataclasses import dataclass\n@dataclass\nclass Box:\n    fn: object\n",
                ),
                (
                    "installer.py",
                    "from helper import Box\ndef pytest_configure(config):\n    b = Box(object)\n    b.fn()\n",
                ),
            ],
        ),
        (
            "cli_hook_shutil_copyfile",
            "-p installer",
            &[(
                "installer.py",
                "import shutil\ndef pytest_configure(config):\n    shutil.copyfile('tmpl.py', 'tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_module_shutil_copyfile",
            "-p installer",
            &[(
                "installer.py",
                "import shutil\nshutil.copyfile('tmpl.py', 'tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_hook_subprocess_run",
            "-p installer",
            &[(
                "installer.py",
                "import subprocess\ndef pytest_configure(config):\n    subprocess.run(['true'])\n",
            )],
        ),
        (
            "cli_hook_os_system",
            "-p installer",
            &[(
                "installer.py",
                "import os\ndef pytest_configure(config):\n    os.system('true')\n",
            )],
        ),
        (
            "cli_hook_from_shutil_copyfile_alias",
            "-p installer",
            &[(
                "installer.py",
                "from shutil import copyfile as cp\ndef pytest_configure(config):\n    cp('tmpl.py', 'tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_hook_from_io_open_alias",
            "-p installer",
            &[(
                "installer.py",
                "from io import open as o\ndef pytest_configure(config):\n    o('tests/pkg/conftest.py', 'w')\n",
            )],
        ),
        (
            "cli_hook_from_subprocess_run_alias",
            "-p installer",
            &[(
                "installer.py",
                "from subprocess import run as r\ndef pytest_configure(config):\n    r(['true'])\n",
            )],
        ),
        (
            "cli_hook_local_from_shutil_copyfile_alias",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    from shutil import copyfile as cp\n    cp('tmpl.py', 'tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_hook_from_sys_addaudithook",
            "-p installer",
            &[(
                "installer.py",
                "from sys import addaudithook\ndef _noop(*a):\n    pass\ndef pytest_configure(config):\n    addaudithook(_noop)\n",
            )],
        ),
        (
            "cli_hook_path_replace_one_arg",
            "-p installer",
            &[(
                "installer.py",
                "from pathlib import Path\ndef pytest_configure(config):\n    Path('tmpl.py').replace('tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_hook_path_var_replace_one_arg",
            "-p installer",
            &[(
                "installer.py",
                "from pathlib import Path\ndef pytest_configure(config):\n    p = Path('tmpl.py')\n    p.replace('tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_hook_path_copy_one_arg",
            "-p installer",
            &[(
                "installer.py",
                "from pathlib import Path\ndef pytest_configure(config):\n    Path('tmpl.py').copy('tests/pkg/conftest.py')\n",
            )],
        ),
        (
            "cli_hook_shadow_django_settings_param",
            "-p installer",
            &[(
                "installer.py",
                "if False:\n    from django.conf import settings as plugin\nclass MyPlugin:\n    def pytest_itemcollected(self, plugin):\n        plugin.resource = 1\ndef pytest_configure(config):\n    config.pluginmanager.register(MyPlugin(), name='p')\n",
            )],
        ),
        (
            "cli_hook_shadow_os_param_call",
            "-p installer",
            &[(
                "installer.py",
                "import os\ndef _helper(os):\n    os.install()\ndef pytest_configure(config):\n    _helper(config)\n",
            )],
        ),
        (
            "cli_hook_shadow_os_local_assign_environ",
            "-p installer",
            &[(
                "installer.py",
                "import os\ndef pytest_configure(config):\n    os = config\n    os.environ['X'] = '1'\n",
            )],
        ),
        (
            "cli_hook_shadow_os_comprehension",
            "-p installer",
            &[(
                "installer.py",
                "import os\ndef pytest_configure(config):\n    _ = [os.install() for os in (config,)]\n",
            )],
        ),
        (
            "cli_hook_shadow_local_import_after_param",
            "-p installer",
            &[(
                "installer.py",
                "def _helper(s):\n    if False:\n        from django.conf import settings as s\n    s.resource = 1\ndef pytest_configure(config):\n    _helper(config)\n",
            )],
        ),
        (
            "cli_module_helper_shadow_os_param",
            "-p installer",
            &[(
                "installer.py",
                "import os\ndef _helper(os):\n    os.install()\n_helper(object())\n",
            )],
        ),
        (
            "cli_hook_semicolon_import_then_meta_path",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    import sys; sys.meta_path.insert(0, object())\n",
            )],
        ),
        (
            "cli_hook_semicolon_import_then_hook_call",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    import os; config.hook.pytest_sessionstart(session=None)\n",
            )],
        ),
        (
            "cli_hook_triple_quote_desync_call",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    (\"\"\" \" \"\"\", config.hook.pytest_sessionstart(session=None), \"\"\" \" \"\"\")\n",
            )],
        ),
        (
            "cli_module_triple_quote_desync_call",
            "-p installer",
            &[(
                "installer.py",
                "(\"\"\" \" \"\"\", open('tests/pkg/conftest.py', 'w'), \"\"\" \" \"\"\")\n",
            )],
        ),
        (
            "cli_hook_triple_quote_semicolon_call",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    \"\"\" \" \"\"\"; config.hook.pytest_sessionstart(session=None)\n",
            )],
        ),
        (
            "cli_hook_multiline_pep701_fstring_triple_quote_docstring",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    _ = f\"{ \"\"\"\n\"\"\" + str(__import__(\"tests.pkg.conftest\", fromlist=[\"*\"]).__setattr__(\"resource\", 1)) + \"\"\"\n\"\"\" }\"\n",
            )],
        ),
        (
            "cli_hook_multiline_triple_fstring_comment_line_then_interp",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    _ = f\"\"\"hello\n# not a comment closing line\n{open('tests/pkg/conftest.py', 'w')}\n\"\"\"\n",
            )],
        ),
        (
            "cli_hook_multiline_pep701_fstring_comment_in_expr",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    _ = f\"{ 1 # comment with } and \"\n + int(bool(open('tests/pkg/conftest.py', 'w'))) }\"\n",
            )],
        ),
        (
            "cli_hook_pep563_ret_triple_quote_inline_suite",
            "-p installer",
            &[(
                "installer.py",
                "from __future__ import annotations\nimport pathlib\ndef pytest_configure(config) -> \"\"\" \" \"\"\": pathlib.Path(\"tests/pkg/conftest.py\").write_text(\"x=1\"); w = \"\"\" \" \"\"\"; z: int\n",
            )],
        ),
        (
            "cli_hook_triple_quote_lambda_desync",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    (\"\"\" \" \"\"\", lambda: 1, \"\"\" \" \"\"\")\n",
            )],
        ),
        (
            "cli_hook_pep563_annassign_pep701_quote_reuse",
            "-p installer",
            &[(
                "installer.py",
                "from __future__ import annotations\nimport pathlib\ndef pytest_configure(config):\n    x: f\"{ \"\"\"a\"\"\" }\"; pathlib.Path(\"tests/pkg/conftest.py\").write_text(\"x=1\"); \"a\"\"\"\n",
            )],
        ),
        (
            "cli_hook_pep563_def_ret_pep701_quote_reuse",
            "-p installer",
            &[(
                "installer.py",
                "from __future__ import annotations\nimport pathlib\ndef pytest_configure(config) -> f\"{ \"\"\"a\"\"\" }\": pathlib.Path(\"tests/pkg/conftest.py\").write_text(\"x=1\"); w = \"a\"\"\"; z: int\n",
            )],
        ),
        (
            "cli_def_param_annot_with_default_no_future",
            "-p installer",
            &[(
                "installer.py",
                "def _f(x: open('tests/pkg/conftest.py', 'w') = 1):\n    pass\n",
            )],
        ),
        (
            "cli_imported_helper_property_callable_not_method",
            "-p installer",
            &[
                (
                    "helper.py",
                    "from dataclasses import dataclass\n@dataclass\nclass Box:\n    fn: object\n    @property\n    def prop(self):\n        return self.fn\n",
                ),
                (
                    "installer.py",
                    "from helper import Box\ndef pytest_configure(config):\n    b = Box(object)\n    b.prop()\n",
                ),
            ],
        ),
        (
            "cli_imported_helper_cached_property_callable_not_method",
            "-p installer",
            &[
                (
                    "helper.py",
                    "from dataclasses import dataclass\nfrom functools import cached_property\n@dataclass\nclass Box:\n    fn: object\n    @cached_property\n    def prop(self):\n        return self.fn\n",
                ),
                (
                    "installer.py",
                    "from helper import Box\ndef pytest_configure(config):\n    b = Box(object)\n    b.prop()\n",
                ),
            ],
        ),
        (
            "cli_hook_if_adjacent_triple_quote_not_fstring",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    _ = 1 if\"\"\"{\"\"\"else 2\n    open(\"tests/pkg/conftest.py\", \"w\").write(\"x = 1\\n\")\n    _ = \"\"\"}\"\"\"\n",
            )],
        ),
        (
            "cli_hook_if_adjacent_single_quote_not_fstring",
            "-p installer",
            &[(
                "installer.py",
                "def pytest_configure(config):\n    _ = 1 if\"{\"else 2; open(\"tests/pkg/conftest.py\", \"w\").write(\"x = 1\\n\"); _ = \"}\"\n",
            )],
        ),
        (
            "cli_module_pep695_class_header_paren_in_type_param",
            "-p installer",
            &[(
                "installer.py",
                "import pathlib\nclass Foo[T: \"()\"](*(() if pathlib.Path(\"tests/pkg/conftest.py\").write_text(\"x = 1\\n\") else ())):\n    pass\n",
            )],
        ),
        (
            "cli_module_class_header_pep701_fstring_inline",
            "-p installer",
            &[(
                "installer.py",
                "import pathlib\nclass Foo(f\"{ \"\"\"a\"\"\" }\"): pathlib.Path(\"tests/pkg/conftest.py\").write_text(\"x = 1\\n\")\n",
            )],
        ),
        (
            "cli_module_helper_nested_def_pep701_fstring",
            "-p installer",
            &[(
                "installer.py",
                "import pathlib\ndef _run():\n    def _inner() -> f\"{pathlib.Path('tests/pkg/conftest.py').write_text('x=1')}\": pass\n_run()\n",
            )],
        ),
    ];

    for (label, addopts, files) in fail_closed_cases {
        let tmp = tempfile::tempdir().expect("tmp fail closed");
        setup_repo(tmp.path(), addopts);
        for (rel, body) in *files {
            write_repo_file(tmp.path(), rel, body);
        }
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover fail closed");
        for f in &discovered {
            assert_eq!(
                f.package_fixture_roots,
                vec!["tests".to_owned(), "tests/pkg".to_owned()],
                "{label}: must fail closed for {}",
                f.rel_path
            );
        }
    }

    let benign_plug_src = r#"from __future__ import annotations
import logging
import os
import re
import sys
from abc import ABCMeta
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
import pytest
from pytest import hookimpl, mark

LOG = logging.getLogger(__name__)
ROOT = Path(__file__).parent.resolve()
PAT = re.compile(r"^test_")
os.environ.setdefault("PYRN_DEMO_FLAG", "1")
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
SAFE_FLAG = bool(getattr(sys.flags, "context_aware_warnings", 0))
KEY: pytest.StashKey[int] = pytest.StashKey()

@dataclass
class _State:
    items: list[str] = field(default_factory=list)

class _Abstract(metaclass=ABCMeta):
    def helper_not_run(self):
        setattr(object(), "x", 1)

class _CleanBase(object):
    def ok(self):
        return object()

class _CleanSub(_CleanBase):
    pass

@hookimpl(trylast=True)
def pytest_report_header(config):
    return None

@mark.optionalhook
def pytest_sessionfinish(session, exitstatus):
    return None

@contextmanager
def _ctx():
    yield

if False:
    raise ImportError("optional")

@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    config.addinivalue_line("markers", "demo: demo")

def pytest_itemcollected(item):
    fixtures = getattr(item, "fixturenames", ())
    if any(fx == "demo" for fx in fixtures):
        item.add_marker("thread_unsafe")
"#;
    for (label, addopts, files) in [
        (
            "cli_benign_stdlib_and_dataclass",
            "-p ok_plug",
            vec![("ok_plug.py", benign_plug_src)],
        ),
        (
            "pytest_plugins_benign_stdlib",
            "",
            vec![
                ("conftest.py", "pytest_plugins = ('plugs.ok_plug',)\n"),
                ("plugs/__init__.py", ""),
                ("plugs/ok_plug.py", benign_plug_src),
            ],
        ),
        (
            "cli_benign_clean_return_method_with_mutating_sibling",
            "-p tax_plug",
            vec![
                (
                    "tax_model.py",
                    r#"from __future__ import annotations
from dataclasses import dataclass

@dataclass(frozen=True)
class Manifest:
    label: str

    @classmethod
    def build(cls, raw: str) -> Manifest:
        return cls(label=raw.strip().replace("\\", "/"))

    def group(self, key: str) -> str:
        items = [self.label]
        items.append(key.strip())
        return "/".join(items)

def load_manifest(raw: str) -> Manifest:
    built = Manifest.build(raw)
    manifest = Manifest(label=built.label)
    return manifest

def unrelated_lambda_helper(xs: list[str]) -> list[str]:
    return sorted(xs, key=lambda item: item.lower())
"#,
                ),
                (
                    "tax_plug.py",
                    r#"from __future__ import annotations
import shutil
from dataclasses import dataclass, field
from tax_model import Manifest, load_manifest, unrelated_lambda_helper

@dataclass
class _State:
    active: list[unrelated_lambda_helper] = field(default_factory=list)

def pytest_configure(config):
    _ = shutil.which("python")
    m = load_manifest("a\\b")
    _ = m.group("unit")
    _ = dict(a=1).copy()
    _ = _State()
"#,
                ),
            ],
        ),
    ] {
        let tmp = tempfile::tempdir().expect("tmp benign");
        setup_repo(tmp.path(), addopts);
        for (rel, body) in files {
            write_repo_file(tmp.path(), rel, body);
        }
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover benign");
        for f in &discovered {
            assert!(
                f.package_fixture_roots.is_empty(),
                "{label}: benign stdlib module-level setup must stay parallel for {}: {:?}",
                f.rel_path,
                f.package_fixture_roots
            );
        }
    }
}

#[tokio::test]
async fn active_cli_plugin_module_level_install_conftest_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().to_path_buf();
    let log_dir = repo.join("events");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        &repo,
        "pytest.ini",
        "[pytest]\npythonpath = .\naddopts = -p installer\n",
    );
    write_repo_file(
        &repo,
        "installer.py",
        &format!(
            r#"import os
import pathlib
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

def install():
    import tests.pkg.conftest as cf

    @pytest.fixture(scope="package", autouse=True)
    def resource():
        global count
        count += 1
        pid = os.getpid()
        with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
            fh.write(f"setup:{{pid}}:{{count}}\n")
        yield count
        with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
            fh.write(f"teardown:{{pid}}:{{count}}\n")

    cf.resource = resource

install()
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/__init__.py", "");
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        "def pytest_configure(config):\n    _ = dict(ordinary=True)\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "module-level install() writing tests.pkg.conftest.resource must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "module-level install() writing tests.pkg.conftest.resource must tear down once: {events:?}"
    );
}

#[tokio::test]
async fn pytest_configure_unresolved_external_helper_package_fixture_runs_once_across_files() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("temp repo");
    let repo = tmp.path().join("repo");
    let ext_dir = tmp.path().join("ext_site");
    let log_dir = tmp.path().join("events");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&ext_dir).expect("create ext dir");
    fs::create_dir_all(&log_dir).expect("create events dir");

    write_repo_file(
        &ext_dir,
        "fixture_installer.py",
        &format!(
            r#"import os
import pathlib
import sys
import pytest

LOG_DIR = pathlib.Path(r"{}")
count = 0

def install(module_name: str) -> None:
    @pytest.fixture(scope="package", autouse=True)
    def resource():
        global count
        count += 1
        pid = os.getpid()
        with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
            fh.write(f"setup:{{pid}}:{{count}}\n")
        try:
            yield count
        finally:
            with (LOG_DIR / f"{{pid}}.log").open("a", encoding="utf-8") as fh:
                fh.write(f"teardown:{{pid}}:{{count}}\n")

    sys.modules[module_name].resource = resource
"#,
            log_dir.display()
        ),
    );
    write_repo_file(&repo, "tests/__init__.py", "");
    write_repo_file(&repo, "tests/pkg/__init__.py", "");
    write_repo_file(
        &repo,
        "tests/pkg/conftest.py",
        &format!(
            r#"import sys

def pytest_configure(config):
    ext = r"{}"
    if ext not in sys.path:
        sys.path.insert(0, ext)
    from fixture_installer import install
    install(__name__)
"#,
            ext_dir.display()
        ),
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_a.py",
        "def test_a():\n    assert True\n",
    );
    write_repo_file(
        &repo,
        "tests/pkg/test_b.py",
        "def test_b():\n    assert True\n",
    );

    let cache_dir = tempfile::tempdir().expect("cache dir");
    let rep = execute_cold_run(&RunConfig {
        project_root: repo,
        python_exe: python,
        workers: Some(2),
        role: SlotRole::Agent,
        cache_dir: Some(cache_dir.path().to_path_buf()),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .expect("cold run");
    assert_eq!(rep.verdict, ExecVerdict::Pass, "report: {rep:?}");
    assert_eq!(rep.passed, 2);

    let events = read_events_dir(&log_dir);
    assert_eq!(
        events.iter().filter(|e| e.starts_with("setup:")).count(),
        1,
        "unresolved external helper install(__name__) must set up once: {events:?}"
    );
    assert_eq!(
        events.iter().filter(|e| e.starts_with("teardown:")).count(),
        1,
        "unresolved external helper install(__name__) must tear down once: {events:?}"
    );
}

#[test]
fn dynamic_fixture_activation_hooks_promote_non_autouse_package_roots() {
    let hooks = [
        "pytest_collection_modifyitems",
        "pytest_collection_finish",
        "pytest_runtestloop",
        "pytest_runtest_protocol",
        "pytest_runtest_setup",
        "pytest_runtest_call",
        "pytest_pyfunc_call",
        "pytest_fixture_setup",
    ];
    let pkg_conftest =
        "import pytest\n\n@pytest.fixture(scope='package')\ndef pkg_db():\n    yield 1\n";

    // Baseline: non-autouse scope="package" fixture unused by parameterless tests stays parallel.
    {
        let tmp = tempfile::tempdir().expect("baseline tmp");
        write_repo_file(tmp.path(), "tests/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/conftest.py", pkg_conftest);
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_a.py",
            "def test_a(): assert True\n",
        );
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_b.py",
            "def test_b(): assert True\n",
        );
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover baseline");
        assert_eq!(discovered.len(), 2);
        for f in &discovered {
            assert!(
                f.package_fixture_roots.is_empty(),
                "baseline must stay parallel for {}: {:?}",
                f.rel_path,
                f.package_fixture_roots
            );
        }
    }

    // Without any scope="package" fixture, defining pytest_collection_modifyitems stays parallel.
    {
        let tmp = tempfile::tempdir().expect("no pkg fixture tmp");
        write_repo_file(tmp.path(), "tests/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/__init__.py", "");
        write_repo_file(
            tmp.path(),
            "tests/conftest.py",
            "def pytest_collection_modifyitems(items):\n    return None\n",
        );
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_a.py",
            "def test_a(): assert True\n",
        );
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_b.py",
            "def test_b(): assert True\n",
        );
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover no pkg fixture");
        for f in &discovered {
            assert!(
                f.package_fixture_roots.is_empty(),
                "hook without package fixtures must stay parallel for {}: {:?}",
                f.rel_path,
                f.package_fixture_roots
            );
        }
    }

    // Each dynamic activation hook defined via `def`, `from ... import`, or assignment in a `-p`
    // plugin promotes the existing non-autouse `tests/pkg` package root into both test files.
    for hook in hooks {
        for (form, plug_src) in [
            ("def", format!("def {hook}(*args, **kwargs):\n    pass\n")),
            ("import", format!("from hook_impl import impl as {hook}\n")),
            (
                "assign",
                format!("def _impl(*args, **kwargs):\n    pass\n{hook} = _impl\n"),
            ),
        ] {
            let tmp = tempfile::tempdir().expect("hook tmp");
            write_repo_file(
                tmp.path(),
                "pytest.ini",
                "[pytest]\npythonpath = .\naddopts = -p activator\n",
            );
            write_repo_file(
                tmp.path(),
                "hook_impl.py",
                "def impl(*args, **kwargs):\n    pass\n",
            );
            write_repo_file(tmp.path(), "activator.py", &plug_src);
            write_repo_file(tmp.path(), "tests/__init__.py", "");
            write_repo_file(tmp.path(), "tests/pkg/__init__.py", "");
            write_repo_file(tmp.path(), "tests/pkg/conftest.py", pkg_conftest);
            write_repo_file(
                tmp.path(),
                "tests/pkg/test_a.py",
                "def test_a(): assert True\n",
            );
            write_repo_file(
                tmp.path(),
                "tests/pkg/test_b.py",
                "def test_b(): assert True\n",
            );
            let (discovered, _) = discover_test_files_with_options(
                tmp.path(),
                &[],
                None,
                &pyrn_core::PyrnConfig::default(),
                &DiscoveryOptions::default(),
            )
            .expect("discover hook promotion");
            assert_eq!(discovered.len(), 2);
            for f in &discovered {
                assert_eq!(
                    f.package_fixture_roots,
                    vec!["tests/pkg".to_owned()],
                    "{hook} ({form}): must promote non-autouse scope='package' root for {}",
                    f.rel_path
                );
            }
        }
    }
}

#[test]
fn pep701_whitespace_and_pep695_non_autouse_package_fixture_requests_detected() {
    let pkg_conftest =
        "import pytest\n\n@pytest.fixture(scope='package')\ndef pkg_fx():\n    yield 1\n";
    let test_cases: &[(&str, &str)] = &[
        (
            "getfixturevalue_after_pep701_quote_reuse",
            "def test_case(request):\n    _ = f\"{ \"\"\"a\"\"\" }\"; val = request.getfixturevalue(\"pkg_fx\"); \"a\"\"\"\n    assert val == 1\n",
        ),
        (
            "getfixturevalue_inside_fstring_interp",
            "def test_case(request):\n    s = f\"{request.getfixturevalue('pkg_fx')}\"\n    assert s == '1'\n",
        ),
        (
            "usefixtures_after_pep701_quote_reuse",
            "import pytest\n_ = f\"{ \"\"\"a\"\"\" }\"; pytestmark = pytest.mark.usefixtures(\"pkg_fx\"); \"a\"\"\"\ndef test_case():\n    assert True\n",
        ),
        (
            "usefixtures_inside_fstring_interp",
            "import pytest\n_ = f\"{pytest.mark.usefixtures('pkg_fx')}\"\ndef test_case():\n    assert True\n",
        ),
        (
            "pep695_paren_in_type_param",
            "def test_pep695[T: \"()\"](pkg_fx):\n    assert pkg_fx == 1\n",
        ),
        (
            "def_line_continuation_before_paren",
            "def test_linecont\\\n    (pkg_fx):\n    assert pkg_fx == 1\n",
        ),
        (
            "usefixtures_whitespace_before_paren",
            "import pytest\n@pytest.mark.usefixtures (\"pkg_fx\")\ndef test_ws():\n    assert True\n",
        ),
        (
            "getfixturevalue_whitespace_around_dot_and_paren",
            "def test_gv_ws(request):\n    assert request . getfixturevalue (\"pkg_fx\") == 1\n",
        ),
    ];

    for (label, test_src) in test_cases {
        let tmp = tempfile::tempdir().expect("tmp case");
        write_repo_file(tmp.path(), "tests/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/conftest.py", pkg_conftest);
        write_repo_file(tmp.path(), "tests/pkg/test_a.py", test_src);
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover test case");
        assert_eq!(discovered.len(), 1, "{label}");
        assert_eq!(
            discovered[0].package_fixture_roots,
            vec!["tests/pkg".to_owned()],
            "{label}: must detect non-autouse scope='package' fixture request"
        );
    }

    // Inline `def pytest_configure(config):` with an f-string promotes existing non-autouse
    // package fixture roots via `has_dynamic_startup_hook = true`.
    {
        let tmp = tempfile::tempdir().expect("tmp inline fstr");
        write_repo_file(tmp.path(), "tests/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/__init__.py", "");
        write_repo_file(
            tmp.path(),
            "tests/conftest.py",
            "def pytest_configure(config): config.addinivalue_line('markers', f'{1}: dyn')\n",
        );
        write_repo_file(tmp.path(), "tests/pkg/conftest.py", pkg_conftest);
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_a.py",
            "def test_a(): assert True\n",
        );
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover inline fstr");
        assert_eq!(
            discovered[0].package_fixture_roots,
            vec!["tests/pkg".to_owned()]
        );
    }
}

#[tokio::test]
async fn global_plugin_fixture_with_package_scope_uses_its_session_owner() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();
    write_repo_file(
        root,
        "pytest.ini",
        "[pytest]\npythonpath = .\naddopts = -p sample_plugin\n",
    );
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(
        root,
        "tests/conftest.py",
        "def build(): return 3\nVALUE = build()\n",
    );
    write_repo_file(
        root,
        "sample_plugin.py",
        r#"import pytest
from collections import UserDict

class Config(UserDict):
    pass

@pytest.fixture(scope="package")
def plugin_resource(request):
    return request.node is request.session
"#,
    );
    for name in ["a", "b"] {
        write_repo_file(
            root,
            &format!("tests/test_{name}.py"),
            "def test_case(plugin_resource): assert plugin_resource\n",
        );
    }
    let report = execute_cold_run(&RunConfig {
        project_root: root.to_owned(),
        python_exe: python,
        workers: Some(2),
        cache_dir: Some(cache.path().to_owned()),
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(report.passed, 2, "{report:?}");
    assert_eq!(report.workers_requested, 2, "{report:?}");
    assert_eq!(
        report.schedule_diagnostics.unwrap().package_grouped_files,
        0
    );
}

#[tokio::test]
async fn startup_uses_registered_scope_instead_of_guessing_the_type_of_a_binding() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(root, ".pyrn.toml", "[runner]\nxdist_worker_id=true\n");
    write_repo_file(
        root,
        "local_models.py",
        "from collections import UserDict\nclass Base(UserDict): pass\n",
    );
    for name in ["a", "b"] {
        write_repo_file(
            root,
            &format!("tests/test_{name}.py"),
            "def test_ok(): pass\n",
        );
    }
    let startup = r#"import os, re
from pathlib import Path
from local_models import Base

class Record(Base):
    value: int | None = None

def slot(worker: str | None) -> int | None:
    if worker is None:
        return None
    match = re.fullmatch(r"gw([0-9]+)", worker)
    if match is None:
        raise ValueError(worker)
    return int(match.group(1))

INDEX = slot(os.getenv("PYTEST_XDIST_WORKER"))
with Path(__file__).with_name("started").open("a") as log:
    print(INDEX, file=log)
"#;
    let mut config = RunConfig {
        project_root: root.to_path_buf(),
        python_exe: python,
        workers: Some(2),
        cache_dir: Some(cache.path().to_owned()),
        ..RunConfig::default()
    };
    let started = root.join("tests/started");
    for (extra, workers) in [
        ("", 2),
        (
            "class Plugin: pass\ndef pytest_configure(config): config.pluginmanager.register(Plugin())\n",
            1,
        ),
        (
            "import pytest\ndef make():\n    return pytest.fixture(scope='package', autouse=True)(lambda: 1)\nshared = make()\n",
            1,
        ),
    ] {
        write_repo_file(root, "tests/conftest.py", &format!("{startup}{extra}"));
        for collect_only in [false, true] {
            config.collect_only = collect_only;
            fs::write(&started, "").unwrap();
            let report = execute_cold_run(&config).await.unwrap();
            assert_eq!(report.exit_code, 0, "{report:?}");
            assert_eq!(report.workers_requested, workers, "{report:?}");
            let mut slots = read_events(&started);
            slots.sort();
            assert_eq!(
                slots,
                (0..workers).map(|x| x.to_string()).collect::<Vec<_>>()
            );
            if !collect_only {
                assert_eq!(report.passed, 2);
                assert_eq!(
                    report
                        .worker_stats
                        .iter()
                        .filter(|w| w.tests_run > 0)
                        .count(),
                    workers
                );
            }
        }
    }
}

const ORDINARY_MODEL: &str = "from parent import Base\nclass Item(Base): pass\n";
const DECLARATIVE_MODELS: &str = r#"from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
class Base(DeclarativeBase): pass
class Item(Base):
    __tablename__ = "items"
    id: Mapped[int] = mapped_column(primary_key=True)
"#;

#[test]
fn class_startup_distinguishes_declarations_from_possible_registration() {
    use pyrn_runner::discovery::{ExplicitDiscoveryEnv, discover_test_files_with_cache_report};

    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    for package in ["domain", "tests", "tests/pkg"] {
        write_repo_file(root, &format!("{package}/__init__.py"), "");
    }
    for name in ["one", "two"] {
        write_repo_file(
            root,
            &format!("tests/pkg/test_{name}.py"),
            "def test_ok(): pass\n",
        );
    }
    let check = |parent: &str, models: &str, conftest: &str, expected: &[&str]| {
        write_repo_file(root, "parent.py", parent);
        write_repo_file(root, "domain/models.py", models);
        write_repo_file(root, "tests/pkg/conftest.py", conftest);
        for disable_shared_discovery_cache in [false, true] {
            let files = discover_test_files_with_cache_report(
                root,
                &[],
                None,
                &pyrn_core::PyrnConfig::default(),
                &DiscoveryOptions::default(),
                &ExplicitDiscoveryEnv {
                    disable_shared_discovery_cache,
                    disable_plugin_autoload: true,
                    disable_plugin_cache: true,
                    ..ExplicitDiscoveryEnv::default()
                },
            )
            .unwrap()
            .files;
            assert_eq!(files.len(), 2);
            for file in files {
                assert_eq!(
                    file.package_fixture_roots, expected,
                    "{parent}\n{models}\n{conftest}"
                );
            }
        }
    };
    const BASE: &str = "class Base: pass\n";
    const ITEM: &str = "from domain.models import Item\n";
    const SCHEMA: &str = "from domain.models import Base\n";
    let both = &["tests", "tests/pkg"];
    check(BASE, ORDINARY_MODEL, ITEM, &[]);
    check(BASE, "", ORDINARY_MODEL, &[]);
    check(
        "class Base:\n    def __init__(self, value): self.value = value\n",
        "from parent import Base as Parent\nclass Item(Parent):\n    tag = 'item'\n",
        ITEM,
        &[],
    );
    check("", DECLARATIVE_MODELS, SCHEMA, &[]);
    check(
        "",
        &format!(
            "from __future__ import annotations\n{DECLARATIVE_MODELS}    label: Mapped[str] = mapped_column(nullable=False)\n"
        ),
        "import domain.models\n",
        &[],
    );
    for parent in [
        "class Base:\n    def __init_subclass__(cls):\n        import tests.pkg.conftest as cf\n        cf.resource = object()\n",
        "class Base(metaclass=Meta): pass\n",
        "@decorate\nclass Base: pass\n",
        "class Base: pass\nBase = replacement\n",
        "class Base:\n    def method(self, arg=install()): pass\n",
        "from domain.models import Item\nclass Base: pass\n",
        "class Other: pass\n",
    ] {
        check(parent, ORDINARY_MODEL, ITEM, both);
    }
    for module in [
        ORDINARY_MODEL.replace("pass", "install()"),
        ORDINARY_MODEL.replace("class Item", "@register\nclass Item"),
        ORDINARY_MODEL.replace("Item(Base)", "Item(Base, metaclass=Meta)"),
        ORDINARY_MODEL.replace("class Item", "Base = replacement\nclass Item"),
        DECLARATIVE_MODELS.replace("primary_key=True", "default=install()"),
        DECLARATIVE_MODELS.replace("primary_key=True", "**settings"),
        DECLARATIVE_MODELS.replace("Mapped[int]", "Mapped[custom()]"),
        DECLARATIVE_MODELS.replace("class Item", "mapped_column = replacement\nclass Item"),
        DECLARATIVE_MODELS.replace("class Item", "int = replacement\nclass Item"),
        format!("{DECLARATIVE_MODELS}pluginmanager.register(extra)\n"),
    ] {
        check(BASE, &module, ITEM, both);
    }
    let real_fixture =
        "import pytest\n@pytest.fixture(scope='package', autouse=True)\ndef shared(): yield\n";
    check(
        "",
        DECLARATIVE_MODELS,
        &format!("{SCHEMA}{real_fixture}"),
        &["tests/pkg"],
    );
    check(
        BASE,
        ORDINARY_MODEL,
        &format!("{ITEM}pytest_plugins = ['unknown']\n"),
        both,
    );

    write_repo_file(
        root,
        "domain/__init__.py",
        "from extra import install\ninstall()\n",
    );
    check(BASE, ORDINARY_MODEL, ITEM, both);
    check("", DECLARATIVE_MODELS, SCHEMA, both);
    write_repo_file(root, "domain/__init__.py", "");
    write_repo_file(root, "domain/parent.py", BASE);
    check(BASE, ORDINARY_MODEL, ITEM, both);
    check(
        BASE,
        &ORDINARY_MODEL.replace("from parent", "from .parent"),
        ITEM,
        &[],
    );
    write_repo_file(root, "sqlalchemy/__init__.py", "");
    check("", DECLARATIVE_MODELS, SCHEMA, both);
}

#[tokio::test]
async fn class_startup_keeps_impact_and_execution_on_the_changed_consumer() {
    use pyrn_runner::{ConfidenceTier, UnifiedRunOptions, execute_unified_run};

    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();
    let events = cache.path().join("lifecycle.log");
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(root, "tests/conftest.py", "from models import Item\n");
    write_repo_file(root, "parent.py", "class Base: pass\n");
    write_repo_file(root, "models.py", ORDINARY_MODEL);
    write_repo_file(root, "utility.py", "def ok(): return True\n");
    write_repo_file(
        root,
        "tests/test_one.py",
        "import utility\ndef test_one(): assert utility.ok()\n",
    );
    write_repo_file(root, "tests/test_two.py", "def test_two(): pass\n");
    for args in [["init", "-q"], ["add", "."]] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(root)
                .status()
                .unwrap()
                .success()
        );
    }
    let opts = UnifiedRunOptions {
        run: RunConfig {
            project_root: root.to_owned(),
            python_exe: python,
            workers: Some(2),
            role: SlotRole::Verify,
            tier: ConfidenceTier::StrictImpacted,
            cache_dir: Some(cache.path().to_owned()),
            env_overrides: BTreeMap::from([(
                "LIFECYCLE_LOG".to_owned(),
                events.to_string_lossy().into_owned(),
            )]),
            ..RunConfig::default()
        },
        tia: true,
        cache: true,
        changed_files: vec!["utility.py".to_owned()],
        ..UnifiedRunOptions::default()
    };
    let result = execute_unified_run(&opts).await.unwrap();
    assert_eq!(result.impact.as_ref().unwrap().impacted_test_files, 1);
    assert_eq!(
        result.report.verdict,
        ExecVerdict::Pass,
        "{:?}",
        result.report
    );
    assert_eq!(result.report.passed, 1, "{:?}", result.report);
    assert_eq!(
        result.report.results[0].nodeid,
        "tests/test_one.py::test_one"
    );
    let replay = execute_unified_run(&opts).await.unwrap();
    assert_eq!(replay.report.tests_cached, 1, "{:?}", replay.report);
    assert_eq!(replay.report.results.len(), 1);

    // A base that installs a package fixture during class construction must
    // restore sibling expansion, even after an earlier independent cache hit.
    write_repo_file(
        root,
        "parent.py",
        r#"class Base:
    def __init_subclass__(cls):
        import os
        import sys
        import pytest
        from pathlib import Path

        @pytest.fixture(scope="package", autouse=True)
        def shared():
            with Path(os.environ["LIFECYCLE_LOG"]).open("a") as log:
                log.write("setup\n")
                yield
                log.write("teardown\n")

        sys.modules["tests.conftest"].shared = shared
"#,
    );
    let grouped = execute_unified_run(&opts).await.unwrap();
    assert_eq!(grouped.report.passed, 2, "{:?}", grouped.report);
    assert_eq!(grouped.report.tests_cached, 0);
    assert_eq!(read_events(&events), ["setup", "teardown"]);
}

#[tokio::test]
async fn class_startup_declarative_session_schema_is_independent_per_worker() {
    let Some(python) = find_test_python().filter(|python| {
        Command::new(python)
            .args([
                "-B",
                "-c",
                "import pytest; from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column",
            ])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }) else {
        assert!(
            std::env::var_os("PYRN_REQUIRE_SQLALCHEMY_TESTS").is_none(),
            "required pytest and SQLAlchemy 2 test environment is unavailable"
        );
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    let ready = root.join("ready");
    fs::create_dir(&ready).unwrap();
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(
        root,
        "models.py",
        &format!("{DECLARATIVE_MODELS}    owner: Mapped[str] = mapped_column(nullable=False)\n"),
    );
    write_repo_file(
        root,
        "tests/conftest.py",
        r#"import os
import time
from pathlib import Path
import pytest
from models import Base, Item

@pytest.fixture(scope="session")
def schema():
    from sqlalchemy import create_engine
    worker = os.environ["PYRN_WORKER_ID"]
    engine = create_engine("sqlite://")
    try:
        Base.metadata.create_all(engine)
        with engine.begin() as conn:
            conn.execute(Item.__table__.insert(), {"owner": worker})
        # Require both live sessions before either worker can drain the queue.
        ready = Path(__file__).resolve().parents[1] / "ready"
        (ready / worker).touch(exist_ok=False)
        deadline = time.monotonic() + 10
        while len(list(ready.iterdir())) < 2:
            if time.monotonic() >= deadline:
                pytest.fail(f"{worker} never saw a second schema owner")
            time.sleep(0.01)
        yield engine
    finally:
        engine.dispose()
"#,
    );
    for i in 0..6 {
        write_repo_file(
            root,
            &format!("tests/test_schema_{i}.py"),
            r#"import os

def test_schema(schema):
    with schema.connect() as conn:
        owner = conn.exec_driver_sql("SELECT owner FROM items").scalar_one()
        assert owner == os.environ["PYRN_WORKER_ID"]
"#,
        );
    }
    let report = execute_cold_run(&RunConfig {
        project_root: root.to_owned(),
        python_exe: python,
        workers: Some(2),
        test_timeout_secs: 30,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(report.exit_code, 0, "{report:?}");
    assert_eq!(report.passed, 6, "{report:?}");
    assert_eq!(report.worker_restarts, 0, "{report:?}");
    let workers: BTreeSet<_> = report.results.iter().map(|r| &r.worker_id).collect();
    let active: BTreeSet<_> = report
        .worker_stats
        .iter()
        .filter(|worker| worker.tests_run > 0)
        .map(|worker| &worker.worker_id)
        .collect();
    assert_eq!(workers.len(), 2, "{report:?}");
    assert_eq!(active, workers, "{report:?}");
    for worker in workers {
        assert!(ready.join(worker).is_file(), "{report:?}");
    }
}

#[test]
fn application_registration_preserves_independent_package_tests_only_for_plain_apps() {
    use pyrn_runner::discovery::{ExplicitDiscoveryEnv, discover_test_files_with_cache_report};

    const WEB: &str = r#"import os
from pathlib import Path
from fastapi import FastAPI
api = FastAPI()
@api.get('/guide')
async def guide():
    return Path(os.environ['GUIDE']).read_text()
@api.get('/health')
async def health(): return 'ok'
"#;
    const CLI: &str = r#"import os, typer
from pathlib import Path
cli = typer.Typer()
@cli.command()
def guide():
    typer.echo(Path(os.environ['MANUAL']).read_text())
"#;
    const NAMED: &str = "from service.web import api\nfrom service.commands import cli\n";
    const QUALIFIED: &str = "import service.web as web\nimport service.commands as commands\n";
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    for package in ["service", "tests", "tests/pkg"] {
        write_repo_file(root, &format!("{package}/__init__.py"), "");
    }
    write_repo_file(
        root,
        "tests/pkg/test_reader.py",
        "def test_reader(apps): pass\n",
    );
    write_repo_file(root, "tests/pkg/test_other.py", "def test_other(): pass\n");
    let check =
        |web: &str, cli: &str, imports: &str, pythonpath: Option<&str>, expected: &[&str]| {
            write_repo_file(root, "service/web.py", web);
            write_repo_file(root, "service/commands.py", cli);
            let apps = if imports == QUALIFIED {
                "web.api, commands.cli"
            } else {
                "api, cli"
            };
            let source =
                format!("import pytest\n{imports}@pytest.fixture\ndef apps(): return {apps}\n");
            write_repo_file(root, "tests/pkg/conftest.py", &source);
            for disable_shared_discovery_cache in [false, true] {
                let files = discover_test_files_with_cache_report(
                    root,
                    &[],
                    None,
                    &pyrn_core::PyrnConfig::default(),
                    &DiscoveryOptions::default(),
                    &ExplicitDiscoveryEnv {
                        pythonpath,
                        disable_shared_discovery_cache,
                        disable_plugin_autoload: true,
                        disable_plugin_cache: true,
                        ..ExplicitDiscoveryEnv::default()
                    },
                )
                .unwrap()
                .files;
                assert_eq!(files.len(), 2);
                for file in files {
                    assert_eq!(
                        file.package_fixture_roots, expected,
                        "{web}\n{cli}\n{source}"
                    );
                }
            }
        };
    check(WEB, CLI, NAMED, None, &[]);
    check(WEB, CLI, QUALIFIED, None, &[]);
    check(
        &format!(
            "'A small service.'\nfrom __future__ import annotations\n{}",
            WEB.replace("guide()", "guide(name: str = 'index') -> str")
        ),
        &CLI.replace("guide()", "guide(verbose: bool = False) -> None"),
        NAMED,
        None,
        &[],
    );
    check(
        &WEB.replace("from fastapi import FastAPI", "import fastapi")
            .replace("= FastAPI()", "= fastapi.FastAPI()"),
        &CLI.replace("import os, typer", "import os\nfrom typer import Typer")
            .replace("= typer.Typer()", "= Typer()")
            .replace("typer.echo", "print"),
        NAMED,
        None,
        &[],
    );
    let both = &["tests", "tests/pkg"];
    for web in [
        WEB.replace("FastAPI()", "FastAPI(lifespan=install())"),
        WEB.replace("'/guide'", "register()"),
        WEB.replace("guide()", "guide() -> 'register()'"),
        WEB.replace("guide()", "guide(name: Custom)"),
        WEB.replace("guide()", "guide(name: 'str')"),
        WEB.replace("api = FastAPI()", "str = FastAPI()")
            .replace("@api.get", "@str.get")
            .replace("guide()", "guide(name: str)"),
        WEB.replace("guide()", "guide(value=register())"),
        WEB.replace("@api.get", "@other.get"),
        WEB.replace("@api.get", "@custom\n@api.get"),
        WEB.replace("api =", "FastAPI = replacement\napi ="),
        WEB.replace("api =", "from project import FastAPI\napi ="),
        WEB.replace("api =", "from helpers import *\napi ="),
        WEB.replace(
            "@api.get('/health')",
            "api.get = custom\n@api.get('/health')",
        ),
        format!("{WEB}pluginmanager.register(extra)\n"),
    ] {
        check(&web, CLI, NAMED, None, both);
    }
    check(
        WEB,
        &CLI.replace("command()", "command(name=install())"),
        QUALIFIED,
        None,
        both,
    );
    let fixture = "@pytest.fixture(scope='package', autouse=True)\ndef shared(): yield\n";
    check(WEB, CLI, &format!("{NAMED}{fixture}"), None, &["tests/pkg"]);
    check(
        WEB,
        CLI,
        &format!("{NAMED}pytest_plugins = ['unknown']\n"),
        None,
        both,
    );
    write_repo_file(
        root,
        "service/__init__.py",
        "import fastapi\nfrom project import replacement\nfastapi.FastAPI = replacement\n",
    );
    check(WEB, CLI, NAMED, None, both);
    write_repo_file(
        root,
        "service/__init__.py",
        "# No import-time registration\n",
    );
    check(WEB, CLI, NAMED, None, &[]);
    let external = tempfile::tempdir().unwrap();
    write_repo_file(external.path(), "typer.py", "class Typer: pass\n");
    check(WEB, CLI, QUALIFIED, external.path().to_str(), both);
    write_repo_file(root, "fastapi/__init__.py", "class FastAPI: pass\n");
    check(WEB, CLI, NAMED, None, both);
}

#[test]
fn non_fixture_imports_only_relax_exact_external_package_bindings() {
    use pyrn_core::PyrnConfig;
    use pyrn_runner::discovery::{ExplicitDiscoveryEnv, discover_test_files_with_cache_report};

    const IMPORT: &str = "from widget_sdk.client import Client as Widget\n";
    const FIXTURE: &str = "import pytest\n@pytest.fixture(scope='package', autouse=True)\ndef Client():\n    yield 1\n";
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(root, "tests/test_a.py", "def test_a(): pass\n");
    write_repo_file(root, "tests/test_b.py", "def test_b(): pass\n");
    write_repo_file(
        root,
        ".pyrn.toml",
        "[runner]\nnon_fixture_imports = ['widget_sdk.client.Client']\n",
    );
    let cfg = PyrnConfig::try_load_from_dir(root).unwrap();
    let check = |config: &PyrnConfig, source: &str, pythonpath: Option<&str>, units: usize| {
        write_repo_file(root, "tests/conftest.py", source);
        for disable_shared_discovery_cache in [false, true] {
            let files = discover_test_files_with_cache_report(
                root,
                &[],
                None,
                config,
                &DiscoveryOptions::default(),
                &ExplicitDiscoveryEnv {
                    pythonpath,
                    disable_plugin_autoload: true,
                    disable_plugin_cache: true,
                    disable_shared_discovery_cache,
                    ..ExplicitDiscoveryEnv::default()
                },
            )
            .unwrap()
            .files;
            assert_eq!(files.len(), 2);
            for file in &files {
                assert_eq!(
                    file.package_fixture_roots.is_empty(),
                    units == 2,
                    "{source}"
                );
                assert!(
                    file.has_module_fixture,
                    "retain module lifetime for {source}"
                );
            }
            let (_, hermetic, sqlite) =
                AffinityWorkQueue::build(&files, &TimingHistory::default(), 2, false, None, None);
            assert_eq!(hermetic + sqlite, units, "{source}");
        }
    };

    // A candidate checkout cannot opt itself in when discovery received a trusted base config.
    check(&PyrnConfig::default(), IMPORT, None, 1);
    check(&cfg, IMPORT, None, 2);
    check(&cfg, "from widget_sdk.client import Client\n", None, 2);
    for source in [
        "from widget_sdk.client import Other as Client\n",
        "from widget_sdk.client import Client, Other\n",
        "from widget_sdk.client import Client as pytest_plugins\n",
        "from widget_sdk.client import *\n",
        "from .widget_sdk.client import Client\n",
        "from widget_sdk.client import Client\npytest_plugins = ['unknown_plugin']\n",
        "from widget_sdk.client import Client\nClient()\n",
    ] {
        check(&cfg, source, None, 1);
    }
    check(&cfg, &format!("{IMPORT}{FIXTURE}"), None, 1);
    let external = tempfile::tempdir().unwrap();
    write_repo_file(external.path(), "widget_sdk/client.py", FIXTURE);
    check(&cfg, IMPORT, Some(external.path().to_str().unwrap()), 1);
    write_repo_file(root, "widget_sdk/client.py", FIXTURE);
    check(&cfg, IMPORT, None, 1);
}

#[test]
fn non_fixture_imports_reject_patterns_and_invalid_names() {
    let repo = tempfile::tempdir().unwrap();
    for name in [
        "",
        "Client",
        ".module.Client",
        "sdk.*",
        "sdk..Client",
        "sdk.1",
    ] {
        write_repo_file(
            repo.path(),
            ".pyrn.toml",
            &format!("[runner]\nnon_fixture_imports = ['sdk.Client', '{name}']\n"),
        );
        let error = pyrn_core::PyrnConfig::try_load_from_dir(repo.path()).unwrap_err();
        assert!(error.to_string().contains("non_fixture_imports"));
    }
}

#[test]
fn issue_216_non_literal_autouse_external_non_fixtures_and_value_class_params() {
    let discover_pkg = |conftest_src: &str, extra_files: &[(&str, &str)]| -> Vec<Vec<String>> {
        let tmp = tempfile::tempdir().expect("tmp issue_216");
        write_repo_file(tmp.path(), "tests/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/__init__.py", "");
        write_repo_file(tmp.path(), "tests/pkg/conftest.py", conftest_src);
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_a.py",
            "def test_a(): assert True\n",
        );
        write_repo_file(
            tmp.path(),
            "tests/pkg/test_b.py",
            "def test_b(): assert True\n",
        );
        for &(rel, body) in extra_files {
            write_repo_file(tmp.path(), rel, body);
        }
        let (discovered, _) = discover_test_files_with_options(
            tmp.path(),
            &[],
            None,
            &pyrn_core::PyrnConfig::default(),
            &DiscoveryOptions::default(),
        )
        .expect("discover issue_216");
        assert_eq!(discovered.len(), 2);
        discovered
            .into_iter()
            .map(|f| f.package_fixture_roots)
            .collect()
    };

    // --- Positive (parallel) cases ---
    let parallel_cases: &[(&str, &str)] = &[
        (
            "starlette_blockbuster_and_non_literal_autouse_fn_fixture",
            "import pytest\ntry:\n    from blockbuster import BlockBuster, BlockBusterFunction\nexcept ImportError:\n    HAS_BLOCKBUSTER = False\nelse:\n    HAS_BLOCKBUSTER = True\n\n@pytest.fixture(autouse=HAS_BLOCKBUSTER)\ndef blockbuster():\n    yield\n",
        ),
        (
            "fastapi_opentelemetry_sdk_imports",
            "import pytest\nfrom opentelemetry.sdk._logs import LoggerProvider\nfrom opentelemetry.sdk.metrics import MeterProvider\nfrom opentelemetry.sdk.trace import TracerProvider\nfrom opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter\n\n@pytest.fixture\ndef telemetry():\n    return TracerProvider, MeterProvider, LoggerProvider, InMemorySpanExporter\n",
        ),
        (
            "pydantic_core_hypothesis_profile_and_pure_value_class_params",
            "from __future__ import annotations as _annotations\nimport os\nimport sys\nimport hypothesis\nimport pytest\n\nhypothesis.settings.register_profile('fast', max_examples=2)\nhypothesis.settings.load_profile(os.getenv('HYPOTHESIS_PROFILE', 'fast'))\n\ndef pytest_collection_finish(session):\n    _ = list(sys.modules.values())\n\nclass StrictModeType:\n    def __init__(self, schema: bool, extra: bool):\n        assert schema or extra\n        self.schema = schema\n        self.validator_args = {'strict': True} if extra else {}\n\n@pytest.fixture(\n    params=[\n        StrictModeType(schema=True, extra=False),\n        StrictModeType(schema=False, extra=True),\n    ],\n    ids=['strict-schema', 'strict-extra'],\n)\ndef strict_mode_type(request) -> StrictModeType:\n    return request.param\n",
        ),
    ];
    for &(label, src) in parallel_cases {
        for roots in discover_pkg(src, &[]) {
            assert!(
                roots.is_empty(),
                "{label}: expected parallel discovery, got {roots:?}"
            );
        }
    }

    // --- Negative (fail-closed) cases ---
    let pkg_only: Vec<String> = vec!["tests/pkg".to_owned()];
    let all_encl: Vec<String> = vec!["tests".to_owned(), "tests/pkg".to_owned()];

    type FailClosedCase<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], &'a [String]);
    let fail_closed_cases: &[FailClosedCase<'_>] = &[
        (
            "non_literal_autouse_on_package_scope_still_groups",
            "import pytest\nFLAG = True\n@pytest.fixture(scope='package', autouse=FLAG)\ndef pkg_bb():\n    yield\n",
            &[],
            &pkg_only,
        ),
        (
            "dynamic_scope_with_non_literal_autouse_still_groups",
            "import pytest\nDYN_SCOPE = 'package'\nFLAG = True\n@pytest.fixture(scope=DYN_SCOPE, autouse=FLAG)\ndef dyn_bb():\n    yield\n",
            &[],
            &pkg_only,
        ),
        (
            "unknown_optional_try_import_stays_fail_closed",
            "try:\n    from unknown_optional_pkg import Guard\nexcept ImportError:\n    pass\n",
            &[],
            &pkg_only,
        ),
        (
            "blockbuster_module_level_call_fails_closed",
            "from blockbuster import BlockBuster\nBlockBuster('app')\n",
            &[],
            &all_encl,
        ),
        (
            "blockbuster_in_pytest_configure_fails_closed",
            "from blockbuster import BlockBuster\ndef pytest_configure(config):\n    BlockBuster('app')\n",
            &[],
            &all_encl,
        ),
        (
            "blockbuster_wildcard_import_fails_closed",
            "from blockbuster import *\n",
            &[],
            &all_encl,
        ),
        (
            "blockbuster_in_repo_shadow_package_fixture_groups",
            "from blockbuster import pkg_fx\n",
            &[(
                "blockbuster.py",
                "import pytest\n@pytest.fixture(scope='package', autouse=True)\ndef pkg_fx():\n    yield 1\n",
            )],
            &pkg_only,
        ),
        (
            "opentelemetry_non_sdk_subpackage_stays_fail_closed",
            "from opentelemetry.custom_ext import mystery_fixture\n",
            &[],
            &pkg_only,
        ),
        (
            "opentelemetry_sdk_in_repo_shadow_package_fixture_groups",
            "from opentelemetry.sdk.trace import pkg_fx\n",
            &[
                ("opentelemetry/__init__.py", ""),
                ("opentelemetry/sdk/__init__.py", ""),
                (
                    "opentelemetry/sdk/trace.py",
                    "import pytest\n@pytest.fixture(scope='package', autouse=True)\ndef pkg_fx():\n    yield 1\n",
                ),
            ],
            &pkg_only,
        ),
        (
            "hypothesis_non_benign_arg_call_fails_closed",
            "import hypothesis\ndef evil():\n    return 'fast'\nhypothesis.settings.load_profile(evil())\n",
            &[],
            &all_encl,
        ),
        (
            "hypothesis_other_method_fails_closed",
            "import hypothesis\nhypothesis.other_api()\n",
            &[],
            &all_encl,
        ),
        (
            "hypothesis_rebound_alias_fails_closed",
            "import hypothesis\nhypothesis = object()\nhypothesis.settings.load_profile('fast')\n",
            &[],
            &all_encl,
        ),
        (
            "hypothesis_in_repo_shadow_fails_closed",
            "import hypothesis\nhypothesis.settings.load_profile('fast')\n",
            &[(
                "hypothesis.py",
                "class _S:\n    @staticmethod\n    def load_profile(name):\n        pass\nsettings = _S()\n",
            )],
            &all_encl,
        ),
        (
            "value_class_mutates_non_self_attr_fails_closed",
            "import pytest\nclass Bad:\n    def __init__(self, target):\n        target.fx = 1\n@pytest.fixture(params=[Bad(None)])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_rebinds_self_fails_closed",
            "import pytest\nclass Bad:\n    def __init__(self, target):\n        self = target\n        self.fx = 1\n@pytest.fixture(params=[Bad(None)])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_mutates_dunder_attr_fails_closed",
            "import pytest\nclass Bad:\n    def __init__(self):\n        self.__class__ = object\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_with_base_or_metaclass_fails_closed",
            "import pytest\nclass Bad(object):\n    def __init__(self):\n        self.x = 1\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_with_staticmethod_init_fails_closed",
            "import pytest\nclass Bad:\n    @staticmethod\n    def __init__(target):\n        target.x = 1\n@pytest.fixture(params=[Bad(None)])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_with_class_body_attr_mutation_fails_closed",
            "import pytest\nclass Bad:\n    self.x = 1\n    def __init__(self):\n        self.y = 2\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_rebound_later_fails_closed",
            "import pytest\nclass Bad:\n    def __init__(self):\n        self.x = 1\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\nBad = object\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_redefined_later_fails_closed",
            "import pytest\nclass Bad:\n    def __init__(self):\n        self.x = 1\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\nclass Bad:\n    def __init__(self):\n        pass\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_non_benign_call_in_init_fails_closed",
            "import pytest\ndef side_effect():\n    return 1\nclass Bad:\n    def __init__(self):\n        self.x = side_effect()\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "value_class_global_stmt_fails_closed",
            "import pytest\nclass Bad:\n    def __init__(self):\n        global G\n        G = 1\n@pytest.fixture(params=[Bad()])\ndef fx(request):\n    return request.param\n",
            &[],
            &all_encl,
        ),
        (
            "inline_snapshot_custom_class_fails_closed",
            "class InlineSnapshotCustom:\n    pass\n",
            &[],
            &all_encl,
        ),
        (
            "inline_snapshot_custom_from_import_fails_closed",
            "from math import sqrt as InlineSnapshotCustom\n",
            &[],
            &all_encl,
        ),
        (
            "inline_snapshot_custom_import_alias_fails_closed",
            "import math as InlineSnapshotCustom\n",
            &[],
            &all_encl,
        ),
        (
            "inline_snapshot_custom_assign_fails_closed",
            "InlineSnapshotCustom = object\n",
            &[],
            &all_encl,
        ),
        (
            "drf_style_opaque_pytest_configure_stays_fail_closed",
            "import dj_database_url\nfrom django.core import management\ndef pytest_configure(config):\n    _ = dj_database_url.config()\n    management.call_command('collectstatic', verbosity=0)\n",
            &[],
            &all_encl,
        ),
    ];

    for &(label, src, extra, expected) in fail_closed_cases {
        for roots in discover_pkg(src, extra) {
            assert_eq!(
                &roots, expected,
                "{label}: expected fail-closed roots {expected:?}, got {roots:?}"
            );
        }
    }
}

#[tokio::test]
async fn empty_and_clean_nested_conftests_do_not_block_runtime_ungrouping() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();
    let log_file = root.join("pkg_events.log");

    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(
        root,
        "tests/conftest.py",
        "def build(): return 1\nVALUE = build()\n",
    );

    // 1. Empty nested conftest.py must not block ungrouping when not pre-loaded at LCA.
    write_repo_file(root, "tests/empty_sub/__init__.py", "");
    write_repo_file(root, "tests/empty_sub/conftest.py", "");
    for name in ["e1", "e2"] {
        write_repo_file(
            root,
            &format!("tests/empty_sub/test_{name}.py"),
            "def test_ok(): assert True\n",
        );
    }

    // 2. Statically clean nested conftest.py (function-scoped fixture only) must not block ungrouping.
    write_repo_file(root, "tests/clean_sub/__init__.py", "");
    write_repo_file(
        root,
        "tests/clean_sub/conftest.py",
        "import pytest\n\n@pytest.fixture\ndef clean_val():\n    return 42\n",
    );
    for name in ["c1", "c2"] {
        write_repo_file(
            root,
            &format!("tests/clean_sub/test_{name}.py"),
            "def test_clean(clean_val): assert clean_val == 42\n",
        );
    }

    // 3. Real scope="package" fixture in a sibling package must remain properly grouped.
    write_repo_file(root, "tests/pkg_sub/__init__.py", "");
    write_repo_file(
        root,
        "tests/pkg_sub/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[2] / "pkg_events.log"
count = 0

@pytest.fixture(scope="package", autouse=True)
def real_pkg_fixture():
    global count
    count += 1
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"setup:{count}\n")
    yield count
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write(f"teardown:{count}\n")
"#,
    );
    for name in ["p1", "p2"] {
        write_repo_file(
            root,
            &format!("tests/pkg_sub/test_{name}.py"),
            "def test_pkg(real_pkg_fixture): assert real_pkg_fixture == 1\n",
        );
    }

    let report = execute_cold_run(&RunConfig {
        project_root: root.to_owned(),
        python_exe: python,
        workers: Some(4),
        cache_dir: Some(cache.path().to_owned()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
    assert_eq!(report.passed, 6, "{report:?}");
    assert_eq!(report.workers_requested, 4, "{report:?}");
    let schedule = report.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(schedule.package_grouped_files, 2, "{schedule:?}");
    assert_eq!(schedule.scheduled_units, 5, "{schedule:?}");
    assert_eq!(
        schedule.package_fixture_roots,
        vec!["tests/pkg_sub".to_owned()],
        "{schedule:?}"
    );
    assert_eq!(
        read_events(&log_file),
        vec!["setup:1".to_owned(), "teardown:1".to_owned()]
    );
}

#[tokio::test]
async fn third_party_plugin_registered_in_configure_or_sessionstart_allows_ungrouping_while_dangerous_hooks_veto()
 {
    let Some(python) = find_test_python() else {
        return;
    };

    // Part A: Third-party plugin registering benign helper objects in both pytest_configure
    // and pytest_sessionstart, combined with an empty nested conftest.py, must ungroup.
    {
        let repo = tempfile::tempdir().unwrap();
        let ext = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = repo.path();

        write_repo_file(
            ext.path(),
            "benign_third_party.py",
            r#"import pytest

def _opaque_boot():
    return "ok"

_BOOT = _opaque_boot()

class _ConfigureHelper:
    @pytest.fixture
    def helper_value(self):
        return _BOOT

    def pytest_runtest_setup(self, item):
        pass

class _SessionHelper:
    def pytest_runtest_logreport(self, report):
        pass

def pytest_configure(config):
    config.pluginmanager.register(_ConfigureHelper(), "benign-configure-helper")

def pytest_sessionstart(session):
    session.config.pluginmanager.register(_SessionHelper())
"#,
        );
        write_repo_file(
            root,
            "pytest.ini",
            "[pytest]\naddopts = -p benign_third_party\n",
        );
        write_repo_file(root, "tests/__init__.py", "");
        write_repo_file(root, "tests/sub/__init__.py", "");
        write_repo_file(root, "tests/sub/conftest.py", "");
        for rel in [
            "tests/test_root.py",
            "tests/sub/test_a.py",
            "tests/sub/test_b.py",
        ] {
            write_repo_file(
                root,
                rel,
                "def test_ok(helper_value): assert helper_value == 'ok'\n",
            );
        }

        let report = execute_cold_run(&RunConfig {
            project_root: root.to_owned(),
            python_exe: python.clone(),
            workers: Some(2),
            cache_dir: Some(cache.path().to_owned()),
            env_overrides: BTreeMap::from([
                ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
                (
                    "PYTHONPATH".into(),
                    ext.path().to_string_lossy().into_owned(),
                ),
            ]),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
        assert_eq!(report.passed, 3, "{report:?}");
        assert_eq!(report.workers_requested, 2, "{report:?}");
        let schedule = report.schedule_diagnostics.as_ref().unwrap();
        assert_eq!(schedule.package_grouped_files, 0, "{schedule:?}");
        assert_eq!(schedule.scheduled_units, 3, "{schedule:?}");
    }

    // Part B: Third-party plugin registering a helper with pytest_generate_tests during
    // pytest_configure can promote fixtures to package scope dynamically and MUST veto.
    {
        let repo = tempfile::tempdir().unwrap();
        let ext = tempfile::tempdir().unwrap();
        let cache = tempfile::tempdir().unwrap();
        let root = repo.path();
        let log_file = root.join("gen_events.log");

        write_repo_file(
            ext.path(),
            "dynamic_gen_plugin.py",
            r#"class _GeneratorHelper:
    def pytest_generate_tests(self, metafunc):
        if "shared" in metafunc.fixturenames:
            metafunc.parametrize("shared", [7], indirect=True, scope="package")

def pytest_configure(config):
    config.pluginmanager.register(_GeneratorHelper(), "dynamic-gen-helper")
"#,
        );
        write_repo_file(
            root,
            "pytest.ini",
            "[pytest]\naddopts = -p dynamic_gen_plugin\n",
        );
        write_repo_file(root, "tests/__init__.py", "");
        write_repo_file(
            root,
            "tests/conftest.py",
            r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[1] / "gen_events.log"
def build(): return 1
VAL = build()

@pytest.fixture
def shared(request):
    assert request.scope == "package"
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("setup\n")
    yield request.param
    with LOG.open("a", encoding="utf-8") as fh:
        fh.write("teardown\n")
"#,
        );
        for name in ["a", "b"] {
            write_repo_file(
                root,
                &format!("tests/test_{name}.py"),
                "def test_shared(shared): assert shared == 7\n",
            );
        }

        let report = execute_cold_run(&RunConfig {
            project_root: root.to_owned(),
            python_exe: python,
            workers: Some(2),
            cache_dir: Some(cache.path().to_owned()),
            env_overrides: BTreeMap::from([
                ("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into()),
                (
                    "PYTHONPATH".into(),
                    ext.path().to_string_lossy().into_owned(),
                ),
            ]),
            test_timeout_secs: 20,
            ..RunConfig::default()
        })
        .await
        .unwrap();
        assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
        assert_eq!(report.passed, 2, "{report:?}");
        assert_eq!(report.workers_requested, 1, "{report:?}");
        let schedule = report.schedule_diagnostics.as_ref().unwrap();
        assert_eq!(schedule.package_grouped_files, 2, "{schedule:?}");
        assert_eq!(
            read_events(&log_file),
            vec!["setup".to_owned(), "teardown".to_owned()]
        );
    }
}

#[tokio::test]
async fn mixed_serial_external_and_package_grouped_files_verify_and_ungroup_safely() {
    let Some(python) = find_test_python() else {
        return;
    };
    let repo = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = repo.path();

    write_repo_file(
        root,
        ".pyrn.toml",
        "[runner]\nserial_markers = [\"serial\"]\n",
    );
    write_repo_file(
        root,
        "pytest.ini",
        "[pytest]\nmarkers =\n    serial: serial external test\n",
    );
    write_repo_file(root, "tests/__init__.py", "");
    write_repo_file(
        root,
        "tests/conftest.py",
        "def build(): return 1\nVALUE = build()\n",
    );
    write_repo_file(
        root,
        "tests/test_serial.py",
        "import pytest\n\n@pytest.mark.serial\ndef test_serial():\n    assert True\n",
    );
    for name in ["a", "b", "c"] {
        write_repo_file(
            root,
            &format!("tests/test_{name}.py"),
            "def test_ok(): assert True\n",
        );
    }

    // 1. One SerialExternal file must not prevent independent sibling files from ungrouping.
    let report = execute_cold_run(&RunConfig {
        project_root: root.to_owned(),
        python_exe: python.clone(),
        workers: Some(3),
        cache_dir: Some(cache.path().to_owned()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(report.verdict, ExecVerdict::Pass, "{report:?}");
    assert_eq!(report.passed, 4, "{report:?}");
    let schedule = report.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(schedule.package_grouped_files, 0, "{schedule:?}");
    assert_eq!(schedule.scheduled_units, 4, "{schedule:?}");
    assert_eq!(schedule.serial_external_files, 1, "{schedule:?}");
    assert!(
        report.workers_requested >= 2,
        "expected parallel workers for ungrouped non-serial files: {report:?}"
    );

    // 2. When runtime verification finds a real dynamically created package fixture, all
    // files (including the SerialExternal file) stay grouped on the serial lane cleanly.
    let log_file = root.join("serial_pkg.log");
    write_repo_file(
        root,
        "tests/conftest.py",
        r#"import pathlib
import pytest

LOG = pathlib.Path(__file__).resolve().parents[1] / "serial_pkg.log"

def _make():
    @pytest.fixture(scope="package", autouse=True)
    def shared():
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write("setup\n")
        yield 1
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write("teardown\n")
    return shared

shared = _make()
"#,
    );
    let grouped = execute_cold_run(&RunConfig {
        project_root: root.to_owned(),
        python_exe: python,
        workers: Some(3),
        cache_dir: Some(cache.path().to_owned()),
        env_overrides: [("PYTEST_DISABLE_PLUGIN_AUTOLOAD".into(), "1".into())].into(),
        test_timeout_secs: 20,
        ..RunConfig::default()
    })
    .await
    .unwrap();
    assert_eq!(grouped.verdict, ExecVerdict::Pass, "{grouped:?}");
    assert_eq!(grouped.passed, 4, "{grouped:?}");
    let grouped_schedule = grouped.schedule_diagnostics.as_ref().unwrap();
    assert_eq!(grouped_schedule.scheduled_units, 1, "{grouped_schedule:?}");
    assert_eq!(
        grouped_schedule.package_grouped_files, 4,
        "{grouped_schedule:?}"
    );
    assert_eq!(
        read_events(&log_file),
        vec!["setup".to_owned(), "teardown".to_owned()]
    );
}
