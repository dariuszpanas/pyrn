//! Regression tests for pytest `scope="package"` fixture lifetime across file work units (#117).

use pyrn_runner::discovery::{DiscoveryOptions, discover_test_files_with_options};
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
