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
fn cli_plan_renders_bottlenecks_only_when_high_fanout_occurs() {
    let repo = tempfile::tempdir().expect("temp repo");
    let root = repo.path();
    fs::create_dir_all(root.join("pkg")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("pyproject.toml"), "[project]\nname = \"demo\"\n").unwrap();
    fs::write(root.join("pkg/__init__.py"), "").unwrap();
    fs::write(root.join("pkg/leaf.py"), "def leaf():\n    return 1\n").unwrap();
    fs::write(
        root.join("pkg/loader.py"),
        "import importlib\ndef load(name):\n    return importlib.import_module(name)\n",
    )
    .unwrap();
    fs::write(
        root.join("tests/test_0.py"),
        "from pkg.leaf import leaf\ndef test_leaf():\n    assert leaf() == 1\n",
    )
    .unwrap();
    for i in 1..5 {
        fs::write(
            root.join(format!("tests/test_{i}.py")),
            format!("def test_ok_{i}():\n    assert {i} > 0\n"),
        )
        .unwrap();
    }

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo_s = root.to_str().unwrap();

    // 1. Healthy selective plan (1/5 files): no Optimization Hints, no JSON bottlenecks key.
    let healthy_plain = Command::new(bin)
        .args([
            "--plain",
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "pkg/leaf.py",
        ])
        .output()
        .expect("healthy plan plain");
    assert_eq!(healthy_plain.status.code(), Some(0));
    let hp_out = String::from_utf8_lossy(&healthy_plain.stdout);
    assert!(
        !hp_out.contains("Optimization Hints"),
        "healthy plan should stay silent:\n{hp_out}"
    );

    let healthy_json = Command::new(bin)
        .args([
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "pkg/leaf.py",
            "--json",
        ])
        .output()
        .expect("healthy plan json");
    assert_eq!(healthy_json.status.code(), Some(0));
    let hj: serde_json::Value = serde_json::from_slice(&healthy_json.stdout).unwrap();
    assert!(
        hj.get("bottlenecks").is_none(),
        "healthy plan JSON must omit bottlenecks: {hj}"
    );

    // 2. Global trigger edit (pyproject.toml): surfaces high_tia_fanout in plain, styled, & JSON.
    let global_plain = Command::new(bin)
        .args([
            "--plain",
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "pyproject.toml",
        ])
        .output()
        .expect("global trigger plain");
    assert_eq!(global_plain.status.code(), Some(0));
    let gp_out = String::from_utf8_lossy(&global_plain.stdout);
    assert!(gp_out.contains("Optimization Hints (1)"), "got:\n{gp_out}");
    assert!(gp_out.contains("high_tia_fanout"), "got:\n{gp_out}");
    assert!(gp_out.contains("WARN"), "got:\n{gp_out}");
    assert!(gp_out.contains("Cause:"), "got:\n{gp_out}");
    assert!(gp_out.contains("Hint:"), "got:\n{gp_out}");
    assert!(
        gp_out.contains("bypass --tia-exclude for soundness"),
        "got:\n{gp_out}"
    );
    assert!(
        !gp_out.contains("--tia-exclude pyproject.toml"),
        "global trigger must not suggest no-op --tia-exclude:\n{gp_out}"
    );
    assert!(
        !gp_out.contains("\x1b["),
        "plain output must not contain ANSI: {gp_out}"
    );

    let global_json = Command::new(bin)
        .args([
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "pyproject.toml",
            "--json",
        ])
        .output()
        .expect("global trigger json");
    assert_eq!(global_json.status.code(), Some(0));
    let gj: serde_json::Value = serde_json::from_slice(&global_json.stdout).unwrap();
    let hints = gj["bottlenecks"].as_array().expect("bottlenecks array");
    assert_eq!(hints.len(), 1, "{gj}");
    assert_eq!(hints[0]["code"], "high_tia_fanout");
    assert_eq!(hints[0]["severity"], "warn");
    assert!(gj["receipt_bytes"].as_u64().unwrap() <= 2048);

    // 3. Dynamic import fan-out across all 5 test files while pkg/leaf.py remains mapped.
    fs::write(
        root.join("tests/test_0.py"),
        "import pkg.loader\nfrom pkg.leaf import leaf\ndef test_leaf():\n    assert leaf() == 1 and pkg.loader is not None\n",
    )
    .unwrap();
    for i in 1..5 {
        fs::write(
            root.join(format!("tests/test_{i}.py")),
            format!("import pkg.loader\ndef test_dyn_{i}():\n    assert pkg.loader is not None\n"),
        )
        .unwrap();
    }
    let dyn_json = Command::new(bin)
        .args([
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "pkg/leaf.py",
            "--json",
        ])
        .output()
        .expect("dynamic import plan json");
    assert_eq!(dyn_json.status.code(), Some(0));
    let dj: serde_json::Value = serde_json::from_slice(&dyn_json.stdout).unwrap();
    let d_hints = dj["bottlenecks"].as_array().expect("dynamic bottlenecks");
    assert_eq!(d_hints.len(), 1, "{dj}");
    assert_eq!(d_hints[0]["code"], "high_tia_fanout");
    assert!(
        d_hints[0]["cause"]
            .as_str()
            .unwrap()
            .contains("pkg/loader.py"),
        "{dj}"
    );
    assert!(
        d_hints[0]["suggestion"]
            .as_str()
            .unwrap()
            .contains("--exempt-dynamic-import pkg/loader.py"),
        "{dj}"
    );

    // 4. Unmapped asset edit triggers unknown_path_policy=full fallback hint.
    fs::create_dir_all(root.join("assets")).unwrap();
    fs::write(root.join("assets/banner.bin"), b"binary").unwrap();
    let unk_json = Command::new(bin)
        .args([
            "plan",
            "--repo",
            repo_s,
            "--changed",
            "assets/banner.bin",
            "--json",
        ])
        .output()
        .expect("unmapped asset plan json");
    assert_eq!(unk_json.status.code(), Some(0));
    let uj: serde_json::Value = serde_json::from_slice(&unk_json.stdout).unwrap();
    let u_hints = uj["bottlenecks"].as_array().expect("unmapped bottlenecks");
    assert_eq!(u_hints.len(), 1, "{uj}");
    assert_eq!(u_hints[0]["code"], "high_tia_fanout");
    assert!(
        u_hints[0]["cause"]
            .as_str()
            .unwrap()
            .contains("unknown_path_policy=full"),
        "{uj}"
    );
    assert!(
        u_hints[0]["suggestion"]
            .as_str()
            .unwrap()
            .contains("--tia-exclude assets/banner.bin"),
        "{uj}"
    );

    // 5. Styled terminal output (FORCE_COLOR=1 without --plain) emits rounded Unicode panel.
    let styled_plan = Command::new(bin)
        .env("FORCE_COLOR", "1")
        .env_remove("NO_COLOR")
        .args(["plan", "--repo", repo_s, "--changed", "pyproject.toml"])
        .output()
        .expect("styled plan");
    assert_eq!(styled_plan.status.code(), Some(0));
    let sp_out = String::from_utf8_lossy(&styled_plan.stdout);
    assert!(sp_out.contains("Optimization Hints (1)"), "got:\n{sp_out}");
    assert!(
        sp_out.contains('╭'),
        "expected rounded panel border:\n{sp_out}"
    );
}

#[test]
fn cli_run_surfaces_serial_collapse_and_high_cas_taint_when_present() {
    let Some(python) = find_test_python() else {
        return;
    };
    let bin = env!("CARGO_BIN_EXE_pyrn");

    // 1. Healthy independent 4-file suite stays silent (and omits JSON bottlenecks).
    let healthy_repo = tempfile::tempdir().expect("healthy repo");
    let healthy_cache = tempfile::tempdir().expect("healthy cache");
    fs::create_dir_all(healthy_repo.path().join("tests")).unwrap();
    for i in 0..4 {
        fs::write(
            healthy_repo.path().join(format!("tests/test_{i}.py")),
            format!("def test_ok_{i}():\n    assert True\n"),
        )
        .unwrap();
    }
    let ok_json = Command::new(bin)
        .args([
            "run",
            "--repo",
            healthy_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            healthy_cache.path().to_str().unwrap(),
            "-w",
            "2",
            "--json",
        ])
        .output()
        .expect("healthy run");
    assert_eq!(ok_json.status.code(), Some(0), "{ok_json:?}");
    let ok_val: serde_json::Value = serde_json::from_slice(&ok_json.stdout).unwrap();
    if let Some(arr) = ok_val.get("bottlenecks").and_then(|v| v.as_array()) {
        // On a very slow CI box, high_startup_overhead could fire if wall >= 2s, but
        // serial_unit_collapse must never fire on 4 independent files.
        assert!(
            arr.iter().all(|h| h["code"] != "serial_unit_collapse"),
            "unexpected serial_unit_collapse on independent suite: {ok_val}"
        );
    }

    // 2. Package-scoped fixture collapses 4 files into 1 unit under -w 4.
    let pkg_repo = tempfile::tempdir().expect("pkg repo");
    let pkg_cache = tempfile::tempdir().expect("pkg cache");
    let json_out_path = pkg_cache.path().join("report.json");
    fs::create_dir_all(pkg_repo.path().join("tests")).unwrap();
    fs::write(pkg_repo.path().join("tests/__init__.py"), "").unwrap();
    fs::write(
        pkg_repo.path().join("tests/conftest.py"),
        "import pytest\n\n@pytest.fixture(scope='package', autouse=True)\ndef pkg_guard():\n    yield 'shared'\n",
    )
    .unwrap();
    for i in 0..4 {
        fs::write(
            pkg_repo.path().join(format!("tests/test_pkg_{i}.py")),
            format!("def test_pkg_{i}():\n    assert True\n"),
        )
        .unwrap();
    }

    let pkg_plain = Command::new(bin)
        .args([
            "--plain",
            "run",
            "--repo",
            pkg_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            pkg_cache.path().to_str().unwrap(),
            "-w",
            "4",
            "--json-out",
            json_out_path.to_str().unwrap(),
        ])
        .output()
        .expect("pkg collapse plain run");
    assert_eq!(pkg_plain.status.code(), Some(0), "{pkg_plain:?}");
    let plain_s = String::from_utf8_lossy(&pkg_plain.stdout);
    assert!(plain_s.contains("Optimization Hints"), "got:\n{plain_s}");
    assert!(plain_s.contains("serial_unit_collapse"), "got:\n{plain_s}");
    assert!(
        plain_s.contains("package-scoped fixture"),
        "got:\n{plain_s}"
    );
    assert!(plain_s.contains("tests/conftest.py:3"), "got:\n{plain_s}");
    assert!(
        !plain_s.contains("\x1b["),
        "got ANSI in --plain:\n{plain_s}"
    );

    let report_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out_path).unwrap()).unwrap();
    let r_hints = report_json["bottlenecks"]
        .as_array()
        .expect("json-out bottlenecks");
    assert_eq!(
        report_json["schedule_diagnostics"]["package_grouping_causes"],
        serde_json::json!(["tests/conftest.py:3 (package-scoped fixture)"])
    );
    assert!(
        r_hints.iter().any(|h| h["code"] == "serial_unit_collapse"),
        "missing serial_unit_collapse in --json-out: {report_json}"
    );

    // A user can inspect the scheduling decision before running a slow suite.
    fs::write(
        pkg_repo.path().join("tests/test_pkg_0.py"),
        "def test_pkg_0(): raise AssertionError('collection must not execute me')\n",
    )
    .unwrap();
    let collected = Command::new(bin)
        .args(["--plain", "run", "--collect-only", "-w", "8", "--repo"])
        .arg(pkg_repo.path())
        .args(["--python", &python, "--cache-dir"])
        .arg(pkg_cache.path())
        .output()
        .expect("inspect package scheduling during collection");
    assert!(collected.status.success(), "{collected:?}");
    let output = String::from_utf8_lossy(&collected.stdout);
    for expected in [
        "1 selected from a budget of 8",
        "4 files, 1 unit",
        "Package grouping",
        "tests/conftest.py:3",
        "test_pkg_0.py::test_pkg_0",
    ] {
        assert!(
            output.contains(expected),
            "missing {expected:?} in {output}"
        );
    }

    // 3. --cache with 6/6 statically tainted tests emits high_cas_taint in --json.
    let taint_repo = tempfile::tempdir().expect("taint repo");
    let taint_cache = tempfile::tempdir().expect("taint cache");
    fs::create_dir_all(taint_repo.path().join("tests")).unwrap();
    fs::write(
        taint_repo.path().join(".pyrn.toml"),
        "[tia]\ntainted_markers = [\"impure\"]\n",
    )
    .unwrap();
    fs::write(
        taint_repo.path().join("pyproject.toml"),
        "[tool.pytest.ini_options]\nmarkers = [\"impure: tainted test\"]\n",
    )
    .unwrap();
    let mut py_src = String::from("import pytest\n\n");
    for i in 0..6 {
        py_src.push_str(&format!(
            "@pytest.mark.impure\ndef test_tainted_{i}():\n    assert {i} >= 0\n\n"
        ));
    }
    fs::write(taint_repo.path().join("tests/test_tainted.py"), py_src).unwrap();

    let taint_json = Command::new(bin)
        .args([
            "run",
            "--repo",
            taint_repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            taint_cache.path().to_str().unwrap(),
            "-w",
            "1",
            "--cache",
            "--json",
        ])
        .output()
        .expect("taint run");
    assert_eq!(taint_json.status.code(), Some(0), "{taint_json:?}");
    let tv: serde_json::Value = serde_json::from_slice(&taint_json.stdout).unwrap();
    assert!(tv["receipt_bytes"].as_u64().unwrap() <= 2048);
    let t_hints = tv["bottlenecks"].as_array().expect("taint bottlenecks");
    let cas_hint = t_hints
        .iter()
        .find(|h| h["code"] == "high_cas_taint")
        .unwrap_or_else(|| panic!("expected high_cas_taint in {tv}"));
    assert_eq!(cas_hint["severity"], "warn");
    assert!(
        cas_hint["cause"]
            .as_str()
            .unwrap()
            .contains("marker:impure"),
        "{cas_hint}"
    );
}

#[test]
fn cli_run_cache_suppresses_high_cas_taint_when_tracing_clears_static_taint() {
    let Some(python) = find_test_python() else {
        return;
    };
    let is_py312_plus = Command::new(&python)
        .args([
            "-c",
            "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !is_py312_plus {
        return;
    }

    let bin = env!("CARGO_BIN_EXE_pyrn");
    let repo = tempfile::tempdir().expect("cleared repo");
    let cache = tempfile::tempdir().expect("cleared cache");
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    let mut py_src = String::from("import subprocess\n\n");
    for i in 0..5 {
        py_src.push_str(&format!(
            "def test_cleared_{i}():\n    if False:\n        subprocess.run(['true'])\n    assert {i} >= 0\n\n"
        ));
    }
    fs::write(repo.path().join("tests/test_cleared.py"), py_src).unwrap();

    // Cold --cache seed run: all 5 tests start statically tainted (`call:subprocess.run`),
    // then PEP 669 + PEP 578 tracing clears and seeds all 5 — no false `high_cas_taint` hint.
    let c1_out = Command::new(bin)
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-w",
            "1",
            "--cache",
            "--json",
        ])
        .output()
        .expect("cache1 run");
    assert_eq!(c1_out.status.code(), Some(0), "{c1_out:?}");
    let c1: serde_json::Value = serde_json::from_slice(&c1_out.stdout).unwrap();
    assert_eq!(c1["receipt"]["tests_tainted"].as_u64(), Some(5), "{c1}");
    assert_eq!(c1["cache_seeded"].as_u64(), Some(5), "{c1}");
    let c1_has_taint_hint = c1
        .get("bottlenecks")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| arr.iter().any(|h| h["code"] == "high_cas_taint"));
    assert!(
        !c1_has_taint_hint,
        "cache1 must not emit high_cas_taint when dynamic tracing cleared and seeded all tests: {c1}"
    );

    // Warm --cache run serves all 5 cached hits and cache status --json marks hits untracked.
    let c2_out = Command::new(bin)
        .args([
            "run",
            "--repo",
            repo.path().to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache.path().to_str().unwrap(),
            "-w",
            "1",
            "--cache",
            "--json",
        ])
        .output()
        .expect("cache2 run");
    assert_eq!(c2_out.status.code(), Some(0), "{c2_out:?}");
    let c2: serde_json::Value = serde_json::from_slice(&c2_out.stdout).unwrap();
    assert_eq!(c2["receipt"]["tests_cached"].as_u64(), Some(5), "{c2}");
    assert_eq!(c2["receipt"]["tests_tainted"].as_u64(), Some(0), "{c2}");

    let status_out = Command::new(bin)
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
        .expect("cache status json");
    assert_eq!(status_out.status.code(), Some(0), "{status_out:?}");
    let status: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(
        status["stats"]["total_entries"].as_i64(),
        Some(5),
        "{status}"
    );
    assert_eq!(status["stats"]["total_hits"].as_i64(), Some(0), "{status}");
    assert_eq!(
        status["stats"]["hits_tracked"].as_bool(),
        Some(false),
        "{status}"
    );

    // `cache prune --json` serializes the same `CacheStats` shape under `remaining_stats`.
    let prune_out = Command::new(bin)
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
            "30",
            "--json",
        ])
        .output()
        .expect("cache prune json");
    assert_eq!(prune_out.status.code(), Some(0), "{prune_out:?}");
    let prune: serde_json::Value = serde_json::from_slice(&prune_out.stdout).unwrap();
    assert_eq!(
        prune["remaining_stats"]["hits_tracked"].as_bool(),
        Some(false),
        "{prune}"
    );
}
