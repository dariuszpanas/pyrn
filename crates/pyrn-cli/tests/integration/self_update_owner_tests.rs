//! End-to-end installation-owner and self-update dispatch tests covering real
//! `pip` virtual environments, project-local `uv` environments (`uv-venv` and
//! lockfile-managed `uv-project`), `uv tool` (including custom `UV_TOOL_DIR` /
//! `UV_TOOL_BIN_DIR`), `uvx`, standalone binaries, `uv`-unavailable environments,
//! and the synthetic `site-packages` regression layout from issue #120.

use serde_json::Value;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use crate::run_output_retry_busy;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn test_python() -> String {
    if let Ok(py) = env::var("PYRN_TEST_PYTHON")
        && !py.trim().is_empty()
    {
        return py;
    }
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            return candidate.to_owned();
        }
    }
    panic!("no Python interpreter found (set PYRN_TEST_PYTHON)");
}

fn require_uv() -> String {
    let uv = "uv".to_owned();
    let ok = Command::new(&uv)
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "`uv` must be available on PATH to run real installation-owner integration tests"
    );
    uv
}

fn venv_bin_dir(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv.join("Scripts")
    } else {
        venv.join("bin")
    }
}

fn venv_python(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_bin_dir(venv).join("python.exe")
    } else {
        let py3 = venv_bin_dir(venv).join("python3");
        if py3.exists() {
            py3
        } else {
            venv_bin_dir(venv).join("python")
        }
    }
}

fn venv_pyrn(venv: &Path) -> PathBuf {
    if cfg!(windows) {
        venv_bin_dir(venv).join("pyrn.exe")
    } else {
        venv_bin_dir(venv).join("pyrn")
    }
}

fn normalize_path_for_assert(path: &Path) -> String {
    let resolved = if path.is_dir() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else if let (Some(parent), Some(leaf)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        canon_parent.join(leaf)
    } else {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    };
    let raw = resolved.to_string_lossy();
    let stripped = if cfg!(windows) {
        raw.strip_prefix(r"\\?\").unwrap_or(&raw)
    } else {
        &raw
    };
    let unified = stripped.replace('\\', "/");
    if cfg!(windows) {
        unified.to_ascii_lowercase()
    } else {
        unified
    }
}

fn normalize_text_paths(text: &str) -> String {
    let unified = text.replace('\\', "/");
    if cfg!(windows) {
        unified.to_ascii_lowercase()
    } else {
        unified
    }
}

fn assert_ok(out: &Output, context: &str) {
    assert!(
        out.status.success(),
        "{context} failed (status={}):\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn parse_status_json(out: &Output, context: &str) -> Value {
    assert_ok(out, context);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let root: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("{context} invalid JSON ({e}):\n{stdout}"));
    assert_eq!(root["ok"], true, "{context} ok != true:\n{stdout}");
    assert_eq!(
        root["command"], "self.status",
        "{context} unexpected command:\n{stdout}"
    );
    root["status"].clone()
}

/// Package a real offline `pyrn` wheel containing `src/pyrn/` and the built `pyrn` binary.
fn build_local_wheel(python: &str, out_dir: &Path, version: &str) -> PathBuf {
    let repo = workspace_root();
    let pyrn_bin = Path::new(env!("CARGO_BIN_EXE_pyrn"));
    let wheel_path = out_dir.join(format!("pyrn-{version}-py3-none-any.whl"));
    let builder = r#"
import base64
import hashlib
import os
import sys
import zipfile
from pathlib import Path

repo = Path(sys.argv[1])
bin_path = Path(sys.argv[2])
wheel_path = Path(sys.argv[3])
version = sys.argv[4]
bin_name = "pyrn.exe" if os.name == "nt" else "pyrn"
dist_info = f"pyrn-{version}.dist-info"

entries = []
for py_name in ("__init__.py", "__main__.py", "entrypoint.py"):
    src = repo / "src" / "pyrn" / py_name
    entries.append((f"pyrn/{py_name}", src.read_bytes(), 0o100644))

entries.append((f"pyrn/_bin/{bin_name}", bin_path.read_bytes(), 0o100755))
entries.append((
    f"{dist_info}/METADATA",
    f"Metadata-Version: 2.1\nName: pyrn\nVersion: {version}\n".encode("utf-8"),
    0o100644,
))
entries.append((
    f"{dist_info}/WHEEL",
    b"Wheel-Version: 1.0\nGenerator: pyrn-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    0o100644,
))
entries.append((
    f"{dist_info}/entry_points.txt",
    b"[console_scripts]\npyrn = pyrn.entrypoint:main\n",
    0o100644,
))

record_lines = []
with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for arcname, data, mode in entries:
        info = zipfile.ZipInfo(arcname)
        info.external_attr = (mode & 0xFFFF) << 16
        zf.writestr(info, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        record_lines.append(f"{arcname},sha256={digest},{len(data)}")
    record_lines.append(f"{dist_info}/RECORD,,")
    zf.writestr(f"{dist_info}/RECORD", "\n".join(record_lines) + "\n")
"#;
    let script_path = out_dir.join("build_test_wheel.py");
    fs::write(&script_path, builder).expect("write wheel builder script");
    let out = Command::new(python)
        .args([
            script_path.to_str().unwrap(),
            repo.to_str().unwrap(),
            pyrn_bin.to_str().unwrap(),
            wheel_path.to_str().unwrap(),
            version,
        ])
        .output()
        .expect("run wheel builder");
    assert_ok(&out, "build local test wheel");
    assert!(wheel_path.is_file(), "wheel must exist at {wheel_path:?}");
    wheel_path
}

/// Create a PATH-injectable fake `uv` executable (real native `.exe` shim on Windows and
/// POSIX executable on Unix) that records argv and selected env vars to `$PYRN_FAKE_UV_LOG`.
fn install_fake_uv_recorder(uv: &str, python: &str, root: &Path, uv_cache: &Path) -> PathBuf {
    let fake_wheel_dir = root.join("fake-uv-wheel");
    fs::create_dir_all(&fake_wheel_dir).expect("create fake uv wheel dir");
    let wheel_path = fake_wheel_dir.join("fake_uv-0.1.0-py3-none-any.whl");
    let builder = r#"
import base64
import hashlib
import sys
import zipfile
from pathlib import Path

wheel_path = Path(sys.argv[1])
dist_info = "fake_uv-0.1.0.dist-info"
main_py = (
    "import json, os, sys\n"
    "from pathlib import Path\n"
    "def main():\n"
    "    log_path = Path(os.environ['PYRN_FAKE_UV_LOG'])\n"
    "    payload = {\n"
    "        'argv': sys.argv[1:],\n"
    "        'UV_TOOL_DIR': os.environ.get('UV_TOOL_DIR'),\n"
    "        'UV_TOOL_BIN_DIR': os.environ.get('UV_TOOL_BIN_DIR'),\n"
    "        'PYRN_LAUNCHER_BINARY': os.environ.get('PYRN_LAUNCHER_BINARY'),\n"
    "        'PYRN_LAUNCHER_PYTHON': os.environ.get('PYRN_LAUNCHER_PYTHON'),\n"
    "        'PYRN_LAUNCHER_PREFIX': os.environ.get('PYRN_LAUNCHER_PREFIX'),\n"
    "        'PYRN_LAUNCHER_INSTALLER': os.environ.get('PYRN_LAUNCHER_INSTALLER'),\n"
    "    }\n"
    "    log_path.write_text(json.dumps(payload), encoding='utf-8')\n"
).encode("utf-8")

entries = [
    ("fake_uv/__init__.py", b""),
    ("fake_uv/cli.py", main_py),
    (f"{dist_info}/METADATA", b"Metadata-Version: 2.1\nName: fake-uv\nVersion: 0.1.0\n"),
    (f"{dist_info}/WHEEL", b"Wheel-Version: 1.0\nGenerator: pyrn-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"),
    (f"{dist_info}/entry_points.txt", b"[console_scripts]\nuv = fake_uv.cli:main\n"),
]
record_lines = []
with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for arcname, data in entries:
        zf.writestr(arcname, data)
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
        record_lines.append(f"{arcname},sha256={digest},{len(data)}")
    record_lines.append(f"{dist_info}/RECORD,,")
    zf.writestr(f"{dist_info}/RECORD", "\n".join(record_lines) + "\n")
"#;
    let script_path = fake_wheel_dir.join("build_fake_uv.py");
    fs::write(&script_path, builder).expect("write fake uv builder");
    let build_out = Command::new(python)
        .args([script_path.to_str().unwrap(), wheel_path.to_str().unwrap()])
        .output()
        .expect("build fake uv wheel");
    assert_ok(&build_out, "build fake uv wheel");

    let fake_venv = root.join("fake-uv-venv");
    let mk_venv = Command::new(uv)
        .args([
            "venv",
            fake_venv.to_str().unwrap(),
            "--python",
            python,
            "--offline",
        ])
        .env("UV_CACHE_DIR", uv_cache)
        .output()
        .expect("create fake uv venv");
    assert_ok(&mk_venv, "create fake uv venv");

    let install_out = Command::new(uv)
        .args([
            "pip",
            "install",
            "--offline",
            "--no-deps",
            "--python",
            venv_python(&fake_venv).to_str().unwrap(),
            wheel_path.to_str().unwrap(),
        ])
        .env("UV_CACHE_DIR", uv_cache)
        .output()
        .expect("install fake uv wheel");
    assert_ok(&install_out, "install fake uv wheel");
    venv_bin_dir(&fake_venv)
}

fn no_uv_path(empty_dir: &Path) -> String {
    fs::create_dir_all(empty_dir).expect("create empty PATH dir");
    if cfg!(windows) {
        // Keep System32 for OS DLL/runtime resolution; never contains `uv`.
        let sys32 = env::var("SystemRoot")
            .map(|root| format!(r"{root}\System32"))
            .unwrap_or_else(|_| r"C:\Windows\System32".to_owned());
        format!("{};{sys32}", empty_dir.display())
    } else {
        empty_dir.display().to_string()
    }
}

fn clean_canonical_dir(path: &Path) -> PathBuf {
    let canon = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if cfg!(windows) {
        let raw = canon.to_string_lossy();
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
    }
    canon
}

fn venv_python_prefix_for_assert(venv: &Path) -> String {
    let bin = normalize_path_for_assert(&venv_bin_dir(venv));
    if cfg!(windows) {
        format!("{bin}/python.exe")
    } else {
        format!("{bin}/python")
    }
}

fn assert_is_venv_python(candidate: &Path, venv: &Path) {
    assert!(
        candidate.is_file(),
        "expected python executable to exist: {candidate:?}"
    );
    let expected_bin = normalize_path_for_assert(&venv_bin_dir(venv));
    let actual_parent = normalize_path_for_assert(candidate.parent().expect("python parent"));
    assert_eq!(
        actual_parent, expected_bin,
        "python executable {candidate:?} must live inside {venv:?}"
    );
    let name = candidate
        .file_name()
        .and_then(|n| n.to_str())
        .expect("python file name")
        .to_ascii_lowercase();
    assert!(
        name.starts_with("python"),
        "expected python executable name, got: {name}"
    );
}

#[test]
fn synthetic_site_packages_layout_never_infers_uv_tool() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
    let exe = dir
        .path()
        .join("pip-env")
        .join("Lib")
        .join("site-packages")
        .join("pyrn")
        .join("_bin")
        .join(exe_name);
    fs::create_dir_all(exe.parent().unwrap()).expect("create synthetic layout");
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &exe).expect("copy pyrn binary");

    let mut status_cmd = Command::new(&exe);
    status_cmd.args(["self", "status", "--json"]);
    let status_out = run_output_retry_busy(&mut status_cmd, "run self status on synthetic layout");
    let status = parse_status_json(&status_out, "synthetic self status");
    assert_eq!(status["install_owner"], "python-env");
    let hint = status["update_hint"].as_str().expect("update_hint string");
    assert!(
        !hint.contains("uv tool upgrade"),
        "synthetic site-packages layout must not claim uv-tool: {hint}"
    );

    let mut dry_cmd = Command::new(&exe);
    dry_cmd.args(["self", "update", "--dry-run"]);
    let dry_out = run_output_retry_busy(
        &mut dry_cmd,
        "run self update --dry-run on synthetic layout",
    );
    assert!(
        !dry_out.status.success(),
        "ambiguous synthetic wheel layout must decline self update --dry-run"
    );
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&dry_out.stdout),
        String::from_utf8_lossy(&dry_out.stderr)
    );
    assert!(
        !combined.contains("uv tool upgrade"),
        "ambiguous synthetic wheel layout must not suggest uv tool upgrade: {combined}"
    );
}

#[test]
fn real_installations_distinguish_pip_uv_venv_uv_project_uv_tool_uvx_and_standalone() {
    let python = test_python();
    let uv = require_uv();
    let root_tmp = tempfile::tempdir().expect("tempdir");
    let root_dir = clean_canonical_dir(root_tmp.path());
    let wheel_dir = root_dir.join("wheels");
    fs::create_dir_all(&wheel_dir).expect("create wheel dir");
    let wheel = build_local_wheel(&python, &wheel_dir, "0.4.0");
    let uv_cache = root_dir.join("uv-cache");
    let empty_bin = root_dir.join("empty-bin");
    let restricted_path = no_uv_path(&empty_bin);
    let fake_uv_bin = install_fake_uv_recorder(&uv, &python, &root_dir, &uv_cache);
    let fake_uv_path = format!(
        "{}{}{restricted_path}",
        fake_uv_bin.display(),
        if cfg!(windows) { ";" } else { ":" }
    );

    // -------------------------------------------------------------------------
    // 1. Real `pip` virtual environment (works completely without `uv` on PATH)
    // -------------------------------------------------------------------------
    let pip_venv = root_dir.join("pip-venv");
    let mk_pip_venv = Command::new(&python)
        .args(["-m", "venv", pip_venv.to_str().unwrap()])
        .output()
        .expect("create pip venv");
    assert_ok(&mk_pip_venv, "python -m venv");
    let pip_py = venv_python(&pip_venv);
    let pip_install = Command::new(&pip_py)
        .args([
            "-m",
            "pip",
            "install",
            "--no-deps",
            "--no-index",
            wheel.to_str().unwrap(),
        ])
        .output()
        .expect("pip install local wheel");
    assert_ok(&pip_install, "pip install local wheel");
    let pip_pyrn = venv_pyrn(&pip_venv);
    assert!(
        pip_pyrn.is_file(),
        "pip console script missing: {pip_pyrn:?}"
    );

    let pip_status_out = Command::new(&pip_pyrn)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .output()
        .expect("pip self status");
    let pip_status = parse_status_json(&pip_status_out, "pip self status");
    assert_eq!(pip_status["install_owner"], "pip");
    let pip_hint_norm = normalize_text_paths(pip_status["update_hint"].as_str().unwrap());
    let expected_pip_py_prefix = venv_python_prefix_for_assert(&pip_venv);
    assert!(
        pip_hint_norm.contains(&expected_pip_py_prefix)
            && pip_hint_norm.contains("-m pip install --upgrade pyrn"),
        "pip hint should target the exact venv interpreter ({expected_pip_py_prefix}): {pip_hint_norm}"
    );

    let pip_dry_out = Command::new(&pip_pyrn)
        .args(["self", "update", "--dry-run", "--version", "v0.9.9"])
        .env("PATH", &restricted_path)
        .output()
        .expect("pip self update --dry-run");
    assert_ok(&pip_dry_out, "pip self update --dry-run");
    let pip_dry_norm = normalize_text_paths(&String::from_utf8_lossy(&pip_dry_out.stdout));
    assert!(
        pip_dry_norm.contains(&expected_pip_py_prefix)
            && pip_dry_norm.contains("-m pip install pyrn==0.9.9"),
        "pip dry-run must target invoking venv interpreter: {pip_dry_norm}"
    );

    // Also verify `python -m pyrn self status --json` in the pip venv.
    let pip_mod_out = Command::new(&pip_py)
        .args(["-m", "pyrn", "self", "status", "--json"])
        .env("PATH", &restricted_path)
        .output()
        .expect("python -m pyrn self status");
    let pip_mod_status = parse_status_json(&pip_mod_out, "python -m pyrn self status");
    assert_eq!(pip_mod_status["install_owner"], "pip");

    // -------------------------------------------------------------------------
    // 2. Real project-local imperative `uv` venv (`uv venv` + `uv pip install`)
    // -------------------------------------------------------------------------
    let uv_venv_dir = root_dir.join("uv-local-venv");
    let mk_uv_venv = Command::new(&uv)
        .args([
            "venv",
            uv_venv_dir.to_str().unwrap(),
            "--python",
            &python,
            "--offline",
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .output()
        .expect("create uv venv");
    assert_ok(&mk_uv_venv, "uv venv");
    let uv_venv_py = venv_python(&uv_venv_dir);
    let uv_pip_install = Command::new(&uv)
        .args([
            "pip",
            "install",
            "--offline",
            "--no-deps",
            "--python",
            uv_venv_py.to_str().unwrap(),
            wheel.to_str().unwrap(),
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .output()
        .expect("uv pip install");
    assert_ok(&uv_pip_install, "uv pip install");
    let uv_venv_pyrn = venv_pyrn(&uv_venv_dir);

    let uv_venv_status_out = Command::new(&uv_venv_pyrn)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .output()
        .expect("uv-venv self status");
    let uv_venv_status = parse_status_json(&uv_venv_status_out, "uv-venv self status");
    assert_eq!(uv_venv_status["install_owner"], "uv-venv");

    let uv_venv_dry_out = Command::new(&uv_venv_pyrn)
        .args(["self", "update", "--dry-run"])
        .env("PATH", &restricted_path)
        .output()
        .expect("uv-venv self update --dry-run");
    assert_ok(&uv_venv_dry_out, "uv-venv self update --dry-run");
    let uv_venv_dry_norm = normalize_text_paths(&String::from_utf8_lossy(&uv_venv_dry_out.stdout));
    let expected_uv_py_prefix = venv_python_prefix_for_assert(&uv_venv_dir);
    assert!(
        uv_venv_dry_norm.contains("uv pip install --python")
            && uv_venv_dry_norm.contains(&expected_uv_py_prefix)
            && uv_venv_dry_norm.contains("--upgrade pyrn"),
        "uv-venv dry-run must target invoking venv ({expected_uv_py_prefix}): {uv_venv_dry_norm}"
    );

    // When `uv` is unavailable on PATH, non-dry-run self update must fail clearly without fallback.
    let uv_venv_missing_out = Command::new(&uv_venv_pyrn)
        .args(["--plain", "self", "update"])
        .env("PATH", &restricted_path)
        .output()
        .expect("uv-venv self update without uv");
    assert!(!uv_venv_missing_out.status.success());
    let missing_err = String::from_utf8_lossy(&uv_venv_missing_out.stderr);
    let missing_err_flat = missing_err
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        missing_err_flat.contains("was not found on PATH"),
        "expected missing-uv diagnostic, got: {missing_err}"
    );

    // With a recording fake `uv` on PATH, verify non-dry-run invokes `uv pip install --python <venv_py>`.
    let fake_uv_venv_log = root_dir.join("fake-uv-venv.json");
    let uv_venv_run_out = Command::new(&uv_venv_pyrn)
        .args(["self", "update"])
        .env("PATH", &fake_uv_path)
        .env("PYRN_FAKE_UV_LOG", &fake_uv_venv_log)
        .output()
        .expect("uv-venv self update with fake uv");
    assert_ok(&uv_venv_run_out, "uv-venv self update with fake uv");
    let recorded_venv: Value = serde_json::from_str(
        &fs::read_to_string(&fake_uv_venv_log).expect("read fake uv-venv log"),
    )
    .expect("parse fake uv-venv log");
    let venv_argv: Vec<String> = recorded_venv["argv"]
        .as_array()
        .expect("argv array")
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(venv_argv[0], "pip");
    assert_eq!(venv_argv[1], "install");
    assert_eq!(venv_argv[2], "--python");
    assert_is_venv_python(Path::new(&venv_argv[3]), &uv_venv_dir);
    assert_eq!(venv_argv[4], "--upgrade");
    assert_eq!(venv_argv[5], "pyrn");
    assert!(
        recorded_venv["PYRN_LAUNCHER_BINARY"].is_null(),
        "launcher env vars must be stripped before spawning updater"
    );

    // -------------------------------------------------------------------------
    // 3. Real lockfile-managed `uv` project (`pyproject.toml` + `uv.lock` + `.venv`)
    // -------------------------------------------------------------------------
    let uv_proj = root_dir.join("locked-uv-project");
    fs::create_dir_all(&uv_proj).expect("create uv project dir");
    let wheel_for_toml = wheel.to_string_lossy().replace('\\', "/");
    fs::write(
        uv_proj.join("pyproject.toml"),
        format!(
            "[project]\nname = \"demo-proj\"\nversion = \"0.1.0\"\nrequires-python = \">=3.11\"\ndependencies = [\"pyrn==0.4.0\"]\n\n[tool.uv.sources]\npyrn = {{ path = \"{wheel_for_toml}\" }}\n"
        ),
    )
    .expect("write pyproject.toml");
    let uv_sync = Command::new(&uv)
        .current_dir(&uv_proj)
        .args([
            "sync",
            "--offline",
            "--no-install-project",
            "--python",
            &python,
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .output()
        .expect("uv sync locked project");
    assert_ok(&uv_sync, "uv sync locked project");
    assert!(uv_proj.join("uv.lock").is_file(), "uv.lock must exist");
    let uv_proj_pyrn = venv_pyrn(&uv_proj.join(".venv"));

    let uv_proj_status_out = Command::new(&uv_proj_pyrn)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .output()
        .expect("uv-project self status");
    let uv_proj_status = parse_status_json(&uv_proj_status_out, "uv-project self status");
    assert_eq!(uv_proj_status["install_owner"], "uv-project");
    let uv_proj_hint = uv_proj_status["update_hint"].as_str().unwrap();
    let uv_proj_hint_norm = normalize_text_paths(uv_proj_hint);
    let expected_proj_norm = normalize_path_for_assert(&uv_proj);
    assert!(
        uv_proj_hint.contains("uv lock --project ")
            && uv_proj_hint.contains("--upgrade-package pyrn")
            && uv_proj_hint.contains("uv sync --project ")
            && uv_proj_hint_norm.contains(&expected_proj_norm),
        "uv-project hint must include --project <project_root> on both lock and sync: {uv_proj_hint}"
    );

    let uv_proj_dry_out = Command::new(&uv_proj_pyrn)
        .args(["self", "update", "--dry-run"])
        .env("PATH", &restricted_path)
        .output()
        .expect("uv-project self update --dry-run");
    assert!(
        !uv_proj_dry_out.status.success(),
        "lockfile-managed uv project must decline automatic in-place self update"
    );

    // 3b. Real externally located venv synced via `uv sync --active` (and `UV_PROJECT_ENVIRONMENT`)
    let ext_active_venv = root_dir.join("external-active-venv");
    let mk_ext_venv = Command::new(&uv)
        .args([
            "venv",
            ext_active_venv.to_str().unwrap(),
            "--python",
            &python,
            "--offline",
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .output()
        .expect("create external active uv venv");
    assert_ok(&mk_ext_venv, "create external active uv venv");
    let uv_sync_active = Command::new(&uv)
        .current_dir(&uv_proj)
        .args([
            "sync",
            "--active",
            "--offline",
            "--no-install-project",
            "--python",
            &python,
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .env("VIRTUAL_ENV", &ext_active_venv)
        .output()
        .expect("uv sync --active into external venv");
    assert_ok(&uv_sync_active, "uv sync --active into external venv");
    let ext_active_pyrn = venv_pyrn(&ext_active_venv);

    let ext_active_status_out = Command::new(&ext_active_pyrn)
        .current_dir(&uv_proj)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .env("VIRTUAL_ENV", &ext_active_venv)
        .output()
        .expect("external active uv-project self status");
    let ext_active_status =
        parse_status_json(&ext_active_status_out, "external active uv-project status");
    assert_eq!(ext_active_status["install_owner"], "uv-project");
    let ext_active_hint = ext_active_status["update_hint"].as_str().unwrap();
    assert!(
        ext_active_hint.contains("uv lock --project ")
            && ext_active_hint.contains("uv sync --project ")
            && ext_active_hint.contains("--active"),
        "expected --project and --active sync hint, got: {ext_active_hint}"
    );
    let ext_active_dry_out = Command::new(&ext_active_pyrn)
        .current_dir(&uv_proj)
        .args(["self", "update", "--dry-run"])
        .env("PATH", &restricted_path)
        .env("VIRTUAL_ENV", &ext_active_venv)
        .output()
        .expect("external active uv-project self update --dry-run");
    assert!(
        !ext_active_dry_out.status.success(),
        "external active lockfile-managed venv must decline automatic in-place self update"
    );

    let ext_proj_env_status_out = Command::new(&ext_active_pyrn)
        .current_dir(&uv_proj)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .env_remove("VIRTUAL_ENV")
        .env("UV_PROJECT_ENVIRONMENT", &ext_active_venv)
        .output()
        .expect("UV_PROJECT_ENVIRONMENT self status");
    let ext_proj_env_status = parse_status_json(
        &ext_proj_env_status_out,
        "UV_PROJECT_ENVIRONMENT self status",
    );
    assert_eq!(ext_proj_env_status["install_owner"], "uv-project");

    // -------------------------------------------------------------------------
    // 4. Real `uv tool install` with CUSTOM `UV_TOOL_DIR` + `UV_TOOL_BIN_DIR`
    // -------------------------------------------------------------------------
    let custom_tool_dir = root_dir.join("custom-uv-tools");
    let custom_tool_bin = root_dir.join("custom-uv-bin");
    let decoy_tool_dir = root_dir.join("decoy-uv-tools");
    let decoy_tool_bin = root_dir.join("decoy-uv-bin");
    let uv_tool_install = Command::new(&uv)
        .args([
            "tool",
            "install",
            "--offline",
            "--python",
            &python,
            "--from",
            wheel.to_str().unwrap(),
            "pyrn",
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .env("UV_TOOL_DIR", &custom_tool_dir)
        .env("UV_TOOL_BIN_DIR", &custom_tool_bin)
        .output()
        .expect("uv tool install into custom dirs");
    assert_ok(&uv_tool_install, "uv tool install");
    let tool_exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
    let tool_pyrn = custom_tool_bin.join(tool_exe_name);
    assert!(tool_pyrn.is_file(), "uv tool shim missing: {tool_pyrn:?}");

    // Invoke with decoy UV_TOOL_DIR / UV_TOOL_BIN_DIR to prove pyrn targets the invoking install.
    let tool_status_out = Command::new(&tool_pyrn)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .env("UV_TOOL_DIR", &decoy_tool_dir)
        .env("UV_TOOL_BIN_DIR", &decoy_tool_bin)
        .output()
        .expect("uv-tool self status");
    let tool_status = parse_status_json(&tool_status_out, "uv-tool self status");
    assert_eq!(tool_status["install_owner"], "uv-tool");
    let expected_tool_dir_norm = normalize_path_for_assert(&custom_tool_dir);
    let expected_tool_bin_norm = normalize_path_for_assert(&custom_tool_bin);
    let tool_hint_norm = normalize_text_paths(tool_status["update_hint"].as_str().unwrap());
    assert!(
        tool_hint_norm.contains(&expected_tool_dir_norm)
            && tool_hint_norm.contains(&expected_tool_bin_norm)
            && tool_hint_norm.contains("uv tool upgrade pyrn"),
        "uv-tool hint should target custom tool/bin dirs: {tool_hint_norm}"
    );

    // Non-dry-run with missing `uv` fails cleanly without mutating or falling back.
    let missing_uv_temp = root_dir.join("missing-uv-temp");
    fs::create_dir(&missing_uv_temp).expect("create private temp dir for missing uv");
    let bundled_tool_exe = Path::new(tool_status["executable"].as_str().unwrap());
    let tool_missing_out = Command::new(&tool_pyrn)
        .args(["--plain", "self", "update"])
        .env("PATH", &restricted_path)
        .env("TEMP", &missing_uv_temp)
        .env("TMP", &missing_uv_temp)
        .env("UV_TOOL_DIR", &decoy_tool_dir)
        .env("UV_TOOL_BIN_DIR", &decoy_tool_bin)
        .output()
        .expect("uv-tool self update without uv");
    assert!(!tool_missing_out.status.success());
    let tool_missing_err = String::from_utf8_lossy(&tool_missing_out.stderr);
    let tool_missing_flat = tool_missing_err
        .replace('│', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        tool_missing_flat.contains("was not found on PATH"),
        "expected missing-uv error: {tool_missing_err}"
    );
    assert!(
        !missing_uv_temp.join("pyrn-self-update-parked").exists(),
        "missing uv must be detected before parking the launcher or bundled executable"
    );
    assert!(tool_pyrn.is_file(), "tool shim must remain usable");
    assert!(
        bundled_tool_exe.is_file(),
        "bundled executable must remain installed"
    );

    // Non-dry-run with fake `uv` proves exact UV_TOOL_DIR / UV_TOOL_BIN_DIR forwarding.
    let fake_uv_tool_log = root_dir.join("fake-uv-tool.json");
    let tool_run_out = Command::new(&tool_pyrn)
        .args(["self", "update", "--version", "v0.9.9"])
        .env("PATH", &fake_uv_path)
        .env("PYRN_FAKE_UV_LOG", &fake_uv_tool_log)
        .env("UV_TOOL_DIR", &decoy_tool_dir)
        .env("UV_TOOL_BIN_DIR", &decoy_tool_bin)
        .output()
        .expect("uv-tool self update with fake uv");
    assert_ok(&tool_run_out, "uv-tool self update with fake uv");
    let recorded_tool: Value = serde_json::from_str(
        &fs::read_to_string(&fake_uv_tool_log).expect("read fake uv-tool log"),
    )
    .expect("parse fake uv-tool log");
    assert_eq!(
        recorded_tool["argv"],
        serde_json::json!(["tool", "install", "--force", "pyrn==0.9.9"])
    );
    assert_eq!(
        normalize_path_for_assert(Path::new(recorded_tool["UV_TOOL_DIR"].as_str().unwrap())),
        expected_tool_dir_norm,
        "UV_TOOL_DIR must point to invoking custom tool dir, not decoy"
    );
    assert_eq!(
        normalize_path_for_assert(Path::new(
            recorded_tool["UV_TOOL_BIN_DIR"].as_str().unwrap()
        )),
        expected_tool_bin_norm,
        "UV_TOOL_BIN_DIR must point to invoking custom tool bin dir, not decoy"
    );

    // -------------------------------------------------------------------------
    // 5. Real `uvx` ephemeral execution
    // -------------------------------------------------------------------------
    let uvx_status_out = Command::new(&uv)
        .args([
            "tool",
            "run",
            "--offline",
            "--python",
            &python,
            "--from",
            wheel.to_str().unwrap(),
            "pyrn",
            "self",
            "status",
            "--json",
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .output()
        .expect("uvx self status");
    let uvx_status = parse_status_json(&uvx_status_out, "uvx self status");
    assert_eq!(uvx_status["install_owner"], "uvx");
    assert!(
        uvx_status["update_hint"]
            .as_str()
            .unwrap()
            .contains("uvx --refresh pyrn@latest")
    );

    let uvx_dry_out = Command::new(&uv)
        .args([
            "tool",
            "run",
            "--offline",
            "--python",
            &python,
            "--from",
            wheel.to_str().unwrap(),
            "pyrn",
            "self",
            "update",
            "--dry-run",
        ])
        .env("UV_CACHE_DIR", &uv_cache)
        .output()
        .expect("uvx self update --dry-run");
    assert!(
        !uvx_dry_out.status.success(),
        "ephemeral uvx environment must decline in-place self update"
    );

    // -------------------------------------------------------------------------
    // 6. Real standalone binary (ignores spoofed launcher env & PYRN_BIN override)
    // -------------------------------------------------------------------------
    let standalone_dir = root_dir.join("standalone-bin");
    fs::create_dir_all(&standalone_dir).expect("create standalone dir");
    let standalone_exe = standalone_dir.join(tool_exe_name);
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &standalone_exe).expect("copy standalone binary");
    crate::write_standalone_receipt(&standalone_exe, env!("CARGO_PKG_VERSION"));

    // Direct run with spoofed PYRN_LAUNCHER_* vars pointing to another binary must stay standalone.
    let mut standalone_status_cmd = Command::new(&standalone_exe);
    standalone_status_cmd
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .env("PYRN_LAUNCHER_BINARY", &pip_pyrn)
        .env("PYRN_LAUNCHER_PYTHON", &pip_py)
        .env("PYRN_LAUNCHER_PREFIX", &pip_venv)
        .env("PYRN_LAUNCHER_INSTALLER", "pip");
    let standalone_status_out =
        run_output_retry_busy(&mut standalone_status_cmd, "standalone self status");
    let standalone_status = parse_status_json(&standalone_status_out, "standalone self status");
    assert_eq!(standalone_status["install_owner"], "standalone");

    // Launching standalone via pip venv's Python entrypoint with PYRN_BIN override must strip
    // wheel launcher metadata and still report standalone.
    let override_status_out = Command::new(&pip_pyrn)
        .args(["self", "status", "--json"])
        .env("PATH", &restricted_path)
        .env("PYRN_BIN", &standalone_exe)
        .output()
        .expect("PYRN_BIN override self status");
    let override_status = parse_status_json(&override_status_out, "PYRN_BIN override self status");
    assert_eq!(override_status["install_owner"], "standalone");

    let mut standalone_dry_cmd = Command::new(&standalone_exe);
    standalone_dry_cmd
        .args(["self", "update", "--dry-run", "--version", "v0.4.1"])
        .env("PATH", &restricted_path);
    let standalone_dry_out =
        run_output_retry_busy(&mut standalone_dry_cmd, "standalone self update --dry-run");
    assert_ok(&standalone_dry_out, "standalone self update --dry-run");
    let standalone_dry_raw = String::from_utf8_lossy(&standalone_dry_out.stdout);
    let standalone_dry_norm = normalize_text_paths(&standalone_dry_raw);
    let expected_standalone_dir_norm = normalize_path_for_assert(&standalone_dir);
    assert!(
        standalone_dry_raw.contains("PYRN_INSTALL_DIR=")
            && standalone_dry_norm.contains(&expected_standalone_dir_norm)
            && standalone_dry_raw.contains("PYRN_VERSION=0.4.1"),
        "standalone dry-run must preserve install dir and version: {standalone_dry_raw}"
    );
}
