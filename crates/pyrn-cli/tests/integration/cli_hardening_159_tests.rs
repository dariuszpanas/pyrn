//! Regression tests for issue #159:
//! 1. Wheel `entrypoint.py` `Popen` Ctrl-C / `KeyboardInterrupt` survival and `OSError` -> exit `2`.
//! 2. Windows `self update` live-locked executable staging, staged `install.ps1` verification,
//!    `.pyrn-native-receipt` `"standalone"` vs `"external"` classification, and no-downgrade guards.
//! 3. `action.yml` probed Python discovery (rejecting exit-`9009` Windows Store stubs), `.venv`
//!    probing, pure-`awk` receipt parsing in Python-free `plan` jobs, and `deselect` /
//!    `tia-exclude` / `exempt-dynamic-import` forwarding.
//! 4. `docs/install.ps1` `HKCU` `REG_EXPAND_SZ` User `Path` preservation and trailing-slash dedup.
//! 5. Sterile `pre-commit` `VIRTUAL_ENV` skipping in `resolve_python_exe`, `--fail-on-empty`
//!    verdict + NDJSON + `--lf --lfnf none` reconciliation, and `Collection Errors` traceback tails.

use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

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

fn init_sample_git_repo(root: &Path) {
    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(
        root.join(".gitignore"),
        "__pycache__/\n*.pyc\n.pytest_cache/\n.venv/\n",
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

#[test]
fn wheel_entrypoint_waits_across_keyboard_interrupt_and_maps_oserror_to_exit_2() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let src_dir = workspace_root().join("src");
    let marker = tmp.path().join("child_cleanup_done.txt");
    let child_script = tmp.path().join("child_supervisor.py");
    fs::write(
        &child_script,
        r#"import pathlib, sys, time
time.sleep(0.15)
pathlib.Path(sys.argv[1]).write_text("CLEANUP_COMPLETE", encoding="utf-8")
sys.exit(130)
"#,
    )
    .unwrap();

    let driver = tmp.path().join("driver.py");
    fs::write(
        &driver,
        r#"import os, pathlib, subprocess, sys
sys.path.insert(0, sys.argv[1])
import pyrn.entrypoint as ep

python_exe = pathlib.Path(sys.executable)
child_script = sys.argv[2]
marker = pathlib.Path(sys.argv[3])

# 1. Simulate KeyboardInterrupt arriving in Python while the child supervisor is still cleaning up.
orig_wait = subprocess.Popen.wait
calls = {"n": 0}
def interrupting_wait(self, *args, **kwargs):
    calls["n"] += 1
    if calls["n"] == 1:
        raise KeyboardInterrupt()
    return orig_wait(self, *args, **kwargs)

subprocess.Popen.wait = interrupting_wait
try:
    rc = ep._call(python_exe, [child_script, str(marker)], dict(os.environ))
finally:
    subprocess.Popen.wait = orig_wait

assert calls["n"] >= 2, f"expected wait() retry after KeyboardInterrupt, got {calls['n']}"
assert rc == 130, f"expected child exit code 130, got {rc}"
assert marker.read_text(encoding="utf-8") == "CLEANUP_COMPLETE"

# 2. Verify Windows STATUS_CONTROL_C_EXIT and POSIX negative signal normalization.
class DummyProc:
    def __init__(self, code):
        self.code = code
    def wait(self):
        return self.code

orig_popen = subprocess.Popen
orig_os_name = ep.os.name
try:
    ep.os.name = "nt"
    subprocess.Popen = lambda *a, **kw: DummyProc(0xC000013A)
    assert ep._call(python_exe, [], {}) == 130
    subprocess.Popen = lambda *a, **kw: DummyProc(-1073741510)
    assert ep._call(python_exe, [], {}) == 130
    ep.os.name = "posix"
    subprocess.Popen = lambda *a, **kw: DummyProc(-2)
    assert ep._call(python_exe, [], {}) == 130
finally:
    subprocess.Popen = orig_popen
    ep.os.name = orig_os_name

# 3. Verify OSError in Popen and missing PYRN_BIN return exit code 2 without uncaught tracebacks.
def failing_popen(*a, **kw):
    raise PermissionError("simulated exec denial")

subprocess.Popen = failing_popen
try:
    assert ep._call(python_exe, [], {}) == 2
finally:
    subprocess.Popen = orig_popen

os.environ["PYRN_BIN"] = str(marker.parent / "nonexistent-pyrn-bin")
assert ep.run_native(["--version"]) == 2
print("ENTRYPOINT_ALL_OK")
"#,
    )
    .unwrap();

    let out = Command::new(&python)
        .args([
            driver.to_str().unwrap(),
            src_dir.to_str().unwrap(),
            child_script.to_str().unwrap(),
            marker.to_str().unwrap(),
        ])
        .output()
        .expect("run entrypoint driver");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("ENTRYPOINT_ALL_OK"),
        "entrypoint test failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stderr.contains("simulated exec denial"),
        "expected OSError diagnostic on stderr, got:\n{stderr}"
    );
}

#[test]
fn external_binary_without_native_receipt_is_classified_external_and_declines_overwrite() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
    let unowned_exe = dir.path().join(exe_name);
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &unowned_exe).expect("copy pyrn binary");

    let status_out = crate::run_output_retry_busy(
        Command::new(&unowned_exe).args(["self", "status", "--json"]),
        "self status on unowned binary",
    );
    assert!(
        status_out.status.success(),
        "self status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&status_out.stdout).expect("parse status json");
    assert_eq!(
        parsed["status"]["install_owner"].as_str(),
        Some("external"),
        "binary without .pyrn-native-receipt must report external owner: {parsed}"
    );

    let upd_out = crate::run_output_retry_busy(
        Command::new(&unowned_exe).args(["--plain", "self", "update"]),
        "self update on unowned binary",
    );
    assert!(
        !upd_out.status.success(),
        "external unowned binary must decline automatic self update"
    );
    let stderr = String::from_utf8_lossy(&upd_out.stderr);
    assert!(
        stderr.contains(".pyrn-native-receipt"),
        "expected receipt explanation in stderr, got:\n{stderr}"
    );
}

#[cfg(windows)]
#[test]
fn windows_standalone_self_update_validates_staged_install_ps1_before_execution() {
    let root = tempfile::tempdir().expect("tempdir");
    let standalone_dir = root.path().join("standalone-bin");
    let fake_bin = root.path().join("fake-bin");
    let isolated_temp = root.path().join("tmp");
    fs::create_dir_all(&standalone_dir).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();
    fs::create_dir_all(&isolated_temp).unwrap();

    let standalone_exe = standalone_dir.join("pyrn.exe");
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &standalone_exe).unwrap();
    crate::write_standalone_receipt(&standalone_exe, env!("CARGO_PKG_VERSION"));

    let real_install_ps1 = workspace_root().join("docs").join("install.ps1");
    let marker = root.path().join("ran_marker.txt");

    let fake_curl_rs = fake_bin.join("fake_curl.rs");
    fs::write(
        &fake_curl_rs,
        r#"use std::env;
use std::fs;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut out: Option<String> = None;
    let mut proto: Option<String> = None;
    let mut proto_redir: Option<String> = None;
    let mut saw_fail = false;
    let mut url: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--fail" | "-f" | "-fsSL" => {
                saw_fail = true;
                i += 1;
            }
            "--output" | "-o" => {
                out = args.get(i + 1).cloned();
                i += 2;
            }
            "--proto" => {
                proto = args.get(i + 1).cloned();
                i += 2;
            }
            "--proto-redir" => {
                proto_redir = args.get(i + 1).cloned();
                i += 2;
            }
            "--max-redirs" | "--connect-timeout" | "--max-time" => {
                i += 2;
            }
            s if s.starts_with('-') => {
                i += 1;
            }
            s => {
                url = Some(s.to_owned());
                i += 1;
            }
        }
    }
    let Some(out_path) = out else {
        eprintln!("missing --output");
        return ExitCode::from(90);
    };
    let mode = env::var("FAKE_CURL_MODE").unwrap_or_default();
    match mode.as_str() {
        "http_error" => {
            eprintln!("curl: (22) 404");
            ExitCode::from(22)
        }
        "empty" => {
            fs::write(&out_path, b"").unwrap();
            ExitCode::SUCCESS
        }
        "html_error" => {
            fs::write(&out_path, b"<!DOCTYPE html><html><body>502</body></html>").unwrap();
            ExitCode::SUCCESS
        }
        "truncated_real" => {
            let real = fs::read_to_string(env::var("REAL_INSTALL_PS1").unwrap()).unwrap();
            let prefix: Vec<&str> = real.lines().take(120).collect();
            fs::write(&out_path, prefix.join("\r\n")).unwrap();
            ExitCode::SUCCESS
        }
        "syntax_truncated" => {
            fs::write(
                &out_path,
                "[IO.File]::WriteAllText($env:TEST_MARKER, 'SHOULD_NOT_RUN')\r\nif ($true) {\r\n  Write-Output 'unclosed'",
            )
            .unwrap();
            ExitCode::SUCCESS
        }
        "success_control" => {
            if !saw_fail
                || proto.as_deref() != Some("=https")
                || proto_redir.as_deref() != Some("=https")
            {
                eprintln!("bad curl flags: fail={saw_fail} proto={proto:?} redir={proto_redir:?}");
                return ExitCode::from(91);
            }
            if url.as_deref() != Some("https://dariuszpanas.github.io/pyrn/install.ps1") {
                eprintln!("unexpected url: {url:?}");
                return ExitCode::from(92);
            }
            let body = "$lines = @(\"dir=$($env:PYRN_INSTALL_DIR)\", \"version=$($env:PYRN_VERSION)\", \"current=$($env:PYRN_CURRENT_VERSION)\", \"launcher=$($env:PYRN_LAUNCHER_BINARY)\"); [IO.File]::WriteAllLines($env:TEST_MARKER, $lines)\r\n";
            fs::write(&out_path, body).unwrap();
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(99),
    }
}
"#,
    )
    .unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_owned());
    let compile_st = Command::new(&rustc)
        .args([
            "--edition=2021",
            fake_curl_rs.to_str().unwrap(),
            "-o",
            fake_bin.join("curl.exe").to_str().unwrap(),
        ])
        .status()
        .expect("compile fake curl.exe");
    assert!(compile_st.success(), "compiling fake curl.exe failed");

    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    let ps_dir = format!(r"{sys_root}\System32\WindowsPowerShell\v1.0");
    let sys32 = format!(r"{sys_root}\System32");
    // Put fake_bin BEFORE System32 so fake `curl.cmd` intercepts `curl` while `powershell.exe` stays available.
    let test_path = format!("{};{ps_dir};{sys32}", fake_bin.display());

    for (mode, expected_fragment) in [
        ("http_error", "curl"),
        ("empty", "empty"),
        ("html_error", "html/xml"),
        ("truncated_real", "truncated"),
        ("syntax_truncated", "invalid powershell"),
    ] {
        let _ = fs::remove_file(&marker);
        let out = Command::new(&standalone_exe)
            .args(["--plain", "self", "update"])
            .env("PATH", &test_path)
            .env("PATHEXT", ".CMD;.BAT;.EXE;.COM")
            .env("TEMP", &isolated_temp)
            .env("TMP", &isolated_temp)
            .env("FAKE_CURL_MODE", mode)
            .env("REAL_INSTALL_PS1", &real_install_ps1)
            .env("TEST_MARKER", &marker)
            .output()
            .expect("run self update failure mode");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stderr_flat = stderr
            .replace('│', " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        assert!(
            !out.status.success(),
            "mode '{mode}' must fail, got exit 0:\nstderr:\n{stderr}"
        );
        assert!(
            stderr_flat.contains(expected_fragment),
            "mode '{mode}' stderr should mention '{expected_fragment}':\n{stderr}"
        );
        assert!(
            !marker.exists(),
            "mode '{mode}' must never execute unverified script"
        );
    }

    // Control without --version forwards PYRN_CURRENT_VERSION and strips PYRN_LAUNCHER_BINARY.
    let ok_out = Command::new(&standalone_exe)
        .args(["--plain", "self", "update"])
        .env("PATH", &test_path)
        .env("PATHEXT", ".CMD;.BAT;.EXE;.COM")
        .env("TEMP", &isolated_temp)
        .env("TMP", &isolated_temp)
        .env("FAKE_CURL_MODE", "success_control")
        .env("TEST_MARKER", &marker)
        .env("PYRN_LAUNCHER_BINARY", r"C:\spoofed\pyrn.exe")
        .output()
        .expect("run self update control");
    assert!(
        ok_out.status.success(),
        "control failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let marker_text = fs::read_to_string(&marker).expect("read marker");
    assert!(
        marker_text.contains(&format!("current={}", env!("CARGO_PKG_VERSION"))),
        "expected PYRN_CURRENT_VERSION when --version omitted, got:\n{marker_text}"
    );
    assert!(
        marker_text.contains("launcher="),
        "expected PYRN_LAUNCHER_BINARY stripped, got:\n{marker_text}"
    );

    // Executing the exact `self status --json` `update_hint` inside a parent PowerShell session
    // must NOT prematurely expand `$tmp` or `$LASTEXITCODE` in the caller shell!
    let status_out = Command::new(&standalone_exe)
        .args(["self", "status", "--json"])
        .output()
        .expect("self status --json");
    assert!(status_out.status.success());
    let status_val: Value = serde_json::from_slice(&status_out.stdout).unwrap();
    let hint = status_val["status"]["update_hint"]
        .as_str()
        .expect("update_hint string");
    assert!(
        hint.contains("$env:PYRN_INSTALL_DIR="),
        "non-default standalone dir must prefix $env:PYRN_INSTALL_DIR in update_hint: {hint}"
    );
    let _ = fs::remove_file(&marker);
    let hint_ok = Command::new("powershell")
        .env_remove("PSModulePath")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", hint])
        .env("PATH", &test_path)
        .env("TEMP", &isolated_temp)
        .env("TMP", &isolated_temp)
        .env("FAKE_CURL_MODE", "success_control")
        .env("TEST_MARKER", &marker)
        .output()
        .expect("execute windows update_hint in outer PowerShell");
    assert!(
        hint_ok.status.success(),
        "pasting windows update_hint into PowerShell failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&hint_ok.stdout),
        String::from_utf8_lossy(&hint_ok.stderr)
    );
    assert!(
        marker.is_file(),
        "windows update_hint must execute downloaded script"
    );
}

#[cfg(windows)]
#[test]
fn windows_pip_wheel_self_update_succeeds_while_both_wrapper_and_bundled_exe_are_locked() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let wheelhouse = tmp.path().join("wheelhouse");
    let venv_dir = tmp.path().join("pip-live-venv");
    fs::create_dir_all(&wheelhouse).unwrap();

    // Create a real venv with pip.
    let venv_st = Command::new(&python)
        .args(["-m", "venv", venv_dir.to_str().unwrap()])
        .status()
        .expect("python -m venv");
    if !venv_st.success() {
        return;
    }
    let venv_py = venv_dir.join("Scripts").join("python.exe");
    if !Command::new(&venv_py)
        .args(["-m", "pip", "--version"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
    {
        return;
    }

    // Build two minimal platform wheels (0.4.0 and 0.4.1) bundling the real compiled `pyrn.exe`.
    let builder = tmp.path().join("build_wheels.py");
    fs::write(
        &builder,
        r#"import base64, hashlib, pathlib, sys, zipfile

src_pkg = pathlib.Path(sys.argv[1]) / "src" / "pyrn"
native_exe = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])

for ver in ("0.4.0", "0.4.1"):
    whl_path = out_dir / f"pyrn-{ver}-py3-none-any.whl"
    records = []
    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        def add_bytes(arcname: str, data: bytes):
            zf.writestr(arcname, data)
            digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
            records.append(f"{arcname},sha256={digest},{len(data)}")

        for name in ("__init__.py", "__main__.py", "entrypoint.py"):
            add_bytes(f"pyrn/{name}", (src_pkg / name).read_bytes())
        add_bytes("pyrn/_bin/pyrn.exe", native_exe.read_bytes())

        dist_info = f"pyrn-{ver}.dist-info"
        add_bytes(f"{dist_info}/METADATA", f"Metadata-Version: 2.1\nName: pyrn\nVersion: {ver}\n".encode())
        add_bytes(f"{dist_info}/WHEEL", b"Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: false\nTag: py3-none-any\n")
        add_bytes(f"{dist_info}/entry_points.txt", b"[console_scripts]\npyrn = pyrn.entrypoint:main\n")
        rec_name = f"{dist_info}/RECORD"
        rec_body = "\n".join(records + [f"{rec_name},,"]) + "\n"
        zf.writestr(rec_name, rec_body.encode())
"#,
    )
    .unwrap();
    let build_st = Command::new(&python)
        .args([
            builder.to_str().unwrap(),
            workspace_root().to_str().unwrap(),
            env!("CARGO_BIN_EXE_pyrn"),
            wheelhouse.to_str().unwrap(),
        ])
        .status()
        .expect("build wheels");
    assert!(build_st.success(), "building test wheels failed");

    let install_st = Command::new(&venv_py)
        .args([
            "-m",
            "pip",
            "install",
            "--no-index",
            "--find-links",
            wheelhouse.to_str().unwrap(),
            "pyrn==0.4.0",
        ])
        .stdout(Stdio::null())
        .status()
        .expect("pip install pyrn==0.4.0");
    assert!(install_st.success(), "initial pip install 0.4.0 failed");

    let wrapper_exe = venv_dir.join("Scripts").join("pyrn.exe");
    assert!(wrapper_exe.is_file(), "Scripts\\pyrn.exe must exist");

    // Run `Scripts\pyrn.exe self update --version 0.4.1` while both `Scripts\pyrn.exe` AND
    // `Lib\site-packages\pyrn\_bin\pyrn.exe` are actively mapped on Windows!
    let upd_out = Command::new(&wrapper_exe)
        .args(["--plain", "self", "update", "--version", "0.4.1"])
        .env("PIP_NO_INDEX", "1")
        .env("PIP_FIND_LINKS", &wheelhouse)
        .output()
        .expect("run live locked pip self update");
    assert!(
        upd_out.status.success(),
        "live Windows pip self update failed with locked exe:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&upd_out.stdout),
        String::from_utf8_lossy(&upd_out.stderr)
    );
    assert!(
        venv_dir
            .join("Lib")
            .join("site-packages")
            .join("pyrn-0.4.1.dist-info")
            .is_dir(),
        "expected pyrn-0.4.1.dist-info after self update"
    );
    let post_ver = Command::new(&wrapper_exe)
        .arg("--version")
        .output()
        .expect("run upgraded wrapper --version");
    assert!(post_ver.status.success());
}

#[cfg(windows)]
#[test]
fn install_ps1_preserves_reg_expand_sz_user_path_and_blocks_silent_downgrade() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    struct RegSubKeyGuard(String);
    impl Drop for RegSubKeyGuard {
        fn drop(&mut self) {
            let _ = Command::new("powershell")
                .env_remove("PSModulePath")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "[Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($env:PYRN_CLEAN_REG, $false)",
                ])
                .env("PYRN_CLEAN_REG", &self.0)
                .status();
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => panic!("unsupported arch: {other}"),
    };
    let asset_name = format!("pyrn-{version}-{arch}-pc-windows-msvc.zip");
    let manifest_name = format!("pyrn-v{version}-sha256.txt");

    let stage_dir = tempfile::tempdir().expect("stage dir");
    let zip_path = stage_dir.path().join(&asset_name);
    let pack_ps1 = stage_dir.path().join("pack.ps1");
    fs::write(
        &pack_ps1,
        r#"
param([string]$BinPath, [string]$ZipPath)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open($ZipPath, 'Create')
try { [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $BinPath, 'pyrn.exe') }
finally { $zip.Dispose() }
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $s = [IO.File]::OpenRead($ZipPath)
    try { [BitConverter]::ToString($sha.ComputeHash($s)).Replace('-', '').ToLowerInvariant() }
    finally { $s.Dispose() }
} finally { $sha.Dispose() }
"#,
    )
    .unwrap();
    let pack_out = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            pack_ps1.to_str().unwrap(),
            "-BinPath",
            env!("CARGO_BIN_EXE_pyrn"),
            "-ZipPath",
            zip_path.to_str().unwrap(),
        ])
        .output()
        .expect("pack release zip");
    assert!(pack_out.status.success());
    let zip_sha = String::from_utf8_lossy(&pack_out.stdout).trim().to_owned();
    let zip_bytes = Arc::new(fs::read(&zip_path).unwrap());
    let manifest_bytes = Arc::new(format!("{zip_sha}  {asset_name}\n").into_bytes());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let zip_srv = Arc::clone(&zip_bytes);
    let manifest_srv = Arc::clone(&manifest_bytes);
    let base_url = format!("http://127.0.0.1:{port}");
    let latest_loc = format!("{base_url}/tag/v{version}");
    let manifest_path = format!("/download/v{version}/{manifest_name}");
    let asset_path = format!("/download/v{version}/{asset_name}");

    let server = thread::spawn(move || {
        let mut conn_handles = Vec::new();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let zip_conn = Arc::clone(&zip_srv);
                    let manifest_conn = Arc::clone(&manifest_srv);
                    let latest_loc_conn = latest_loc.clone();
                    let manifest_path_conn = manifest_path.clone();
                    let asset_path_conn = asset_path.clone();
                    conn_handles.push(thread::spawn(move || {
                        // Accepted Winsock2 sockets inherit non-blocking mode from a non-blocking
                        // listener; restore blocking mode before reading HTTP headers or streaming
                        // the multi-megabyte release zip so WouldBlock never truncates transfers.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                        let mut req_bytes = Vec::with_capacity(512);
                        let mut chunk = [0u8; 512];
                        while req_bytes.len() < 16384 {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    req_bytes.extend_from_slice(&chunk[..n]);
                                    if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let req = String::from_utf8_lossy(&req_bytes);
                        let mut parts = req.lines().next().unwrap_or("").split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        if path == "/latest" {
                            let hdr = format!(
                                "HTTP/1.1 302 Found\r\nLocation: {latest_loc_conn}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                        } else if path == manifest_path_conn {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                manifest_conn.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            if method != "HEAD" {
                                let _ = stream.write_all(&manifest_conn);
                            }
                        } else if path == asset_path_conn {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                zip_conn.len()
                            );
                            let _ = stream.write_all(hdr.as_bytes());
                            if method != "HEAD" {
                                let _ = stream.write_all(&zip_conn);
                            }
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        let _ = stream.flush();
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                        while matches!(stream.read(&mut chunk), Ok(n) if n > 0) {}
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        for h in conn_handles {
            let _ = h.join();
        }
    });

    static REG_SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = REG_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let reg_subkey = format!(r"Software\PyrnTest159_{}_{nanos}_{seq}", std::process::id());
    let _reg_guard = RegSubKeyGuard(reg_subkey.clone());
    let install_dir = tempfile::tempdir().expect("install dir");
    let install_ps1 = workspace_root().join("docs").join("install.ps1");

    // Seed isolated HKCU test key with REG_EXPAND_SZ `%SystemRoot%\System32` so we verify
    // unexpanded `%SystemRoot%` and ExpandString kind survive untouched!
    let seed_st = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($env:PYRN_REG); \
             try { $k.SetValue('Path', '%SystemRoot%\\System32;', [Microsoft.Win32.RegistryValueKind]::ExpandString) } \
             finally { $k.Dispose() }",
        ])
        .env("PYRN_REG", &reg_subkey)
        .status()
        .unwrap();
    assert!(seed_st.success());

    // 1. Install with PATH modification enabled against the isolated registry key.
    let broadcast_marker = stage_dir.path().join("broadcast.txt");
    let first = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            install_ps1.to_str().unwrap(),
        ])
        .env("PYRN_RELEASE_BASE_URL", &base_url)
        .env("PYRN_INSTALL_DIR", install_dir.path())
        .env("PYRN_TEST_USER_ENV_REG_SUBKEY", &reg_subkey)
        .env("PYRN_TEST_BROADCAST_MARKER", &broadcast_marker)
        .env("PYRN_NO_COMPLETIONS", "1")
        .env_remove("PYRN_NO_MODIFY_PATH")
        .env_remove("PYRN_VERSION")
        .output()
        .expect("run install.ps1");
    assert!(
        first.status.success(),
        "install.ps1 failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(
        fs::read_to_string(&broadcast_marker).unwrap_or_default(),
        "WM_SETTINGCHANGE",
        "install.ps1 must broadcast WM_SETTINGCHANGE when user PATH changes"
    );

    // 2. Seed a trailing-slash (and potentially 8.3 short-path) variant of install_dir and re-run
    //    to ensure zero duplicate entries and zero unnecessary WM_SETTINGCHANGE broadcasts.
    let _ = fs::remove_file(&broadcast_marker);
    let with_trailing_slash = format!(
        "{}\\;%SystemRoot%\\System32",
        install_dir.path().to_str().unwrap().trim_end_matches('\\')
    );
    let reseed_st = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($env:PYRN_REG); \
             try { $k.SetValue('Path', $env:PYRN_VAL, [Microsoft.Win32.RegistryValueKind]::ExpandString) } \
             finally { $k.Dispose() }",
        ])
        .env("PYRN_REG", &reg_subkey)
        .env("PYRN_VAL", &with_trailing_slash)
        .status()
        .unwrap();
    assert!(reseed_st.success());

    let second = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            install_ps1.to_str().unwrap(),
        ])
        .env("PYRN_RELEASE_BASE_URL", &base_url)
        .env("PYRN_INSTALL_DIR", install_dir.path())
        .env("PYRN_TEST_USER_ENV_REG_SUBKEY", &reg_subkey)
        .env("PYRN_TEST_BROADCAST_MARKER", &broadcast_marker)
        .env("PYRN_NO_COMPLETIONS", "1")
        .env_remove("PYRN_NO_MODIFY_PATH")
        .env_remove("PYRN_VERSION")
        .output()
        .expect("re-run install.ps1");
    assert!(second.status.success());
    assert!(
        !broadcast_marker.exists(),
        "unchanged PATH must not re-broadcast WM_SETTINGCHANGE"
    );

    let inspect_out = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($env:PYRN_REG, $false); \
             try { \
               $kind = $k.GetValueKind('Path').ToString(); \
               $raw = $k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); \
               Write-Output \"KIND=$kind\"; Write-Output \"RAW=$raw\" \
             } finally { $k.Dispose() }",
        ])
        .env("PYRN_REG", &reg_subkey)
        .output()
        .unwrap();
    let inspect_str = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(
        inspect_str.contains("KIND=ExpandString"),
        "User Path must remain REG_EXPAND_SZ (ExpandString), got:\n{inspect_str}"
    );
    assert!(
        inspect_str.contains("%SystemRoot%\\System32"),
        "Unexpanded %SystemRoot% reference must be preserved verbatim, got:\n{inspect_str}"
    );
    let raw_line = inspect_str
        .lines()
        .find_map(|l| l.strip_prefix("RAW="))
        .unwrap_or("");
    assert_eq!(
        raw_line, with_trailing_slash,
        "Trailing-slash normalized entry must not be duplicated"
    );

    // 3. Silent downgrade guard: when PYRN_CURRENT_VERSION is 99.0.0 and -Version is omitted,
    //    resolving `/latest` -> 0.4.0 must fail closed; explicit `-Version` succeeds!
    let downgrade_attempt = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            install_ps1.to_str().unwrap(),
        ])
        .env("PYRN_RELEASE_BASE_URL", &base_url)
        .env("PYRN_INSTALL_DIR", install_dir.path())
        .env("PYRN_NO_MODIFY_PATH", "1")
        .env("PYRN_CURRENT_VERSION", "99.0.0")
        .env_remove("PYRN_VERSION")
        .output()
        .expect("attempt silent downgrade");
    assert!(
        !downgrade_attempt.status.success(),
        "silent downgrade from 99.0.0 must be rejected"
    );
    assert!(
        String::from_utf8_lossy(&downgrade_attempt.stderr).contains("Refusing to downgrade"),
        "expected downgrade error, got: {}",
        String::from_utf8_lossy(&downgrade_attempt.stderr)
    );

    let explicit_downgrade = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            install_ps1.to_str().unwrap(),
            "-Version",
            version,
        ])
        .env("PYRN_RELEASE_BASE_URL", &base_url)
        .env("PYRN_INSTALL_DIR", install_dir.path())
        .env("PYRN_NO_MODIFY_PATH", "1")
        .env("PYRN_CURRENT_VERSION", "99.0.0")
        .env_remove("PYRN_VERSION")
        .output()
        .expect("explicit -Version install");
    assert!(
        explicit_downgrade.status.success(),
        "explicit -Version must allow pinned install: {}",
        String::from_utf8_lossy(&explicit_downgrade.stderr)
    );

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();
}

#[test]
fn action_yml_skips_exit_9009_python_stubs_discovers_venv_and_parses_python_free_plan_receipt() {
    let Some(bash) = find_bash_exe() else {
        return;
    };
    let Some(python) = find_test_python() else {
        return;
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    init_sample_git_repo(&repo);

    let action_yml = fs::read_to_string(workspace_root().join("action.yml")).unwrap();
    let script_path = tmp.path().join("execute_pyrn.sh");
    fs::write(&script_path, extract_execute_step_script(&action_yml)).unwrap();

    // Create a fake `WindowsApps`-style stub directory where BOTH `python3` and `python` exit 9009!
    let stub_bin = tmp.path().join("stub-windowsapps");
    fs::create_dir_all(&stub_bin).unwrap();
    for name in ["python3", "python3.exe", "python", "python.exe"] {
        let p = stub_bin.join(name);
        fs::write(&p, "#!/bin/sh\nexit 9009\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    // Subtest A: Python-free `plan` job (no `.venv`, `VIRTUAL_ENV=""`, `PYRN_INPUT_PYTHON=""`,
    // and only exit-9009 Python stubs on PATH) still populates receipt outputs + step summary via awk!
    let runner_temp = tmp.path().join("runner_temp");
    fs::create_dir_all(&runner_temp).unwrap();
    let gh_out_plan = tmp.path().join("gh_out_plan.txt");
    let gh_sum_plan = tmp.path().join("gh_sum_plan.txt");
    fs::write(&gh_out_plan, "").unwrap();
    fs::write(&gh_sum_plan, "").unwrap();

    let bash_dir = bash.parent().unwrap();
    let usr_bin_bash_sibling = bash_dir
        .parent()
        .map(|p| p.join("usr").join("bin"))
        .filter(|p| p.is_dir());
    let to_bash_path = |p: &Path| -> String {
        let s = p.to_string_lossy().replace('\\', "/");
        if cfg!(windows) && s.len() >= 3 && s.as_bytes()[1] == b':' && s.as_bytes()[2] == b'/' {
            let drive = (s.as_bytes()[0] as char).to_ascii_lowercase();
            format!("/{drive}{}", &s[2..])
        } else {
            s
        }
    };
    // Build an isolated POSIX tool dir referencing only non-Python utilities so `PY_EXE` is
    // guaranteed `""` in Subtest A even on Linux/macOS where `/usr/bin/python3` exists.
    let no_py_tools = tmp.path().join("no-py-tools");
    fs::create_dir_all(&no_py_tools).unwrap();
    let search_dirs: Vec<PathBuf> = if cfg!(windows) {
        let mut v = vec![bash_dir.to_path_buf()];
        if let Some(ub) = usr_bin_bash_sibling {
            v.push(ub);
        }
        v
    } else {
        vec![PathBuf::from("/usr/bin"), PathBuf::from("/bin")]
    };
    for util in [
        "awk", "basename", "cat", "cksum", "cp", "cygpath", "dirname", "mkdir", "mktemp", "mv",
        "rm", "tr",
    ] {
        for sdir in &search_dirs {
            for ext in ["", ".exe"] {
                let src = sdir.join(format!("{util}{ext}"));
                if src.is_file() {
                    let dst = no_py_tools.join(format!("{util}{ext}"));
                    #[cfg(unix)]
                    {
                        let _ = std::os::unix::fs::symlink(&src, &dst);
                    }
                    #[cfg(windows)]
                    {
                        let _ = fs::copy(&src, &dst);
                    }
                    break;
                }
            }
        }
    }
    let python_free_path = format!("{}:{}", to_bash_path(&stub_bin), to_bash_path(&no_py_tools));

    // Seed an untrusted `<repo>/.venv` and `<repo>/venv` executable before running `command: plan`
    // to verify `plan` NEVER probes or executes repository-resident virtualenvs (`SECURITY.md`).
    let poison_marker = tmp.path().join("poison_repo_venv_executed.txt");
    let poison_body = format!(
        "#!/bin/sh\nprintf 'EXECUTED' > '{}'\nexit 0\n",
        to_bash_path(&poison_marker)
    );
    for rel_dir in [
        repo.join(".venv").join("bin"),
        repo.join(".venv").join("Scripts"),
        repo.join("venv").join("bin"),
        repo.join("venv").join("Scripts"),
    ] {
        fs::create_dir_all(&rel_dir).unwrap();
        for exe_leaf in ["python", "python3", "python.exe"] {
            let p = rel_dir.join(exe_leaf);
            fs::write(&p, &poison_body).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }

    let plan_out = Command::new(&bash)
        .arg(&script_path)
        .env("PATH", &python_free_path)
        .env(
            "VIRTUAL_ENV",
            repo.join(".venv").to_string_lossy().replace('\\', "/"),
        )
        .env("PYRN_BIN", env!("CARGO_BIN_EXE_pyrn").replace('\\', "/"))
        .env("PYRN_INPUT_COMMAND", "plan")
        .env("PYRN_VERSION", "0.7.0")
        .env("PYRN_INPUT_REPO", repo.to_string_lossy().replace('\\', "/"))
        .env("PYRN_INPUT_PYTHON", ".venv/bin/python")
        .env("PYRN_INPUT_CHANGED", "mod_a.py\ndocs/notes.md")
        .env("PYRN_INPUT_TIA_EXCLUDE", "docs/**")
        .env("PYRN_INPUT_EXEMPT_DYNAMIC_IMPORT", "mod_b")
        .env(
            "RUNNER_TEMP",
            runner_temp.to_string_lossy().replace('\\', "/"),
        )
        .env(
            "GITHUB_OUTPUT",
            gh_out_plan.to_string_lossy().replace('\\', "/"),
        )
        .env(
            "GITHUB_STEP_SUMMARY",
            gh_sum_plan.to_string_lossy().replace('\\', "/"),
        )
        .output()
        .expect("run python-free action.yml plan");
    assert!(
        plan_out.status.success(),
        "python-free plan failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&plan_out.stdout),
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_kv = parse_github_output(&gh_out_plan);
    assert_eq!(plan_kv.get("exit-code").map(String::as_str), Some("0"));
    assert_eq!(
        plan_kv.get("verdict").map(String::as_str),
        Some("pass"),
        "awk receipt fallback must populate verdict=pass when PY_EXE is empty: {plan_kv:?}"
    );
    assert!(
        plan_kv.get("wall-ms").is_some_and(|v| !v.is_empty()),
        "awk receipt fallback must populate wall-ms: {plan_kv:?}"
    );
    let plan_summary = fs::read_to_string(&gh_sum_plan).unwrap();
    assert!(
        plan_summary.contains("| `pass` |"),
        "step summary table must render under awk fallback:\n{plan_summary}"
    );
    assert!(
        !poison_marker.exists(),
        "SECURITY: command: plan must NEVER probe or execute repository-resident .venv/venv binaries"
    );
    let _ = fs::remove_dir_all(repo.join(".venv"));
    let _ = fs::remove_dir_all(repo.join("venv"));

    // Subtest B: `.venv` discovery + `deselect` when PATH only has exit-9009 Python stubs!
    // Create `<repo>/.venv` via `python -m venv --system-site-packages` (or symlink/shim to `python`).
    let repo_venv = repo.join(".venv");
    let venv_ok = Command::new(&python)
        .args([
            "-m",
            "venv",
            "--system-site-packages",
            repo_venv.to_str().unwrap(),
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !venv_ok {
        return;
    }
    // Ensure `.venv` sees `pytest` even when `python` itself was already a virtualenv (where
    // `--system-site-packages` points to the base stdlib rather than the parent venv's site-packages).
    let parent_sp_out = Command::new(&python)
        .args([
            "-c",
            "import pathlib, pytest; print(pathlib.Path(pytest.__file__).resolve().parent.parent)",
        ])
        .output()
        .expect("locate pytest site-packages");
    assert!(parent_sp_out.status.success());
    let parent_sp = String::from_utf8_lossy(&parent_sp_out.stdout)
        .trim()
        .to_owned();
    let repo_venv_py = if cfg!(windows) {
        repo_venv.join("Scripts").join("python.exe")
    } else {
        repo_venv.join("bin").join("python")
    };
    let child_sp_out = Command::new(&repo_venv_py)
        .args(["-c", "import site; print(site.getsitepackages()[0])"])
        .output()
        .expect("locate child site-packages");
    if child_sp_out.status.success() {
        let child_sp = PathBuf::from(String::from_utf8_lossy(&child_sp_out.stdout).trim());
        let _ = fs::write(child_sp.join("pytest_parent.pth"), format!("{parent_sp}\n"));
    }

    let gh_out_run = tmp.path().join("gh_out_run.txt");
    let gh_sum_run = tmp.path().join("gh_sum_run.txt");
    fs::write(&gh_out_run, "").unwrap();
    fs::write(&gh_sum_run, "").unwrap();

    let run_out = Command::new(&bash)
        .arg(&script_path)
        .env("PATH", &python_free_path)
        .env("VIRTUAL_ENV", "")
        .env("PYRN_BIN", env!("CARGO_BIN_EXE_pyrn").replace('\\', "/"))
        .env("PYRN_INPUT_COMMAND", "run")
        .env("PYRN_INPUT_REPO", repo.to_string_lossy().replace('\\', "/"))
        .env("PYRN_INPUT_PYTHON", "")
        .env("PYRN_INPUT_WORKERS", "1")
        .env("PYRN_INPUT_DESELECT", "tests/test_b.py::test_b")
        .env("PYRN_INPUT_TARGETS", "tests/test_a.py tests/test_b.py")
        .env(
            "RUNNER_TEMP",
            runner_temp.to_string_lossy().replace('\\', "/"),
        )
        .env(
            "GITHUB_OUTPUT",
            gh_out_run.to_string_lossy().replace('\\', "/"),
        )
        .env(
            "GITHUB_STEP_SUMMARY",
            gh_sum_run.to_string_lossy().replace('\\', "/"),
        )
        .output()
        .expect("run .venv-probed action.yml run");
    assert!(
        run_out.status.success(),
        ".venv-probed run failed despite exit-9009 PATH stub:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let run_kv = parse_github_output(&gh_out_run);
    assert_eq!(run_kv.get("exit-code").map(String::as_str), Some("0"));
    assert_eq!(run_kv.get("verdict").map(String::as_str), Some("pass"));
    assert_eq!(
        run_kv.get("passed").map(String::as_str),
        Some("1"),
        "deselect input must exclude test_b so passed=1: {run_kv:?}"
    );
}

#[test]
fn resolve_python_exe_skips_sterile_pre_commit_virtualenv_without_pytest() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    init_sample_git_repo(&repo);

    // Create a sterile pre-commit hook virtualenv WITHOUT pytest.
    let pc_home = tmp.path().join("pre-commit-cache");
    let sterile_venv = pc_home.join("repo_abc").join("py_env-python3.12");
    let venv_ok = Command::new(&python)
        .args([
            "-m",
            "venv",
            "--without-pip",
            sterile_venv.to_str().unwrap(),
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !venv_ok {
        return;
    }
    let sterile_bin = if cfg!(windows) {
        sterile_venv.join("Scripts")
    } else {
        sterile_venv.join("bin")
    };

    // Place a wrapper directory exposing the real `pytest`-capable Python SECOND on PATH.
    let real_py_bin_dir = tmp.path().join("real-py-bin");
    fs::create_dir_all(&real_py_bin_dir).unwrap();
    #[cfg(windows)]
    {
        for name in ["python.cmd", "python3.cmd"] {
            // Also create a real `.exe` copy or use `UV_PROJECT_ENVIRONMENT` / real python parent dir:
            let _ = name;
        }
    }
    let real_py_parent = Path::new(&python)
        .parent()
        .expect("python parent dir")
        .to_path_buf();

    let combined_path =
        std::env::join_paths([sterile_bin.as_path(), real_py_parent.as_path()]).expect("join PATH");

    let out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path_or_self_str(),
            "-w",
            "1",
            "--json",
        ])
        .env_remove("PYRN_PYTHON")
        .env("PRE_COMMIT_HOME", &pc_home)
        .env("VIRTUAL_ENV", &sterile_venv)
        .env("PYRN_LAUNCHER_PREFIX", &sterile_venv)
        .env("PATH", &combined_path)
        .output()
        .expect("run pyrn under sterile pre-commit VIRTUAL_ENV");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "pyrn run must skip sterile pre-commit VIRTUAL_ENV and find real pytest Python on PATH:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let parsed: Value = serde_json::from_str(&stdout).expect("parse run json");
    assert_eq!(parsed["receipt"]["verdict"], "pass");
    assert_eq!(parsed["receipt"]["tests_passed"], 2);

    // Subtest 2: When an active pipx/tool virtualenv DOES have pytest reachable via an indirect
    // `.pth` directory (whose path does NOT contain the substring "pytest") or inherited site
    // packages, `resolve_python_exe` must KEEP that active tool virtualenv so dependencies
    // installed only in that environment remain importable!
    let pipx_venv = tmp.path().join("pipx").join("venvs").join("pyrn");
    let pipx_ok = Command::new(&python)
        .args(["-m", "venv", "--without-pip", pipx_venv.to_str().unwrap()])
        .status()
        .is_ok_and(|s| s.success());
    if !pipx_ok {
        return;
    }
    fs::write(pipx_venv.join("pipx_metadata.json"), "{}\n").unwrap();
    let pipx_py = if cfg!(windows) {
        pipx_venv.join("Scripts").join("python.exe")
    } else {
        pipx_venv.join("bin").join("python")
    };
    let parent_sp_out = Command::new(&python)
        .args([
            "-c",
            "import pathlib, pytest; print(pathlib.Path(pytest.__file__).resolve().parent.parent)",
        ])
        .output()
        .expect("locate pytest site-packages");
    assert!(parent_sp_out.status.success());
    let parent_sp = PathBuf::from(String::from_utf8_lossy(&parent_sp_out.stdout).trim());

    let pipx_sp_out = Command::new(&pipx_py)
        .args(["-c", "import site; print(site.getsitepackages()[0])"])
        .output()
        .expect("locate pipx site-packages");
    assert!(pipx_sp_out.status.success());
    let pipx_sp = PathBuf::from(String::from_utf8_lossy(&pipx_sp_out.stdout).trim());

    // Create a dynamic `import ...` `.pth` hook (no "pytest" substring in the `.pth` file or path!)
    // plus a unique module `pipx_only_dep_159.py` present ONLY in `pipx_sp`.
    let shared_link_file = tmp.path().join("shared_deps_pointer.txt");
    fs::write(&shared_link_file, parent_sp.to_string_lossy().as_bytes()).unwrap();
    fs::write(
        pipx_sp.join("custom_shared.pth"),
        format!(
            "import pathlib, sys; sys.path.append(pathlib.Path(r'{}').read_text(encoding='utf-8').strip())\n",
            shared_link_file.display()
        ),
    )
    .unwrap();
    fs::write(
        pipx_sp.join("pipx_only_dep_159.py"),
        "MARKER = 'FROM_ACTIVE_PIPX_VENV'\n",
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_pipx_only.py"),
        "import pipx_only_dep_159\n\ndef test_pipx_only():\n    assert pipx_only_dep_159.MARKER == 'FROM_ACTIVE_PIPX_VENV'\n",
    )
    .unwrap();

    let pipx_bin = pipx_py.parent().unwrap();
    let pipx_path = std::env::join_paths([pipx_bin, real_py_parent.as_path()]).unwrap();
    let pipx_run = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            repo.path_or_self_str(),
            "-w",
            "1",
            "tests/test_pipx_only.py",
            "--json",
        ])
        .env_remove("PYRN_PYTHON")
        .env("VIRTUAL_ENV", &pipx_venv)
        .env("PATH", &pipx_path)
        .output()
        .expect("run pyrn under active pipx venv with inherited pytest");
    assert!(
        pipx_run.status.success(),
        "active pipx venv with inherited pytest must not be skipped:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&pipx_run.stdout),
        String::from_utf8_lossy(&pipx_run.stderr)
    );
}

trait PathStrExt {
    fn path_or_self_str(&self) -> &str;
}
impl PathStrExt for PathBuf {
    fn path_or_self_str(&self) -> &str {
        self.to_str().expect("utf-8 path")
    }
}

#[test]
fn fail_on_empty_reconciles_verdict_and_ndjson_while_exempting_lf_lfnf_none() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("repo");
    let cache_dir = tmp.path().join("cache");
    init_sample_git_repo(&repo);

    let receipt_path = tmp.path().join("empty_receipt.json");
    let json_out_path = tmp.path().join("empty_report.json");

    // 1. `--fail-on-empty` sets `verdict = "failed"` across `--json`, `--receipt-out`, and `--json-out`.
    let out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "-w",
            "1",
            "-k",
            "nonexistent_filter_159",
            "--fail-on-empty",
            "--json",
            "--receipt-out",
            receipt_path.to_str().unwrap(),
            "--json-out",
            json_out_path.to_str().unwrap(),
        ])
        .output()
        .expect("run --fail-on-empty --json");
    assert_eq!(out.status.code(), Some(5));
    let json_env: Value = serde_json::from_slice(&out.stdout).expect("parse stdout json");
    assert_eq!(json_env["ok"], false);
    assert_eq!(json_env["exit_code"], 5);
    assert_eq!(json_env["receipt"]["verdict"], "failed");

    let receipt_val: Value =
        serde_json::from_str(&fs::read_to_string(&receipt_path).unwrap()).unwrap();
    assert_eq!(receipt_val["verdict"], "failed");

    let report_val: Value =
        serde_json::from_str(&fs::read_to_string(&json_out_path).unwrap()).unwrap();
    assert_eq!(report_val["verdict"], "failed");
    assert_eq!(report_val["exit_code"], 5);

    // 2. `--fail-on-empty --ndjson` emits `verdict: "failed"` and `exit_code: 5` in `run_finished`.
    let ndjson_out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "-w",
            "1",
            "-k",
            "nonexistent_filter_159",
            "--fail-on-empty",
            "--ndjson",
        ])
        .output()
        .expect("run --fail-on-empty --ndjson");
    assert_eq!(ndjson_out.status.code(), Some(5));
    let ndjson_events: Vec<Value> = String::from_utf8_lossy(&ndjson_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse ndjson line"))
        .collect();
    let finished = ndjson_events
        .iter()
        .find(|e| e["type"] == "run_finished")
        .expect("run_finished event present");
    assert_eq!(finished["verdict"], "failed");
    assert_eq!(finished["exit_code"], 5);

    // 3. `--lf --lfnf none` with no recorded prior failures exits 0 even with `--fail-on-empty`
    //    AND emits `run_started` + `run_finished` under `--ndjson`!
    let lf_out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            &python,
            "--cache-dir",
            cache_dir.to_str().unwrap(),
            "--lf",
            "--lfnf",
            "none",
            "--fail-on-empty",
            "--ndjson",
        ])
        .output()
        .expect("run --lf --lfnf none --fail-on-empty --ndjson");
    assert_eq!(
        lf_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&lf_out.stderr)
    );
    let lf_events: Vec<Value> = String::from_utf8_lossy(&lf_out.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse lf ndjson line"))
        .collect();
    assert!(
        lf_events.iter().any(|e| e["type"] == "run_started"),
        "expected run_started on --lf --lfnf none --ndjson, got: {lf_events:?}"
    );
    let lf_finished = lf_events
        .iter()
        .find(|e| e["type"] == "run_finished")
        .expect("expected run_finished on --lf --lfnf none --ndjson");
    assert_eq!(lf_finished["verdict"], "pass");
    assert_eq!(lf_finished["exit_code"], 0);

    // 4. `--tia --tier full --fail-on-empty` on a 0-test repository still exits 5 (`is_tia_zero_impact`
    //    must not mask FullVerified or 0-test-file suites).
    let empty_repo = tmp.path().join("empty_repo");
    fs::create_dir_all(empty_repo.join("tests")).unwrap();
    fs::write(
        empty_repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\n",
    )
    .unwrap();
    fs::write(empty_repo.join("app.py"), "X = 1\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci@example.com"][..],
        &["config", "user.name", "CI"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&empty_repo)
                .status()
                .unwrap()
                .success()
        );
    }
    let zero_suite_out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            empty_repo.to_str().unwrap(),
            "--python",
            &python,
            "--tia",
            "--tier",
            "full",
            "--fail-on-empty",
        ])
        .output()
        .expect("run --tia --tier full --fail-on-empty on 0-test repo");
    assert_eq!(zero_suite_out.status.code(), Some(5));
}

#[test]
fn collection_errors_panel_preserves_deep_exception_tail_and_honors_tb_long() {
    let Some(python) = find_test_python() else {
        return;
    };
    let tmp = tempfile::tempdir().expect("tempdir");
    let repo = tmp.path().join("broken_repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    fs::write(
        repo.join("pyproject.toml"),
        "[tool.pytest.ini_options]\ntestpaths = [\"tests\"]\npythonpath = [\".\"]\n",
    )
    .unwrap();
    // Create a 15-frame recursive call during module import so the traceback exceeds 30 lines,
    // placing the root-cause RuntimeError at the very bottom.
    fs::write(
        repo.join("deep_import_chain.py"),
        r#"def frame(depth: int) -> None:
    if depth < 15:
        frame(depth + 1)
    else:
        raise RuntimeError("DEEP_COLLECTION_ROOT_CAUSE_159")

frame(0)
"#,
    )
    .unwrap();
    fs::write(
        repo.join("tests/test_broken_collect.py"),
        "import deep_import_chain\n\ndef test_never_reached():\n    assert True\n",
    )
    .unwrap();

    // 1. Default `--tb=auto` in both `run` and `run --collect-only` preserves the bottom exception!
    for extra in [&[][..], &["--collect-only"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
            .arg("--plain")
            .args([
                "run",
                "--repo",
                repo.to_str().unwrap(),
                "--python",
                &python,
                "-w",
                "1",
            ])
            .args(extra)
            .output()
            .expect("run broken collection");
        assert!(!out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Collection Errors (1)"),
            "missing Collection Errors panel ({extra:?}):\n{stdout}"
        );
        assert!(
            stdout.contains("DEEP_COLLECTION_ROOT_CAUSE_159"),
            "Collection Errors panel truncated away the root-cause exception ({extra:?}):\n{stdout}"
        );
        assert!(
            stdout.contains("earlier lines omitted"),
            "expected tail-truncation notice under --tb=auto ({extra:?}):\n{stdout}"
        );
    }

    // 2. `--tb=long` renders the entire untruncated collection traceback!
    let long_out = Command::new(env!("CARGO_BIN_EXE_pyrn"))
        .args([
            "--plain",
            "run",
            "--repo",
            repo.to_str().unwrap(),
            "--python",
            &python,
            "-w",
            "1",
            "--tb=long",
        ])
        .output()
        .expect("run broken collection --tb=long");
    let long_stdout = String::from_utf8_lossy(&long_out.stdout);
    assert!(long_stdout.contains("DEEP_COLLECTION_ROOT_CAUSE_159"));
    assert!(
        !long_stdout.contains("earlier lines omitted"),
        "--tb=long must not omit collection traceback lines:\n{long_stdout}"
    );
}

#[test]
fn install_sh_blocks_silent_downgrade_when_version_is_implicit() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    let Some(bash) = find_bash_exe() else {
        return;
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let base_url = format!("http://127.0.0.1:{port}");
    let latest_loc = format!("{base_url}/tag/v0.4.0");

    let server = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut req_bytes = Vec::with_capacity(512);
                    let mut chunk = [0u8; 256];
                    while req_bytes.len() < 8192 {
                        match stream.read(&mut chunk) {
                            Ok(0) => break,
                            Ok(n) => {
                                req_bytes.extend_from_slice(&chunk[..n]);
                                if req_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let req = String::from_utf8_lossy(&req_bytes);
                    let path = req
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("");
                    if path == "/latest" {
                        let hdr = format!(
                            "HTTP/1.1 302 Found\r\nLocation: {latest_loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(hdr.as_bytes());
                    } else {
                        let _ = stream.write_all(
                            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                    while matches!(stream.read(&mut chunk), Ok(n) if n > 0) {}
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let tmp = tempfile::tempdir().expect("tempdir");
    let install_sh = workspace_root().join("docs").join("install.sh");
    let dir_posix = {
        let s = tmp.path().to_string_lossy().replace('\\', "/");
        if cfg!(windows) && s.len() >= 3 && s.as_bytes()[1] == b':' {
            format!(
                "/{}{}",
                (s.as_bytes()[0] as char).to_ascii_lowercase(),
                &s[2..]
            )
        } else {
            s
        }
    };

    let out = Command::new(&bash)
        .arg(install_sh.to_string_lossy().replace('\\', "/"))
        .env("PYRN_RELEASE_BASE_URL", &base_url)
        .env("PYRN_INSTALL_DIR", &dir_posix)
        .env("PYRN_NO_MODIFY_PATH", "1")
        .env("PYRN_CURRENT_VERSION", "99.0.0")
        .env_remove("PYRN_VERSION")
        .output()
        .expect("run install.sh downgrade check");

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();

    assert!(
        !out.status.success(),
        "install.sh must reject implicit downgrade from 99.0.0 to 0.4.0"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("refusing to downgrade"),
        "expected downgrade refusal from install.sh, got:\n{stderr}"
    );
}
