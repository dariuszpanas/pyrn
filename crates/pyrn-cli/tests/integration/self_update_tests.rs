//! Integration tests for `pyrn self status|update` and the Windows standalone installer (`docs/install.ps1`).

use std::fs;
use std::process::Command;

use crate::run_output_retry_busy;

#[test]
fn standalone_self_update_dry_run_preserves_install_dir_and_strips_v_prefix() {
    let dir = tempfile::tempdir().expect("temp standalone dir");
    let exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
    let copied_exe = dir.path().join(exe_name);
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &copied_exe).expect("copy pyrn binary");
    crate::write_standalone_receipt(&copied_exe, env!("CARGO_PKG_VERSION"));

    // Seed a stale `.pyrn-install.<guid>\previous.exe` backup and verify `self status` prunes it.
    let stale_dir = dir
        .path()
        .join(".pyrn-install.806c5ccd-14bc-4182-a7c9-19c3529ced88");
    fs::create_dir_all(&stale_dir).expect("create stale backup dir");
    fs::write(stale_dir.join("previous.exe"), b"old binary").expect("write stale backup");

    let status_out = run_output_retry_busy(
        Command::new(&copied_exe).args(["self", "status", "--json"]),
        "run self status",
    );
    assert!(
        status_out.status.success(),
        "self status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_stdout = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_stdout.contains("\"install_owner\": \"standalone\""),
        "expected standalone owner, got: {status_stdout}"
    );
    assert!(
        !stale_dir.exists(),
        "expected self status to prune unlocked stale backup directory"
    );

    // Dry-run with a leading `v` must normalize to bare X.Y.Z and forward PYRN_INSTALL_DIR.
    let dry_out = run_output_retry_busy(
        Command::new(&copied_exe).args(["self", "update", "--dry-run", "--version", "v0.2.3"]),
        "run self update --dry-run",
    );
    assert!(
        dry_out.status.success(),
        "self update --dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(
        dry_stdout.contains("PYRN_VERSION=0.2.3"),
        "expected bare PYRN_VERSION=0.2.3 in dry-run output, got: {dry_stdout}"
    );
    assert!(
        !dry_stdout.contains("PYRN_VERSION=v0.2.3"),
        "PYRN_VERSION must not include leading 'v': {dry_stdout}"
    );
    let actual_dir = dry_stdout
        .split_once("PYRN_INSTALL_DIR=")
        .and_then(|(_, rest)| rest.split_once(" PYRN_VERSION="))
        .map(|(dir_str, _)| dir_str)
        .unwrap_or_else(|| panic!("expected PYRN_INSTALL_DIR in dry-run output: {dry_stdout}"));
    let expected_canon = fs::canonicalize(dir.path()).expect("canonicalize tempdir");
    let actual_canon = fs::canonicalize(actual_dir)
        .unwrap_or_else(|e| panic!("canonicalize PYRN_INSTALL_DIR '{actual_dir}': {e}"));
    assert_eq!(
        actual_canon, expected_canon,
        "PYRN_INSTALL_DIR should resolve to copied binary directory: {dry_stdout}"
    );

    // Invalid standalone version must fail cleanly with exit code 2.
    let bad_out = run_output_retry_busy(
        Command::new(&copied_exe).args(["self", "update", "--dry-run", "--version", "v0.2"]),
        "run self update with invalid version",
    );
    assert!(!bad_out.status.success());
}

#[cfg(windows)]
#[test]
fn install_ps1_replaces_running_locked_executable_and_prunes_stale_backups() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;

    let version = env!("CARGO_PKG_VERSION");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => panic!("unsupported Windows test arch: {other}"),
    };
    let asset_name = format!("pyrn-{version}-{arch}-pc-windows-msvc.zip");
    let manifest_name = format!("pyrn-v{version}-sha256.txt");

    let stage_dir = tempfile::tempdir().expect("stage dir");
    let zip_path = stage_dir.path().join(&asset_name);

    // Package the compiled `pyrn.exe` into a release zip and compute its SHA-256 digest.
    let pack_script = r#"
param([string]$BinPath, [string]$ZipPath)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open($ZipPath, 'Create')
try {
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $BinPath, 'pyrn.exe')
} finally {
    $zip.Dispose()
}
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $stream = [IO.File]::OpenRead($ZipPath)
    try {
        [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
    } finally { $stream.Dispose() }
} finally { $sha.Dispose() }
"#;
    let pack_ps1 = stage_dir.path().join("pack.ps1");
    fs::write(&pack_ps1, pack_script).expect("write pack script");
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
        .expect("package release zip");
    assert!(
        pack_out.status.success(),
        "pack.ps1 failed: {}",
        String::from_utf8_lossy(&pack_out.stderr)
    );
    let zip_sha = String::from_utf8_lossy(&pack_out.stdout).trim().to_owned();
    assert_eq!(zip_sha.len(), 64, "expected 64-char sha256, got: {zip_sha}");
    let zip_bytes = Arc::new(fs::read(&zip_path).expect("read zip bytes"));
    let manifest_bytes = Arc::new(format!("{zip_sha}  {asset_name}\n").into_bytes());

    // Serve the release manifest and zip over a loopback HTTP server.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
    let port = listener.local_addr().expect("local addr").port();
    listener
        .set_nonblocking(true)
        .expect("set nonblocking listener");
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let zip_srv = Arc::clone(&zip_bytes);
    let manifest_srv = Arc::clone(&manifest_bytes);
    let manifest_path = format!("/download/v{version}/{manifest_name}");
    let asset_path = format!("/download/v{version}/{asset_name}");

    let server = thread::spawn(move || {
        let mut conn_handles = Vec::new();
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let zip_conn = Arc::clone(&zip_srv);
                    let manifest_conn = Arc::clone(&manifest_srv);
                    let manifest_path_conn = manifest_path.clone();
                    let asset_path_conn = asset_path.clone();
                    conn_handles.push(thread::spawn(move || {
                        // Restore blocking mode on accepted Winsock2 sockets so multi-megabyte
                        // zip transfers and request reads never fail with WouldBlock under load.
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
                        let first_line = req.lines().next().unwrap_or("");
                        let mut parts = first_line.split_whitespace();
                        let method = parts.next().unwrap_or("");
                        let path = parts.next().unwrap_or("");
                        if path == manifest_path_conn {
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

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let install_ps1 = repo_root.join("docs").join("install.ps1");
    assert!(install_ps1.is_file(), "docs/install.ps1 must exist");

    let install_dir = tempfile::tempdir().expect("install dir");
    let base_url = format!("http://127.0.0.1:{port}");

    let run_installer = || {
        Command::new("powershell")
            .env_remove("PSModulePath")
            .args([
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                install_ps1.to_str().unwrap(),
            ])
            .env("PYRN_RELEASE_BASE_URL", &base_url)
            .env("PYRN_VERSION", version)
            .env("PYRN_INSTALL_DIR", install_dir.path())
            .env("PYRN_NO_MODIFY_PATH", "1")
            .env("PYRN_NO_COMPLETIONS", "1")
            .output()
            .expect("invoke docs/install.ps1")
    };

    let count_staging_dirs = || -> usize {
        fs::read_dir(install_dir.path())
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(".pyrn-install."))
            })
            .count()
    };

    // 1. Fresh install succeeds cleanly with zero leftover staging directories.
    let first = run_installer();
    assert!(
        first.status.success(),
        "initial install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&first.stdout),
        String::from_utf8_lossy(&first.stderr)
    );
    assert_eq!(count_staging_dirs(), 0);
    assert!(install_dir.path().join("pyrn.exe").is_file());
    assert!(install_dir.path().join(".pyrn-native-receipt").is_file());

    // 2. Spawn the installed `pyrn.exe` so Windows holds a live executable image lock on it.
    let dummy_repo = tempfile::tempdir().expect("dummy repo");
    fs::create_dir_all(dummy_repo.path().join("tests")).unwrap();
    fs::write(
        dummy_repo.path().join("tests").join("test_hold.py"),
        "def test_hold():\n    assert True\n",
    )
    .unwrap();
    let hold_cmd = dummy_repo.path().join("hold.cmd");
    fs::write(&hold_cmd, "@echo off\r\nping -n 30 127.0.0.1 >nul\r\n").unwrap();

    let mut holder = Command::new(install_dir.path().join("pyrn.exe"))
        .args([
            "run",
            "--repo",
            dummy_repo.path().to_str().unwrap(),
            "--python",
            hold_cmd.to_str().unwrap(),
            "-w",
            "1",
        ])
        .spawn()
        .expect("spawn installed pyrn.exe");

    thread::sleep(Duration::from_millis(300));
    assert!(
        holder.try_wait().expect("poll holder").is_none(),
        "installed pyrn.exe exited before upgrade started"
    );

    // 3. Re-running install.ps1 while pyrn.exe is running must succeed (exit 0, no Delete error).
    let second = run_installer();
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    let second_stderr = String::from_utf8_lossy(&second.stderr);

    // Terminate the live holder process tree before assertions so we never leak child processes.
    let _ = Command::new("taskkill")
        .args(["/F", "/T", "/PID", &holder.id().to_string()])
        .output();
    let _ = holder.wait();

    assert!(
        second.status.success(),
        "locked in-place upgrade failed:\nstdout: {second_stdout}\nstderr: {second_stderr}"
    );
    assert!(
        second_stdout.contains(&format!("Installed pyrn {version} at")),
        "expected install confirmation, got: {second_stdout}"
    );
    assert!(
        !install_dir.path().join(".pyrn-native-lock").exists(),
        "install lock directory must be released"
    );
    assert_eq!(
        count_staging_dirs(),
        1,
        "locked previous.exe backup dir should remain while old process was alive"
    );

    // 4. Once the older process exits, a subsequent install prunes the stale backup directory.
    let third = run_installer();
    assert!(
        third.status.success(),
        "follow-up install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&third.stdout),
        String::from_utf8_lossy(&third.stderr)
    );
    assert_eq!(
        count_staging_dirs(),
        0,
        "stale .pyrn-install.<guid> directory must be pruned once unlocked"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = server.join();
}
