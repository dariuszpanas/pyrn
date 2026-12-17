//! End-to-end integration tests for `pyrn completion`, shell auto-detection,
//! idempotent `--install`/`--uninstall`, `PYRN_NO_COMPLETIONS=1` opt-out,
//! `pyrn self update` completion refresh, and installer integration.

use std::fs;
use std::path::Path;
use std::process::Command;

const PS_BLOCK_START: &str = "# >>> pyrn completion >>>";
const PS_BLOCK_END: &str = "# <<< pyrn completion <<<";

fn isolated_pyrn_cmd(home: &Path, xdg_data: &Path, xdg_config: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pyrn"));
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_DATA_HOME", xdg_data)
        .env("XDG_CONFIG_HOME", xdg_config)
        .env_remove("SHELL")
        .env_remove("FPATH")
        .env_remove("PYRN_COMPLETION_PROFILE")
        .env_remove("PYRN_NO_COMPLETIONS");
    cmd
}

#[test]
fn stdout_completion_retains_backward_compatibility_for_all_shells() {
    let root = tempfile::tempdir().expect("tempdir");
    let home = root.path().join("home");
    let xdg_data = root.path().join("xdg-data");
    let xdg_config = root.path().join("xdg-config");

    for (shell, expected_marker) in [
        ("bash", "_pyrn()"),
        ("zsh", "#compdef pyrn"),
        ("fish", "__fish_pyrn"),
        ("powershell", "Register-ArgumentCompleter"),
        ("elvish", "set edit:completion:arg-completer[pyrn]"),
    ] {
        let out = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
            .args(["completion", shell])
            .output()
            .expect("run pyrn completion");
        assert!(
            out.status.success(),
            "pyrn completion {shell} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
        assert!(
            stdout.contains(expected_marker),
            "expected `{expected_marker}` in {shell} completion output"
        );
    }

    assert!(
        !xdg_data.exists() && !xdg_config.exists(),
        "stdout completion mode must not write any files"
    );
}

#[test]
fn completion_flag_conflicts_and_missing_shell_errors_are_clear() {
    let root = tempfile::tempdir().expect("tempdir");
    let home = root.path().join("home");
    let xdg_data = root.path().join("xdg-data");
    let xdg_config = root.path().join("xdg-config");

    let conflict = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--install", "--uninstall", "bash"])
        .output()
        .expect("run conflicting completion flags");
    assert_eq!(conflict.status.code(), Some(2));

    let bare = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion"])
        .output()
        .expect("run bare pyrn completion");
    assert_eq!(bare.status.code(), Some(2));

    let bad_shell = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--install"])
        .env("SHELL", "/bin/csh")
        .output()
        .expect("run auto-detect with unknown shell");
    assert_eq!(bad_shell.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_shell.stderr).contains("/bin/csh"),
        "expected unknown SHELL diagnostic, got: {}",
        String::from_utf8_lossy(&bad_shell.stderr)
    );
}

#[test]
fn cli_auto_detect_and_idempotent_install_uninstall_across_shells() {
    let root = tempfile::tempdir().expect("tempdir");
    let home = root.path().join("home");
    let xdg_data = root.path().join("xdg-data");
    let xdg_config = root.path().join("xdg-config");

    // 1. Bash via auto-detected SHELL=/bin/bash
    let bash_out = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--install"])
        .env("SHELL", "/bin/bash")
        .output()
        .expect("install bash completion");
    assert!(
        bash_out.status.success(),
        "{}",
        String::from_utf8_lossy(&bash_out.stderr)
    );
    let bash_file = xdg_data.join("bash-completion/completions/pyrn");
    assert!(bash_file.is_file());
    let bash_body = fs::read_to_string(&bash_file).unwrap();
    assert!(bash_body.contains("_pyrn()"));

    // Idempotent second install + uninstall twice
    let bash_again = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--install", "bash"])
        .output()
        .expect("reinstall bash completion");
    assert!(bash_again.status.success());
    assert_eq!(fs::read_to_string(&bash_file).unwrap(), bash_body);

    for _ in 0..2 {
        let rm = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
            .args(["completion", "--uninstall"])
            .env("SHELL", "/bin/bash")
            .output()
            .expect("uninstall bash completion");
        assert!(rm.status.success());
    }
    assert!(!bash_file.exists());

    // 2. Zsh via auto-detected SHELL=/opt/homebrew/bin/zsh (verifies fpath tip & ValueHints)
    let zsh_out = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--install"])
        .env("SHELL", "/opt/homebrew/bin/zsh")
        .output()
        .expect("install zsh completion");
    assert!(
        zsh_out.status.success(),
        "{}",
        String::from_utf8_lossy(&zsh_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&zsh_out.stdout).contains("fpath"),
        "expected zsh fpath hint in stdout: {}",
        String::from_utf8_lossy(&zsh_out.stdout)
    );
    let zsh_file = xdg_data.join("zsh/site-functions/_pyrn");
    let zsh_body = fs::read_to_string(&zsh_file).unwrap();
    assert!(zsh_body.contains("#compdef pyrn"));
    assert!(zsh_body.contains("_files -/"));
    assert!(zsh_body.contains("_absolute_command_paths"));

    let zsh_rm = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--uninstall", "zsh"])
        .output()
        .expect("uninstall zsh completion");
    assert!(zsh_rm.status.success());
    assert!(!zsh_file.exists());

    // 3. Fish via auto-detected SHELL=/usr/bin/fish
    let fish_out = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--install"])
        .env("SHELL", "/usr/bin/fish")
        .output()
        .expect("install fish completion");
    assert!(
        fish_out.status.success(),
        "{}",
        String::from_utf8_lossy(&fish_out.stderr)
    );
    let fish_file = xdg_config.join("fish/completions/pyrn.fish");
    assert!(fish_file.is_file());
    assert!(
        fs::read_to_string(&fish_file)
            .unwrap()
            .contains("__fish_pyrn")
    );

    let fish_rm = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
        .args(["completion", "--uninstall"])
        .env("SHELL", "/usr/bin/fish")
        .output()
        .expect("uninstall fish completion");
    assert!(fish_rm.status.success());
    assert!(!fish_file.exists());

    // 4. PowerShell with custom PYRN_COMPLETION_PROFILE (pre-existing lines preserved + idempotent)
    let ps_profile = root.path().join("ps/profile.ps1");
    fs::create_dir_all(ps_profile.parent().unwrap()).unwrap();
    let user_profile = "Set-Alias g git\n";
    fs::write(&ps_profile, user_profile).unwrap();

    for _ in 0..2 {
        let ps_out = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
            .args(["completion", "--install", "powershell"])
            .env("PYRN_COMPLETION_PROFILE", &ps_profile)
            .output()
            .expect("install powershell completion");
        assert!(
            ps_out.status.success(),
            "{}",
            String::from_utf8_lossy(&ps_out.stderr)
        );
    }
    let ps_script = xdg_config.join("pyrn/completions/pyrn.ps1");
    assert!(ps_script.is_file());
    let profile_after = fs::read_to_string(&ps_profile).unwrap();
    assert!(profile_after.starts_with(user_profile));
    assert_eq!(profile_after.matches(PS_BLOCK_START).count(), 1);
    assert_eq!(profile_after.matches(PS_BLOCK_END).count(), 1);

    for _ in 0..2 {
        let ps_rm = isolated_pyrn_cmd(&home, &xdg_data, &xdg_config)
            .args(["completion", "--uninstall", "powershell"])
            .env("PYRN_COMPLETION_PROFILE", &ps_profile)
            .output()
            .expect("uninstall powershell completion");
        assert!(ps_rm.status.success());
    }
    assert!(!ps_script.exists());
    assert_eq!(fs::read_to_string(&ps_profile).unwrap(), user_profile);
}

#[test]
fn self_update_refreshes_installed_completions_and_respects_no_completions_opt_out() {
    let root = tempfile::tempdir().expect("tempdir");
    let cargo_bin = root.path().join(".cargo").join("bin");
    let fake_bin = root.path().join("fake-bin");
    let home = root.path().join("home");
    let xdg_data = root.path().join("xdg-data");
    let xdg_config = root.path().join("xdg-config");
    fs::create_dir_all(&cargo_bin).unwrap();
    fs::create_dir_all(&fake_bin).unwrap();

    let exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
    let cargo_pyrn = cargo_bin.join(exe_name);
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &cargo_pyrn).expect("copy pyrn binary");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let fake_cargo = fake_bin.join("cargo");
        fs::write(&fake_cargo, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&fake_cargo).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_cargo, perms).unwrap();
    }

    #[cfg(windows)]
    {
        let stub_rs = fake_bin.join("fake_cargo.rs");
        let fake_cargo = fake_bin.join("cargo.exe");
        fs::write(&stub_rs, "fn main() {}\n").unwrap();
        let status = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&fake_cargo)
            .arg(&stub_rs)
            .status()
            .expect("compile fake cargo.exe");
        assert!(status.success(), "rustc failed building fake cargo.exe");
    }

    let bash_file = xdg_data.join("bash-completion/completions/pyrn");
    fs::create_dir_all(bash_file.parent().unwrap()).unwrap();
    fs::write(&bash_file, "# stale completion sentinel\n").unwrap();

    let path_sep = if cfg!(windows) { ";" } else { ":" };
    let test_path = format!(
        "{}{path_sep}{}",
        fake_bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // 1. With PYRN_NO_COMPLETIONS=1, `pyrn self update` must NOT overwrite the stale file.
    let mut opt_out_cmd = Command::new(&cargo_pyrn);
    opt_out_cmd
        .args(["--plain", "self", "update"])
        .env("PATH", &test_path)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("PYRN_NO_COMPLETIONS", "1");
    let opt_out = crate::run_output_retry_busy(&mut opt_out_cmd, "self update with opt-out");
    assert!(
        opt_out.status.success(),
        "self update failed: {}",
        String::from_utf8_lossy(&opt_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&bash_file).unwrap(),
        "# stale completion sentinel\n",
        "PYRN_NO_COMPLETIONS=1 must suppress completion refresh"
    );

    // 2. Without PYRN_NO_COMPLETIONS, `pyrn self update` refreshes already-installed completions.
    let mut refresh_cmd = Command::new(&cargo_pyrn);
    refresh_cmd
        .args(["--plain", "self", "update"])
        .env("PATH", &test_path)
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_DATA_HOME", &xdg_data)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env_remove("PYRN_NO_COMPLETIONS");
    let refresh = crate::run_output_retry_busy(&mut refresh_cmd, "self update refresh");
    assert!(
        refresh.status.success(),
        "self update failed: {}",
        String::from_utf8_lossy(&refresh.stderr)
    );
    let updated = fs::read_to_string(&bash_file).unwrap();
    assert!(
        updated.contains("_pyrn()"),
        "expected refreshed bash completion script after self update"
    );
}

#[cfg(any(windows, unix))]
struct LoopbackReleaseServer {
    base_url: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(windows, unix))]
impl LoopbackReleaseServer {
    fn start(
        manifest_path: String,
        manifest_bytes: Vec<u8>,
        asset_path: String,
        archive_bytes: Vec<u8>,
    ) -> Self {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        use std::thread;
        use std::time::Duration;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut req = Vec::new();
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = stream.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            req.extend_from_slice(&buf[..n]);
                            if req.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        let req_str = String::from_utf8_lossy(&req);
                        let path = req_str
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("");
                        let body = if path == manifest_path {
                            Some(manifest_bytes.as_slice())
                        } else if path == asset_path {
                            Some(archive_bytes.as_slice())
                        } else {
                            None
                        };
                        if let Some(bytes) = body {
                            let header = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                bytes.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(bytes);
                        } else {
                            let _ = stream.write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        }
                        let _ = stream.flush();
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            base_url: format!("http://127.0.0.1:{port}"),
            stop,
            handle: Some(handle),
        }
    }
}

#[cfg(any(windows, unix))]
impl Drop for LoopbackReleaseServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(windows)]
#[test]
fn install_ps1_auto_installs_completions_and_respects_no_completions_and_best_effort() {
    let version = env!("CARGO_PKG_VERSION");
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        other => panic!("unsupported test arch: {other}"),
    };
    let asset = format!("pyrn-{version}-{arch}-pc-windows-msvc.zip");
    let manifest_name = format!("pyrn-v{version}-sha256.txt");

    let stage_dir = tempfile::tempdir().expect("stage dir");
    let staged_exe = stage_dir.path().join("pyrn.exe");
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &staged_exe).expect("copy pyrn.exe");
    let archive_path = stage_dir.path().join(&asset);
    let zip_status = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "Add-Type -AssemblyName System.IO.Compression.FileSystem; \
             $zip = [IO.Compression.ZipFile]::Open($env:PYRN_ZIP_DST, 'Create'); \
             try { [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $env:PYRN_ZIP_SRC, 'pyrn.exe') | Out-Null } \
             finally { $zip.Dispose() }",
        ])
        .env("PYRN_ZIP_SRC", &staged_exe)
        .env("PYRN_ZIP_DST", &archive_path)
        .status()
        .expect("zip pyrn.exe");
    assert!(zip_status.success());

    let archive_bytes = fs::read(&archive_path).unwrap();
    let archive_sha = crate::sha256_file_hex(&archive_path);
    let manifest_bytes = format!("{archive_sha}  {asset}\n").into_bytes();
    let server = LoopbackReleaseServer::start(
        format!("/download/v{version}/{manifest_name}"),
        manifest_bytes,
        format!("/download/v{version}/{asset}"),
        archive_bytes,
    );

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let install_ps1 = repo_root.join("docs").join("install.ps1");

    let run_install =
        |install_dir: &Path, home: &Path, xdg_cfg: &Path, profile: &Path, opt_out: bool| {
            let mut cmd = Command::new("powershell");
            cmd.env_remove("PSModulePath")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    install_ps1.to_str().unwrap(),
                ])
                .env("PYRN_RELEASE_BASE_URL", &server.base_url)
                .env("PYRN_VERSION", version)
                .env("PYRN_INSTALL_DIR", install_dir)
                .env("PYRN_NO_MODIFY_PATH", "1")
                .env("HOME", home)
                .env("USERPROFILE", home)
                .env("XDG_CONFIG_HOME", xdg_cfg)
                .env("PYRN_COMPLETION_PROFILE", profile)
                .env_remove("SHELL");
            if opt_out {
                cmd.env("PYRN_NO_COMPLETIONS", "1");
            } else {
                cmd.env_remove("PYRN_NO_COMPLETIONS");
            }
            cmd.output().expect("run install.ps1")
        };

    // 1. PYRN_NO_COMPLETIONS=1 skips completion installation cleanly.
    let dir1 = tempfile::tempdir().unwrap();
    let home1 = dir1.path().join("home");
    let cfg1 = dir1.path().join("cfg");
    let prof1 = dir1.path().join("profile.ps1");
    let out1 = run_install(&dir1.path().join("bin"), &home1, &cfg1, &prof1, true);
    assert!(
        out1.status.success(),
        "install.ps1 with opt-out failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(!cfg1.join("pyrn/completions/pyrn.ps1").exists());
    assert!(!prof1.exists());

    // 2. Default install automatically creates pyrn.ps1 and fenced profile block.
    let dir2 = tempfile::tempdir().unwrap();
    let home2 = dir2.path().join("home");
    let cfg2 = dir2.path().join("cfg");
    let prof2 = dir2.path().join("profile.ps1");
    let out2 = run_install(&dir2.path().join("bin"), &home2, &cfg2, &prof2, false);
    let out2_stdout = String::from_utf8_lossy(&out2.stdout);
    assert!(
        out2.status.success(),
        "install.ps1 failed:\nstdout: {out2_stdout}\nstderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        out2_stdout.contains("Installed powershell completions to")
            && out2_stdout.contains("Updated PowerShell profile at"),
        "install.ps1 must preserve completion output hints, got:\n{out2_stdout}"
    );
    assert!(cfg2.join("pyrn/completions/pyrn.ps1").is_file());
    let prof2_text = fs::read_to_string(&prof2).unwrap();
    assert!(prof2_text.contains(PS_BLOCK_START));
    assert!(prof2_text.contains(PS_BLOCK_END));

    // 3. When PYRN_COMPLETION_PROFILE is unset, install.ps1 targets the invoking host's $PROFILE
    //    (even if another PowerShell edition's profile exists) and does not leak the env var.
    let dir_host = tempfile::tempdir().unwrap();
    let home_host = dir_host.path().join("home");
    let cfg_host = dir_host.path().join("cfg");
    let other_edition_profile = home_host
        .join("Documents")
        .join("PowerShell")
        .join("Microsoft.PowerShell_profile.ps1");
    fs::create_dir_all(other_edition_profile.parent().unwrap()).unwrap();
    fs::write(&other_edition_profile, "# ps7 profile\n").unwrap();
    let host_profile = dir_host
        .path()
        .join("invoking-host")
        .join("Microsoft.PowerShell_profile.ps1");
    let host_out = Command::new("powershell")
        .env_remove("PSModulePath")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            "$PROFILE = $env:TEST_HOST_PROFILE; & $env:TEST_INSTALL_PS1; \
             if (Test-Path Env:PYRN_COMPLETION_PROFILE) { throw 'leaked PYRN_COMPLETION_PROFILE' }",
        ])
        .env("TEST_HOST_PROFILE", &host_profile)
        .env("TEST_INSTALL_PS1", &install_ps1)
        .env("PYRN_RELEASE_BASE_URL", &server.base_url)
        .env("PYRN_VERSION", version)
        .env("PYRN_INSTALL_DIR", dir_host.path().join("bin"))
        .env("PYRN_NO_MODIFY_PATH", "1")
        .env("HOME", &home_host)
        .env("USERPROFILE", &home_host)
        .env("XDG_CONFIG_HOME", &cfg_host)
        .env_remove("PYRN_COMPLETION_PROFILE")
        .env_remove("PYRN_NO_COMPLETIONS")
        .env_remove("SHELL")
        .output()
        .expect("run install.ps1 with invoking host $PROFILE");
    assert!(
        host_out.status.success(),
        "install.ps1 host $PROFILE test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&host_out.stdout),
        String::from_utf8_lossy(&host_out.stderr)
    );
    assert!(
        fs::read_to_string(&host_profile)
            .unwrap()
            .contains(PS_BLOCK_START),
        "expected completion block in invoking host $PROFILE"
    );
    assert_eq!(
        fs::read_to_string(&other_edition_profile).unwrap(),
        "# ps7 profile\n",
        "other PowerShell edition profile must remain untouched"
    );

    // 4. Unwritable profile (directory at profile path) never fails installation.
    let dir3 = tempfile::tempdir().unwrap();
    let home3 = dir3.path().join("home");
    let cfg3 = dir3.path().join("cfg");
    let prof3 = dir3.path().join("profile-is-a-dir");
    fs::create_dir_all(&prof3).unwrap();
    let out3 = run_install(&dir3.path().join("bin"), &home3, &cfg3, &prof3, false);
    assert!(
        out3.status.success(),
        "install.ps1 must stay best-effort even when completion setup fails:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out3.stdout),
        String::from_utf8_lossy(&out3.stderr)
    );
}

#[cfg(unix)]
#[test]
fn install_sh_auto_installs_completions_and_respects_no_completions_and_best_effort() {
    let version = env!("CARGO_PKG_VERSION");
    let os = if cfg!(target_os = "macos") {
        "apple-darwin"
    } else if cfg!(target_os = "linux") {
        "unknown-linux-musl"
    } else {
        return;
    };
    let arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => return,
    };
    let asset = format!("pyrn-{version}-{arch}-{os}.tar.gz");
    let manifest_name = format!("pyrn-v{version}-sha256.txt");

    let stage_dir = tempfile::tempdir().expect("stage dir");
    let staged_exe = stage_dir.path().join("pyrn");
    fs::copy(env!("CARGO_BIN_EXE_pyrn"), &staged_exe).expect("copy pyrn binary");
    let archive_path = stage_dir.path().join(&asset);
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive_path)
        .args(["-C"])
        .arg(stage_dir.path())
        .arg("pyrn")
        .status()
        .expect("tar pyrn");
    assert!(tar_status.success(), "tar -czf failed");

    let archive_bytes = fs::read(&archive_path).unwrap();
    let archive_sha = crate::sha256_file_hex(&archive_path);
    let manifest_bytes = format!("{archive_sha}  {asset}\n").into_bytes();
    let server = LoopbackReleaseServer::start(
        format!("/download/v{version}/{manifest_name}"),
        manifest_bytes,
        format!("/download/v{version}/{asset}"),
        archive_bytes,
    );

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let install_sh = repo_root.join("docs").join("install.sh");

    let run_install =
        |install_dir: &Path, home: &Path, xdg_data: &Path, shell: &str, opt_out: bool| {
            let mut cmd = Command::new("sh");
            cmd.arg(&install_sh)
                .env("PYRN_RELEASE_BASE_URL", &server.base_url)
                .env("PYRN_VERSION", version)
                .env("PYRN_INSTALL_DIR", install_dir)
                .env("PYRN_NO_MODIFY_PATH", "1")
                .env("HOME", home)
                .env("XDG_DATA_HOME", xdg_data)
                .env("SHELL", shell);
            if opt_out {
                cmd.env("PYRN_NO_COMPLETIONS", "1");
            } else {
                cmd.env_remove("PYRN_NO_COMPLETIONS");
            }
            cmd.output().expect("run install.sh")
        };

    // 1. Opt-out via PYRN_NO_COMPLETIONS=1 writes no completion file.
    let dir1 = tempfile::tempdir().unwrap();
    let out1 = run_install(
        &dir1.path().join("bin"),
        &dir1.path().join("home"),
        &dir1.path().join("xdg-data"),
        "/bin/bash",
        true,
    );
    assert!(
        out1.status.success(),
        "install.sh with opt-out failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(
        !dir1
            .path()
            .join("xdg-data/bash-completion/completions/pyrn")
            .exists()
    );

    // 2. Default install auto-installs bash completion under XDG_DATA_HOME and prints confirmation.
    let dir2 = tempfile::tempdir().unwrap();
    let out2 = run_install(
        &dir2.path().join("bin"),
        &dir2.path().join("home"),
        &dir2.path().join("xdg-data"),
        "/bin/bash",
        false,
    );
    let out2_stdout = String::from_utf8_lossy(&out2.stdout);
    assert!(
        out2.status.success(),
        "install.sh failed:\nstdout: {out2_stdout}\nstderr: {}",
        String::from_utf8_lossy(&out2.stderr)
    );
    assert!(
        out2_stdout.contains("Installed bash completions to"),
        "install.sh must preserve completion confirmation, got:\n{out2_stdout}"
    );
    let comp2 = dir2
        .path()
        .join("xdg-data/bash-completion/completions/pyrn");
    assert!(comp2.is_file());
    assert!(fs::read_to_string(&comp2).unwrap().contains("_pyrn()"));

    // 3. Zsh install preserves the $fpath activation hint on stdout when not on FPATH.
    let dir_zsh = tempfile::tempdir().unwrap();
    let out_zsh = run_install(
        &dir_zsh.path().join("bin"),
        &dir_zsh.path().join("home"),
        &dir_zsh.path().join("xdg-data"),
        "/bin/zsh",
        false,
    );
    let out_zsh_stdout = String::from_utf8_lossy(&out_zsh.stdout);
    assert!(
        out_zsh.status.success(),
        "install.sh for zsh failed:\nstdout: {out_zsh_stdout}\nstderr: {}",
        String::from_utf8_lossy(&out_zsh.stderr)
    );
    assert!(
        out_zsh_stdout.contains("Installed zsh completions to") && out_zsh_stdout.contains("fpath"),
        "install.sh must preserve zsh $fpath activation hint, got:\n{out_zsh_stdout}"
    );
    assert!(
        dir_zsh
            .path()
            .join("xdg-data/zsh/site-functions/_pyrn")
            .is_file()
    );

    // 4. Unknown SHELL never fails installation (best-effort) and stays quiet on stderr/stdout errors.
    let dir3 = tempfile::tempdir().unwrap();
    let out3 = run_install(
        &dir3.path().join("bin"),
        &dir3.path().join("home"),
        &dir3.path().join("xdg-data"),
        "/bin/unknown-shell",
        false,
    );
    assert!(
        out3.status.success(),
        "install.sh must remain best-effort when completion setup fails:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out3.stdout),
        String::from_utf8_lossy(&out3.stderr)
    );
}
