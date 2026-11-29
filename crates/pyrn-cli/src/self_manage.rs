//! Installation inspection and self-update helpers (`pyrn self status|update`).

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const INSTALL_SH_URL: &str = "https://dariuszpanas.github.io/pyrn/install.sh";
const INSTALL_PS1_URL: &str = "https://dariuszpanas.github.io/pyrn/install.ps1";

/// Structured snapshot returned by `pyrn self status`.
#[derive(Debug, Clone, Serialize)]
pub struct SelfStatus {
    pub version: String,
    pub executable: String,
    pub target: String,
    pub install_owner: String,
    pub update_hint: String,
}

/// Concrete command and environment plan for `pyrn self update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    pub program: String,
    pub args: Vec<String>,
    pub env: Vec<(String, OsString)>,
    pub display: String,
}

#[must_use]
pub fn current_target_triple() -> &'static str {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-musl"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        all(target_os = "macos", target_arch = "x86_64"),
        all(target_os = "macos", target_arch = "aarch64"),
        all(target_os = "windows", target_arch = "x86_64"),
        all(target_os = "windows", target_arch = "aarch64"),
    )))]
    {
        "unknown"
    }
}

/// Detect how the current `pyrn` executable was installed.
#[must_use]
pub fn detect_install_owner(exe: &Path) -> (&'static str, String) {
    let norm = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if norm.contains("/.cargo/bin/") {
        return (
            "cargo",
            "cargo install --locked --force pyrn-cli".to_owned(),
        );
    }
    if norm.contains("/uv/tools/") || norm.contains("/site-packages/pyrn/_bin/") {
        return ("uv-tool", "uv tool upgrade pyrn".to_owned());
    }
    if norm.contains("/target/debug/") || norm.contains("/target/release/") {
        return (
            "cargo-build",
            "rebuild from local checkout with `cargo build --release -p pyrn-cli`".to_owned(),
        );
    }
    if cfg!(windows) {
        ("standalone", format!("irm {INSTALL_PS1_URL} | iex"))
    } else {
        ("standalone", format!("curl -fsSL {INSTALL_SH_URL} | sh"))
    }
}

/// Normalize an optional user-supplied version string, stripping at most one leading `v`/`V`.
pub fn normalize_version(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    if stripped.is_empty()
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        bail!("invalid --version '{raw}'");
    }
    Ok(stripped.to_owned())
}

fn is_final_release_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let Some(major) = parts.next() else {
        return false;
    };
    let Some(minor) = parts.next() else {
        return false;
    };
    let Some(patch) = parts.next() else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    [major, minor, patch].into_iter().all(|seg| {
        !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_digit())
            && (seg == "0" || !seg.starts_with('0'))
    })
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\")
        && rest.len() >= 2
        && rest.as_bytes()[1] == b':'
    {
        return rest.to_owned();
    }
    raw.to_owned()
}

fn standalone_install_dir(exe: &Path, is_windows: bool) -> Option<OsString> {
    if is_windows {
        if let Some(raw) = exe.to_str() {
            let cleaned = strip_windows_verbatim_prefix(raw);
            let idx = cleaned.rfind(['\\', '/'])?;
            let dir = &cleaned[..idx];
            if dir.is_empty() {
                return None;
            }
            if dir.len() == 2 && dir.as_bytes()[1] == b':' {
                return Some(OsString::from(format!(r"{dir}\")));
            }
            return Some(OsString::from(dir));
        }
        let parent = exe.parent()?;
        if parent.as_os_str().is_empty() {
            None
        } else {
            Some(parent.as_os_str().to_os_string())
        }
    } else {
        let parent = exe.parent()?;
        if parent.as_os_str().is_empty() {
            None
        } else {
            Some(parent.as_os_str().to_os_string())
        }
    }
}

fn is_stale_install_backup_dir_name(name: &str) -> bool {
    let Some(guid) = name.strip_prefix(".pyrn-install.") else {
        return false;
    };
    let bytes = guid.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if *b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Opportunistically remove unlocked `.pyrn-install.<guid>` staging directories left behind when
/// a running Windows `pyrn.exe` replaced itself. Refuses to follow symlinks/reparse points or
/// delete directories containing unexpected files.
pub fn prune_stale_install_backups(install_dir: &Path) -> usize {
    if install_dir.join(".pyrn-native-lock").exists() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(install_dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !is_stale_install_backup_dir_name(name_str) {
            continue;
        }
        let dir_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&dir_path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let prev_exe = dir_path.join("previous.exe");
        // Only prune directories containing a deferred `previous.exe` so a fresh empty staging dir
        // created by a concurrent installer is never removed.
        let Ok(prev_meta) = fs::symlink_metadata(&prev_exe) else {
            continue;
        };
        let pft = prev_meta.file_type();
        if pft.is_symlink() || !pft.is_file() {
            continue;
        }
        if fs::remove_file(&prev_exe).is_err() {
            continue;
        }
        if fs::remove_dir(&dir_path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Build the concrete update execution plan for the given installation owner and platform.
pub fn build_update_plan(
    exe: &Path,
    owner: &str,
    version: Option<&str>,
    is_windows: bool,
) -> Result<UpdatePlan> {
    let clean_version = match version {
        Some(v) => Some(normalize_version(v)?),
        None => None,
    };

    match owner {
        "cargo-build" => {
            bail!(
                "cannot self-update a local Cargo target build ({}); rebuild from your checkout or install a standalone release",
                exe.display()
            );
        }
        "cargo" => {
            let mut args = vec![
                "install".to_owned(),
                "--locked".to_owned(),
                "--force".to_owned(),
                "pyrn-cli".to_owned(),
            ];
            if let Some(ver) = clean_version {
                args.push("--version".to_owned());
                args.push(ver);
            }
            let display = format!("cargo {}", args.join(" "));
            Ok(UpdatePlan {
                program: "cargo".to_owned(),
                args,
                env: Vec::new(),
                display,
            })
        }
        "uv-tool" => {
            let args = match clean_version {
                Some(ver) => vec![
                    "tool".to_owned(),
                    "install".to_owned(),
                    "--force".to_owned(),
                    format!("pyrn=={ver}"),
                ],
                None => vec!["tool".to_owned(), "upgrade".to_owned(), "pyrn".to_owned()],
            };
            let display = format!("uv {}", args.join(" "));
            Ok(UpdatePlan {
                program: "uv".to_owned(),
                args,
                env: Vec::new(),
                display,
            })
        }
        _ => {
            if let Some(ref ver) = clean_version
                && !is_final_release_version(ver)
            {
                bail!("standalone --version must be a final X.Y.Z release (got '{ver}')");
            }
            let mut env_pairs: Vec<(String, OsString)> = Vec::new();
            if let Some(install_dir) = standalone_install_dir(exe, is_windows) {
                env_pairs.push(("PYRN_INSTALL_DIR".to_owned(), install_dir));
            }
            if let Some(ver) = clean_version {
                env_pairs.push(("PYRN_VERSION".to_owned(), OsString::from(ver)));
            }
            let env_prefix = env_pairs
                .iter()
                .map(|(k, v)| format!("{k}={} ", v.to_string_lossy()))
                .collect::<String>();
            if is_windows {
                let ps_cmd = format!("irm {INSTALL_PS1_URL} | iex");
                Ok(UpdatePlan {
                    program: "powershell".to_owned(),
                    args: vec![
                        "-NoProfile".to_owned(),
                        "-ExecutionPolicy".to_owned(),
                        "Bypass".to_owned(),
                        "-Command".to_owned(),
                        ps_cmd.clone(),
                    ],
                    env: env_pairs,
                    display: format!("{env_prefix}{ps_cmd}"),
                })
            } else {
                let sh_cmd = format!("curl -fsSL {INSTALL_SH_URL} | sh");
                Ok(UpdatePlan {
                    program: "sh".to_owned(),
                    args: vec!["-c".to_owned(), sh_cmd.clone()],
                    env: env_pairs,
                    display: format!("{env_prefix}{sh_cmd}"),
                })
            }
        }
    }
}

/// Collect current installation diagnostics.
pub fn inspect_self_status() -> Result<SelfStatus> {
    let exe = env::current_exe().context("resolve current pyrn executable path")?;
    let (owner, hint) = detect_install_owner(&exe);
    if owner == "standalone"
        && let Some(parent) = exe.parent()
    {
        let _ = prune_stale_install_backups(parent);
    }
    let clean_exe = if cfg!(windows) {
        PathBuf::from(strip_windows_verbatim_prefix(&exe.to_string_lossy()))
    } else {
        exe
    };
    Ok(SelfStatus {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        executable: clean_exe.display().to_string(),
        target: current_target_triple().to_owned(),
        install_owner: owner.to_owned(),
        update_hint: hint,
    })
}

/// Perform (or preview with `dry_run`) a self-update through the owning installation channel.
pub fn run_self_update(dry_run: bool, version: Option<&str>) -> Result<String> {
    let exe_path = env::current_exe().context("resolve current pyrn executable path")?;
    let (owner, _) = detect_install_owner(&exe_path);
    if owner == "standalone"
        && let Some(parent) = exe_path.parent()
    {
        let _ = prune_stale_install_backups(parent);
    }
    let plan = build_update_plan(&exe_path, owner, version, cfg!(windows))?;

    if dry_run {
        return Ok(format!("[dry-run] would run: {}", plan.display));
    }

    let mut cmd = Command::new(&plan.program);
    cmd.args(&plan.args);
    if plan.program == "powershell" {
        // Avoid inheriting PowerShell 7 (`pwsh`) module paths into Windows PowerShell 5.1,
        // which breaks `Microsoft.PowerShell.Utility` cmdlets such as `irm`.
        cmd.env_remove("PSModulePath");
    }
    for (key, val) in &plan.env {
        cmd.env(key, val);
    }
    let st = cmd
        .status()
        .with_context(|| format!("invoke {}", plan.program))?;
    if !st.success() {
        bail!("`{}` exited with status {st}", plan.display);
    }

    if owner == "standalone" {
        if let Some(parent) = exe_path.parent() {
            let _ = prune_stale_install_backups(parent);
        }
        Ok("Updated standalone pyrn installation via verified release installer.".to_owned())
    } else {
        Ok(format!("Updated pyrn via `{}`.", plan.display))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_version_strips_single_v_prefix_and_rejects_invalid_values() {
        assert_eq!(normalize_version("0.2.3").unwrap(), "0.2.3");
        assert_eq!(normalize_version("v0.2.3").unwrap(), "0.2.3");
        assert_eq!(normalize_version(" V1.0.0 ").unwrap(), "1.0.0");
        assert!(normalize_version("").is_err());
        assert!(normalize_version("v").is_err());
        assert!(normalize_version("0.2.3; rm -rf /").is_err());
    }

    #[test]
    fn standalone_windows_update_plan_sets_bare_version_and_install_dir_env() {
        let exe = Path::new(r"\\?\C:\tools\pyrn-bin\pyrn.exe");
        let plan = build_update_plan(exe, "standalone", Some("v0.2.3"), true)
            .expect("build windows standalone plan");
        assert_eq!(plan.program, "powershell");
        assert_eq!(
            plan.args,
            vec![
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                "irm https://dariuszpanas.github.io/pyrn/install.ps1 | iex",
            ]
        );
        assert_eq!(
            plan.env,
            vec![
                (
                    "PYRN_INSTALL_DIR".to_owned(),
                    OsString::from(r"C:\tools\pyrn-bin")
                ),
                ("PYRN_VERSION".to_owned(), OsString::from("0.2.3")),
            ]
        );
        assert!(!plan.display.contains("PYRN_VERSION=v"));
    }

    #[test]
    fn standalone_unix_update_plan_sets_bare_version_and_install_dir_env() {
        let exe = Path::new("/opt/custom/bin/pyrn");
        let plan = build_update_plan(exe, "standalone", Some("v0.2.3"), false)
            .expect("build unix standalone plan");
        assert_eq!(plan.program, "sh");
        assert_eq!(
            plan.args,
            vec![
                "-c",
                "curl -fsSL https://dariuszpanas.github.io/pyrn/install.sh | sh"
            ]
        );
        assert_eq!(
            plan.env,
            vec![
                (
                    "PYRN_INSTALL_DIR".to_owned(),
                    OsString::from("/opt/custom/bin")
                ),
                ("PYRN_VERSION".to_owned(), OsString::from("0.2.3")),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn standalone_unix_update_plan_preserves_non_utf8_install_dir_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let raw_exe = OsStr::from_bytes(b"/opt/pyrn-\xff/bin/pyrn");
        let plan = build_update_plan(Path::new(raw_exe), "standalone", Some("0.2.3"), false)
            .expect("build non-utf8 unix plan");
        assert_eq!(
            plan.env[0],
            (
                "PYRN_INSTALL_DIR".to_owned(),
                OsStr::from_bytes(b"/opt/pyrn-\xff/bin").to_os_string(),
            )
        );
    }

    #[test]
    fn standalone_update_plan_rejects_non_final_release_version() {
        let exe = Path::new("/usr/local/bin/pyrn");
        assert!(build_update_plan(exe, "standalone", Some("v0.2"), false).is_err());
        assert!(build_update_plan(exe, "standalone", Some("vv0.2.3"), false).is_err());
        assert!(build_update_plan(exe, "standalone", Some("01.2.3"), false).is_err());
    }

    #[test]
    fn cargo_and_uv_update_plans_preserve_owner_commands() {
        let cargo_plan = build_update_plan(
            Path::new("/home/u/.cargo/bin/pyrn"),
            "cargo",
            Some("v0.2.3"),
            false,
        )
        .expect("cargo plan");
        assert_eq!(cargo_plan.program, "cargo");
        assert_eq!(
            cargo_plan.args,
            vec![
                "install",
                "--locked",
                "--force",
                "pyrn-cli",
                "--version",
                "0.2.3"
            ]
        );

        let uv_plan = build_update_plan(
            Path::new("/home/u/.local/share/uv/tools/pyrn/bin/pyrn"),
            "uv-tool",
            Some("v0.2.3"),
            false,
        )
        .expect("uv plan");
        assert_eq!(uv_plan.program, "uv");
        assert_eq!(
            uv_plan.args,
            vec!["tool", "install", "--force", "pyrn==0.2.3"]
        );
    }

    #[test]
    fn prune_stale_install_backups_removes_only_guid_dirs_with_previous_exe() {
        let dir = tempfile::tempdir().expect("tempdir");
        let valid = dir
            .path()
            .join(".pyrn-install.806c5ccd-14bc-4182-a7c9-19c3529ced88");
        fs::create_dir_all(&valid).unwrap();
        fs::write(valid.join("previous.exe"), b"old binary").unwrap();

        // Unexpected extra file inside a guid dir must NOT be deleted.
        let non_empty = dir
            .path()
            .join(".pyrn-install.11111111-2222-3333-4444-555555555555");
        fs::create_dir_all(&non_empty).unwrap();
        fs::write(non_empty.join("previous.exe"), b"old binary").unwrap();
        fs::write(non_empty.join("keep.txt"), b"user data").unwrap();

        // Non-GUID directory name must be ignored completely.
        let unrelated = dir.path().join(".pyrn-install.not-a-guid");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("previous.exe"), b"untouched").unwrap();

        // Empty GUID directory (e.g., concurrent installer staging) must NOT be deleted.
        let empty_staging = dir
            .path()
            .join(".pyrn-install.22222222-3333-4444-5555-666666666666");
        fs::create_dir_all(&empty_staging).unwrap();

        let removed = prune_stale_install_backups(dir.path());
        assert_eq!(removed, 1);
        assert!(!valid.exists());
        assert!(non_empty.exists());
        assert!(non_empty.join("keep.txt").is_file());
        assert!(unrelated.join("previous.exe").is_file());
        assert!(empty_staging.is_dir());

        // Active install lock suppresses pruning completely.
        let locked_valid = dir
            .path()
            .join(".pyrn-install.33333333-4444-5555-6666-777777777777");
        fs::create_dir_all(&locked_valid).unwrap();
        fs::write(locked_valid.join("previous.exe"), b"old binary").unwrap();
        fs::create_dir_all(dir.path().join(".pyrn-native-lock")).unwrap();
        assert_eq!(prune_stale_install_backups(dir.path()), 0);
        assert!(locked_valid.join("previous.exe").is_file());
    }
}
