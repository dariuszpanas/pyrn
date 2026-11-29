//! Installation inspection and self-update helpers (`pyrn self status|update`).

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::env;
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

/// Collect current installation diagnostics.
pub fn inspect_self_status() -> Result<SelfStatus> {
    let exe = env::current_exe().context("resolve current pyrn executable path")?;
    let (owner, hint) = detect_install_owner(&exe);
    Ok(SelfStatus {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        executable: exe.display().to_string(),
        target: current_target_triple().to_owned(),
        install_owner: owner.to_owned(),
        update_hint: hint,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StandaloneUpdatePlan {
    program: &'static str,
    args: Vec<String>,
    env: Vec<(String, String)>,
    dry_run_message: String,
}

fn normalize_release_version(version: &str) -> Result<String> {
    let trimmed = version.trim().trim_start_matches('v');
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        bail!("invalid --version '{version}'");
    }
    Ok(trimmed.to_owned())
}

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{unc}"))
    } else if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        path.to_path_buf()
    }
}

fn resolve_install_dir(exe: &Path) -> Result<PathBuf> {
    let cleaned = strip_windows_verbatim_prefix(exe);
    let parent = cleaned
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .with_context(|| {
            format!(
                "resolve installation directory from executable '{}'",
                exe.display()
            )
        })?;
    Ok(parent.to_path_buf())
}

fn escape_powershell_single_quoted(value: &str) -> String {
    value.replace('\'', "''")
}

fn escape_posix_single_quoted(value: &str) -> String {
    value.replace('\'', "'\\''")
}

fn plan_standalone_update(
    exe: &Path,
    version: Option<&str>,
    windows: bool,
) -> Result<StandaloneUpdatePlan> {
    let install_dir = resolve_install_dir(exe)?;
    let install_dir_str = install_dir.to_string_lossy().into_owned();
    let clean_version = version.map(normalize_release_version).transpose()?;

    let mut env_vars = vec![("PYRN_INSTALL_DIR".to_owned(), install_dir_str.clone())];
    if let Some(ref ver) = clean_version {
        env_vars.push(("PYRN_VERSION".to_owned(), ver.clone()));
    }

    if windows {
        let ps_cmd = format!("irm {INSTALL_PS1_URL} | iex");
        let mut dry_parts = vec![format!(
            "$env:PYRN_INSTALL_DIR='{}'",
            escape_powershell_single_quoted(&install_dir_str)
        )];
        if let Some(ref ver) = clean_version {
            dry_parts.push(format!(
                "$env:PYRN_VERSION='{}'",
                escape_powershell_single_quoted(ver)
            ));
        }
        dry_parts.push(ps_cmd.clone());
        Ok(StandaloneUpdatePlan {
            program: "powershell",
            args: vec![
                "-NoProfile".to_owned(),
                "-ExecutionPolicy".to_owned(),
                "Bypass".to_owned(),
                "-Command".to_owned(),
                ps_cmd,
            ],
            env: env_vars,
            dry_run_message: format!(
                "[dry-run] would run PowerShell installer: {}",
                dry_parts.join("; ")
            ),
        })
    } else {
        let sh_cmd = format!("curl -fsSL {INSTALL_SH_URL} | sh");
        let mut dry_prefixes = vec![format!(
            "PYRN_INSTALL_DIR='{}'",
            escape_posix_single_quoted(&install_dir_str)
        )];
        if let Some(ref ver) = clean_version {
            dry_prefixes.push(format!("PYRN_VERSION={ver}"));
        }
        Ok(StandaloneUpdatePlan {
            program: "sh",
            args: vec!["-c".to_owned(), sh_cmd.clone()],
            env: env_vars,
            dry_run_message: format!(
                "[dry-run] would run standalone installer: {} {sh_cmd}",
                dry_prefixes.join(" ")
            ),
        })
    }
}

/// Perform (or preview with `dry_run`) a self-update through the owning installation channel.
pub fn run_self_update(dry_run: bool, version: Option<&str>) -> Result<String> {
    let status = inspect_self_status()?;
    let clean_version = version.map(normalize_release_version).transpose()?;

    match status.install_owner.as_str() {
        "cargo-build" => {
            bail!(
                "cannot self-update a local Cargo target build ({}); rebuild from your checkout or install a standalone release",
                status.executable
            );
        }
        "cargo" => {
            let mut args = vec!["install", "--locked", "--force", "pyrn-cli"];
            if let Some(ref ver) = clean_version {
                args.push("--version");
                args.push(ver);
            }
            let cmd_line = format!("cargo {}", args.join(" "));
            if dry_run {
                return Ok(format!("[dry-run] would run: {cmd_line}"));
            }
            let st = Command::new("cargo")
                .args(&args)
                .status()
                .context("invoke cargo install")?;
            if !st.success() {
                bail!("`{cmd_line}` exited with status {st}");
            }
            Ok(format!("Updated pyrn via `{cmd_line}`."))
        }
        "uv-tool" => {
            let cmd_line = match clean_version {
                Some(ref ver) => format!("uv tool install --force pyrn=={ver}"),
                None => "uv tool upgrade pyrn".to_owned(),
            };
            if dry_run {
                return Ok(format!("[dry-run] would run: {cmd_line}"));
            }
            let st = if let Some(ref ver) = clean_version {
                Command::new("uv")
                    .args(["tool", "install", "--force", &format!("pyrn=={ver}")])
                    .status()
                    .context("invoke uv tool install")?
            } else {
                Command::new("uv")
                    .args(["tool", "upgrade", "pyrn"])
                    .status()
                    .context("invoke uv tool upgrade")?
            };
            if !st.success() {
                bail!("`{cmd_line}` exited with status {st}");
            }
            Ok(format!("Updated pyrn via `{cmd_line}`."))
        }
        _ => {
            let plan = plan_standalone_update(
                Path::new(&status.executable),
                clean_version.as_deref(),
                cfg!(windows),
            )?;
            if dry_run {
                return Ok(plan.dry_run_message);
            }
            let mut cmd = Command::new(plan.program);
            cmd.args(&plan.args);
            for (k, v) in &plan.env {
                cmd.env(k, v);
            }
            let st = cmd.status().context(if cfg!(windows) {
                "invoke PowerShell standalone installer"
            } else {
                "invoke standalone shell installer"
            })?;
            if !st.success() {
                let label = if cfg!(windows) {
                    "PowerShell standalone installer"
                } else {
                    "standalone installer"
                };
                bail!("{label} exited with status {st}");
            }
            Ok("Updated standalone pyrn installation via verified release installer.".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_release_version_strips_optional_v_and_validates() {
        assert_eq!(normalize_release_version("0.2.3").unwrap(), "0.2.3");
        assert_eq!(normalize_release_version("v0.2.3").unwrap(), "0.2.3");
        assert_eq!(normalize_release_version("  v1.2.3  ").unwrap(), "1.2.3");
        assert!(normalize_release_version("").is_err());
        assert!(normalize_release_version("v").is_err());
        assert!(normalize_release_version("0.2.3;echo").is_err());
    }

    #[test]
    fn strip_windows_verbatim_prefix_handles_drive_and_unc_paths() {
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\C:\Users\Alice\bin\pyrn.exe")),
            PathBuf::from(r"C:\Users\Alice\bin\pyrn.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"\\?\UNC\server\share\bin\pyrn.exe")),
            PathBuf::from(r"\\server\share\bin\pyrn.exe")
        );
        assert_eq!(
            strip_windows_verbatim_prefix(Path::new(r"C:\tools\pyrn.exe")),
            PathBuf::from(r"C:\tools\pyrn.exe")
        );
    }

    #[test]
    fn plan_standalone_update_windows_sets_env_and_preserves_install_dir() {
        let plan = plan_standalone_update(
            Path::new(r"\\?\C:\Custom Tools\pyrn\pyrn.exe"),
            Some("v0.2.3"),
            true,
        )
        .expect("windows plan");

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
                    r"C:\Custom Tools\pyrn".to_owned()
                ),
                ("PYRN_VERSION".to_owned(), "0.2.3".to_owned()),
            ]
        );
        assert!(
            plan.dry_run_message
                .contains(r"$env:PYRN_INSTALL_DIR='C:\Custom Tools\pyrn'")
        );
        assert!(plan.dry_run_message.contains("$env:PYRN_VERSION='0.2.3'"));
        assert!(!plan.dry_run_message.contains("v0.2.3"));
    }

    #[test]
    fn plan_standalone_update_unix_sets_env_and_preserves_install_dir() {
        let plan = plan_standalone_update(Path::new("/opt/pyrn/bin/pyrn"), Some("0.2.3"), false)
            .expect("unix plan");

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
                ("PYRN_INSTALL_DIR".to_owned(), "/opt/pyrn/bin".to_owned()),
                ("PYRN_VERSION".to_owned(), "0.2.3".to_owned()),
            ]
        );
        assert!(
            plan.dry_run_message
                .contains("PYRN_INSTALL_DIR='/opt/pyrn/bin'")
        );
        assert!(plan.dry_run_message.contains("PYRN_VERSION=0.2.3"));
    }

    #[test]
    fn plan_standalone_update_handles_spaces_and_single_quotes_in_dry_run() {
        let win_plan =
            plan_standalone_update(Path::new(r"C:\O'Connor Tools\my pyrn\pyrn.exe"), None, true)
                .expect("windows quoted path");
        assert_eq!(
            win_plan.env,
            vec![(
                "PYRN_INSTALL_DIR".to_owned(),
                r"C:\O'Connor Tools\my pyrn".to_owned()
            )]
        );
        assert!(
            win_plan
                .dry_run_message
                .contains(r"$env:PYRN_INSTALL_DIR='C:\O''Connor Tools\my pyrn'")
        );

        let unix_plan = plan_standalone_update(
            Path::new("/Users/o'connor/my tools/pyrn"),
            Some("v0.2.3"),
            false,
        )
        .expect("unix quoted path");
        assert_eq!(
            unix_plan.env,
            vec![
                (
                    "PYRN_INSTALL_DIR".to_owned(),
                    "/Users/o'connor/my tools".to_owned()
                ),
                ("PYRN_VERSION".to_owned(), "0.2.3".to_owned()),
            ]
        );
        assert!(
            unix_plan
                .dry_run_message
                .contains(r"PYRN_INSTALL_DIR='/Users/o'\''connor/my tools'")
        );
    }
}
