//! Cross-platform shell completion generation, auto-detection, and user-level installation.

use anyhow::{Context, Result, bail};
use clap::Command;
use clap_complete::Shell;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};

/// Environment variable to opt out of automatic shell completion setup in installers and self-update.
pub const NO_COMPLETIONS_ENV: &str = "PYRN_NO_COMPLETIONS";

/// Environment variable overriding the PowerShell profile file updated during `--install`/`--uninstall`.
pub const COMPLETION_PROFILE_ENV: &str = "PYRN_COMPLETION_PROFILE";

/// Start fence line inserted into a PowerShell profile.
pub const PS_BLOCK_START: &str = "# >>> pyrn completion >>>";

/// End fence line inserted into a PowerShell profile.
pub const PS_BLOCK_END: &str = "# <<< pyrn completion <<<";

const LAUNCHER_ENV_KEYS: [&str; 4] = [
    "PYRN_LAUNCHER_BINARY",
    "PYRN_LAUNCHER_PYTHON",
    "PYRN_LAUNCHER_PREFIX",
    "PYRN_LAUNCHER_INSTALLER",
];

/// Snapshot of environment variables controlling shell detection and completion install paths.
#[derive(Debug, Clone, Default)]
pub struct CompletionEnv {
    pub is_windows: bool,
    pub home: Option<PathBuf>,
    pub documents_dir: Option<PathBuf>,
    pub xdg_data_home: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub shell: Option<String>,
    pub ps_edition: Option<String>,
    pub ps_module_path: Option<String>,
    pub wt_session: Option<String>,
    pub fpath: Option<String>,
    pub completion_profile: Option<PathBuf>,
    pub no_completions: Option<String>,
}

impl CompletionEnv {
    /// Capture the current process environment.
    #[must_use]
    pub fn from_process() -> Self {
        let home = non_empty_os_var("HOME")
            .or_else(|| {
                if cfg!(windows) {
                    non_empty_os_var("USERPROFILE")
                } else {
                    None
                }
            })
            .map(PathBuf::from);
        #[cfg(windows)]
        let documents_dir = detect_windows_documents_dir(home.as_deref());
        #[cfg(not(windows))]
        let documents_dir = None;
        Self {
            is_windows: cfg!(windows),
            home,
            documents_dir,
            xdg_data_home: non_empty_os_var("XDG_DATA_HOME").map(PathBuf::from),
            xdg_config_home: non_empty_os_var("XDG_CONFIG_HOME").map(PathBuf::from),
            shell: non_empty_var("SHELL"),
            ps_edition: non_empty_var("PSEdition"),
            ps_module_path: non_empty_var("PSModulePath"),
            wt_session: non_empty_var("WT_SESSION"),
            fpath: non_empty_var("FPATH"),
            completion_profile: non_empty_os_var(COMPLETION_PROFILE_ENV).map(PathBuf::from),
            no_completions: non_empty_var(NO_COMPLETIONS_ENV),
        }
    }
}

#[cfg(windows)]
fn normalize_windows_path_key(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw).replace('\\', "/");
    let trimmed = if stripped.len() > 3 {
        stripped.trim_end_matches('/')
    } else {
        &stripped
    };
    trimmed.to_ascii_lowercase()
}

#[cfg(windows)]
fn detect_windows_documents_dir(home: Option<&Path>) -> Option<PathBuf> {
    let docs = pyrn_win32::documents_dir()?;
    if let Some(home_dir) = home {
        let real_profile = pyrn_win32::user_profile_dir()?;
        if normalize_windows_path_key(home_dir) != normalize_windows_path_key(&real_profile) {
            // Respect overridden HOME/USERPROFILE (e.g. tests) instead of reaching into the host user's Documents.
            return None;
        }
    }
    Some(docs)
}

fn non_empty_os_var(key: &str) -> Option<OsString> {
    env::var_os(key).filter(|v| !v.is_empty())
}

fn non_empty_var(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

/// Return `true` when `PYRN_NO_COMPLETIONS` opts out of automatic completion setup.
#[must_use]
pub fn is_completions_disabled(env: &CompletionEnv) -> bool {
    env.no_completions.as_deref().is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Canonical CLI name matching `clap_complete::Shell`.
#[must_use]
pub fn shell_cli_name(shell: Shell) -> &'static str {
    match shell {
        Shell::Bash => "bash",
        Shell::Elvish => "elvish",
        Shell::Fish => "fish",
        Shell::PowerShell => "powershell",
        Shell::Zsh => "zsh",
        _ => "unknown",
    }
}

/// Detect the active shell from `$SHELL`, PowerShell/Windows Terminal hints, or Windows default.
pub fn detect_shell(env: &CompletionEnv) -> Result<Shell> {
    if let Some(raw) = env.shell.as_deref() {
        let trimmed = raw.trim();
        let base = trimmed
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(trimmed)
            .to_ascii_lowercase();
        let name = base.strip_suffix(".exe").unwrap_or(&base);
        return match name {
            "bash" => Ok(Shell::Bash),
            "zsh" => Ok(Shell::Zsh),
            "fish" => Ok(Shell::Fish),
            "pwsh" | "powershell" => Ok(Shell::PowerShell),
            "elvish" => Ok(Shell::Elvish),
            _ => bail!(
                "could not detect a supported shell from SHELL='{trimmed}'; pass a shell explicitly: `pyrn completion --install <bash|zsh|fish|powershell>`"
            ),
        };
    }

    if env.is_windows || env.ps_module_path.is_some() || env.wt_session.is_some() {
        return Ok(Shell::PowerShell);
    }

    bail!(
        "could not detect target shell (SHELL is unset); pass a shell explicitly: `pyrn completion --install <bash|zsh|fish|powershell>`"
    )
}

/// Use an explicitly requested shell or fall back to environment auto-detection.
pub fn resolve_shell(explicit: Option<Shell>, env: &CompletionEnv) -> Result<Shell> {
    match explicit {
        Some(shell) => Ok(shell),
        None => detect_shell(env),
    }
}

/// Render a completion script for `shell` into a UTF-8 byte buffer.
pub fn generate_script(shell: Shell, cmd: &mut Command) -> Vec<u8> {
    let mut buf = Vec::new();
    clap_complete::generate(shell, cmd, "pyrn", &mut buf);
    buf
}

/// Outcome returned by [`install_completion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub shell: Shell,
    pub script_path: PathBuf,
    pub profile_path: Option<PathBuf>,
    pub note: Option<String>,
}

/// Outcome returned by [`uninstall_completion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UninstallOutcome {
    pub shell: Shell,
    pub script_path: PathBuf,
    pub removed_script: bool,
    pub updated_profiles: Vec<PathBuf>,
}

fn require_home(env: &CompletionEnv) -> Result<&Path> {
    env.home.as_deref().ok_or_else(|| {
        if env.is_windows {
            anyhow::anyhow!("cannot determine user home directory (HOME and USERPROFILE are unset)")
        } else {
            anyhow::anyhow!("cannot determine user home directory (HOME is unset)")
        }
    })
}

fn xdg_data_home(env: &CompletionEnv) -> Result<PathBuf> {
    if let Some(dir) = env.xdg_data_home.as_deref()
        && dir.is_absolute()
    {
        return Ok(dir.to_path_buf());
    }
    Ok(require_home(env)?.join(".local").join("share"))
}

fn xdg_config_home(env: &CompletionEnv) -> Result<PathBuf> {
    if let Some(dir) = env.xdg_config_home.as_deref()
        && dir.is_absolute()
    {
        return Ok(dir.to_path_buf());
    }
    Ok(require_home(env)?.join(".config"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PowerShellEdition {
    /// PowerShell 7+ (`pwsh`), using `Documents\PowerShell\Microsoft.PowerShell_profile.ps1`.
    Core,
    /// Windows PowerShell 5.1 (`powershell.exe`), using `Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1`.
    Desktop,
}

fn detect_active_powershell_edition(env: &CompletionEnv) -> Option<PowerShellEdition> {
    if let Some(edition) = env.ps_edition.as_deref() {
        match edition.trim().to_ascii_lowercase().as_str() {
            "core" => return Some(PowerShellEdition::Core),
            "desktop" => return Some(PowerShellEdition::Desktop),
            _ => {}
        }
    }
    let raw = env.ps_module_path.as_deref()?;
    let sep = if env.is_windows { ';' } else { ':' };
    let mut has_core = false;
    let mut has_desktop = false;
    for entry in raw.split(sep) {
        let norm = entry.trim().replace('\\', "/").to_ascii_lowercase();
        let trimmed = norm.trim_end_matches('/');
        if trimmed.contains("/documents/powershell/modules")
            || trimmed.contains("/program files/powershell/")
            || trimmed.contains("/powershell/7")
            || trimmed.ends_with("/powershell/modules")
        {
            has_core = true;
        }
        if trimmed.contains("/documents/windowspowershell/modules")
            || trimmed.contains("/windowspowershell/v1.0/modules")
            || trimmed.contains("/program files/windowspowershell/modules")
            || trimmed.ends_with("/windowspowershell/modules")
        {
            has_desktop = true;
        }
    }
    if has_core {
        // PowerShell 7 appends WindowsPowerShell system module directories for compatibility,
        // so Core markers take precedence over Desktop entries when both appear in PSModulePath.
        Some(PowerShellEdition::Core)
    } else if has_desktop {
        Some(PowerShellEdition::Desktop)
    } else {
        None
    }
}

fn windows_documents_dir(env: &CompletionEnv) -> Result<PathBuf> {
    if let Some(docs) = env.documents_dir.as_deref()
        && !docs.as_os_str().is_empty()
    {
        return Ok(docs.to_path_buf());
    }
    Ok(require_home(env)?.join("Documents"))
}

/// Resolve the PowerShell profile file used when installing completions.
pub fn powershell_install_profile(env: &CompletionEnv) -> Result<PathBuf> {
    if let Some(explicit) = env.completion_profile.as_deref() {
        return Ok(explicit.to_path_buf());
    }
    if env.is_windows {
        let docs = windows_documents_dir(env)?;
        let pwsh = docs
            .join("PowerShell")
            .join("Microsoft.PowerShell_profile.ps1");
        let winps = docs
            .join("WindowsPowerShell")
            .join("Microsoft.PowerShell_profile.ps1");
        match detect_active_powershell_edition(env) {
            Some(PowerShellEdition::Core) => Ok(pwsh),
            Some(PowerShellEdition::Desktop) => Ok(winps),
            None => {
                if pwsh.exists() {
                    Ok(pwsh)
                } else {
                    Ok(winps)
                }
            }
        }
    } else {
        Ok(xdg_config_home(env)?
            .join("powershell")
            .join("Microsoft.PowerShell_profile.ps1"))
    }
}

fn powershell_candidate_profiles(env: &CompletionEnv) -> Result<Vec<PathBuf>> {
    if let Some(explicit) = env.completion_profile.as_deref() {
        return Ok(vec![explicit.to_path_buf()]);
    }
    if env.is_windows {
        let docs = windows_documents_dir(env)?;
        let mut profiles = vec![
            docs.join("PowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
            docs.join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1"),
        ];
        if let Some(home) = env.home.as_deref() {
            let home_docs = home.join("Documents");
            if home_docs != docs {
                profiles.push(
                    home_docs
                        .join("PowerShell")
                        .join("Microsoft.PowerShell_profile.ps1"),
                );
                profiles.push(
                    home_docs
                        .join("WindowsPowerShell")
                        .join("Microsoft.PowerShell_profile.ps1"),
                );
            }
        }
        Ok(profiles)
    } else {
        Ok(vec![
            xdg_config_home(env)?
                .join("powershell")
                .join("Microsoft.PowerShell_profile.ps1"),
        ])
    }
}

/// Resolve the user-level completion script path for a supported shell.
pub fn completion_script_path(shell: Shell, env: &CompletionEnv) -> Result<PathBuf> {
    match shell {
        Shell::Bash => Ok(xdg_data_home(env)?
            .join("bash-completion")
            .join("completions")
            .join("pyrn")),
        Shell::Zsh => Ok(xdg_data_home(env)?
            .join("zsh")
            .join("site-functions")
            .join("_pyrn")),
        Shell::Fish => Ok(xdg_config_home(env)?
            .join("fish")
            .join("completions")
            .join("pyrn.fish")),
        Shell::PowerShell => Ok(xdg_config_home(env)?
            .join("pyrn")
            .join("completions")
            .join("pyrn.ps1")),
        Shell::Elvish => bail!(
            "automatic installation is supported for bash, zsh, fish, and powershell; for elvish, run `pyrn completion elvish` and source the output manually"
        ),
        _ => bail!(
            "automatic installation is not supported for shell '{}'",
            shell_cli_name(shell)
        ),
    }
}

fn ensure_regular_or_absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                bail!(
                    "refusing to modify symlink or reparse target '{}'",
                    path.display()
                );
            }
            if !ft.is_file() {
                bail!("refusing to modify non-file target '{}'", path.display());
            }
            Ok(true)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err).with_context(|| format!("inspect '{}'", path.display())),
    }
}

fn write_file_safely(path: &Path, bytes: &[u8]) -> Result<()> {
    let existed = ensure_regular_or_absent(path)?;
    if existed
        && let Ok(existing) = fs::read(path)
        && existing == bytes
    {
        return Ok(());
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("target path '{}' has no parent directory", path.display())
        })?;
    fs::create_dir_all(parent)
        .with_context(|| format!("create parent directory '{}'", parent.display()))?;

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .with_context(|| format!("create temporary file in '{}'", parent.display()))?;
    tmp.write_all(bytes)
        .with_context(|| format!("write temporary completion file for '{}'", path.display()))?;
    tmp.flush()
        .with_context(|| format!("flush temporary completion file for '{}'", path.display()))?;

    // Re-check before persisting so a symlink target is explicitly rejected.
    let _ = ensure_regular_or_absent(path)?;
    tmp.persist(path)
        .map_err(|err| err.error)
        .with_context(|| format!("persist '{}'", path.display()))?;
    Ok(())
}

fn remove_file_safely(path: &Path) -> Result<bool> {
    if !ensure_regular_or_absent(path)? {
        return Ok(false);
    }
    fs::remove_file(path).with_context(|| format!("remove '{}'", path.display()))?;
    Ok(true)
}

fn format_powershell_block(script_path: &Path) -> Result<String> {
    let raw = script_path.to_str().ok_or_else(|| {
        anyhow::anyhow!(
            "PowerShell completion script path is not valid UTF-8: '{}'",
            script_path.display()
        )
    })?;
    if raw.contains(['\r', '\n', '\0']) {
        bail!("PowerShell completion script path contains unsupported control characters");
    }
    let escaped = raw.replace('\'', "''");
    Ok(format!(
        "{PS_BLOCK_START}\nif (Test-Path -LiteralPath '{escaped}') {{\n    . '{escaped}'\n}}\n{PS_BLOCK_END}"
    ))
}

fn find_fenced_block(lines: &[&str], profile: &Path) -> Result<Option<(usize, usize)>> {
    let start = lines.iter().position(|line| line.trim() == PS_BLOCK_START);
    let end = lines.iter().position(|line| line.trim() == PS_BLOCK_END);
    match (start, end) {
        (None, None) => Ok(None),
        (Some(s), Some(e)) if s < e => Ok(Some((s, e))),
        _ => bail!(
            "malformed pyrn completion marker block in '{}'; fix or remove the incomplete `{PS_BLOCK_START}` / `{PS_BLOCK_END}` section",
            profile.display()
        ),
    }
}

fn upsert_powershell_block(existing: &str, block: &str, profile: &Path) -> Result<String> {
    let eol = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let lines: Vec<&str> = existing.lines().collect();
    let block_lines: Vec<&str> = block.lines().collect();

    let out: Vec<&str> = if let Some((start, end)) = find_fenced_block(&lines, profile)? {
        let mut rebuilt = Vec::with_capacity(lines.len());
        rebuilt.extend_from_slice(&lines[..start]);
        rebuilt.extend_from_slice(&block_lines);
        rebuilt.extend_from_slice(&lines[end + 1..]);
        rebuilt
    } else if lines.is_empty() {
        block_lines
    } else {
        let mut rebuilt = lines;
        if !rebuilt.last().is_some_and(|line| line.trim().is_empty()) {
            rebuilt.push("");
        }
        rebuilt.extend_from_slice(&block_lines);
        rebuilt
    };

    let mut rendered = out.join(eol);
    rendered.push_str(eol);
    Ok(rendered)
}

fn remove_powershell_block(existing: &str, profile: &Path) -> Result<Option<String>> {
    let eol = if existing.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let lines: Vec<&str> = existing.lines().collect();
    let Some((start, end)) = find_fenced_block(&lines, profile)? else {
        return Ok(None);
    };

    let mut before = lines[..start].to_vec();
    let mut after = lines[end + 1..].to_vec();

    if after.is_empty() {
        if before.last().is_some_and(|line| line.trim().is_empty()) {
            before.pop();
        }
    } else if before.is_empty() {
        if after.first().is_some_and(|line| line.trim().is_empty()) {
            after.remove(0);
        }
    } else if before.last().is_some_and(|line| line.trim().is_empty())
        && after.first().is_some_and(|line| line.trim().is_empty())
    {
        before.pop();
    }

    let mut remaining = before;
    remaining.extend(after);
    if remaining.is_empty() || remaining.iter().all(|line| line.trim().is_empty()) {
        return Ok(Some(String::new()));
    }

    let mut rendered = remaining.join(eol);
    rendered.push_str(eol);
    Ok(Some(rendered))
}

fn fpath_contains_dir(env: &CompletionEnv, dir: &Path) -> bool {
    let Some(fpath) = env.fpath.as_deref() else {
        return false;
    };
    let target = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    env::split_paths(fpath).any(|entry| {
        if entry == dir {
            return true;
        }
        fs::canonicalize(&entry).is_ok_and(|canon| canon == target)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProfileEncoding {
    Utf8,
    Utf8Bom,
    Utf16LeBom,
    Utf16BeBom,
}

fn decode_powershell_profile(bytes: &[u8], profile: &Path) -> Result<(String, ProfileEncoding)> {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        let text = std::str::from_utf8(rest).with_context(|| {
            format!(
                "PowerShell profile '{}' has invalid UTF-8 after BOM",
                profile.display()
            )
        })?;
        return Ok((text.to_owned(), ProfileEncoding::Utf8Bom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let (pairs, rem) = rest.as_chunks::<2>();
        if !rem.is_empty() {
            bail!(
                "PowerShell profile '{}' has truncated UTF-16LE data",
                profile.display()
            );
        }
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        let text = String::from_utf16(&units).with_context(|| {
            format!(
                "PowerShell profile '{}' contains invalid UTF-16LE code units",
                profile.display()
            )
        })?;
        return Ok((text, ProfileEncoding::Utf16LeBom));
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let (pairs, rem) = rest.as_chunks::<2>();
        if !rem.is_empty() {
            bail!(
                "PowerShell profile '{}' has truncated UTF-16BE data",
                profile.display()
            );
        }
        let units: Vec<u16> = pairs.iter().copied().map(u16::from_be_bytes).collect();
        let text = String::from_utf16(&units).with_context(|| {
            format!(
                "PowerShell profile '{}' contains invalid UTF-16BE code units",
                profile.display()
            )
        })?;
        return Ok((text, ProfileEncoding::Utf16BeBom));
    }
    let text = std::str::from_utf8(bytes).with_context(|| {
        format!(
            "PowerShell profile '{}' is not valid UTF-8 or BOM-prefixed UTF-16",
            profile.display()
        )
    })?;
    Ok((text.to_owned(), ProfileEncoding::Utf8))
}

fn encode_powershell_profile(text: &str, encoding: ProfileEncoding) -> Vec<u8> {
    match encoding {
        ProfileEncoding::Utf8 => text.as_bytes().to_vec(),
        ProfileEncoding::Utf8Bom => {
            let mut out = Vec::with_capacity(3 + text.len());
            out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
            out.extend_from_slice(text.as_bytes());
            out
        }
        ProfileEncoding::Utf16LeBom => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFF, 0xFE]);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_le_bytes());
            }
            out
        }
        ProfileEncoding::Utf16BeBom => {
            let mut out = Vec::with_capacity(2 + text.len() * 2);
            out.extend_from_slice(&[0xFE, 0xFF]);
            for unit in text.encode_utf16() {
                out.extend_from_slice(&unit.to_be_bytes());
            }
            out
        }
    }
}

fn read_powershell_profile(profile: &Path) -> Result<(String, ProfileEncoding)> {
    let bytes = fs::read(profile)
        .with_context(|| format!("read PowerShell profile '{}'", profile.display()))?;
    decode_powershell_profile(&bytes, profile)
}

fn effective_powershell_write_encoding(
    text: &str,
    encoding: ProfileEncoding,
    is_windows: bool,
) -> ProfileEncoding {
    if is_windows && encoding == ProfileEncoding::Utf8 && !text.is_ascii() {
        // Windows PowerShell 5.1 reads BOM-less scripts using the system ANSI code page;
        // add a UTF-8 BOM whenever non-ASCII text (such as a user path) is written.
        ProfileEncoding::Utf8Bom
    } else {
        encoding
    }
}

/// Idempotently install user-level completions for `shell`.
pub fn install_completion(
    shell: Shell,
    cmd: &mut Command,
    env: &CompletionEnv,
) -> Result<InstallOutcome> {
    let script_path = completion_script_path(shell, env)?;
    let mut script_bytes = generate_script(shell, cmd);
    if shell == Shell::PowerShell
        && env.is_windows
        && !script_bytes.is_ascii()
        && !script_bytes.starts_with(&[0xEF, 0xBB, 0xBF])
    {
        let mut with_bom = Vec::with_capacity(3 + script_bytes.len());
        with_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
        with_bom.extend_from_slice(&script_bytes);
        script_bytes = with_bom;
    }
    write_file_safely(&script_path, &script_bytes)?;

    let mut profile_path = None;
    let mut note = None;

    match shell {
        Shell::PowerShell => {
            let profile = powershell_install_profile(env)?;
            let existed = ensure_regular_or_absent(&profile)?;
            let (existing, encoding) = if existed {
                read_powershell_profile(&profile)?
            } else {
                (String::new(), ProfileEncoding::Utf8)
            };
            let block = format_powershell_block(&script_path)?;
            let updated = upsert_powershell_block(&existing, &block, &profile)?;
            let target_encoding =
                effective_powershell_write_encoding(&updated, encoding, env.is_windows);
            let encoded = encode_powershell_profile(&updated, target_encoding);
            write_file_safely(&profile, &encoded)?;
            profile_path = Some(profile);
        }
        Shell::Zsh => {
            if let Some(site_dir) = script_path.parent()
                && !fpath_contains_dir(env, site_dir)
            {
                note = Some(format!(
                    "Ensure '{}' is in your zsh $fpath (e.g. `fpath=(\"{}\" $fpath); autoload -Uz compinit && compinit`).",
                    site_dir.display(),
                    site_dir.display()
                ));
            }
        }
        _ => {}
    }

    Ok(InstallOutcome {
        shell,
        script_path,
        profile_path,
        note,
    })
}

/// Idempotently uninstall user-level completions for `shell`.
pub fn uninstall_completion(shell: Shell, env: &CompletionEnv) -> Result<UninstallOutcome> {
    let script_path = completion_script_path(shell, env)?;
    let removed_script = remove_file_safely(&script_path)?;
    let mut updated_profiles = Vec::new();

    if shell == Shell::PowerShell {
        for profile in powershell_candidate_profiles(env)? {
            if !ensure_regular_or_absent(&profile)? {
                continue;
            }
            let (existing, encoding) = read_powershell_profile(&profile)?;
            let Some(updated) = remove_powershell_block(&existing, &profile)? else {
                continue;
            };
            if updated.is_empty() {
                // Remove profile when our block was the only content so Windows PowerShell does
                // not try to execute an empty profile file under a Restricted execution policy.
                fs::remove_file(&profile)
                    .with_context(|| format!("remove empty profile '{}'", profile.display()))?;
            } else {
                let target_encoding =
                    effective_powershell_write_encoding(&updated, encoding, env.is_windows);
                let encoded = encode_powershell_profile(&updated, target_encoding);
                write_file_safely(&profile, &encoded)?;
            }
            updated_profiles.push(profile);
        }
    }

    Ok(UninstallOutcome {
        shell,
        script_path,
        removed_script,
        updated_profiles,
    })
}

/// Return all supported shells that currently have user-level `pyrn` completions installed.
#[must_use]
pub fn detect_installed_shells(env: &CompletionEnv) -> Vec<Shell> {
    let mut found = Vec::new();
    for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
        let Ok(path) = completion_script_path(shell, env) else {
            continue;
        };
        let has_script = fs::symlink_metadata(&path)
            .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.file_type().is_file());
        let has_ps_profile = shell == Shell::PowerShell
            && powershell_candidate_profiles(env)
                .ok()
                .is_some_and(|profiles| {
                    profiles.iter().any(|profile| {
                        fs::symlink_metadata(profile)
                            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                            && read_powershell_profile(profile).is_ok_and(|(raw, _)| {
                                raw.lines().any(|l| l.trim() == PS_BLOCK_START)
                            })
                    })
                });
        if has_script || has_ps_profile {
            found.push(shell);
        }
    }
    found
}

/// Best-effort refresh of any already-installed completions after `pyrn self update`.
///
/// Respects `PYRN_NO_COMPLETIONS=1` and never propagates errors so an update cannot fail due to
/// completion setup.
pub fn refresh_installed_completions_best_effort(exe_path: &Path, env: &CompletionEnv) {
    if is_completions_disabled(env) {
        return;
    }
    for shell in detect_installed_shells(env) {
        let mut cmd = ProcessCommand::new(exe_path);
        cmd.args(["completion", "--install", shell_cli_name(shell)])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for key in LAUNCHER_ENV_KEYS {
            cmd.env_remove(key);
        }
        let _ = cmd.status();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Command;

    fn sample_cmd() -> Command {
        Command::new("pyrn")
            .subcommand(Command::new("run"))
            .subcommand(Command::new("completion"))
    }

    fn unix_env(home: &Path, shell: Option<&str>) -> CompletionEnv {
        CompletionEnv {
            is_windows: false,
            home: Some(home.to_path_buf()),
            shell: shell.map(str::to_owned),
            ..CompletionEnv::default()
        }
    }

    fn windows_env(home: &Path) -> CompletionEnv {
        CompletionEnv {
            is_windows: true,
            home: Some(home.to_path_buf()),
            ..CompletionEnv::default()
        }
    }

    #[test]
    fn detect_shell_handles_unix_windows_hints_and_unknowns() {
        let dir = tempfile::tempdir().expect("tempdir");

        assert_eq!(
            detect_shell(&unix_env(dir.path(), Some("/bin/bash"))).unwrap(),
            Shell::Bash
        );
        assert_eq!(
            detect_shell(&unix_env(dir.path(), Some("/opt/homebrew/bin/zsh"))).unwrap(),
            Shell::Zsh
        );
        assert_eq!(
            detect_shell(&unix_env(dir.path(), Some("/usr/bin/fish"))).unwrap(),
            Shell::Fish
        );
        assert_eq!(
            detect_shell(&unix_env(dir.path(), Some("/usr/local/bin/pwsh"))).unwrap(),
            Shell::PowerShell
        );
        assert_eq!(
            detect_shell(&windows_env(dir.path())).unwrap(),
            Shell::PowerShell
        );

        let unix_pwsh_hint = CompletionEnv {
            is_windows: false,
            home: Some(dir.path().to_path_buf()),
            ps_module_path: Some("/usr/local/share/powershell/Modules".to_owned()),
            ..CompletionEnv::default()
        };
        assert_eq!(detect_shell(&unix_pwsh_hint).unwrap(), Shell::PowerShell);

        let unix_wt_hint = CompletionEnv {
            is_windows: false,
            home: Some(dir.path().to_path_buf()),
            wt_session: Some("session-guid".to_owned()),
            ..CompletionEnv::default()
        };
        assert_eq!(detect_shell(&unix_wt_hint).unwrap(), Shell::PowerShell);

        let git_bash_on_windows = CompletionEnv {
            is_windows: true,
            home: Some(dir.path().to_path_buf()),
            shell: Some("/usr/bin/bash.exe".to_owned()),
            ..CompletionEnv::default()
        };
        assert_eq!(detect_shell(&git_bash_on_windows).unwrap(), Shell::Bash);

        let unknown = detect_shell(&unix_env(dir.path(), Some("/bin/dash")))
            .expect_err("dash must fail auto-detection");
        assert!(unknown.to_string().contains("/bin/dash"));

        let unset = detect_shell(&unix_env(dir.path(), None))
            .expect_err("unset SHELL on unix must fail auto-detection");
        assert!(unset.to_string().contains("SHELL is unset"));
    }

    #[test]
    fn install_and_uninstall_bash_zsh_fish_respect_xdg_and_are_idempotent() {
        let root = tempfile::tempdir().expect("tempdir");
        let xdg_data = root.path().join("xdg-data");
        let xdg_config = root.path().join("xdg-config");
        let env = CompletionEnv {
            is_windows: false,
            home: Some(root.path().join("home")),
            xdg_data_home: Some(xdg_data.clone()),
            xdg_config_home: Some(xdg_config.clone()),
            ..CompletionEnv::default()
        };

        // Bash
        let mut cmd = sample_cmd();
        let bash_first = install_completion(Shell::Bash, &mut cmd, &env).unwrap();
        let expected_bash = xdg_data.join("bash-completion/completions/pyrn");
        assert_eq!(bash_first.script_path, expected_bash);
        assert!(expected_bash.is_file());
        let bash_bytes = fs::read(&expected_bash).unwrap();
        let bash_second = install_completion(Shell::Bash, &mut cmd, &env).unwrap();
        assert_eq!(bash_second.script_path, expected_bash);
        assert_eq!(fs::read(&expected_bash).unwrap(), bash_bytes);

        // Zsh (emits fpath tip when site-functions is not in FPATH)
        let zsh_first = install_completion(Shell::Zsh, &mut cmd, &env).unwrap();
        let expected_zsh = xdg_data.join("zsh/site-functions/_pyrn");
        assert_eq!(zsh_first.script_path, expected_zsh);
        assert!(expected_zsh.is_file());
        assert!(
            zsh_first
                .note
                .as_deref()
                .is_some_and(|n| n.contains("fpath"))
        );

        // Fish
        let fish_first = install_completion(Shell::Fish, &mut cmd, &env).unwrap();
        let expected_fish = xdg_config.join("fish/completions/pyrn.fish");
        assert_eq!(fish_first.script_path, expected_fish);
        assert!(expected_fish.is_file());

        assert_eq!(
            detect_installed_shells(&env),
            vec![Shell::Bash, Shell::Zsh, Shell::Fish]
        );

        // Symmetric idempotent uninstall
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let first = uninstall_completion(shell, &env).unwrap();
            assert!(first.removed_script);
            let second = uninstall_completion(shell, &env).unwrap();
            assert!(!second.removed_script);
        }
        assert!(detect_installed_shells(&env).is_empty());
    }

    #[test]
    fn install_and_uninstall_powershell_preserves_existing_profile_and_cleans_up_created_profile() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let profile = root.path().join("profiles/custom_profile.ps1");
        let env = CompletionEnv {
            is_windows: true,
            home: Some(home.clone()),
            completion_profile: Some(profile.clone()),
            ..CompletionEnv::default()
        };

        // 1. Fresh install when profile does not yet exist.
        let mut cmd = sample_cmd();
        let outcome = install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        assert!(outcome.script_path.is_file());
        assert_eq!(outcome.profile_path.as_deref(), Some(profile.as_path()));
        let created_profile = fs::read_to_string(&profile).unwrap();
        assert!(created_profile.contains(PS_BLOCK_START));
        assert!(created_profile.contains(PS_BLOCK_END));
        assert_eq!(created_profile.matches(PS_BLOCK_START).count(), 1);

        // Second install is byte-for-byte idempotent.
        install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        assert_eq!(fs::read_to_string(&profile).unwrap(), created_profile);

        // Uninstall removes both script and the profile it created.
        let removed = uninstall_completion(Shell::PowerShell, &env).unwrap();
        assert!(removed.removed_script);
        assert_eq!(removed.updated_profiles, vec![profile.clone()]);
        assert!(!outcome.script_path.exists());
        assert!(!profile.exists());

        // 2. Existing profile with user lines is preserved byte-for-byte after install + uninstall.
        fs::create_dir_all(profile.parent().unwrap()).unwrap();
        let original = "Set-Alias ll Get-ChildItem\r\nWrite-Host 'ready'\r\n";
        fs::write(&profile, original).unwrap();

        install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        let with_block = fs::read_to_string(&profile).unwrap();
        assert!(with_block.starts_with(original));
        assert_eq!(with_block.matches(PS_BLOCK_START).count(), 1);
        assert!(with_block.contains("\r\n"));

        install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        assert_eq!(fs::read_to_string(&profile).unwrap(), with_block);

        uninstall_completion(Shell::PowerShell, &env).unwrap();
        assert_eq!(fs::read_to_string(&profile).unwrap(), original);
        assert!(!outcome.script_path.exists());
    }

    #[test]
    fn default_powershell_profile_resolution_handles_windows_and_unix() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");

        let win_default = windows_env(&home);
        assert_eq!(
            powershell_install_profile(&win_default).unwrap(),
            home.join("Documents")
                .join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1")
        );

        let mut win_pwsh7 = windows_env(&home);
        win_pwsh7.ps_module_path = Some(r"C:\Program Files\PowerShell\7\Modules".to_owned());
        assert_eq!(
            powershell_install_profile(&win_pwsh7).unwrap(),
            home.join("Documents")
                .join("PowerShell")
                .join("Microsoft.PowerShell_profile.ps1")
        );

        let unix_pwsh = CompletionEnv {
            is_windows: false,
            home: Some(home.clone()),
            xdg_config_home: Some(root.path().join("cfg")),
            ..CompletionEnv::default()
        };
        assert_eq!(
            powershell_install_profile(&unix_pwsh).unwrap(),
            root.path()
                .join("cfg")
                .join("powershell")
                .join("Microsoft.PowerShell_profile.ps1")
        );
    }

    #[test]
    fn active_powershell_edition_takes_precedence_over_other_editions_existing_profile() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let pwsh_profile = home
            .join("Documents")
            .join("PowerShell")
            .join("Microsoft.PowerShell_profile.ps1");
        let winps_profile = home
            .join("Documents")
            .join("WindowsPowerShell")
            .join("Microsoft.PowerShell_profile.ps1");

        // 1. Existing PowerShell 7 profile must NOT override an active Windows PowerShell 5.1 session.
        fs::create_dir_all(pwsh_profile.parent().unwrap()).unwrap();
        fs::write(&pwsh_profile, "# ps7 profile\n").unwrap();

        let mut active_winps = windows_env(&home);
        active_winps.ps_module_path = Some(format!(
            r"{}\Documents\WindowsPowerShell\Modules;C:\Program Files\WindowsPowerShell\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules",
            home.display()
        ));
        assert_eq!(
            powershell_install_profile(&active_winps).unwrap(),
            winps_profile
        );

        let mut active_desktop_env = windows_env(&home);
        active_desktop_env.ps_edition = Some("Desktop".to_owned());
        assert_eq!(
            powershell_install_profile(&active_desktop_env).unwrap(),
            winps_profile
        );

        // When no active edition signal is present, fall back to the existing PS 7 profile.
        assert_eq!(
            powershell_install_profile(&windows_env(&home)).unwrap(),
            pwsh_profile
        );

        // 2. Existing Windows PowerShell 5.1 profile must NOT override an active PowerShell 7 session.
        fs::remove_file(&pwsh_profile).unwrap();
        fs::create_dir_all(winps_profile.parent().unwrap()).unwrap();
        fs::write(&winps_profile, "# winps 5.1 profile\n").unwrap();

        let mut active_pwsh7 = windows_env(&home);
        active_pwsh7.ps_module_path = Some(format!(
            r"{}\Documents\PowerShell\Modules;C:\Program Files\PowerShell\Modules;C:\Program Files\PowerShell\7\Modules;C:\Windows\system32\WindowsPowerShell\v1.0\Modules",
            home.display()
        ));
        assert_eq!(
            powershell_install_profile(&active_pwsh7).unwrap(),
            pwsh_profile
        );

        let mut active_core_env = windows_env(&home);
        active_core_env.ps_edition = Some("Core".to_owned());
        assert_eq!(
            powershell_install_profile(&active_core_env).unwrap(),
            pwsh_profile
        );
    }

    #[test]
    fn powershell_profile_preserves_utf16le_utf16be_and_utf8_bom_encodings() {
        let cases: [(&str, ProfileEncoding, &[u8]); 3] = [
            ("utf16le", ProfileEncoding::Utf16LeBom, &[0xFF, 0xFE]),
            ("utf16be", ProfileEncoding::Utf16BeBom, &[0xFE, 0xFF]),
            ("utf8bom", ProfileEncoding::Utf8Bom, &[0xEF, 0xBB, 0xBF]),
        ];

        for (label, encoding, expected_bom) in cases {
            let root = tempfile::tempdir().expect("tempdir");
            let home = root.path().join("home");
            let profile = root.path().join(format!("{label}_profile.ps1"));
            let original_text = "# PowerShell profile — café\r\nSet-Alias ll Get-ChildItem\r\n";
            let original_bytes = encode_powershell_profile(original_text, encoding);
            assert!(original_bytes.starts_with(expected_bom));
            fs::write(&profile, &original_bytes).unwrap();

            let env = CompletionEnv {
                is_windows: true,
                home: Some(home),
                completion_profile: Some(profile.clone()),
                ..CompletionEnv::default()
            };
            let mut cmd = sample_cmd();

            // Install preserves BOM, encoding, CRLF line endings, and non-ASCII user lines.
            let outcome = install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
            let after_install_bytes = fs::read(&profile).unwrap();
            assert!(
                after_install_bytes.starts_with(expected_bom),
                "{label}: BOM must be preserved after install"
            );
            let (decoded, detected_enc) =
                decode_powershell_profile(&after_install_bytes, &profile).unwrap();
            assert_eq!(detected_enc, encoding, "{label}: encoding mismatch");
            assert!(decoded.starts_with(original_text));
            assert_eq!(decoded.matches(PS_BLOCK_START).count(), 1);
            assert!(decoded.contains("\r\n"));

            // Re-install is byte-for-byte idempotent.
            install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
            assert_eq!(
                fs::read(&profile).unwrap(),
                after_install_bytes,
                "{label}: second install must be byte-for-byte idempotent"
            );

            // Profile-only detection still recognizes BOM-encoded profiles.
            fs::remove_file(&outcome.script_path).unwrap();
            assert_eq!(
                detect_installed_shells(&env),
                vec![Shell::PowerShell],
                "{label}: detect_installed_shells must decode BOM profile"
            );

            // Uninstall restores original bytes verbatim (including BOM and non-ASCII text).
            let removed = uninstall_completion(Shell::PowerShell, &env).unwrap();
            assert_eq!(removed.updated_profiles, vec![profile.clone()]);
            assert_eq!(
                fs::read(&profile).unwrap(),
                original_bytes,
                "{label}: uninstall must restore exact original encoded bytes"
            );
        }
    }

    #[test]
    fn windows_powershell_adds_utf8_bom_when_introducing_non_ascii_paths() {
        let root = tempfile::tempdir().expect("tempdir");
        let non_ascii_home = root.path().join("Józef");
        let profile = root.path().join("profile.ps1");
        let env = CompletionEnv {
            is_windows: true,
            home: Some(non_ascii_home.clone()),
            completion_profile: Some(profile.clone()),
            ..CompletionEnv::default()
        };
        let mut cmd = sample_cmd();

        // 1. New profile with non-ASCII completion path is written with UTF-8 BOM.
        let outcome = install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        let created_bytes = fs::read(&profile).unwrap();
        assert!(
            created_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "new Windows PowerShell profile with non-ASCII path must start with UTF-8 BOM"
        );
        let (decoded, enc) = decode_powershell_profile(&created_bytes, &profile).unwrap();
        assert_eq!(enc, ProfileEncoding::Utf8Bom);
        assert!(decoded.contains("Józef"));

        // Re-install stays idempotent and uninstall removes the created profile.
        install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        assert_eq!(fs::read(&profile).unwrap(), created_bytes);
        uninstall_completion(Shell::PowerShell, &env).unwrap();
        assert!(!profile.exists());
        assert!(!outcome.script_path.exists());

        // 2. Existing ASCII-only BOM-less profile upgrades to UTF-8 BOM when appending a non-ASCII path.
        let ascii_existing = "Set-Alias ll Get-ChildItem\r\n";
        fs::write(&profile, ascii_existing.as_bytes()).unwrap();

        install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        let upgraded_bytes = fs::read(&profile).unwrap();
        assert!(
            upgraded_bytes.starts_with(&[0xEF, 0xBB, 0xBF]),
            "existing BOM-less profile upgraded with non-ASCII path must gain UTF-8 BOM"
        );
        let (decoded_upgraded, enc_upgraded) =
            decode_powershell_profile(&upgraded_bytes, &profile).unwrap();
        assert_eq!(enc_upgraded, ProfileEncoding::Utf8Bom);
        assert!(decoded_upgraded.starts_with(ascii_existing));
        assert!(decoded_upgraded.contains("Józef"));

        // Re-install is idempotent and uninstall cleanly strips the completion block.
        install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        assert_eq!(fs::read(&profile).unwrap(), upgraded_bytes);
        uninstall_completion(Shell::PowerShell, &env).unwrap();
        let (after_uninstall, _) = read_powershell_profile(&profile).unwrap();
        assert_eq!(after_uninstall, ascii_existing);
    }

    #[test]
    fn windows_redirected_documents_dir_is_used_for_install_and_uninstall() {
        let root = tempfile::tempdir().expect("tempdir");
        let home = root.path().join("home");
        let redirected_docs = root.path().join("OneDrive").join("Documents");
        let expected_profile = redirected_docs
            .join("WindowsPowerShell")
            .join("Microsoft.PowerShell_profile.ps1");
        let env = CompletionEnv {
            is_windows: true,
            home: Some(home.clone()),
            documents_dir: Some(redirected_docs),
            ..CompletionEnv::default()
        };
        let mut cmd = sample_cmd();

        let outcome = install_completion(Shell::PowerShell, &mut cmd, &env).unwrap();
        assert_eq!(
            outcome.profile_path.as_deref(),
            Some(expected_profile.as_path())
        );
        assert!(expected_profile.is_file());
        assert!(
            !home
                .join("Documents")
                .join("WindowsPowerShell")
                .join("Microsoft.PowerShell_profile.ps1")
                .exists()
        );
        assert_eq!(detect_installed_shells(&env), vec![Shell::PowerShell]);

        let removed = uninstall_completion(Shell::PowerShell, &env).unwrap();
        assert!(removed.removed_script);
        assert_eq!(removed.updated_profiles, vec![expected_profile.clone()]);
        assert!(!expected_profile.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_documents_known_folder_respects_overridden_home_isolation() {
        let temp = tempfile::tempdir().expect("tempdir");
        // Overridden temp HOME must NOT resolve the real host user's Documents folder.
        assert!(detect_windows_documents_dir(Some(temp.path())).is_none());
        // Matching the real user profile resolves FOLDERID_Documents cleanly.
        if let Some(real_profile) = pyrn_win32::user_profile_dir() {
            assert!(detect_windows_documents_dir(Some(&real_profile)).is_some());
        }
    }

    #[test]
    fn directory_target_is_rejected_on_install_and_uninstall() {
        let root = tempfile::tempdir().expect("tempdir");
        let env = unix_env(root.path(), Some("/bin/fish"));
        let target = completion_script_path(Shell::Fish, &env).unwrap();
        fs::create_dir_all(&target).unwrap();

        let mut cmd = sample_cmd();
        assert!(install_completion(Shell::Fish, &mut cmd, &env).is_err());
        assert!(uninstall_completion(Shell::Fish, &env).is_err());
        assert!(target.is_dir());
    }

    #[test]
    fn no_completions_env_opt_out_values() {
        let mut env = CompletionEnv::default();
        assert!(!is_completions_disabled(&env));
        for disabled in ["1", "true", "TRUE", "yes", " 1 "] {
            env.no_completions = Some(disabled.to_owned());
            assert!(
                is_completions_disabled(&env),
                "expected disabled for {disabled:?}"
            );
        }
        for enabled in ["0", "false", "no", ""] {
            env.no_completions = Some(enabled.to_owned());
            assert!(
                !is_completions_disabled(&env),
                "expected enabled for {enabled:?}"
            );
        }
    }

    #[test]
    fn malformed_powershell_fenced_block_is_rejected_without_corrupting_profile() {
        let root = tempfile::tempdir().expect("tempdir");
        let profile = root.path().join("broken_profile.ps1");
        let broken = format!("Set-Alias ll Get-ChildItem\n{PS_BLOCK_START}\n. 'foo.ps1'\n");
        fs::write(&profile, &broken).unwrap();

        let env = CompletionEnv {
            is_windows: true,
            home: Some(root.path().to_path_buf()),
            completion_profile: Some(profile.clone()),
            ..CompletionEnv::default()
        };
        let mut cmd = sample_cmd();
        let err = install_completion(Shell::PowerShell, &mut cmd, &env)
            .expect_err("unterminated block must error");
        assert!(err.to_string().contains("malformed"));
        assert_eq!(fs::read_to_string(&profile).unwrap(), broken);
    }

    #[cfg(unix)]
    #[test]
    fn symlink_target_is_rejected_on_install_and_uninstall() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("tempdir");
        let env = unix_env(root.path(), Some("/bin/bash"));
        let target = completion_script_path(Shell::Bash, &env).unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let outside = root.path().join("outside.txt");
        fs::write(&outside, "keep-me").unwrap();
        symlink(&outside, &target).unwrap();

        let mut cmd = sample_cmd();
        assert!(install_completion(Shell::Bash, &mut cmd, &env).is_err());
        assert!(uninstall_completion(Shell::Bash, &env).is_err());
        assert_eq!(fs::read_to_string(&outside).unwrap(), "keep-me");
    }

    #[cfg(windows)]
    #[test]
    fn junction_reparse_target_is_rejected_on_install_and_uninstall() {
        let root = tempfile::tempdir().expect("tempdir");
        let env = windows_env(root.path());
        let target = completion_script_path(Shell::PowerShell, &env).unwrap();
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        let outside = root.path().join("outside-dir");
        fs::create_dir_all(&outside).unwrap();
        let status = ProcessCommand::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&target)
            .arg(&outside)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("create junction");
        assert!(status.success(), "mklink /J failed");

        let mut cmd = sample_cmd();
        assert!(install_completion(Shell::PowerShell, &mut cmd, &env).is_err());
        assert!(uninstall_completion(Shell::PowerShell, &env).is_err());
        assert!(outside.is_dir());
    }
}
