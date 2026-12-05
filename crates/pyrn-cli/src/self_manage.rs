//! Installation inspection and self-update helpers (`pyrn self status|update`).

use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const INSTALL_SH_URL: &str = "https://dariuszpanas.github.io/pyrn/install.sh";
const INSTALL_PS1_URL: &str = "https://dariuszpanas.github.io/pyrn/install.ps1";
const MAX_INSTALLER_SCRIPT_BYTES: usize = 1024 * 1024;

static TEMP_INSTALLER_SEQ: AtomicU64 = AtomicU64::new(0);

const LAUNCHER_BINARY_ENV: &str = "PYRN_LAUNCHER_BINARY";
const LAUNCHER_PYTHON_ENV: &str = "PYRN_LAUNCHER_PYTHON";
const LAUNCHER_PREFIX_ENV: &str = "PYRN_LAUNCHER_PREFIX";
const LAUNCHER_INSTALLER_ENV: &str = "PYRN_LAUNCHER_INSTALLER";

const LAUNCHER_ENV_KEYS: [&str; 4] = [
    LAUNCHER_BINARY_ENV,
    LAUNCHER_PYTHON_ENV,
    LAUNCHER_PREFIX_ENV,
    LAUNCHER_INSTALLER_ENV,
];

/// Structured snapshot returned by `pyrn self status`.
#[derive(Debug, Clone, Serialize)]
pub struct SelfStatus {
    pub version: String,
    pub executable: String,
    pub target: String,
    pub install_owner: String,
    pub update_hint: String,
}

/// Execution strategy for `pyrn self update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateAction {
    /// Execute a single command directly.
    Command { program: String, args: Vec<String> },
    /// Download the Unix standalone installer into a private temporary directory,
    /// verify acquisition and completeness, and execute it with `sh`.
    UnixStandaloneInstaller { url: String },
}

/// Concrete execution and environment plan for `pyrn self update`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdatePlan {
    pub action: UpdateAction,
    pub env: Vec<(String, OsString)>,
    pub display: String,
}

/// Optional metadata passed by the Python wheel console launcher (`pyrn.entrypoint`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LauncherMetadata {
    pub binary: Option<PathBuf>,
    pub python: Option<PathBuf>,
    pub prefix: Option<PathBuf>,
    pub installer: Option<String>,
}

/// Resolved directories for a verified `uv tool` installation of `pyrn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UvToolInstall {
    pub tool_dir: PathBuf,
    pub tool_bin_dir: Option<PathBuf>,
}

/// How a lockfile-managed `uv` project targets its virtual environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UvProjectTarget {
    /// Standard in-project `.venv` (default `uv sync` target).
    Default,
    /// Currently active `VIRTUAL_ENV` (`uv sync --active`).
    Active,
    /// Externally located venv targeted explicitly via `UV_PROJECT_ENVIRONMENT`.
    External(PathBuf),
}

/// Detailed installation owner classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOwnerKind {
    Cargo,
    CargoBuild,
    Standalone,
    UvTool(Option<UvToolInstall>),
    UvVenv {
        python: PathBuf,
    },
    UvProject {
        project_root: PathBuf,
        target: UvProjectTarget,
    },
    Uvx,
    Pip {
        python: PathBuf,
    },
    PythonEnv {
        reason: String,
    },
}

/// Process working-directory and virtual-environment hints used to detect externally located
/// lockfile-managed `uv` projects (`uv sync --active`, `UV_PROJECT_ENVIRONMENT`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeContext {
    pub cwd: Option<PathBuf>,
    pub virtual_env: Option<PathBuf>,
    pub uv_project_environment: Option<PathBuf>,
}

impl RuntimeContext {
    #[must_use]
    pub fn from_env() -> Self {
        Self {
            cwd: env::current_dir().ok(),
            virtual_env: env::var_os("VIRTUAL_ENV")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
            uv_project_environment: env::var_os("UV_PROJECT_ENVIRONMENT")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from),
        }
    }
}

/// Result of inspecting the running `pyrn` executable and its surrounding environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetectedInstall {
    pub exe: PathBuf,
    pub kind: InstallOwnerKind,
    pub update_hint: String,
}

impl DetectedInstall {
    /// Stable owner identifier exposed in `pyrn self status` and `pyrn self update --json`.
    #[must_use]
    pub fn owner(&self) -> &'static str {
        match self.kind {
            InstallOwnerKind::Cargo => "cargo",
            InstallOwnerKind::CargoBuild => "cargo-build",
            InstallOwnerKind::Standalone => "standalone",
            InstallOwnerKind::UvTool(_) => "uv-tool",
            InstallOwnerKind::UvVenv { .. } => "uv-venv",
            InstallOwnerKind::UvProject { .. } => "uv-project",
            InstallOwnerKind::Uvx => "uvx",
            InstallOwnerKind::Pip { .. } => "pip",
            InstallOwnerKind::PythonEnv { .. } => "python-env",
        }
    }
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

fn clean_path_for_platform(path: &Path, is_windows: bool) -> PathBuf {
    if is_windows && let Some(raw) = path.to_str() {
        return PathBuf::from(strip_windows_verbatim_prefix(raw));
    }
    path.to_path_buf()
}

fn clean_display_path(path: &Path, is_windows: bool) -> String {
    if is_windows {
        strip_windows_verbatim_prefix(&path.to_string_lossy())
    } else {
        path.display().to_string()
    }
}

fn format_display_arg(raw: &str) -> String {
    if raw.chars().any(char::is_whitespace) {
        format!("\"{raw}\"")
    } else {
        raw.to_owned()
    }
}

fn format_env_prefix(env_pairs: &[(String, OsString)], is_windows: bool) -> String {
    env_pairs
        .iter()
        .map(|(k, v)| {
            let rendered = v.to_string_lossy();
            let formatted = if is_windows {
                format_display_arg(&rendered)
            } else {
                posix_arg(&rendered)
            };
            format!("{k}={formatted} ")
        })
        .collect()
}

fn normalize_comparison_path(path: &Path, is_windows: bool) -> String {
    let raw = path.to_string_lossy();
    let stripped = if is_windows {
        strip_windows_verbatim_prefix(&raw)
    } else {
        raw.into_owned()
    };
    let unified = stripped.replace('\\', "/");
    let trimmed = if unified.len() > 1 {
        unified.trim_end_matches('/').to_owned()
    } else {
        unified
    };
    if is_windows {
        trimmed.to_ascii_lowercase()
    } else {
        trimmed
    }
}

fn canonicalize_dir_preserving_leaf(path: &Path) -> PathBuf {
    if let (Some(parent), Some(file_name)) = (path.parent(), path.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(file_name);
    }
    path.to_path_buf()
}

fn same_executable_path(a: &Path, b: &Path, is_windows: bool) -> bool {
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if is_windows {
            return normalize_comparison_path(&ca, true) == normalize_comparison_path(&cb, true);
        }
        return ca == cb;
    }
    normalize_comparison_path(a, is_windows) == normalize_comparison_path(b, is_windows)
}

fn path_is_descendant(
    child: &Path,
    ancestor: &Path,
    preserve_child_leaf: bool,
    is_windows: bool,
) -> bool {
    let resolved_child = if preserve_child_leaf {
        canonicalize_dir_preserving_leaf(child)
    } else {
        fs::canonicalize(child).unwrap_or_else(|_| child.to_path_buf())
    };
    let resolved_ancestor = fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf());

    if is_windows {
        let child_norm = normalize_comparison_path(&resolved_child, true);
        let anc_norm = normalize_comparison_path(&resolved_ancestor, true);
        child_norm == anc_norm
            || child_norm
                .strip_prefix(&anc_norm)
                .is_some_and(|rest| rest.starts_with('/'))
    } else {
        resolved_child.starts_with(&resolved_ancestor)
    }
}

fn file_name_ascii_lower(path: &Path) -> Option<String> {
    path.file_name()
        .and_then(OsStr::to_str)
        .map(str::to_ascii_lowercase)
}

fn normalize_package_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !prev_dash && !out.is_empty() {
                out.push('-');
                prev_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn normalize_entrypoint_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_owned()
}

/// Read launcher environment metadata if and only if `PYRN_LAUNCHER_BINARY` verifies against `exe`.
#[must_use]
pub fn read_verified_launcher_metadata(exe: &Path) -> Option<LauncherMetadata> {
    let binary = env::var_os(LAUNCHER_BINARY_ENV).filter(|v| !v.is_empty())?;
    let binary_path = PathBuf::from(binary);
    if !same_executable_path(&binary_path, exe, cfg!(windows)) {
        return None;
    }
    let python = env::var_os(LAUNCHER_PYTHON_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let prefix = env::var_os(LAUNCHER_PREFIX_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let installer = env::var(LAUNCHER_INSTALLER_ENV)
        .ok()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty());

    Some(LauncherMetadata {
        binary: Some(binary_path),
        python,
        prefix,
        installer,
    })
}

fn verified_launcher_for_exe<'a>(
    exe: &Path,
    launcher: Option<&'a LauncherMetadata>,
    is_windows: bool,
) -> Option<&'a LauncherMetadata> {
    let meta = launcher?;
    let binary = meta.binary.as_deref()?;
    if same_executable_path(binary, exe, is_windows) {
        Some(meta)
    } else {
        None
    }
}

/// If `exe` sits at `<site-packages|dist-packages>/pyrn/_bin/<exe>`, return that packages directory.
fn extract_wheel_site_packages(exe: &Path) -> Option<PathBuf> {
    let bin_dir = exe.parent()?;
    if file_name_ascii_lower(bin_dir).as_deref() != Some("_bin") {
        return None;
    }
    let pkg_dir = bin_dir.parent()?;
    if file_name_ascii_lower(pkg_dir).as_deref() != Some("pyrn") {
        return None;
    }
    let site_packages = pkg_dir.parent()?;
    match file_name_ascii_lower(site_packages).as_deref() {
        Some("site-packages" | "dist-packages") => Some(site_packages.to_path_buf()),
        _ => None,
    }
}

/// Infer the Python environment root enclosing a `site-packages` / `dist-packages` directory.
fn resolve_wheel_env_root(
    site_packages: &Path,
    launcher: Option<&LauncherMetadata>,
    is_windows: bool,
) -> Option<PathBuf> {
    if let Some(prefix) = launcher.and_then(|l| l.prefix.as_deref())
        && path_is_descendant(site_packages, prefix, false, is_windows)
    {
        return Some(clean_path_for_platform(prefix, is_windows));
    }

    let parent = site_packages.parent()?;
    let parent_name = file_name_ascii_lower(parent)?;

    // Windows venv / uv tool / CPython: `<env_root>/Lib/site-packages`
    if parent_name == "lib" {
        return parent
            .parent()
            .map(|p| clean_path_for_platform(p, is_windows));
    }

    // POSIX venv / uv tool / CPython / PyPy:
    // `<env_root>/lib/python3.12/site-packages`, `<env_root>/lib64/python3.12/site-packages`,
    // `<env_root>/lib/python3/dist-packages`, `<env_root>/lib/pypy3.10/site-packages`
    if parent_name.starts_with("python") || parent_name.starts_with("pypy") {
        let lib_dir = parent.parent()?;
        if matches!(
            file_name_ascii_lower(lib_dir).as_deref(),
            Some("lib" | "lib64")
        ) {
            return lib_dir
                .parent()
                .map(|p| clean_path_for_platform(p, is_windows));
        }
    }

    None
}

fn read_dist_info_installer(site_packages: &Path) -> Option<String> {
    let entries = fs::read_dir(site_packages).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let lower = name_str.to_ascii_lowercase();
        let Some(rest) = lower.strip_prefix("pyrn-") else {
            continue;
        };
        if !rest.ends_with(".dist-info") {
            continue;
        }
        // Require a version-like digit immediately after `pyrn-` so `pyrn-other-1.0.dist-info`
        // cannot match.
        if !rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            continue;
        }
        let installer_path = entry.path().join("INSTALLER");
        if let Ok(raw) = fs::read_to_string(installer_path) {
            let trimmed = raw.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn find_env_python(
    env_root: &Path,
    launcher: Option<&LauncherMetadata>,
    is_windows: bool,
) -> Option<PathBuf> {
    if let Some(py) = launcher.and_then(|l| l.python.as_deref())
        && path_is_descendant(py, env_root, true, is_windows)
        && py.is_file()
    {
        return Some(clean_path_for_platform(py, is_windows));
    }

    let candidates: &[&[&str]] = if is_windows {
        &[
            &["Scripts", "python.exe"],
            &["Scripts", "python3.exe"],
            &["python.exe"],
        ]
    } else {
        &[&["bin", "python3"], &["bin", "python"]]
    };

    for rel in candidates {
        let mut candidate = env_root.to_path_buf();
        for seg in *rel {
            candidate.push(seg);
        }
        if candidate.is_file() {
            return Some(clean_path_for_platform(&candidate, is_windows));
        }
    }

    None
}

fn is_versioned_cache_bucket(name: &str) -> bool {
    for prefix in ["archive-v", "environments-v", "ephemeral-v"] {
        if let Some(suffix) = name.strip_prefix(prefix)
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Detect ephemeral `uvx` / `uv run --with` cache environments.
fn is_ephemeral_uv_env(env_root: &Path, is_windows: bool) -> bool {
    if env_root.join("uv-receipt.toml").is_file() {
        return false;
    }
    let Some(bucket_dir) = env_root.parent() else {
        return false;
    };
    let Some(bucket_name) = file_name_ascii_lower(bucket_dir) else {
        return false;
    };
    if !is_versioned_cache_bucket(&bucket_name) {
        return false;
    }
    let has_cache_tag = env_root.join("CACHEDIR.TAG").is_file()
        || bucket_dir
            .parent()
            .is_some_and(|cache_root| cache_root.join("CACHEDIR.TAG").is_file());
    if has_cache_tag {
        return true;
    }
    let norm = normalize_comparison_path(env_root, is_windows);
    norm.contains("/uv/cache/") || norm.contains("/uv-cache/")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum UvReceiptMatch {
    OwnsPyrn(UvToolInstall),
    OtherTool(Option<String>),
}

#[derive(Debug, Clone, Default)]
struct ReceiptEntry {
    name: Option<String>,
    from: Option<String>,
    install_path: Option<String>,
}

fn strip_toml_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        let mut in_basic = false;
        let mut in_literal = false;
        while i < chars.len() {
            let ch = chars[i];
            if in_basic {
                out.push(ch);
                if ch == '\\' && i + 1 < chars.len() {
                    i += 1;
                    out.push(chars[i]);
                } else if ch == '"' {
                    in_basic = false;
                }
            } else if in_literal {
                out.push(ch);
                if ch == '\'' {
                    in_literal = false;
                }
            } else if ch == '"' {
                in_basic = true;
                out.push(ch);
            } else if ch == '\'' {
                in_literal = true;
                out.push(ch);
            } else if ch == '#' {
                break;
            } else {
                out.push(ch);
            }
            i += 1;
        }
        out.push('\n');
    }
    out
}

fn parse_toml_string(input: &str) -> Option<(String, &str)> {
    let trimmed = input.trim_start();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.char_indices();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => return Some((out, &rest[idx + 1..])),
                '\\' => {
                    let (_, esc) = chars.next()?;
                    match esc {
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'u' | 'U' => {
                            let count = if esc == 'u' { 4 } else { 8 };
                            let mut hex = String::with_capacity(count);
                            for _ in 0..count {
                                hex.push(chars.next()?.1);
                            }
                            let code = u32::from_str_radix(&hex, 16).ok()?;
                            out.push(char::from_u32(code)?);
                        }
                        other => out.push(other),
                    }
                }
                other => out.push(other),
            }
        }
        None
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        let end = rest.find('\'')?;
        Some((rest[..end].to_owned(), &rest[end + 1..]))
    } else {
        None
    }
}

fn parse_inline_table_entry(body: &str) -> ReceiptEntry {
    let mut entry = ReceiptEntry::default();
    let mut rest = body.trim();

    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ',');
        if rest.is_empty() {
            break;
        }
        let Some(eq_idx) = rest.find('=') else {
            break;
        };
        let key = rest[..eq_idx].trim().trim_matches('"').trim_matches('\'');
        rest = rest[eq_idx + 1..].trim_start();

        if rest.starts_with('"') || rest.starts_with('\'') {
            let Some((val, after)) = parse_toml_string(rest) else {
                break;
            };
            match key {
                "name" => entry.name = Some(val),
                "from" => entry.from = Some(val),
                "install-path" => entry.install_path = Some(val),
                _ => {}
            }
            rest = after;
        } else {
            // Skip non-string value (array, inline table, bool, number) up to next top-level comma.
            let mut depth = 0usize;
            let mut in_basic = false;
            let mut in_literal = false;
            let mut escape = false;
            let mut end = rest.len();
            for (idx, ch) in rest.char_indices() {
                if in_basic {
                    if escape {
                        escape = false;
                    } else if ch == '\\' {
                        escape = true;
                    } else if ch == '"' {
                        in_basic = false;
                    }
                } else if in_literal {
                    if ch == '\'' {
                        in_literal = false;
                    }
                } else {
                    match ch {
                        '"' => in_basic = true,
                        '\'' => in_literal = true,
                        '[' | '{' => depth += 1,
                        ']' | '}' => depth = depth.saturating_sub(1),
                        ',' if depth == 0 => {
                            end = idx;
                            break;
                        }
                        _ => {}
                    }
                }
            }
            rest = &rest[end..];
        }
    }

    entry
}

fn extract_bracketed_value(input: &str, open: char, close: char) -> Option<(&str, &str)> {
    let trimmed = input.trim_start();
    if !trimmed.starts_with(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escape = false;
    let open_len = open.len_utf8();
    for (idx, ch) in trimmed.char_indices() {
        if in_basic {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_basic = false;
            }
        } else if in_literal {
            if ch == '\'' {
                in_literal = false;
            }
        } else if ch == '"' {
            in_basic = true;
        } else if ch == '\'' {
            in_literal = true;
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some((&trimmed[open_len..idx], &trimmed[idx + close.len_utf8()..]));
            }
        }
    }
    None
}

fn extract_inline_tables_from_array(array_body: &str) -> Vec<ReceiptEntry> {
    let mut entries = Vec::new();
    let mut rest = array_body;
    while let Some(brace_idx) = rest.find('{') {
        let slice = &rest[brace_idx..];
        let Some((table_body, after)) = extract_bracketed_value(slice, '{', '}') else {
            break;
        };
        entries.push(parse_inline_table_entry(table_body));
        rest = after;
    }
    entries
}

fn normalize_receipt_install_path(raw: &str, is_windows: bool) -> PathBuf {
    let cleaned = if is_windows {
        strip_windows_verbatim_prefix(raw).replace('/', "\\")
    } else {
        raw.to_owned()
    };
    PathBuf::from(cleaned)
}

fn parse_uv_tool_receipt(env_root: &Path, is_windows: bool) -> Option<UvReceiptMatch> {
    let receipt_path = env_root.join("uv-receipt.toml");
    if !receipt_path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&receipt_path).ok()?;
    let stripped = strip_toml_comments(&raw);

    let mut requirements: Vec<ReceiptEntry> = Vec::new();
    let mut entrypoints: Vec<ReceiptEntry> = Vec::new();
    let mut section = String::new();
    let mut current_aot: Option<ReceiptEntry> = None;

    let flush_aot = |sec: &str,
                     aot: &mut Option<ReceiptEntry>,
                     reqs: &mut Vec<ReceiptEntry>,
                     eps: &mut Vec<ReceiptEntry>| {
        if let Some(entry) = aot.take() {
            match sec {
                "tool.requirements" => reqs.push(entry),
                "tool.entrypoints" => eps.push(entry),
                _ => {}
            }
        }
    };

    let mut cursor = stripped.as_str();
    while !cursor.is_empty() {
        let trimmed = cursor.trim_start();
        if trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with('[') {
            let line_end = trimmed.find('\n').unwrap_or(trimmed.len());
            let header = trimmed[..line_end].trim();
            flush_aot(
                &section,
                &mut current_aot,
                &mut requirements,
                &mut entrypoints,
            );
            if let Some(inner) = header.strip_prefix("[[").and_then(|h| h.strip_suffix("]]")) {
                section = inner.trim().to_owned();
                if matches!(section.as_str(), "tool.requirements" | "tool.entrypoints") {
                    current_aot = Some(ReceiptEntry::default());
                }
            } else if let Some(inner) = header.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
                section = inner.trim().to_owned();
            }
            cursor = &trimmed[line_end..];
            continue;
        }

        let line_end = trimmed.find('\n').unwrap_or(trimmed.len());
        let line = &trimmed[..line_end];
        if let Some(eq_idx) = line.find('=') {
            let key = line[..eq_idx].trim();
            let rhs_start = &trimmed[eq_idx + 1..];
            if section == "tool" && matches!(key, "requirements" | "entrypoints") {
                if let Some((array_body, after)) = extract_bracketed_value(rhs_start, '[', ']') {
                    let parsed = extract_inline_tables_from_array(array_body);
                    if key == "requirements" {
                        requirements.extend(parsed);
                    } else {
                        entrypoints.extend(parsed);
                    }
                    cursor = after;
                    continue;
                }
            } else if let Some(entry) = current_aot.as_mut()
                && let Some((val, _)) = parse_toml_string(rhs_start)
            {
                match key {
                    "name" => entry.name = Some(val),
                    "from" => entry.from = Some(val),
                    "install-path" => entry.install_path = Some(val),
                    _ => {}
                }
            }
        }
        cursor = &trimmed[line_end..];
    }
    flush_aot(
        &section,
        &mut current_aot,
        &mut requirements,
        &mut entrypoints,
    );

    let env_dir_raw = env_root
        .file_name()
        .and_then(OsStr::to_str)
        .map(str::to_owned);
    let env_dir_is_pyrn = env_dir_raw
        .as_deref()
        .is_some_and(|n| normalize_package_name(n) == "pyrn");

    let has_pyrn_req = requirements.iter().any(|r| {
        r.name
            .as_deref()
            .is_some_and(|n| normalize_package_name(n) == "pyrn")
    });

    let pyrn_entrypoint = entrypoints.iter().find(|ep| {
        ep.name
            .as_deref()
            .is_some_and(|n| normalize_entrypoint_name(n) == "pyrn")
            && ep
                .from
                .as_deref()
                .is_none_or(|f| normalize_package_name(f) == "pyrn")
    });

    if env_dir_is_pyrn && (has_pyrn_req || pyrn_entrypoint.is_some()) {
        let tool_dir = env_root
            .parent()
            .map(|p| clean_path_for_platform(p, is_windows))?;
        let tool_bin_dir = pyrn_entrypoint
            .and_then(|ep| ep.install_path.as_deref())
            .map(|p| normalize_receipt_install_path(p, is_windows))
            .and_then(|p| p.parent().map(|d| clean_path_for_platform(d, is_windows)));
        return Some(UvReceiptMatch::OwnsPyrn(UvToolInstall {
            tool_dir,
            tool_bin_dir,
        }));
    }

    let other_name = env_dir_raw
        .or_else(|| requirements.first().and_then(|r| r.name.clone()))
        .or_else(|| entrypoints.first().and_then(|ep| ep.from.clone()));
    Some(UvReceiptMatch::OtherTool(other_name))
}

fn ps_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "''"))
}

fn format_uv_tool_command(info: Option<&UvToolInstall>, args: &[&str], is_windows: bool) -> String {
    let base = format!("uv {}", args.join(" "));
    match info {
        Some(tool) if is_windows => {
            let mut parts = vec![format!(
                "$env:UV_TOOL_DIR={}",
                ps_single_quote(&clean_display_path(&tool.tool_dir, true))
            )];
            if let Some(bin_dir) = &tool.tool_bin_dir {
                parts.push(format!(
                    "$env:UV_TOOL_BIN_DIR={}",
                    ps_single_quote(&clean_display_path(bin_dir, true))
                ));
            }
            parts.push(base);
            parts.join("; ")
        }
        Some(tool) => {
            let mut parts = vec![format!(
                "UV_TOOL_DIR={}",
                posix_arg(&clean_display_path(&tool.tool_dir, false))
            )];
            if let Some(bin_dir) = &tool.tool_bin_dir {
                parts.push(format!(
                    "UV_TOOL_BIN_DIR={}",
                    posix_arg(&clean_display_path(bin_dir, false))
                ));
            }
            parts.push(base);
            parts.join(" ")
        }
        None => base,
    }
}

fn uv_tool_update_hint(info: Option<&UvToolInstall>, is_windows: bool) -> String {
    format_uv_tool_command(info, &["tool", "upgrade", "pyrn"], is_windows)
}

fn uv_lock_mentions_pyrn(lock_path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(lock_path) else {
        return false;
    };
    let mut in_package = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_package = trimmed == "[[package]]";
            continue;
        }
        if in_package
            && let Some(rhs) = trimmed.strip_prefix("name")
            && let Some(rhs) = rhs.trim_start().strip_prefix('=')
            && let Some((val, _)) = parse_toml_string(rhs)
            && normalize_package_name(&val) == "pyrn"
        {
            return true;
        }
    }
    false
}

fn percent_decode_url_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_local_file_url(url: &str, is_windows: bool) -> Option<PathBuf> {
    let rest = url
        .strip_prefix("file://localhost")
        .or_else(|| url.strip_prefix("file://"))?;
    let decoded = percent_decode_url_path(rest)?;
    if is_windows {
        let stripped = decoded.strip_prefix('/').unwrap_or(&decoded);
        if stripped.len() >= 2 && stripped.as_bytes()[1] == b':' {
            return Some(PathBuf::from(stripped.replace('/', "\\")));
        }
        return Some(PathBuf::from(decoded.replace('/', "\\")));
    }
    Some(PathBuf::from(decoded))
}

fn find_ancestor_uv_lock(start: &Path, require_pyrn: bool) -> Option<PathBuf> {
    for dir in start.ancestors() {
        let lock = dir.join("uv.lock");
        if lock.is_file() && (!require_pyrn || uv_lock_mentions_pyrn(&lock)) {
            return Some(dir.to_path_buf());
        }
    }
    None
}

fn resolve_env_path_against_cwd(path: &Path, cwd: Option<&Path>) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Some(base) = cwd {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

/// Detect whether a `uv`-managed virtual environment belongs to a lockfile-managed project,
/// covering the default `<project>/.venv`, explicit `UV_PROJECT_ENVIRONMENT`, active
/// `VIRTUAL_ENV` (`uv sync --active`), and editable/local project installs (`direct_url.json`).
fn find_associated_uv_project(
    env_root: &Path,
    site_packages: &Path,
    ctx: &RuntimeContext,
    is_windows: bool,
) -> Option<(PathBuf, UvProjectTarget)> {
    // 1. Venv located directly inside a lockfile-managed project (e.g. `<project>/.venv`).
    if let Some(project_root) = env_root.parent()
        && project_root.join("uv.lock").is_file()
    {
        let target = if file_name_ascii_lower(env_root).as_deref() == Some(".venv") {
            UvProjectTarget::Default
        } else {
            UvProjectTarget::External(clean_path_for_platform(env_root, is_windows))
        };
        return Some((clean_path_for_platform(project_root, is_windows), target));
    }

    // 2. External venv bound via `UV_PROJECT_ENVIRONMENT`. Relative paths resolve against
    //    the discovered project root (where `uv.lock` lives), matching `uv sync`.
    if let Some(proj_env) = ctx.uv_project_environment.as_deref()
        && let Some(cwd) = ctx.cwd.as_deref()
        && let Some(project_root) = find_ancestor_uv_lock(cwd, false)
    {
        let resolved_proj_env = resolve_env_path_against_cwd(proj_env, Some(&project_root));
        if same_executable_path(&resolved_proj_env, env_root, is_windows) {
            return Some((
                clean_path_for_platform(&project_root, is_windows),
                UvProjectTarget::External(clean_path_for_platform(env_root, is_windows)),
            ));
        }
    }

    // 3. External active venv synced via `uv sync --active` (`VIRTUAL_ENV` matches `env_root`)
    //    when invoked from a project whose `uv.lock` manages `pyrn`.
    if let Some(virt_env) = ctx.virtual_env.as_deref() {
        let resolved_virt_env = resolve_env_path_against_cwd(virt_env, ctx.cwd.as_deref());
        if same_executable_path(&resolved_virt_env, env_root, is_windows)
            && let Some(cwd) = ctx.cwd.as_deref()
            && let Some(project_root) = find_ancestor_uv_lock(cwd, true)
        {
            return Some((
                clean_path_for_platform(&project_root, is_windows),
                UvProjectTarget::Active,
            ));
        }
    }

    // 4. Local/editable project installed into an external venv (`*.dist-info/direct_url.json`)
    //    pointing to a directory whose `uv.lock` manages `pyrn`.
    if let Ok(entries) = fs::read_dir(site_packages) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.to_ascii_lowercase().ends_with(".dist-info") {
                continue;
            }
            let direct_url_path = entry.path().join("direct_url.json");
            let Ok(raw) = fs::read_to_string(&direct_url_path) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            if !parsed
                .get("dir_info")
                .is_some_and(serde_json::Value::is_object)
            {
                continue;
            }
            let Some(url) = parsed.get("url").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let Some(local_dir) = decode_local_file_url(url, is_windows) else {
                continue;
            };
            if local_dir.is_dir()
                && let Some(project_root) = find_ancestor_uv_lock(&local_dir, true)
            {
                return Some((
                    clean_path_for_platform(&project_root, is_windows),
                    UvProjectTarget::External(clean_path_for_platform(env_root, is_windows)),
                ));
            }
        }
    }

    None
}

fn ps_arg(raw: &str) -> String {
    if raw.is_empty()
        || raw.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\'' | '"'
                        | '$'
                        | '`'
                        | ';'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '['
                        | ']'
                        | '<'
                        | '>'
                        | '&'
                        | '|'
                        | '#'
                        | ','
                        | '@'
                )
        })
    {
        ps_single_quote(raw)
    } else {
        raw.to_owned()
    }
}

fn posix_arg(raw: &str) -> String {
    if raw.is_empty()
        || raw.chars().any(|c| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\'' | '"'
                        | '$'
                        | '`'
                        | '\\'
                        | ';'
                        | '('
                        | ')'
                        | '{'
                        | '}'
                        | '&'
                        | '|'
                        | '<'
                        | '>'
                        | '*'
                        | '?'
                        | '['
                        | ']'
                        | '#'
                        | '~'
                        | '!'
                )
        })
    {
        format!("'{}'", raw.replace('\'', "'\\''"))
    } else {
        raw.to_owned()
    }
}

fn shell_arg(raw: &str, is_windows: bool) -> String {
    if is_windows {
        ps_arg(raw)
    } else {
        posix_arg(raw)
    }
}

fn format_shell_command_path(raw: &str, is_windows: bool) -> String {
    if is_windows {
        let quoted = ps_arg(raw);
        if quoted.starts_with('\'') {
            format!("& {quoted}")
        } else {
            quoted
        }
    } else {
        posix_arg(raw)
    }
}

fn uv_project_update_command(
    project_root: &Path,
    target: &UvProjectTarget,
    clean_version: Option<&str>,
    is_windows: bool,
) -> String {
    if is_windows {
        let proj = ps_arg(&clean_display_path(project_root, true));
        match (target, clean_version) {
            (UvProjectTarget::Default, None) => {
                format!(
                    "uv lock --project {proj} --upgrade-package pyrn; if ($?) {{ uv sync --project {proj} }}"
                )
            }
            (UvProjectTarget::Default, Some(ver)) => {
                format!("uv add --project {proj} pyrn=={ver}")
            }
            (UvProjectTarget::Active, None) => {
                format!(
                    "uv lock --project {proj} --upgrade-package pyrn; if ($?) {{ uv sync --project {proj} --active }}"
                )
            }
            (UvProjectTarget::Active, Some(ver)) => {
                format!("uv add --project {proj} --active pyrn=={ver}")
            }
            (UvProjectTarget::External(env_root), None) => {
                let env_ps = ps_single_quote(&clean_display_path(env_root, true));
                format!(
                    "$env:UV_PROJECT_ENVIRONMENT={env_ps}; uv lock --project {proj} --upgrade-package pyrn; if ($?) {{ uv sync --project {proj} }}"
                )
            }
            (UvProjectTarget::External(env_root), Some(ver)) => {
                let env_ps = ps_single_quote(&clean_display_path(env_root, true));
                format!("$env:UV_PROJECT_ENVIRONMENT={env_ps}; uv add --project {proj} pyrn=={ver}")
            }
        }
    } else {
        let proj = posix_arg(&clean_display_path(project_root, false));
        match (target, clean_version) {
            (UvProjectTarget::Default, None) => {
                format!(
                    "uv lock --project {proj} --upgrade-package pyrn && uv sync --project {proj}"
                )
            }
            (UvProjectTarget::Default, Some(ver)) => {
                format!("uv add --project {proj} pyrn=={ver}")
            }
            (UvProjectTarget::Active, None) => {
                format!(
                    "uv lock --project {proj} --upgrade-package pyrn && uv sync --project {proj} --active"
                )
            }
            (UvProjectTarget::Active, Some(ver)) => {
                format!("uv add --project {proj} --active pyrn=={ver}")
            }
            (UvProjectTarget::External(env_root), None) => {
                let env_disp = posix_arg(&clean_display_path(env_root, false));
                format!(
                    "uv lock --project {proj} --upgrade-package pyrn && UV_PROJECT_ENVIRONMENT={env_disp} uv sync --project {proj}"
                )
            }
            (UvProjectTarget::External(env_root), Some(ver)) => {
                let env_disp = posix_arg(&clean_display_path(env_root, false));
                format!("UV_PROJECT_ENVIRONMENT={env_disp} uv add --project {proj} pyrn=={ver}")
            }
        }
    }
}

fn detect_wheel_install(
    exe: &Path,
    site_packages: &Path,
    launcher: Option<&LauncherMetadata>,
    ctx: &RuntimeContext,
    is_windows: bool,
) -> DetectedInstall {
    let clean_exe = clean_path_for_platform(exe, is_windows);
    let env_root = resolve_wheel_env_root(site_packages, launcher, is_windows);

    if let Some(root) = env_root {
        // 1. Verified uv tool receipt takes precedence over generic venv/installer checks.
        if let Some(receipt) = parse_uv_tool_receipt(&root, is_windows) {
            return match receipt {
                UvReceiptMatch::OwnsPyrn(info) => {
                    let hint = uv_tool_update_hint(Some(&info), is_windows);
                    DetectedInstall {
                        exe: clean_exe,
                        kind: InstallOwnerKind::UvTool(Some(info)),
                        update_hint: hint,
                    }
                }
                UvReceiptMatch::OtherTool(other_name) => {
                    let (reason, hint) = match other_name {
                        Some(name) => (
                            format!("pyrn is installed inside uv tool environment '{name}'"),
                            format!(
                                "update the owning uv tool instead (for example: `uv tool upgrade {}`)",
                                shell_arg(&name, is_windows)
                            ),
                        ),
                        None => (
                            format!(
                                "the uv tool receipt at {} does not identify pyrn as the owning tool",
                                clean_display_path(&root, is_windows)
                            ),
                            format!(
                                "update pyrn using the package manager that owns {}",
                                clean_display_path(&root, is_windows)
                            ),
                        ),
                    };
                    DetectedInstall {
                        exe: clean_exe,
                        kind: InstallOwnerKind::PythonEnv { reason },
                        update_hint: hint,
                    }
                }
            };
        }

        // 2. Ephemeral `uvx` / `uv run --with` cache environments must never be mutated in place.
        if is_ephemeral_uv_env(&root, is_windows) {
            return DetectedInstall {
                exe: clean_exe,
                kind: InstallOwnerKind::Uvx,
                update_hint: "uvx --refresh pyrn@latest".to_owned(),
            };
        }

        // 3. Inspect virtualenv marker, package INSTALLER metadata, and owning interpreter.
        let has_pyvenv_cfg = root.join("pyvenv.cfg").is_file();
        let installer = read_dist_info_installer(site_packages)
            .or_else(|| launcher.and_then(|l| l.installer.clone()));
        let python = find_env_python(&root, launcher, is_windows);

        if has_pyvenv_cfg {
            match installer.as_deref() {
                Some("pip") => {
                    if let Some(py) = python {
                        let py_disp = clean_display_path(&py, is_windows);
                        return DetectedInstall {
                            exe: clean_exe,
                            kind: InstallOwnerKind::Pip { python: py },
                            update_hint: format!(
                                "{} -m pip install --upgrade pyrn",
                                format_shell_command_path(&py_disp, is_windows)
                            ),
                        };
                    }
                    return DetectedInstall {
                        exe: clean_exe,
                        kind: InstallOwnerKind::PythonEnv {
                            reason: format!(
                                "the pip virtual environment at {} has no discoverable Python interpreter",
                                clean_display_path(&root, is_windows)
                            ),
                        },
                        update_hint: format!(
                            "activate {} and run `python -m pip install --upgrade pyrn`",
                            clean_display_path(&root, is_windows)
                        ),
                    };
                }
                Some("uv") => {
                    if let Some((project_root, target)) =
                        find_associated_uv_project(&root, site_packages, ctx, is_windows)
                    {
                        let sync_cmd =
                            uv_project_update_command(&project_root, &target, None, is_windows);
                        return DetectedInstall {
                            exe: clean_exe,
                            kind: InstallOwnerKind::UvProject {
                                project_root,
                                target,
                            },
                            update_hint: sync_cmd,
                        };
                    }
                    if let Some(py) = python {
                        let py_disp = clean_display_path(&py, is_windows);
                        return DetectedInstall {
                            exe: clean_exe,
                            kind: InstallOwnerKind::UvVenv { python: py },
                            update_hint: format!(
                                "uv pip install --python {} --upgrade pyrn",
                                shell_arg(&py_disp, is_windows)
                            ),
                        };
                    }
                    return DetectedInstall {
                        exe: clean_exe,
                        kind: InstallOwnerKind::PythonEnv {
                            reason: format!(
                                "the uv virtual environment at {} has no discoverable Python interpreter",
                                clean_display_path(&root, is_windows)
                            ),
                        },
                        update_hint: format!(
                            "run `uv pip install --python {} --upgrade pyrn`",
                            shell_arg(&clean_display_path(&root, is_windows), is_windows)
                        ),
                    };
                }
                Some(other) => {
                    let hint = if let Some(py) = python {
                        format!(
                            "update pyrn using `{other}` in {} (interpreter: {})",
                            clean_display_path(&root, is_windows),
                            clean_display_path(&py, is_windows)
                        )
                    } else {
                        format!(
                            "update pyrn using `{other}` in {}",
                            clean_display_path(&root, is_windows)
                        )
                    };
                    return DetectedInstall {
                        exe: clean_exe,
                        kind: InstallOwnerKind::PythonEnv {
                            reason: format!(
                                "the virtual environment at {} was installed by '{other}' rather than a supported self-update channel",
                                clean_display_path(&root, is_windows)
                            ),
                        },
                        update_hint: hint,
                    };
                }
                None => {
                    let hint = if let Some(py) = python {
                        let py_disp = clean_display_path(&py, is_windows);
                        format!(
                            "update pyrn using the package manager that owns {} (for example: `{} -m pip install --upgrade pyrn` or `uv pip install --python {} --upgrade pyrn`)",
                            clean_display_path(&root, is_windows),
                            format_shell_command_path(&py_disp, is_windows),
                            shell_arg(&py_disp, is_windows)
                        )
                    } else {
                        format!(
                            "update pyrn using the package manager that owns {}",
                            clean_display_path(&root, is_windows)
                        )
                    };
                    return DetectedInstall {
                        exe: clean_exe,
                        kind: InstallOwnerKind::PythonEnv {
                            reason: format!(
                                "pyrn installation ownership in {} is ambiguous (missing dist-info INSTALLER metadata)",
                                clean_display_path(&root, is_windows)
                            ),
                        },
                        update_hint: hint,
                    };
                }
            }
        }

        // Not a virtual environment (no pyvenv.cfg) and not a uv tool/uvx environment.
        let hint = if let Some(py) = python {
            let py_disp = clean_display_path(&py, is_windows);
            format!(
                "update pyrn using the package manager that owns {} (for example: `{} -m pip install --upgrade pyrn`)",
                clean_display_path(&root, is_windows),
                format_shell_command_path(&py_disp, is_windows)
            )
        } else {
            format!(
                "update pyrn using the package manager that owns {}",
                clean_display_path(site_packages, is_windows)
            )
        };
        return DetectedInstall {
            exe: clean_exe,
            kind: InstallOwnerKind::PythonEnv {
                reason: format!(
                    "wheel installation under {} has no verifiable uv tool receipt or virtual environment metadata",
                    clean_display_path(site_packages, is_windows)
                ),
            },
            update_hint: hint,
        };
    }

    DetectedInstall {
        exe: clean_exe,
        kind: InstallOwnerKind::PythonEnv {
            reason: format!(
                "wheel installation under {} has an unrecognized Python environment layout",
                clean_display_path(site_packages, is_windows)
            ),
        },
        update_hint: format!(
            "update pyrn using the package manager that owns {}",
            clean_display_path(site_packages, is_windows)
        ),
    }
}

/// Detect the detailed installation owner for `exe` on the given target platform.
#[cfg(test)]
#[must_use]
pub fn detect_install_for_platform(
    exe: &Path,
    launcher: Option<&LauncherMetadata>,
    is_windows: bool,
) -> DetectedInstall {
    detect_install_with_context(exe, launcher, &RuntimeContext::default(), is_windows)
}

/// Detect the detailed installation owner using explicit runtime environment context.
#[must_use]
pub fn detect_install_with_context(
    exe: &Path,
    launcher: Option<&LauncherMetadata>,
    ctx: &RuntimeContext,
    is_windows: bool,
) -> DetectedInstall {
    let clean_exe = clean_path_for_platform(exe, is_windows);
    let verified_launcher = verified_launcher_for_exe(exe, launcher, is_windows);

    // Wheel-bundled binaries (`.../site-packages/pyrn/_bin/pyrn(.exe)`) always classify by their
    // owning Python environment rather than inferring a global uv tool solely from `site-packages`.
    if let Some(site_packages) = extract_wheel_site_packages(exe) {
        return detect_wheel_install(exe, &site_packages, verified_launcher, ctx, is_windows);
    }

    let norm = exe
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();

    if norm.contains("/.cargo/bin/") {
        return DetectedInstall {
            exe: clean_exe,
            kind: InstallOwnerKind::Cargo,
            update_hint: "cargo install --locked --force pyrn-cli".to_owned(),
        };
    }
    if norm.contains("/target/debug/") || norm.contains("/target/release/") {
        return DetectedInstall {
            exe: clean_exe,
            kind: InstallOwnerKind::CargoBuild,
            update_hint: "rebuild from local checkout with `cargo build --release -p pyrn-cli`"
                .to_owned(),
        };
    }

    // Direct executables inside a `uv tool` env (`<tool_dir>/<tool>/bin/pyrn` or `Scripts/pyrn.exe`).
    if let Some(env_root) = exe.parent().and_then(Path::parent)
        && let Some(receipt) = parse_uv_tool_receipt(env_root, is_windows)
    {
        return match receipt {
            UvReceiptMatch::OwnsPyrn(info) => {
                let hint = uv_tool_update_hint(Some(&info), is_windows);
                DetectedInstall {
                    exe: clean_exe,
                    kind: InstallOwnerKind::UvTool(Some(info)),
                    update_hint: hint,
                }
            }
            UvReceiptMatch::OtherTool(other_name) => {
                let hint = match other_name.as_deref() {
                    Some(name) => format!(
                        "update the owning uv tool instead (for example: `uv tool upgrade {}`)",
                        shell_arg(name, is_windows)
                    ),
                    None => format!(
                        "update pyrn using the package manager that owns {}",
                        clean_display_path(env_root, is_windows)
                    ),
                };
                DetectedInstall {
                    exe: clean_exe,
                    kind: InstallOwnerKind::PythonEnv {
                        reason: format!(
                            "executable at {} belongs to a different uv tool environment",
                            clean_display_path(exe, is_windows)
                        ),
                    },
                    update_hint: hint,
                }
            }
        };
    }

    // Fallback for non-existent synthetic `/uv/tools/pyrn/...` paths (no filesystem metadata).
    if has_uv_tools_pyrn_segments(exe) {
        return DetectedInstall {
            exe: clean_exe,
            kind: InstallOwnerKind::UvTool(None),
            update_hint: uv_tool_update_hint(None, is_windows),
        };
    }

    let hint = if is_windows {
        format!("irm {INSTALL_PS1_URL} | iex")
    } else {
        unix_standalone_update_hint(INSTALL_SH_URL)
    };
    DetectedInstall {
        exe: clean_exe,
        kind: InstallOwnerKind::Standalone,
        update_hint: hint,
    }
}

fn has_uv_tools_pyrn_segments(path: &Path) -> bool {
    let segs: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => os.to_str().map(str::to_ascii_lowercase),
            _ => None,
        })
        .collect();
    segs.windows(3)
        .any(|w| w[0] == "uv" && w[1] == "tools" && normalize_package_name(&w[2]) == "pyrn")
}

/// Detect how the current `pyrn` executable was installed.
#[cfg(test)]
#[must_use]
pub fn detect_install_owner(exe: &Path) -> (&'static str, String) {
    let detected = detect_install_for_platform(exe, None, cfg!(windows));
    (detected.owner(), detected.update_hint)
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

fn unix_standalone_update_hint(url: &str) -> String {
    format!(
        "sh -c 'd=${{TMPDIR:-/tmp}}; tmp=$(umask 077 && mktemp \"${{d%/}}/pyrn-install.XXXXXX\") || exit 1; trap \"rm -f -- \\\"\\$tmp\\\"\" EXIT; curl -fsSL --proto \"=https\" --proto-redir \"=https\" -o \"$tmp\" {url} && [ -s \"$tmp\" ] && sh \"$tmp\"'"
    )
}

struct TempInstallerDir(PathBuf);

impl TempInstallerDir {
    fn script_path(&self) -> PathBuf {
        self.0.join("install.sh")
    }
}

impl Drop for TempInstallerDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn create_private_temp_installer_dir() -> Result<TempInstallerDir> {
    let raw_base = env::temp_dir();
    let base = if raw_base.is_absolute() {
        raw_base
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(raw_base)
    } else {
        PathBuf::from(".").join(raw_base)
    };
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0..128u32 {
        let seq = TEMP_INSTALLER_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = base.join(format!("pyrn-self-update.{pid}.{nanos}.{seq}.{attempt}"));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut b = fs::DirBuilder::new();
            b.mode(0o700);
            b
        };
        #[cfg(not(unix))]
        let builder = fs::DirBuilder::new();
        match builder.create(&candidate) {
            Ok(()) => return Ok(TempInstallerDir(candidate)),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "create private temporary directory under {}",
                        base.display()
                    )
                });
            }
        }
    }
    bail!(
        "could not create unique private temporary directory under {}",
        base.display()
    )
}

fn create_private_temp_installer_file(path: &Path) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .with_context(|| format!("create private installer file at {}", path.display()))?;
    Ok(())
}

fn validate_unix_installer_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        bail!("downloaded standalone installer is empty");
    }
    if bytes.len() > MAX_INSTALLER_SCRIPT_BYTES {
        bail!(
            "downloaded standalone installer exceeds maximum allowed size ({MAX_INSTALLER_SCRIPT_BYTES} bytes)"
        );
    }
    if bytes.contains(&0) {
        bail!("downloaded standalone installer contains NUL bytes (corrupted or binary content)");
    }
    let text =
        std::str::from_utf8(bytes).context("downloaded standalone installer is not valid UTF-8")?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        bail!("downloaded standalone installer contains only whitespace");
    }
    let prefix: String = trimmed
        .chars()
        .take(16)
        .collect::<String>()
        .to_ascii_lowercase();
    if prefix.starts_with("<!doctype")
        || prefix.starts_with("<html")
        || prefix.starts_with("<?xml")
        || prefix.starts_with("<head")
    {
        bail!(
            "downloaded standalone installer looks like an HTML/XML error page, not a shell script"
        );
    }
    let has_executable_line = text.lines().any(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#')
    });
    if !has_executable_line {
        bail!("downloaded standalone installer contains no executable shell commands");
    }
    // If this is the pyrn release installer (`docs/install.sh`), ensure the final entrypoint
    // invocation is present so a cleanly truncated prefix cannot no-op and exit 0.
    let looks_like_pyrn_installer = text.contains("install_pyrn()")
        || text.contains("# Install the standalone pyrn release executable");
    if looks_like_pyrn_installer
        && !text.lines().any(|line| {
            let t = line.trim();
            t == "install_pyrn" || t == "install_pyrn \"$@\"" || t.starts_with("install_pyrn ")
        })
    {
        bail!(
            "downloaded standalone installer appears incomplete or truncated (missing install_pyrn invocation)"
        );
    }
    Ok(())
}

fn run_unix_standalone_installer(
    url: &str,
    env_pairs: &[(String, OsString)],
    update_hint: &str,
) -> Result<()> {
    let temp_dir = create_private_temp_installer_dir()?;
    let script_path = temp_dir.script_path();
    create_private_temp_installer_file(&script_path)?;

    let mut dl_cmd = Command::new("curl");
    dl_cmd
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--max-redirs",
            "5",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "15",
            "--max-time",
            "120",
            "--output",
        ])
        .arg(&script_path)
        .arg(url);
    for key in LAUNCHER_ENV_KEYS {
        dl_cmd.env_remove(key);
    }

    let dl_status = match dl_cmd.status() {
        Ok(status) => status,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "cannot download standalone installer from {url} because `curl` was not found on PATH; install `curl` or update this standalone installation manually: {update_hint}"
            );
        }
        Err(err) => {
            return Err(err).with_context(|| format!("invoke curl to download {url}"));
        }
    };
    if !dl_status.success() {
        bail!(
            "failed to download standalone installer from {url} (`curl` exited with status {dl_status})"
        );
    }

    let meta = fs::symlink_metadata(&script_path).with_context(|| {
        format!(
            "inspect downloaded standalone installer at {}",
            script_path.display()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        bail!("downloaded standalone installer path is not a regular file");
    }
    if meta.len() == 0 {
        bail!("downloaded standalone installer from {url} is empty");
    }
    if meta.len() > MAX_INSTALLER_SCRIPT_BYTES as u64 {
        bail!(
            "downloaded standalone installer from {url} exceeds maximum allowed size ({MAX_INSTALLER_SCRIPT_BYTES} bytes)"
        );
    }
    let bytes = fs::read(&script_path).with_context(|| {
        format!(
            "read downloaded standalone installer at {}",
            script_path.display()
        )
    })?;
    validate_unix_installer_bytes(&bytes)?;

    let mut syntax_cmd = Command::new("sh");
    syntax_cmd.arg("-n").arg(&script_path);
    for key in LAUNCHER_ENV_KEYS {
        syntax_cmd.env_remove(key);
    }
    let syntax_out = match syntax_cmd.output() {
        Ok(out) => out,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "cannot verify standalone installer because `sh` was not found on PATH; update this standalone installation manually: {update_hint}"
            );
        }
        Err(err) => return Err(err).context("invoke sh -n to verify downloaded installer"),
    };
    if !syntax_out.status.success() {
        let detail = String::from_utf8_lossy(&syntax_out.stderr)
            .trim()
            .to_owned();
        if detail.is_empty() {
            bail!(
                "downloaded standalone installer from {url} is incomplete or invalid POSIX shell (`sh -n` exited with status {})",
                syntax_out.status
            );
        }
        bail!(
            "downloaded standalone installer from {url} is incomplete or invalid POSIX shell (`sh -n` exited with status {}): {detail}",
            syntax_out.status
        );
    }

    let mut exec_cmd = Command::new("sh");
    exec_cmd.arg(&script_path);
    for key in LAUNCHER_ENV_KEYS {
        exec_cmd.env_remove(key);
    }
    for (key, val) in env_pairs {
        exec_cmd.env(key, val);
    }
    let exec_status = match exec_cmd.status() {
        Ok(status) => status,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            bail!(
                "cannot run standalone installer because `sh` was not found on PATH; update this standalone installation manually: {update_hint}"
            );
        }
        Err(err) => return Err(err).context("invoke sh to execute downloaded installer"),
    };
    if !exec_status.success() {
        bail!("standalone installer from {url} exited with status {exec_status}");
    }

    Ok(())
}

fn build_standalone_update_plan(
    exe: &Path,
    clean_version: Option<String>,
    is_windows: bool,
) -> Result<UpdatePlan> {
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
    let env_prefix = format_env_prefix(&env_pairs, is_windows);
    if is_windows {
        let ps_cmd = format!("irm {INSTALL_PS1_URL} | iex");
        Ok(UpdatePlan {
            action: UpdateAction::Command {
                program: "powershell".to_owned(),
                args: vec![
                    "-NoProfile".to_owned(),
                    "-ExecutionPolicy".to_owned(),
                    "Bypass".to_owned(),
                    "-Command".to_owned(),
                    ps_cmd.clone(),
                ],
            },
            env: env_pairs,
            display: format!("{env_prefix}{ps_cmd}"),
        })
    } else {
        let sh_hint = unix_standalone_update_hint(INSTALL_SH_URL);
        Ok(UpdatePlan {
            action: UpdateAction::UnixStandaloneInstaller {
                url: INSTALL_SH_URL.to_owned(),
            },
            env: env_pairs,
            display: format!("{env_prefix}{sh_hint}"),
        })
    }
}

/// Build the concrete update execution plan from a detailed installation inspection.
pub fn build_update_plan_for_install(
    detected: &DetectedInstall,
    version: Option<&str>,
    is_windows: bool,
) -> Result<UpdatePlan> {
    let clean_version = match version {
        Some(v) => Some(normalize_version(v)?),
        None => None,
    };

    match &detected.kind {
        InstallOwnerKind::CargoBuild => {
            bail!(
                "cannot self-update a local Cargo target build ({}); rebuild from your checkout or install a standalone release",
                clean_display_path(&detected.exe, is_windows)
            );
        }
        InstallOwnerKind::Cargo => {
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
                action: UpdateAction::Command {
                    program: "cargo".to_owned(),
                    args,
                },
                env: Vec::new(),
                display,
            })
        }
        InstallOwnerKind::UvTool(tool_info) => {
            let args = match clean_version {
                Some(ver) => vec![
                    "tool".to_owned(),
                    "install".to_owned(),
                    "--force".to_owned(),
                    format!("pyrn=={ver}"),
                ],
                None => vec!["tool".to_owned(), "upgrade".to_owned(), "pyrn".to_owned()],
            };
            let mut env_pairs = Vec::new();
            if let Some(info) = tool_info {
                env_pairs.push((
                    "UV_TOOL_DIR".to_owned(),
                    clean_path_for_platform(&info.tool_dir, is_windows).into_os_string(),
                ));
                if let Some(bin_dir) = &info.tool_bin_dir {
                    env_pairs.push((
                        "UV_TOOL_BIN_DIR".to_owned(),
                        clean_path_for_platform(bin_dir, is_windows).into_os_string(),
                    ));
                }
            }
            let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let display = format_uv_tool_command(tool_info.as_ref(), &arg_refs, is_windows);
            Ok(UpdatePlan {
                action: UpdateAction::Command {
                    program: "uv".to_owned(),
                    args,
                },
                env: env_pairs,
                display,
            })
        }
        InstallOwnerKind::Pip { python } => {
            let python_str = python.to_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "owning Python interpreter path is not valid UTF-8: {}",
                    python.display()
                )
            })?;
            let python_clean = if is_windows {
                strip_windows_verbatim_prefix(python_str)
            } else {
                python_str.to_owned()
            };
            let args = match clean_version {
                Some(ver) => vec![
                    "-m".to_owned(),
                    "pip".to_owned(),
                    "install".to_owned(),
                    format!("pyrn=={ver}"),
                ],
                None => vec![
                    "-m".to_owned(),
                    "pip".to_owned(),
                    "install".to_owned(),
                    "--upgrade".to_owned(),
                    "pyrn".to_owned(),
                ],
            };
            let display = format!(
                "{} {}",
                format_shell_command_path(&python_clean, is_windows),
                args.join(" ")
            );
            Ok(UpdatePlan {
                action: UpdateAction::Command {
                    program: python_clean,
                    args,
                },
                env: Vec::new(),
                display,
            })
        }
        InstallOwnerKind::UvVenv { python } => {
            let python_str = python.to_str().ok_or_else(|| {
                anyhow::anyhow!(
                    "owning Python interpreter path is not valid UTF-8: {}",
                    python.display()
                )
            })?;
            let python_clean = if is_windows {
                strip_windows_verbatim_prefix(python_str)
            } else {
                python_str.to_owned()
            };
            let mut args = vec![
                "pip".to_owned(),
                "install".to_owned(),
                "--python".to_owned(),
                python_clean.clone(),
            ];
            let spec_display = match clean_version {
                Some(ver) => {
                    let spec = format!("pyrn=={ver}");
                    args.push(spec.clone());
                    spec
                }
                None => {
                    args.push("--upgrade".to_owned());
                    args.push("pyrn".to_owned());
                    "--upgrade pyrn".to_owned()
                }
            };
            let display = format!(
                "uv pip install --python {} {spec_display}",
                shell_arg(&python_clean, is_windows)
            );
            Ok(UpdatePlan {
                action: UpdateAction::Command {
                    program: "uv".to_owned(),
                    args,
                },
                env: Vec::new(),
                display,
            })
        }
        InstallOwnerKind::UvProject {
            project_root,
            target,
        } => {
            let cmd = uv_project_update_command(
                project_root,
                target,
                clean_version.as_deref(),
                is_windows,
            );
            bail!(
                "cannot automatically self-update lockfile-managed uv project environment in {}; update it in the project with `{cmd}`",
                clean_display_path(project_root, is_windows)
            );
        }
        InstallOwnerKind::Uvx => {
            let cmd = match clean_version {
                Some(ver) => format!("uvx pyrn=={ver}"),
                None => "uvx --refresh pyrn@latest".to_owned(),
            };
            bail!(
                "cannot self-update an ephemeral uvx environment in place; re-run with `{cmd}` or install persistently with `uv tool install pyrn`"
            );
        }
        InstallOwnerKind::PythonEnv { reason } => {
            bail!(
                "cannot automatically self-update pyrn at {} because {reason}; {}",
                clean_display_path(&detected.exe, is_windows),
                detected.update_hint
            );
        }
        InstallOwnerKind::Standalone => {
            build_standalone_update_plan(&detected.exe, clean_version, is_windows)
        }
    }
}

/// Build the concrete update execution plan for the given installation owner and platform.
#[cfg(test)]
pub fn build_update_plan(
    exe: &Path,
    owner: &str,
    version: Option<&str>,
    is_windows: bool,
) -> Result<UpdatePlan> {
    let detected = match owner {
        "cargo-build" => DetectedInstall {
            exe: exe.to_path_buf(),
            kind: InstallOwnerKind::CargoBuild,
            update_hint: "rebuild from local checkout with `cargo build --release -p pyrn-cli`"
                .to_owned(),
        },
        "cargo" => DetectedInstall {
            exe: exe.to_path_buf(),
            kind: InstallOwnerKind::Cargo,
            update_hint: "cargo install --locked --force pyrn-cli".to_owned(),
        },
        "uv-tool" => {
            let probed = detect_install_for_platform(exe, None, is_windows);
            if matches!(probed.kind, InstallOwnerKind::UvTool(_)) {
                probed
            } else {
                DetectedInstall {
                    exe: exe.to_path_buf(),
                    kind: InstallOwnerKind::UvTool(None),
                    update_hint: uv_tool_update_hint(None, is_windows),
                }
            }
        }
        "uvx" => DetectedInstall {
            exe: exe.to_path_buf(),
            kind: InstallOwnerKind::Uvx,
            update_hint: "uvx --refresh pyrn@latest".to_owned(),
        },
        "pip" | "uv-venv" | "uv-project" | "python-env" => {
            detect_install_for_platform(exe, None, is_windows)
        }
        _ => DetectedInstall {
            exe: exe.to_path_buf(),
            kind: InstallOwnerKind::Standalone,
            update_hint: if is_windows {
                format!("irm {INSTALL_PS1_URL} | iex")
            } else {
                unix_standalone_update_hint(INSTALL_SH_URL)
            },
        },
    };
    build_update_plan_for_install(&detected, version, is_windows)
}

/// Collect current installation diagnostics.
pub fn inspect_self_status() -> Result<SelfStatus> {
    let exe = env::current_exe().context("resolve current pyrn executable path")?;
    let launcher = read_verified_launcher_metadata(&exe);
    let ctx = RuntimeContext::from_env();
    let detected = detect_install_with_context(&exe, launcher.as_ref(), &ctx, cfg!(windows));
    let owner = detected.owner();
    if owner == "standalone"
        && let Some(parent) = exe.parent()
    {
        let _ = prune_stale_install_backups(parent);
    }
    let clean_exe = clean_path_for_platform(&exe, cfg!(windows));
    Ok(SelfStatus {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        executable: clean_exe.display().to_string(),
        target: current_target_triple().to_owned(),
        install_owner: owner.to_owned(),
        update_hint: detected.update_hint,
    })
}

/// Perform (or preview with `dry_run`) a self-update through the owning installation channel.
pub fn run_self_update(dry_run: bool, version: Option<&str>) -> Result<String> {
    let exe_path = env::current_exe().context("resolve current pyrn executable path")?;
    let launcher = read_verified_launcher_metadata(&exe_path);
    let ctx = RuntimeContext::from_env();
    let detected = detect_install_with_context(&exe_path, launcher.as_ref(), &ctx, cfg!(windows));
    let owner = detected.owner();
    if owner == "standalone"
        && let Some(parent) = exe_path.parent()
    {
        let _ = prune_stale_install_backups(parent);
    }
    let plan = build_update_plan_for_install(&detected, version, cfg!(windows))?;

    if dry_run {
        return Ok(format!("[dry-run] would run: {}", plan.display));
    }

    match &plan.action {
        UpdateAction::Command { program, args } => {
            let mut cmd = Command::new(program);
            cmd.args(args);
            for key in LAUNCHER_ENV_KEYS {
                cmd.env_remove(key);
            }
            if program == "powershell" {
                // Avoid inheriting PowerShell 7 (`pwsh`) module paths into Windows PowerShell 5.1,
                // which breaks `Microsoft.PowerShell.Utility` cmdlets such as `irm`.
                cmd.env_remove("PSModulePath");
            }
            for (key, val) in &plan.env {
                cmd.env(key, val);
            }
            let st = match cmd.status() {
                Ok(status) => status,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    bail!(
                        "cannot run `{}` because `{}` was not found on PATH; install `{}` or update this {} installation manually: {}",
                        plan.display,
                        program,
                        program,
                        owner,
                        detected.update_hint
                    );
                }
                Err(err) => return Err(err).with_context(|| format!("invoke {program}")),
            };
            if !st.success() {
                bail!("`{}` exited with status {st}", plan.display);
            }
        }
        UpdateAction::UnixStandaloneInstaller { url } => {
            run_unix_standalone_installer(url, &plan.env, &detected.update_hint)?;
        }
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
        assert_eq!(
            plan.action,
            UpdateAction::Command {
                program: "powershell".to_owned(),
                args: vec![
                    "-NoProfile".to_owned(),
                    "-ExecutionPolicy".to_owned(),
                    "Bypass".to_owned(),
                    "-Command".to_owned(),
                    "irm https://dariuszpanas.github.io/pyrn/install.ps1 | iex".to_owned(),
                ],
            }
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
        assert_eq!(
            plan.action,
            UpdateAction::UnixStandaloneInstaller {
                url: INSTALL_SH_URL.to_owned(),
            }
        );
        assert!(
            !plan.display.contains("| sh"),
            "Unix standalone update plan must not pipe curl directly into sh: {}",
            plan.display
        );
        assert!(
            !plan.display.contains("pipefail"),
            "Unix standalone update plan must not rely on nonportable pipefail: {}",
            plan.display
        );
        assert!(
            plan.display
                .starts_with("PYRN_INSTALL_DIR=/opt/custom/bin PYRN_VERSION=0.2.3 "),
            "unexpected display prefix: {}",
            plan.display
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
        let detected = detect_install_for_platform(exe, None, false);
        assert_eq!(detected.owner(), "standalone");
        assert!(
            !detected.update_hint.contains("| sh") && !detected.update_hint.contains("pipefail"),
            "Unix standalone update hint must download before executing without pipefail: {}",
            detected.update_hint
        );
    }

    #[cfg(unix)]
    #[test]
    fn standalone_unix_update_plan_preserves_non_utf8_install_dir_bytes() {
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
        assert_eq!(
            cargo_plan.action,
            UpdateAction::Command {
                program: "cargo".to_owned(),
                args: vec![
                    "install".to_owned(),
                    "--locked".to_owned(),
                    "--force".to_owned(),
                    "pyrn-cli".to_owned(),
                    "--version".to_owned(),
                    "0.2.3".to_owned(),
                ],
            }
        );

        let uv_plan = build_update_plan(
            Path::new("/home/u/.local/share/uv/tools/pyrn/bin/pyrn"),
            "uv-tool",
            Some("v0.2.3"),
            false,
        )
        .expect("uv plan");
        assert_eq!(
            uv_plan.action,
            UpdateAction::Command {
                program: "uv".to_owned(),
                args: vec![
                    "tool".to_owned(),
                    "install".to_owned(),
                    "--force".to_owned(),
                    "pyrn==0.2.3".to_owned(),
                ],
            }
        );
    }

    #[test]
    fn synthetic_site_packages_layout_is_not_classified_as_uv_tool() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir
            .path()
            .join("pip-env")
            .join("Lib")
            .join("site-packages")
            .join("pyrn")
            .join("_bin")
            .join("pyrn.exe");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"synthetic").unwrap();

        let detected = detect_install_for_platform(&exe, None, true);
        assert_eq!(detected.owner(), "python-env");
        assert!(
            !detected.update_hint.contains("uv tool upgrade"),
            "synthetic site-packages layout must never suggest uv tool upgrade: {}",
            detected.update_hint
        );
        let err = build_update_plan_for_install(&detected, None, true)
            .expect_err("ambiguous wheel layout must decline automatic self-update");
        assert!(
            err.to_string().contains("cannot automatically self-update"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn wheel_owner_distinguishes_pip_uv_venv_uv_project_uv_tool_and_uvx() {
        let dir = tempfile::tempdir().expect("tempdir");

        // 1. Real-shaped pip venv (Windows layout)
        let pip_env = dir.path().join("pip-venv");
        let pip_sp = pip_env.join("Lib").join("site-packages");
        let pip_exe = pip_sp.join("pyrn").join("_bin").join("pyrn.exe");
        let pip_py = pip_env.join("Scripts").join("python.exe");
        fs::create_dir_all(pip_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(pip_py.parent().unwrap()).unwrap();
        fs::create_dir_all(pip_sp.join("pyrn-0.4.0.dist-info")).unwrap();
        fs::write(&pip_exe, b"bin").unwrap();
        fs::write(&pip_py, b"py").unwrap();
        fs::write(pip_env.join("pyvenv.cfg"), "home = C:\\Python312\n").unwrap();
        fs::write(
            pip_sp.join("pyrn-0.4.0.dist-info").join("INSTALLER"),
            "pip\n",
        )
        .unwrap();

        let pip_det = detect_install_for_platform(&pip_exe, None, true);
        assert_eq!(pip_det.owner(), "pip");
        let pip_plan = build_update_plan_for_install(&pip_det, Some("v0.5.0"), true).unwrap();
        assert_eq!(
            pip_plan.action,
            UpdateAction::Command {
                program: clean_display_path(&pip_py, true),
                args: vec![
                    "-m".to_owned(),
                    "pip".to_owned(),
                    "install".to_owned(),
                    "pyrn==0.5.0".to_owned(),
                ],
            }
        );

        // 2. Imperative uv venv (POSIX layout, no uv.lock)
        let uv_env = dir.path().join("uv-venv");
        let uv_sp = uv_env.join("lib").join("python3.12").join("site-packages");
        let uv_exe = uv_sp.join("pyrn").join("_bin").join("pyrn");
        let uv_py = uv_env.join("bin").join("python3");
        fs::create_dir_all(uv_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(uv_py.parent().unwrap()).unwrap();
        fs::create_dir_all(uv_sp.join("pyrn-0.4.0.dist-info")).unwrap();
        fs::write(&uv_exe, b"bin").unwrap();
        fs::write(&uv_py, b"py").unwrap();
        fs::write(uv_env.join("pyvenv.cfg"), "uv = 0.9.0\n").unwrap();
        fs::write(uv_sp.join("pyrn-0.4.0.dist-info").join("INSTALLER"), "uv\n").unwrap();

        let uv_det = detect_install_for_platform(&uv_exe, None, false);
        assert_eq!(uv_det.owner(), "uv-venv");
        let uv_plan = build_update_plan_for_install(&uv_det, None, false).unwrap();
        assert_eq!(
            uv_plan.action,
            UpdateAction::Command {
                program: "uv".to_owned(),
                args: vec![
                    "pip".to_owned(),
                    "install".to_owned(),
                    "--python".to_owned(),
                    uv_py.to_str().unwrap().to_owned(),
                    "--upgrade".to_owned(),
                    "pyrn".to_owned(),
                ],
            }
        );

        // 3. Locked uv project (.venv next to uv.lock)
        let proj = dir.path().join("my-proj");
        let proj_env = proj.join(".venv");
        let proj_sp = proj_env
            .join("lib")
            .join("python3.12")
            .join("site-packages");
        let proj_exe = proj_sp.join("pyrn").join("_bin").join("pyrn");
        fs::create_dir_all(proj_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(proj_sp.join("pyrn-0.4.0.dist-info")).unwrap();
        fs::write(&proj_exe, b"bin").unwrap();
        fs::write(proj.join("uv.lock"), "version = 1\n").unwrap();
        fs::write(proj_env.join("pyvenv.cfg"), "uv = 0.9.0\n").unwrap();
        fs::write(
            proj_sp.join("pyrn-0.4.0.dist-info").join("INSTALLER"),
            "uv\n",
        )
        .unwrap();

        let proj_det = detect_install_for_platform(&proj_exe, None, false);
        assert_eq!(proj_det.owner(), "uv-project");
        assert!(build_update_plan_for_install(&proj_det, None, false).is_err());

        // 4. Custom UV_TOOL_DIR + UV_TOOL_BIN_DIR with uv-receipt.toml
        let custom_tools = dir.path().join("custom-tools");
        let custom_bin = dir.path().join("custom-bin");
        let tool_env = custom_tools.join("pyrn");
        let tool_sp = if cfg!(windows) {
            tool_env.join("Lib").join("site-packages")
        } else {
            tool_env
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        let tool_exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
        let tool_exe = tool_sp.join("pyrn").join("_bin").join(tool_exe_name);
        fs::create_dir_all(tool_exe.parent().unwrap()).unwrap();
        fs::create_dir_all(&custom_bin).unwrap();
        fs::write(&tool_exe, b"bin").unwrap();
        fs::write(tool_env.join("pyvenv.cfg"), "uv = 0.9.0\n").unwrap();
        let receipt_bin = custom_bin
            .join(tool_exe_name)
            .to_string_lossy()
            .replace('\\', "/");
        fs::write(
            tool_env.join("uv-receipt.toml"),
            format!(
                "[tool]\nrequirements = [{{ name = \"pyrn\" }}]\nentrypoints = [\n    {{ name = \"pyrn\", install-path = \"{receipt_bin}\", from = \"pyrn\" }},\n]\n"
            ),
        )
        .unwrap();

        let tool_det = detect_install_for_platform(&tool_exe, None, cfg!(windows));
        assert_eq!(tool_det.owner(), "uv-tool");
        let tool_plan = build_update_plan_for_install(&tool_det, None, cfg!(windows)).unwrap();
        assert_eq!(
            tool_plan.action,
            UpdateAction::Command {
                program: "uv".to_owned(),
                args: vec!["tool".to_owned(), "upgrade".to_owned(), "pyrn".to_owned()],
            }
        );
        assert_eq!(
            tool_plan.env,
            vec![
                (
                    "UV_TOOL_DIR".to_owned(),
                    clean_path_for_platform(&custom_tools, cfg!(windows)).into_os_string()
                ),
                (
                    "UV_TOOL_BIN_DIR".to_owned(),
                    clean_path_for_platform(&custom_bin, cfg!(windows)).into_os_string()
                ),
            ]
        );

        // 5. Dependency inside another uv tool (`other-tool --with pyrn`) is NOT `uv-tool`
        let other_env = dir.path().join("other-tools").join("other-tool");
        let other_sp = other_env
            .join("lib")
            .join("python3.12")
            .join("site-packages");
        let other_exe = other_sp.join("pyrn").join("_bin").join("pyrn");
        fs::create_dir_all(other_exe.parent().unwrap()).unwrap();
        fs::write(&other_exe, b"bin").unwrap();
        fs::write(
            other_env.join("uv-receipt.toml"),
            "[tool]\nrequirements = [{ name = \"other-tool\" }, { name = \"pyrn\" }]\nentrypoints = [{ name = \"other-tool\", install-path = \"/bin/other-tool\", from = \"other-tool\" }]\n",
        )
        .unwrap();

        let other_det = detect_install_for_platform(&other_exe, None, false);
        assert_eq!(other_det.owner(), "python-env");
        assert!(other_det.update_hint.contains("uv tool upgrade other-tool"));
        assert!(build_update_plan_for_install(&other_det, None, false).is_err());

        // 6. Ephemeral uvx cache env
        let uvx_cache = dir.path().join("my-cache");
        let uvx_env = uvx_cache.join("archive-v0").join("abc123");
        let uvx_sp = uvx_env.join("lib").join("python3.12").join("site-packages");
        let uvx_exe = uvx_sp.join("pyrn").join("_bin").join("pyrn");
        fs::create_dir_all(uvx_exe.parent().unwrap()).unwrap();
        fs::write(&uvx_exe, b"bin").unwrap();
        fs::write(
            uvx_cache.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        fs::write(uvx_env.join("pyvenv.cfg"), "uv = 0.9.0\n").unwrap();

        let uvx_det = detect_install_for_platform(&uvx_exe, None, false);
        assert_eq!(uvx_det.owner(), "uvx");
        assert!(uvx_det.update_hint.contains("uvx --refresh"));
        assert!(build_update_plan_for_install(&uvx_det, None, false).is_err());
    }

    #[test]
    fn mismatched_launcher_metadata_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let exe = dir.path().join("standalone").join("pyrn");
        let other = dir.path().join("other").join("pyrn");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        fs::write(&exe, b"a").unwrap();
        fs::write(&other, b"b").unwrap();

        let stale = LauncherMetadata {
            binary: Some(other),
            python: Some(PathBuf::from("/fake/venv/bin/python")),
            prefix: Some(PathBuf::from("/fake/venv")),
            installer: Some("pip".to_owned()),
        };
        let detected = detect_install_for_platform(&exe, Some(&stale), false);
        assert_eq!(detected.owner(), "standalone");
    }

    #[test]
    fn external_lockfile_managed_uv_environments_are_classified_as_uv_project() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = clean_path_for_platform(
            &fs::canonicalize(dir.path()).unwrap_or_else(|_| dir.path().to_path_buf()),
            cfg!(windows),
        );

        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(
            proj.join("uv.lock"),
            "version = 1\n\n[[package]]\nname = \"pyrn\"\nversion = \"0.4.0\"\n",
        )
        .unwrap();

        let unrelated_proj = root.join("unrelated");
        fs::create_dir_all(&unrelated_proj).unwrap();
        fs::write(
            unrelated_proj.join("uv.lock"),
            "version = 1\n\n[[package]]\nname = \"pytest\"\nversion = \"9.0.0\"\n",
        )
        .unwrap();

        let ext_venv = root.join("external-venv");
        let sp = if cfg!(windows) {
            ext_venv.join("Lib").join("site-packages")
        } else {
            ext_venv
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        let exe_name = if cfg!(windows) { "pyrn.exe" } else { "pyrn" };
        let py_path = if cfg!(windows) {
            ext_venv.join("Scripts").join("python.exe")
        } else {
            ext_venv.join("bin").join("python3")
        };
        let exe = sp.join("pyrn").join("_bin").join(exe_name);
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::create_dir_all(py_path.parent().unwrap()).unwrap();
        fs::create_dir_all(sp.join("pyrn-0.4.0.dist-info")).unwrap();
        fs::write(&exe, b"bin").unwrap();
        fs::write(&py_path, b"py").unwrap();
        fs::write(ext_venv.join("pyvenv.cfg"), "uv = 0.13.0\n").unwrap();
        fs::write(sp.join("pyrn-0.4.0.dist-info").join("INSTALLER"), "uv\n").unwrap();

        // 1. Active VIRTUAL_ENV inside project with pyrn in uv.lock -> uv-project (--active)
        let active_ctx = RuntimeContext {
            cwd: Some(proj.clone()),
            virtual_env: Some(ext_venv.clone()),
            uv_project_environment: None,
        };
        let det_active = detect_install_with_context(&exe, None, &active_ctx, cfg!(windows));
        assert_eq!(det_active.owner(), "uv-project");
        assert!(
            det_active.update_hint.contains("--project")
                && det_active.update_hint.contains("--active"),
            "active hint must include --project and --active: {}",
            det_active.update_hint
        );
        assert!(build_update_plan_for_install(&det_active, None, cfg!(windows)).is_err());

        // 2. Explicit UV_PROJECT_ENVIRONMENT inside project (absolute and relative from subdir) -> uv-project
        let proj_env_ctx = RuntimeContext {
            cwd: Some(proj.clone()),
            virtual_env: None,
            uv_project_environment: Some(ext_venv.clone()),
        };
        let det_proj_env = detect_install_with_context(&exe, None, &proj_env_ctx, cfg!(windows));
        assert_eq!(det_proj_env.owner(), "uv-project");
        assert!(build_update_plan_for_install(&det_proj_env, None, cfg!(windows)).is_err());

        let subdir = proj.join("subdir");
        fs::create_dir_all(&subdir).unwrap();
        let rel_proj_env_ctx = RuntimeContext {
            cwd: Some(subdir),
            virtual_env: None,
            uv_project_environment: Some(PathBuf::from("../external-venv")),
        };
        let det_rel_proj_env =
            detect_install_with_context(&exe, None, &rel_proj_env_ctx, cfg!(windows));
        assert_eq!(det_rel_proj_env.owner(), "uv-project");
        assert!(build_update_plan_for_install(&det_rel_proj_env, None, cfg!(windows)).is_err());

        // 3. Unrelated uv.lock (does not lock pyrn) with VIRTUAL_ENV stays uv-venv
        let unrelated_ctx = RuntimeContext {
            cwd: Some(unrelated_proj),
            virtual_env: Some(ext_venv.clone()),
            uv_project_environment: None,
        };
        let det_unrelated = detect_install_with_context(&exe, None, &unrelated_ctx, cfg!(windows));
        assert_eq!(det_unrelated.owner(), "uv-venv");

        // 4. Local project direct_url.json in site-packages detects uv-project even without VIRTUAL_ENV/cwd
        let proj_dist = sp.join("demo_proj-0.1.0.dist-info");
        fs::create_dir_all(&proj_dist).unwrap();
        let proj_url = if cfg!(windows) {
            format!("file:///{}", proj.to_string_lossy().replace('\\', "/"))
        } else {
            format!("file://{}", proj.to_string_lossy())
        };
        fs::write(
            proj_dist.join("direct_url.json"),
            format!("{{\"dir_info\": {{\"editable\": true}}, \"url\": \"{proj_url}\"}}"),
        )
        .unwrap();
        let det_direct =
            detect_install_with_context(&exe, None, &RuntimeContext::default(), cfg!(windows));
        assert_eq!(det_direct.owner(), "uv-project");
        let ext_disp = clean_display_path(&ext_venv, cfg!(windows));
        let expected_assign = if cfg!(windows) {
            format!("$env:UV_PROJECT_ENVIRONMENT={}", ps_single_quote(&ext_disp))
        } else {
            format!("UV_PROJECT_ENVIRONMENT={}", posix_arg(&ext_disp))
        };
        assert!(
            det_direct.update_hint.contains(&expected_assign)
                && !det_direct.update_hint.contains("--active"),
            "unactivated direct_url.json external venv must target UV_PROJECT_ENVIRONMENT instead of --active: {}",
            det_direct.update_hint
        );
        let direct_err = build_update_plan_for_install(&det_direct, None, cfg!(windows))
            .expect_err("external direct_url uv-project must decline automatic update");
        assert!(
            direct_err.to_string().contains(&expected_assign)
                && !direct_err.to_string().contains("--active"),
            "refusal message must target UV_PROJECT_ENVIRONMENT: {direct_err}"
        );

        // Verify both Windows PowerShell and POSIX sh hint rendering explicitly (including --project).
        let win_ext_cmd = uv_project_update_command(
            Path::new(r"C:\work\my proj"),
            &UvProjectTarget::External(PathBuf::from(r"C:\envs\my venv")),
            None,
            true,
        );
        assert_eq!(
            win_ext_cmd,
            r"$env:UV_PROJECT_ENVIRONMENT='C:\envs\my venv'; uv lock --project 'C:\work\my proj' --upgrade-package pyrn; if ($?) { uv sync --project 'C:\work\my proj' }"
        );
        let win_ext_ver = uv_project_update_command(
            Path::new(r"C:\work\proj"),
            &UvProjectTarget::External(PathBuf::from(r"C:\envs\o'neil")),
            Some("0.5.0"),
            true,
        );
        assert_eq!(
            win_ext_ver,
            r"$env:UV_PROJECT_ENVIRONMENT='C:\envs\o''neil'; uv add --project C:\work\proj pyrn==0.5.0"
        );
        let unix_ext_cmd = uv_project_update_command(
            Path::new("/srv/my proj"),
            &UvProjectTarget::External(PathBuf::from("/opt/ext-venv")),
            None,
            false,
        );
        assert_eq!(
            unix_ext_cmd,
            "uv lock --project '/srv/my proj' --upgrade-package pyrn && UV_PROJECT_ENVIRONMENT=/opt/ext-venv uv sync --project '/srv/my proj'"
        );

        // Verify PowerShell call-operator quoting for Python paths with spaces / apostrophes.
        assert_eq!(
            format_shell_command_path(r"C:\Users\Jane Doe\venv\Scripts\python.exe", true),
            r"& 'C:\Users\Jane Doe\venv\Scripts\python.exe'"
        );
        assert_eq!(
            format_shell_command_path(r"C:\Users\O'Neil\venv\Scripts\python.exe", true),
            r"& 'C:\Users\O''Neil\venv\Scripts\python.exe'"
        );
        assert_eq!(
            format_shell_command_path(r"C:\venv\Scripts\python.exe", true),
            r"C:\venv\Scripts\python.exe"
        );
        assert_eq!(
            format_shell_command_path("/opt/my venv/bin/python3", false),
            "'/opt/my venv/bin/python3'"
        );

        // Verify POSIX and Windows shell-escaping for custom uv tool directories.
        let tricky_unix_tool = UvToolInstall {
            tool_dir: PathBuf::from("/opt/o'neil/tools"),
            tool_bin_dir: Some(PathBuf::from("/opt/$HOME/my bin")),
        };
        assert_eq!(
            uv_tool_update_hint(Some(&tricky_unix_tool), false),
            "UV_TOOL_DIR='/opt/o'\\''neil/tools' UV_TOOL_BIN_DIR='/opt/$HOME/my bin' uv tool upgrade pyrn"
        );
        let tricky_unix_detected = DetectedInstall {
            exe: PathBuf::from("/opt/o'neil/tools/pyrn/bin/pyrn"),
            kind: InstallOwnerKind::UvTool(Some(tricky_unix_tool)),
            update_hint: String::new(),
        };
        let tricky_unix_plan =
            build_update_plan_for_install(&tricky_unix_detected, Some("0.5.0"), false).unwrap();
        assert_eq!(
            tricky_unix_plan.display,
            "UV_TOOL_DIR='/opt/o'\\''neil/tools' UV_TOOL_BIN_DIR='/opt/$HOME/my bin' uv tool install --force pyrn==0.5.0"
        );

        let tricky_win_tool = UvToolInstall {
            tool_dir: PathBuf::from(r"C:\O'Neil\uv tools"),
            tool_bin_dir: Some(PathBuf::from(r"C:\O'Neil\uv bin")),
        };
        assert_eq!(
            uv_tool_update_hint(Some(&tricky_win_tool), true),
            r"$env:UV_TOOL_DIR='C:\O''Neil\uv tools'; $env:UV_TOOL_BIN_DIR='C:\O''Neil\uv bin'; uv tool upgrade pyrn"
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

    #[test]
    fn validate_unix_installer_bytes_rejects_empty_corrupt_and_truncated_scripts() {
        assert!(validate_unix_installer_bytes(b"").is_err());
        assert!(validate_unix_installer_bytes(b"   \n\t\r\n  ").is_err());
        assert!(validate_unix_installer_bytes(b"#!/bin/sh\n# only comments\n").is_err());
        assert!(validate_unix_installer_bytes(b"\x00\x01\x02").is_err());
        assert!(validate_unix_installer_bytes(&[0xff, 0xfe]).is_err());
        assert!(
            validate_unix_installer_bytes(b"<!DOCTYPE html><html><body>502</body></html>").is_err()
        );
        assert!(validate_unix_installer_bytes(b"<html><body>Not Found</body></html>").is_err());
        let oversized = vec![b'a'; MAX_INSTALLER_SCRIPT_BYTES + 1];
        assert!(validate_unix_installer_bytes(&oversized).is_err());

        // Real docs/install.sh must pass verbatim while every truncated prefix fails.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let real_install_sh = fs::read_to_string(repo_root.join("docs").join("install.sh"))
            .expect("read docs/install.sh");
        validate_unix_installer_bytes(real_install_sh.as_bytes())
            .expect("complete docs/install.sh must validate");

        let lines: Vec<&str> = real_install_sh.lines().collect();
        for cut in [1usize, 2, 3, 52, 188, 250, lines.len().saturating_sub(1)] {
            let truncated = lines[..cut].join("\n");
            assert!(
                validate_unix_installer_bytes(truncated.as_bytes()).is_err(),
                "truncated docs/install.sh prefix ({cut} lines) must be rejected"
            );
        }

        // Minimal standalone POSIX shell installer script passes byte validation.
        validate_unix_installer_bytes(b"#!/bin/sh\nset -eu\necho updated\n")
            .expect("minimal valid shell script must pass");
    }

    #[test]
    fn private_temp_installer_dir_cleans_up_on_drop() {
        let dir_path;
        {
            let guard = create_private_temp_installer_dir().expect("create private temp dir");
            let script = guard.script_path();
            create_private_temp_installer_file(&script).expect("create private installer file");
            assert!(guard.0.is_dir());
            assert!(script.is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&guard.0).unwrap().permissions().mode() & 0o777,
                    0o700
                );
                assert_eq!(
                    fs::metadata(&script).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            dir_path = guard.0.clone();
        }
        assert!(
            !dir_path.exists(),
            "TempInstallerDir must remove private temp directory on drop: {}",
            dir_path.display()
        );
    }
}
