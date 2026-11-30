//! Portable, zero-subprocess Python interpreter, `site-packages`, `[pytest11]`, and user-site
//! fingerprinting for `CasTestCache` environment isolation.
//!
//! Design invariants:
//! - **Zero subprocesses**: Pure filesystem inspection so cached runs pay no Python startup tax.
//! - **Portable across worktrees & runners**: Never hashes raw `python_exe` paths, `pyvenv.cfg`
//!   `home`/`prompt`/`base-prefix`/`command` paths, `PYTHONUSERBASE` paths, or local `<PROJECT_ROOT>`
//!   / `<VENV_ROOT>` path prefixes inside `.pth`, `.egg-link`, `_editable_*.py`, or `direct_url.json`.
//! - **Venv symlink safe**: Resolves `python_exe` without dereferencing leaf symlinks before
//!   checking PEP 405 `pyvenv.cfg` (so `<venv>/bin/python -> /usr/bin/python3.12` still detects the
//!   venv and its own `site-packages`).
//! - **Accurate user-site semantics**: Respects `PYTHONNOUSERSITE` and `include-system-site-packages`,
//!   keeps user-site enabled under `PYTHONSAFEPATH=1` (matching CPython), handles Windows/Linux/macOS
//!   and `PYTHONUSERBASE` layouts, and hashes `user_site:absent` when nonexistent so creating user-site
//!   packages later invalidates prior cache entries.
//! - **Fail closed (`None`)**: Returns `None` on non-empty `PYTHONHOME`, unresolved/broken
//!   interpreters, missing/unreadable `site-packages` directories, broken symlinks, or external
//!   editable/`PYTHONPATH` trees exceeding the bounded walk cap.

use crate::isolation::clean_canonical_path;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

const DOMAIN_INTERP_ENV_FP: &[u8] = b"pyrn.interp-env.v1";

/// Maximum files hashed when walking an external editable / `PYTHONPATH` / untracked package dir.
const MAX_EXTERNAL_WALK_FILES: usize = 16_000;

/// Maximum byte size for a single `.zip`/`.egg`/`.whl` entry on `PYTHONPATH`.
const MAX_PYTHONPATH_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;

/// Python and pytest environment variables that directly change interpreter/plugin/test semantics
/// without being stripped or forced to constants by `WorkerSandbox`.
const RUNTIME_ENV_VARS: &[&str] = &[
    "PYTHONOPTIMIZE",
    "PYTHONDEVMODE",
    "PYTHONWARNINGS",
    "PYTHONHASHSEED",
    "PYTHONSAFEPATH",
    "PYTHONNOUSERSITE",
    "PYTHON_GIL",
    "PYTHON_FROZEN_MODULES",
    "PYTHONINTMAXSTRDIGITS",
    "PYTHONLEGACYWINDOWSFSENCODING",
    "PYTHONCOERCECLOCALE",
    "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
    "PYTEST_PLUGINS",
];

/// Portable `pyvenv.cfg` keys that affect interpreter semantics without containing machine paths.
const PORTABLE_PYVENV_KEYS: &[&str] = &[
    "abiflags",
    "implementation",
    "include-system-site-packages",
    "relocatable",
    "version",
    "version_info",
];

/// Portable, zero-subprocess fingerprint of the active Python interpreter and installed packages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InterpreterEnvFingerprint {
    /// Hex-encoded BLAKE3 digest (64 hex chars).
    pub fingerprint: String,
    /// Detected Python `(major, minor)` version, if determinable without spawning Python.
    pub python_version: Option<(u32, u32)>,
    /// Whether a PEP 405 `pyvenv.cfg` was found for `python_exe`.
    pub is_venv: bool,
    /// Whether user-site packages are active for this interpreter + environment.
    pub user_site_enabled: bool,
    /// Canonical `site-packages` / `dist-packages` / user-site directories hashed (deduplicated).
    pub site_dirs: Vec<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PythonVersion {
    major: u32,
    minor: u32,
    free_threaded: bool,
}

#[derive(Clone, Debug, Default)]
struct PyvenvCfg {
    include_system_site_packages: bool,
    home: Option<PathBuf>,
    base_prefix: Option<PathBuf>,
    base_exec_prefix: Option<PathBuf>,
    base_executable: Option<PathBuf>,
    portable_fields: BTreeMap<String, String>,
    version: Option<PythonVersion>,
}

#[derive(Clone, Debug)]
struct PortableNormalizer {
    /// `(needle, needle_search_key, replacement)` sorted by descending needle length.
    /// On Windows `needle_search_key` is ASCII-lowercased so `str::find` can run against a single
    /// lowercased haystack pass; on Unix it equals `needle`.
    replacements: Vec<(String, String, &'static str)>,
}

impl PortableNormalizer {
    fn new(project_root: &Path, venv_root: Option<&Path>, site_dir: Option<&Path>) -> Self {
        let mut pairs: Vec<(String, String, &'static str)> = Vec::new();
        let mut add_root = |path: &Path, token: &'static str| {
            let cleaned = clean_canonical_path(path.to_path_buf());
            let native = cleaned
                .to_string_lossy()
                .trim_end_matches(['/', '\\'])
                .to_owned();
            if native.is_empty() {
                return;
            }
            let slash = native.replace('\\', "/");
            let file_uri = if slash.starts_with('/') {
                format!("file://{slash}")
            } else {
                format!("file:///{slash}")
            };
            let file_uri_pct = file_uri.replace(' ', "%20");
            let escaped_bs = native.replace('\\', "\\\\");
            for variant in [file_uri_pct, file_uri, escaped_bs, native, slash] {
                if !variant.is_empty()
                    && !pairs.iter().any(|(n, _, t)| n == &variant && *t == token)
                {
                    let search_key = if cfg!(windows) {
                        variant.to_ascii_lowercase()
                    } else {
                        variant.clone()
                    };
                    pairs.push((variant, search_key, token));
                }
            }
        };

        add_root(project_root, "<PROJECT_ROOT>");
        if let Some(v) = venv_root {
            add_root(v, "<VENV_ROOT>");
        }
        if let Some(s) = site_dir {
            add_root(s, "<SITE_DIR>");
        }

        // Longest needles first so `<project>/.venv` normalizes to `<VENV_ROOT>` before `<PROJECT_ROOT>`.
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        Self {
            replacements: pairs,
        }
    }

    fn normalize(&self, input: &str) -> String {
        let mut s = if input.contains('\r') {
            input.replace("\r\n", "\n")
        } else {
            input.to_owned()
        };
        if self.replacements.is_empty() {
            return s;
        }
        if cfg!(windows) {
            let initial_lower = s.to_ascii_lowercase();
            if !self
                .replacements
                .iter()
                .any(|(_, key, _)| initial_lower.contains(key.as_str()))
            {
                return s;
            }
            let mut cur_lower = initial_lower;
            for (_, key, replacement) in &self.replacements {
                if cur_lower.contains(key.as_str()) {
                    s = replace_path_prefix_indexed(&s, &cur_lower, key, replacement);
                    cur_lower = s.to_ascii_lowercase();
                }
            }
        } else {
            for (needle, _, replacement) in &self.replacements {
                if s.contains(needle.as_str()) {
                    s = replace_path_prefix_indexed(&s, &s, needle, replacement);
                }
            }
        }
        s
    }
}

/// Replace occurrences of `needle_key` in `search_hay` (which has identical byte lengths/boundaries
/// to `orig_hay`) at path boundaries using fast `str::find` scanning.
fn replace_path_prefix_indexed(
    orig_hay: &str,
    search_hay: &str,
    needle_key: &str,
    replacement: &str,
) -> String {
    let nlen = needle_key.len();
    if nlen == 0 || orig_hay.len() < nlen {
        return orig_hay.to_owned();
    }
    let mut out = String::with_capacity(orig_hay.len());
    let mut last_copy = 0usize;
    let mut scan_from = 0usize;
    while let Some(rel_idx) = search_hay[scan_from..].find(needle_key) {
        let start = scan_from + rel_idx;
        let end = start + nlen;
        if orig_hay.is_char_boundary(start)
            && orig_hay.is_char_boundary(end)
            && is_path_start_boundary(orig_hay, start)
            && is_path_end_boundary(orig_hay, end)
        {
            out.push_str(&orig_hay[last_copy..start]);
            out.push_str(replacement);
            last_copy = end;
            scan_from = end;
        } else {
            // Advance past one UTF-8 character from `start` so we don't loop forever.
            let step = orig_hay[start..].chars().next().map_or(1, char::len_utf8);
            scan_from = start + step;
        }
    }
    out.push_str(&orig_hay[last_copy..]);
    out
}

fn is_path_start_boundary(s: &str, idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let Some(prev) = s[..idx].chars().next_back() else {
        return true;
    };
    matches!(
        prev,
        ' ' | '\t' | '\n' | '\r' | '"' | '\'' | '=' | '(' | '[' | '{' | ',' | ';' | ':'
    )
}

fn is_path_end_boundary(s: &str, idx: usize) -> bool {
    if idx >= s.len() {
        return true;
    }
    let Some(next) = s[idx..].chars().next() else {
        return true;
    };
    matches!(
        next,
        '/' | '\\' | '"' | '\'' | '\n' | '\r' | ' ' | '\t' | ',' | ';' | ')' | ']' | '}' | ':'
    )
}

/// Compute a portable, zero-subprocess fingerprint for `python_exe` and its active package search
/// paths (`site-packages`, `dist-packages`, user-site, `.pth`/`.egg-link`, and `PYTHONPATH`).
///
/// Returns `None` (fail closed) whenever the environment cannot be fingerprinted soundly.
#[must_use]
pub fn compute_interpreter_env_fingerprint(
    project_root: &Path,
    python_exe: &str,
    env_map: &BTreeMap<String, String>,
) -> Option<InterpreterEnvFingerprint> {
    // PYTHONHOME completely overrides stdlib/site-packages discovery across CPython platforms.
    if env_is_non_empty(env_map, "PYTHONHOME") {
        return None;
    }

    let project_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );

    let exe_path = resolve_python_exe(python_exe, &project_canon, env_map)?;
    let canon_exe = clean_canonical_path(fs::canonicalize(&exe_path).ok()?);
    let (venv_root, pyvenv_cfg) = match locate_pyvenv_cfg(&exe_path)? {
        Some((root, cfg)) => (Some(root), Some(cfg)),
        None => (None, None),
    };

    let is_venv = venv_root.is_some();
    let include_system_site = pyvenv_cfg
        .as_ref()
        .is_some_and(|c| c.include_system_site_packages);

    // Detect Python (major, minor, free_threaded) without spawning a subprocess.
    let py_ver = detect_python_version(
        &exe_path,
        &canon_exe,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
    );

    let mut hasher = blake3::Hasher::new();
    write_lp(&mut hasher, DOMAIN_INTERP_ENV_FP);
    write_kv(&mut hasher, b"os", std::env::consts::OS.as_bytes());
    write_kv(&mut hasher, b"arch", std::env::consts::ARCH.as_bytes());
    write_kv(&mut hasher, b"is_venv", if is_venv { b"1" } else { b"0" });
    write_kv(
        &mut hasher,
        b"include_system_site",
        if include_system_site { b"1" } else { b"0" },
    );

    if let Some(v) = py_ver {
        let ver_str = format!(
            "{}.{}{}",
            v.major,
            v.minor,
            if v.free_threaded { "t" } else { "" }
        );
        write_kv(&mut hasher, b"py_ver", ver_str.as_bytes());
    } else {
        write_kv(&mut hasher, b"py_ver", b"unknown");
    }

    if let Some(ref cfg) = pyvenv_cfg {
        for (k, v) in &cfg.portable_fields {
            write_lp(&mut hasher, b"pyvenv");
            write_lp(&mut hasher, k.as_bytes());
            write_lp(&mut hasher, v.as_bytes());
        }
    }

    // Hash portable runtime env vars (values only; raw user-base paths are never hashed).
    for &var_name in RUNTIME_ENV_VARS {
        write_lp(&mut hasher, b"env");
        write_lp(&mut hasher, var_name.as_bytes());
        match env_get(env_map, var_name) {
            Some(val) => {
                write_lp(&mut hasher, b"set");
                write_lp(&mut hasher, val.as_bytes());
            }
            None => write_lp(&mut hasher, b"unset"),
        }
    }

    // Hash interpreter binary / shared-library identity portably (content-only, no paths).
    hash_interpreter_binaries(
        &mut hasher,
        &exe_path,
        &canon_exe,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
        py_ver,
    )?;

    // Discover active site-packages / dist-packages directories.
    let mut seen_site_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut ordered_site_dirs: Vec<(&'static str, PathBuf)> = Vec::new();

    if let Some(ref vroot) = venv_root {
        let venv_sites = discover_site_dirs_under_prefix(vroot, py_ver, false);
        if venv_sites.is_empty() {
            return None;
        }
        for dir in venv_sites {
            if seen_site_dirs.insert(dir.clone()) {
                ordered_site_dirs.push(("venv_site", dir));
            }
        }
    }

    if !is_venv || include_system_site {
        let base_prefixes = collect_base_prefixes(&exe_path, &canon_exe, pyvenv_cfg.as_ref());
        let mut found_system = false;
        for prefix in &base_prefixes {
            for dir in discover_site_dirs_under_prefix(prefix, py_ver, true) {
                found_system = true;
                if seen_site_dirs.insert(dir.clone()) {
                    ordered_site_dirs.push(("system_site", dir));
                }
            }
        }
        if !found_system {
            return None;
        }
    }

    if ordered_site_dirs.is_empty() {
        return None;
    }

    let mut walk_budget = MAX_EXTERNAL_WALK_FILES;
    let mut recorded_site_dirs: Vec<PathBuf> = Vec::with_capacity(ordered_site_dirs.len());
    for (tag, site_dir) in ordered_site_dirs {
        write_lp(&mut hasher, tag.as_bytes());
        hash_site_dir(
            &mut hasher,
            &site_dir,
            &project_canon,
            venv_root.as_deref(),
            &mut walk_budget,
        )?;
        recorded_site_dirs.push(site_dir);
    }

    // User-site packages: enabled when not in an isolated venv AND `PYTHONNOUSERSITE` is empty.
    // Note: `PYTHONSAFEPATH=1` does NOT disable user-site packages in CPython.
    let user_site_enabled =
        (!is_venv || include_system_site) && !env_is_non_empty(env_map, "PYTHONNOUSERSITE");
    write_kv(
        &mut hasher,
        b"user_site_enabled",
        if user_site_enabled { b"1" } else { b"0" },
    );

    if user_site_enabled {
        let v = py_ver?;
        let user_candidates = resolve_user_site_candidates(v, env_map)?;
        for cand in user_candidates {
            match fs::symlink_metadata(&cand) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    write_lp(&mut hasher, b"user_site:absent");
                }
                Err(_) => return None,
                Ok(_) => {
                    let canon_user = clean_canonical_path(fs::canonicalize(&cand).ok()?);
                    if !canon_user.is_dir() {
                        return None;
                    }
                    write_lp(&mut hasher, b"user_site:present");
                    if seen_site_dirs.insert(canon_user.clone()) {
                        hash_site_dir(
                            &mut hasher,
                            &canon_user,
                            &project_canon,
                            venv_root.as_deref(),
                            &mut walk_budget,
                        )?;
                        recorded_site_dirs.push(canon_user);
                    } else {
                        write_lp(&mut hasher, b"user_site:dedup");
                    }
                }
            }
        }
    }

    // Hash PYTHONPATH entries (normalized for project/venv dirs; bounded content walk for externals).
    if let Some(pypath) = env_get(env_map, "PYTHONPATH")
        && !pypath.is_empty()
    {
        write_lp(&mut hasher, b"pythonpath:set");
        hash_pythonpath(
            &mut hasher,
            pypath,
            &project_canon,
            venv_root.as_deref(),
            &mut walk_budget,
        )?;
    } else {
        write_lp(&mut hasher, b"pythonpath:unset");
    }

    Some(InterpreterEnvFingerprint {
        fingerprint: hasher.finalize().to_hex().to_string(),
        python_version: py_ver.map(|v| (v.major, v.minor)),
        is_venv,
        user_site_enabled,
        site_dirs: recorded_site_dirs,
    })
}

/// Resolve `python_exe` WITHOUT dereferencing the leaf executable symlink so venv symlinks
/// (`<venv>/bin/python -> /usr/bin/python3.12`) remain inside `<venv>` for `pyvenv.cfg` detection.
fn resolve_python_exe(
    python_exe: &str,
    project_root: &Path,
    env_map: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    let trimmed = python_exe.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw = Path::new(trimmed);
    let has_sep = trimmed.contains('/') || trimmed.contains('\\');

    if raw.is_absolute() || has_sep {
        let mut candidates: Vec<PathBuf> = Vec::new();
        if raw.is_absolute() {
            candidates.push(raw.to_path_buf());
        } else {
            if let Ok(cwd) = std::env::current_dir() {
                candidates.push(cwd.join(raw));
            }
            candidates.push(project_root.join(raw));
        }
        for cand in candidates {
            if let Some(found) = check_executable_candidate(&cand) {
                return preserve_leaf_canonicalize_parent(&found);
            }
        }
        return None;
    }

    // Bare command name: search PATH from `env_map`.
    let path_var = env_get(env_map, "PATH")?;
    for dir in std::env::split_paths(path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let cand = dir.join(trimmed);
        if let Some(found) = check_executable_candidate(&cand) {
            return preserve_leaf_canonicalize_parent(&found);
        }
    }
    None
}

fn check_executable_candidate(cand: &Path) -> Option<PathBuf> {
    if is_valid_executable_file(cand) {
        return Some(cand.to_path_buf());
    }
    #[cfg(windows)]
    if cand.extension().is_none() {
        for ext in ["exe", "cmd", "bat"] {
            let with_ext = cand.with_extension(ext);
            if is_valid_executable_file(&with_ext) {
                return Some(with_ext);
            }
        }
    }
    None
}

fn is_valid_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Canonicalize `path.parent()` (resolving e.g. `/var` -> `/private/var` and `..`) while
/// preserving `path.file_name()` un-dereferenced so `<venv>/bin/python` stays inside `<venv>`.
fn preserve_leaf_canonicalize_parent(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = path.parent()?;
    let canon_parent = clean_canonical_path(fs::canonicalize(parent).ok()?);
    Some(canon_parent.join(file_name))
}

/// Locate and parse PEP 405 `pyvenv.cfg` next to `exe_path` or its parent directory.
/// Returns `Ok(None)` when absent, `Ok(Some(..))` when valid, or `None` (outer `Option`) on I/O error.
fn locate_pyvenv_cfg(exe_path: &Path) -> Option<Option<(PathBuf, PyvenvCfg)>> {
    let bin_dir = exe_path.parent()?;
    let mut dirs_to_check = vec![bin_dir.to_path_buf()];
    if let Some(parent) = bin_dir.parent() {
        dirs_to_check.push(parent.to_path_buf());
    }

    for dir in dirs_to_check {
        let cfg_path = dir.join("pyvenv.cfg");
        match fs::symlink_metadata(&cfg_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(_) => return None,
            Ok(_) => {
                let text = fs::read_to_string(&cfg_path).ok()?;
                let parsed = parse_pyvenv_cfg(&text, &dir);
                let canon_root = clean_canonical_path(fs::canonicalize(&dir).ok()?);
                return Some(Some((canon_root, parsed)));
            }
        }
    }
    Some(None)
}

fn parse_pyvenv_cfg(text: &str, venv_root: &Path) -> PyvenvCfg {
    let mut cfg = PyvenvCfg::default();
    let mut version_raw: Option<String> = None;
    let mut abiflags: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val = raw_v.trim().to_owned();
        if PORTABLE_PYVENV_KEYS.contains(&key.as_str()) {
            cfg.portable_fields.insert(key.clone(), val.clone());
        }
        match key.as_str() {
            "include-system-site-packages" => {
                cfg.include_system_site_packages = val.eq_ignore_ascii_case("true");
            }
            "home" if !val.is_empty() => {
                let p = PathBuf::from(&val);
                cfg.home = Some(if p.is_absolute() {
                    p
                } else {
                    venv_root.join(p)
                });
            }
            "base-prefix" if !val.is_empty() => {
                let p = PathBuf::from(&val);
                cfg.base_prefix = Some(if p.is_absolute() {
                    p
                } else {
                    venv_root.join(p)
                });
            }
            "base-exec-prefix" if !val.is_empty() => {
                let p = PathBuf::from(&val);
                cfg.base_exec_prefix = Some(if p.is_absolute() {
                    p
                } else {
                    venv_root.join(p)
                });
            }
            "base-executable" if !val.is_empty() => {
                let p = PathBuf::from(&val);
                cfg.base_executable = Some(if p.is_absolute() {
                    p
                } else {
                    venv_root.join(p)
                });
            }
            "version" | "version_info" if !val.is_empty() => {
                if version_raw.is_none() || key == "version_info" {
                    version_raw = Some(val);
                }
            }
            "abiflags" if !val.is_empty() => {
                abiflags = Some(val);
            }
            _ => {}
        }
    }

    if let Some(ref vraw) = version_raw
        && let Some(mut v) = parse_version_numbers(vraw)
    {
        if abiflags.as_deref().is_some_and(|a| a.contains('t')) {
            v.free_threaded = true;
        }
        cfg.version = Some(v);
    }
    cfg
}

fn detect_python_version(
    exe_path: &Path,
    canon_exe: &Path,
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
) -> Option<PythonVersion> {
    let mut free_threaded = pyvenv_cfg
        .and_then(|c| c.version)
        .is_some_and(|v| v.free_threaded);

    // Check executable filenames (`python3.13t`, `python3.12`) for free-threaded flag and version.
    let exe_ver = parse_version_from_exe_name(canon_exe)
        .or_else(|| parse_version_from_exe_name(exe_path))
        .or_else(|| {
            pyvenv_cfg
                .and_then(|c| c.base_executable.as_deref())
                .and_then(parse_version_from_exe_name)
        });
    if exe_ver.is_some_and(|v| v.free_threaded) {
        free_threaded = true;
    }

    if let Some(mut v) = pyvenv_cfg.and_then(|c| c.version) {
        v.free_threaded |= free_threaded;
        // Also check venv lib/python<M>.<m>t if present.
        if let Some(vroot) = venv_root
            && has_free_threaded_lib_dir(vroot, v.major, v.minor)
        {
            v.free_threaded = true;
        }
        return Some(v);
    }

    if let Some(mut v) = exe_ver {
        v.free_threaded |= free_threaded;
        return Some(v);
    }

    // Windows DLL probe (`python312.dll`, `python313t.dll`) in base/home/exe directory.
    let mut dll_dirs: Vec<PathBuf> = Vec::new();
    if let Some(cfg) = pyvenv_cfg {
        if let Some(ref home) = cfg.home {
            dll_dirs.push(home.clone());
        }
        if let Some(ref bp) = cfg.base_prefix {
            dll_dirs.push(bp.clone());
        }
    }
    if let Some(p) = canon_exe.parent() {
        dll_dirs.push(p.to_path_buf());
    }
    if let Some(p) = exe_path.parent() {
        dll_dirs.push(p.to_path_buf());
    }
    for dir in dll_dirs {
        if let Some(v) = detect_version_from_windows_dll(&dir) {
            return Some(v);
        }
    }

    // Fallback: inspect `<prefix>/lib/python*` when there is a single unambiguous version directory.
    let mut lib_prefixes: Vec<PathBuf> = Vec::new();
    if let Some(vroot) = venv_root {
        lib_prefixes.push(vroot.to_path_buf());
    }
    lib_prefixes.extend(collect_base_prefixes(exe_path, canon_exe, pyvenv_cfg));
    for prefix in lib_prefixes {
        if let Some(v) = detect_single_version_from_lib_dir(&prefix) {
            return Some(v);
        }
    }
    None
}

fn has_free_threaded_lib_dir(prefix: &Path, major: u32, minor: u32) -> bool {
    let target = format!("python{major}.{minor}t");
    for lib_name in ["lib", "lib64"] {
        if prefix.join(lib_name).join(&target).is_dir() {
            return true;
        }
    }
    false
}

fn parse_version_numbers(s: &str) -> Option<PythonVersion> {
    let trimmed = s.trim();
    let mut parts = trimmed.split('.');
    let maj_str = parts
        .next()?
        .trim_start_matches(|c: char| !c.is_ascii_digit());
    let major: u32 = maj_str.parse().ok()?;
    let min_part = parts.next()?;
    let min_digits: String = min_part.chars().take_while(char::is_ascii_digit).collect();
    let minor: u32 = min_digits.parse().ok()?;
    let rest_after_minor = &min_part[min_digits.len()..];
    let free_threaded = rest_after_minor == "t"
        || rest_after_minor.starts_with("t.")
        || rest_after_minor.starts_with("t-");
    Some(PythonVersion {
        major,
        minor,
        free_threaded,
    })
}

fn parse_version_from_exe_name(path: &Path) -> Option<PythonVersion> {
    let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    for prefix in ["python", "pypy"] {
        if let Some(rest) = stem.strip_prefix(prefix)
            && rest.contains('.')
            && let Some(v) = parse_version_numbers(rest)
        {
            return Some(v);
        }
    }
    None
}

fn detect_version_from_windows_dll(dir: &Path) -> Option<PythonVersion> {
    let entries = fs::read_dir(dir).ok()?;
    let mut found: Vec<PythonVersion> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if let Some(rest) = name
            .strip_prefix("python")
            .and_then(|s| s.strip_suffix(".dll"))
        {
            // Skip `python3.dll` (stable ABI forwarder with only 1 digit).
            let free_threaded = rest.ends_with('t');
            let digits = rest.strip_suffix('t').unwrap_or(rest);
            if digits.len() >= 2 && digits.chars().all(|c| c.is_ascii_digit()) {
                let major: u32 = digits[..1].parse().ok()?;
                let minor: u32 = digits[1..].parse().ok()?;
                found.push(PythonVersion {
                    major,
                    minor,
                    free_threaded,
                });
            }
        }
    }
    found.sort_by_key(|v| (v.major, v.minor, v.free_threaded));
    found.dedup();
    (found.len() == 1).then(|| found[0])
}

fn detect_single_version_from_lib_dir(prefix: &Path) -> Option<PythonVersion> {
    let mut found: Vec<PythonVersion> = Vec::new();
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        let Ok(entries) = fs::read_dir(&lib_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            for pfx in ["python", "pypy"] {
                if let Some(rest) = name.strip_prefix(pfx)
                    && rest.contains('.')
                    && let Some(v) = parse_version_numbers(rest)
                    && (entry.path().join("site-packages").is_dir()
                        || entry.path().join("dist-packages").is_dir())
                {
                    found.push(v);
                }
            }
        }
    }
    found.sort_by_key(|v| (v.major, v.minor, v.free_threaded));
    found.dedup();
    (found.len() == 1).then(|| found[0])
}

fn collect_base_prefixes(
    exe_path: &Path,
    canon_exe: &Path,
    pyvenv_cfg: Option<&PyvenvCfg>,
) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let push_prefix = |out: &mut Vec<PathBuf>, seen: &mut BTreeSet<PathBuf>, p: &Path| {
        let norm = fs::canonicalize(p)
            .map(clean_canonical_path)
            .unwrap_or_else(|_| p.to_path_buf());
        if norm.is_dir() && seen.insert(norm.clone()) {
            out.push(norm);
        }
    };
    let push_from_bin_or_root =
        |out: &mut Vec<PathBuf>, seen: &mut BTreeSet<PathBuf>, dir: &Path| {
            let is_bin = dir.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.eq_ignore_ascii_case("bin") || n.eq_ignore_ascii_case("scripts")
            });
            if is_bin {
                if let Some(parent) = dir.parent() {
                    push_prefix(out, seen, parent);
                }
            } else {
                push_prefix(out, seen, dir);
            }
        };

    if let Some(cfg) = pyvenv_cfg {
        if let Some(ref bp) = cfg.base_prefix {
            push_prefix(&mut out, &mut seen, bp);
        }
        if let Some(ref bep) = cfg.base_exec_prefix {
            push_prefix(&mut out, &mut seen, bep);
        }
        if let Some(ref home) = cfg.home {
            push_from_bin_or_root(&mut out, &mut seen, home);
        }
        if let Some(ref be) = cfg.base_executable
            && let Some(parent) = be.parent()
        {
            push_from_bin_or_root(&mut out, &mut seen, parent);
        }
    }

    if let Some(parent) = canon_exe.parent() {
        push_from_bin_or_root(&mut out, &mut seen, parent);
    }
    if let Some(parent) = exe_path.parent()
        && pyvenv_cfg.is_none()
    {
        push_from_bin_or_root(&mut out, &mut seen, parent);
    }

    out
}

fn discover_site_dirs_under_prefix(
    prefix: &Path,
    py_ver: Option<PythonVersion>,
    include_debian_dist_packages: bool,
) -> Vec<PathBuf> {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    let mut try_add = |cand: PathBuf| {
        if cand.is_dir()
            && let Ok(canon) = fs::canonicalize(&cand)
        {
            let cleaned = clean_canonical_path(canon);
            if seen.insert(cleaned.clone()) {
                out.push(cleaned);
            }
        }
    };

    // Windows / PyPy prefix layout (`Lib/site-packages`, `lib/site-packages`).
    try_add(prefix.join("Lib").join("site-packages"));
    try_add(prefix.join("lib").join("site-packages"));

    // Unix / macOS layout (`lib/python<M>.<m>[t]/{site,dist}-packages`, `lib64/...`).
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        let Ok(entries) = fs::read_dir(&lib_dir) else {
            continue;
        };
        let mut names: Vec<(String, PathBuf)> = entries
            .flatten()
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect();
        names.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in names {
            let lower = name.to_ascii_lowercase();
            if lower == "python3" && include_debian_dist_packages {
                try_add(path.join("dist-packages"));
                continue;
            }
            let matched_ver = lower
                .strip_prefix("python")
                .or_else(|| lower.strip_prefix("pypy"))
                .filter(|r| r.contains('.'))
                .and_then(parse_version_numbers);
            let Some(dir_ver) = matched_ver else {
                continue;
            };
            if let Some(target) = py_ver
                && (dir_ver.major != target.major
                    || dir_ver.minor != target.minor
                    || dir_ver.free_threaded != target.free_threaded)
            {
                continue;
            }
            try_add(path.join("site-packages"));
            try_add(path.join("dist-packages"));
        }
    }

    // Debian/Ubuntu `/usr` system Python also searches `/usr/local/lib/python*`.
    if include_debian_dist_packages && prefix == Path::new("/usr") {
        let local_prefix = Path::new("/usr/local");
        for dir in discover_site_dirs_under_prefix(local_prefix, py_ver, true) {
            if seen.insert(dir.clone()) {
                out.push(dir);
            }
        }
    }

    out
}

fn resolve_user_site_candidates(
    v: PythonVersion,
    env_map: &BTreeMap<String, String>,
) -> Option<Vec<PathBuf>> {
    let t = if v.free_threaded { "t" } else { "" };
    let win_tag = format!("Python{}{}{t}", v.major, v.minor);
    let posix_tag = format!("python{}.{}{t}", v.major, v.minor);

    if let Some(custom_base) = env_get(env_map, "PYTHONUSERBASE").filter(|s| !s.is_empty()) {
        let base = PathBuf::from(custom_base);
        if cfg!(windows) {
            return Some(vec![base.join(win_tag).join("site-packages")]);
        } else if cfg!(target_os = "macos") {
            return Some(vec![
                base.join("lib").join("python").join("site-packages"),
                base.join("lib").join(posix_tag).join("site-packages"),
            ]);
        }
        return Some(vec![base.join("lib").join(posix_tag).join("site-packages")]);
    }

    if cfg!(windows) {
        if let Some(appdata) = env_get(env_map, "APPDATA").filter(|s| !s.is_empty()) {
            return Some(vec![
                PathBuf::from(appdata)
                    .join("Python")
                    .join(win_tag)
                    .join("site-packages"),
            ]);
        }
        if let Some(up) = env_get(env_map, "USERPROFILE").filter(|s| !s.is_empty()) {
            return Some(vec![
                PathBuf::from(up)
                    .join("AppData")
                    .join("Roaming")
                    .join("Python")
                    .join(win_tag)
                    .join("site-packages"),
            ]);
        }
        return None;
    }

    let home = PathBuf::from(env_get(env_map, "HOME").filter(|s| !s.is_empty())?);
    if cfg!(target_os = "macos") {
        Some(vec![
            home.join("Library")
                .join("Python")
                .join(format!("{}.{}", v.major, v.minor))
                .join("lib")
                .join("python")
                .join("site-packages"),
            home.join(".local")
                .join("lib")
                .join(posix_tag)
                .join("site-packages"),
        ])
    } else {
        Some(vec![
            home.join(".local")
                .join("lib")
                .join(posix_tag)
                .join("site-packages"),
        ])
    }
}

/// Hash the base interpreter executable(s) and shared Python DLL/so bytes portably (no paths).
fn hash_interpreter_binaries(
    hasher: &mut blake3::Hasher,
    exe_path: &Path,
    canon_exe: &Path,
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
    py_ver: Option<PythonVersion>,
) -> Option<()> {
    let mut bin_targets: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_canon: BTreeSet<PathBuf> = BTreeSet::new();

    let mut add_bin = |p: &Path| -> Option<()> {
        let canon = clean_canonical_path(fs::canonicalize(p).ok()?);
        if !canon.is_file() {
            return None;
        }
        if seen_canon.insert(canon.clone()) {
            let key = canon
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            bin_targets.push((key, canon));
        }
        Some(())
    };

    // On Windows venvs (or copy-mode venvs where `canon_exe` stays inside `venv_root`), the venv
    // executable is a tiny launcher copy; also hash the real base interpreter binary and Python
    // DLLs from `pyvenv.cfg`'s `base-executable` / `home`. On Unix symlink venvs, `canon_exe`
    // already dereferences straight to the exact base binary, so avoid probing unrelated siblings
    // in shared directories like `/usr/bin`.
    let canon_inside_venv =
        venv_root.is_some_and(|vr| strip_prefix_portable(canon_exe, vr).is_some());
    if let Some(cfg) = pyvenv_cfg {
        if let Some(ref be) = cfg.base_executable
            && be.is_file()
        {
            add_bin(be)?;
        }
        if (cfg!(windows) || canon_inside_venv)
            && let Some(ref home) = cfg.home
            && home.is_dir()
        {
            let mut home_candidates: Vec<String> = Vec::new();
            if cfg!(windows) {
                home_candidates.push("python.exe".to_owned());
            } else {
                if let Some(v) = py_ver {
                    let t = if v.free_threaded { "t" } else { "" };
                    home_candidates.push(format!("python{}.{}{t}", v.major, v.minor));
                }
                home_candidates.push("python3".to_owned());
                home_candidates.push("python".to_owned());
            }
            for cand_name in home_candidates {
                let c = home.join(cand_name);
                if c.is_file() {
                    add_bin(&c)?;
                    break;
                }
            }
            add_windows_python_dlls(home, py_ver, &mut add_bin)?;
        }
    }

    // Always include canonicalized exe (follows Unix venv symlinks straight to base binary) and
    // sibling Windows DLLs / Unix shared `libpython` libraries.
    add_bin(canon_exe)?;
    if let Some(dir) = canon_exe.parent() {
        add_windows_python_dlls(dir, py_ver, &mut add_bin)?;
        if let Some(prefix) = dir.parent() {
            add_unix_libpython(prefix, py_ver, &mut add_bin)?;
        }
    }
    let _ = exe_path;
    drop(add_bin);

    bin_targets.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    write_lp(hasher, b"interp_bins");
    write_u64(hasher, bin_targets.len() as u64);
    for (name, path) in bin_targets {
        write_lp(hasher, name.as_bytes());
        hash_file_streaming(hasher, &path)?;
    }
    Some(())
}

fn add_windows_python_dlls<F>(
    dir: &Path,
    py_ver: Option<PythonVersion>,
    add_bin: &mut F,
) -> Option<()>
where
    F: FnMut(&Path) -> Option<()>,
{
    let Ok(entries) = fs::read_dir(dir) else {
        return Some(());
    };
    let expected_ver_dll = py_ver.map(|v| {
        format!(
            "python{}{}{}.dll",
            v.major,
            v.minor,
            if v.free_threaded { "t" } else { "" }
        )
    });
    let mut dlls: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let matches = match &expected_ver_dll {
            Some(target) => name == *target || name == "python3.dll",
            None => name.starts_with("python3") && name.ends_with(".dll"),
        };
        if matches {
            dlls.push((name, entry.path()));
        }
    }
    dlls.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, path) in dlls {
        if path.is_file() {
            add_bin(&path)?;
        }
    }
    Some(())
}

fn add_unix_libpython<F>(
    prefix: &Path,
    py_ver: Option<PythonVersion>,
    add_bin: &mut F,
) -> Option<()>
where
    F: FnMut(&Path) -> Option<()>,
{
    let ver_prefix = py_ver.map(|v| {
        format!(
            "libpython{}.{}{}",
            v.major,
            v.minor,
            if v.free_threaded { "t" } else { "" }
        )
    });
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        let Ok(entries) = fs::read_dir(&lib_dir) else {
            continue;
        };
        let mut libs: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let matches_lib = match &ver_prefix {
                Some(vp) => name.starts_with(vp),
                None => name.starts_with("libpython"),
            };
            if matches_lib && (name.contains(".so") || name.ends_with(".dylib")) {
                libs.push((name, entry.path()));
            }
        }
        libs.sort_by(|a, b| a.0.cmp(&b.0));
        for (_, path) in libs {
            if path.is_file() {
                add_bin(&path)?;
            }
        }
    }
    Some(())
}

/// Hash a single `site-packages` / `dist-packages` / user-site directory deterministically and
/// portably without embedding absolute paths.
fn hash_site_dir(
    hasher: &mut blake3::Hasher,
    site_dir: &Path,
    project_root: &Path,
    venv_root: Option<&Path>,
    walk_budget: &mut usize,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(project_root, venv_root, Some(site_dir));
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in fs::read_dir(site_dir).ok()? {
        let entry = entry_res.ok()?;
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    // Pass 1: Hash `*.dist-info` and `*.egg-info` metadata and track wheel-recorded package dirs.
    let mut recorded_top_dirs: BTreeSet<String> = BTreeSet::new();
    write_lp(hasher, b"site_dist_info");
    for (name, path) in &entries {
        if !(name.ends_with(".dist-info") || name.ends_with(".egg-info")) {
            continue;
        }
        let meta = fs::metadata(path).ok()?;
        if meta.is_dir() {
            write_lp(hasher, b"dist_dir");
            write_lp(hasher, name.as_bytes());
            for meta_file in [
                "METADATA",
                "PKG-INFO",
                "entry_points.txt",
                "RECORD",
                "top_level.txt",
                "namespace_packages.txt",
            ] {
                let fp = path.join(meta_file);
                match fs::symlink_metadata(&fp) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {
                        write_lp(hasher, b"absent");
                    }
                    Err(_) => return None,
                    Ok(_) => {
                        write_lp(hasher, meta_file.as_bytes());
                        let bytes = fs::read(&fp).ok()?;
                        if meta_file == "RECORD" {
                            let text = String::from_utf8_lossy(&bytes);
                            collect_recorded_top_dirs(&text, &mut recorded_top_dirs);
                            let norm = normalizer.normalize(&text);
                            write_lp(hasher, norm.as_bytes());
                        } else {
                            write_lp(hasher, &bytes);
                        }
                    }
                }
            }
            // `direct_url.json`: normalize local archive / editable URLs portably and hash
            // external editable directories outside `project_root` / `venv_root`.
            let du_path = path.join("direct_url.json");
            match fs::symlink_metadata(&du_path) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    write_lp(hasher, b"direct_url:absent");
                }
                Err(_) => return None,
                Ok(_) => {
                    let raw = fs::read_to_string(&du_path).ok()?;
                    hash_direct_url_json(
                        hasher,
                        &raw,
                        project_root,
                        venv_root,
                        site_dir,
                        &normalizer,
                        walk_budget,
                    )?;
                }
            }
        } else if meta.is_file() {
            write_lp(hasher, b"dist_file");
            write_lp(hasher, name.as_bytes());
            let bytes = fs::read(path).ok()?;
            write_lp(hasher, &bytes);
        }
    }

    // Pass 2: Hash `.pth` / `.egg-link`, top-level modules/extensions, and top-level packages.
    write_lp(hasher, b"site_entries");
    for (name, path) in &entries {
        if name == "__pycache__"
            || name.ends_with(".dist-info")
            || name.ends_with(".egg-info")
            || name.ends_with(".pyc")
            || name.ends_with(".pyo")
        {
            continue;
        }
        let meta = fs::metadata(path).ok()?;
        if meta.is_file() {
            let lower = name.to_ascii_lowercase();
            if lower.ends_with(".pth") || lower.ends_with(".egg-link") {
                let text = fs::read_to_string(path).ok()?;
                write_lp(hasher, b"pth");
                write_lp(hasher, name.as_bytes());
                let norm = normalizer.normalize(&text);
                write_lp(hasher, norm.as_bytes());
                hash_pth_targets(
                    hasher,
                    &text,
                    site_dir,
                    project_root,
                    venv_root,
                    &normalizer,
                    walk_budget,
                )?;
            } else if lower.ends_with(".py") || lower.ends_with(".pyi") {
                let bytes = fs::read(path).ok()?;
                write_lp(hasher, b"top_py");
                write_lp(hasher, name.as_bytes());
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    let norm = normalizer.normalize(text);
                    write_lp(hasher, norm.as_bytes());
                } else {
                    write_lp(hasher, &bytes);
                }
            } else if lower.ends_with(".so")
                || lower.ends_with(".pyd")
                || lower.ends_with(".dylib")
                || lower.ends_with(".egg")
                || lower.ends_with(".whl")
                || lower.ends_with(".zip")
            {
                write_lp(hasher, b"top_bin");
                write_lp(hasher, name.as_bytes());
                hash_file_streaming(hasher, path)?;
            } else {
                write_lp(hasher, b"top_file");
                write_lp(hasher, name.as_bytes());
                write_u64(hasher, meta.len());
            }
        } else if meta.is_dir() {
            write_lp(hasher, b"top_dir");
            write_lp(hasher, name.as_bytes());
            // Always hash direct `__init__.py` when present (catches loose in-place package edits).
            let init_py = path.join("__init__.py");
            match fs::symlink_metadata(&init_py) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    write_lp(hasher, b"init:absent");
                }
                Err(_) => return None,
                Ok(_) => {
                    let bytes = fs::read(&init_py).ok()?;
                    write_lp(hasher, b"init:present");
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        let norm = normalizer.normalize(text);
                        write_lp(hasher, norm.as_bytes());
                    } else {
                        write_lp(hasher, &bytes);
                    }
                }
            }
            // If this directory is NOT covered by a wheel `RECORD` (e.g. a hand-crafted plugin or
            // loose package in user-site/site-packages), hash its Python/extension files too.
            if !recorded_top_dirs.contains(name) {
                write_lp(hasher, b"unrecorded_pkg");
                hash_external_code_dir(hasher, path, &normalizer, walk_budget)?;
            }
        }
    }

    Some(())
}

/// Extract top-level package directory names that have at least one hashed `.py`/extension entry in
/// a PEP 376 `RECORD` file.
fn collect_recorded_top_dirs(record_text: &str, out: &mut BTreeSet<String>) {
    for line in record_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cols = trimmed.splitn(3, ',');
        let Some(rel_path) = cols.next() else {
            continue;
        };
        let Some(hash_col) = cols.next() else {
            continue;
        };
        if hash_col.trim().is_empty() {
            continue;
        }
        let rel = rel_path.trim().trim_matches('"').replace('\\', "/");
        if let Some((first, _)) = rel.split_once('/')
            && !first.is_empty()
            && first != ".."
            && !first.ends_with(".dist-info")
            && !first.ends_with(".egg-info")
        {
            out.insert(first.to_owned());
        }
    }
}

fn hash_direct_url_json(
    hasher: &mut blake3::Hasher,
    raw: &str,
    project_root: &Path,
    venv_root: Option<&Path>,
    site_dir: &Path,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<()> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        write_lp(hasher, b"direct_url:raw");
        write_lp(hasher, normalizer.normalize(raw).as_bytes());
        return Some(());
    };

    let is_editable = val
        .get("dir_info")
        .and_then(|d| d.get("editable"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let url = val.get("url").and_then(serde_json::Value::as_str);

    if is_editable {
        write_lp(hasher, b"direct_url:editable");
        let subdir = val.get("subdirectory").and_then(serde_json::Value::as_str);
        if let Some(sub) = subdir {
            write_kv(hasher, b"subdir", sub.as_bytes());
        }
        if let Some(u) = url
            && let Some(mut local_dir) = decode_file_url(u)
        {
            if let Some(sub) = subdir
                && !sub.is_empty()
                && !Path::new(sub).is_absolute()
                && !Path::new(sub)
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                local_dir = local_dir.join(sub);
            }
            hash_referenced_dir_target(
                hasher,
                &local_dir,
                site_dir,
                project_root,
                venv_root,
                normalizer,
                walk_budget,
            )?;
            return Some(());
        }
        write_lp(hasher, normalizer.normalize(raw).as_bytes());
        return Some(());
    }

    // Non-editable archive/VCS install: `RECORD` already hashes installed files; hash portable
    // `archive_info` / `vcs_info` metadata without leaking local `file://` cache directory paths.
    if let Some(archive_info) = val.get("archive_info") {
        write_lp(hasher, b"direct_url:archive");
        write_lp(hasher, archive_info.to_string().as_bytes());
        if let Some(u) = url
            && !u.starts_with("file://")
        {
            write_lp(hasher, u.as_bytes());
        }
        return Some(());
    }
    if let Some(vcs_info) = val.get("vcs_info") {
        write_lp(hasher, b"direct_url:vcs");
        write_lp(hasher, vcs_info.to_string().as_bytes());
        if let Some(u) = url
            && !u.starts_with("file://")
        {
            write_lp(hasher, u.as_bytes());
        }
        return Some(());
    }

    write_lp(hasher, b"direct_url:other");
    write_lp(hasher, normalizer.normalize(raw).as_bytes());
    Some(())
}

fn hash_pth_targets(
    hasher: &mut blake3::Hasher,
    text: &str,
    site_dir: &Path,
    project_root: &Path,
    venv_root: Option<&Path>,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<()> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("import ")
            || trimmed.starts_with("import\t")
        {
            continue;
        }
        let target = {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() { p } else { site_dir.join(p) }
        };
        hash_referenced_dir_target(
            hasher,
            &target,
            site_dir,
            project_root,
            venv_root,
            normalizer,
            walk_budget,
        )?;
    }
    Some(())
}

fn hash_referenced_dir_target(
    hasher: &mut blake3::Hasher,
    target: &Path,
    site_dir: &Path,
    project_root: &Path,
    venv_root: Option<&Path>,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<()> {
    match fs::symlink_metadata(target) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            write_lp(hasher, b"target:absent");
            return Some(());
        }
        Err(_) => return None,
        Ok(_) => {}
    }
    let canon = clean_canonical_path(fs::canonicalize(target).ok()?);
    if let Some(rel) = strip_prefix_portable(&canon, project_root) {
        write_lp(hasher, b"target:project");
        write_lp(hasher, rel.as_bytes());
        return Some(());
    }
    if let Some(vroot) = venv_root
        && let Some(rel) = strip_prefix_portable(&canon, vroot)
    {
        write_lp(hasher, b"target:venv");
        write_lp(hasher, rel.as_bytes());
        return Some(());
    }
    if let Some(rel) = strip_prefix_portable(&canon, site_dir) {
        write_lp(hasher, b"target:site");
        write_lp(hasher, rel.as_bytes());
        return Some(());
    }
    if canon.is_dir() {
        write_lp(hasher, b"target:external_dir");
        hash_external_code_dir(hasher, &canon, normalizer, walk_budget)?;
        return Some(());
    }
    if canon.is_file() {
        let len = fs::metadata(&canon).ok()?.len();
        if len > MAX_PYTHONPATH_ARCHIVE_BYTES {
            return None;
        }
        write_lp(hasher, b"target:external_file");
        hash_file_streaming(hasher, &canon)?;
        return Some(());
    }
    None
}

fn hash_pythonpath(
    hasher: &mut blake3::Hasher,
    pypath: &str,
    project_root: &Path,
    venv_root: Option<&Path>,
    walk_budget: &mut usize,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(project_root, venv_root, None);
    for raw_entry in std::env::split_paths(pypath) {
        if raw_entry.as_os_str().is_empty() {
            write_lp(hasher, b"pp:cwd");
            continue;
        }
        let resolved = if raw_entry.is_absolute() {
            raw_entry
        } else {
            project_root.join(raw_entry)
        };
        match fs::symlink_metadata(&resolved) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                write_lp(hasher, b"pp:absent");
                let norm = normalizer.normalize(&resolved.to_string_lossy());
                write_lp(hasher, norm.as_bytes());
            }
            Err(_) => return None,
            Ok(_) => {
                let canon = clean_canonical_path(fs::canonicalize(&resolved).ok()?);
                if let Some(rel) = strip_prefix_portable(&canon, project_root) {
                    write_lp(hasher, b"pp:project");
                    write_lp(hasher, rel.as_bytes());
                    // Hidden or build/dist/target dirs inside project_root may be skipped by
                    // `InMemoryTree`, so hash their Python contents directly when referenced via PYTHONPATH.
                    if canon.is_dir() && has_potentially_ignored_component(&rel) {
                        hash_external_code_dir(hasher, &canon, &normalizer, walk_budget)?;
                    }
                } else if canon.is_dir() {
                    write_lp(hasher, b"pp:external_dir");
                    hash_external_code_dir(hasher, &canon, &normalizer, walk_budget)?;
                } else if canon.is_file() {
                    let len = fs::metadata(&canon).ok()?.len();
                    if len > MAX_PYTHONPATH_ARCHIVE_BYTES {
                        return None;
                    }
                    write_lp(hasher, b"pp:external_file");
                    hash_file_streaming(hasher, &canon)?;
                } else {
                    return None;
                }
            }
        }
    }
    Some(())
}

fn has_potentially_ignored_component(rel_posix: &str) -> bool {
    rel_posix.split('/').any(|seg| {
        seg.starts_with('.')
            || matches!(
                seg,
                "__pycache__" | "build" | "dist" | "target" | "node_modules" | "venv"
            )
    })
}

/// Walk an external / untracked Python code directory deterministically up to `walk_budget` files.
/// Fails closed (`None`) on unreadable entries, broken symlinks, or exceeding `walk_budget`.
fn hash_external_code_dir(
    hasher: &mut blake3::Hasher,
    root: &Path,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<()> {
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel_prefix)) = stack.pop() {
        let canon_dir = clean_canonical_path(fs::canonicalize(&dir).ok()?);
        if !visited_dirs.insert(canon_dir) {
            continue;
        }
        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in fs::read_dir(&dir).ok()? {
            let entry = entry_res.ok()?;
            children.push((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            ));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        for (name, path) in children {
            if name.starts_with('.')
                || matches!(name.as_str(), "__pycache__" | "node_modules" | "htmlcov")
            {
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = fs::metadata(&path).ok()?;
            if meta.is_dir() {
                // Never descend into nested virtualenvs (`venv/`, `venv-py314/`, etc.) or
                // non-package top-level build outputs (`target/`, `build/`, `dist/`).
                if path.join("pyvenv.cfg").is_file() {
                    continue;
                }
                if rel_prefix.is_empty()
                    && matches!(name.as_str(), "target" | "build" | "dist")
                    && !path.join("__init__.py").is_file()
                {
                    continue;
                }
                stack.push((path, rel));
            } else if meta.is_file() {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".py")
                    || lower.ends_with(".pyi")
                    || lower.ends_with(".pth")
                    || lower.ends_with(".egg-link")
                    || lower.ends_with(".so")
                    || lower.ends_with(".pyd")
                    || lower.ends_with(".dylib")
                    || lower == "entry_points.txt"
                    || lower == "metadata"
                    || lower == "pkg-info"
                {
                    if *walk_budget == 0 {
                        return None;
                    }
                    *walk_budget -= 1;
                    files.push((rel, path));
                }
            }
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    write_u64(hasher, files.len() as u64);
    for (rel, path) in files {
        write_lp(hasher, rel.as_bytes());
        let lower = rel.to_ascii_lowercase();
        if lower.ends_with(".pth") || lower.ends_with(".egg-link") {
            let bytes = fs::read(&path).ok()?;
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let norm = normalizer.normalize(text);
                write_lp(hasher, norm.as_bytes());
            } else {
                write_lp(hasher, &bytes);
            }
        } else {
            hash_file_streaming(hasher, &path)?;
        }
    }
    Some(())
}

fn strip_prefix_portable(path: &Path, base: &Path) -> Option<String> {
    let p_comps: Vec<String> = path.components().filter_map(component_to_str).collect();
    let b_comps: Vec<String> = base.components().filter_map(component_to_str).collect();
    if p_comps.len() < b_comps.len() {
        return None;
    }
    for (pc, bc) in p_comps.iter().zip(b_comps.iter()) {
        let eq = if cfg!(windows) {
            pc.eq_ignore_ascii_case(bc)
        } else {
            pc == bc
        };
        if !eq {
            return None;
        }
    }
    Some(p_comps[b_comps.len()..].join("/"))
}

fn component_to_str(c: Component<'_>) -> Option<String> {
    match c {
        Component::Prefix(p) => Some(p.as_os_str().to_string_lossy().into_owned()),
        Component::RootDir => Some("/".to_owned()),
        Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
        Component::CurDir | Component::ParentDir => None,
    }
}

fn decode_file_url(url: &str) -> Option<PathBuf> {
    let rest = url
        .strip_prefix("file://localhost/")
        .map(|r| format!("/{r}"))
        .or_else(|| url.strip_prefix("file://").map(str::to_owned))?;
    let decoded = percent_decode(&rest)?;
    #[cfg(windows)]
    {
        let stripped = decoded.strip_prefix('/').unwrap_or(&decoded);
        if stripped.len() >= 2 && stripped.as_bytes()[1] == b':' {
            return Some(PathBuf::from(stripped.replace('/', "\\")));
        }
    }
    Some(PathBuf::from(decoded))
}

fn percent_decode(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hash_file_streaming(hasher: &mut blake3::Hasher, path: &Path) -> Option<()> {
    let mut file = File::open(path).ok()?;
    let mut file_hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        file_hasher.update(&buf[..n]);
    }
    write_u64(hasher, total);
    hasher.update(file_hasher.finalize().as_bytes());
    Some(())
}

fn env_get<'a>(env_map: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    if let Some(v) = env_map.get(key) {
        return Some(v.as_str());
    }
    #[cfg(windows)]
    {
        for (k, v) in env_map {
            if k.eq_ignore_ascii_case(key) {
                return Some(v.as_str());
            }
        }
    }
    None
}

fn env_is_non_empty(env_map: &BTreeMap<String, String>, key: &str) -> bool {
    env_get(env_map, key).is_some_and(|v| !v.is_empty())
}

fn write_lp(hasher: &mut blake3::Hasher, data: &[u8]) {
    write_u64(hasher, data.len() as u64);
    hasher.update(data);
}

fn write_kv(hasher: &mut blake3::Hasher, key: &[u8], val: &[u8]) {
    write_lp(hasher, key);
    write_lp(hasher, val);
}

fn write_u64(hasher: &mut blake3::Hasher, val: u64) {
    hasher.update(&val.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_file(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    fn make_executable(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms).unwrap();
        }
        #[cfg(not(unix))]
        {
            let _ = path;
        }
    }

    /// Create a portable mock venv (works on Windows, Linux, and macOS).
    fn create_mock_venv(
        venv_root: &Path,
        base_dir: &Path,
        project_root: &Path,
        include_system: bool,
        version: &str,
    ) -> (PathBuf, PathBuf) {
        let base_bin = if cfg!(windows) {
            let exe = base_dir.join("python.exe");
            write_file(&exe, format!("base-python-{version}").as_bytes());
            write_file(
                &base_dir.join("python312.dll"),
                format!("base-dll-{version}").as_bytes(),
            );
            exe
        } else {
            let exe = base_dir.join("bin").join("python3.12");
            write_file(&exe, format!("base-python-{version}").as_bytes());
            make_executable(&exe);
            exe
        };

        let base_site = if cfg!(windows) {
            base_dir.join("Lib").join("site-packages")
        } else {
            base_dir
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        fs::create_dir_all(&base_site).unwrap();

        let (exe_path, venv_site) = if cfg!(windows) {
            let exe = venv_root.join("Scripts").join("python.exe");
            write_file(&exe, b"venv-launcher");
            (exe, venv_root.join("Lib").join("site-packages"))
        } else {
            let exe = venv_root.join("bin").join("python");
            fs::create_dir_all(exe.parent().unwrap()).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&base_bin, &exe).unwrap();
            (
                exe,
                venv_root
                    .join("lib")
                    .join("python3.12")
                    .join("site-packages"),
            )
        };
        fs::create_dir_all(&venv_site).unwrap();

        let home_dir = base_bin.parent().unwrap();
        let pyvenv_cfg = format!(
            "home = {}\nimplementation = CPython\nversion_info = {}\ninclude-system-site-packages = {}\nprompt = {}\n",
            home_dir.display(),
            version,
            if include_system { "true" } else { "false" },
            venv_root.file_name().unwrap().to_string_lossy(),
        );
        write_file(&venv_root.join("pyvenv.cfg"), pyvenv_cfg.as_bytes());

        // Editable install pointing to `<project_root>/src` (tests worktree portability).
        write_file(
            &venv_site.join("_editable_proj.pth"),
            format!("{}\n", project_root.join("src").display()).as_bytes(),
        );
        let project_url = if cfg!(windows) {
            format!(
                "file:///{}",
                project_root.to_string_lossy().replace('\\', "/")
            )
        } else {
            format!("file://{}", project_root.to_string_lossy())
        };
        write_file(
            &venv_site
                .join("myproj-0.1.0.dist-info")
                .join("direct_url.json"),
            format!(
                "{{\"dir_info\": {{\"editable\": true}}, \"url\": \"{}\"}}",
                project_url
            )
            .as_bytes(),
        );
        write_file(
            &venv_site.join("pytest-8.3.4.dist-info").join("METADATA"),
            b"Name: pytest\nVersion: 8.3.4\n",
        );
        write_file(
            &venv_site
                .join("pytest-8.3.4.dist-info")
                .join("entry_points.txt"),
            b"[console_scripts]\npytest = pytest:console_main\n",
        );
        write_file(
            &venv_site.join("pytest-8.3.4.dist-info").join("RECORD"),
            b"pytest/__init__.py,sha256=abc,10\n",
        );
        write_file(
            &venv_site.join("pytest").join("__init__.py"),
            b"__version__ = '8.3.4'\n",
        );

        (exe_path, venv_site)
    }

    #[test]
    fn portable_across_worktrees_and_invalidates_on_pytest11_plugin_change() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let wt1 = tmp.path().join("worktree-alpha");
        let wt2 = tmp.path().join("worktree-beta");
        fs::create_dir_all(wt1.join("src")).unwrap();
        fs::create_dir_all(wt2.join("src")).unwrap();

        let (exe1, site1) = create_mock_venv(&wt1.join(".venv"), &base_dir, &wt1, false, "3.12.8");
        let (exe2, _site2) = create_mock_venv(&wt2.join(".venv"), &base_dir, &wt2, false, "3.12.8");
        let env = BTreeMap::new();

        let fp1 =
            compute_interpreter_env_fingerprint(&wt1, &exe1.to_string_lossy(), &env).expect("fp1");
        let fp2 =
            compute_interpreter_env_fingerprint(&wt2, &exe2.to_string_lossy(), &env).expect("fp2");

        assert!(fp1.is_venv);
        assert!(!fp1.user_site_enabled);
        assert_eq!(fp1.python_version, Some((3, 12)));
        assert_eq!(
            fp1.fingerprint, fp2.fingerprint,
            "identical venvs in two different worktrees must produce the exact same portable fingerprint"
        );

        // Adding a `[pytest11]` plugin in worktree 1's venv must invalidate the fingerprint!
        write_file(
            &site1
                .join("my_plugin-0.1.0.dist-info")
                .join("entry_points.txt"),
            b"[pytest11]\nmy_plugin = my_plugin.hooks\n",
        );
        let fp1_plugin = compute_interpreter_env_fingerprint(&wt1, &exe1.to_string_lossy(), &env)
            .expect("fp1 with plugin");
        assert_ne!(
            fp1.fingerprint, fp1_plugin.fingerprint,
            "adding a [pytest11] entry point must invalidate CAS env fingerprint"
        );
    }

    #[test]
    fn python_safepath_keeps_user_site_enabled_while_pythonnousersite_disables_it() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        // `include-system-site-packages = true` activates user-site packages!
        let (exe, _venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, true, "3.12.8");
        let user_base = tmp.path().join("custom-userbase");

        let mut env_safepath = BTreeMap::new();
        env_safepath.insert(
            "PYTHONUSERBASE".to_owned(),
            user_base.to_string_lossy().into_owned(),
        );
        env_safepath.insert("PYTHONSAFEPATH".to_owned(), "1".to_owned());

        let fp_before =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_safepath)
                .expect("fp before user-site exists");
        assert!(
            fp_before.user_site_enabled,
            "PYTHONSAFEPATH=1 must NOT disable user-site packages"
        );

        // Now create the user-site directory with a `[pytest11]` plugin.
        let user_site = if cfg!(windows) {
            user_base.join("Python312").join("site-packages")
        } else {
            user_base
                .join("lib")
                .join("python3.12")
                .join("site-packages")
        };
        write_file(
            &user_site
                .join("user_plug-1.0.dist-info")
                .join("entry_points.txt"),
            b"[pytest11]\nuser_plug = user_plug:plugin\n",
        );

        let fp_after =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_safepath)
                .expect("fp after user-site created");
        assert_ne!(
            fp_before.fingerprint, fp_after.fingerprint,
            "creating a user-site plugin under PYTHONSAFEPATH=1 must invalidate the fingerprint"
        );

        // Setting PYTHONNOUSERSITE=1 disables user-site and changes the fingerprint, and editing
        // user-site while PYTHONNOUSERSITE=1 must NOT change the fingerprint!
        let mut env_no_user = env_safepath.clone();
        env_no_user.insert("PYTHONNOUSERSITE".to_owned(), "1".to_owned());
        let fp_disabled_1 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_no_user)
                .expect("fp with PYTHONNOUSERSITE=1");
        assert!(!fp_disabled_1.user_site_enabled);
        assert_ne!(fp_after.fingerprint, fp_disabled_1.fingerprint);

        write_file(&user_site.join("extra_user_mod.py"), b"X = 1\n");
        let fp_disabled_2 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_no_user)
                .expect("fp with PYTHONNOUSERSITE=1 after user-site edit");
        assert_eq!(
            fp_disabled_1.fingerprint, fp_disabled_2.fingerprint,
            "user-site edits must be ignored when PYTHONNOUSERSITE=1"
        );
    }

    #[test]
    fn fails_closed_on_pythonhome_and_missing_site_packages() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");

        // Non-empty PYTHONHOME fails closed.
        let mut env = BTreeMap::new();
        env.insert("PYTHONHOME".to_owned(), "/custom/python".to_owned());
        assert!(
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).is_none(),
            "non-empty PYTHONHOME must fail closed"
        );

        // Removing site-packages fails closed.
        fs::remove_dir_all(&venv_site).unwrap();
        assert!(
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &BTreeMap::new())
                .is_none(),
            "missing site-packages must fail closed"
        );
    }

    #[test]
    fn external_pth_and_pythonpath_and_runtime_flags_invalidate_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        let external_pkg = tmp.path().join("external_plugin");
        fs::create_dir_all(repo.join("src")).unwrap();
        write_file(&external_pkg.join("ext_mod.py"), b"VAL = 1\n");

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        write_file(
            &venv_site.join("external.pth"),
            format!("{}\n", external_pkg.display()).as_bytes(),
        );

        let env = BTreeMap::new();
        let fp1 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).expect("fp1");

        // Editing an external `.pth` target outside `project_root` invalidates the fingerprint.
        write_file(&external_pkg.join("ext_mod.py"), b"VAL = 2\n");
        let fp2 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).expect("fp2");
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "editing an external .pth target must invalidate CAS env fingerprint"
        );

        // Toggling PYTHONOPTIMIZE=1 invalidates the fingerprint (asserts disabled!).
        let mut env_opt = BTreeMap::new();
        env_opt.insert("PYTHONOPTIMIZE".to_owned(), "1".to_owned());
        let fp3 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_opt)
            .expect("fp3");
        assert_ne!(
            fp2.fingerprint, fp3.fingerprint,
            "PYTHONOPTIMIZE=1 must invalidate CAS env fingerprint"
        );

        // Setting PYTHONPATH to an external directory invalidates on edits inside that directory.
        let pp_dir = tmp.path().join("pp_extra");
        write_file(&pp_dir.join("helper.py"), b"A = 1\n");
        let mut env_pp = BTreeMap::new();
        env_pp.insert(
            "PYTHONPATH".to_owned(),
            pp_dir.to_string_lossy().into_owned(),
        );
        let fp_pp1 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_pp).unwrap();
        write_file(&pp_dir.join("helper.py"), b"A = 2\n");
        let fp_pp2 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_pp).unwrap();
        assert_ne!(
            fp_pp1.fingerprint, fp_pp2.fingerprint,
            "editing a file on external PYTHONPATH must invalidate CAS env fingerprint"
        );
    }

    #[test]
    fn switching_base_interpreter_binary_invalidates_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_a = tmp.path().join("base-a");
        let base_b = tmp.path().join("base-b");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe_a, _) = create_mock_venv(&repo.join(".venv-a"), &base_a, &repo, false, "3.12.7");
        let (exe_b, _) = create_mock_venv(&repo.join(".venv-b"), &base_b, &repo, false, "3.12.8");
        let env = BTreeMap::new();

        let fp_a =
            compute_interpreter_env_fingerprint(&repo, &exe_a.to_string_lossy(), &env).unwrap();
        let fp_b =
            compute_interpreter_env_fingerprint(&repo, &exe_b.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp_a.fingerprint, fp_b.fingerprint,
            "switching Python patch releases must invalidate CAS env fingerprint"
        );
    }
}
