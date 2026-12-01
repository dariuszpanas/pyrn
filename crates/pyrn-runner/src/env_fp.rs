//! Portable, zero-subprocess Python interpreter, `site-packages`, `[pytest11]`, and user-site
//! fingerprinting for `CasTestCache` environment isolation.
//!
//! Design invariants:
//! - **Zero subprocesses**: Pure filesystem inspection so cached runs pay no Python startup tax.
//! - **Portable across worktrees & runners**: Never hashes raw `python_exe` paths, `pyvenv.cfg`
//!   `home`/`prompt`/`base-prefix`/`command` paths, `PYTHONUSERBASE` paths, or local `<PROJECT_ROOT>`
//!   / `<VENV_ROOT>` / `<SITE_DIR>` path prefixes (including both raw and canonicalized spellings so
//!   macOS `/var` symlinks and Windows 8.3 short paths normalize identically).
//! - **Venv symlink safe**: Resolves `python_exe` relative to `project_root` first (matching worker
//!   spawning) without dereferencing leaf symlinks before checking PEP 405 `pyvenv.cfg`.
//! - **Content-verified `site-packages`**: Hashes actual `.py`/`.pyi`/extension/metadata files in
//!   parallel via streaming BLAKE3 rather than trusting install-time `RECORD` hashes.
//! - **Fail closed (`None`)**: Returns `None` on non-empty `PYTHONHOME`, unknown executable `.pth`
//!   lines (such as `import sys; sys.path.append(...)`), unresolved/broken interpreters, missing or
//!   unreadable `site-packages`, broken symlinks, or walks exceeding safety caps.

use crate::isolation::clean_canonical_path;
use pyrn_core::tree::{InMemoryTree, TreeSource, normalize_rel_path};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

const DOMAIN_INTERP_ENV_FP: &[u8] = b"pyrn.interp-env.v3";

/// Maximum files hashed inside a single `site-packages` / `dist-packages` tree.
const MAX_SITE_DIR_FILES: usize = 200_000;

/// Maximum files hashed across Python standard-library directories (`Lib`, `DLLs`, `lib/pythonX.Y`).
const MAX_STDLIB_WALK_FILES: usize = 32_768;

/// Maximum files hashed when walking external `.pth` / editable / `PYTHONPATH` directories.
const MAX_EXTERNAL_WALK_FILES: usize = 16_000;

/// Maximum byte size for a single `.zip`/`.egg`/`.whl` entry on `PYTHONPATH` or `.pth`.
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
    "COVERAGE_PROCESS_START",
    "COVERAGE_PROCESS_CONFIG",
    "SETUPTOOLS_USE_DISTUTILS",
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
    /// Resolved absolute interpreter path (with leaf symlink preserved) that was fingerprinted.
    pub resolved_python_exe: PathBuf,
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
    replacements: Vec<(String, String, &'static str)>,
}

impl PortableNormalizer {
    fn new(project_roots: &[&Path], venv_roots: &[&Path], site_dirs: &[&Path]) -> Self {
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

        for p in project_roots {
            add_root(p, "<PROJECT_ROOT>");
        }
        for v in venv_roots {
            add_root(v, "<VENV_ROOT>");
        }
        for s in site_dirs {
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

/// Resolve `python_exe` consistently with worker spawning (`Command::current_dir(project_root)`):
/// relative `python_exe` paths and relative (or Unix empty) `PATH` entries are resolved strictly
/// against `project_root` (never the caller's process CWD), while keeping leaf symlinks
/// un-dereferenced so `<venv>/bin/python -> /usr/bin/python3.12` stays in `<venv>`.
#[must_use]
pub fn resolve_python_exe_for_project(
    python_exe: &str,
    project_root: &Path,
    env_map: &BTreeMap<String, String>,
) -> Option<PathBuf> {
    let trimmed = python_exe.trim();
    if trimmed.is_empty() {
        return None;
    }
    let project_abs = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let raw = Path::new(trimmed);
    let has_sep = trimmed.contains('/') || trimmed.contains('\\');

    if raw.is_absolute() || has_sep {
        let cand = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            if !project_abs.is_absolute() {
                return None;
            }
            // Resolve strictly against `project_root` to match worker spawning
            // (`Command::new(...).current_dir(project_root)`) without falling back to caller CWD.
            let joined = project_abs.join(raw);
            if !joined.is_absolute() {
                return None;
            }
            joined
        };
        return check_executable_candidate(&cand)
            .and_then(|found| preserve_leaf_canonicalize_parent(&found));
    }

    let path_var = env_get(env_map, "PATH")?;
    for dir in std::env::split_paths(path_var) {
        let search_dir = if dir.as_os_str().is_empty() {
            #[cfg(unix)]
            {
                if !project_abs.is_absolute() {
                    return None;
                }
                project_abs.clone()
            }
            #[cfg(not(unix))]
            {
                continue;
            }
        } else if dir.is_absolute() {
            dir
        } else {
            if !project_abs.is_absolute() {
                return None;
            }
            let joined = project_abs.join(&dir);
            if !joined.is_absolute() {
                // Fail closed on Windows drive-relative PATH entries (e.g. `C:bin`).
                return None;
            }
            joined
        };
        let cand = search_dir.join(trimmed);
        if let Some(found) = check_executable_candidate(&cand) {
            return preserve_leaf_canonicalize_parent(&found);
        }
    }
    None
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
    compute_interpreter_env_fingerprint_with_indexed_files(project_root, python_exe, env_map, None)
}

/// Like [`compute_interpreter_env_fingerprint`], allowing callers that already loaded
/// `InMemoryTree` to supply the indexed `.py` file set so in-project editable / `PYTHONPATH`
/// coverage checks avoid re-walking the repository.
#[must_use]
pub fn compute_interpreter_env_fingerprint_with_indexed_files(
    project_root: &Path,
    python_exe: &str,
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> Option<InterpreterEnvFingerprint> {
    if env_is_non_empty(env_map, "PYTHONHOME") {
        return None;
    }

    let project_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut repo_index = RepoIndexCache::new(&project_canon, indexed_repo_py_files);
    let mut project_roots: Vec<&Path> = vec![project_canon.as_path()];
    if project_root != project_canon.as_path() {
        project_roots.push(project_root);
    }

    let exe_path = resolve_python_exe_for_project(python_exe, &project_canon, env_map)?;
    let canon_exe = clean_canonical_path(fs::canonicalize(&exe_path).ok()?);
    let (venv_root, venv_raw_root, pyvenv_cfg) = match locate_pyvenv_cfg(&exe_path)? {
        Some((canon_root, raw_root, cfg)) => (Some(canon_root), Some(raw_root), Some(cfg)),
        None => (None, None, None),
    };

    let is_venv = venv_root.is_some();
    let include_system_site = pyvenv_cfg
        .as_ref()
        .is_some_and(|c| c.include_system_site_packages);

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

    hash_interpreter_binaries(
        &mut hasher,
        &exe_path,
        &canon_exe,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
        py_ver,
    )?;
    hash_interpreter_stdlib(
        &mut hasher,
        &exe_path,
        &canon_exe,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
        py_ver,
    )?;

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

    let mut venv_roots: Vec<&Path> = Vec::new();
    if let Some(ref vr) = venv_root {
        venv_roots.push(vr.as_path());
    }
    if let Some(ref raw_vr) = venv_raw_root
        && venv_root.as_deref() != Some(raw_vr.as_path())
    {
        venv_roots.push(raw_vr.as_path());
    }

    let mut external_walk_budget = MAX_EXTERNAL_WALK_FILES;
    let mut recorded_site_dirs: Vec<PathBuf> = Vec::with_capacity(ordered_site_dirs.len());
    for (tag, site_dir) in ordered_site_dirs {
        write_lp(&mut hasher, tag.as_bytes());
        hash_site_dir(
            &mut hasher,
            &site_dir,
            &project_canon,
            &project_roots,
            venv_root.as_deref(),
            &venv_roots,
            env_map,
            &mut repo_index,
            &mut external_walk_budget,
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
        let user_candidates = resolve_user_site_candidates(v, &project_canon, env_map)?;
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
                            &project_roots,
                            venv_root.as_deref(),
                            &venv_roots,
                            env_map,
                            &mut repo_index,
                            &mut external_walk_budget,
                        )?;
                        recorded_site_dirs.push(canon_user);
                    } else {
                        write_lp(&mut hasher, b"user_site:dedup");
                    }
                }
            }
        }
    }

    if let Some(pypath) = env_get(env_map, "PYTHONPATH")
        && !pypath.is_empty()
    {
        write_lp(&mut hasher, b"pythonpath:set");
        hash_pythonpath(
            &mut hasher,
            pypath,
            &project_canon,
            &project_roots,
            &venv_roots,
            &mut repo_index,
            &mut external_walk_budget,
        )?;
    } else {
        write_lp(&mut hasher, b"pythonpath:unset");
    }

    Some(InterpreterEnvFingerprint {
        fingerprint: hasher.finalize().to_hex().to_string(),
        resolved_python_exe: exe_path,
        python_version: py_ver.map(|v| (v.major, v.minor)),
        is_venv,
        user_site_enabled,
        site_dirs: recorded_site_dirs,
    })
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

fn preserve_leaf_canonicalize_parent(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = path.parent()?;
    let canon_parent = clean_canonical_path(fs::canonicalize(parent).ok()?);
    Some(canon_parent.join(file_name))
}

fn locate_pyvenv_cfg(exe_path: &Path) -> Option<Option<(PathBuf, PathBuf, PyvenvCfg)>> {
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
                return Some(Some((canon_root, dir, parsed)));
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

    try_add(prefix.join("Lib").join("site-packages"));
    try_add(prefix.join("lib").join("site-packages"));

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

    if include_debian_dist_packages && prefix == Path::new("/usr") {
        for dir in discover_site_dirs_under_prefix(Path::new("/usr/local"), py_ver, true) {
            if seen.insert(dir.clone()) {
                out.push(dir);
            }
        }
    }

    out
}

fn resolve_user_site_candidates(
    v: PythonVersion,
    project_canon: &Path,
    env_map: &BTreeMap<String, String>,
) -> Option<Vec<PathBuf>> {
    let t = if v.free_threaded { "t" } else { "" };
    let win_tag = format!("Python{}{}{t}", v.major, v.minor);
    let posix_tag = format!("python{}.{}{t}", v.major, v.minor);
    let resolve_base = |raw: &str| -> PathBuf {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            project_canon.join(p)
        }
    };

    if let Some(custom_base) = env_get(env_map, "PYTHONUSERBASE").filter(|s| !s.is_empty()) {
        let base = resolve_base(custom_base);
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
                resolve_base(appdata)
                    .join("Python")
                    .join(win_tag)
                    .join("site-packages"),
            ]);
        }
        if let Some(up) = env_get(env_map, "USERPROFILE").filter(|s| !s.is_empty()) {
            return Some(vec![
                resolve_base(up)
                    .join("AppData")
                    .join("Roaming")
                    .join("Python")
                    .join(win_tag)
                    .join("site-packages"),
            ]);
        }
        return None;
    }

    let home = resolve_base(env_get(env_map, "HOME").filter(|s| !s.is_empty())?);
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

/// Hash the base interpreter executable(s) and shared Python DLL/`libpython` bytes portably across
/// symlink venvs, copy-mode Unix venvs, Windows venvs, and system installs.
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

    add_bin(canon_exe)?;
    if let Some(dir) = canon_exe.parent() {
        add_windows_python_dlls(dir, py_ver, &mut add_bin)?;
    }

    // Probe ALL base prefixes (covering copy-mode Unix venvs whose `canon_exe` stays inside
    // `<venv>/bin`, symlink venvs, and system installs) for Windows DLLs and Unix `libpython`.
    for prefix in collect_base_prefixes(exe_path, canon_exe, pyvenv_cfg) {
        add_windows_python_dlls(&prefix, py_ver, &mut add_bin)?;
        add_unix_libpython(&prefix, py_ver, &mut add_bin)?;
    }
    drop(add_bin);

    let mut hashed_bins: Vec<(String, u64, [u8; 32])> = Vec::with_capacity(bin_targets.len());
    for (name, path) in bin_targets {
        let (len, digest) = hash_file_digest(&path)?;
        hashed_bins.push((name, len, digest));
    }
    // Sort strictly by portable `(name, byte_len, digest)` so worktree paths can never alter
    // ordering when two binaries share a filename (e.g. Windows base vs venv `python.exe`).
    hashed_bins.sort();
    write_lp(hasher, b"interp_bins");
    write_u64(hasher, hashed_bins.len() as u64);
    for (name, len, digest) in hashed_bins {
        write_lp(hasher, name.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }
    Some(())
}

/// Hash the base Python standard library (`Lib`, `DLLs`, `lib/pythonX.Y`, `lib64/pythonX.Y`, and
/// zipped `pythonXY.zip` stdlib archives), excluding `site-packages`/`dist-packages`/`__pycache__`.
///
/// Fails closed (`None`) if an embedded `._pth` override file is present, if stdlib cannot be
/// uniquely identified (e.g. unversioned prefix with multiple `pythonX.Y` dirs), or if zero
/// standard-library files/archives can be found.
fn hash_interpreter_stdlib(
    hasher: &mut blake3::Hasher,
    exe_path: &Path,
    canon_exe: &Path,
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
    py_ver: Option<PythonVersion>,
) -> Option<()> {
    let mut base_prefixes = collect_base_prefixes(exe_path, canon_exe, pyvenv_cfg);
    // In a copy-mode venv, `canon_exe` sits inside `venv_root`, so `collect_base_prefixes` can
    // include `venv_root` itself. CPython loads stdlib from `sys.base_prefix`, not `sys.prefix`.
    if pyvenv_cfg.is_some()
        && let Some(vroot) = venv_root
    {
        base_prefixes.retain(|p| p != vroot);
    }

    if has_embedded_pth_override(exe_path, canon_exe, &base_prefixes)? {
        return None;
    }

    let mut stdlib_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stdlib_zips: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_zips: BTreeSet<PathBuf> = BTreeSet::new();

    for prefix in &base_prefixes {
        discover_stdlib_targets_under_prefix(
            prefix,
            py_ver,
            &mut stdlib_dirs,
            &mut seen_dirs,
            &mut stdlib_zips,
            &mut seen_zips,
        )?;
    }

    if stdlib_dirs.is_empty() && stdlib_zips.is_empty() {
        return None;
    }

    let base_prefix_refs: Vec<&Path> = base_prefixes.iter().map(PathBuf::as_path).collect();
    let normalizer = PortableNormalizer::new(&[], &base_prefix_refs, &[]);
    let mut walk_budget = MAX_STDLIB_WALK_FILES;
    let mut hashed_dir_blobs: Vec<(String, [u8; 32])> = Vec::with_capacity(stdlib_dirs.len());
    let mut total_stdlib_files: usize = 0;

    for (tag, dir) in stdlib_dirs {
        let (file_count, dir_digest) = hash_single_stdlib_dir(&dir, &normalizer, &mut walk_budget)?;
        total_stdlib_files += file_count;
        hashed_dir_blobs.push((tag, dir_digest));
    }

    let mut hashed_zips: Vec<(String, u64, [u8; 32])> = Vec::with_capacity(stdlib_zips.len());
    for (tag, zip_path) in stdlib_zips {
        let (len, digest) = hash_file_digest(&zip_path)?;
        hashed_zips.push((tag, len, digest));
    }

    if total_stdlib_files == 0 && hashed_zips.is_empty() {
        return None;
    }

    // Sort strictly by portable `(tag, digest)` so differing base-prefix mount paths cannot alter
    // ordering across runners/worktrees.
    hashed_dir_blobs.sort();
    hashed_zips.sort();

    write_lp(hasher, b"interp_stdlib");
    write_u64(hasher, hashed_dir_blobs.len() as u64);
    for (tag, digest) in hashed_dir_blobs {
        write_lp(hasher, tag.as_bytes());
        hasher.update(&digest);
    }
    write_u64(hasher, hashed_zips.len() as u64);
    for (tag, len, digest) in hashed_zips {
        write_lp(hasher, tag.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }
    Some(())
}

fn has_embedded_pth_override(
    exe_path: &Path,
    canon_exe: &Path,
    base_prefixes: &[PathBuf],
) -> Option<bool> {
    let mut dirs: Vec<&Path> = Vec::new();
    if let Some(p) = exe_path.parent() {
        dirs.push(p);
    }
    if let Some(p) = canon_exe.parent() {
        dirs.push(p);
    }
    for prefix in base_prefixes {
        dirs.push(prefix.as_path());
    }
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry_res in entries {
            let entry = entry_res.ok()?;
            let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if lower.ends_with("._pth") {
                return Some(true);
            }
        }
    }
    Some(false)
}

fn discover_stdlib_targets_under_prefix(
    prefix: &Path,
    py_ver: Option<PythonVersion>,
    stdlib_dirs: &mut Vec<(String, PathBuf)>,
    seen_dirs: &mut BTreeSet<PathBuf>,
    stdlib_zips: &mut Vec<(String, PathBuf)>,
    seen_zips: &mut BTreeSet<PathBuf>,
) -> Option<()> {
    let mut try_add_dir = |tag: String, cand: PathBuf| -> Option<()> {
        match fs::symlink_metadata(&cand) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Some(()),
            Err(_) => return None,
            Ok(_) => {}
        }
        let canon = clean_canonical_path(fs::canonicalize(&cand).ok()?);
        if canon.is_dir() && seen_dirs.insert(canon.clone()) {
            stdlib_dirs.push((tag, canon));
        }
        Some(())
    };
    let mut try_add_zip = |tag: String, cand: PathBuf| -> Option<()> {
        match fs::symlink_metadata(&cand) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Some(()),
            Err(_) => return None,
            Ok(_) => {}
        }
        let canon = clean_canonical_path(fs::canonicalize(&cand).ok()?);
        if canon.is_file() && seen_zips.insert(canon.clone()) {
            stdlib_zips.push((tag, canon));
        }
        Some(())
    };

    // Windows flat standard library (`<prefix>\Lib` + `<prefix>\DLLs`). Gate on `cfg!(windows)`
    // AND check for flat stdlib contents so case-insensitive macOS APFS never mistakes
    // `<prefix>/lib` (which holds `pythonX.Y/` and shared libs) for Windows `<prefix>\Lib`, and
    // MSYS2 Windows installs (`<prefix>/lib/pythonX.Y`) fall through to the versioned probe below.
    #[cfg(windows)]
    {
        let flat_lib = prefix.join("Lib");
        if is_windows_flat_stdlib_dir(&flat_lib) {
            try_add_dir("Lib".to_owned(), flat_lib)?;
        }
        try_add_dir("DLLs".to_owned(), prefix.join("DLLs"))?;
    }

    // Unix / POSIX versioned standard-library directories (`lib/pythonX.Y`, `lib64/pythonX.Y`).
    for lib_name in ["lib", "lib64"] {
        let lib_dir = prefix.join(lib_name);
        let Ok(entries) = fs::read_dir(&lib_dir) else {
            continue;
        };
        let mut matched: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in entries {
            let entry = entry_res.ok()?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            let parsed = lower
                .strip_prefix("python")
                .or_else(|| lower.strip_prefix("pypy"))
                .filter(|r| r.contains('.'))
                .and_then(parse_version_numbers);
            let Some(dir_ver) = parsed else {
                continue;
            };
            if let Some(target) = py_ver
                && (dir_ver.major != target.major
                    || dir_ver.minor != target.minor
                    || dir_ver.free_threaded != target.free_threaded)
            {
                continue;
            }
            let path = entry.path();
            if path.is_dir() {
                matched.push((format!("{lib_name}/{lower}"), path));
            }
        }
        if py_ver.is_none() && matched.len() > 1 {
            // Multiple versioned stdlib trees present and interpreter version is unknown.
            return None;
        }
        matched.sort_by(|a, b| a.0.cmp(&b.0));
        for (tag, path) in matched {
            try_add_dir(tag, path)?;
        }
    }

    if let Some(v) = py_ver {
        let t = if v.free_threaded { "t" } else { "" };
        let zip_name = format!("python{}{}{t}.zip", v.major, v.minor);
        try_add_zip(format!("zip/{zip_name}"), prefix.join(&zip_name))?;
        try_add_zip(
            format!("lib/zip/{zip_name}"),
            prefix.join("lib").join(&zip_name),
        )?;
        try_add_zip(
            format!("lib64/zip/{zip_name}"),
            prefix.join("lib64").join(&zip_name),
        )?;
    }

    Some(())
}

#[cfg(windows)]
fn is_windows_flat_stdlib_dir(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    if dir.join("site-packages").is_dir() {
        return true;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if (lower.ends_with(".py") || lower.ends_with(".pyc")) && entry.path().is_file() {
            return true;
        }
    }
    false
}

fn hash_single_stdlib_dir(
    stdlib_dir: &Path,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<(usize, [u8; 32])> {
    let mut files_to_hash: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut broken_symlinks: Vec<(String, String)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(stdlib_dir.to_path_buf(), String::new())];

    while let Some((dir, rel_prefix)) = stack.pop() {
        let canon_dir = clean_canonical_path(fs::canonicalize(&dir).ok()?);
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                dir_records.push((rel_prefix, Some(first_rel.clone())));
            }
            continue;
        }
        visited_dirs.insert(canon_dir, rel_prefix.clone());
        if !rel_prefix.is_empty() {
            dir_records.push((rel_prefix.clone(), None));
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

        let mut child_dirs: Vec<(PathBuf, String)> = Vec::new();
        for (name, path) in children {
            if name == "__pycache__" {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            // `site-packages` and `dist-packages` are hashed separately according to
            // `include-system-site-packages` so isolated venvs do not depend on system packages.
            if rel_prefix.is_empty() && (lower == "site-packages" || lower == "dist-packages") {
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = match fs::metadata(&path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    let sym_meta = fs::symlink_metadata(&path).ok()?;
                    if sym_meta.file_type().is_symlink() {
                        let target = fs::read_link(&path).ok()?;
                        let norm_target =
                            normalizer.normalize(&target.to_string_lossy().replace('\\', "/"));
                        broken_symlinks.push((rel, norm_target));
                        continue;
                    }
                    return None;
                }
                Err(_) => return None,
            };
            if meta.is_dir() {
                child_dirs.push((path, rel));
            } else if meta.is_file() {
                if *walk_budget == 0 {
                    return None;
                }
                *walk_budget -= 1;
                let normalize_text = lower.starts_with("_sysconfigdata") && lower.ends_with(".py");
                files_to_hash.push(PendingContentHash {
                    rel,
                    path,
                    normalize_text,
                });
            }
        }
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    dir_records.sort();
    broken_symlinks.sort();
    files_to_hash.sort_by(|a, b| a.rel.cmp(&b.rel));

    let digests = hash_files_parallel(&files_to_hash, normalizer)?;
    let mut dir_hasher = blake3::Hasher::new();
    write_lp(&mut dir_hasher, b"stdlib_tree.v1");
    write_u64(&mut dir_hasher, dir_records.len() as u64);
    for (rel, alias_of) in dir_records {
        write_lp(&mut dir_hasher, rel.as_bytes());
        match alias_of {
            Some(target) => {
                write_lp(&mut dir_hasher, b"alias");
                write_lp(&mut dir_hasher, target.as_bytes());
            }
            None => write_lp(&mut dir_hasher, b"dir"),
        }
    }
    write_u64(&mut dir_hasher, broken_symlinks.len() as u64);
    for (rel, target) in broken_symlinks {
        write_lp(&mut dir_hasher, rel.as_bytes());
        write_lp(&mut dir_hasher, target.as_bytes());
    }
    write_u64(&mut dir_hasher, files_to_hash.len() as u64);
    for (item, (len, digest)) in files_to_hash.iter().zip(digests) {
        write_lp(&mut dir_hasher, item.rel.as_bytes());
        write_u64(&mut dir_hasher, len);
        dir_hasher.update(&digest);
    }

    Some((files_to_hash.len(), *dir_hasher.finalize().as_bytes()))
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
    for rel_lib in [
        "lib",
        "lib64",
        "lib/x86_64-linux-gnu",
        "lib/aarch64-linux-gnu",
    ] {
        let lib_dir = prefix.join(rel_lib);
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

#[derive(Clone)]
struct PendingContentHash {
    rel: String,
    path: PathBuf,
    normalize_text: bool,
}

/// Lazy provider for the exact set of repository-relative `.py` paths indexed by
/// `InMemoryTree::load_from_fs` (respecting `.gitignore`, Git exclude rules, and ignored dirs).
struct RepoIndexCache<'a> {
    project_canon: &'a Path,
    provided: Option<&'a BTreeSet<String>>,
    loaded: Option<BTreeSet<String>>,
}

impl<'a> RepoIndexCache<'a> {
    fn new(project_canon: &'a Path, provided: Option<&'a BTreeSet<String>>) -> Self {
        Self {
            project_canon,
            provided,
            loaded: None,
        }
    }

    fn indexed_py_files(&mut self) -> Option<&BTreeSet<String>> {
        if let Some(p) = self.provided {
            return Some(p);
        }
        if self.loaded.is_none() {
            let tree = InMemoryTree::load_from_fs(self.project_canon).ok()?;
            let set: BTreeSet<String> = tree
                .paths()
                .iter()
                .filter(|p| p.ends_with(".py"))
                .map(|p| normalize_rel_path(p))
                .collect();
            self.loaded = Some(set);
        }
        self.loaded.as_ref()
    }
}

fn is_native_shared_lib(lower: &str) -> bool {
    lower.ends_with(".so")
        || lower.contains(".so.")
        || lower.ends_with(".pyd")
        || lower.ends_with(".dll")
        || lower.ends_with(".dylib")
}

/// Content-verify and hash an entire `site-packages` / `dist-packages` / user-site tree
/// deterministically and portably without blindly trusting install-time `RECORD` hashes.
#[allow(clippy::too_many_arguments)]
fn hash_site_dir(
    hasher: &mut blake3::Hasher,
    site_dir: &Path,
    project_canon: &Path,
    project_roots: &[&Path],
    venv_canon: Option<&Path>,
    venv_roots: &[&Path],
    env_map: &BTreeMap<String, String>,
    repo_index: &mut RepoIndexCache<'_>,
    external_walk_budget: &mut usize,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(project_roots, venv_roots, &[site_dir]);
    let mut top_entries: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in fs::read_dir(site_dir).ok()? {
        let entry = entry_res.ok()?;
        top_entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    top_entries.sort_by(|a, b| a.0.cmp(&b.0));

    // Pass 1: Process `*.dist-info` / `*.egg-info` `direct_url.json` first so editable install
    // targets are hashed and we know whether PEP 660 editable finder `.pth` hooks are backed.
    let mut has_editable_dist = false;
    write_lp(hasher, b"site_direct_urls");
    for (name, path) in &top_entries {
        if !(name.ends_with(".dist-info") || name.ends_with(".egg-info")) {
            continue;
        }
        let meta = fs::metadata(path).ok()?;
        if !meta.is_dir() {
            continue;
        }
        let du_path = path.join("direct_url.json");
        match fs::symlink_metadata(&du_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
            Ok(_) => {
                let raw = fs::read_to_string(&du_path).ok()?;
                write_lp(hasher, name.as_bytes());
                let was_editable = hash_direct_url_json(
                    hasher,
                    &raw,
                    project_canon,
                    venv_canon,
                    site_dir,
                    &normalizer,
                    repo_index,
                    external_walk_budget,
                )?;
                has_editable_dist |= was_editable;
            }
        }
    }

    // Pass 2: Process top-level `.pth` / `.egg-link` files (fail closed on unknown executable
    // lines; resolve plain path lines canonically so symlinks/8.3 paths remain portable).
    write_lp(hasher, b"site_pth_files");
    for (name, path) in &top_entries {
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".pth") || lower.ends_with(".egg-link")) {
            continue;
        }
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            continue;
        }
        let text = fs::read_to_string(path).ok()?;
        write_lp(hasher, name.as_bytes());
        hash_pth_file(
            hasher,
            &text,
            site_dir,
            project_canon,
            venv_canon,
            &normalizer,
            has_editable_dist,
            env_map,
            repo_index,
            external_walk_budget,
        )?;
    }

    // Pass 3: Walk the ENTIRE `site_dir` and content-hash all Python, sourceless bytecode,
    // extension, archive, and distribution metadata files in parallel, while recording every
    // logical directory name and symlink alias before deduplicating canonical traversal.
    let mut files_to_hash: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(site_dir.to_path_buf(), String::new())];
    let mut site_file_budget = MAX_SITE_DIR_FILES;

    while let Some((dir, rel_prefix)) = stack.pop() {
        let canon_dir = clean_canonical_path(fs::canonicalize(&dir).ok()?);
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                dir_records.push((rel_prefix, Some(first_rel.clone())));
            }
            continue;
        }
        visited_dirs.insert(canon_dir, rel_prefix.clone());
        if !rel_prefix.is_empty() {
            dir_records.push((rel_prefix.clone(), None));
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

        let mut child_dirs: Vec<(PathBuf, String)> = Vec::new();
        for (name, path) in children {
            // Skip disposable PEP 3147 bytecode cache directories (`__pycache__/`), while still
            // hashing importable sourceless `.pyc`/`.pyo` modules located outside `__pycache__/`.
            if name == "__pycache__" {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let meta = fs::metadata(&path).ok()?;
            if meta.is_dir() {
                child_dirs.push((path, rel));
            } else if meta.is_file() {
                let is_top_level = rel_prefix.is_empty();
                // Top-level `.pth`/`.egg-link` and `*.dist-info/direct_url.json` are already
                // semantically hashed in Passes 1 & 2 (avoid hashing raw un-canonicalized paths).
                if is_top_level && (lower.ends_with(".pth") || lower.ends_with(".egg-link")) {
                    continue;
                }
                if lower == "direct_url.json"
                    && (rel_prefix.ends_with(".dist-info") || rel_prefix.ends_with(".egg-info"))
                {
                    continue;
                }
                let is_dist_meta = (rel_prefix.ends_with(".dist-info")
                    || rel_prefix.ends_with(".egg-info"))
                    && matches!(
                        name.as_str(),
                        "METADATA"
                            | "PKG-INFO"
                            | "entry_points.txt"
                            | "top_level.txt"
                            | "namespace_packages.txt"
                            | "RECORD"
                    );
                let is_top_egg_info_file = is_top_level && lower.ends_with(".egg-info");
                let is_code_or_ext = lower.ends_with(".py")
                    || lower.ends_with(".pyi")
                    || lower.ends_with(".pyc")
                    || lower.ends_with(".pyo")
                    || is_native_shared_lib(&lower)
                    || lower.ends_with(".egg")
                    || lower.ends_with(".whl")
                    || lower.ends_with(".zip")
                    || lower.ends_with(".pth")
                    || lower.ends_with(".egg-link");

                if is_dist_meta || is_top_egg_info_file || is_code_or_ext {
                    if site_file_budget == 0 {
                        return None;
                    }
                    site_file_budget -= 1;
                    let normalize_text = (is_top_level
                        && (lower.ends_with(".py") || lower.ends_with(".pyi")))
                        || name == "RECORD"
                        || lower.ends_with(".pth")
                        || lower.ends_with(".egg-link");
                    files_to_hash.push(PendingContentHash {
                        rel,
                        path,
                        normalize_text,
                    });
                }
            }
        }
        // Push in reverse so LIFO DFS visits logical directories in deterministic ascending order.
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    dir_records.sort();
    write_lp(hasher, b"site_dirs");
    write_u64(hasher, dir_records.len() as u64);
    for (rel, alias_of) in dir_records {
        write_lp(hasher, rel.as_bytes());
        match alias_of {
            Some(target) => {
                write_lp(hasher, b"alias");
                write_lp(hasher, target.as_bytes());
            }
            None => write_lp(hasher, b"dir"),
        }
    }

    files_to_hash.sort_by(|a, b| a.rel.cmp(&b.rel));
    let digests = hash_files_parallel(&files_to_hash, &normalizer)?;
    write_lp(hasher, b"site_files");
    write_u64(hasher, files_to_hash.len() as u64);
    for (item, (len, digest)) in files_to_hash.iter().zip(digests) {
        write_lp(hasher, item.rel.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }

    Some(())
}

type FileDigest = (u64, [u8; 32]);

/// Hash a slice of files in parallel across worker threads, returning `(byte_len, blake3_digest)`
/// in exact input order or `None` if any file cannot be read.
fn hash_files_parallel(
    items: &[PendingContentHash],
    normalizer: &PortableNormalizer,
) -> Option<Vec<FileDigest>> {
    if items.is_empty() {
        return Some(Vec::new());
    }
    let hash_one = |item: &PendingContentHash| -> Option<FileDigest> {
        if item.normalize_text {
            let bytes = fs::read(&item.path).ok()?;
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let norm = normalizer.normalize(text);
                let digest = blake3::hash(norm.as_bytes());
                return Some((norm.len() as u64, *digest.as_bytes()));
            }
            let digest = blake3::hash(&bytes);
            return Some((bytes.len() as u64, *digest.as_bytes()));
        }
        hash_file_digest(&item.path)
    };

    if items.len() < 64 {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(hash_one(item)?);
        }
        return Some(out);
    }

    let threads = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(4)
        .clamp(1, 8);
    let chunk_size = items.len().div_ceil(threads);
    let mut chunk_results: Vec<Option<Vec<FileDigest>>> = Vec::new();

    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in items.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                let mut local = Vec::with_capacity(chunk.len());
                for item in chunk {
                    local.push(hash_one(item)?);
                }
                Some(local)
            }));
        }
        for h in handles {
            chunk_results.push(h.join().ok().flatten());
        }
    });

    let mut out = Vec::with_capacity(items.len());
    for part in chunk_results {
        out.extend(part?);
    }
    Some(out)
}

/// Returns `Some(is_editable)` on success or `None` on fail-closed error.
#[allow(clippy::too_many_arguments)]
fn hash_direct_url_json(
    hasher: &mut blake3::Hasher,
    raw: &str,
    project_canon: &Path,
    venv_canon: Option<&Path>,
    site_dir: &Path,
    normalizer: &PortableNormalizer,
    repo_index: &mut RepoIndexCache<'_>,
    walk_budget: &mut usize,
) -> Option<bool> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        write_lp(hasher, b"direct_url:raw");
        write_lp(hasher, normalizer.normalize(raw).as_bytes());
        return Some(false);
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
                Some(site_dir),
                project_canon,
                venv_canon,
                normalizer,
                repo_index,
                walk_budget,
            )?;
            return Some(true);
        }
        write_lp(hasher, normalizer.normalize(raw).as_bytes());
        return Some(true);
    }

    if let Some(archive_info) = val.get("archive_info") {
        write_lp(hasher, b"direct_url:archive");
        write_lp(hasher, archive_info.to_string().as_bytes());
        if let Some(u) = url
            && !u.starts_with("file://")
        {
            write_lp(hasher, u.as_bytes());
        }
        return Some(false);
    }
    if let Some(vcs_info) = val.get("vcs_info") {
        write_lp(hasher, b"direct_url:vcs");
        write_lp(hasher, vcs_info.to_string().as_bytes());
        if let Some(u) = url
            && !u.starts_with("file://")
        {
            write_lp(hasher, u.as_bytes());
        }
        return Some(false);
    }

    write_lp(hasher, b"direct_url:other");
    write_lp(hasher, normalizer.normalize(raw).as_bytes());
    Some(false)
}

#[allow(clippy::too_many_arguments)]
fn hash_pth_file(
    hasher: &mut blake3::Hasher,
    text: &str,
    site_dir: &Path,
    project_canon: &Path,
    venv_canon: Option<&Path>,
    normalizer: &PortableNormalizer,
    has_editable_dist: bool,
    env_map: &BTreeMap<String, String>,
    repo_index: &mut RepoIndexCache<'_>,
    walk_budget: &mut usize,
) -> Option<()> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("import ") || trimmed.starts_with("import\t") {
            // Fail closed on arbitrary executable `.pth` lines (e.g. `import sys; sys.path.append(...)`)
            // because their runtime mutations to `sys.path` / `sys.meta_path` cannot be resolved statically.
            if !is_allowed_executable_pth_line(trimmed, site_dir, has_editable_dist, env_map) {
                return None;
            }
            write_lp(hasher, b"pth:exec");
            write_lp(hasher, normalizer.normalize(trimmed).as_bytes());
            continue;
        }
        write_lp(hasher, b"pth:path");
        let target = {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() { p } else { site_dir.join(p) }
        };
        hash_referenced_dir_target(
            hasher,
            &target,
            Some(site_dir),
            project_canon,
            venv_canon,
            normalizer,
            repo_index,
            walk_budget,
        )?;
    }
    Some(())
}

/// Strictly allowlist well-known stdlib/packaging executable `.pth` lines whose side effects are
/// bounded to files already hashed inside `site_dir` (or no-ops when coverage env vars are unset).
/// Any arbitrary executable `.pth` line (such as `import sys; sys.path.append(...)`) fails closed.
fn is_allowed_executable_pth_line(
    trimmed: &str,
    site_dir: &Path,
    has_editable_dist: bool,
    env_map: &BTreeMap<String, String>,
) -> bool {
    // 1. Standard `coverage.py` startup hook (`a1_coverage.pth`): no-op unless COVERAGE_PROCESS_* is set.
    let is_coverage_pth = (trimmed.starts_with("import sys; exec('import os")
        || trimmed.starts_with("import sys; exec(\"import os"))
        && (trimmed.ends_with("coverage.process_startup()')")
            || trimmed.ends_with("coverage.process_startup(slug=\"pth\")')")
            || trimmed.ends_with("coverage.process_startup()\")")
            || trimmed.ends_with("coverage.process_startup(slug='pth')\")"))
        && trimmed.contains("COVERAGE_PROCESS_START")
        && !trimmed.contains("sys.path")
        && !trimmed.contains("meta_path")
        && !trimmed.contains("path_hooks")
        && !trimmed.contains("addsitedir");
    if is_coverage_pth
        && !env_is_non_empty(env_map, "COVERAGE_PROCESS_START")
        && !env_is_non_empty(env_map, "COVERAGE_PROCESS_CONFIG")
    {
        return true;
    }

    // 2. Standard setuptools / virtualenv / pywin32 bootstrap imports (all backed by hashed
    //    modules inside `site_dir` with no external `sys.path` mutations).
    if trimmed == "import _virtualenv" && site_dir.join("_virtualenv.py").is_file() {
        return true;
    }
    if trimmed == "import pywin32_bootstrap"
        && (site_dir.join("pywin32_bootstrap.py").is_file()
            || site_dir
                .join("win32")
                .join("lib")
                .join("pywin32_bootstrap.py")
                .is_file())
    {
        return true;
    }
    if trimmed.starts_with("import os; var = 'SETUPTOOLS_USE_DISTUTILS';")
        && trimmed.ends_with("__import__('_distutils_hack').add_shim()")
        && !trimmed.contains("sys.path")
        && !trimmed.contains("meta_path")
        && !trimmed.contains("addsitedir")
        && site_dir.join("_distutils_hack").is_dir()
    {
        return true;
    }

    // 3. PEP 660 editable finder hooks (`setuptools` / `editables` / `hatchling`), allowed only
    //    when backed by both a hashed finder module in `site_dir` AND an editable `direct_url.json`.
    if has_editable_dist && let Some(mod_name) = trimmed.strip_prefix("import ") {
        let mod_name = mod_name.trim();
        if is_safe_ascii_ident(mod_name)
            && (mod_name.starts_with("_editable_impl_") || mod_name.starts_with("__editable__"))
            && site_dir.join(format!("{mod_name}.py")).is_file()
        {
            return true;
        }
        if let Some((first, second)) = mod_name.split_once(';') {
            let m = first.trim();
            let call = second.trim();
            if is_safe_ascii_ident(m)
                && (m.starts_with("__editable__") || m.starts_with("_editable_impl_"))
                && call == format!("{m}.install()")
                && site_dir.join(format!("{m}.py")).is_file()
            {
                return true;
            }
        }
    }

    false
}

fn is_safe_ascii_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[allow(clippy::too_many_arguments)]
fn hash_referenced_dir_target(
    hasher: &mut blake3::Hasher,
    target: &Path,
    site_dir: Option<&Path>,
    project_canon: &Path,
    venv_canon: Option<&Path>,
    normalizer: &PortableNormalizer,
    repo_index: &mut RepoIndexCache<'_>,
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
    // 1. Inside `site_dir`: already fully content-hashed by `hash_site_dir` Pass 3.
    if let Some(sd) = site_dir
        && canon.is_dir()
        && let Some(rel) = strip_prefix_portable(&canon, sd)
    {
        write_lp(hasher, b"target:site");
        write_lp(hasher, rel.as_bytes());
        return Some(());
    }
    // 2. Inside `venv_canon` (but OUTSIDE `site_dir`, e.g. `<project>/.venv/src/<dep>`):
    //    excluded from both `InMemoryTree` and `site_dir` walk, so ALWAYS content-hash it!
    if let Some(vroot) = venv_canon
        && let Some(rel) = strip_prefix_portable(&canon, vroot)
    {
        write_lp(hasher, b"target:venv");
        write_lp(hasher, rel.as_bytes());
        if canon.is_dir() {
            hash_external_code_dir(hasher, &canon, normalizer, walk_budget)?;
            return Some(());
        }
        if canon.is_file() {
            let len = fs::metadata(&canon).ok()?.len();
            if len > MAX_PYTHONPATH_ARCHIVE_BYTES {
                return None;
            }
            hash_file_streaming(hasher, &canon)?;
            return Some(());
        }
        return None;
    }
    // 3. Inside `project_canon`: verify actual coverage against `InMemoryTree::load_from_fs`
    //    so `.gitignore`-excluded dirs (e.g. `vendor_dep`), hidden/venv/build dirs, and native
    //    shared libraries/sourceless bytecode inside the repo are always content-hashed while
    //    tracked `.py` files keep fine-grained per-test TIA/CAS invalidation!
    if let Some(rel) = strip_prefix_portable(&canon, project_canon) {
        write_lp(hasher, b"target:project");
        write_lp(hasher, rel.as_bytes());
        if canon.is_dir() {
            let indexed = repo_index.indexed_py_files()?;
            hash_uncovered_project_dir(
                hasher,
                &canon,
                project_canon,
                indexed,
                normalizer,
                walk_budget,
            )?;
            return Some(());
        }
        if canon.is_file() {
            let len = fs::metadata(&canon).ok()?.len();
            if len > MAX_PYTHONPATH_ARCHIVE_BYTES {
                return None;
            }
            hash_file_streaming(hasher, &canon)?;
            return Some(());
        }
        return None;
    }
    // 4. External directory or archive outside `project_canon` / `venv_canon` / `site_dir`.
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

/// Fingerprint additional search-path directories (such as `pythonpath` entries from pytest
/// config files or `-o pythonpath=...`) using the same coverage-aware hashing as `.pth`/`PYTHONPATH`.
pub(crate) fn hash_extra_search_paths(
    hasher: &mut blake3::Hasher,
    paths: &[PathBuf],
    project_canon: &Path,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(&[project_canon], &[], &[]);
    let mut repo_index = RepoIndexCache::new(project_canon, indexed_repo_py_files);
    let mut walk_budget = MAX_EXTERNAL_WALK_FILES;
    write_lp(hasher, b"extra_search_paths");
    write_u64(hasher, paths.len() as u64);
    for target in paths {
        hash_referenced_dir_target(
            hasher,
            target,
            None,
            project_canon,
            None,
            &normalizer,
            &mut repo_index,
            &mut walk_budget,
        )?;
    }
    Some(())
}

/// Walk an in-project referenced directory and hash EVERY relevant file NOT covered by
/// `indexed_repo_py_files` (catching `.gitignore`d dirs like `vendor_dep/`, excluded subdirs like
/// `.venv/src/dep` or `build/dep`, sourceless `.pyc`, and native `.dll`/`.so.*`/`.pyd` libraries),
/// without folding tracked repository `.py` files into the global environment fingerprint.
fn hash_uncovered_project_dir(
    hasher: &mut blake3::Hasher,
    root: &Path,
    project_canon: &Path,
    indexed_repo_py_files: &BTreeSet<String>,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<()> {
    let mut files: Vec<PendingContentHash> = Vec::new();
    let mut alias_records: Vec<(String, String)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];
    let is_repo_root = root == project_canon;

    while let Some((dir, rel_prefix)) = stack.pop() {
        let canon_dir = clean_canonical_path(fs::canonicalize(&dir).ok()?);
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                alias_records.push((rel_prefix, first_rel.clone()));
            }
            continue;
        }
        visited_dirs.insert(canon_dir, rel_prefix.clone());

        let mut children: Vec<(String, PathBuf)> = Vec::new();
        for entry_res in fs::read_dir(&dir).ok()? {
            let entry = entry_res.ok()?;
            children.push((
                entry.file_name().to_string_lossy().into_owned(),
                entry.path(),
            ));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs: Vec<(PathBuf, String)> = Vec::new();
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
                if path.join("pyvenv.cfg").is_file() {
                    continue;
                }
                if is_repo_root
                    && rel_prefix.is_empty()
                    && matches!(name.as_str(), "target" | "build" | "dist")
                    && !path.join("__init__.py").is_file()
                {
                    continue;
                }
                child_dirs.push((path, rel));
            } else if meta.is_file() {
                let lower = name.to_ascii_lowercase();
                let is_relevant = lower.ends_with(".py")
                    || lower.ends_with(".pyi")
                    || lower.ends_with(".pyc")
                    || lower.ends_with(".pyo")
                    || lower.ends_with(".pth")
                    || lower.ends_with(".egg-link")
                    || is_native_shared_lib(&lower)
                    || lower == "entry_points.txt"
                    || lower == "metadata"
                    || lower == "pkg-info";
                if !is_relevant {
                    continue;
                }
                // Tracked `.py` files present in `InMemoryTree` are already hashed per-test with
                // symbol-level granularity; only hash files NOT covered by `InMemoryTree`!
                if lower.ends_with(".py")
                    && let Ok(canon_file) = fs::canonicalize(&path).map(clean_canonical_path)
                    && let Some(repo_rel) = strip_prefix_portable(&canon_file, project_canon)
                    && indexed_repo_py_files.contains(&repo_rel)
                {
                    continue;
                }
                if *walk_budget == 0 {
                    return None;
                }
                *walk_budget -= 1;
                let normalize_text = lower.ends_with(".pth") || lower.ends_with(".egg-link");
                files.push(PendingContentHash {
                    rel,
                    path,
                    normalize_text,
                });
            }
        }
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    alias_records.sort();
    write_lp(hasher, b"proj_uncovered");
    write_u64(hasher, alias_records.len() as u64);
    for (rel, target) in alias_records {
        write_lp(hasher, rel.as_bytes());
        write_lp(hasher, target.as_bytes());
    }

    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    let digests = hash_files_parallel(&files, normalizer)?;
    write_u64(hasher, files.len() as u64);
    for (item, (len, digest)) in files.iter().zip(digests) {
        write_lp(hasher, item.rel.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }
    Some(())
}

fn hash_pythonpath(
    hasher: &mut blake3::Hasher,
    pypath: &str,
    project_canon: &Path,
    project_roots: &[&Path],
    venv_roots: &[&Path],
    repo_index: &mut RepoIndexCache<'_>,
    walk_budget: &mut usize,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(project_roots, venv_roots, &[]);
    for raw_entry in std::env::split_paths(pypath) {
        if raw_entry.as_os_str().is_empty() {
            write_lp(hasher, b"pp:cwd");
            continue;
        }
        let resolved = if raw_entry.is_absolute() {
            raw_entry
        } else {
            project_canon.join(raw_entry)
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
                if let Some(rel) = strip_prefix_portable(&canon, project_canon) {
                    write_lp(hasher, b"pp:project");
                    write_lp(hasher, rel.as_bytes());
                    if canon.is_dir() {
                        let indexed = repo_index.indexed_py_files()?;
                        hash_uncovered_project_dir(
                            hasher,
                            &canon,
                            project_canon,
                            indexed,
                            &normalizer,
                            walk_budget,
                        )?;
                    } else if canon.is_file() {
                        let len = fs::metadata(&canon).ok()?.len();
                        if len > MAX_PYTHONPATH_ARCHIVE_BYTES {
                            return None;
                        }
                        hash_file_streaming(hasher, &canon)?;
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

fn hash_external_code_dir(
    hasher: &mut blake3::Hasher,
    root: &Path,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<()> {
    let mut files: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];

    while let Some((dir, rel_prefix)) = stack.pop() {
        let canon_dir = clean_canonical_path(fs::canonicalize(&dir).ok()?);
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                dir_records.push((rel_prefix, Some(first_rel.clone())));
            }
            continue;
        }
        visited_dirs.insert(canon_dir, rel_prefix.clone());
        if !rel_prefix.is_empty() {
            dir_records.push((rel_prefix.clone(), None));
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

        let mut child_dirs: Vec<(PathBuf, String)> = Vec::new();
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
                if path.join("pyvenv.cfg").is_file() {
                    continue;
                }
                if rel_prefix.is_empty()
                    && matches!(name.as_str(), "target" | "build" | "dist")
                    && !path.join("__init__.py").is_file()
                {
                    continue;
                }
                child_dirs.push((path, rel));
            } else if meta.is_file() {
                let lower = name.to_ascii_lowercase();
                if lower.ends_with(".py")
                    || lower.ends_with(".pyi")
                    || lower.ends_with(".pyc")
                    || lower.ends_with(".pyo")
                    || lower.ends_with(".pth")
                    || lower.ends_with(".egg-link")
                    || is_native_shared_lib(&lower)
                    || lower == "entry_points.txt"
                    || lower == "metadata"
                    || lower == "pkg-info"
                {
                    if *walk_budget == 0 {
                        return None;
                    }
                    *walk_budget -= 1;
                    let normalize_text = lower.ends_with(".pth") || lower.ends_with(".egg-link");
                    files.push(PendingContentHash {
                        rel,
                        path,
                        normalize_text,
                    });
                }
            }
        }
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    dir_records.sort();
    write_lp(hasher, b"ext_dirs");
    write_u64(hasher, dir_records.len() as u64);
    for (rel, alias_of) in dir_records {
        write_lp(hasher, rel.as_bytes());
        match alias_of {
            Some(target) => {
                write_lp(hasher, b"alias");
                write_lp(hasher, target.as_bytes());
            }
            None => write_lp(hasher, b"dir"),
        }
    }

    files.sort_by(|a, b| a.rel.cmp(&b.rel));
    let digests = hash_files_parallel(&files, normalizer)?;
    write_u64(hasher, files.len() as u64);
    for (item, (len, digest)) in files.iter().zip(digests) {
        write_lp(hasher, item.rel.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }
    Some(())
}

pub(crate) fn strip_prefix_portable(path: &Path, base: &Path) -> Option<String> {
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

fn hash_file_digest(path: &Path) -> Option<(u64, [u8; 32])> {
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
    Some((total, *file_hasher.finalize().as_bytes()))
}

fn hash_file_streaming(hasher: &mut blake3::Hasher, path: &Path) -> Option<()> {
    let (total, digest) = hash_file_digest(path)?;
    write_u64(hasher, total);
    hasher.update(&digest);
    Some(())
}

pub(crate) fn env_get<'a>(env_map: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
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

        let base_stdlib = if cfg!(windows) {
            base_dir.join("Lib")
        } else {
            base_dir.join("lib").join("python3.12")
        };
        write_file(
            &base_stdlib.join("colorsys.py"),
            format!("def rgb_to_yiq(r, g, b): return (r, g, b)  # {version}\n").as_bytes(),
        );
        let base_site = base_stdlib.join("site-packages");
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
            b"pytest/__init__.py,sha256=abc,10\npytest/submod.py,sha256=def,10\n",
        );
        write_file(
            &venv_site.join("pytest").join("__init__.py"),
            b"__version__ = '8.3.4'\n",
        );
        write_file(&venv_site.join("pytest").join("submod.py"), b"VAL = 1\n");

        (exe_path, venv_site)
    }

    #[test]
    fn portable_across_worktrees_and_invalidates_on_pytest11_and_submodule_edits() {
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

        // Editing a submodule inside a wheel-recorded package (without changing RECORD) MUST invalidate!
        write_file(&site1.join("pytest").join("submod.py"), b"VAL = 2\n");
        let fp1_submod =
            compute_interpreter_env_fingerprint(&wt1, &exe1.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp1.fingerprint, fp1_submod.fingerprint,
            "editing an installed submodule must invalidate CAS env fingerprint even if RECORD is unchanged"
        );

        // Dropping a new unrecorded module inside an existing recorded package MUST invalidate!
        write_file(&site1.join("pytest").join("extra.py"), b"EXTRA = True\n");
        let fp1_extra =
            compute_interpreter_env_fingerprint(&wt1, &exe1.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp1_submod.fingerprint, fp1_extra.fingerprint,
            "adding an unrecorded submodule must invalidate CAS env fingerprint"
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
            fp1_extra.fingerprint, fp1_plugin.fingerprint,
            "adding a [pytest11] entry point must invalidate CAS env fingerprint"
        );
    }

    #[test]
    fn executable_pth_lines_fail_closed_unless_explicitly_allowlisted() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let env = BTreeMap::new();

        // Standard coverage startup `.pth` hook is allowed when COVERAGE_PROCESS_* is unset.
        write_file(
            &venv_site.join("a1_coverage.pth"),
            b"import sys; exec('import os\\nif os.getenv(\"COVERAGE_PROCESS_START\"): import coverage; coverage.process_startup()')\n",
        );
        assert!(
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).is_some(),
            "standard coverage.py .pth hook should succeed when COVERAGE_PROCESS_START is unset"
        );

        // Arbitrary executable `.pth` modifying sys.path MUST fail closed (`None`)!
        write_file(
            &venv_site.join("dynamic_inject.pth"),
            b"import sys; sys.path.append('/tmp/external_site_packages')\n",
        );
        assert!(
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).is_none(),
            "executable .pth lines mutating sys.path must fail closed"
        );
    }

    #[test]
    fn copy_mode_unix_venv_hashes_base_libpython_shared_library() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py314");
        let repo = tmp.path().join("repo");
        let venv = repo.join(".venv");
        fs::create_dir_all(repo.join("src")).unwrap();

        let base_bin = base_dir.join("bin").join("python3.14");
        let base_lib = base_dir.join("lib").join("libpython3.14.so.1.0");
        write_file(&base_bin, b"base-bin-3.14");
        make_executable(&base_bin);
        write_file(&base_lib, b"libpython-v1");
        write_file(
            &base_dir.join("lib").join("python3.14").join("colorsys.py"),
            b"def rgb_to_yiq(r, g, b): return (r, g, b)\n",
        );

        // Copy-mode venv: `<venv>/bin/python` is a regular file (NOT a symlink), no libpython in venv.
        let venv_exe = venv.join("bin").join("python");
        write_file(&venv_exe, b"copied-launcher-3.14");
        make_executable(&venv_exe);
        let venv_site = venv.join("lib").join("python3.14").join("site-packages");
        fs::create_dir_all(&venv_site).unwrap();
        write_file(&venv_site.join("mod.py"), b"X = 1\n");
        write_file(
            &venv.join("pyvenv.cfg"),
            format!(
                "home = {}\nimplementation = CPython\nversion_info = 3.14.0\ninclude-system-site-packages = false\n",
                base_bin.parent().unwrap().display()
            )
            .as_bytes(),
        );

        let env = BTreeMap::new();
        let fp1 = compute_interpreter_env_fingerprint(&repo, &venv_exe.to_string_lossy(), &env)
            .expect("fp1");

        // Updating the base installation's `libpython3.14.so.1.0` MUST invalidate the fingerprint!
        write_file(&base_lib, b"libpython-v2-patched");
        let fp2 = compute_interpreter_env_fingerprint(&repo, &venv_exe.to_string_lossy(), &env)
            .expect("fp2");
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "copy-mode venv must hash base libpython shared library"
        );
    }

    #[test]
    fn relative_python_exe_resolves_against_project_root_before_cwd() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, site) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let rel_exe = if cfg!(windows) {
            ".venv\\Scripts\\python.exe"
        } else {
            ".venv/bin/python"
        };
        let env = BTreeMap::new();

        let fp_rel = compute_interpreter_env_fingerprint(&repo, rel_exe, &env)
            .expect("relative python_exe resolves inside project_root");
        let fp_abs = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env)
            .expect("absolute python_exe");
        assert_eq!(fp_rel.fingerprint, fp_abs.fingerprint);
        assert_eq!(
            clean_canonical_path(fp_rel.resolved_python_exe),
            clean_canonical_path(fp_abs.resolved_python_exe)
        );

        // Mutating the project's venv changes the fingerprint computed from the relative path.
        write_file(&site.join("project_only.py"), b"P = 1\n");
        let fp_rel2 = compute_interpreter_env_fingerprint(&repo, rel_exe, &env).unwrap();
        assert_ne!(fp_rel.fingerprint, fp_rel2.fingerprint);
    }

    #[test]
    fn python_safepath_keeps_user_site_enabled_while_pythonnousersite_disables_it() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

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

        let mut env = BTreeMap::new();
        env.insert("PYTHONHOME".to_owned(), "/custom/python".to_owned());
        assert!(
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).is_none(),
            "non-empty PYTHONHOME must fail closed"
        );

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

        write_file(&external_pkg.join("ext_mod.py"), b"VAL = 2\n");
        let fp2 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).expect("fp2");
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "editing an external .pth target must invalidate CAS env fingerprint"
        );

        let mut env_opt = BTreeMap::new();
        env_opt.insert("PYTHONOPTIMIZE".to_owned(), "1".to_owned());
        let fp3 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_opt)
            .expect("fp3");
        assert_ne!(
            fp2.fingerprint, fp3.fingerprint,
            "PYTHONOPTIMIZE=1 must invalidate CAS env fingerprint"
        );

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

    #[test]
    fn editable_target_inside_venv_src_is_content_hashed() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let venv = repo.join(".venv");
        let (exe, venv_site) = create_mock_venv(&venv, &base_dir, &repo, false, "3.12.8");
        let venv_dep_src = venv.join("src").join("dep_pkg");
        write_file(&venv_dep_src.join("dep.py"), b"V = 1\n");
        write_file(
            &venv_site.join("dep_pkg.pth"),
            format!("{}\n", venv_dep_src.display()).as_bytes(),
        );

        let env = BTreeMap::new();
        let fp1 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        // Editing `<project>/.venv/src/dep_pkg/dep.py` MUST invalidate even though `.venv` is
        // inside `project_root` and excluded from `InMemoryTree` and `site-packages` walks.
        write_file(&venv_dep_src.join("dep.py"), b"V = 2\n");
        let fp2 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "editing editable source under <project>/.venv/src must invalidate CAS fingerprint"
        );
    }

    #[test]
    fn relative_pythonuserbase_resolves_against_project_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, _) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, true, "3.12.8");
        let mut env = BTreeMap::new();
        env.insert("PYTHONUSERBASE".to_owned(), "build/userbase".to_owned());

        let fp_before =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        let user_site = if cfg!(windows) {
            repo.join("build/userbase/Python312/site-packages")
        } else {
            repo.join("build/userbase/lib/python3.12/site-packages")
        };
        write_file(&user_site.join("rel_user_mod.py"), b"U = 1\n");

        let fp_after =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp_before.fingerprint, fp_after.fingerprint,
            "relative PYTHONUSERBASE must resolve against project_root"
        );
    }

    #[test]
    fn sourceless_pyc_outside_pycache_invalidates_while_pycache_is_ignored() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        write_file(&venv_site.join("compiled_only.pyc"), b"pyc-v1");
        let env = BTreeMap::new();

        let fp1 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        // Disposable `__pycache__` entries must be ignored.
        write_file(
            &venv_site.join("__pycache__").join("pytest.cpython-312.pyc"),
            b"cached-bytecode",
        );
        let fp_pycache =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_eq!(
            fp1.fingerprint, fp_pycache.fingerprint,
            "__pycache__ bytecode caches must not perturb the fingerprint"
        );

        // Replacing importable sourceless `.pyc` outside `__pycache__` MUST invalidate!
        write_file(&venv_site.join("compiled_only.pyc"), b"pyc-v2");
        let fp_edited =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp1.fingerprint, fp_edited.fingerprint,
            "modifying sourceless .pyc outside __pycache__ must invalidate CAS fingerprint"
        );

        // Deleting sourceless `.pyc` MUST invalidate!
        fs::remove_file(venv_site.join("compiled_only.pyc")).unwrap();
        let fp_deleted =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp_edited.fingerprint, fp_deleted.fingerprint,
            "deleting sourceless .pyc must invalidate CAS fingerprint"
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_package_alias_removal_invalidates_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let real_pkg = venv_site.join("z_real");
        write_file(&real_pkg.join("__init__.py"), b"X = 1\n");
        let alias_before = venv_site.join("b_alias");
        let alias_after = venv_site.join("zz_alias");
        std::os::unix::fs::symlink(&real_pkg, &alias_before).unwrap();
        std::os::unix::fs::symlink(&real_pkg, &alias_after).unwrap();

        let env = BTreeMap::new();
        let fp_both =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        fs::remove_file(&alias_after).unwrap();
        let fp_no_after =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp_both.fingerprint, fp_no_after.fingerprint,
            "removing a later-sorting package directory symlink alias must invalidate fingerprint"
        );

        fs::remove_file(&alias_before).unwrap();
        let fp_none =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp_no_after.fingerprint, fp_none.fingerprint,
            "removing an earlier-sorting package directory symlink alias must invalidate fingerprint"
        );
    }

    #[test]
    fn gitignored_in_project_editable_and_pythonpath_targets_are_content_hashed() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        // Initialize `.git` + `.gitignore` so `InMemoryTree::load_from_fs` ignores `vendor_dep/`.
        fs::create_dir_all(repo.join(".git")).unwrap();
        write_file(&repo.join(".gitignore"), b"vendor_dep/\n");
        write_file(&repo.join("src/app.py"), b"APP = 1\n");
        write_file(&repo.join("vendor_dep/mod.py"), b"V = 1\n");

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        write_file(
            &venv_site.join("vendor.pth"),
            format!("{}\n", repo.join("vendor_dep").display()).as_bytes(),
        );

        let env = BTreeMap::new();
        let fp1 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        // Editing tracked `src/app.py` (indexed by `InMemoryTree`) must NOT change the global env fp.
        write_file(&repo.join("src/app.py"), b"APP = 2\n");
        let fp_tracked =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_eq!(
            fp1.fingerprint, fp_tracked.fingerprint,
            "tracked repo files covered by InMemoryTree should keep global env_fp stable"
        );

        // Editing `.gitignore`d `vendor_dep/mod.py` MUST invalidate the `.pth` fingerprint!
        write_file(&repo.join("vendor_dep/mod.py"), b"V = 2\n");
        let fp_ignored =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp1.fingerprint, fp_ignored.fingerprint,
            "editing a gitignored in-project .pth target must invalidate CAS env fingerprint"
        );

        // Same check for `PYTHONPATH=vendor_dep` (without `.pth`).
        fs::remove_file(venv_site.join("vendor.pth")).unwrap();
        let mut env_pp = BTreeMap::new();
        env_pp.insert("PYTHONPATH".to_owned(), "vendor_dep".to_owned());
        let fp_pp1 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_pp).unwrap();
        write_file(&repo.join("vendor_dep/mod.py"), b"V = 3\n");
        let fp_pp2 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env_pp).unwrap();
        assert_ne!(
            fp_pp1.fingerprint, fp_pp2.fingerprint,
            "editing a gitignored in-project PYTHONPATH target must invalidate CAS env fingerprint"
        );
    }

    #[test]
    fn bundled_dll_and_versioned_so_libraries_invalidate_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        write_file(&venv_site.join("nativepkg/__init__.py"), b"pass\n");
        write_file(&venv_site.join("nativepkg/libdep.so.1"), b"elf-v1");
        write_file(&venv_site.join("nativepkg/helper.dll"), b"pe-v1");

        let env = BTreeMap::new();
        let fp1 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        write_file(&venv_site.join("nativepkg/libdep.so.1"), b"elf-v2");
        let fp2 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "replacing a versioned shared object (*.so.1) must invalidate CAS env fingerprint"
        );

        write_file(&venv_site.join("nativepkg/helper.dll"), b"pe-v2");
        let fp3 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            fp2.fingerprint, fp3.fingerprint,
            "replacing a bundled DLL (*.dll) must invalidate CAS env fingerprint"
        );
    }

    #[test]
    fn modifying_stdlib_file_invalidates_fingerprint_and_missing_stdlib_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, _venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let stdlib_mod = if cfg!(windows) {
            base_dir.join("Lib").join("colorsys.py")
        } else {
            base_dir.join("lib").join("python3.12").join("colorsys.py")
        };
        let env = BTreeMap::new();

        let fp1 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env)
            .expect("fp1 with stdlib");
        write_file(
            &stdlib_mod,
            b"def rgb_to_yiq(r, g, b): return (b, g, r)  # patched\n",
        );
        let fp2 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env)
            .expect("fp2 after stdlib edit");
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "modifying a Python standard-library module must invalidate interpreter fingerprint"
        );

        // Removing all stdlib files must fail closed (`None`) rather than silently omitting stdlib.
        fs::remove_file(&stdlib_mod).unwrap();
        assert!(
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).is_none(),
            "interpreter with missing/empty stdlib must fail closed"
        );
    }

    #[test]
    fn relative_python_exe_and_relative_path_entries_resolve_strictly_against_project_root() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (project_exe, _) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let bin_name = if cfg!(windows) {
            "python.exe"
        } else {
            "python"
        };
        let rel_dir = if cfg!(windows) {
            ".venv\\Scripts"
        } else {
            ".venv/bin"
        };

        // 1. Bare python name with relative PATH entry resolves inside `project_root`, NOT CWD.
        let mut env_rel_path = BTreeMap::new();
        env_rel_path.insert("PATH".to_owned(), rel_dir.to_owned());
        let resolved = resolve_python_exe_for_project(bin_name, &repo, &env_rel_path)
            .expect("relative PATH entry must resolve against project_root");
        assert_eq!(
            clean_canonical_path(resolved),
            preserve_leaf_canonicalize_parent(&project_exe).unwrap()
        );

        // 2. Relative slash-containing python_exe and relative PATH entries missing from
        //    `project_root` MUST return None even when an identical relative path IS an actual
        //    executable inside the caller's process CWD (tested via `current_exe` relative to CWD).
        let cwd = std::env::current_dir().unwrap();
        let cur_exe = std::env::current_exe().unwrap();
        if let Ok(rel_exe) = cur_exe.strip_prefix(&cwd) {
            let rel_exe_str = rel_exe.to_string_lossy();
            assert!(
                resolve_python_exe_for_project(&rel_exe_str, &repo, &BTreeMap::new()).is_none(),
                "relative python_exe missing from project_root must fail closed without checking caller CWD"
            );
            if let (Some(rel_parent), Some(exe_name)) = (rel_exe.parent(), rel_exe.file_name()) {
                let parent_str = if rel_parent.as_os_str().is_empty() {
                    ".".to_owned()
                } else {
                    rel_parent.to_string_lossy().into_owned()
                };
                let mut env_cwd_probe = BTreeMap::new();
                env_cwd_probe.insert("PATH".to_owned(), parent_str);
                assert!(
                    resolve_python_exe_for_project(
                        &exe_name.to_string_lossy(),
                        &repo,
                        &env_cwd_probe
                    )
                    .is_none(),
                    "relative PATH entry must inspect project_root, never caller CWD"
                );
            }
        }
    }
}
