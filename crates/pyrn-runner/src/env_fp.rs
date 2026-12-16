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

mod editable;
mod plugin_inventory;

use crate::isolation::clean_canonical_path;
pub use plugin_inventory::verified_empty_pytest_plugins;
use pyrn_core::config::PyrnConfig;
use pyrn_core::tree::{InMemoryTree, TreeSource, normalize_rel_path};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

// Earlier workers could omit import-time inputs. Keep those cache rows out
// of both execution and collection lookups under the new observer.
const DOMAIN_INTERP_ENV_FP: &[u8] = b"pyrn.interp-env.v4";

/// Binary magic header for the persistent stat cache (`stat_<kind>_<hash>.bin`).
const ENV_FP_STAT_CACHE_MAGIC: &[u8; 8] = b"PYRNFP02";

/// Whether the persistent stat cache is enabled on this platform.
///
/// - On Unix, POSIX `(size, mtime_ns, ctime_ns, dev, ino)` updates `ctime` unconditionally on
///   in-place writes even when `mtime` is restored via `utime`/`shutil.copy2`.
/// - On Windows, only local NTFS file handles supplying ChangeTime and a
///   volume-qualified file ID are eligible. Never substitute creation time.
const HAS_PERSISTENT_STAT_CACHE: bool = cfg!(any(unix, windows));

/// Maximum entries accepted when loading a stat cache file from disk.
const MAX_STAT_CACHE_ENTRIES: usize = 250_000;

/// Minimum age (2 seconds) before a file's `(size, mtime_ns)` stat entry may be trusted or
/// persisted, preventing same-second mtime aliasing on coarse or fast edits.
const MTIME_RECENCY_GUARD_NS: i128 = 2_000_000_000;

/// Cap on in-process cached stat tables to keep daemon/test memory bounded.
const MAX_MEM_STAT_CACHE_ROOTS: usize = 32;

/// Cap on in-process cached interpreter probe entries.
const MAX_MEM_PROBE_CACHE_ENTRIES: usize = 32;

/// Schema version for persistent interpreter layout probe cache files.
const PROBE_CACHE_SCHEMA_VERSION: u32 = 1;

/// Maximum files hashed inside a single `site-packages` / `dist-packages` tree.
const MAX_SITE_DIR_FILES: usize = 200_000;

/// Maximum files hashed across Python standard-library directories (`Lib`, `DLLs`, `lib/pythonX.Y`).
const MAX_STDLIB_WALK_FILES: usize = 32_768;

/// Maximum files hashed when walking external `.pth` / editable / `PYTHONPATH` directories.
const MAX_EXTERNAL_WALK_FILES: usize = 16_000;

/// Maximum byte size for a single `.zip`/`.egg`/`.whl` entry on `PYTHONPATH` or `.pth`.
const MAX_PYTHONPATH_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024;

/// Maximum byte size for a single non-`.py` package data/asset file hashed inside an external
/// `.pth` editable package or `<venv>/src/` checkout (`R2-06`).
const MAX_EXTERNAL_DATA_FILE_BYTES: u64 = 4 * 1024 * 1024;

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

/// Reserved per-request setting for a nested invocation. The daemon already
/// compares run overrides before reusing a pool. Never inherit this key from
/// the host or pass it to test code as a process environment variable.
pub const INVOCATION_DIR_KEY: &str = "PYRN_INVOCATION_DIR";

/// Inputs the interpreter and native libraries may consume before a Python
/// environment read can be observed. Share the digest between cache keys and
/// impact selection. Do not persist paths or locale values in trace files.
pub(crate) fn ambient_runtime_fingerprint(env_map: &BTreeMap<String, String>) -> String {
    let mut entries = Vec::new();
    for (key, value) in env_map {
        #[cfg(windows)]
        let key = key.to_ascii_uppercase();
        let key = key.as_str();
        if key.starts_with("LC_")
            || key.starts_with("XDG_")
            || matches!(
                key,
                INVOCATION_DIR_KEY
                    | "TZ"
                    | "TZDIR"
                    | "LANG"
                    | "LANGUAGE"
                    | "HOME"
                    | "SSL_CERT_FILE"
                    | "SSL_CERT_DIR"
                    | "REQUESTS_CA_BUNDLE"
                    | "CURL_CA_BUNDLE"
                    // Only the caller's value is stable. Generated per-worker
                    // ranges are intentionally absent from the ambient map.
                    | "DJANGO_LIVE_TEST_SERVER_ADDRESS"
                    | "DJANGO_SETTINGS_MODULE"
                    | "PYTHONUTF8"
                    | "PYTHONIOENCODING"
                    | "PYTHONWARNDEFAULTENCODING"
                    | "PYTHONCASEOK"
                    | "PYTHON_CPU_COUNT"
                    | "PYTHONASYNCIODEBUG"
                    | "PYTHONMALLOC"
                    | "PYTHONLEGACYWINDOWSSTDIO"
            )
            || cfg!(windows)
                && matches!(
                    key,
                    "USERPROFILE" | "HOMEDRIVE" | "HOMEPATH" | "APPDATA" | "LOCALAPPDATA"
                )
        {
            entries.push((key.to_owned(), value));
        }
    }
    // Case folding on Windows can change the ordering of the original map.
    entries.sort_unstable();
    let mut h = blake3::Hasher::new();
    // Earlier workers forced UTF-8 when unset and overrode the caller's
    // Django address. Their traces and results cannot be reused.
    write_lp(&mut h, b"pyrn.ambient-runtime.v4");
    for (key, value) in entries {
        write_lp(&mut h, key.as_bytes());
        write_lp(&mut h, value.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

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

pub(crate) struct InterpreterFingerprintEvidence {
    pub(crate) interpreter: InterpreterEnvFingerprint,
    /// The fingerprint authorizes only Verify results for declared output paths.
    pub(crate) scoped_verify_results: bool,
    /// Startup can observe project inputs before tracing begins.
    pub(crate) opaque_startup: bool,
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

    /// Stable non-zero tag identifying this normalizer's replacement rules so stat-cached
    /// `normalize_text` entries never collide across differing project/venv/site roots.
    fn cache_tag(&self) -> u64 {
        let mut h = blake3::Hasher::new();
        write_lp(&mut h, b"pyrn.normalizer-tag.v1");
        write_u64(&mut h, self.replacements.len() as u64);
        for (needle, search_key, replacement) in &self.replacements {
            write_lp(&mut h, needle.as_bytes());
            write_lp(&mut h, search_key.as_bytes());
            write_lp(&mut h, replacement.as_bytes());
        }
        let digest = h.finalize();
        let bytes = digest.as_bytes();
        let tag = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        if tag == 0 { 1 } else { tag }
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
    let cache_dir = default_env_fp_cache_dir();
    compute_interpreter_env_fingerprint_with_cache_dir(
        project_root,
        python_exe,
        env_map,
        indexed_repo_py_files,
        Some(&cache_dir),
    )
}

/// Like [`compute_interpreter_env_fingerprint_with_indexed_files`], allowing callers or tests to
/// direct the persistent stat and interpreter-probe cache to an explicit directory, or pass `None`
/// to compute a purely uncached reference digest.
#[must_use]
pub fn compute_interpreter_env_fingerprint_with_cache_dir(
    project_root: &Path,
    python_exe: &str,
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
    stat_cache_dir: Option<&Path>,
) -> Option<InterpreterEnvFingerprint> {
    compute_interpreter_fingerprint(
        project_root,
        python_exe,
        env_map,
        indexed_repo_py_files,
        stat_cache_dir,
        None,
    )
    .map(|evidence| evidence.interpreter)
}

pub(crate) fn compute_interpreter_fingerprint_for_verify_results(
    project_root: &Path,
    python_exe: &str,
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
    verified_outputs: &BTreeSet<String>,
) -> Option<InterpreterFingerprintEvidence> {
    let cache_dir = default_env_fp_cache_dir();
    compute_interpreter_fingerprint(
        project_root,
        python_exe,
        env_map,
        indexed_repo_py_files,
        Some(&cache_dir),
        (!verified_outputs.is_empty()).then_some(verified_outputs),
    )
}

fn compute_interpreter_fingerprint(
    project_root: &Path,
    python_exe: &str,
    env_map: &BTreeMap<String, String>,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
    stat_cache_dir: Option<&Path>,
    verified_outputs: Option<&BTreeSet<String>>,
) -> Option<InterpreterFingerprintEvidence> {
    if env_is_non_empty(env_map, "PYTHONHOME") {
        return None;
    }

    let cache_ctx = StatCacheContext::new(stat_cache_dir);
    let project_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut repo_index = RepoIndexCache::new(&project_canon, indexed_repo_py_files);
    repo_index.verify_output_paths = verified_outputs;
    let mut project_roots: Vec<&Path> = vec![project_canon.as_path()];
    if project_root != project_canon.as_path() {
        project_roots.push(project_root);
    }

    let exe_path = resolve_python_exe_for_project(python_exe, &project_canon, env_map)?;
    let exe_is_app_exec_alias = is_windows_app_exec_alias(&exe_path);
    let canon_exe = if exe_is_app_exec_alias {
        exe_path.clone()
    } else {
        clean_canonical_path(fs::canonicalize(&exe_path).ok()?)
    };
    let (venv_root, venv_raw_root, pyvenv_cfg, pyvenv_cfg_hash) =
        match locate_pyvenv_cfg(&exe_path)? {
            Some(located) => (
                Some(located.canon_root),
                Some(located.raw_root),
                Some(located.cfg),
                Some(located.cfg_hash),
            ),
            None => (None, None, None, None),
        };

    let is_venv = venv_root.is_some();
    let include_system_site = pyvenv_cfg
        .as_ref()
        .is_some_and(|c| c.include_system_site_packages);

    let mut py_ver = detect_python_version(
        &exe_path,
        &canon_exe,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
    );

    let static_base_prefixes = collect_base_prefixes(&exe_path, &canon_exe, pyvenv_cfg.as_ref());
    let home_has_app_exec_alias = pyvenv_cfg
        .as_ref()
        .and_then(|c| c.home.as_deref())
        .is_some_and(dir_has_windows_app_exec_alias);

    // Zero-subprocess fast path for normal interpreters; fall back to a cached isolated interpreter
    // probe only when the executable or `pyvenv.cfg` `home` is a Windows Store AppExecAlias or when
    // static prefix inspection finds no stdlib (unless an embedded `._pth` override already forces
    // fail-closed).
    let static_has_embedded_pth = {
        let mut pfx = static_base_prefixes.clone();
        if pyvenv_cfg.is_some()
            && let Some(ref vroot) = venv_root
        {
            pfx.retain(|p| p != vroot);
        }
        has_embedded_pth_override(&exe_path, &canon_exe, &pfx)?
    };
    if static_has_embedded_pth {
        return None;
    }

    let needs_probe = exe_is_app_exec_alias
        || home_has_app_exec_alias
        || !has_any_static_stdlib(
            venv_root.as_deref(),
            pyvenv_cfg.as_ref(),
            &static_base_prefixes,
            py_ver,
        );

    let probed = if needs_probe {
        probe_interpreter_layout_cached(
            &exe_path,
            venv_root.as_deref(),
            pyvenv_cfg.as_ref(),
            pyvenv_cfg_hash.as_ref(),
            stat_cache_dir,
        )
    } else {
        None
    };

    if py_ver.is_none()
        && let Some(ref p) = probed
    {
        py_ver = p.python_version();
    }

    let all_base_prefixes = merge_base_prefixes(&static_base_prefixes, probed.as_ref());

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

    write_lp(&mut hasher, ambient_runtime_fingerprint(env_map).as_bytes());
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
        exe_is_app_exec_alias,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
        &all_base_prefixes,
        probed.as_ref(),
        py_ver,
        &cache_ctx,
    )?;
    hash_interpreter_stdlib(
        &mut hasher,
        &exe_path,
        &canon_exe,
        venv_root.as_deref(),
        pyvenv_cfg.as_ref(),
        &all_base_prefixes,
        probed.as_ref(),
        py_ver,
        &mut repo_index,
        &cache_ctx,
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
        let mut found_system = false;
        for prefix in &all_base_prefixes {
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
            &cache_ctx,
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
        let mut user_candidates = resolve_user_site_candidates(v, &project_canon, env_map)?;
        if !env_is_non_empty(env_map, "PYTHONUSERBASE")
            && let Some(probed_user_site) = probed.as_ref().and_then(|p| p.user_site.as_ref())
            && !user_candidates.iter().any(|c| c == probed_user_site)
        {
            user_candidates.push(probed_user_site.clone());
        }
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
                            &cache_ctx,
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
            &cache_ctx,
        )?;
    } else {
        write_lp(&mut hasher, b"pythonpath:unset");
    }

    let opaque_startup = repo_index.possible_startup_customization
        || repo_index
            .pytest_override_paths
            .iter()
            .any(|path| !recorded_site_dirs.contains(path));
    if opaque_startup {
        // Python startup hooks and a pytest import from an override path can read indexed
        // project inputs before the worker records dependency traces.
        let tree = InMemoryTree::load_from_fs(&project_canon).ok()?;
        write_lp(&mut hasher, b"startup_project_inputs");
        write_u64(&mut hasher, tree.paths().len() as u64);
        for rel in tree.paths() {
            write_lp(&mut hasher, rel.as_bytes());
            write_lp(&mut hasher, tree.raw_blob_hash(rel)?.as_bytes());
        }
    }

    // Startup guards are known only after all search paths have been processed.
    // The normal content digests are already available if the opt-in must fall back.
    let scoped_verify_results = repo_index.verify_output_paths.is_some_and(|paths| {
        !opaque_startup
            && !repo_index.has_executable_startup_hook
            && !env_is_non_empty(env_map, "PYTHONPATH")
            && repo_index.verify_output_digests.len() == paths.len()
    });
    if !repo_index.verify_output_digests.is_empty() {
        if scoped_verify_results {
            write_lp(&mut hasher, b"pyrn.verify-result-output-membership.v1");
        } else {
            write_lp(&mut hasher, b"pyrn.verify-result-output-content.v1");
            write_u64(&mut hasher, repo_index.verify_output_digests.len() as u64);
            for (path, (len, digest)) in repo_index.verify_output_digests {
                write_lp(&mut hasher, path.as_bytes());
                write_u64(&mut hasher, len);
                hasher.update(&digest);
            }
        }
    }

    Some(InterpreterFingerprintEvidence {
        interpreter: InterpreterEnvFingerprint {
            fingerprint: hasher.finalize().to_hex().to_string(),
            resolved_python_exe: exe_path,
            python_version: py_ver.map(|v| (v.major, v.minor)),
            is_venv,
            user_site_enabled,
            site_dirs: recorded_site_dirs,
        },
        scoped_verify_results,
        opaque_startup,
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .is_ok_and(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
    }
    #[cfg(not(unix))]
    {
        fs::metadata(path).is_ok_and(|meta| meta.is_file()) || is_windows_app_exec_alias(path)
    }
}

fn preserve_leaf_canonicalize_parent(path: &Path) -> Option<PathBuf> {
    let file_name = path.file_name()?;
    let parent = path.parent()?;
    let canon_parent = clean_canonical_path(fs::canonicalize(parent).ok()?);
    Some(canon_parent.join(file_name))
}

struct LocatedPyvenvCfg {
    canon_root: PathBuf,
    raw_root: PathBuf,
    cfg: PyvenvCfg,
    cfg_hash: [u8; 32],
}

/// The common case needs only two small files, even on a warm daemon request.
/// An overlay, a shim or an inherited installation needs a live interpreter probe.
pub(crate) fn local_venv_versions(exe_path: &Path) -> Option<((u32, u32), (u32, u32))> {
    if ["PYTHONPATH", "PYTHONHOME"]
        .iter()
        .any(|key| std::env::var_os(key).is_some_and(|v| !v.is_empty()))
    {
        return None;
    }
    let venv = locate_pyvenv_cfg(exe_path)??;
    let python = venv.cfg.version?;
    let dirs = discover_site_dirs_under_prefix(&venv.canon_root, Some(python), false);
    for dir in dirs {
        if dir.join("pytest/__init__.py").is_file() {
            let text = fs::read_to_string(dir.join("_pytest/_version.py")).ok()?;
            let pytest = crate::discovery::parse_pytest_version_py(&text)?;
            return Some(((python.major, python.minor), pytest));
        }
    }
    None
}

fn locate_pyvenv_cfg(exe_path: &Path) -> Option<Option<LocatedPyvenvCfg>> {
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
                let cfg_hash = *blake3::hash(text.as_bytes()).as_bytes();
                let cfg = parse_pyvenv_cfg(&text, &dir);
                let canon_root = clean_canonical_path(fs::canonicalize(&dir).ok()?);
                return Some(Some(LocatedPyvenvCfg {
                    canon_root,
                    raw_root: dir,
                    cfg,
                    cfg_hash,
                }));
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
/// symlink venvs, copy-mode Unix venvs, Windows venvs, Windows Store `WindowsApps` installs, and
/// system installs.
#[allow(clippy::too_many_arguments)]
fn hash_interpreter_binaries(
    hasher: &mut blake3::Hasher,
    exe_path: &Path,
    canon_exe: &Path,
    exe_is_app_exec_alias: bool,
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
    all_base_prefixes: &[PathBuf],
    probed: Option<&ProbedInterpreterLayout>,
    py_ver: Option<PythonVersion>,
    cache_ctx: &StatCacheContext<'_>,
) -> Option<()> {
    let mut bin_targets: Vec<(String, PathBuf)> = Vec::new();
    let mut seen_canon: BTreeSet<PathBuf> = BTreeSet::new();
    let mut skipped_app_exec_alias = false;
    let mut hashed_real_probed_base = false;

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
        if let Some(ref be) = cfg.base_executable {
            if is_windows_app_exec_alias(be) {
                skipped_app_exec_alias = true;
            } else if be.is_file() {
                add_bin(be)?;
            }
        }
        if (cfg!(windows) || canon_inside_venv)
            && let Some(ref home) = cfg.home
            && home.is_dir()
        {
            for cand_name in base_exe_candidate_names(py_ver) {
                let c = home.join(cand_name);
                if is_windows_app_exec_alias(&c) {
                    skipped_app_exec_alias = true;
                    break;
                }
                if c.is_file() {
                    add_bin(&c)?;
                    break;
                }
            }
            add_windows_python_dlls(home, py_ver, &mut add_bin)?;
        }
    }

    if exe_is_app_exec_alias {
        skipped_app_exec_alias = true;
    } else {
        add_bin(canon_exe)?;
        if let Some(dir) = canon_exe.parent() {
            add_windows_python_dlls(dir, py_ver, &mut add_bin)?;
        }
    }

    // When a WindowsApps AppExecAlias stub or missing-stdlib `home` required an interpreter probe,
    // hash the real base interpreter executable inside the probed `base_prefix` / `base_exec_prefix`.
    if let Some(layout) = probed {
        if let Some(ref be) = layout.base_executable
            && !is_windows_app_exec_alias(be)
            && venv_root.is_none_or(|vr| strip_prefix_portable(be, vr).is_none())
            && be.is_file()
        {
            add_bin(be)?;
            hashed_real_probed_base = true;
        }
        for prefix in layout
            .base_prefix
            .iter()
            .chain(layout.base_exec_prefix.iter())
        {
            if venv_root.is_some_and(|vr| prefix == vr) {
                continue;
            }
            let search_dirs: Vec<PathBuf> = if cfg!(windows) {
                vec![prefix.clone(), prefix.join("Scripts")]
            } else {
                vec![prefix.join("bin"), prefix.clone()]
            };
            'find_probed_exe: for dir in search_dirs {
                if !dir.is_dir() {
                    continue;
                }
                for cand_name in base_exe_candidate_names(py_ver) {
                    let cand = dir.join(cand_name);
                    if !is_windows_app_exec_alias(&cand) && cand.is_file() {
                        add_bin(&cand)?;
                        hashed_real_probed_base = true;
                        break 'find_probed_exe;
                    }
                }
            }
        }
    }

    // Probe ALL base prefixes (covering copy-mode Unix venvs whose `canon_exe` stays inside
    // `<venv>/bin`, symlink venvs, WindowsApps probed prefixes, and system installs) for Windows
    // DLLs and Unix `libpython`.
    for prefix in all_base_prefixes {
        add_windows_python_dlls(prefix, py_ver, &mut add_bin)?;
        add_unix_libpython(prefix, py_ver, &mut add_bin)?;
    }
    drop(add_bin);

    // Fail closed if we skipped an unreadable AppExecAlias stub without successfully resolving
    // and hashing a real base interpreter binary from the probed installation.
    if skipped_app_exec_alias && !hashed_real_probed_base {
        return None;
    }
    if bin_targets.is_empty() {
        return None;
    }

    let mut pending_bins: Vec<PendingContentHash> = Vec::with_capacity(bin_targets.len());
    for (_, path) in &bin_targets {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        pending_bins.push(PendingContentHash {
            rel: path.to_string_lossy().into_owned(),
            path: path.clone(),
            normalize_text: false,
            stat: file_stat_from_metadata(&meta),
        });
    }
    let empty_normalizer = PortableNormalizer::new(&[], &[], &[]);
    let digests = hash_files_parallel_cached(
        &pending_bins,
        &empty_normalizer,
        cache_ctx,
        "bins",
        exe_path,
    )?;

    let mut hashed_bins: Vec<(String, u64, [u8; 32])> = Vec::with_capacity(bin_targets.len());
    for ((name, _), (len, digest)) in bin_targets.into_iter().zip(digests) {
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

fn base_exe_candidate_names(py_ver: Option<PythonVersion>) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if cfg!(windows) {
        names.push("python.exe".to_owned());
        if let Some(v) = py_ver {
            let t = if v.free_threaded { "t" } else { "" };
            names.push(format!("python{}.{}{t}.exe", v.major, v.minor));
        }
        names.push("python3.exe".to_owned());
    } else {
        if let Some(v) = py_ver {
            let t = if v.free_threaded { "t" } else { "" };
            names.push(format!("python{}.{}{t}", v.major, v.minor));
        }
        names.push("python3".to_owned());
        names.push("python".to_owned());
    }
    names
}

/// Hash the base Python standard library (`Lib`, `DLLs`, `lib/pythonX.Y`, `lib64/pythonX.Y`, and
/// zipped `pythonXY.zip` stdlib archives), excluding `site-packages`/`dist-packages`/`__pycache__`.
///
/// Fails closed (`None`) if an embedded `._pth` override file is present, if stdlib cannot be
/// uniquely identified (e.g. unversioned prefix with multiple `pythonX.Y` dirs), or if zero
/// standard-library files/archives can be found.
#[allow(clippy::too_many_arguments)]
fn hash_interpreter_stdlib(
    hasher: &mut blake3::Hasher,
    exe_path: &Path,
    canon_exe: &Path,
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
    all_base_prefixes: &[PathBuf],
    probed: Option<&ProbedInterpreterLayout>,
    py_ver: Option<PythonVersion>,
    repo_index: &mut RepoIndexCache<'_>,
    cache_ctx: &StatCacheContext<'_>,
) -> Option<()> {
    let mut base_prefixes = all_base_prefixes.to_vec();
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

    // If the interpreter probe resolved a real `os.__file__` parent directory not already covered
    // by `discover_stdlib_targets_under_prefix`, include it as a stdlib directory so non-standard
    // stdlib layouts are still fully fingerprinted (never skipped).
    if let Some(os_dir) = probed.and_then(|p| p.os_dir.as_deref())
        && os_dir.is_dir()
        && let Ok(canon_os) = fs::canonicalize(os_dir).map(clean_canonical_path)
    {
        let is_site_name = canon_os
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| {
                n.eq_ignore_ascii_case("site-packages") || n.eq_ignore_ascii_case("dist-packages")
            });
        let is_venv_dir = venv_root.is_some_and(|vr| canon_os == vr);
        if !is_site_name && !is_venv_dir && seen_dirs.insert(canon_os.clone()) {
            stdlib_dirs.push(("stdlib_os".to_owned(), canon_os));
        }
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
        repo_index.observe_startup_path(&dir, false)?;
        let lib_dynload = dir.join("lib-dynload");
        if lib_dynload.is_dir() {
            repo_index.observe_startup_path(&lib_dynload, false)?;
        }
        let (file_count, dir_digest) =
            hash_single_stdlib_dir(&dir, &normalizer, &mut walk_budget, cache_ctx)?;
        total_stdlib_files += file_count;
        hashed_dir_blobs.push((tag, dir_digest));
    }

    let mut hashed_zips: Vec<(String, u64, [u8; 32])> = Vec::with_capacity(stdlib_zips.len());
    if !stdlib_zips.is_empty() {
        repo_index.possible_startup_customization = true;
        let mut pending_zips: Vec<PendingContentHash> = Vec::with_capacity(stdlib_zips.len());
        for (_, zip_path) in &stdlib_zips {
            let meta = fs::metadata(zip_path).ok()?;
            if !meta.is_file() {
                return None;
            }
            pending_zips.push(PendingContentHash {
                rel: zip_path.to_string_lossy().into_owned(),
                path: zip_path.clone(),
                normalize_text: false,
                stat: file_stat_from_metadata(&meta),
            });
        }
        let zip_digests =
            hash_files_parallel_cached(&pending_zips, &normalizer, cache_ctx, "zips", exe_path)?;
        for ((tag, _), (len, digest)) in stdlib_zips.into_iter().zip(zip_digests) {
            hashed_zips.push((tag, len, digest));
        }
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
    cache_ctx: &StatCacheContext<'_>,
) -> Option<(usize, [u8; 32])> {
    let (mut files_to_hash, mut dir_records, mut broken_symlinks) =
        match try_parallel_walk_stdlib_dir(stdlib_dir, normalizer, walk_budget) {
            ParallelWalkOutcome::Completed(res) => res,
            ParallelWalkOutcome::FailClosed => return None,
            ParallelWalkOutcome::FallbackSequential => {
                walk_stdlib_dir_sequential(stdlib_dir, normalizer, walk_budget)?
            }
        };

    dir_records.sort();
    broken_symlinks.sort();
    files_to_hash.sort_by(|a, b| a.rel.cmp(&b.rel));

    let digests =
        hash_files_parallel_cached(&files_to_hash, normalizer, cache_ctx, "stdlib", stdlib_dir)?;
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

enum ParallelWalkOutcome<T> {
    Completed(T),
    FallbackSequential,
    FailClosed,
}

type StdlibWalkOutput = (
    Vec<PendingContentHash>,
    Vec<(String, Option<String>)>,
    Vec<(String, String)>,
);

/// Fast parallel directory walk for symlink-free stdlib trees. Falls back to the exact sequential
/// DFS walker if any symlink/reparse directory is encountered so alias/cycle semantics remain
/// bit-for-bit identical.
fn try_parallel_walk_stdlib_dir(
    stdlib_dir: &Path,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> ParallelWalkOutcome<StdlibWalkOutput> {
    if fs::canonicalize(stdlib_dir).is_err() {
        return ParallelWalkOutcome::FailClosed;
    }
    let budget_limit = *walk_budget;
    let mut files: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut broken_symlinks: Vec<(String, String)> = Vec::new();
    let mut level1_dirs: Vec<(PathBuf, String)> = Vec::new();

    let Ok(root_entries) = fs::read_dir(stdlib_dir) else {
        return ParallelWalkOutcome::FailClosed;
    };
    for entry_res in root_entries {
        let Ok(entry) = entry_res else {
            return ParallelWalkOutcome::FailClosed;
        };
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "__pycache__" {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if lower == "site-packages" || lower == "dist-packages" {
            continue;
        }
        let path = entry.path();
        let Some(meta_res) = read_dir_entry_meta(&entry, &path, true) else {
            return ParallelWalkOutcome::FailClosed;
        };
        match meta_res {
            DirEntryMetaResult::BrokenSymlink(target) => {
                let norm_target =
                    normalizer.normalize(&target.to_string_lossy().replace('\\', "/"));
                broken_symlinks.push((name, norm_target));
            }
            DirEntryMetaResult::Ready(meta, is_symlink) => {
                if meta.is_dir() {
                    if is_symlink {
                        return ParallelWalkOutcome::FallbackSequential;
                    }
                    level1_dirs.push((path, name));
                } else if meta.is_file() {
                    if files.len() >= budget_limit {
                        return ParallelWalkOutcome::FailClosed;
                    }
                    let normalize_text =
                        lower.starts_with("_sysconfigdata") && lower.ends_with(".py");
                    files.push(PendingContentHash {
                        rel: name,
                        path,
                        normalize_text,
                        stat: file_stat_from_metadata(&meta),
                    });
                }
            }
        }
    }

    // Expand one level down so large top-level subtrees (such as `Lib/test/`) split evenly across
    // worker threads.
    let mut work_items: Vec<(PathBuf, String)> = Vec::new();
    for (dir, rel_prefix) in level1_dirs {
        dir_records.push((rel_prefix.clone(), None));
        let Ok(entries) = fs::read_dir(&dir) else {
            return ParallelWalkOutcome::FailClosed;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return ParallelWalkOutcome::FailClosed;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == "__pycache__" {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            let rel = format!("{rel_prefix}/{name}");
            let path = entry.path();
            let Some(meta_res) = read_dir_entry_meta(&entry, &path, true) else {
                return ParallelWalkOutcome::FailClosed;
            };
            match meta_res {
                DirEntryMetaResult::BrokenSymlink(target) => {
                    let norm_target =
                        normalizer.normalize(&target.to_string_lossy().replace('\\', "/"));
                    broken_symlinks.push((rel, norm_target));
                }
                DirEntryMetaResult::Ready(meta, is_symlink) => {
                    if meta.is_dir() {
                        if is_symlink {
                            return ParallelWalkOutcome::FallbackSequential;
                        }
                        work_items.push((path, rel));
                    } else if meta.is_file() {
                        if files.len() >= budget_limit {
                            return ParallelWalkOutcome::FailClosed;
                        }
                        let normalize_text =
                            lower.starts_with("_sysconfigdata") && lower.ends_with(".py");
                        files.push(PendingContentHash {
                            rel,
                            path,
                            normalize_text,
                            stat: file_stat_from_metadata(&meta),
                        });
                    }
                }
            }
        }
    }

    if work_items.is_empty() {
        *walk_budget -= files.len();
        return ParallelWalkOutcome::Completed((files, dir_records, broken_symlinks));
    }

    let threads = if work_items.len() < 4 {
        1
    } else {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .clamp(1, 8)
            .min(work_items.len())
    };
    let cursor = AtomicUsize::new(0);
    let saw_symlink = AtomicBool::new(false);
    let failed = AtomicBool::new(false);
    let count_so_far = AtomicUsize::new(files.len());
    let work_ref = &work_items;

    let mut thread_outputs: Vec<StdlibWalkOutput> = Vec::with_capacity(threads);
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let cursor_ref = &cursor;
            let sym_ref = &saw_symlink;
            let fail_ref = &failed;
            let count_ref = &count_so_far;
            handles.push(s.spawn(move || {
                let mut local_files = Vec::new();
                let mut local_dirs = Vec::new();
                let mut local_broken = Vec::new();
                let mut stack: Vec<(PathBuf, String)> = Vec::new();

                while !sym_ref.load(Ordering::Relaxed) && !fail_ref.load(Ordering::Relaxed) {
                    let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= work_ref.len() {
                        break;
                    }
                    stack.push(work_ref[idx].clone());
                    while let Some((dir, rel_prefix)) = stack.pop() {
                        if sym_ref.load(Ordering::Relaxed) || fail_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        local_dirs.push((rel_prefix.clone(), None));
                        let Ok(entries) = fs::read_dir(&dir) else {
                            fail_ref.store(true, Ordering::Relaxed);
                            break;
                        };
                        for entry_res in entries {
                            let Ok(entry) = entry_res else {
                                fail_ref.store(true, Ordering::Relaxed);
                                break;
                            };
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if name == "__pycache__" {
                                continue;
                            }
                            let lower = name.to_ascii_lowercase();
                            let rel = format!("{rel_prefix}/{name}");
                            let path = entry.path();
                            let Some(meta_res) = read_dir_entry_meta(&entry, &path, true) else {
                                fail_ref.store(true, Ordering::Relaxed);
                                break;
                            };
                            match meta_res {
                                DirEntryMetaResult::BrokenSymlink(target) => {
                                    let norm_target = normalizer
                                        .normalize(&target.to_string_lossy().replace('\\', "/"));
                                    local_broken.push((rel, norm_target));
                                }
                                DirEntryMetaResult::Ready(meta, is_symlink) => {
                                    if meta.is_dir() {
                                        if is_symlink {
                                            sym_ref.store(true, Ordering::Relaxed);
                                            break;
                                        }
                                        stack.push((path, rel));
                                    } else if meta.is_file() {
                                        let prev = count_ref.fetch_add(1, Ordering::Relaxed);
                                        if prev >= budget_limit {
                                            fail_ref.store(true, Ordering::Relaxed);
                                            break;
                                        }
                                        let normalize_text = lower.starts_with("_sysconfigdata")
                                            && lower.ends_with(".py");
                                        local_files.push(PendingContentHash {
                                            rel,
                                            path,
                                            normalize_text,
                                            stat: file_stat_from_metadata(&meta),
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                (local_files, local_dirs, local_broken)
            }));
        }
        for h in handles {
            if let Ok(part) = h.join() {
                thread_outputs.push(part);
            } else {
                failed.store(true, Ordering::Relaxed);
            }
        }
    });

    if saw_symlink.load(Ordering::Relaxed) {
        return ParallelWalkOutcome::FallbackSequential;
    }
    if failed.load(Ordering::Relaxed) {
        return ParallelWalkOutcome::FailClosed;
    }
    for (lf, ld, lb) in thread_outputs {
        files.extend(lf);
        dir_records.extend(ld);
        broken_symlinks.extend(lb);
    }
    if files.len() > budget_limit {
        return ParallelWalkOutcome::FailClosed;
    }
    *walk_budget -= files.len();
    ParallelWalkOutcome::Completed((files, dir_records, broken_symlinks))
}

fn walk_stdlib_dir_sequential(
    stdlib_dir: &Path,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
) -> Option<StdlibWalkOutput> {
    let mut files_to_hash: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut broken_symlinks: Vec<(String, String)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String, Option<PathBuf>)> =
        vec![(stdlib_dir.to_path_buf(), String::new(), None)];

    while let Some((dir, rel_prefix, known_canon)) = stack.pop() {
        let canon_dir = match known_canon {
            Some(c) => c,
            None => clean_canonical_path(fs::canonicalize(&dir).ok()?),
        };
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                dir_records.push((rel_prefix, Some(first_rel.clone())));
            }
            continue;
        }
        visited_dirs.insert(canon_dir.clone(), rel_prefix.clone());
        if !rel_prefix.is_empty() {
            dir_records.push((rel_prefix.clone(), None));
        }

        let mut children: Vec<(String, fs::DirEntry)> = Vec::new();
        for entry_res in fs::read_dir(&dir).ok()? {
            let entry = entry_res.ok()?;
            children.push((entry.file_name().to_string_lossy().into_owned(), entry));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs: Vec<(PathBuf, String, Option<PathBuf>)> = Vec::new();
        for (name, entry) in children {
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
            let path = entry.path();
            let (meta, is_symlink) = match read_dir_entry_meta(&entry, &path, true)? {
                DirEntryMetaResult::Ready(m, sym) => (m, sym),
                DirEntryMetaResult::BrokenSymlink(target) => {
                    let norm_target =
                        normalizer.normalize(&target.to_string_lossy().replace('\\', "/"));
                    broken_symlinks.push((rel, norm_target));
                    continue;
                }
            };
            if meta.is_dir() {
                let next_canon = if is_symlink {
                    None
                } else {
                    Some(canon_dir.join(entry.file_name()))
                };
                child_dirs.push((path, rel, next_canon));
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
                    stat: file_stat_from_metadata(&meta),
                });
            }
        }
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    Some((files_to_hash, dir_records, broken_symlinks))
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
        if !is_windows_app_exec_alias(&path) && path.is_file() {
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
    stat: Option<FileStat>,
}

/// Lazy provider for the exact set of repository-relative `.py` paths indexed by
/// `InMemoryTree::load_from_fs` (respecting `.gitignore`, Git exclude rules, and ignored dirs)
/// and the repository's configured `DependencyGraph` source roots.
struct RepoIndexCache<'a> {
    project_canon: &'a Path,
    provided: Option<&'a BTreeSet<String>>,
    loaded: Option<BTreeSet<String>>,
    known_source_roots: Option<BTreeSet<String>>,
    possible_startup_customization: bool,
    pytest_override_paths: BTreeSet<PathBuf>,
    verify_output_paths: Option<&'a BTreeSet<String>>,
    verify_output_digests: BTreeMap<String, (u64, [u8; 32])>,
    has_executable_startup_hook: bool,
}

impl<'a> RepoIndexCache<'a> {
    fn new(project_canon: &'a Path, provided: Option<&'a BTreeSet<String>>) -> Self {
        Self {
            project_canon,
            provided,
            loaded: None,
            known_source_roots: None,
            possible_startup_customization: false,
            pytest_override_paths: BTreeSet::new(),
            verify_output_paths: None,
            verify_output_digests: BTreeMap::new(),
            has_executable_startup_hook: false,
        }
    }

    /// Inspect an existing Python search path. An archive can contain a startup module
    /// regardless of its filename. Directory entries can be modules or packages.
    fn observe_startup_path(&mut self, path: &Path, explicit_override: bool) -> Option<()> {
        if self.possible_startup_customization {
            return Some(());
        }
        if path.is_file() {
            self.possible_startup_customization = true;
            return Some(());
        }
        for entry in fs::read_dir(path).ok()? {
            let entry = entry.ok()?;
            if is_startup_module_name(&entry.file_name().to_string_lossy()) {
                self.possible_startup_customization = true;
                break;
            }
            if explicit_override && is_pytest_search_entry(&entry)? {
                self.pytest_override_paths.insert(path.to_path_buf());
            }
        }
        Some(())
    }

    fn indexed_py_files(&mut self) -> Option<&BTreeSet<String>> {
        if let Some(p) = self.provided {
            return Some(p);
        }
        if self.loaded.is_none() {
            let tree = InMemoryTree::load_from_fs(self.project_canon).ok()?;
            let set: BTreeSet<String> =
                tree.paths().iter().map(|p| normalize_rel_path(p)).collect();
            self.loaded = Some(set);
        }
        self.loaded.as_ref()
    }

    /// Return `true` only when `rel_root` (a directory relative to `project_canon`) is an exact
    /// source root that `DependencyGraph` strips when mapping module names (`""`, `"src"`, or a
    /// configured `PyrnConfig::source_roots` entry). Any other search-path subdir (such as
    /// `pythonpath = ["lib"]`, `PYTHONPATH=custom_lib`, or a `.pth` target not in
    /// `PyrnConfig::source_roots`) returns `false` so its `.py` files are always content-hashed
    /// into the environment fingerprint.
    fn is_known_source_root(&mut self, rel_root: &str) -> bool {
        let norm = normalize_source_root_key(rel_root);
        if norm.is_empty() || norm == "src" {
            return true;
        }
        if self.known_source_roots.is_none() {
            let cfg = PyrnConfig::load_from_dir(self.project_canon);
            let set: BTreeSet<String> = cfg
                .source_roots
                .iter()
                .map(|r| normalize_source_root_key(r))
                .collect();
            self.known_source_roots = Some(set);
        }
        self.known_source_roots
            .as_ref()
            .is_some_and(|set| set.contains(&norm))
    }
}

fn is_startup_module_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(suffix) = lower
        .strip_prefix("sitecustomize")
        .or_else(|| lower.strip_prefix("usercustomize"))
    else {
        return false;
    };
    suffix.is_empty() || is_import_module_suffix(suffix)
}

fn is_import_module_suffix(suffix: &str) -> bool {
    matches!(suffix, ".py" | ".pyw" | ".pyc" | ".pyo")
        || (suffix.starts_with('.') && (suffix.ends_with(".so") || suffix.ends_with(".pyd")))
}

fn is_pytest_search_entry(entry: &fs::DirEntry) -> Option<bool> {
    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
    let Some(suffix) = name
        .strip_prefix("pytest")
        .or_else(|| name.strip_prefix("_pytest"))
    else {
        return Some(false);
    };
    if suffix.is_empty() {
        let kind = entry.file_type().ok()?;
        // A directory without an initializer can supply a namespace package.
        return Some(kind.is_dir() || kind.is_symlink());
    }
    if is_import_module_suffix(suffix) {
        let kind = entry.file_type().ok()?;
        return Some(kind.is_file() || kind.is_symlink());
    }
    Some(false)
}

fn normalize_source_root_key(raw: &str) -> String {
    let normalized = normalize_rel_path(raw);
    let trimmed = normalized.trim_matches('/');
    let key = if trimmed == "." { "" } else { trimmed };
    if cfg!(windows) {
        key.to_ascii_lowercase()
    } else {
        key.to_owned()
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
    cache_ctx: &StatCacheContext<'_>,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(project_roots, venv_roots, &[site_dir]);
    // Reuse the same inventory for metadata, path hooks and the contents
    // walk. Windows directory entries already carry type and size metadata.
    let mut top_entries = Vec::new();
    for entry in fs::read_dir(site_dir).ok()? {
        let entry = entry.ok()?;
        top_entries.push((entry.file_name().to_string_lossy().into_owned(), entry));
    }
    top_entries.sort_by(|a, b| a.0.cmp(&b.0));
    repo_index.possible_startup_customization |= top_entries.iter().any(|(name, _)| {
        is_startup_module_name(name)
            // Native extensions take precedence over a same-name finder source.
            || ((name.starts_with("__editable___") || name.starts_with("_editable_impl_"))
                && is_native_shared_lib(&name.to_ascii_lowercase()))
    });

    // Pass 1: Process `*.dist-info` / `*.egg-info` `direct_url.json` first so editable install
    // targets are hashed and we know whether PEP 660 editable finder `.pth` hooks are backed.
    let mut has_editable_dist = false;
    write_lp(hasher, b"site_direct_urls");
    for (name, entry) in &top_entries {
        if !(name.ends_with(".dist-info") || name.ends_with(".egg-info")) {
            continue;
        }
        let path = entry.path();
        let DirEntryMetaResult::Ready(meta, _) = read_dir_entry_meta(entry, &path, false)? else {
            return None;
        };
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
                    cache_ctx,
                )?;
                has_editable_dist |= was_editable;
            }
        }
    }

    // Pass 2: Process top-level `.pth` / `.egg-link` files (fail closed on unknown executable
    // lines; resolve plain path lines canonically so symlinks/8.3 paths remain portable).
    write_lp(hasher, b"site_pth_files");
    for (name, entry) in &top_entries {
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".pth") || lower.ends_with(".egg-link")) {
            continue;
        }
        let path = entry.path();
        let DirEntryMetaResult::Ready(meta, _) = read_dir_entry_meta(entry, &path, false)? else {
            return None;
        };
        if !meta.is_file() {
            continue;
        }
        let text = fs::read_to_string(path).ok()?;
        write_lp(hasher, name.as_bytes());
        hash_pth_file(
            hasher,
            &text,
            name,
            site_dir,
            project_canon,
            venv_canon,
            &normalizer,
            has_editable_dist,
            env_map,
            repo_index,
            external_walk_budget,
            cache_ctx,
        )?;
    }

    // Pass 3: Walk the ENTIRE `site_dir` (parallel across non-symlink subtrees, with exact
    // sequential DFS fallback on any symlink/reparse dir) and content-hash all Python, sourceless
    // bytecode, extension, archive, and distribution metadata files.
    let (mut files_to_hash, mut dir_records) = match try_parallel_walk_site_dir(top_entries) {
        ParallelWalkOutcome::Completed(res) => res,
        ParallelWalkOutcome::FailClosed => return None,
        ParallelWalkOutcome::FallbackSequential => walk_site_dir_sequential(site_dir)?,
    };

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
    let digests =
        hash_files_parallel_cached(&files_to_hash, &normalizer, cache_ctx, "site", site_dir)?;
    write_lp(hasher, b"site_files");
    write_u64(hasher, files_to_hash.len() as u64);
    for (item, (len, digest)) in files_to_hash.iter().zip(digests) {
        write_lp(hasher, item.rel.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }

    Some(())
}

/// Returns `Some(normalize_text)` when a file inside `site-packages` should be content-hashed,
/// or `None` when it is skipped (already hashed in Passes 1–2 or non-package metadata).
fn classify_site_file(rel_prefix: &str, name: &str, lower: &str, file_size: u64) -> Option<bool> {
    let is_top_level = rel_prefix.is_empty();
    if is_top_level && (lower.ends_with(".pth") || lower.ends_with(".egg-link")) {
        return None;
    }
    let in_dist_meta_dir = rel_prefix.ends_with(".dist-info")
        || rel_prefix.contains(".dist-info/")
        || rel_prefix.ends_with(".egg-info")
        || rel_prefix.contains(".egg-info/");
    if in_dist_meta_dir {
        let is_dist_meta = (rel_prefix.ends_with(".dist-info")
            || rel_prefix.ends_with(".egg-info"))
            && matches!(
                name,
                "METADATA"
                    | "PKG-INFO"
                    | "WHEEL"
                    | "INSTALLER"
                    | "entry_points.txt"
                    | "top_level.txt"
                    | "namespace_packages.txt"
                    | "RECORD"
            );
        return is_dist_meta.then_some(name == "RECORD");
    }
    let is_top_egg_info_file = is_top_level && lower.ends_with(".egg-info");
    let is_code_ext_or_data = lower.ends_with(".py")
        || lower.ends_with(".pyi")
        || lower.ends_with(".pyc")
        || lower.ends_with(".pyo")
        || is_native_shared_lib(lower)
        || lower.ends_with(".egg")
        || lower.ends_with(".whl")
        || lower.ends_with(".zip")
        || lower.ends_with(".pth")
        || lower.ends_with(".egg-link")
        || is_external_package_data_file(lower, file_size);

    if is_top_egg_info_file || is_code_ext_or_data {
        let normalize_text = (is_top_level && (lower.ends_with(".py") || lower.ends_with(".pyi")))
            || lower.ends_with(".pth")
            || lower.ends_with(".egg-link");
        Some(normalize_text)
    } else {
        None
    }
}

type SiteWalkOutput = (Vec<PendingContentHash>, Vec<(String, Option<String>)>);

fn try_parallel_walk_site_dir(
    root_entries: Vec<(String, fs::DirEntry)>,
) -> ParallelWalkOutcome<SiteWalkOutput> {
    let mut files: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut work_items: Vec<(PathBuf, String)> = Vec::new();

    for (name, entry) in root_entries {
        if name == "__pycache__" {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        let path = entry.path();
        let Some(DirEntryMetaResult::Ready(meta, is_symlink)) =
            read_dir_entry_meta(&entry, &path, false)
        else {
            return ParallelWalkOutcome::FailClosed;
        };
        if meta.is_dir() {
            if is_symlink {
                return ParallelWalkOutcome::FallbackSequential;
            }
            work_items.push((path, name));
        } else if meta.is_file()
            && let Some(normalize_text) = classify_site_file("", &name, &lower, meta.len())
        {
            if files.len() >= MAX_SITE_DIR_FILES {
                return ParallelWalkOutcome::FailClosed;
            }
            files.push(PendingContentHash {
                rel: name,
                path,
                normalize_text,
                stat: file_stat_from_metadata(&meta),
            });
        }
    }

    if work_items.is_empty() {
        return ParallelWalkOutcome::Completed((files, dir_records));
    }

    let threads = if work_items.len() < 4 {
        1
    } else {
        std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(4)
            .clamp(1, 8)
            .min(work_items.len())
    };
    let cursor = AtomicUsize::new(0);
    let saw_symlink = AtomicBool::new(false);
    let failed = AtomicBool::new(false);
    let count_so_far = AtomicUsize::new(files.len());
    let work_ref = &work_items;

    let mut thread_outputs: Vec<SiteWalkOutput> = Vec::with_capacity(threads);
    std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let cursor_ref = &cursor;
            let sym_ref = &saw_symlink;
            let fail_ref = &failed;
            let count_ref = &count_so_far;
            handles.push(s.spawn(move || {
                let mut local_files = Vec::new();
                let mut local_dirs = Vec::new();
                let mut stack: Vec<(PathBuf, String)> = Vec::new();

                while !sym_ref.load(Ordering::Relaxed) && !fail_ref.load(Ordering::Relaxed) {
                    let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= work_ref.len() {
                        break;
                    }
                    stack.push(work_ref[idx].clone());
                    while let Some((dir, rel_prefix)) = stack.pop() {
                        if sym_ref.load(Ordering::Relaxed) || fail_ref.load(Ordering::Relaxed) {
                            break;
                        }
                        local_dirs.push((rel_prefix.clone(), None));
                        let Ok(entries) = fs::read_dir(&dir) else {
                            fail_ref.store(true, Ordering::Relaxed);
                            break;
                        };
                        for entry_res in entries {
                            let Ok(entry) = entry_res else {
                                fail_ref.store(true, Ordering::Relaxed);
                                break;
                            };
                            let name = entry.file_name().to_string_lossy().into_owned();
                            if name == "__pycache__" {
                                continue;
                            }
                            let lower = name.to_ascii_lowercase();
                            let rel = format!("{rel_prefix}/{name}");
                            let path = entry.path();
                            let Some(DirEntryMetaResult::Ready(meta, is_symlink)) =
                                read_dir_entry_meta(&entry, &path, false)
                            else {
                                fail_ref.store(true, Ordering::Relaxed);
                                break;
                            };
                            if meta.is_dir() {
                                if is_symlink {
                                    sym_ref.store(true, Ordering::Relaxed);
                                    break;
                                }
                                stack.push((path, rel));
                            } else if meta.is_file()
                                && let Some(normalize_text) =
                                    classify_site_file(&rel_prefix, &name, &lower, meta.len())
                            {
                                let prev = count_ref.fetch_add(1, Ordering::Relaxed);
                                if prev >= MAX_SITE_DIR_FILES {
                                    fail_ref.store(true, Ordering::Relaxed);
                                    break;
                                }
                                local_files.push(PendingContentHash {
                                    rel,
                                    path,
                                    normalize_text,
                                    stat: file_stat_from_metadata(&meta),
                                });
                            }
                        }
                    }
                }
                (local_files, local_dirs)
            }));
        }
        for h in handles {
            if let Ok(part) = h.join() {
                thread_outputs.push(part);
            } else {
                failed.store(true, Ordering::Relaxed);
            }
        }
    });

    if saw_symlink.load(Ordering::Relaxed) {
        return ParallelWalkOutcome::FallbackSequential;
    }
    if failed.load(Ordering::Relaxed) {
        return ParallelWalkOutcome::FailClosed;
    }
    for (lf, ld) in thread_outputs {
        files.extend(lf);
        dir_records.extend(ld);
    }
    if files.len() > MAX_SITE_DIR_FILES {
        return ParallelWalkOutcome::FailClosed;
    }
    ParallelWalkOutcome::Completed((files, dir_records))
}

fn walk_site_dir_sequential(site_dir: &Path) -> Option<SiteWalkOutput> {
    let mut files_to_hash: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String, Option<PathBuf>)> =
        vec![(site_dir.to_path_buf(), String::new(), None)];
    let mut site_file_budget = MAX_SITE_DIR_FILES;

    while let Some((dir, rel_prefix, known_canon)) = stack.pop() {
        let canon_dir = match known_canon {
            Some(c) => c,
            None => clean_canonical_path(fs::canonicalize(&dir).ok()?),
        };
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                dir_records.push((rel_prefix, Some(first_rel.clone())));
            }
            continue;
        }
        visited_dirs.insert(canon_dir.clone(), rel_prefix.clone());
        if !rel_prefix.is_empty() {
            dir_records.push((rel_prefix.clone(), None));
        }

        let mut children: Vec<(String, fs::DirEntry)> = Vec::new();
        for entry_res in fs::read_dir(&dir).ok()? {
            let entry = entry_res.ok()?;
            children.push((entry.file_name().to_string_lossy().into_owned(), entry));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs: Vec<(PathBuf, String, Option<PathBuf>)> = Vec::new();
        for (name, entry) in children {
            if name == "__pycache__" {
                continue;
            }
            let lower = name.to_ascii_lowercase();
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            let path = entry.path();
            let DirEntryMetaResult::Ready(meta, is_symlink) =
                read_dir_entry_meta(&entry, &path, false)?
            else {
                return None;
            };
            if meta.is_dir() {
                let next_canon = if is_symlink {
                    None
                } else {
                    Some(canon_dir.join(entry.file_name()))
                };
                child_dirs.push((path, rel, next_canon));
            } else if meta.is_file()
                && let Some(normalize_text) =
                    classify_site_file(&rel_prefix, &name, &lower, meta.len())
            {
                if site_file_budget == 0 {
                    return None;
                }
                site_file_budget -= 1;
                files_to_hash.push(PendingContentHash {
                    rel,
                    path,
                    normalize_text,
                    stat: file_stat_from_metadata(&meta),
                });
            }
        }
        for item in child_dirs.into_iter().rev() {
            stack.push(item);
        }
    }

    Some((files_to_hash, dir_records))
}

type FileDigest = (u64, [u8; 32]);

#[cfg(windows)]
fn windows_stamp_candidates(
    items: &[PendingContentHash],
    now_ns: i128,
) -> HashMap<&Path, Vec<usize>> {
    // Decide before loading a previous table, even one produced with a
    // lower threshold. Only eligible siblings share a volume check.
    let mut dirs: HashMap<&Path, Vec<usize>> = HashMap::new();
    for (idx, item) in items.iter().enumerate() {
        if let Some(st) = item.stat
            && st.size >= crate::windows_stat::MIN_SIZE
            && is_timestamp_cacheable(st.mtime_ns, now_ns)
            && let Some(dir) = item.path.parent()
        {
            dirs.entry(dir).or_default().push(idx);
        }
    }
    dirs
}

#[cfg(windows)]
fn windows_file_stats<T: Send>(
    items: &[PendingContentHash],
    dirs: HashMap<&Path, Vec<usize>>,
    root: &Path,
    now_ns: i128,
    verify: impl Fn(usize, FileStat, crate::windows_stat::PinnedFile<'_>) -> Option<T> + Sync,
) -> HashMap<usize, T> {
    use crate::windows_stat;
    use rayon::prelude::*;

    let scan = windows_stat::ScanVolume::new(root);
    let visit = |(parent, indices): (&Path, Vec<usize>)| {
        let Some(volume) = scan.for_directory(parent) else {
            return Vec::new();
        };
        let check = |idx: usize| {
            let st = items[idx].stat?;
            let file = windows_stat::PinnedFile::open(&items[idx].path, volume)?;
            let stamp = file.stamp()?;
            if st.size != stamp.size || st.mtime_ns != stamp.modified {
                return None;
            }
            let stat = FileStat {
                size: stamp.size,
                mtime_ns: stamp.modified,
                ctime_ns: stamp.changed,
                extra_id: stamp.identity,
            };
            if !is_stat_cacheable(&stat, now_ns) {
                return None;
            }
            Some((idx, verify(idx, stat, file)?))
        };
        if indices.len() >= 32
            && let Some(pool) = hash_pool()
        {
            pool.install(|| indices.into_par_iter().filter_map(check).collect())
        } else {
            indices.into_iter().filter_map(check).collect()
        }
    };
    if dirs.len() >= 4
        && let Some(pool) = hash_pool()
    {
        pool.install(|| dirs.into_par_iter().flat_map_iter(visit).collect())
    } else {
        dirs.into_iter().flat_map(visit).collect()
    }
}

/// Hash a slice of files in parallel across worker threads, reusing verified
/// `(size, mtime_ns, ctime_ns, extra_id)` stat-cache entries ONLY on platforms that provide a
/// kernel-enforced modification-sensitive identity (strictly enforcing the 2-second recency guard
/// on both `mtime_ns` and `ctime_ns` plus exact normalizer-tag match). When that identity is
/// unavailable, falls back to
/// content-hashing every file in parallel with reusable per-thread buffers.
fn hash_files_parallel_cached(
    items: &[PendingContentHash],
    normalizer: &PortableNormalizer,
    cache_ctx: &StatCacheContext<'_>,
    cache_kind: &str,
    cache_root: &Path,
) -> Option<Vec<FileDigest>> {
    if items.is_empty() {
        return Some(Vec::new());
    }

    if !HAS_PERSISTENT_STAT_CACHE || cache_ctx.cache_dir.is_none() {
        return hash_items_parallel_uncached(items, normalizer, |item| item);
    }
    #[cfg(windows)]
    let dirs = windows_stamp_candidates(items, cache_ctx.now_ns);
    #[cfg(windows)]
    if dirs.is_empty() {
        return hash_items_parallel_uncached(items, normalizer, |item| item);
    }
    let norm_tag_if_normalized = normalizer.cache_tag();
    let cache_file_opt = cache_ctx.cache_file_for(cache_kind, cache_root);
    let prev_map = cache_file_opt
        .as_deref()
        .map(load_stat_cache)
        .unwrap_or_else(|| Arc::new(HashMap::new()));

    let lookup = |idx: usize, st: FileStat| {
        let item = &items[idx];
        let expected_tag = if item.normalize_text {
            norm_tag_if_normalized
        } else {
            0
        };
        let cached = prev_map.get(&item.rel)?;
        (is_stat_cacheable(&st, cache_ctx.now_ns)
            && cached.file_size == st.size
            && cached.mtime_ns == st.mtime_ns
            && cached.ctime_ns == st.ctime_ns
            && cached.extra_id == st.extra_id
            && cached.normalizer_tag == expected_tag)
            .then_some((cached.digest_len, cached.digest))
    };
    #[cfg(windows)]
    let stamps = windows_file_stats(
        items,
        dirs,
        cache_root,
        cache_ctx.now_ns,
        |idx, st, node| {
            if let Some(digest) = lookup(idx, st) {
                return Some((st, digest, true));
            }
            let digest = node.read_stable(|file| {
                hash_open_file(file, items[idx].normalize_text, normalizer, &mut [0; 65536])
            })?;
            Some((st, digest, false))
        },
    );
    #[cfg(windows)]
    if stamps.is_empty() {
        return hash_items_parallel_uncached(items, normalizer, |item| item);
    }
    #[cfg(windows)]
    let stat = |idx: usize| stamps.get(&idx).map(|e| e.0);
    #[cfg(not(windows))]
    let stat = |idx: usize| items[idx].stat;

    let mut results: Vec<Option<FileDigest>> = vec![None; items.len()];
    let mut misses: Vec<(usize, &PendingContentHash)> = Vec::new();
    let mut hits: usize = 0;

    for (idx, item) in items.iter().enumerate() {
        #[cfg(windows)]
        let resolved = stamps.get(&idx).map(|&(_, digest, hit)| (digest, hit));
        #[cfg(not(windows))]
        let resolved = stat(idx)
            .and_then(|st| lookup(idx, st))
            .map(|digest| (digest, true));
        if let Some((digest, hit)) = resolved {
            results[idx] = Some(digest);
            hits += usize::from(hit);
            continue;
        }
        misses.push((idx, item));
    }

    if !misses.is_empty() {
        let miss_digests = hash_items_parallel_uncached(&misses, normalizer, |(_, item)| *item)?;
        for ((idx, _), digest) in misses.iter().zip(miss_digests) {
            results[*idx] = Some(digest);
        }
    }

    let out: Vec<FileDigest> = results.into_iter().collect::<Option<Vec<_>>>()?;

    #[cfg(all(test, windows))]
    tests::WINDOWS_STAT_HITS.set(hits);
    // Unverified Windows files are never in the table.
    #[cfg(windows)]
    let capacity = stamps.len();
    #[cfg(not(windows))]
    let capacity = items.len();
    if let Some(cache_file) = cache_file_opt
        && !(hits == capacity && hits == prev_map.len())
    {
        let mut next_entries: HashMap<String, StatCacheEntry> = HashMap::with_capacity(capacity);
        for (idx, (item, &(digest_len, digest))) in items.iter().zip(&out).enumerate() {
            if let Some(st) = stat(idx)
                && is_stat_cacheable(&st, cache_ctx.now_ns)
            {
                let normalizer_tag = if item.normalize_text {
                    norm_tag_if_normalized
                } else {
                    0
                };
                next_entries.insert(
                    item.rel.clone(),
                    StatCacheEntry {
                        file_size: st.size,
                        mtime_ns: st.mtime_ns,
                        ctime_ns: st.ctime_ns,
                        extra_id: st.extra_id,
                        normalizer_tag,
                        digest_len,
                        digest,
                    },
                );
            }
        }
        if next_entries != *prev_map {
            save_stat_cache_atomic(&cache_file, next_entries);
        }
    }

    Some(out)
}

pub(crate) fn hash_pool() -> Option<&'static rayon::ThreadPool> {
    static POOL: OnceLock<Option<rayon::ThreadPool>> = OnceLock::new();
    POOL.get_or_init(|| {
        let count = std::thread::available_parallelism().map_or(4, |n| n.get());
        rayon::ThreadPoolBuilder::new()
            .num_threads(count.min(16))
            .build()
            .ok()
    })
    .as_ref()
}

fn hash_open_file(
    mut file: File,
    normalize_text: bool,
    normalizer: &PortableNormalizer,
    buf: &mut [u8],
) -> Option<FileDigest> {
    if normalize_text {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes).ok()?;
        if let Ok(text) = std::str::from_utf8(&bytes) {
            let norm = normalizer.normalize(text);
            let digest = blake3::hash(norm.as_bytes());
            return Some((norm.len() as u64, *digest.as_bytes()));
        }
        let digest = blake3::hash(&bytes);
        return Some((bytes.len() as u64, *digest.as_bytes()));
    }
    digest_open_file(file, buf)
}

/// Reuse a bounded pool across all roots and daemon requests. Inventory
/// order stays deterministic even when expensive reads finish out of order.
fn hash_items_parallel_uncached<T: Sync>(
    items: &[T],
    normalizer: &PortableNormalizer,
    pending: impl Fn(&T) -> &PendingContentHash + Sync,
) -> Option<Vec<FileDigest>> {
    use rayon::prelude::*;

    let hash_one = |item: &PendingContentHash, buf: &mut [u8]| -> Option<FileDigest> {
        hash_open_file(
            File::open(&item.path).ok()?,
            item.normalize_text,
            normalizer,
            buf,
        )
    };

    let serial = || {
        let mut buf = vec![0u8; 64 * 1024];
        items
            .iter()
            .map(|item| hash_one(pending(item), &mut buf))
            .collect()
    };
    if items.len() < 32 {
        return serial();
    }
    let Some(pool) = hash_pool() else {
        return serial();
    };
    pool.install(|| {
        items
            .par_iter()
            .with_min_len(8)
            .map_init(
                || vec![0u8; 64 * 1024],
                |buf, item| hash_one(pending(item), buf),
            )
            .collect()
    })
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
    cache_ctx: &StatCacheContext<'_>,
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
                cache_ctx,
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
    filename: &str,
    site_dir: &Path,
    project_canon: &Path,
    venv_canon: Option<&Path>,
    normalizer: &PortableNormalizer,
    has_editable_dist: bool,
    env_map: &BTreeMap<String, String>,
    repo_index: &mut RepoIndexCache<'_>,
    walk_budget: &mut usize,
    cache_ctx: &StatCacheContext<'_>,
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
            if repo_index.verify_output_paths.is_some()
                && !is_known_inactive_coverage_pth_line(trimmed, env_map)
            {
                repo_index.has_executable_startup_hook = true;
            }
            // A finder can expose startup modules outside the normal search paths.
            // Only ordinary checkout package mappings are already covered by the graph.
            if let Some(stmt) = trimmed.strip_prefix("import ").map(str::trim_start)
                && (stmt.starts_with("_editable_impl_") || stmt.starts_with("__editable__"))
                && !repo_index.possible_startup_customization
            {
                repo_index.possible_startup_customization = env_is_non_empty(env_map, "PYTHONPATH")
                    || editable::checkout_finder(site_dir, filename, text, repo_index).is_none();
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
            cache_ctx,
        )?;
    }
    Some(())
}

/// Strictly allowlist well-known stdlib/packaging executable `.pth` lines whose side effects are
/// bounded to files already hashed inside `site_dir` (or no-ops when coverage env vars are unset).
/// Any arbitrary executable `.pth` line (such as `import sys; sys.path.append(...)`) fails closed.
fn is_inactive_coverage_pth_line(trimmed: &str, env_map: &BTreeMap<String, String>) -> bool {
    // Standard coverage startup hook: no-op unless COVERAGE_PROCESS_* is set.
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
    is_coverage_pth
        && !env_is_non_empty(env_map, "COVERAGE_PROCESS_START")
        && !env_is_non_empty(env_map, "COVERAGE_PROCESS_CONFIG")
}

fn is_known_inactive_coverage_pth_line(trimmed: &str, env_map: &BTreeMap<String, String>) -> bool {
    const COVERAGE_PTH: &str = r#"import sys; exec('import os\n\nif os.getenv("COVERAGE_PROCESS_START") or os.getenv("COVERAGE_PROCESS_CONFIG"):\n try:\n  import coverage\n except:\n  pass\n else:\n  coverage.process_startup(slug="pth")')"#;
    trimmed == COVERAGE_PTH && is_inactive_coverage_pth_line(trimmed, env_map)
}

fn is_allowed_executable_pth_line(
    trimmed: &str,
    site_dir: &Path,
    has_editable_dist: bool,
    env_map: &BTreeMap<String, String>,
) -> bool {
    if is_inactive_coverage_pth_line(trimmed, env_map) {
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
    const DISTUTILS_SHIM: &str = concat!(
        "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; ",
        "enabled = os.environ.get(var, 'local') == 'local'; ",
        "enabled and __import__('_distutils_hack').add_shim()"
    );
    if trimmed.strip_suffix(';').unwrap_or(trimmed) == DISTUTILS_SHIM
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
    cache_ctx: &StatCacheContext<'_>,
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
    repo_index.observe_startup_path(&canon, true)?;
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
            hash_external_code_dir(hasher, &canon, normalizer, walk_budget, cache_ctx)?;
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
    // 3. Inside `project_canon`: verify BOTH actual `InMemoryTree` coverage AND whether `canon` is
    //    a known `DependencyGraph` source root (`""`, `"src"`, or configured `source_roots`). Any
    //    other in-project search root (e.g. `pythonpath = ["lib"]`, `PYTHONPATH=lib`, or `.pth`
    //    targets not tracked as source roots) MUST be content-hashed so edits invalidate CAS!
    if let Some(rel) = strip_prefix_portable(&canon, project_canon) {
        write_lp(hasher, b"target:project");
        write_lp(hasher, rel.as_bytes());
        if canon.is_dir() {
            let root_is_known_source_root = repo_index.is_known_source_root(&rel);
            // An editable .pth may expose a second distribution inventory
            // under src/. Pluggy reads it before the per-test observer starts.
            if root_is_known_source_root && !rel.is_empty() {
                write_lp(hasher, checkout_entry_points(&canon)?.as_bytes());
            }
            hash_uncovered_project_dir(
                hasher,
                &canon,
                project_canon,
                repo_index,
                root_is_known_source_root,
                normalizer,
                walk_budget,
                cache_ctx,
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
        hash_external_code_dir(hasher, &canon, normalizer, walk_budget, cache_ctx)?;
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

/// Pluggy can discover entry points in the checkout itself. Preserve the
/// native search order, including ignored distributions, without adding
/// unrelated checkout files to every result.
pub(crate) fn checkout_entry_points(root: &Path) -> Option<blake3::Hash> {
    let mut hash = blake3::Hasher::new();
    write_lp(&mut hash, b"pyrn.checkout-entry-points.v1");
    for entry in fs::read_dir(root).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name();
        if !pyrn_core::graph::is_root_metadata_candidate_path(&name.to_string_lossy()) {
            continue;
        }
        write_lp(&mut hash, name.to_str()?.as_bytes());
        let kind = entry.file_type().ok()?;
        if kind.is_file() {
            write_lp(&mut hash, b"file");
            continue;
        }
        if !kind.is_dir() {
            return None;
        }
        let path = entry.path().join("entry_points.txt");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => write_lp(&mut hash, b"absent"),
            Ok(meta) if meta.is_file() && meta.len() <= MAX_EXTERNAL_DATA_FILE_BYTES => {
                write_lp(&mut hash, b"present");
                hash_file_streaming(&mut hash, &path)?;
            }
            _ => return None,
        }
    }
    Some(hash.finalize())
}

/// Fingerprint additional search-path directories (such as `pythonpath` entries from pytest
/// config files or `-o pythonpath=...`) using the same coverage-aware hashing as `.pth`/`PYTHONPATH`.
pub(crate) fn hash_extra_search_paths(
    hasher: &mut blake3::Hasher,
    paths: &[PathBuf],
    project_canon: &Path,
    indexed_repo_py_files: Option<&BTreeSet<String>>,
) -> Option<()> {
    let cache_dir = default_env_fp_cache_dir();
    let cache_ctx = StatCacheContext::new(Some(&cache_dir));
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
            &cache_ctx,
        )?;
    }
    Some(())
}

pub(crate) fn is_regular_verify_cache_output(root: &Path, relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    if relative.contains(['\\', ':'])
        || !lower.ends_with(".txt")
        || matches!(
            lower.rsplit('/').next(),
            Some("entry_points.txt" | "top_level.txt" | "namespace_packages.txt" | "requires.txt")
        )
    {
        return false;
    }
    let mut path = root.to_path_buf();
    let mut components = lower.split('/').zip(relative.split('/')).peekable();
    while let Some((folded, name)) = components.next() {
        if name.is_empty()
            || name == "."
            || name == ".."
            || folded.ends_with(".egg-info")
            || folded.ends_with(".dist-info")
        {
            return false;
        }
        path.push(name);
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            return false;
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return false;
            }
        }
        if components.peek().is_none() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.nlink() != 1 {
                    return false;
                }
            }
            return metadata.is_file() && metadata.len() <= MAX_EXTERNAL_DATA_FILE_BYTES;
        }
        if !metadata.is_dir() {
            return false;
        }
    }
    false
}

/// Walk an in-project referenced directory and hash EVERY relevant file NOT covered by
/// `DependencyGraph` (catching `.gitignore`d dirs like `vendor_dep/`, excluded subdirs like
/// `.venv/src/dep` or `build/dep`, tracked subdirectories such as `pythonpath = ["lib"]` that are
/// not registered `DependencyGraph` source roots, sourceless `.pyc`, and native
/// `.dll`/`.so.*`/`.pyd` libraries), without folding tracked `.py` files under known source roots
/// into the global environment fingerprint.
#[allow(clippy::too_many_arguments)]
fn hash_uncovered_project_dir(
    hasher: &mut blake3::Hasher,
    root: &Path,
    project_canon: &Path,
    repo_index: &mut RepoIndexCache<'_>,
    root_is_known_source_root: bool,
    normalizer: &PortableNormalizer,
    walk_budget: &mut usize,
    cache_ctx: &StatCacheContext<'_>,
) -> Option<()> {
    let indexed_repo_py_files = repo_index.indexed_py_files()?;
    let mut files: Vec<PendingContentHash> = Vec::new();
    let mut alias_records: Vec<(String, String)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String, Option<PathBuf>)> =
        vec![(root.to_path_buf(), String::new(), None)];
    let is_repo_root = root == project_canon;

    while let Some((dir, rel_prefix, known_canon)) = stack.pop() {
        let canon_dir = match known_canon {
            Some(c) => c,
            None => clean_canonical_path(fs::canonicalize(&dir).ok()?),
        };
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                alias_records.push((rel_prefix, first_rel.clone()));
            }
            continue;
        }
        visited_dirs.insert(canon_dir.clone(), rel_prefix.clone());

        let mut children: Vec<(String, fs::DirEntry)> = Vec::new();
        for entry_res in fs::read_dir(&dir).ok()? {
            let entry = entry_res.ok()?;
            children.push((entry.file_name().to_string_lossy().into_owned(), entry));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs: Vec<(PathBuf, String, Option<PathBuf>)> = Vec::new();
        for (name, entry) in children {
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
            let path = entry.path();
            let DirEntryMetaResult::Ready(meta, is_symlink) =
                read_dir_entry_meta(&entry, &path, false)?
            else {
                return None;
            };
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
                let next_canon = if is_symlink {
                    None
                } else {
                    Some(canon_dir.join(entry.file_name()))
                };
                child_dirs.push((path, rel, next_canon));
            } else if meta.is_file() {
                let lower = name.to_ascii_lowercase();
                let is_pkg_data = is_external_package_data_file(&lower, meta.len());
                let is_relevant = lower.ends_with(".py")
                    || lower.ends_with(".pyi")
                    || lower.ends_with(".pyc")
                    || lower.ends_with(".pyo")
                    || lower.ends_with(".pth")
                    || lower.ends_with(".egg-link")
                    || is_native_shared_lib(&lower)
                    || lower == "entry_points.txt"
                    || lower == "metadata"
                    || lower == "pkg-info"
                    || is_pkg_data;
                if !is_relevant {
                    continue;
                }
                // Only skip tracked files when `root` itself is a known `DependencyGraph`
                // source root; otherwise `DependencyGraph` does not map imports relative to `root`
                // and skipping them would create a stale-cache soundness crack.
                if root_is_known_source_root && (lower.ends_with(".py") || is_pkg_data) {
                    let canon_file = if is_symlink {
                        fs::canonicalize(&path).map(clean_canonical_path).ok()
                    } else {
                        Some(canon_dir.join(entry.file_name()))
                    };
                    if let Some(cf) = canon_file
                        && let Some(repo_rel) = strip_prefix_portable(&cf, project_canon)
                        && indexed_repo_py_files.contains(&repo_rel)
                    {
                        continue;
                    }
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
                    stat: file_stat_from_metadata(&meta),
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
    let digests = hash_files_parallel_cached(&files, normalizer, cache_ctx, "proj", root)?;
    write_u64(hasher, files.len() as u64);
    for (item, (len, digest)) in files.iter().zip(digests) {
        write_lp(hasher, item.rel.as_bytes());
        if is_repo_root
            && repo_index
                .verify_output_paths
                .is_some_and(|paths| paths.contains(&item.rel))
            && is_regular_verify_cache_output(project_canon, &item.rel)
        {
            // Preserve the path and its place in the file inventory. This sentinel is
            // outside the range of supported text output sizes.
            write_u64(hasher, u64::MAX);
            hasher.update(&[0; 32]);
            let previous = repo_index
                .verify_output_digests
                .insert(item.rel.clone(), (len, digest));
            if previous.is_some_and(|value| value != (len, digest)) {
                return None;
            }
            continue;
        }
        write_u64(hasher, len);
        hasher.update(&digest);
    }
    Some(())
}

#[allow(clippy::too_many_arguments)]
fn hash_pythonpath(
    hasher: &mut blake3::Hasher,
    pypath: &str,
    project_canon: &Path,
    project_roots: &[&Path],
    venv_roots: &[&Path],
    repo_index: &mut RepoIndexCache<'_>,
    walk_budget: &mut usize,
    cache_ctx: &StatCacheContext<'_>,
) -> Option<()> {
    let normalizer = PortableNormalizer::new(project_roots, venv_roots, &[]);
    for raw_entry in std::env::split_paths(pypath) {
        // An empty component of a nonempty PYTHONPATH also resolves to the working directory.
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
                repo_index.observe_startup_path(&canon, true)?;
                if let Some(rel) = strip_prefix_portable(&canon, project_canon) {
                    write_lp(hasher, b"pp:project");
                    write_lp(hasher, rel.as_bytes());
                    if canon.is_dir() {
                        let root_is_known_source_root = repo_index.is_known_source_root(&rel);
                        hash_uncovered_project_dir(
                            hasher,
                            &canon,
                            project_canon,
                            repo_index,
                            root_is_known_source_root,
                            &normalizer,
                            walk_budget,
                            cache_ctx,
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
                    hash_external_code_dir(hasher, &canon, &normalizer, walk_budget, cache_ctx)?;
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
    cache_ctx: &StatCacheContext<'_>,
) -> Option<()> {
    let mut files: Vec<PendingContentHash> = Vec::new();
    let mut dir_records: Vec<(String, Option<String>)> = Vec::new();
    let mut visited_dirs: BTreeMap<PathBuf, String> = BTreeMap::new();
    let mut stack: Vec<(PathBuf, String, Option<PathBuf>)> =
        vec![(root.to_path_buf(), String::new(), None)];

    while let Some((dir, rel_prefix, known_canon)) = stack.pop() {
        let canon_dir = match known_canon {
            Some(c) => c,
            None => clean_canonical_path(fs::canonicalize(&dir).ok()?),
        };
        if let Some(first_rel) = visited_dirs.get(&canon_dir) {
            if !rel_prefix.is_empty() {
                dir_records.push((rel_prefix, Some(first_rel.clone())));
            }
            continue;
        }
        visited_dirs.insert(canon_dir.clone(), rel_prefix.clone());
        if !rel_prefix.is_empty() {
            dir_records.push((rel_prefix.clone(), None));
        }

        let mut children: Vec<(String, fs::DirEntry)> = Vec::new();
        for entry_res in fs::read_dir(&dir).ok()? {
            let entry = entry_res.ok()?;
            children.push((entry.file_name().to_string_lossy().into_owned(), entry));
        }
        children.sort_by(|a, b| a.0.cmp(&b.0));

        let mut child_dirs: Vec<(PathBuf, String, Option<PathBuf>)> = Vec::new();
        for (name, entry) in children {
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
            let path = entry.path();
            let DirEntryMetaResult::Ready(meta, is_symlink) =
                read_dir_entry_meta(&entry, &path, false)?
            else {
                return None;
            };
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
                let next_canon = if is_symlink {
                    None
                } else {
                    Some(canon_dir.join(entry.file_name()))
                };
                child_dirs.push((path, rel, next_canon));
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
                    || is_external_package_data_file(&lower, meta.len())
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
                        stat: file_stat_from_metadata(&meta),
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
    let digests = hash_files_parallel_cached(&files, normalizer, cache_ctx, "ext", root)?;
    write_u64(hasher, files.len() as u64);
    for (item, (len, digest)) in files.iter().zip(digests) {
        write_lp(hasher, item.rel.as_bytes());
        write_u64(hasher, len);
        hasher.update(&digest);
    }
    Some(())
}

fn is_external_package_data_file(lower: &str, file_size: u64) -> bool {
    if file_size > MAX_EXTERNAL_DATA_FILE_BYTES {
        return false;
    }
    if matches!(lower, "version" | "py.typed" | "manifest.in" | "license") {
        return true;
    }
    let Some((_, ext)) = lower.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "json"
            | "jsonl"
            | "ndjson"
            | "json5"
            | "yaml"
            | "yml"
            | "toml"
            | "ini"
            | "cfg"
            | "conf"
            | "properties"
            | "sql"
            | "html"
            | "htm"
            | "jinja"
            | "jinja2"
            | "j2"
            | "txt"
            | "csv"
            | "tsv"
            | "xml"
            | "xsd"
            | "xsl"
            | "svg"
            | "css"
            | "js"
            | "mjs"
            | "cjs"
            | "ts"
            | "graphql"
            | "gql"
            | "proto"
            | "avsc"
            | "pem"
            | "crt"
            | "dat"
            | "data"
            | "template"
            | "tmpl"
            | "tpl"
            | "md"
            | "rst"
            | "po"
            | "mo"
            | "schema"
            | "typed"
            | "mako"
            | "pt"
            | "pb"
    )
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

fn digest_open_file(mut file: File, buf: &mut [u8]) -> Option<FileDigest> {
    // Most interpreter files fit in one read. Hash those directly without
    // constructing a streaming hasher. Always check EOF, even on short reads.
    let mut used = 0;
    while used < buf.len() {
        let n = file.read(&mut buf[used..]).ok()?;
        if n == 0 {
            return Some((used as u64, *blake3::hash(&buf[..used]).as_bytes()));
        }
        used += n;
    }
    let mut file_hasher = blake3::Hasher::new();
    file_hasher.update(buf);
    let mut total = used as u64;
    loop {
        let n = file.read(buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        file_hasher.update(&buf[..n]);
    }
    Some((total, *file_hasher.finalize().as_bytes()))
}

fn hash_file_digest(path: &Path) -> Option<(u64, [u8; 32])> {
    let mut buf = [0u8; 64 * 1024];
    digest_open_file(File::open(path).ok()?, &mut buf)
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

pub(crate) fn write_lp(hasher: &mut blake3::Hasher, data: &[u8]) {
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

enum DirEntryMetaResult {
    Ready(fs::Metadata, bool),
    BrokenSymlink(PathBuf),
}

fn read_dir_entry_meta(
    entry: &fs::DirEntry,
    path: &Path,
    allow_broken_symlink: bool,
) -> Option<DirEntryMetaResult> {
    let ft = entry.file_type().ok()?;
    if !ft.is_symlink() {
        let entry_meta = entry.metadata().ok()?;
        #[cfg(windows)]
        let is_reparse = {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            (entry_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        };
        #[cfg(not(windows))]
        let is_reparse = false;
        if !is_reparse {
            return Some(DirEntryMetaResult::Ready(entry_meta, false));
        }
    }

    match fs::metadata(path) {
        Ok(m) => Some(DirEntryMetaResult::Ready(m, true)),
        Err(e) if allow_broken_symlink && e.kind() == ErrorKind::NotFound => {
            let sym_meta = fs::symlink_metadata(path).ok()?;
            if sym_meta.file_type().is_symlink() {
                let target = fs::read_link(path).ok()?;
                return Some(DirEntryMetaResult::BrokenSymlink(target));
            }
            None
        }
        Err(_) => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileStat {
    size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    extra_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StatCacheEntry {
    file_size: u64,
    mtime_ns: i128,
    ctime_ns: i128,
    extra_id: u64,
    normalizer_tag: u64,
    digest_len: u64,
    digest: [u8; 32],
}

struct MemStatCacheSlot {
    disk_len: u64,
    disk_mtime_ns: i128,
    entries: Arc<HashMap<String, StatCacheEntry>>,
}

static MEM_STAT_CACHE: OnceLock<Mutex<HashMap<PathBuf, MemStatCacheSlot>>> = OnceLock::new();

struct StatCacheContext<'a> {
    cache_dir: Option<&'a Path>,
    now_ns: i128,
}

impl<'a> StatCacheContext<'a> {
    fn new(cache_dir: Option<&'a Path>) -> Self {
        Self {
            cache_dir,
            now_ns: current_time_ns(),
        }
    }

    fn cache_file_for(&self, kind: &str, root: &Path) -> Option<PathBuf> {
        let dir = self.cache_dir?;
        let mut h = blake3::Hasher::new();
        write_lp(&mut h, b"pyrn.env-fp.stat-cache-key.v1");
        write_lp(&mut h, kind.as_bytes());
        let cleaned = clean_canonical_path(root.to_path_buf());
        let key_str = cleaned.to_string_lossy();
        if cfg!(windows) {
            write_lp(&mut h, key_str.to_ascii_lowercase().as_bytes());
        } else {
            write_lp(&mut h, key_str.as_bytes());
        }
        let hex = h.finalize().to_hex();
        Some(dir.join(format!("stat_{kind}_{}.bin", &hex.as_str()[..24])))
    }
}

fn default_env_fp_cache_dir() -> PathBuf {
    if let Some(custom) = std::env::var_os("PYRN_ENV_FP_CACHE_DIR")
        && !custom.is_empty()
    {
        return PathBuf::from(custom);
    }
    crate::isolation::default_cache_root().join("env-fp-v1")
}

fn verify_trusted_cache_file_meta(cache_file: &Path) -> Option<fs::Metadata> {
    let parent = cache_file.parent()?;
    let parent_meta = fs::symlink_metadata(parent).ok()?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return None;
    }
    let meta = fs::symlink_metadata(cache_file).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = crate::isolation::current_unix_uid()?;
        if parent_meta.uid() != expected_uid
            || (parent_meta.mode() & 0o002) != 0
            || meta.uid() != expected_uid
            || (meta.mode() & 0o002) != 0
        {
            return None;
        }
    }
    Some(meta)
}

fn read_trusted_cache_string(cache_file: &Path) -> Option<String> {
    verify_trusted_cache_file_meta(cache_file)?;
    fs::read_to_string(cache_file).ok()
}

fn system_time_to_ns(t: SystemTime) -> i128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i128,
        Err(e) => -(e.duration().as_nanos() as i128),
    }
}

fn current_time_ns() -> i128 {
    system_time_to_ns(SystemTime::now())
}

fn is_timestamp_cacheable(ts_ns: i128, now_ns: i128) -> bool {
    ts_ns <= now_ns && now_ns.saturating_sub(ts_ns) >= MTIME_RECENCY_GUARD_NS
}

fn is_stat_cacheable(st: &FileStat, now_ns: i128) -> bool {
    HAS_PERSISTENT_STAT_CACHE
        && is_timestamp_cacheable(st.mtime_ns, now_ns)
        && is_timestamp_cacheable(st.ctime_ns, now_ns)
}

fn file_stat_from_metadata(meta: &fs::Metadata) -> Option<FileStat> {
    let modified = meta.modified().ok()?;
    let mtime_ns = system_time_to_ns(modified);
    #[cfg(unix)]
    let (ctime_ns, extra_id) = {
        use std::os::unix::fs::MetadataExt;
        let ctime_ns = (meta.ctime() as i128)
            .saturating_mul(1_000_000_000)
            .saturating_add(meta.ctime_nsec() as i128);
        let extra_id = meta.ino() ^ meta.dev().rotate_left(29);
        (ctime_ns, extra_id)
    };
    #[cfg(not(unix))]
    let (ctime_ns, extra_id) = (0i128, 0u64);
    Some(FileStat {
        size: meta.len(),
        mtime_ns,
        ctime_ns,
        extra_id,
    })
}

fn load_stat_cache(cache_file: &Path) -> Arc<HashMap<String, StatCacheEntry>> {
    let Some(meta) = verify_trusted_cache_file_meta(cache_file) else {
        return Arc::new(HashMap::new());
    };
    let disk_len = meta.len();
    let disk_mtime_ns = meta.modified().map(system_time_to_ns).unwrap_or(0);

    let mem = MEM_STAT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = mem.lock()
        && let Some(slot) = guard.get(cache_file)
        && slot.disk_len == disk_len
        && slot.disk_mtime_ns == disk_mtime_ns
    {
        return Arc::clone(&slot.entries);
    }

    let Ok(bytes) = fs::read(cache_file) else {
        return Arc::new(HashMap::new());
    };
    let Some(parsed) = parse_stat_cache_bytes(&bytes) else {
        return Arc::new(HashMap::new());
    };
    let entries = Arc::new(parsed);

    if let Ok(mut guard) = mem.lock() {
        if guard.len() >= MAX_MEM_STAT_CACHE_ROOTS && !guard.contains_key(cache_file) {
            guard.clear();
        }
        guard.insert(
            cache_file.to_path_buf(),
            MemStatCacheSlot {
                disk_len,
                disk_mtime_ns,
                entries: Arc::clone(&entries),
            },
        );
    }
    entries
}

fn parse_stat_cache_bytes(bytes: &[u8]) -> Option<HashMap<String, StatCacheEntry>> {
    // Header (8 magic + 4 count) + trailer (32 BLAKE3 digest).
    if bytes.len() < 8 + 4 + 32 {
        return None;
    }
    let payload_len = bytes.len() - 32;
    let payload = &bytes[..payload_len];
    let trailer = &bytes[payload_len..];
    if &payload[..8] != ENV_FP_STAT_CACHE_MAGIC {
        return None;
    }
    let expected_hash = blake3::hash(payload);
    if expected_hash.as_bytes() != trailer {
        return None;
    }

    let count = u32::from_le_bytes(payload[8..12].try_into().ok()?) as usize;
    if count > MAX_STAT_CACHE_ENTRIES {
        return None;
    }

    let mut map = HashMap::with_capacity(count);
    let mut off = 12usize;
    for _ in 0..count {
        if off + 4 > payload_len {
            return None;
        }
        let path_len = u32::from_le_bytes(payload[off..off + 4].try_into().ok()?) as usize;
        off += 4;
        if off + path_len + 96 > payload_len {
            return None;
        }
        let rel = std::str::from_utf8(&payload[off..off + path_len])
            .ok()?
            .to_owned();
        off += path_len;
        let file_size = u64::from_le_bytes(payload[off..off + 8].try_into().ok()?);
        off += 8;
        let mtime_ns = i128::from_le_bytes(payload[off..off + 16].try_into().ok()?);
        off += 16;
        let ctime_ns = i128::from_le_bytes(payload[off..off + 16].try_into().ok()?);
        off += 16;
        let extra_id = u64::from_le_bytes(payload[off..off + 8].try_into().ok()?);
        off += 8;
        let normalizer_tag = u64::from_le_bytes(payload[off..off + 8].try_into().ok()?);
        off += 8;
        let digest_len = u64::from_le_bytes(payload[off..off + 8].try_into().ok()?);
        off += 8;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&payload[off..off + 32]);
        off += 32;

        map.insert(
            rel,
            StatCacheEntry {
                file_size,
                mtime_ns,
                ctime_ns,
                extra_id,
                normalizer_tag,
                digest_len,
                digest,
            },
        );
    }

    if off != payload_len {
        return None;
    }
    Some(map)
}

fn serialize_stat_cache_bytes(entries: &HashMap<String, StatCacheEntry>) -> Option<Vec<u8>> {
    let count = u32::try_from(entries.len()).ok()?;
    let mut sorted: Vec<(&String, &StatCacheEntry)> = entries.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let est_size = 12 + 32 + sorted.iter().map(|(k, _)| 100 + k.len()).sum::<usize>();
    let mut buf = Vec::with_capacity(est_size);
    buf.extend_from_slice(ENV_FP_STAT_CACHE_MAGIC);
    buf.extend_from_slice(&count.to_le_bytes());

    for (rel, entry) in sorted {
        let rel_bytes = rel.as_bytes();
        let rel_len = u32::try_from(rel_bytes.len()).ok()?;
        buf.extend_from_slice(&rel_len.to_le_bytes());
        buf.extend_from_slice(rel_bytes);
        buf.extend_from_slice(&entry.file_size.to_le_bytes());
        buf.extend_from_slice(&entry.mtime_ns.to_le_bytes());
        buf.extend_from_slice(&entry.ctime_ns.to_le_bytes());
        buf.extend_from_slice(&entry.extra_id.to_le_bytes());
        buf.extend_from_slice(&entry.normalizer_tag.to_le_bytes());
        buf.extend_from_slice(&entry.digest_len.to_le_bytes());
        buf.extend_from_slice(&entry.digest);
    }

    let trailer = blake3::hash(&buf);
    buf.extend_from_slice(trailer.as_bytes());
    Some(buf)
}

fn save_stat_cache_atomic(cache_file: &Path, entries: HashMap<String, StatCacheEntry>) {
    let Some(bytes) = serialize_stat_cache_bytes(&entries) else {
        return;
    };
    if !write_file_atomic(cache_file, &bytes) {
        return;
    }
    if let Ok(meta) = fs::metadata(cache_file) {
        let disk_len = meta.len();
        let disk_mtime_ns = meta.modified().map(system_time_to_ns).unwrap_or(0);
        let mem = MEM_STAT_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut guard) = mem.lock() {
            if guard.len() >= MAX_MEM_STAT_CACHE_ROOTS && !guard.contains_key(cache_file) {
                guard.clear();
            }
            guard.insert(
                cache_file.to_path_buf(),
                MemStatCacheSlot {
                    disk_len,
                    disk_mtime_ns,
                    entries: Arc::new(entries),
                },
            );
        }
    }
}

fn write_file_atomic(target: &Path, bytes: &[u8]) -> bool {
    let Some(parent) = target.parent() else {
        return false;
    };
    #[cfg(unix)]
    {
        let default_root = crate::isolation::default_cache_root();
        if parent.starts_with(&default_root) {
            if let Some(root_parent) = default_root.parent()
                && fs::create_dir_all(root_parent).is_err()
            {
                return false;
            }
            if crate::isolation::ensure_private_user_dir(&default_root).is_err() {
                return false;
            }
        }
        if crate::isolation::create_private_dir_recursive(parent).is_err() {
            return false;
        }
    }
    #[cfg(not(unix))]
    {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    crate::isolation::write_private_file_atomic(target, bytes).is_ok()
}

/// Detect Windows Store App Execution Alias (`IO_REPARSE_TAG_APPEXECLINK`) 0-byte reparse stubs
/// which exist under `WindowsApps` but fail `File::open` with `ERROR_CANT_ACCESS_FILE` (1920).
fn is_windows_app_exec_alias(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        const ERROR_CANT_ACCESS_FILE: i32 = 1920;
        const ERROR_CANT_RESOLVE_FILENAME: i32 = 1921;
        let Ok(sym) = fs::symlink_metadata(path) else {
            return false;
        };
        if sym.len() != 0 || (sym.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
            return false;
        }
        match File::open(path) {
            Err(e) => matches!(
                e.raw_os_error(),
                Some(ERROR_CANT_ACCESS_FILE | ERROR_CANT_RESOLVE_FILENAME)
            ),
            Ok(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn dir_has_windows_app_exec_alias(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        for name in ["python.exe", "python3.exe"] {
            if is_windows_app_exec_alias(&dir.join(name)) {
                return true;
            }
        }
        false
    }
    #[cfg(not(windows))]
    {
        let _ = dir;
        false
    }
}

fn has_any_static_stdlib(
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
    static_base_prefixes: &[PathBuf],
    py_ver: Option<PythonVersion>,
) -> bool {
    let mut prefixes = static_base_prefixes.to_vec();
    if pyvenv_cfg.is_some()
        && let Some(vroot) = venv_root
    {
        prefixes.retain(|p| p != vroot);
    }
    let mut dirs = Vec::new();
    let mut seen_dirs = BTreeSet::new();
    let mut zips = Vec::new();
    let mut seen_zips = BTreeSet::new();
    for prefix in &prefixes {
        if discover_stdlib_targets_under_prefix(
            prefix,
            py_ver,
            &mut dirs,
            &mut seen_dirs,
            &mut zips,
            &mut seen_zips,
        )
        .is_none()
        {
            return false;
        }
    }
    !dirs.is_empty() || !zips.is_empty()
}

fn merge_base_prefixes(
    static_prefixes: &[PathBuf],
    probed: Option<&ProbedInterpreterLayout>,
) -> Vec<PathBuf> {
    let mut out = static_prefixes.to_vec();
    let mut seen: BTreeSet<PathBuf> = out.iter().cloned().collect();
    if let Some(layout) = probed {
        for cand in layout
            .base_prefix
            .iter()
            .chain(layout.base_exec_prefix.iter())
        {
            let norm = fs::canonicalize(cand)
                .map(clean_canonical_path)
                .unwrap_or_else(|_| cand.clone());
            if norm.is_dir() && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct ProbedInterpreterLayout {
    base_prefix: Option<PathBuf>,
    base_exec_prefix: Option<PathBuf>,
    os_dir: Option<PathBuf>,
    base_executable: Option<PathBuf>,
    user_site: Option<PathBuf>,
    version_major: Option<u32>,
    version_minor: Option<u32>,
    free_threaded: bool,
    stdlib_module_count: usize,
}

impl ProbedInterpreterLayout {
    fn python_version(&self) -> Option<PythonVersion> {
        Some(PythonVersion {
            major: self.version_major?,
            minor: self.version_minor?,
            free_threaded: self.free_threaded,
        })
    }

    fn is_still_valid_on_disk(&self, venv_root: Option<&Path>) -> bool {
        if self.stdlib_module_count == 0 {
            return false;
        }
        let mut any_usable_dir = false;
        for dir in [&self.base_prefix, &self.base_exec_prefix, &self.os_dir]
            .into_iter()
            .flatten()
        {
            if !dir.is_dir() {
                return false;
            }
            if venv_root.is_none_or(|vr| dir != vr) {
                any_usable_dir = true;
            }
        }
        if let Some(ref be) = self.base_executable
            && !be.is_file()
        {
            return false;
        }
        any_usable_dir
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
struct ProbeCacheIdentity {
    schema_version: u32,
    exe_path: String,
    exe_size: u64,
    exe_mtime_ns: i128,
    pyvenv_cfg_hash: Option<String>,
    home_alias_path: Option<String>,
    home_alias_size: Option<u64>,
    home_alias_mtime_ns: Option<i128>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct ProbeCacheRecord {
    identity: ProbeCacheIdentity,
    layout: ProbedInterpreterLayout,
}

static MEM_PROBE_CACHE: OnceLock<Mutex<HashMap<ProbeCacheIdentity, ProbedInterpreterLayout>>> =
    OnceLock::new();

const INTERPRETER_PROBE_SNIPPET: &str = concat!(
    "import os, site, sys\n",
    "if hasattr(sys.stdout, 'reconfigure'):\n",
    "    sys.stdout.reconfigure(encoding='utf-8', errors='strict')\n",
    "os_file = getattr(os, '__file__', None) or ''\n",
    "if not os_file or not os.path.isfile(os_file):\n",
    "    for d in sys.path:\n",
    "        cand = os.path.join(d, 'os.py')\n",
    "        if d and os.path.isfile(cand):\n",
    "            os_file = cand\n",
    "            break\n",
    "try:\n",
    "    user_site = site.getusersitepackages() or ''\n",
    "except Exception:\n",
    "    user_site = ''\n",
    "print('BP=' + (sys.base_prefix or ''))\n",
    "print('BEP=' + (sys.base_exec_prefix or ''))\n",
    "print('BEXE=' + (getattr(sys, '_base_executable', None) or ''))\n",
    "print('OS=' + os_file)\n",
    "print('USERSITE=' + str(user_site))\n",
    "print('VER=' + f'{sys.version_info[0]}.{sys.version_info[1]}')\n",
    "print('ABI=' + (getattr(sys, 'abiflags', None) or ''))\n",
    "print('STDLIB_N=' + str(len(getattr(sys, 'stdlib_module_names', ()))))\n",
);

fn build_probe_cache_identity(
    exe_path: &Path,
    pyvenv_cfg: Option<&PyvenvCfg>,
    pyvenv_cfg_hash: Option<&[u8; 32]>,
) -> Option<ProbeCacheIdentity> {
    let exe_sym = fs::symlink_metadata(exe_path).ok()?;
    let exe_mtime_ns = exe_sym.modified().map(system_time_to_ns).ok()?;
    let exe_str = {
        let raw = clean_canonical_path(exe_path.to_path_buf())
            .to_string_lossy()
            .into_owned();
        if cfg!(windows) {
            raw.to_ascii_lowercase()
        } else {
            raw
        }
    };

    let (home_alias_path, home_alias_size, home_alias_mtime_ns) =
        if let Some(home) = pyvenv_cfg.and_then(|c| c.home.as_deref()) {
            let mut found = (None, None, None);
            for cand_name in ["python.exe", "python3.exe", "python3", "python"] {
                let cand = home.join(cand_name);
                if let Ok(sym) = fs::symlink_metadata(&cand)
                    && let Ok(mt) = sym.modified().map(system_time_to_ns)
                {
                    let p_str = cand.to_string_lossy().into_owned();
                    found = (
                        Some(if cfg!(windows) {
                            p_str.to_ascii_lowercase()
                        } else {
                            p_str
                        }),
                        Some(sym.len()),
                        Some(mt),
                    );
                    break;
                }
            }
            found
        } else {
            (None, None, None)
        };

    let cfg_hash_hex = pyvenv_cfg_hash.map(|b| {
        let mut s = String::with_capacity(64);
        for byte in b {
            use std::fmt::Write;
            let _ = write!(&mut s, "{byte:02x}");
        }
        s
    });

    Some(ProbeCacheIdentity {
        schema_version: PROBE_CACHE_SCHEMA_VERSION,
        exe_path: exe_str,
        exe_size: exe_sym.len(),
        exe_mtime_ns,
        pyvenv_cfg_hash: cfg_hash_hex,
        home_alias_path,
        home_alias_size,
        home_alias_mtime_ns,
    })
}

fn probe_cache_file_path(cache_dir: &Path, identity: &ProbeCacheIdentity) -> PathBuf {
    let mut h = blake3::Hasher::new();
    write_lp(&mut h, b"pyrn.env-fp.probe-cache-key.v1");
    write_lp(&mut h, identity.exe_path.as_bytes());
    if let Some(ref ch) = identity.pyvenv_cfg_hash {
        write_lp(&mut h, ch.as_bytes());
    }
    let hex = h.finalize().to_hex();
    cache_dir.join(format!("probe_{}.json", &hex.as_str()[..24]))
}

fn probe_interpreter_layout_cached(
    exe_path: &Path,
    venv_root: Option<&Path>,
    pyvenv_cfg: Option<&PyvenvCfg>,
    pyvenv_cfg_hash: Option<&[u8; 32]>,
    stat_cache_dir: Option<&Path>,
) -> Option<ProbedInterpreterLayout> {
    let identity_opt = stat_cache_dir
        .and_then(|_| build_probe_cache_identity(exe_path, pyvenv_cfg, pyvenv_cfg_hash));

    if let Some(ref identity) = identity_opt {
        let mem = MEM_PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = mem.lock()
            && let Some(cached) = guard.get(identity)
            && cached.is_still_valid_on_disk(venv_root)
        {
            return Some(cached.clone());
        }

        if let Some(cache_dir) = stat_cache_dir {
            let cache_file = probe_cache_file_path(cache_dir, identity);
            if let Some(raw) = read_trusted_cache_string(&cache_file)
                && let Ok(record) = serde_json::from_str::<ProbeCacheRecord>(&raw)
                && record.identity == *identity
                && record.layout.is_still_valid_on_disk(venv_root)
            {
                if let Ok(mut guard) = mem.lock() {
                    if guard.len() >= MAX_MEM_PROBE_CACHE_ENTRIES && !guard.contains_key(identity) {
                        guard.clear();
                    }
                    guard.insert(identity.clone(), record.layout.clone());
                }
                return Some(record.layout);
            }
        }
    }

    let layout = run_isolated_interpreter_probe(exe_path)?;
    if !layout.is_still_valid_on_disk(venv_root) {
        return None;
    }

    if let (Some(cache_dir), Some(identity)) = (stat_cache_dir, identity_opt) {
        let record = ProbeCacheRecord {
            identity: identity.clone(),
            layout: layout.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec(&record) {
            let cache_file = probe_cache_file_path(cache_dir, &identity);
            let _ = write_file_atomic(&cache_file, &bytes);
        }
        let mem = MEM_PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(mut guard) = mem.lock() {
            if guard.len() >= MAX_MEM_PROBE_CACHE_ENTRIES && !guard.contains_key(&identity) {
                guard.clear();
            }
            guard.insert(identity, layout.clone());
        }
    }

    Some(layout)
}

fn run_isolated_interpreter_probe(exe_path: &Path) -> Option<ProbedInterpreterLayout> {
    // Pass `-X utf8` (honored even under `-I`, which implies `-E` and ignores `PYTHON*` env vars)
    // alongside `sys.stdout.reconfigure(encoding='utf-8')` in the snippet so non-ASCII Windows
    // user-profile paths always emit valid UTF-8.
    let output = Command::new(exe_path)
        .args(["-I", "-S", "-X", "utf8", "-c", INTERPRETER_PROBE_SNIPPET])
        .env_remove("PYTHONHOME")
        .env_remove("PYTHONPATH")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = std::str::from_utf8(&output.stdout).ok()?;
    parse_probe_output(stdout)
}

fn parse_probe_output(stdout: &str) -> Option<ProbedInterpreterLayout> {
    let mut bp_raw: Option<String> = None;
    let mut bep_raw: Option<String> = None;
    let mut bexe_raw: Option<String> = None;
    let mut os_raw: Option<String> = None;
    let mut user_site_raw: Option<String> = None;
    let mut ver_raw: Option<String> = None;
    let mut abi_raw: Option<String> = None;
    let mut stdlib_module_count: usize = 0;

    for line in stdout.lines() {
        let trimmed = line.trim_end_matches('\r');
        if let Some(v) = trimmed.strip_prefix("BP=") {
            if !v.is_empty() {
                bp_raw = Some(v.to_owned());
            }
        } else if let Some(v) = trimmed.strip_prefix("BEP=") {
            if !v.is_empty() {
                bep_raw = Some(v.to_owned());
            }
        } else if let Some(v) = trimmed.strip_prefix("BEXE=") {
            if !v.is_empty() {
                bexe_raw = Some(v.to_owned());
            }
        } else if let Some(v) = trimmed.strip_prefix("OS=") {
            if !v.is_empty() {
                os_raw = Some(v.to_owned());
            }
        } else if let Some(v) = trimmed.strip_prefix("USERSITE=") {
            if !v.is_empty() {
                user_site_raw = Some(v.to_owned());
            }
        } else if let Some(v) = trimmed.strip_prefix("VER=") {
            if !v.is_empty() {
                ver_raw = Some(v.to_owned());
            }
        } else if let Some(v) = trimmed.strip_prefix("ABI=") {
            abi_raw = Some(v.to_owned());
        } else if let Some(v) = trimmed.strip_prefix("STDLIB_N=")
            && let Ok(n) = v.parse::<usize>()
        {
            stdlib_module_count = n;
        }
    }

    let canon_existing_dir = |raw: Option<String>| -> Option<PathBuf> {
        let p = PathBuf::from(raw?);
        if !p.is_dir() {
            return None;
        }
        fs::canonicalize(&p).map(clean_canonical_path).ok()
    };

    let base_prefix = canon_existing_dir(bp_raw);
    let base_exec_prefix = canon_existing_dir(bep_raw);
    let os_dir = os_raw.and_then(|raw| {
        let p = PathBuf::from(raw);
        let parent = p.parent()?;
        if !parent.is_dir() {
            return None;
        }
        fs::canonicalize(parent).map(clean_canonical_path).ok()
    });
    let base_executable = bexe_raw.and_then(|raw| {
        let p = PathBuf::from(raw);
        if is_windows_app_exec_alias(&p) || !p.is_file() {
            return None;
        }
        fs::canonicalize(&p).map(clean_canonical_path).ok()
    });
    let user_site = user_site_raw.map(PathBuf::from);

    let parsed_ver = ver_raw.as_deref().and_then(parse_version_numbers);
    let free_threaded = parsed_ver.is_some_and(|v| v.free_threaded)
        || abi_raw.as_deref().is_some_and(|a| a.contains('t'));

    if base_prefix.is_none() && base_exec_prefix.is_none() && os_dir.is_none() {
        return None;
    }

    Some(ProbedInterpreterLayout {
        base_prefix,
        base_exec_prefix,
        os_dir,
        base_executable,
        user_site,
        version_major: parsed_ver.map(|v| v.major),
        version_minor: parsed_ver.map(|v| v.minor),
        free_threaded,
        stdlib_module_count,
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
struct PyVersionCacheKey {
    exe_path: String,
    exe_size: u64,
    exe_mtime_ns: i128,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct PyVersionCacheRecord {
    key: PyVersionCacheKey,
    version: String,
}

static MEM_PY_VERSION_CACHE: OnceLock<Mutex<HashMap<PyVersionCacheKey, String>>> = OnceLock::new();

fn extract_major_minor_patch(raw: &str) -> Option<String> {
    let mut parts = raw.trim().split('.');
    let maj: u32 = parts.next()?.parse().ok()?;
    let min: u32 = parts.next()?.parse().ok()?;
    let patch_raw = parts.next()?;
    let patch_digits: String = patch_raw.chars().take_while(char::is_ascii_digit).collect();
    if patch_digits.is_empty() {
        return None;
    }
    let patch: u32 = patch_digits.parse().ok()?;
    Some(format!("{maj}.{min}.{patch}"))
}

fn py_version_cache_file_path(cache_dir: &Path, key: &PyVersionCacheKey) -> PathBuf {
    let mut h = blake3::Hasher::new();
    write_lp(&mut h, b"pyrn.env-fp.pyver-cache-key.v1");
    write_lp(&mut h, key.exe_path.as_bytes());
    let hex = h.finalize().to_hex();
    cache_dir.join(format!("pyver_{}.json", &hex.as_str()[..24]))
}

/// Collect interpreter `site-packages` / `dist-packages` / user-site / `.pth` / `.egg-link`
/// search directories once for reuse across addopts capability detection and plugin discovery.
pub(crate) fn collect_python_interpreter_site_dirs(
    project_root: &Path,
    python_exe: Option<&str>,
    env_map: Option<&BTreeMap<String, String>>,
) -> Vec<PathBuf> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push_dir = |cand: &Path| {
        if cand.is_dir() {
            let canon =
                clean_canonical_path(fs::canonicalize(cand).unwrap_or_else(|_| cand.to_path_buf()));
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    };

    if let Some(py) = python_exe
        && !py.trim().is_empty()
    {
        let owned_env;
        let effective_env = match env_map {
            Some(m) => m,
            None => {
                owned_env = crate::collect_normalized_env();
                &owned_env
            }
        };
        if let Some(exe_path) = resolve_python_exe_for_project(py, &root_canon, effective_env) {
            let canon_exe = clean_canonical_path(
                fs::canonicalize(&exe_path).unwrap_or_else(|_| exe_path.clone()),
            );
            let located_venv = locate_pyvenv_cfg(&exe_path).flatten();
            let venv_root = located_venv.as_ref().map(|v| v.canon_root.as_path());
            let pyvenv_cfg = located_venv.as_ref().map(|v| &v.cfg);
            let py_ver = detect_python_version(&exe_path, &canon_exe, venv_root, pyvenv_cfg);

            let mut site_dirs: Vec<PathBuf> = Vec::new();
            if let Some(vroot) = venv_root {
                site_dirs.extend(discover_site_dirs_under_prefix(vroot, py_ver, false));
                if pyvenv_cfg.is_some_and(|c| c.include_system_site_packages) {
                    for prefix in collect_base_prefixes(&exe_path, &canon_exe, pyvenv_cfg) {
                        site_dirs.extend(discover_site_dirs_under_prefix(&prefix, py_ver, true));
                    }
                }
            } else {
                for prefix in collect_base_prefixes(&exe_path, &canon_exe, None) {
                    site_dirs.extend(discover_site_dirs_under_prefix(&prefix, py_ver, true));
                }
                if env_get(effective_env, "PYTHONNOUSERSITE").is_none_or(str::is_empty)
                    && let Some(v) = py_ver
                    && let Some(user_cands) =
                        resolve_user_site_candidates(v, &root_canon, effective_env)
                {
                    site_dirs.extend(user_cands);
                }
            }

            let mut pth_targets: Vec<PathBuf> = Vec::new();
            for site_dir in &site_dirs {
                push_dir(site_dir);
                let Ok(entries) = fs::read_dir(site_dir) else {
                    continue;
                };
                for ent in entries.flatten() {
                    let fname = ent.file_name();
                    let lower = fname.to_string_lossy().to_ascii_lowercase();
                    if !(lower.ends_with(".pth") || lower.ends_with(".egg-link")) {
                        continue;
                    }
                    let Ok(text) = fs::read_to_string(ent.path()) else {
                        continue;
                    };
                    for line in text.lines() {
                        let trimmed = line.trim();
                        if trimmed.is_empty()
                            || trimmed.starts_with('#')
                            || trimmed.starts_with("import ")
                            || trimmed.starts_with("import\t")
                        {
                            continue;
                        }
                        let p = PathBuf::from(trimmed);
                        let resolved = if p.is_absolute() { p } else { site_dir.join(p) };
                        if resolved.is_dir() {
                            pth_targets.push(resolved);
                        }
                    }
                }
            }
            for dir in pth_targets {
                push_dir(&dir);
            }
        }
    }

    out
}

/// Assemble ordered plugin search directories (`PYTHONPATH`, configured `extra_pythonpath`,
/// `project_root`, and pre-computed `interpreter_site_dirs`) with canonical deduplication.
pub(crate) fn assemble_python_plugin_search_dirs(
    root_canon: &Path,
    extra_pythonpath: &[String],
    env_pythonpath: Option<&str>,
    interpreter_site_dirs: &[PathBuf],
) -> Vec<PathBuf> {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    let mut push_dir = |cand: &Path| {
        if cand.is_dir() {
            let canon =
                clean_canonical_path(fs::canonicalize(cand).unwrap_or_else(|_| cand.to_path_buf()));
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    };

    // 1. Effective `PYTHONPATH` entries (preserving Python's path order).
    if let Some(raw_pp) = env_pythonpath
        && !raw_pp.trim().is_empty()
    {
        for entry in std::env::split_paths(raw_pp) {
            if entry.as_os_str().is_empty() {
                continue;
            }
            let abs = if entry.is_absolute() {
                entry
            } else {
                root_canon.join(entry)
            };
            push_dir(&abs);
        }
    }

    // 2. Configured `source_roots` / pytest `pythonpath` entries and repository root.
    for raw in extra_pythonpath {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            root_canon.join(p)
        };
        push_dir(&abs);
    }
    push_dir(root_canon);

    // 3. Pre-resolved interpreter `site-packages` / `dist-packages` / user-site / `.pth` targets.
    for dir in interpreter_site_dirs {
        if seen.insert(dir.clone()) {
            out.push(dir.clone());
        }
    }

    out
}

/// Resolve effective directories searched by Python's `importlib.metadata` and module loader
/// (`PYTHONPATH`, configured `pythonpath`, repo root, `site-packages`/`dist-packages` derived from
/// `python_exe` honoring PEP 405 `pyvenv.cfg` `include-system-site-packages`, optional user-site,
/// and `.pth`/`.egg-link` path entries) using pure filesystem inspection (0 subprocess spawns).
pub(crate) fn collect_python_plugin_search_dirs(
    project_root: &Path,
    python_exe: Option<&str>,
    extra_pythonpath: &[String],
    env_pythonpath: Option<&str>,
    env_map: Option<&BTreeMap<String, String>>,
) -> Vec<PathBuf> {
    let root_canon = clean_canonical_path(
        fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
    );
    let site_dirs = collect_python_interpreter_site_dirs(&root_canon, python_exe, env_map);
    assemble_python_plugin_search_dirs(&root_canon, extra_pythonpath, env_pythonpath, &site_dirs)
}

/// Resolve the exact `major.minor.patch` Python version for dynamic trace metadata without
/// spawning a subprocess on venvs (reads `pyvenv.cfg` directly and falls back to a stat-keyed
/// persistent cache before probing Python once).
pub(crate) fn resolve_python_version_fast(
    project_root: &Path,
    python_exe: &str,
    runtime_fp_opt: Option<&InterpreterEnvFingerprint>,
) -> String {
    let resolved_exe = runtime_fp_opt
        .map(|fp| fp.resolved_python_exe.clone())
        .or_else(|| {
            let env_map = crate::collect_normalized_env();
            resolve_python_exe_for_project(python_exe, project_root, &env_map)
        })
        .unwrap_or_else(|| PathBuf::from(python_exe));

    // Fast path 1 (0 subprocesses): PEP 405 `pyvenv.cfg` records `version_info` / `version`.
    if let Some(Some(located)) = locate_pyvenv_cfg(&resolved_exe) {
        let raw_ver = located
            .cfg
            .portable_fields
            .get("version_info")
            .or_else(|| located.cfg.portable_fields.get("version"));
        if let Some(ver) = raw_ver.and_then(|s| extract_major_minor_patch(s)) {
            return ver;
        }
    }

    // Fast path 2 (0 subprocesses on warm cache): stat-keyed in-memory + disk probe cache.
    let cache_key = fs::symlink_metadata(&resolved_exe).ok().and_then(|meta| {
        let mtime_ns = meta.modified().map(system_time_to_ns).ok()?;
        let exe_str = {
            let raw = clean_canonical_path(resolved_exe.clone())
                .to_string_lossy()
                .into_owned();
            if cfg!(windows) {
                raw.to_ascii_lowercase()
            } else {
                raw
            }
        };
        Some(PyVersionCacheKey {
            exe_path: exe_str,
            exe_size: meta.len(),
            exe_mtime_ns: mtime_ns,
        })
    });

    let cache_dir = default_env_fp_cache_dir();
    if let Some(ref key) = cache_key {
        let mem = MEM_PY_VERSION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
        if let Ok(guard) = mem.lock()
            && let Some(ver) = guard.get(key)
        {
            return ver.clone();
        }
        let disk_file = py_version_cache_file_path(&cache_dir, key);
        if let Some(raw) = read_trusted_cache_string(&disk_file)
            && let Ok(rec) = serde_json::from_str::<PyVersionCacheRecord>(&raw)
            && rec.key == *key
            && !rec.version.is_empty()
        {
            if let Ok(mut guard) = mem.lock() {
                if guard.len() >= MAX_MEM_PROBE_CACHE_ENTRIES && !guard.contains_key(key) {
                    guard.clear();
                }
                guard.insert(key.clone(), rec.version.clone());
            }
            return rec.version;
        }
    }

    // Cold fallback (non-venv system interpreter, first probe only): spawn minimal `-I -S` check.
    if let Ok(output) = Command::new(&resolved_exe)
        .args([
            "-I",
            "-S",
            "-c",
            "import sys; print('.'.join(map(str, sys.version_info[:3])))",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        && output.status.success()
    {
        let ver = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        if !ver.is_empty() {
            if let Some(key) = cache_key {
                let record = PyVersionCacheRecord {
                    key: key.clone(),
                    version: ver.clone(),
                };
                if let Ok(bytes) = serde_json::to_vec(&record) {
                    let disk_file = py_version_cache_file_path(&cache_dir, &key);
                    let _ = write_file_atomic(&disk_file, &bytes);
                }
                let mem = MEM_PY_VERSION_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
                if let Ok(mut guard) = mem.lock() {
                    if guard.len() >= MAX_MEM_PROBE_CACHE_ENTRIES && !guard.contains_key(&key) {
                        guard.clear();
                    }
                    guard.insert(key, ver.clone());
                }
            }
            return ver;
        }
    }

    runtime_fp_opt
        .and_then(|fp| fp.python_version)
        .map(|(maj, min)| format!("{maj}.{min}"))
        .unwrap_or_else(|| "unknown".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    thread_local! {
        pub(super) static WINDOWS_STAT_HITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[cfg(windows)]
    #[test]
    fn windows_stat_cache_skips_the_previous_table_for_small_modules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let mut ctx = StatCacheContext::new(Some(root));
        ctx.now_ns += 10_000_000_000;
        let table = ctx.cache_file_for("test", root).unwrap();
        fs::write(&table, serialize_stat_cache_bytes(&HashMap::new()).unwrap()).unwrap();
        let path = root.join("module.py");
        let contents = vec![b'a'; 8192];
        fs::write(&path, &contents).unwrap();
        let item = PendingContentHash {
            rel: "module.py".into(),
            stat: file_stat_from_metadata(&fs::metadata(&path).unwrap()),
            path,
            normalize_text: false,
        };
        let normalizer = PortableNormalizer::new(&[], &[], &[]);
        let hashes = hash_files_parallel_cached(&[item], &normalizer, &ctx, "test", root).unwrap();
        assert_eq!(hashes, [(8192, *blake3::hash(&contents).as_bytes())]);
        assert!(
            !MEM_STAT_CACHE
                .get()
                .is_some_and(|cache| cache.lock().unwrap().contains_key(&table))
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_stat_cache_reuses_aged_ntfs_files_and_rejects_restored_mtimes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let modules = [
            ("tiny.py", 64),
            ("small.py", 2048),
            ("medium.py", 8192),
            ("below.py", 65535),
            ("eligible.py", 65536),
            ("library.dll", 1048576),
        ];
        for (name, size) in modules {
            fs::write(root.join(name), vec![b'a'; size]).unwrap();
        }
        let items = || {
            modules
                .iter()
                .map(|&(name, _)| {
                    let path = root.join(name);
                    PendingContentHash {
                        rel: name.into(),
                        stat: file_stat_from_metadata(&fs::metadata(&path).unwrap()),
                        path,
                        normalize_text: name.ends_with(".py"),
                    }
                })
                .collect::<Vec<_>>()
        };
        let cache = root.join("cache");
        let mut ctx = StatCacheContext::new(Some(&cache));
        let normalizer = PortableNormalizer::new(&[], &[], &[]);
        assert!(windows_stamp_candidates(&items(), ctx.now_ns).is_empty());
        // Advance the clock past the recency guard without sleeping in CI.
        ctx.now_ns += 10_000_000_000;
        let pending = items();
        assert!(windows_stamp_candidates(&pending[..4], ctx.now_ns).is_empty());
        assert_eq!(windows_stamp_candidates(&pending, ctx.now_ns)[root], [4, 5]);
        let hash = || {
            WINDOWS_STAT_HITS.set(0);
            hash_files_parallel_cached(&items(), &normalizer, &ctx, "test", root).unwrap()
        };
        let before = hash();
        assert_eq!(WINDOWS_STAT_HITS.get(), 0);
        let table = load_stat_cache(&ctx.cache_file_for("test", root).unwrap());
        let ntfs = pyrn_win32::fixed_ntfs_volume(root).is_some();
        let expected = if ntfs { 2 } else { 0 };
        assert_eq!(table.len(), expected);
        if ntfs {
            for (index, &(name, _)) in modules.iter().enumerate().skip(4) {
                assert_eq!(table[name].digest, before[index].1);
            }
        }
        assert_eq!(hash(), before);
        assert_eq!(WINDOWS_STAT_HITS.get(), expected);
        eprintln!(
            "warm environment stat hits: {expected}/{} modules",
            modules.len()
        );
        for (name, size) in modules {
            let path = root.join(name);
            let mtime = fs::metadata(&path).unwrap().modified().unwrap();
            fs::write(&path, vec![b'b'; size]).unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(mtime)
                .unwrap();
        }
        for (after, original) in hash().iter().zip(before) {
            assert_ne!(*after, original);
        }
        assert_eq!(WINDOWS_STAT_HITS.get(), 0);
    }

    #[test]
    fn checkout_entry_points_follow_distribution_discovery() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let fingerprint = || checkout_entry_points(root).unwrap();
        let original = fingerprint();
        write_file(&root.join("log.txt"), b"output");
        write_file(&root.join("docs/entry_points.txt"), b"example");
        assert_eq!(fingerprint(), original);
        let dist = root.join("sample-1.0.dist-info");
        fs::create_dir(&dist).unwrap();
        let empty = fingerprint();
        assert_ne!(empty, original);
        let path = dist.join("entry_points.txt");
        write_file(&path, b"[demo]\na = probe:a\n");
        let first = fingerprint();
        assert_ne!(first, empty);
        write_file(&path, b"[demo]\na = probe:b\n");
        assert_ne!(fingerprint(), first);
        fs::remove_file(path).unwrap();
        assert_eq!(fingerprint(), empty);
    }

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
    fn plugin_inventory_requires_positive_evidence_and_rechecks_warm_updates() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("project");
        let venv = tmp.path().join("venv");
        fs::create_dir_all(root.join("src")).unwrap();
        let (exe, site) = create_mock_venv(&venv, &tmp.path().join("base"), &root, false, "3.12.1");
        let empty = BTreeMap::new();
        let proof = |env: &BTreeMap<String, String>, paths: &[String]| {
            verified_empty_pytest_plugins(&root, exe.to_str().unwrap(), env, paths)
        };
        assert!(proof(&empty, &[]));
        write_file(&root.join("pytest.ini"), b"[pytest]\n");
        assert!(proof(&empty, &[]));
        write_file(&root.join("pytest.py"), b"pass\n");
        assert!(!proof(&empty, &[]));
        fs::remove_file(root.join("pytest.py")).unwrap();
        let plugin = b"[pytest11]\ncustom = hooks\n";
        for dir in [&site, &root, &root.join("src")] {
            let path = dir.join("custom-1.0.dist-info/entry_points.txt");
            write_file(&path, plugin);
            assert!(!proof(&empty, &[]), "{}", path.display());
            write_file(&path, b"[console_scripts]\ncustom = hooks:main\n");
            assert!(proof(&empty, &[]));
        }
        let extra = root.join("extra");
        write_file(&extra.join("custom.egg-info/entry_points.txt"), plugin);
        assert!(!proof(&empty, &["extra".to_owned()]));
        assert!(!proof(
            &BTreeMap::from([("PYTHONPATH".to_owned(), "extra".to_owned())]),
            &[]
        ));
        assert!(!proof(&empty, &["missing".to_owned()]));
        assert!(proof(&empty, &[]));
        let pth = site.join("custom.pth");
        write_file(&pth, b"import hidden_hook\n");
        assert!(!proof(&empty, &[]));
        write_file(&pth, b"# inactive\n");
        assert!(proof(&empty, &[]));
        write_file(&root.join("sitecustomize.py"), b"pass\n");
        assert!(!proof(&empty, &[]));
        fs::remove_file(root.join("sitecustomize.py")).unwrap();
        for name in ["PYTHONHOME", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"] {
            assert!(!proof(
                &BTreeMap::from([(name.to_owned(), "custom".to_owned())]),
                &[]
            ));
        }
        write_file(
            &venv.join("pyvenv.cfg"),
            b"include-system-site-packages = true\nversion = 3.12\n",
        );
        assert!(!proof(&empty, &[]));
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
    fn pep660_only_narrows_plain_checkout_package_finders() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        write_file(&repo.join("src/widget/__init__.py"), b"VALUE = 42\n");
        let repo = clean_canonical_path(fs::canonicalize(repo).unwrap());
        let (exe, site) = create_mock_venv(
            &tmp.path().join("venv"),
            &tmp.path().join("base"),
            &repo,
            false,
            "3.12.8",
        );
        let info = site.join("myproj-0.1.0.dist-info");
        write_file(&info.join("WHEEL"), b"Generator: setuptools (84.2.1)\n");
        write_file(
            &site.join("__editable__.myproj-0.1.0.pth"),
            b"import __editable___myproj_0_1_0_finder; __editable___myproj_0_1_0_finder.install()\n",
        );
        let opaque = |source: &str| {
            write_file(
                &site.join("__editable___myproj_0_1_0_finder.py"),
                source.as_bytes(),
            );
            compute_interpreter_fingerprint(
                &repo,
                &exe.to_string_lossy(),
                &BTreeMap::new(),
                None,
                None,
                None,
            )
            .unwrap()
            .opaque_startup
        };
        let source = format!(
            r#"import sys
from importlib.util import spec_from_file_location
from pathlib import Path
MAPPING: dict[str, str] = {{'widget': {:?}}}
NAMESPACES: dict[str, list[str]] = {{}}
class _EditableFinder:
    @classmethod
    def find_spec(cls, fullname, path=None, target=None):
        if fullname in MAPPING:
            return spec_from_file_location(fullname, Path(MAPPING[fullname]) / "__init__.py")
def install():
    sys.meta_path.append(_EditableFinder)
"#,
            repo.join("src/widget")
        );
        assert!(!opaque(&source));
        let key = || {
            compute_interpreter_env_fingerprint_with_cache_dir(
                &repo,
                &exe.to_string_lossy(),
                &BTreeMap::new(),
                None,
                None,
            )
            .unwrap()
            .fingerprint
        };
        let original = key();
        write_file(&repo.join("README.md"), b"docs only");
        assert_eq!(key(), original);
        write_file(&info.join("WHEEL"), b"Generator: setuptools (84.2.2)\n");
        let updated_metadata = key();
        assert_ne!(updated_metadata, original);
        assert!(!opaque(&format!("# updated finder\n{source}")));
        assert_ne!(key(), updated_metadata);
        for altered in [
            source.replace("'widget'", "'alias'"),
            source.replace("= {}", "= {'space': []}"),
            source.replace("if fullname", "open(fullname)\n        if fullname"),
            source.replace("if fullname", "Path = open\n        if fullname"),
            format!("{source}    sys.path.append('.')\n"),
        ] {
            assert!(opaque(&altered), "{altered}");
        }
        write_file(&repo.join("src/pluggy/__init__.py"), b"");
        assert!(opaque(&source.replace("widget", "pluggy")));
        write_file(&info.join("WHEEL"), b"Generator: different\n");
        assert!(opaque(&source));
    }

    #[test]
    fn hatch_exact_requires_checkout_mappings_and_verified_redirector() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        write_file(&repo.join("src/widget/__init__.py"), b"VALUE = 42\n");
        let repo = clean_canonical_path(fs::canonicalize(repo).unwrap());
        let (exe, site) = create_mock_venv(
            &tmp.path().join("venv"),
            &tmp.path().join("base"),
            &repo,
            false,
            "3.12.8",
        );
        fs::remove_file(site.join("_editable_proj.pth")).unwrap();
        let info = site.join("myproj-0.1.0.dist-info");
        write_file(&info.join("WHEEL"), b"Generator: hatchling 1.33.0\n");
        write_file(
            &site.join("_editable_impl_myproj.pth"),
            b"import _editable_impl_myproj\n",
        );
        let package = site.join("editables/__init__.py");
        let helper = site.join("editables/redirector.py");
        write_file(
            &package,
            br#"from typing import Tuple
__version__ = '0.6'
__all__ = ('EditableProject', '__version__')
class EditableException(Exception):
    pass
class EditableProject:
    def __init__(self, files: Tuple[str, str]):
        self.files = files
    @property
    def map_method(self) -> str:
        return self._method
"#,
        );
        let redirector = r#"import sys
import importlib.abc
class RedirectingFinder(importlib.abc.MetaPathFinder):
    _redirections = {}
    @classmethod
    def install(cls):
        if cls not in sys.meta_path:
            sys.meta_path.append(cls)
    @classmethod
    def map_module(cls, name, path):
        cls._redirections[name] = path
"#;
        write_file(&helper, redirector.as_bytes());
        let source = format!(
            "from editables.redirector import RedirectingFinder as F\nF.install()\nF.map_module('widget', {:?})\n",
            repo.join("src/widget/__init__.py")
        );
        let check = |code: &str| {
            write_file(&site.join("_editable_impl_myproj.py"), code.as_bytes());
            compute_interpreter_fingerprint(
                &repo,
                &exe.to_string_lossy(),
                &BTreeMap::new(),
                None,
                None,
                None,
            )
            .unwrap()
        };
        let before = check(&source);
        assert!(!before.opaque_startup);
        write_file(&repo.join("README.md"), b"docs only");
        assert_eq!(
            check(&source).interpreter.fingerprint,
            before.interpreter.fingerprint
        );
        for altered in [
            source.replace("'widget'", "'alias'"),
            source.replace("__init__.py", "alternate.py"),
            source.replace("F.install()", "F.install(); open('README.md')"),
            source.replace("editables.redirector", "other.redirector"),
        ] {
            let changed = check(&altered);
            assert!(changed.opaque_startup, "{altered}");
            assert_ne!(
                changed.interpreter.fingerprint,
                before.interpreter.fingerprint
            );
        }
        write_file(
            &helper,
            format!("{redirector}open('README.md')\n").as_bytes(),
        );
        assert!(check(&source).opaque_startup);
        write_file(&helper, redirector.replace("= path", "= name").as_bytes());
        assert!(check(&source).opaque_startup);
        write_file(&helper, redirector.as_bytes());
        for init in [
            "import os\nos.getenv('MODE')\n",
            "class EditableProject:\n    def __class_getitem__(cls, name): return open(name).read()\n__version__ = EditableProject['mode.txt']\n",
            "class EditableProject:\n    pass\n__version__ = EditableProject['mode.txt']\n",
            "class EditableProject:\n    pass\ndef build(arg: EditableProject['mode.txt']): pass\n",
            "class EditableProject:\n    def __init_subclass__(cls): open('mode.txt')\nclass EditableException(EditableProject): pass\n",
        ] {
            write_file(&package, init.as_bytes());
            assert!(check(&source).opaque_startup, "{init}");
        }
        write_file(&package, b"");
        write_file(&info.join("WHEEL"), b"Generator: other\n");
        assert!(check(&source).opaque_startup);
    }

    #[test]
    fn editable_src_entry_points_are_runtime_inputs_even_when_indexed() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let dist = repo.join("src/example.egg-info/entry_points.txt");
        write_file(&dist, b"[pytest11]\nexample = mypkg.first\n");
        let (exe, _) = create_mock_venv(
            &tmp.path().join("venv"),
            &tmp.path().join("base"),
            &repo,
            false,
            "3.12.8",
        );
        let indexed = BTreeSet::from([
            "src/example.egg-info/entry_points.txt".to_owned(),
            "src/docs/entry_points.txt".to_owned(),
        ]);
        let fingerprint = || {
            compute_interpreter_env_fingerprint_with_cache_dir(
                &repo,
                &exe.to_string_lossy(),
                &BTreeMap::new(),
                Some(&indexed),
                None,
            )
            .unwrap()
            .fingerprint
        };
        let original = fingerprint();
        write_file(&repo.join("src/docs/entry_points.txt"), b"docs only");
        assert_eq!(fingerprint(), original);
        write_file(&dist, b"[pytest11]\nexample = mypkg.other\n");
        assert_ne!(fingerprint(), original);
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

        fs::create_dir(venv_site.join("_distutils_hack")).unwrap();
        let shim = concat!(
            "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; ",
            "enabled = os.environ.get(var, 'local') == 'local'; ",
            "enabled and __import__('_distutils_hack').add_shim()"
        );
        for suffix in ["", "; "] {
            write_file(
                &venv_site.join("distutils-precedence.pth"),
                format!("{shim}{suffix}\n").as_bytes(),
            );
            assert!(
                compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).is_some()
            );
        }
        assert!(!is_allowed_executable_pth_line(
            &shim.replace("enabled =", "open('README.md'); enabled ="),
            &venv_site,
            true,
            &env,
        ));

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

    #[test]
    fn external_pth_and_venv_src_package_data_files_invalidate_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        let external_pkg = tmp.path().join("ext_pkg");
        fs::create_dir_all(repo.join("src")).unwrap();

        let venv = repo.join(".venv");
        let (exe, venv_site) = create_mock_venv(&venv, &base_dir, &repo, false, "3.12.8");
        let venv_src_pkg = venv.join("src").join("vcs_dep");

        write_file(&external_pkg.join("exted/cfg.py"), b"V = 1\n");
        write_file(&external_pkg.join("exted/data.json"), b"{\"ver\": 1}\n");
        write_file(&venv_src_pkg.join("vcs_dep/__init__.py"), b"V = 1\n");
        write_file(&venv_src_pkg.join("vcs_dep/config.yaml"), b"mode: 1\n");
        write_file(
            &venv_site.join("editable_deps.pth"),
            format!("{}\n{}\n", external_pkg.display(), venv_src_pkg.display()).as_bytes(),
        );

        let env = BTreeMap::new();
        let fp1 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).expect("fp1");

        // Editing non-.py package data inside an external .pth package MUST invalidate env_fp.
        write_file(&external_pkg.join("exted/data.json"), b"{\"ver\": 2}\n");
        let fp2 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).expect("fp2");
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "editing external .pth package data.json must invalidate env_fp"
        );

        // Editing non-.py package data inside <venv>/src/<dep> MUST also invalidate env_fp.
        write_file(&venv_src_pkg.join("vcs_dep/config.yaml"), b"mode: 2\n");
        let fp3 =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).expect("fp3");
        assert_ne!(
            fp2.fingerprint, fp3.fingerprint,
            "editing <venv>/src package data yaml must invalidate env_fp"
        );
    }

    #[test]
    fn resolve_python_version_fast_reads_pyvenv_cfg_without_subprocess() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();

        // Notice `exe` is a mock non-executable text file (`b"venv-launcher"`); if
        // `resolve_python_version_fast` spawned a subprocess it would fail.
        let (exe, _) = create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.10");
        let ver = resolve_python_version_fast(&repo, &exe.to_string_lossy(), None);
        assert_eq!(ver, "3.12.10");
    }

    #[test]
    fn ambient_inputs_partition_the_interpreter_but_unrelated_settings_do_not() {
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join("src")).unwrap();
        let (exe, _) = create_mock_venv(
            &repo.join(".venv"),
            &tmp.path().join("base"),
            &repo,
            false,
            "3.12.8",
        );
        let key = |env: &BTreeMap<String, String>| {
            compute_interpreter_env_fingerprint_with_cache_dir(
                &repo,
                &exe.to_string_lossy(),
                env,
                None,
                None,
            )
            .unwrap()
            .fingerprint
        };
        let baseline = key(&BTreeMap::new());
        for (name, value) in [
            ("TZ", "UTC0"),
            ("TZDIR", "timezones"),
            ("LANG", "en_US.UTF-8"),
            ("LANGUAGE", "fr"),
            ("LC_ALL", "C"),
            ("LC_TIME", "de_DE"),
            ("LC_NUMERIC", "pl_PL"),
            ("LC_MESSAGES", "en_US"),
            ("HOME", "home"),
            ("XDG_CONFIG_HOME", "settings"),
            ("SSL_CERT_FILE", "custom.pem"),
            ("SSL_CERT_DIR", "certificates"),
            ("DJANGO_LIVE_TEST_SERVER_ADDRESS", "localhost:47474"),
            ("PYTHONUTF8", "0"),
            ("PYTHONIOENCODING", "utf-8"),
        ] {
            let env = BTreeMap::from([(name.to_owned(), value.to_owned())]);
            let changed = key(&env);
            assert_ne!(changed, baseline, "{name}");
            assert_ne!(
                changed,
                key(&BTreeMap::from([(name.to_owned(), String::new())])),
                "{name}"
            );
            let lowercase = key(&BTreeMap::from([(
                name.to_ascii_lowercase(),
                value.to_owned(),
            )]));
            assert_eq!(
                &lowercase,
                if cfg!(windows) { &changed } else { &baseline },
                "{name}"
            );
        }
        assert_eq!(
            key(&BTreeMap::from([(
                "DEMO_SETTING".to_owned(),
                "different".to_owned()
            )])),
            baseline
        );
    }

    #[test]
    fn parallel_content_fingerprints_preserve_order_and_full_digest_across_buffer_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let normalizer = PortableNormalizer::new(&[], &[], &[]);
        let mut items = Vec::new();
        let mut expected = Vec::new();
        for i in 0..64 {
            let rel = format!("{i}.py");
            let path = tmp.path().join(&rel);
            let len = [0, 1, 65535, 65536, 65537, 131073][i % 6];
            let mut contents = vec![i as u8; len];
            let normalize_text = i % 7 == 0;
            if normalize_text {
                contents.extend_from_slice(b"\r\n");
            }
            write_file(&path, &contents);
            items.push(PendingContentHash {
                rel,
                path,
                normalize_text,
                stat: None,
            });
            if normalize_text {
                contents.pop();
                *contents.last_mut().unwrap() = b'\n';
            }
            expected.push((contents.len() as u64, *blake3::hash(&contents).as_bytes()));
        }
        let digest = || hash_items_parallel_uncached(&items, &normalizer, |item| item);
        assert_eq!(digest().unwrap(), expected);
        assert_eq!(digest().unwrap(), expected);
        fs::remove_file(&items[33].path).unwrap();
        assert!(
            digest().is_none(),
            "a failed read must invalidate the whole walk"
        );
    }

    #[test]
    fn aged_inplace_same_size_overwrite_with_restored_mtime_invalidates_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        let stat_cache_dir = tmp.path().join("stat-cache");
        fs::create_dir_all(repo.join("src")).unwrap();

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let target = venv_site.join("mutable_pkg").join("mod.py");
        write_file(&target, b"VALUE = 1111\n");

        // Backdate mtime (>10s old) and wait >2.1s so even CreationTime on Windows exceeds the
        // 2-second recency window before priming the stat cache.
        let old_mtime = SystemTime::now() - std::time::Duration::from_secs(60);
        fs::OpenOptions::new()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(old_mtime)
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2100));

        let env = BTreeMap::new();
        let fp1 = compute_interpreter_env_fingerprint_with_cache_dir(
            &repo,
            &exe.to_string_lossy(),
            &env,
            None,
            Some(&stat_cache_dir),
        )
        .expect("fp1");

        // Overwrite in place with the exact same byte length and restore the old mtime.
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut f = fs::OpenOptions::new().write(true).open(&target).unwrap();
            f.seek(SeekFrom::Start(0)).unwrap();
            f.write_all(b"VALUE = 2222\n").unwrap();
            f.flush().unwrap();
            f.set_modified(old_mtime).unwrap();
        }

        let fp2 = compute_interpreter_env_fingerprint_with_cache_dir(
            &repo,
            &exe.to_string_lossy(),
            &env,
            None,
            Some(&stat_cache_dir),
        )
        .expect("fp2");
        assert_ne!(
            fp1.fingerprint, fp2.fingerprint,
            "aged in-place same-size overwrite with restored mtime must invalidate env_fp"
        );
    }

    #[test]
    fn site_packages_and_uncovered_project_package_data_files_invalidate_fingerprint() {
        let tmp = tempfile::tempdir().unwrap();
        let base_dir = tmp.path().join("base-py312");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        write_file(&repo.join(".gitignore"), b"vendor_pkg/\n");
        write_file(&repo.join("src/app.py"), b"APP = 1\n");
        write_file(&repo.join("README.md"), b"# v1\n");
        write_file(&repo.join("vendor_pkg/schema.json"), br#"{"version":1}"#);

        let (exe, venv_site) =
            create_mock_venv(&repo.join(".venv"), &base_dir, &repo, false, "3.12.8");
        let site_pkg = venv_site.join("my_installed_pkg");
        write_file(&site_pkg.join("__init__.py"), b"__version__ = '1.0'\n");
        write_file(&site_pkg.join("schema.json"), br#"{"strict":false}"#);
        write_file(&site_pkg.join("templates/base.html"), b"<h1>v1</h1>\n");
        write_file(&site_pkg.join("certs/cacert.pem"), b"CERT-V1\n");
        write_file(&site_pkg.join("locale/en.mo"), b"MO-V1");
        write_file(&site_pkg.join("sql/init.sql"), b"SELECT 1;\n");

        // Installer-specific `.dist-info/uv_cache.json` must NOT perturb portability.
        let dist_info = venv_site.join("my_installed_pkg-1.0.dist-info");
        write_file(
            &dist_info.join("METADATA"),
            b"Name: my-installed-pkg\nVersion: 1.0\n",
        );
        write_file(&dist_info.join("uv_cache.json"), br#"{"archive":"a"}"#);

        // Editable `.pth` pointing at repo root + uncovered gitignored `vendor_pkg`.
        write_file(
            &venv_site.join("editable_and_vendor.pth"),
            format!(
                "{}\n{}\n",
                repo.display(),
                repo.join("vendor_pkg").display()
            )
            .as_bytes(),
        );

        let env = BTreeMap::new();
        let fp0 = compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();

        // 1. Installer cache metadata inside `.dist-info` AND tracked repo `README.md` keep `fp0` stable.
        write_file(&dist_info.join("uv_cache.json"), br#"{"archive":"b"}"#);
        write_file(&repo.join("README.md"), b"# v2 edited docs\n");
        let fp_portable =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_eq!(
            fp0.fingerprint, fp_portable.fingerprint,
            "dist-info installer caches and indexed repo docs must not perturb runtime_env_fp"
        );

        // 2. Modifying package data files inside `site-packages` MUST invalidate `runtime_env_fp`!
        let mut prev_fp = fp_portable.fingerprint;
        for (rel_path, updated_bytes) in [
            ("schema.json", br#"{"strict":true}"#.as_slice()),
            ("templates/base.html", b"<h1>v2</h1>\n".as_slice()),
            ("certs/cacert.pem", b"CERT-V2\n".as_slice()),
            ("locale/en.mo", b"MO-V2".as_slice()),
            ("sql/init.sql", b"SELECT 2;\n".as_slice()),
        ] {
            write_file(&site_pkg.join(rel_path), updated_bytes);
            let next =
                compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
            assert_ne!(
                prev_fp, next.fingerprint,
                "modifying site-packages/{rel_path} must invalidate runtime_env_fp"
            );
            prev_fp = next.fingerprint;
        }

        // 3. Modifying package data inside an uncovered in-project `.pth` dir (`vendor_pkg/schema.json`) MUST invalidate!
        write_file(&repo.join("vendor_pkg/schema.json"), br#"{"version":2}"#);
        let fp_vendor =
            compute_interpreter_env_fingerprint(&repo, &exe.to_string_lossy(), &env).unwrap();
        assert_ne!(
            prev_fp, fp_vendor.fingerprint,
            "modifying uncovered in-project package data must invalidate runtime_env_fp"
        );
    }
}
