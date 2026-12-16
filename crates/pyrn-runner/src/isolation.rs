//! Per-worker isolation: ephemeral RAII temp directories, deterministic port ranges,
//! sterile environment sanitization, `--cov-sysmon` per-worker coverage shards + combine,
//! and `(role, project_fp, runtime_fp)` cache segregation by [`SlotRole`].

use crate::protocol::SlotRole;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

/// Embedded unified Python worker source (keeps the Rust library/binary 100% self-contained).
pub const EMBEDDED_WORKER_PY: &str = include_str!(concat!(env!("OUT_DIR"), "/pyrn_worker.py"));

/// Embedded standalone pytest dynamic trace plugin source.
pub const EMBEDDED_TRACE_PLUGIN_PY: &str =
    include_str!(concat!(env!("OUT_DIR"), "/pytest_pyrn_trace.py"));

/// Env vars stripped from every worker to eliminate xdist/pytest/ambient bleed.
/// Note: `PYTEST_ADDOPTS` is intentionally NOT stripped here; it is sanitized via
/// [`sanitize_pytest_addopts`] so non-conflicting user flags (`-c`, `-o`, `-W`, `-m`, `-k`, etc.)
/// reach pytest workers while xdist/pytest-cov parallel conflicts are removed.
const STRIPPED_ENV_KEYS: &[&str] = &[
    "PYTEST_CURRENT_TEST",
    "PYTEST_XDIST_WORKER",
    "PYTEST_XDIST_WORKER_COUNT",
    "PYTEST_XDIST_TESTRUNUID",
    "COVERAGE_FILE",
    "COVERAGE_CORE",
    "COV_CORE_SOURCE",
    "COV_CORE_CONFIG",
    "COV_CORE_DATAFILE",
    "FORCE_COLOR",
    "CLICOLOR_FORCE",
];

/// Split a `PYTEST_ADDOPTS` string into shell-like tokens while preserving Windows backslashes
/// outside quotes and handling single/double quoted arguments cleanly.
fn split_addopts_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut has_token = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            c if c.is_whitespace() => {
                if has_token {
                    tokens.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '\\' => {
                #[cfg(not(windows))]
                if let Some(next) = chars.next() {
                    cur.push(next);
                    has_token = true;
                    continue;
                }
                cur.push(ch);
                has_token = true;
            }
            other => {
                cur.push(other);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(cur);
    }
    tokens
}

fn format_addopts_token(tok: &str) -> String {
    if tok.is_empty() {
        return "\"\"".to_owned();
    }
    let needs_quote = tok
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
    if !needs_quote {
        return tok.to_owned();
    }
    if !tok.contains('\'') {
        return format!("'{tok}'");
    }
    let escaped = tok.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Sanitize a `PYTEST_ADDOPTS` string for `pyrn` workers by stripping flags that conflict with
/// `pyrn`'s worker harness (`pytest-xdist` including 3.x flags, and `pytest-cov`) while preserving
/// all compatible pytest flags (`-c`, `-o`, `-W`, `-m`, `-k`, `--strict-markers`, etc.).
#[must_use]
pub fn sanitize_pytest_addopts(raw: &str) -> String {
    const VALUE_FLAGS: &[&str] = &[
        "-n",
        "--numprocesses",
        "--dist",
        "--tx",
        "--px",
        "--maxprocesses",
        "--max-worker-restart",
        "--maxschedchunk",
        "--testrunuid",
        "--rsyncdir",
        "--rsyncignore",
        "--cov-report",
        "--cov-config",
        "--cov-fail-under",
        "--cov-context",
        "--cov-precision",
    ];
    const BOOL_FLAGS: &[&str] = &[
        "--loadscope-reorder",
        "--no-loadscope-reorder",
        "--worksteal",
        "--looponfail",
        "-f",
        "-d",
        "--boxed",
        "--forked",
        "--cov-branch",
        "--cov-append",
        "--no-cov",
        "--no-cov-on-fail",
        "--cov-reset",
    ];

    let tokens = split_addopts_tokens(raw);
    let mut kept = Vec::with_capacity(tokens.len());
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            kept.extend(tokens[i..].iter().cloned());
            break;
        }
        if matches!(
            tok.as_str(),
            "-c" | "--config-file"
                | "-k"
                | "-m"
                | "-o"
                | "--override-ini"
                | "-r"
                | "-W"
                | "--pythonwarnings"
        ) {
            kept.push(tok.clone());
            if i + 1 < tokens.len() {
                kept.push(tokens[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if BOOL_FLAGS.contains(&tok.as_str()) {
            i += 1;
            continue;
        }
        if VALUE_FLAGS.contains(&tok.as_str()) {
            i += if i + 1 < tokens.len() { 2 } else { 1 };
            continue;
        }
        if tok == "--cov" {
            // `--cov` may be bare or followed by a source module/path (never consume another flag).
            if i + 1 < tokens.len() && !tokens[i + 1].starts_with('-') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some((rebuilt, consume_next, trailing_value)) =
            crate::discovery::strip_conflicting_short_cluster(
                tok,
                tokens.get(i + 1).map(String::as_str),
                false,
                &[],
            )
        {
            if let Some(out_tok) = rebuilt {
                kept.push(out_tok);
                if trailing_value && i + 1 < tokens.len() {
                    kept.push(tokens[i + 1].clone());
                    i += 2;
                    continue;
                }
            }
            i += if consume_next { 2 } else { 1 };
            continue;
        }
        if let Some((flag, _)) = tok.split_once('=')
            && (VALUE_FLAGS.contains(&flag) || flag == "--cov")
        {
            i += 1;
            continue;
        }
        kept.push(tok.clone());
        i += 1;
    }

    kept.iter()
        .map(|t| format_addopts_token(t))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Extract an explicit `-c`/`--config-file` path from a slice of pytest arguments, resolved
/// against `project_root` when relative.
pub(crate) fn extract_config_file_from_args(
    args: &[String],
    project_root: &Path,
) -> Option<PathBuf> {
    let mut found: Option<String> = None;
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "-c" || tok == "--config-file" {
            if let Some(next) = args.get(i + 1) {
                found = Some(next.clone());
                i += 2;
                continue;
            }
        } else if let Some(rest) = tok.strip_prefix("--config-file=") {
            if !rest.is_empty() {
                found = Some(rest.to_owned());
            }
        } else if let Some(rest) = tok.strip_prefix("-c")
            && !rest.is_empty()
            && !tok.starts_with("--")
        {
            found = Some(rest.to_owned());
        }
        i += 1;
    }
    found.map(|raw| {
        let p = PathBuf::from(raw);
        if p.is_absolute() {
            p
        } else {
            project_root.join(p)
        }
    })
}

/// Extract an explicit `-c`/`--config-file` path from a raw `PYTEST_ADDOPTS` string, resolved
/// against `project_root` when relative.
pub(crate) fn extract_config_file_from_addopts(raw: &str, project_root: &Path) -> Option<PathBuf> {
    let tokens = split_addopts_tokens(raw);
    extract_config_file_from_args(&tokens, project_root)
}

/// Base port for per-worker disjoint 100-port ranges (`[20000..49000)` stays below Windows'
/// dynamic ephemeral range `49152..65535`).
const PORT_BASE: u16 = 20000;
const PORT_BLOCK_SIZE: u16 = 100;
const PORT_BLOCK_COUNT: usize = 290;

/// Racy-mtime window (2.5 s) used to guard persistent `PYTHONPYCACHEPREFIX` against CPython's
/// 1-second timestamp truncation on same-second, same-size source edits.
const PYCACHE_RACY_WINDOW_NS: u128 = 2_500_000_000;

/// Window (seconds) within which an external installed-environment (`site-packages`,
/// `dist-packages`, or stdlib) `.pyc` file's `mtime` is treated as racily close to its PEP 552
/// embedded source `mtime`. Covers CPython's 1-second timestamp truncation plus clock jitter
/// without repeatedly discarding freshly installed `site-packages` bytecode on fresh CI runners.
const PYCACHE_EXT_RACY_SECS: u32 = 2;

/// Wider racy-mtime window (seconds) for in-repo skipped subtrees (`.venv`, `venv`, nested
/// `site-packages`, symlinked dirs) and arbitrary non-stdlib `PYTHONPATH` / editable directories,
/// guarding against multi-run pinned-mtime same-size edits (e.g. `cp -p` / `git checkout`).
const PYCACHE_LOCAL_RACY_SECS: u32 = 30;

/// Bootstrap snippet that preserves pre-compiled stdlib and `site-packages` `.pyc` files on fresh
/// CI runners and in-repo `.venv` environments while redirecting all repository bytecode (and any
/// missing, stale, or racily-written `.pyc`) into `PYTHONPYCACHEPREFIX` so the repository stays
/// 100% `__pycache__`-free and zero writes ever touch in-repo `.venv/__pycache__`.
pub(crate) const SELECTIVE_PYCACHE_BOOTSTRAP_PY: &str = r#"
def _pyrn_boot():
    import importlib._bootstrap_external as _ibe, os, sys
    _orig = _ibe.cache_from_source
    _magic = _ibe.MAGIC_NUMBER
    _prefix, _root_raw, _script = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.argv = [_script, *sys.argv[4:]]
    _sdir = os.path.dirname(os.path.abspath(_script))
    if sys.path:
        sys.path[0] = _sdir
    else:
        sys.path.insert(0, _sdir)
    _roots = []
    for _cand in (_root_raw, os.path.realpath(_root_raw)):
        _n = os.path.normcase(os.path.abspath(_cand))
        _s = _n if _n.endswith(os.sep) else _n + os.sep
        if (_n, _s) not in _roots:
            _roots.append((_n, _s))
    _ext_bases = []
    _in_repo_bases = []
    _src_excl = []
    def _is_in_roots(_p):
        for _rn, _rs in _roots:
            if _p == _rn or _p.startswith(_rs):
                return True
        return False
    for _p in (sys.base_prefix, sys.prefix):
        if not _p:
            continue
        for _cand in (_p, os.path.realpath(_p)):
            _n = os.path.normcase(os.path.abspath(_cand))
            _s = _n if _n.endswith(os.sep) else _n + os.sep
            if any(_n == _rn for _rn, _ in _roots):
                continue
            if _is_in_roots(_n):
                if _s not in _in_repo_bases:
                    _in_repo_bases.append(_s)
            else:
                if _s not in _ext_bases:
                    _ext_bases.append(_s)
    if sys.prefix:
        for _cand in (sys.prefix, os.path.realpath(sys.prefix)):
            _sp = os.path.normcase(os.path.join(os.path.abspath(_cand), "src"))
            _ss = _sp if _sp.endswith(os.sep) else _sp + os.sep
            if _ss not in _src_excl:
                _src_excl.append(_ss)
    _ext_bases_t = tuple(_ext_bases)
    _in_repo_bases_t = tuple(_in_repo_bases)
    _roots_t = tuple(_roots)
    _src_t = tuple(_src_excl)
    os.environ["PYTHONPYCACHEPREFIX"] = _prefix
    sys.pycache_prefix = _prefix
    def _classic_path(path, args, kwargs):
        prev = sys.pycache_prefix
        sys.pycache_prefix = None
        try:
            return _orig(path, *args, **kwargs)
        finally:
            sys.pycache_prefix = prev
    def _in_repo_pyc_fresh_readonly(src_path, pyc_path):
        try:
            with open(pyc_path, "rb") as _pf:
                hdr = _pf.read(16)
                if len(hdr) < 16 or hdr[:4] != _magic:
                    return False
                st_pyc = os.fstat(_pf.fileno())
            st_src = os.stat(src_path)
        except OSError:
            return False
        bitfield = int.from_bytes(hdr[4:8], "little")
        if (bitfield & 1) != 0:
            if (bitfield & 2) == 0:
                return False
            try:
                import importlib.util as _iu
                with open(src_path, "rb") as _sf:
                    return _iu.source_hash(_sf.read()) == hdr[8:16]
            except OSError:
                return False
        src_mtime = int.from_bytes(hdr[8:12], "little")
        src_size = int.from_bytes(hdr[12:16], "little")
        if src_mtime != (int(st_src.st_mtime) & 0xFFFFFFFF):
            return False
        if src_size != (st_src.st_size & 0xFFFFFFFF):
            return False
        return (int(st_pyc.st_mtime) - int(st_src.st_mtime)) > 2
    _cfs_cache = {}
    _cfs_kw_cache = {}
    def _cfs(path, *args, **kwargs):
        _cacheable = sys.pycache_prefix == _prefix and isinstance(path, str) and os.path.isabs(path)
        _kw_key = None
        if _cacheable:
            if not args and not kwargs:
                _hit = _cfs_cache.get(path)
                if _hit is not None:
                    return _hit
            elif not args and len(kwargs) == 1 and "optimization" in kwargs:
                _opt = kwargs["optimization"]
                if _opt is None or isinstance(_opt, (int, str)):
                    _kw_key = (path, type(_opt), _opt)
                    _hit = _cfs_kw_cache.get(_kw_key)
                    if _hit is not None:
                        return _hit
                else:
                    _cacheable = False
            else:
                _cacheable = False
        ap = os.path.normcase(os.path.abspath(path))
        if _in_repo_bases_t and ap.startswith(_in_repo_bases_t) and not (_src_t and ap.startswith(_src_t)):
            classic = _classic_path(path, args, kwargs)
            return classic if _in_repo_pyc_fresh_readonly(path, classic) else _orig(path, *args, **kwargs)
        for _rn, _rs in _roots_t:
            if ap == _rn or ap.startswith(_rs):
                return _orig(path, *args, **kwargs)
        if _ext_bases_t and ap.startswith(_ext_bases_t) and not (_src_t and ap.startswith(_src_t)):
            classic = _classic_path(path, args, kwargs)
            res = classic if os.path.isfile(classic) else _orig(path, *args, **kwargs)
            if _cacheable:
                if _kw_key is None:
                    if len(_cfs_cache) < 16384:
                        _cfs_cache[path] = res
                elif len(_cfs_kw_cache) < 16384:
                    _cfs_kw_cache[_kw_key] = res
            return res
        return _orig(path, *args, **kwargs)
    _cfs.__wrapped__ = _orig
    _ibe.cache_from_source = _cfs
    import _imp, marshal as _marshal, stat as _stat
    _hash_key = int.from_bytes(_magic, "little")
    # A mirrored path survives replacement of a site-packages directory (or
    # retargeting of a junction). Its timestamp and size cannot establish that
    # it still belongs to this source. Use importlib's checked-hash format for
    # these writes, using the exact bytes passed to the compiler. Preserve the
    # native get_data -> get_code -> exec_module stack used for import evidence.
    _loader = _ibe.SourceFileLoader
    _get_code = _loader.get_code
    _cache_bytecode = _loader._cache_bytecode
    # Reinitializing the bootstrap must not put an earlier wrapper between
    # get_code and the source check, even when the mirror prefix changes.
    _cache_bytecode = getattr(_cache_bytecode, "_pyrn_cache_original", _cache_bytecode)
    _getframe = getattr(sys, "_getframe", None)
    _mirror = os.path.normcase(os.path.abspath(_prefix)) + os.sep
    _site_dirs = (os.sep + "site-packages" + os.sep, os.sep + "dist-packages" + os.sep)
    def _site_cache_bytecode(self, source_path, bytecode_path, data):
        if type(self) is _loader and os.path.normcase(bytecode_path).startswith(_mirror):
            path = os.path.normcase(source_path)
            if _site_dirs[0] in path or _site_dirs[1] in path:
                # A new open here could hash different bytes after a concurrent
                # edit. If CPython no longer exposes the input, skip this write.
                try:
                    frame = _getframe(1)
                    if frame.f_code is not _get_code.__code__:
                        return
                    inputs = frame.f_locals
                    source = inputs.get("source_bytes")
                    if (inputs.get("self") is not self or inputs.get("data") is not data
                            or type(source) is not bytes):
                        return
                    digest = _imp.source_hash(_hash_key, source)
                except Exception:
                    return
                data = _magic + (3).to_bytes(4, "little") + digest + data[16:]
        return _cache_bytecode(self, source_path, bytecode_path, data)
    if _get_code is _ibe.SourceLoader.get_code:
        _site_cache_bytecode._pyrn_cache_original = _cache_bytecode
        _site_cache_bytecode.__wrapped__ = _cache_bytecode
        _loader._cache_bytecode = _site_cache_bytecode
    _abs_script = os.path.abspath(_script)
    _st_src = os.stat(_abs_script)
    with open(_abs_script, "rb") as _f:
        _src = _f.read()
    _hdr_expected = (
        _magic
        + int(_st_src.st_size).to_bytes(8, "little")
        + int(_st_src.st_mtime_ns & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")
        + _imp.source_hash(_hash_key, _src)
    )
    _hlen = len(_hdr_expected)
    _total_hdr = _hlen + 12
    _uid = os.getuid() if hasattr(os, "getuid") else None
    def _is_private_dir(_d):
        try:
            _sd = os.lstat(_d)
        except OSError:
            return False
        if not _stat.S_ISDIR(_sd.st_mode):
            return False
        return _uid is None or (_sd.st_uid == _uid and (_sd.st_mode & 0o077) == 0)
    _use_prefix_dir = _is_in_roots(os.path.normcase(_sdir)) or not _is_private_dir(_sdir)
    _pyc_dir = os.path.join(_prefix, ".pyrn-worker-pyc") if _use_prefix_dir else _sdir
    _stem = os.path.splitext(os.path.basename(_abs_script))[0]
    _path_tag = (
        "." + _imp.source_hash(_hash_key, _script.encode("utf-8", "surrogateescape")).hex()
        if _use_prefix_dir
        else ""
    )
    _pyc_path = os.path.join(
        _pyc_dir, f"{_stem}{_path_tag}.{_magic.hex()}.opt-{sys.flags.optimize}.pyc"
    )
    _code = None
    _rflags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        if _is_private_dir(_pyc_dir):
            _rfd = os.open(_pyc_path, _rflags)
            try:
                _sp = os.fstat(_rfd)
                _ok_file = _stat.S_ISREG(_sp.st_mode) and (
                    _uid is None or (_sp.st_uid == _uid and (_sp.st_mode & 0o077) == 0)
                )
                if _ok_file and _sp.st_size >= _total_hdr:
                    with os.fdopen(_rfd, "rb") as _pf:
                        _rfd = -1
                        _blob = _pf.read()
                    if len(_blob) >= _total_hdr and _blob[:_hlen] == _hdr_expected:
                        _plen = int.from_bytes(_blob[_hlen:_hlen + 4], "little")
                        _phash = _blob[_hlen + 4:_total_hdr]
                        _payload = _blob[_total_hdr:]
                        if len(_payload) == _plen and _imp.source_hash(_hash_key, _payload) == _phash:
                            _cand_code = _marshal.loads(_payload)
                            if (
                                isinstance(_cand_code, type(_pyrn_boot.__code__))
                                and _cand_code.co_filename == _script
                            ):
                                _code = _cand_code
            finally:
                if _rfd >= 0:
                    os.close(_rfd)
    except Exception:
        _code = None
    if _code is None:
        _code = compile(_src, _script, "exec")
        if not sys.dont_write_bytecode:
            try:
                if _use_prefix_dir and not os.path.exists(_pyc_dir) and _is_private_dir(_prefix):
                    os.makedirs(_pyc_dir, mode=0o700, exist_ok=True)
                if _is_private_dir(_pyc_dir):
                    _payload = _marshal.dumps(_code)
                    _out = (
                        _hdr_expected
                        + len(_payload).to_bytes(4, "little")
                        + _imp.source_hash(_hash_key, _payload)
                        + _payload
                    )
                    _tmp = f"{_pyc_path}.tmp.{os.getpid()}.{id(_code)}"
                    _wflags = (
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_BINARY", 0)
                    )
                    _wfd = os.open(_tmp, _wflags, 0o600)
                    try:
                        if hasattr(os, "fchmod"):
                            os.fchmod(_wfd, 0o600)
                        with os.fdopen(_wfd, "wb") as _wf:
                            _wfd = -1
                            _wf.write(_out)
                        os.replace(_tmp, _pyc_path)
                    except BaseException:
                        if _wfd >= 0:
                            try:
                                os.close(_wfd)
                            except OSError:
                                pass
                        try:
                            os.unlink(_tmp)
                        except OSError:
                            pass
                        raise
            except Exception:
                pass
    return _script, _code
__file__, _pyrn_code = _pyrn_boot()
del _pyrn_boot
exec(globals().pop("_pyrn_code"), globals())
"#;

/// Cache layout segregated by `(role: agent|verify, project_fp, runtime_fp)`.
#[derive(Clone, Debug)]
pub struct CacheLayout {
    pub project_dir: PathBuf,
    pub runtime_dir: PathBuf,
    pub worker_script: PathBuf,
    pub sqlite_template_path: PathBuf,
    pub timings_path: PathBuf,
    pub last_failed_path: PathBuf,
    pub daemon_state_path: PathBuf,
    pub cas_db_path: PathBuf,
    pub default_cov_out_path: PathBuf,
    pub project_fp: String,
    pub runtime_fp: String,
    pub env_fingerprint: String,
}

/// Strip Windows extended-length verbatim prefix (`\\?\...`) so child
/// processes like Python, Node.js, and Git receive standard native paths.
#[must_use]
pub fn clean_canonical_path(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && rest.len() >= 2
            && rest.as_bytes()[1] == b':'
        {
            return PathBuf::from(rest);
        }
    }
    path
}

/// Default OS-temp cache directory root (`<temp>/pyrn-<uid>` on Unix, `<temp>/pyrn-cache` on
/// Windows) used when `--cache-dir` / `PYRN_CACHE_DIR` is not specified.
#[must_use]
pub fn default_cache_root() -> PathBuf {
    let temp_base = clean_canonical_path(std::env::temp_dir());
    #[cfg(unix)]
    let bucket = match current_unix_uid() {
        Some(uid) => format!("pyrn-{uid}"),
        None => "pyrn-cache".to_owned(),
    };
    #[cfg(not(unix))]
    let bucket = "pyrn-cache";
    temp_base.join(bucket)
}

/// Short OS-temp base directory for ephemeral worker `TMPDIR`/`TEMP` sandboxes (`<temp>/pr-<uid>`
/// on Unix, `<temp>/pr` on Windows).
/// Kept short intentionally to avoid Windows 260-char `MAX_PATH` failures when tests
/// create content-addressed SHA-256 filenames inside `pytest`'s `tmp_path`.
#[must_use]
pub fn short_sandbox_root() -> PathBuf {
    let temp_base = clean_canonical_path(std::env::temp_dir());
    #[cfg(unix)]
    let bucket = match current_unix_uid() {
        Some(uid) => format!("pr-{uid}"),
        None => "pr".to_owned(),
    };
    #[cfg(not(unix))]
    let bucket = "pr";
    temp_base.join(bucket)
}

/// Ensure [`short_sandbox_root`] exists on disk with private user-only permissions (`0700` on
/// Unix, rejecting symlinks and foreign ownership) and return its path.
pub fn prepare_short_sandbox_root() -> Result<PathBuf> {
    let root = short_sandbox_root();
    #[cfg(unix)]
    {
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("create worker sandbox base parent {}", parent.display())
            })?;
        }
        ensure_private_user_dir(&root)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&root)
            .with_context(|| format!("create worker sandbox root {}", root.display()))?;
    }
    Ok(root)
}

/// Extract an uppercase drive/prefix key on Windows (`"C:"`, `"D:"`, UNC root) so repos at
/// identical drive-relative paths on different drives do not collide under `PYTHONPYCACHEPREFIX`
/// (CPython's `importlib.util.cache_from_source` strips drive letters).
fn path_drive_key(path: &Path) -> String {
    match path.components().next() {
        Some(Component::Prefix(p)) => p.as_os_str().to_string_lossy().to_ascii_uppercase(),
        _ => String::new(),
    }
}

/// Return `true` when `child` equals or lies inside `root` (case-insensitive on Windows).
pub(crate) fn path_is_within(child: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let c = child
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let r = root
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        c == r
            || c.strip_prefix(&r)
                .is_some_and(|rest| rest.starts_with('\\'))
    }
    #[cfg(not(windows))]
    {
        child == root || child.starts_with(root)
    }
}

/// Return `true` when it is safe to install the selective `cache_from_source` redirector after
/// Python's `site.py` startup (with `PYTHONPYCACHEPREFIX` kept active in the child environment
/// throughout startup so `sitecustomize.py` and `.pth` hooks never create in-repo `__pycache__`
/// directories).
///
/// In-repo virtual environments (e.g. `<repo>/.venv`) are supported safely: the redirector only
/// returns a pre-existing in-repo `.venv` `.pyc` when its 16-byte PEP 552 header matches the
/// source file's exact `(mtime, size)` outside the 2-second racy window, guaranteeing zero writes
/// inside `project_root` while reusing precompiled stdlib and `.venv` bytecode. Returns `false`
/// only when the interpreter cannot be resolved or sits directly at `project_root`.
pub(crate) fn should_use_selective_pycache_bootstrap(
    python_exe: &str,
    project_root: &Path,
) -> bool {
    let raw_proj = if project_root.is_absolute() {
        clean_canonical_path(project_root.to_path_buf())
    } else {
        clean_canonical_path(
            std::env::current_dir()
                .unwrap_or_default()
                .join(project_root),
        )
    };
    let canon_proj =
        clean_canonical_path(fs::canonicalize(&raw_proj).unwrap_or_else(|_| raw_proj.clone()));

    let env = crate::collect_normalized_env();
    let Some(resolved) =
        crate::env_fp::resolve_python_exe_for_project(python_exe, &canon_proj, &env)
    else {
        return false;
    };
    let resolved_raw = clean_canonical_path(resolved);
    let resolved_canon = clean_canonical_path(
        fs::canonicalize(&resolved_raw).unwrap_or_else(|_| resolved_raw.clone()),
    );
    // On Windows, `std::process::Command` rejects multiline `-c` arguments passed to `.bat`/`.cmd`
    // batch wrappers (CVE-2024-24576), so disable the multiline bootstrap for batch files.
    let is_windows_batch = |exe: &Path| {
        exe.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
    };
    if is_windows_batch(&resolved_raw) || is_windows_batch(&resolved_canon) {
        return false;
    }
    // For interpreters residing inside `project_root`, allow selective pycache bootstrap ONLY for
    // real in-repo virtualenvs (layout `<venv>/{bin,Scripts}/python*` with `<venv>/pyvenv.cfg`),
    // rejecting degenerate root interpreters and arbitrary in-repo wrapper scripts.
    let in_repo = |exe: &Path| exe.starts_with(&canon_proj) || exe.starts_with(&raw_proj);
    let is_real_venv_exe = |exe: &Path| {
        exe.parent()
            .and_then(Path::parent)
            .is_some_and(|venv_root| {
                venv_root != canon_proj.as_path()
                    && venv_root != raw_proj.as_path()
                    && venv_root.join("pyvenv.cfg").is_file()
            })
    };
    if in_repo(&resolved_raw) {
        return is_real_venv_exe(&resolved_raw);
    }
    if in_repo(&resolved_canon) {
        return is_real_venv_exe(&resolved_canon);
    }
    true
}

/// Normalize a Python interpreter path for cache/runtime keys by canonicalizing its parent
/// directory while preserving the executable leaf filename.
///
/// Preserving the leaf keeps distinct virtual environments separate on Unix (where separate venvs
/// symlink `bin/python` to the same base interpreter) while still normalizing separator, `.`/`..`,
/// parent-symlink, and Windows casing variants to the exact same key.
fn normalize_python_exe_preserving_leaf(project_canon: &Path, python_exe: &str) -> String {
    let py_path = Path::new(python_exe);
    if !(py_path.is_absolute() || python_exe.contains(['/', '\\'])) {
        return python_exe.to_owned();
    }
    let candidate = if py_path.is_absolute() {
        py_path.to_path_buf()
    } else {
        project_canon.join(py_path)
    };
    let normalized = candidate
        .file_name()
        .and_then(|leaf| {
            candidate
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .and_then(|parent| fs::canonicalize(parent).ok())
                .map(|canon_parent| clean_canonical_path(canon_parent).join(leaf))
        })
        .unwrap_or_else(|| clean_canonical_path(candidate));
    #[cfg(windows)]
    {
        normalized
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        normalized.to_string_lossy().into_owned()
    }
}

/// Compute an ultra-short, persistent `PYTHONPYCACHEPREFIX` directory outside the repository
/// (`<temp_dir>/pc/<12hex>`), keyed by OS, arch, normalized Python executable (preserving venv
/// leaf identity), repository drive prefix, and canonical `project_root` so unrelated repositories
/// never collide, delete each other's `.pyc` files, or accumulate unbounded walk overhead.
///
/// Keeping the prefix ultra-short avoids Windows 260-char `MAX_PATH` silent `.pyc` write failures
/// and `\\?\` stat overhead while keeping `__pycache__` completely out of the repository tree.
#[must_use]
pub fn short_pycache_prefix(python_exe: &str, project_root: &Path) -> PathBuf {
    let raw_proj = if project_root.is_absolute() {
        clean_canonical_path(project_root.to_path_buf())
    } else {
        clean_canonical_path(
            std::env::current_dir()
                .unwrap_or_default()
                .join(project_root),
        )
    };
    let proj_canon = clean_canonical_path(fs::canonicalize(&raw_proj).unwrap_or(raw_proj));
    let drive_key = path_drive_key(&proj_canon);
    #[cfg(windows)]
    let proj_key = proj_canon
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    #[cfg(not(windows))]
    let proj_key = proj_canon.to_string_lossy().into_owned();

    let py_path = Path::new(python_exe);
    let interp_key = if py_path.is_absolute() || python_exe.contains(['/', '\\']) {
        normalize_python_exe_preserving_leaf(&proj_canon, python_exe)
    } else {
        let venv = std::env::var("VIRTUAL_ENV").unwrap_or_default();
        format!("{python_exe}\0{venv}")
    };

    let mut h = blake3::Hasher::new();
    h.update(b"pyrn.pycache.v2\0");
    h.update(std::env::consts::OS.as_bytes());
    h.update(b"\0");
    h.update(std::env::consts::ARCH.as_bytes());
    h.update(b"\0");
    h.update(interp_key.as_bytes());
    h.update(b"\0");
    h.update(drive_key.as_bytes());
    h.update(b"\0");
    h.update(proj_key.as_bytes());
    let hex = h.finalize().to_hex();
    let short = &hex.as_str()[..12];

    let temp_base = clean_canonical_path(std::env::temp_dir());
    #[cfg(unix)]
    let bucket = match current_unix_uid() {
        Some(uid) => format!("pc-{uid}"),
        None => "pc".to_owned(),
    };
    #[cfg(not(unix))]
    let bucket = "pc";
    let candidate = temp_base.join(bucket).join(short);
    if candidate.starts_with(&proj_canon)
        && let Some(parent) = proj_canon.parent()
    {
        #[cfg(unix)]
        let fallback_bucket = match current_unix_uid() {
            Some(uid) => format!(".pyrn-pc-{uid}"),
            None => ".pyrn-pc".to_owned(),
        };
        #[cfg(not(unix))]
        let fallback_bucket = ".pyrn-pc";
        return parent.join(fallback_bucket).join(short);
    }
    candidate
}

#[cfg(unix)]
pub(crate) fn current_unix_uid() -> Option<u32> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    static UID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *UID.get_or_init(|| {
        if let Ok(meta) = fs::metadata("/proc/self") {
            return Some(meta.uid());
        }
        let mut rand_bytes = [0u8; 8];
        if getrandom::fill(&mut rand_bytes).is_err() {
            return None;
        }
        let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let probe = std::env::temp_dir().join(format!(".pyrn-uid-{}-{hex}", std::process::id()));
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&probe)
            .ok()?;
        let uid = file.metadata().ok().map(|m| m.uid());
        drop(file);
        let _ = fs::remove_file(&probe);
        uid
    })
}

#[cfg(unix)]
pub(crate) fn ensure_private_user_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    let expected_uid = current_unix_uid()
        .ok_or_else(|| anyhow::anyhow!("unable to determine current Unix UID"))?;
    if fs::symlink_metadata(dir).is_err() {
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("create private directory {}", dir.display()));
            }
        }
    }
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("stat private directory {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        anyhow::bail!(
            "refusing to use non-directory or symlink path {}",
            dir.display()
        );
    }
    if meta.uid() != expected_uid {
        anyhow::bail!(
            "refusing to use foreign-owned directory {} (owned by uid {}, expected {})",
            dir.display(),
            meta.uid(),
            expected_uid
        );
    }
    if (meta.mode() & 0o077) != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("chmod 0700 directory {}", dir.display()))?;
        let recheck = fs::symlink_metadata(dir)
            .with_context(|| format!("re-stat directory {}", dir.display()))?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != expected_uid
            || (recheck.mode() & 0o077) != 0
        {
            anyhow::bail!(
                "directory {} failed private ownership/mode verification",
                dir.display()
            );
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn create_private_dir_recursive(dir: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.file_type().is_symlink()
    {
        anyhow::bail!("refusing to use symlink path {}", dir.display());
    }
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(dir)
        .with_context(|| format!("create private directory {}", dir.display()))?;
    ensure_private_user_dir(dir)
}

/// Atomically write `bytes` to `target` via an exclusive (`create_new`) CSPRNG-named sibling file
/// with owner-only `0600` permissions on Unix.
pub(crate) fn write_private_file_atomic(target: &Path, bytes: &[u8]) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("atomic write target {} has no parent", target.display()))?;
    let base_name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "pyrn".to_owned());

    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd)
            .map_err(|e| anyhow::anyhow!("CSPRNG failure preparing atomic write: {e}"))?;
        let rand_hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
        let tmp_path = parent.join(format!(
            ".{base_name}.tmp.{}.{rand_hex}",
            std::process::id()
        ));

        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&tmp_path) {
            Ok(mut f) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(err) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
                        drop(f);
                        let _ = fs::remove_file(&tmp_path);
                        return Err(err).with_context(|| {
                            format!("chmod 0600 temp file {}", tmp_path.display())
                        });
                    }
                }
                if let Err(err) = f.write_all(bytes).and_then(|()| f.flush()) {
                    drop(f);
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err)
                        .with_context(|| format!("write temp file {}", tmp_path.display()));
                }
                drop(f);
                if let Err(err) = fs::rename(&tmp_path, target) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(err).with_context(|| {
                        format!("rename {} -> {}", tmp_path.display(), target.display())
                    });
                }
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("open temp file {}", tmp_path.display()));
            }
        }
    }
    bail!(
        "exhausted retries creating exclusive temp file for {}",
        target.display()
    )
}

fn is_worker_script_sharing_violation(error: &anyhow::Error) -> bool {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    cfg!(windows)
        && error
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::raw_os_error)
            == Some(ERROR_SHARING_VIOLATION)
}

fn verify_worker_script_file(path: &Path, expected_hash: &blake3::Hash) -> Result<()> {
    let verify = || {
        let meta = fs::symlink_metadata(path).context("read worker script metadata")?;
        anyhow::ensure!(
            !meta.file_type().is_symlink() && meta.is_file(),
            "worker script is not a regular file"
        );
        anyhow::ensure!(
            meta.len() == EMBEDDED_WORKER_PY.len() as u64,
            "worker script size does not match the embedded script"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let expected_uid = current_unix_uid().context("determine worker script owner")?;
            anyhow::ensure!(
                meta.uid() == expected_uid && (meta.mode() & 0o077) == 0,
                "worker script owner or permissions do not match"
            );
        }
        let bytes = fs::read(path).context("read worker script bytes")?;
        anyhow::ensure!(
            blake3::hash(&bytes) == *expected_hash,
            "worker script digest does not match the embedded script"
        );
        Ok(())
    };

    // On Windows, a reader of the temporary file can allow the rename while
    // denying new reads. Recheck both metadata and contents after the handle closes.
    #[cfg(windows)]
    for delay_ms in [5, 10, 20, 40, 80, 160, 320] {
        let result = verify();
        if !result
            .as_ref()
            .is_err_and(is_worker_script_sharing_violation)
        {
            return result;
        }
        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
    }
    verify()
}

/// Ensure the persistent `PYTHONPYCACHEPREFIX` directory exists on disk with private user-only
/// permissions (0700 on Unix, rejecting symlinks and foreign ownership) and return its path.
pub fn prepare_pycache_prefix(python_exe: &str, project_root: &Path) -> Result<PathBuf> {
    let prefix = short_pycache_prefix(python_exe, project_root);
    #[cfg(unix)]
    {
        if let Some(parent) = prefix.parent() {
            if let Some(grandparent) = parent.parent() {
                fs::create_dir_all(grandparent).with_context(|| {
                    format!(
                        "create PYTHONPYCACHEPREFIX base dir {}",
                        grandparent.display()
                    )
                })?;
            }
            ensure_private_user_dir(parent)?;
        }
        ensure_private_user_dir(&prefix)?;
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(&prefix)
            .with_context(|| format!("create PYTHONPYCACHEPREFIX dir {}", prefix.display()))?;
    }
    Ok(prefix)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct PyFileStamp {
    size: u64,
    mtime_secs: u64,
    mtime_nanos: u32,
    #[serde(default)]
    metadata_time: i128,
    blake3: String,
    /// True when the file's `mtime` fell inside the racy window when recorded, forcing content
    /// re-verification on the next run even if `(size, mtime_secs, mtime_nanos)` looks identical.
    #[serde(default)]
    racily_clean: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct RepoPycacheManifest {
    #[serde(default)]
    files: BTreeMap<String, PyFileStamp>,
    /// Tracks repository-relative directory symlinks (`rel_path -> "<read_link>\0<canonical>"`)
    /// so retargeting or removing a directory symlink invalidates all mirrored `.pyc` files under
    /// that symlink even when old/new target files share identical sizes and non-racy timestamps.
    #[serde(default)]
    dir_symlinks: BTreeMap<String, String>,
    /// Tracks repository-relative `.py` file symlinks (`rel_path -> canonical_target_path`) so
    /// targeted invalidation (`invalidate_pycache_for_rel_paths`) resolves aliases in O(symlinks)
    /// without re-walking the entire repository.
    #[serde(default)]
    file_symlinks: BTreeMap<String, String>,
    /// True once `dir_symlinks` and `file_symlinks` have been completely indexed by a full scan.
    #[serde(default)]
    symlink_index_v1: bool,
}

fn repo_manifest_paths(pycache_prefix: &Path, canon_root: &Path) -> (PathBuf, PathBuf, String) {
    let proj_fp = blake3::hash(canon_root.to_string_lossy().as_bytes())
        .to_hex()
        .as_str()[..16]
        .to_owned();
    let manifest_dir = pycache_prefix.join(".pyrn-manifests");
    let manifest_path = manifest_dir.join(format!("{proj_fp}_v2.json"));
    (manifest_dir, manifest_path, proj_fp)
}

fn load_repo_manifest(manifest_path: &Path) -> RepoPycacheManifest {
    fs::read_to_string(manifest_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_repo_manifest(
    manifest_dir: &Path,
    manifest_path: &Path,
    proj_fp: &str,
    tag: &str,
    manifest: &RepoPycacheManifest,
) {
    if fs::create_dir_all(manifest_dir).is_err() {
        return;
    }
    let Ok(json) = serde_json::to_string(manifest) else {
        return;
    };
    let mut rnd = [0u8; 4];
    let _ = getrandom::fill(&mut rnd);
    let tmp = manifest_dir.join(format!(
        "{proj_fp}.{tag}.{}.{:02x}{:02x}{:02x}{:02x}",
        std::process::id(),
        rnd[0],
        rnd[1],
        rnd[2],
        rnd[3]
    ));
    if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, manifest_path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn dir_symlink_signature(sym_path: &Path) -> Option<String> {
    if !sym_path
        .symlink_metadata()
        .ok()
        .is_some_and(|m| m.file_type().is_symlink())
        || !sym_path.is_dir()
    {
        return None;
    }
    let raw_link = fs::read_link(sym_path)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let canon_target =
        clean_canonical_path(fs::canonicalize(sym_path).unwrap_or_else(|_| sym_path.to_path_buf()));
    Some(format!("{raw_link}\0{}", canon_target.to_string_lossy()))
}

/// Recursively unlink all mirrored `.pyc` files under `<pycache_prefix>/<repo>/<rel_dir>` (for
/// both canonical and raw root spellings when they differ).
fn unlink_mirrored_pyc_subtree(
    pycache_prefix: &Path,
    canon_root: &Path,
    raw_root: Option<&Path>,
    rel_dir: &Path,
) -> usize {
    let mut targets: Vec<PathBuf> = Vec::new();
    push_in_repo_mirror_paths(
        &mut targets,
        pycache_prefix,
        &canon_root.join(rel_dir),
        canon_root,
        raw_root,
    );
    let mut removed = 0usize;
    for dir in targets {
        let long_dir = to_long_fs_path(&dir);
        if !long_dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&dir).follow_links(false).into_iter().flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            if p.extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("pyc"))
                && fs::remove_file(to_long_fs_path(p)).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

fn strip_root_for_pycache_mirror(abs_path: &Path) -> PathBuf {
    let mut rel = PathBuf::new();
    for comp in abs_path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => rel.push(seg),
            Component::ParentDir => rel.push(".."),
        }
    }
    rel
}

#[cfg(windows)]
fn to_long_fs_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s.len() >= 240 && !s.starts_with(r"\\?\") && s.len() >= 2 && s.as_bytes()[1] == b':' {
        PathBuf::from(format!(r"\\?\{s}"))
    } else {
        path.to_path_buf()
    }
}

#[cfg(not(windows))]
fn to_long_fs_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Remove any CPython (`.cpython-XY*.pyc`) or pytest-rewritten (`*-pytest-*.pyc`) bytecode files
/// mirrored under `pycache_prefix` for `abs_py_path`.
fn unlink_pyc_for_source(pycache_prefix: &Path, abs_py_path: &Path) -> usize {
    let Some(stem) = abs_py_path.file_stem().and_then(|s| s.to_str()) else {
        return 0;
    };
    let mirrored = strip_root_for_pycache_mirror(abs_py_path);
    let mirror_dir = match mirrored.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => pycache_prefix.join(parent),
        _ => pycache_prefix.to_path_buf(),
    };
    let read_target = to_long_fs_path(&mirror_dir);
    let Ok(entries) = fs::read_dir(&read_target) else {
        return 0;
    };

    let prefix_pat = format!("{stem}.");
    #[cfg(windows)]
    let prefix_lower = prefix_pat.to_ascii_lowercase();

    let mut removed = 0usize;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        #[cfg(windows)]
        let matches_pyc = {
            let lower = name.to_ascii_lowercase();
            lower.starts_with(&prefix_lower) && lower.ends_with(".pyc")
        };
        #[cfg(not(windows))]
        let matches_pyc = name.starts_with(&prefix_pat) && name.ends_with(".pyc");

        if matches_pyc && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn file_mtime_parts(meta: &fs::Metadata) -> (u64, u32) {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()))
}

fn is_pycache_scan_ignored_dir(path: &Path, name: &str, depth: usize) -> bool {
    if depth == 0 {
        return false;
    }
    pyrn_core::tree::should_skip_repo_dir(path, name, depth)
        || matches!(
            name,
            ".hg" | ".svn" | ".nox" | ".eggs" | ".pyrn" | "site-packages"
        )
}

/// Inspect a `.pyc` file's 16-byte PEP 552 header and return `true` if the `.pyc` is
/// racily-written (timestamp-based `.pyc` compiled within `<= racy_secs` seconds of its recorded
/// source `mtime`, or unreadable/truncated), meaning a same-second, same-size source overwrite
/// could silently execute stale bytecode.
fn is_pyc_racily_written(pyc_path: &Path, pyc_mtime_secs: u64, racy_secs: u32) -> bool {
    let read_target = to_long_fs_path(pyc_path);
    let Ok(mut file) = fs::File::open(&read_target) else {
        return true;
    };
    let mut hdr = [0u8; 16];
    if file.read_exact(&mut hdr).is_err() {
        return true;
    }
    let bitfield = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
    if (bitfield & 1) != 0 {
        // PEP 552 hash-based `.pyc` (e.g. pytest's checked-hash assertion-rewritten `.pyc`):
        // checked hash (`bitfield & 2 != 0`) validates source bytes directly; unchecked hash
        // (`bitfield & 2 == 0`) never checks mtime or content, so treat as stale-prone.
        return (bitfield & 2) == 0;
    }
    if pyc_mtime_secs == 0 {
        return true;
    }
    let src_mtime_u32 = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    let pyc_mtime_u32 = (pyc_mtime_secs & 0xFFFF_FFFF) as u32;
    let delta = pyc_mtime_u32.wrapping_sub(src_mtime_u32);
    // Racy when compiled within <= racy_secs of the source file's truncated
    // integer-second mtime (also guarding small backward clock/filesystem skew).
    delta <= racy_secs || delta >= u32::MAX - racy_secs
}

/// Return `true` when a mirrored external `.pyc` path (relative to `pycache_prefix`, forward
/// slashes) belongs to an installed Python environment (`site-packages`, `dist-packages`, or
/// Python stdlib) rather than an arbitrary `PYTHONPATH` or local editable source directory.
fn is_installed_env_mirror_rel(rel_slash: &str) -> bool {
    let lower = rel_slash.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    for (idx, seg) in parts.iter().enumerate() {
        if matches!(*seg, "site-packages" | "dist-packages") {
            return true;
        }
        // Unix stdlib layout: `.../lib/python3.12/...` or `.../lib64/python3.12/...`
        if matches!(*seg, "lib" | "lib64")
            && parts
                .get(idx + 1)
                .is_some_and(|next| next.starts_with("python"))
        {
            return true;
        }
        // Windows stdlib layout: `.../python312/lib/...` or `.../pythonsoftwarefoundation.../lib/...`
        if seg.contains("python") && parts.get(idx + 1).is_some_and(|next| *next == "lib") {
            return true;
        }
    }
    false
}

/// Push mirrored `pycache_prefix` paths for an in-repo directory (both canonical and raw root
/// spellings when they differ) into `out` without duplicates.
fn push_in_repo_mirror_paths(
    out: &mut Vec<PathBuf>,
    pycache_prefix: &Path,
    canon_dir: &Path,
    canon_root: &Path,
    raw_root: Option<&Path>,
) {
    let push_unique = |buf: &mut Vec<PathBuf>, candidate: PathBuf| {
        if !buf.iter().any(|existing| existing == &candidate) {
            buf.push(candidate);
        }
    };
    let canon_mirror = strip_root_for_pycache_mirror(canon_dir);
    if !canon_mirror.as_os_str().is_empty() {
        push_unique(out, pycache_prefix.join(canon_mirror));
    }
    if let Some(raw_root) = raw_root
        && let Ok(rel) = canon_dir.strip_prefix(canon_root)
    {
        let raw_mirror = strip_root_for_pycache_mirror(&raw_root.join(rel));
        if !raw_mirror.as_os_str().is_empty() {
            push_unique(out, pycache_prefix.join(raw_mirror));
        }
    }
}

enum PycPruneOutcome {
    Safe(String, (u64, u32)),
    Unlinked,
    Skip,
}

/// Evaluate one candidate `.pyc` file outside the manifest-tracked repo tree, unlinking it when
/// racily written or returning its verified `(mtime_secs, mtime_nanos)` stamp.
fn evaluate_external_pyc_candidate(
    path: &Path,
    rel: String,
    stamp: (u64, u32),
    prev_safe: &BTreeMap<String, (u64, u32)>,
    in_repo_skipped: bool,
) -> PycPruneOutcome {
    if prev_safe.get(&rel) == Some(&stamp) {
        return PycPruneOutcome::Safe(rel, stamp);
    }
    // Mirrored installed packages can be replaced at a stable lexical path
    // with the very same size and mtime. Only checked hashes survive a sweep.
    // This also covers timestamp caches written before the worker bootstrap
    // (e.g. sitecustomize) and by older workers or custom import hooks.
    let racy_secs = if rel.split('/').any(|part| {
        part.eq_ignore_ascii_case("site-packages") || part.eq_ignore_ascii_case("dist-packages")
    }) {
        u32::MAX
    } else if !in_repo_skipped && is_installed_env_mirror_rel(&rel) {
        PYCACHE_EXT_RACY_SECS
    } else {
        PYCACHE_LOCAL_RACY_SECS
    };
    if is_pyc_racily_written(path, stamp.0, racy_secs) {
        let rm_target = to_long_fs_path(path);
        if fs::remove_file(&rm_target).is_ok() {
            return PycPruneOutcome::Unlinked;
        }
        return PycPruneOutcome::Skip;
    }
    PycPruneOutcome::Safe(rel, stamp)
}

fn collect_external_pyc_candidate(
    pycache_prefix: &Path,
    entry: &walkdir::DirEntry,
    in_repo_skipped: bool,
    by_rel: &mut BTreeMap<String, (PathBuf, (u64, u32), bool)>,
) {
    if !entry.file_type().is_file() {
        return;
    }
    let path = entry.path();
    if !path
        .extension()
        .and_then(|s| s.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("pyc"))
    {
        return;
    }
    let Ok(rel_p) = path.strip_prefix(pycache_prefix) else {
        return;
    };
    let rel = rel_p.to_string_lossy().replace('\\', "/");
    let Ok(meta) = entry.metadata() else {
        return;
    };
    let stamp = file_mtime_parts(&meta);
    by_rel
        .entry(rel)
        .and_modify(|existing| {
            // Preserve the stricter `PYCACHE_LOCAL_RACY_SECS` policy if a path ever overlaps.
            existing.2 |= in_repo_skipped;
        })
        .or_insert_with(|| (path.to_path_buf(), stamp, in_repo_skipped));
}

/// Prune racily-written `.pyc` files outside the manifest-tracked repository tree (external
/// `site-packages`, editable installs, `PYTHONPATH` modules, plus skipped in-repository subtrees
/// such as `.venv`, `venv`, `site-packages`, and symlinked directories) inside `pycache_prefix`
/// while leaving manifest-tracked repository `.pyc` files warm.
///
/// Verified non-racy `.pyc` files are recorded in `.pyrn-manifests/ext_safe_v2.json` so subsequent
/// warm runs skip header reads in O(files) stat-only time. Cold header inspection runs in parallel
/// via `rayon` once at least 16 unique candidate `.pyc` files are present.
fn prune_racy_external_pycs(
    pycache_prefix: &Path,
    skip_mirror_roots: &[PathBuf],
    extra_mirror_roots: &[PathBuf],
) -> usize {
    use rayon::prelude::*;

    let manifest_dir = pycache_prefix.join(".pyrn-manifests");
    let safe_path = manifest_dir.join("ext_safe_v2.json");
    let prev_safe: BTreeMap<String, (u64, u32)> = fs::read_to_string(&safe_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let mut by_rel: BTreeMap<String, (PathBuf, (u64, u32), bool)> = BTreeMap::new();

    let walker = WalkDir::new(pycache_prefix).follow_links(false).into_iter();
    for entry in walker.filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        let p = e.path();
        if e.file_type().is_dir() {
            if e.depth() == 1
                && e.file_name()
                    .to_str()
                    .is_some_and(|n| matches!(n, ".pyrn-manifests" | ".pyrn-worker-pyc"))
            {
                return false;
            }
            if skip_mirror_roots
                .iter()
                .any(|root| path_is_within(p, root.as_path()))
            {
                return false;
            }
        }
        true
    }) {
        let Ok(entry) = entry else {
            continue;
        };
        collect_external_pyc_candidate(pycache_prefix, &entry, false, &mut by_rel);
    }

    // Also prune skipped in-repo subtrees (e.g. `.venv`, `venv`, `site-packages`, root build
    // outputs, or symlinked dirs) that were excluded from the repo manifest walk above.
    for extra_root in extra_mirror_roots {
        if !extra_root.is_dir() {
            continue;
        }
        for entry in WalkDir::new(extra_root).follow_links(false).into_iter() {
            let Ok(entry) = entry else {
                continue;
            };
            collect_external_pyc_candidate(pycache_prefix, &entry, true, &mut by_rel);
        }
    }

    let candidates: Vec<(String, PathBuf, (u64, u32), bool)> = by_rel
        .into_iter()
        .map(|(rel, (path, stamp, skipped))| (rel, path, stamp, skipped))
        .collect();
    let outcomes: Vec<PycPruneOutcome> = if candidates.len() >= 16 {
        candidates
            .into_par_iter()
            .map(|(rel, path, stamp, skipped)| {
                evaluate_external_pyc_candidate(&path, rel, stamp, &prev_safe, skipped)
            })
            .collect()
    } else {
        candidates
            .into_iter()
            .map(|(rel, path, stamp, skipped)| {
                evaluate_external_pyc_candidate(&path, rel, stamp, &prev_safe, skipped)
            })
            .collect()
    };

    let mut next_safe: BTreeMap<String, (u64, u32)> = BTreeMap::new();
    let mut unlinked = 0usize;
    for outcome in outcomes {
        match outcome {
            PycPruneOutcome::Safe(rel, stamp) => {
                next_safe.insert(rel, stamp);
            }
            PycPruneOutcome::Unlinked => unlinked += 1,
            PycPruneOutcome::Skip => {}
        }
    }

    if next_safe != prev_safe && fs::create_dir_all(&manifest_dir).is_ok() {
        let mut rnd = [0u8; 4];
        let _ = getrandom::fill(&mut rnd);
        let tmp = manifest_dir.join(format!(
            "ext_safe_v2.tmp.{}.{:02x}{:02x}{:02x}{:02x}",
            std::process::id(),
            rnd[0],
            rnd[1],
            rnd[2],
            rnd[3]
        ));
        if let Ok(json) = serde_json::to_string(&next_safe)
            && fs::write(&tmp, json).is_ok()
            && fs::rename(&tmp, &safe_path).is_err()
        {
            let _ = fs::remove_file(&tmp);
        }
    }

    unlinked
}

/// Resolve a symlink target lexically against `base_dir` (normalizing `.` and `..`) when the
/// target no longer exists on disk and `fs::canonicalize` cannot resolve it.
fn resolve_link_target_lexically(base_dir: &Path, link_target: &Path) -> PathBuf {
    let joined = if link_target.is_absolute() {
        clean_canonical_path(link_target.to_path_buf())
    } else {
        base_dir.join(link_target)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    clean_canonical_path(out)
}

/// Remove cached `.pyc` (and `*-pytest-*.pyc`) entries inside `pycache_prefix` for the given
/// repository-relative `.py` paths (and any symlinked `.py` file or directory aliases resolving
/// to them), and drop their cached manifest entries so warm daemon invalidation never re-imports
/// stale bytecode after same-second, same-size edits.
pub fn invalidate_pycache_for_rel_paths(
    pycache_prefix: &Path,
    project_root: &Path,
    rel_paths: &[String],
) -> usize {
    if rel_paths.is_empty() {
        return 0;
    }
    let raw_root = if project_root.is_absolute() {
        clean_canonical_path(project_root.to_path_buf())
    } else {
        clean_canonical_path(
            std::env::current_dir()
                .unwrap_or_default()
                .join(project_root),
        )
    };
    let canon_root =
        clean_canonical_path(fs::canonicalize(&raw_root).unwrap_or_else(|_| raw_root.clone()));
    let raw_differs = raw_root != canon_root;

    let mut unlinked = 0usize;
    let mut normalized_rels: BTreeSet<String> = BTreeSet::new();
    let mut changed_targets: BTreeSet<PathBuf> = BTreeSet::new();
    for raw_rel in rel_paths {
        let norm = raw_rel.trim().replace('\\', "/");
        if norm.is_empty() {
            continue;
        }
        let rel_native = Path::new(&norm);
        let abs_canon = canon_root.join(rel_native);
        if abs_canon
            .symlink_metadata()
            .ok()
            .is_some_and(|m| m.file_type().is_symlink())
            && abs_canon.is_dir()
        {
            unlinked += unlink_mirrored_pyc_subtree(
                pycache_prefix,
                &canon_root,
                raw_differs.then_some(&raw_root),
                rel_native,
            );
        } else {
            unlinked += unlink_pyc_for_source(pycache_prefix, &abs_canon);
            if raw_differs {
                unlinked += unlink_pyc_for_source(pycache_prefix, &raw_root.join(rel_native));
            }
        }
        normalized_rels.insert(norm);

        let resolved = clean_canonical_path(
            fs::canonicalize(&abs_canon).unwrap_or_else(|_| abs_canon.clone()),
        );
        if resolved != abs_canon {
            unlinked += unlink_pyc_for_source(pycache_prefix, &resolved);
            if let Ok(target_rel) = resolved.strip_prefix(&canon_root) {
                if raw_differs {
                    unlinked += unlink_pyc_for_source(pycache_prefix, &raw_root.join(target_rel));
                }
                normalized_rels.insert(target_rel.to_string_lossy().replace('\\', "/"));
            }
        }
        changed_targets.insert(abs_canon);
        changed_targets.insert(resolved);
    }

    let (manifest_dir, manifest_path, proj_fp) = repo_manifest_paths(pycache_prefix, &canon_root);
    let manifest_exists = manifest_path.is_file();
    let mut manifest = if manifest_exists {
        load_repo_manifest(&manifest_path)
    } else {
        RepoPycacheManifest::default()
    };

    // Also invalidate any symlinked `.py` files (or `.py` files reachable through a symlinked
    // directory inside the repo) whose resolved target matches one of `changed_targets`.
    // When the manifest already carries a complete symlink index, resolve aliases in O(symlinks)
    // instead of walking the entire repository tree on every single-file warm daemon edit.
    if !changed_targets.is_empty() && canon_root.is_dir() {
        if manifest_exists && manifest.symlink_index_v1 {
            for rel_dir in manifest.dir_symlinks.keys() {
                let sym_path = canon_root.join(rel_dir);
                if sym_path.is_dir()
                    && let Ok(dir_target) = fs::canonicalize(&sym_path)
                {
                    let dir_target = clean_canonical_path(dir_target);
                    for changed in &changed_targets {
                        if let Ok(suffix) = changed.strip_prefix(&dir_target) {
                            let alias_abs = sym_path.join(suffix);
                            unlinked += unlink_pyc_for_source(pycache_prefix, &alias_abs);
                            if let Ok(alias_rel) = alias_abs.strip_prefix(&canon_root) {
                                if raw_differs {
                                    unlinked += unlink_pyc_for_source(
                                        pycache_prefix,
                                        &raw_root.join(alias_rel),
                                    );
                                }
                                normalized_rels
                                    .insert(alias_rel.to_string_lossy().replace('\\', "/"));
                            }
                        }
                    }
                }
            }
            for (rel_sym, recorded_target) in &manifest.file_symlinks {
                let sym_path = canon_root.join(rel_sym);
                let live_target = if let Ok(canon) = fs::canonicalize(&sym_path) {
                    Some(clean_canonical_path(canon))
                } else if let Ok(raw_link) = fs::read_link(&sym_path) {
                    let base_dir = sym_path.parent().unwrap_or(&canon_root);
                    Some(resolve_link_target_lexically(base_dir, &raw_link))
                } else {
                    Some(PathBuf::from(recorded_target))
                };
                if let Some(target) = live_target
                    && (changed_targets.contains(&target)
                        || changed_targets.contains(&PathBuf::from(recorded_target)))
                {
                    unlinked += unlink_pyc_for_source(pycache_prefix, &sym_path);
                    if raw_differs {
                        unlinked += unlink_pyc_for_source(pycache_prefix, &raw_root.join(rel_sym));
                    }
                    normalized_rels.insert(rel_sym.clone());
                }
            }
        } else {
            let mut walker = WalkDir::new(&canon_root).follow_links(false).into_iter();
            while let Some(entry) = walker.next() {
                let Ok(entry) = entry else {
                    continue;
                };
                if entry.depth() > 0
                    && entry.file_type().is_dir()
                    && entry.file_name().to_str().is_some_and(|name| {
                        is_pycache_scan_ignored_dir(entry.path(), name, entry.depth())
                    })
                {
                    walker.skip_current_dir();
                    continue;
                }
                if !entry.file_type().is_symlink() {
                    continue;
                }
                let sym_path = entry.path();
                if sym_path.is_dir() {
                    if let Ok(dir_target) = fs::canonicalize(sym_path) {
                        let dir_target = clean_canonical_path(dir_target);
                        for changed in &changed_targets {
                            if let Ok(suffix) = changed.strip_prefix(&dir_target) {
                                let alias_abs = sym_path.join(suffix);
                                unlinked += unlink_pyc_for_source(pycache_prefix, &alias_abs);
                                if let Ok(alias_rel) = alias_abs.strip_prefix(&canon_root) {
                                    if raw_differs {
                                        unlinked += unlink_pyc_for_source(
                                            pycache_prefix,
                                            &raw_root.join(alias_rel),
                                        );
                                    }
                                    normalized_rels
                                        .insert(alias_rel.to_string_lossy().replace('\\', "/"));
                                }
                            }
                        }
                    }
                    continue;
                }
                if !sym_path
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
                {
                    continue;
                }
                let sym_target = if let Ok(canon) = fs::canonicalize(sym_path) {
                    Some(clean_canonical_path(canon))
                } else if let Ok(raw_link) = fs::read_link(sym_path) {
                    let base_dir = sym_path.parent().unwrap_or(&canon_root);
                    Some(resolve_link_target_lexically(base_dir, &raw_link))
                } else {
                    None
                };
                if let Some(target) = sym_target
                    && changed_targets.contains(&target)
                {
                    unlinked += unlink_pyc_for_source(pycache_prefix, sym_path);
                    if let Ok(alias_rel) = sym_path.strip_prefix(&canon_root) {
                        if raw_differs {
                            unlinked +=
                                unlink_pyc_for_source(pycache_prefix, &raw_root.join(alias_rel));
                        }
                        normalized_rels.insert(alias_rel.to_string_lossy().replace('\\', "/"));
                    }
                }
            }
        }
    }

    // Evict invalidated paths from the repo manifest (and prune any tracked directory symlinks
    // whose targets changed or were removed) so warm & subsequent cold runs stay consistent.
    if manifest_exists {
        let mut modified = false;
        for norm in &normalized_rels {
            if manifest.files.remove(norm).is_some() {
                modified = true;
            }
        }
        let mut changed_dir_symlinks: Vec<String> = Vec::new();
        for (rel_dir, prev_sig) in &manifest.dir_symlinks {
            let cur_sig = dir_symlink_signature(&canon_root.join(rel_dir));
            if cur_sig.as_deref() != Some(prev_sig.as_str()) {
                unlinked += unlink_mirrored_pyc_subtree(
                    pycache_prefix,
                    &canon_root,
                    raw_differs.then_some(&raw_root),
                    Path::new(rel_dir),
                );
                changed_dir_symlinks.push(rel_dir.clone());
            }
        }
        for rel_dir in changed_dir_symlinks {
            manifest.dir_symlinks.remove(&rel_dir);
            modified = true;
        }
        if modified {
            save_repo_manifest(&manifest_dir, &manifest_path, &proj_fp, "inv", &manifest);
        }
    }

    unlinked
}

/// Remove mirrored `.pyc` subtrees inside `pycache_prefix` corresponding to external directories
/// (such as `site-packages` directories after a warm daemon detects a runtime environment change).
pub fn invalidate_pycache_for_dirs(pycache_prefix: &Path, external_dirs: &[PathBuf]) -> usize {
    let mut removed_dirs = 0usize;
    for dir in external_dirs {
        let raw = clean_canonical_path(dir.clone());
        let canon = clean_canonical_path(fs::canonicalize(&raw).unwrap_or_else(|_| raw.clone()));
        for candidate in [Some(&canon), (raw != canon).then_some(&raw)]
            .into_iter()
            .flatten()
        {
            let mirrored = strip_root_for_pycache_mirror(candidate);
            if mirrored.as_os_str().is_empty() {
                continue;
            }
            let target = to_long_fs_path(&pycache_prefix.join(mirrored));
            if target.exists() && fs::remove_dir_all(&target).is_ok() {
                removed_dirs += 1;
            }
        }
    }
    removed_dirs
}

/// Proactively invalidate cached `.pyc` (and `*-pytest-*.pyc`) entries inside `pycache_prefix`
/// for any `.py` file under `project_root` whose content changed since the previous run or whose
/// `mtime` fell inside CPython's 1-second timestamp-truncation racy window, and prune any
/// racily-written external `.pyc` files (e.g. `site-packages`, editable installs, `PYTHONPATH`).
///
/// This prevents CPython from executing stale bytecode after same-second, same-size source edits
/// while keeping unchanged files warm via an O(files) stat fast path.
pub fn invalidate_stale_pycache(pycache_prefix: &Path, project_root: &Path) -> usize {
    let raw_root = if project_root.is_absolute() {
        clean_canonical_path(project_root.to_path_buf())
    } else {
        clean_canonical_path(
            std::env::current_dir()
                .unwrap_or_default()
                .join(project_root),
        )
    };
    let canon_root =
        clean_canonical_path(fs::canonicalize(&raw_root).unwrap_or_else(|_| raw_root.clone()));
    if !canon_root.is_dir() {
        return 0;
    }

    let (manifest_dir, manifest_path, proj_fp) = repo_manifest_paths(pycache_prefix, &canon_root);
    let prev = load_repo_manifest(&manifest_path);

    let now_ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    let mut next = RepoPycacheManifest {
        symlink_index_v1: true,
        ..RepoPycacheManifest::default()
    };
    let mut skipped_mirror_roots: Vec<PathBuf> = Vec::new();
    let mut unlinked = 0usize;
    let raw_differs = raw_root != canon_root;

    let mut walker = WalkDir::new(&canon_root).follow_links(false).into_iter();
    while let Some(entry) = walker.next() {
        let Ok(entry) = entry else {
            continue;
        };
        if entry.depth() > 0 {
            if entry.file_type().is_dir() {
                if entry.file_name().to_str().is_some_and(|name| {
                    is_pycache_scan_ignored_dir(entry.path(), name, entry.depth())
                }) {
                    push_in_repo_mirror_paths(
                        &mut skipped_mirror_roots,
                        pycache_prefix,
                        entry.path(),
                        &canon_root,
                        raw_differs.then_some(&raw_root),
                    );
                    walker.skip_current_dir();
                    continue;
                }
            } else if entry.file_type().is_symlink() && entry.path().is_dir() {
                let sym_path = entry.path();
                if let Ok(rel_dir) = sym_path.strip_prefix(&canon_root)
                    && let Some(sig) = dir_symlink_signature(sym_path)
                {
                    let rel_key = rel_dir.to_string_lossy().replace('\\', "/");
                    if prev.dir_symlinks.get(&rel_key) != Some(&sig) {
                        unlinked += unlink_mirrored_pyc_subtree(
                            pycache_prefix,
                            &canon_root,
                            raw_differs.then_some(&raw_root),
                            rel_dir,
                        );
                    }
                    next.dir_symlinks.insert(rel_key, sig);
                }
                push_in_repo_mirror_paths(
                    &mut skipped_mirror_roots,
                    pycache_prefix,
                    sym_path,
                    &canon_root,
                    raw_differs.then_some(&raw_root),
                );
                continue;
            }
        }
        let is_symlink = entry.file_type().is_symlink();
        if !entry.file_type().is_file() && !is_symlink {
            continue;
        }
        let path = entry.path();
        if !path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("py"))
        {
            continue;
        }
        let Ok(rel_path) = path.strip_prefix(&canon_root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let meta = if is_symlink {
            if let Ok(canon) = fs::canonicalize(path) {
                next.file_symlinks.insert(
                    rel.clone(),
                    clean_canonical_path(canon).to_string_lossy().into_owned(),
                );
            } else if let Ok(raw_link) = fs::read_link(path) {
                let base_dir = path.parent().unwrap_or(&canon_root);
                next.file_symlinks.insert(
                    rel.clone(),
                    resolve_link_target_lexically(base_dir, &raw_link)
                        .to_string_lossy()
                        .into_owned(),
                );
            }
            match fs::metadata(path) {
                Ok(m) if m.is_file() => m,
                _ => continue,
            }
        } else {
            let Ok(m) = entry.metadata() else {
                continue;
            };
            m
        };
        let size = meta.len();
        let (mtime_secs, mtime_nanos) = file_mtime_parts(&meta);
        #[cfg(unix)]
        let metadata_time = {
            use std::os::unix::fs::MetadataExt;
            i128::from(meta.ctime()) * 1_000_000_000 + i128::from(meta.ctime_nsec())
        };
        #[cfg(windows)]
        let metadata_time = {
            use std::os::windows::fs::MetadataExt;
            i128::from(meta.creation_time())
        };
        let mtime_ns = u128::from(mtime_secs) * 1_000_000_000 + u128::from(mtime_nanos);
        let is_racy = mtime_ns == 0
            || now_ns <= mtime_ns
            || now_ns.saturating_sub(mtime_ns) < PYCACHE_RACY_WINDOW_NS;

        let prev_entry = prev.files.get(&rel);
        // Always content-hash symlinked `.py` files so target edits or retargeted symlinks never
        // bypass invalidation even when target size/mtime appear unchanged.
        let same_file_version = prev_entry.is_some_and(|p| {
            p.size == size
                && p.mtime_secs == mtime_secs
                && p.mtime_nanos == mtime_nanos
                && p.metadata_time == metadata_time
        });
        let stat_clean = !is_symlink
            && !is_racy
            && same_file_version
            && prev_entry.is_some_and(|p| !p.racily_clean);

        if stat_clean {
            if let Some(p) = prev_entry {
                next.files.insert(rel, p.clone());
            }
            continue;
        }

        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        let blake3_hex = blake3::hash(&bytes).to_hex().to_string();
        let content_changed = prev_entry.is_none_or(|p| p.blake3 != blake3_hex);

        // CPython also accepts timestamp-based bytecode compiled from an intermediate edit.
        // If the file version moved, matching the previous source digest cannot verify it.
        if content_changed || !same_file_version {
            unlinked += unlink_pyc_for_source(pycache_prefix, path);
            if raw_differs {
                unlinked += unlink_pyc_for_source(pycache_prefix, &raw_root.join(rel_path));
            }
        }

        next.files.insert(
            rel,
            PyFileStamp {
                size,
                mtime_secs,
                mtime_nanos,
                metadata_time,
                blake3: blake3_hex,
                racily_clean: is_racy,
            },
        );
    }

    // Unlink any `.pyc` left behind for `.py` files deleted since the last run.
    for old_rel in prev.files.keys() {
        if !next.files.contains_key(old_rel) {
            let rel_native = Path::new(old_rel);
            unlinked += unlink_pyc_for_source(pycache_prefix, &canon_root.join(rel_native));
            if raw_differs {
                unlinked += unlink_pyc_for_source(pycache_prefix, &raw_root.join(rel_native));
            }
        }
    }

    // Unlink any mirrored `.pyc` subtree left behind for directory symlinks removed or replaced
    // since the last run.
    for old_dir_rel in prev.dir_symlinks.keys() {
        if !next.dir_symlinks.contains_key(old_dir_rel) {
            unlinked += unlink_mirrored_pyc_subtree(
                pycache_prefix,
                &canon_root,
                raw_differs.then_some(&raw_root),
                Path::new(old_dir_rel),
            );
        }
    }

    if next != prev {
        save_repo_manifest(&manifest_dir, &manifest_path, &proj_fp, "tmp", &next);
    }

    let mut project_mirror_roots =
        vec![pycache_prefix.join(strip_root_for_pycache_mirror(&canon_root))];
    if raw_differs {
        project_mirror_roots.push(pycache_prefix.join(strip_root_for_pycache_mirror(&raw_root)));
    }
    unlinked +=
        prune_racy_external_pycs(pycache_prefix, &project_mirror_roots, &skipped_mirror_roots);

    unlinked
}

/// Allocate a disjoint 100-port block in `[20000..49000)` using a per-process random-seeded
/// atomic cursor plus a quick loopback bind probe so concurrent `pyrn run` invocations do not
/// collide on `PYRN_PORT_START=20000`.
fn allocate_port_block() -> (u16, u16) {
    static PORT_BLOCK_CURSOR: OnceLock<AtomicUsize> = OnceLock::new();
    let cursor = PORT_BLOCK_CURSOR.get_or_init(|| {
        let mut rnd = [0u8; 8];
        let _ = getrandom::fill(&mut rnd);
        let mut h = blake3::Hasher::new();
        h.update(b"pyrn.port-block.v1\0");
        h.update(&std::process::id().to_le_bytes());
        h.update(&rnd);
        let digest = h.finalize();
        let bytes = digest.as_bytes();
        let seed = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        AtomicUsize::new(seed % PORT_BLOCK_COUNT)
    });

    for _ in 0..16 {
        let block = cursor.fetch_add(1, Ordering::Relaxed) % PORT_BLOCK_COUNT;
        let port_start = PORT_BASE.saturating_add((block as u16) * PORT_BLOCK_SIZE);
        let port_end = port_start.saturating_add(PORT_BLOCK_SIZE - 1);
        if StdTcpListener::bind(("127.0.0.1", port_start)).is_ok() {
            return (port_start, port_end);
        }
    }

    let block = cursor.fetch_add(1, Ordering::Relaxed) % PORT_BLOCK_COUNT;
    let port_start = PORT_BASE.saturating_add((block as u16) * PORT_BLOCK_SIZE);
    (port_start, port_start.saturating_add(PORT_BLOCK_SIZE - 1))
}

struct ProjectCache {
    project_canon: PathBuf,
    project_fp: String,
    project_dir: PathBuf,
    cas_db_path: PathBuf,
}

impl ProjectCache {
    fn prepare(cache_base: Option<&Path>, role: SlotRole, project_root: &Path) -> Result<Self> {
        let (base, is_default_base) = match cache_base {
            // Workers run from the checkout, which may differ from the caller's cwd.
            Some(p) => (
                std::path::absolute(p)
                    .with_context(|| format!("resolve cache directory {}", p.display()))?,
                false,
            ),
            None => (default_cache_root(), true),
        };

        let project_canon = clean_canonical_path(
            fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf()),
        );
        let project_fp = blake3::hash(project_canon.to_string_lossy().as_bytes())
            .to_hex()
            .as_str()[..16]
            .to_owned();

        let role_dir = base.join(role.as_str());
        let project_dir = role_dir.join(&project_fp);
        #[cfg(unix)]
        {
            if is_default_base {
                if let Some(parent) = base.parent() {
                    fs::create_dir_all(parent).with_context(|| {
                        format!("create default cache parent {}", parent.display())
                    })?;
                }
                ensure_private_user_dir(&base)?;
            } else {
                create_private_dir_recursive(&base)?;
            }
            ensure_private_user_dir(&role_dir)?;
            ensure_private_user_dir(&project_dir)?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(&project_dir)
                .with_context(|| format!("create isolated cache dir {}", project_dir.display()))?;
        }

        let cas_db_path = if !is_default_base {
            role_dir.join("cas_cache.sqlite3")
        } else if let Some((common_dir, repo_prefix)) =
            pyrn_core::git_shared_repo_identity(&project_canon)
        {
            let mut cas_h = blake3::Hasher::new();
            cas_h.update(b"pyrn.shared-cas.v1\0");
            cas_h.update(common_dir.to_string_lossy().as_bytes());
            cas_h.update(b"\0");
            cas_h.update(repo_prefix.as_bytes());
            let shared_cas_fp = cas_h.finalize().to_hex().as_str()[..16].to_owned();
            let shared_cas_root = role_dir.join("shared-cas");
            let shared_cas_dir = shared_cas_root.join(&shared_cas_fp);
            #[cfg(unix)]
            {
                ensure_private_user_dir(&shared_cas_root)?;
                ensure_private_user_dir(&shared_cas_dir)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(&shared_cas_dir).with_context(|| {
                    format!("create shared CAS cache dir {}", shared_cas_dir.display())
                })?;
            }
            shared_cas_dir.join("cas_cache.sqlite3")
        } else {
            project_dir.join("cas_cache.sqlite3")
        };

        Ok(Self {
            project_canon,
            project_fp,
            project_dir,
            cas_db_path,
        })
    }
}

impl CacheLayout {
    /// A CAS database is shared across interpreters. Cache maintenance does not
    /// require a Python environment or a published worker script.
    pub fn prepare_cas_db_path(
        cache_base: Option<&Path>,
        role: SlotRole,
        project_root: &Path,
    ) -> Result<PathBuf> {
        Ok(ProjectCache::prepare(cache_base, role, project_root)?.cas_db_path)
    }

    pub fn prepare(
        cache_base: Option<&Path>,
        role: SlotRole,
        project_root: &Path,
        python_exe: &str,
        migrations_hash: &str,
    ) -> Result<Self> {
        let ProjectCache {
            project_canon,
            project_fp,
            project_dir,
            cas_db_path,
        } = ProjectCache::prepare(cache_base, role, project_root)?;

        // Runtime fingerprint (OS + ARCH + parent-canonicalized python_exe preserving leaf) is
        // stable across code/conftest/migration edits AND separator/casing spellings while keeping
        // distinct Unix virtual environments (whose `bin/python` symlinks share a base binary)
        // on distinct `runtime_fp` / `daemon.json` endpoints.
        let normalized_py = normalize_python_exe_preserving_leaf(&project_canon, python_exe);
        let mut rt_h = blake3::Hasher::new();
        rt_h.update(b"pyrn.runtime.v1\0");
        rt_h.update(std::env::consts::OS.as_bytes());
        rt_h.update(b"\0");
        rt_h.update(std::env::consts::ARCH.as_bytes());
        rt_h.update(b"\0");
        rt_h.update(normalized_py.as_bytes());
        let runtime_fp = rt_h.finalize().to_hex().to_string();
        let runtime_short = &runtime_fp[..16];

        let mut env_h = blake3::Hasher::new();
        env_h.update(b"pyrn.env.v1\0");
        env_h.update(runtime_fp.as_bytes());
        env_h.update(b"\0");
        env_h.update(migrations_hash.as_bytes());
        let env_fingerprint = env_h.finalize().to_hex().to_string();

        let runtime_dir = project_dir.join(runtime_short);
        #[cfg(unix)]
        ensure_private_user_dir(&runtime_dir)?;
        #[cfg(not(unix))]
        fs::create_dir_all(&runtime_dir)
            .with_context(|| format!("create isolated cache dir {}", runtime_dir.display()))?;

        // Materialize and integrity-verify versioned embedded worker script outside target repo.
        let worker_digest = blake3::hash(EMBEDDED_WORKER_PY.as_bytes());
        let worker_hash_full = worker_digest.to_hex();
        let worker_hash = &worker_hash_full.as_str()[..16];
        let worker_script = runtime_dir.join(format!("pyrn_worker_{worker_hash}.py"));
        if let Err(error) = verify_worker_script_file(&worker_script, &worker_digest) {
            if is_worker_script_sharing_violation(&error) {
                return Err(error)
                    .with_context(|| format!("verify worker script {}", worker_script.display()));
            }
            if let Ok(existing) = fs::symlink_metadata(&worker_script)
                && existing.is_dir()
                && !existing.file_type().is_symlink()
            {
                fs::remove_dir_all(&worker_script).with_context(|| {
                    format!(
                        "remove unexpected directory at worker script {}",
                        worker_script.display()
                    )
                })?;
            }
            let publication =
                write_private_file_atomic(&worker_script, EMBEDDED_WORKER_PY.as_bytes());
            // A simultaneous publisher can install the exact script even if this
            // write failed. Every caller still verifies the published path.
            if let Err(error) = verify_worker_script_file(&worker_script, &worker_digest) {
                // A missing file after a failed write must not hide the
                // permission error needed for a temporary cold runtime.
                publication.with_context(|| {
                    format!("materialize worker script {}", worker_script.display())
                })?;
                return Err(error).with_context(|| {
                    format!("verify published worker script {}", worker_script.display())
                });
            }
        }

        // SQLite template remains strictly keyed by `migrations_hash` so schema edits
        // automatically miss and rebuild a fresh template snapshot!
        let sqlite_template_path = runtime_dir.join(format!(
            "sqlite_template_v3_{}.sqlite3",
            &migrations_hash[..16.min(migrations_hash.len())]
        ));
        let timings_path = project_dir.join("timings.json");
        let last_failed_path = project_dir.join("last_failed.json");
        let daemon_state_path = runtime_dir.join("daemon.json");
        let default_cov_out_path = runtime_dir.join("coverage").join(".coverage");

        Ok(Self {
            project_dir,
            runtime_dir,
            worker_script,
            sqlite_template_path,
            timings_path,
            last_failed_path,
            daemon_state_path,
            cas_db_path,
            default_cov_out_path,
            project_fp,
            runtime_fp,
            env_fingerprint,
        })
    }
}

/// Marker file written inside a worker sandbox directory only after its owning worker process has
/// exited and the directory has been handed off for asynchronous deferred cleanup.
const SANDBOX_DEFERRED_CLEANUP_MARKER: &str = ".pyrn_cleanup_pending";

/// Ephemeral isolated workspace directory for one worker process (RAII-cleaned on drop unless
/// handed off for asynchronous background removal via [`WorkerSandbox::take_deferred_cleanup_dir`]).
#[derive(Debug)]
pub struct WorkerSandbox {
    pub tmp_dir: PathBuf,
    pub port_start: u16,
    pub port_end: u16,
    pub worker_id: String,
    pub cov_data_file: Option<PathBuf>,
    pub pycache_prefix: Option<PathBuf>,
    #[cfg(windows)]
    pub(crate) worker_job: Option<std::os::windows::io::OwnedHandle>,
    cleanup_on_drop: bool,
}

impl WorkerSandbox {
    pub fn create(
        parent: &Path,
        worker_slot: usize,
        worker_id: &str,
        cov_shard_dir: Option<&Path>,
    ) -> Result<Self> {
        Self::create_with_pycache(parent, worker_slot, worker_id, cov_shard_dir, None)
    }

    pub fn create_with_pycache(
        parent: &Path,
        worker_slot: usize,
        worker_id: &str,
        cov_shard_dir: Option<&Path>,
        pycache_prefix: Option<PathBuf>,
    ) -> Result<Self> {
        #[cfg(unix)]
        {
            if parent == short_sandbox_root() {
                if let Some(grandparent) = parent.parent() {
                    fs::create_dir_all(grandparent).with_context(|| {
                        format!("create worker sandbox parent {}", grandparent.display())
                    })?;
                }
                ensure_private_user_dir(parent)?;
            } else {
                create_private_dir_recursive(parent)?;
            }
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(parent)
                .with_context(|| format!("create worker sandbox root {}", parent.display()))?;
        }

        // Keep path super short (< 48 chars total) for Windows MAX_PATH safety while using 48 bits
        // of CSPRNG entropy and exclusive `create_dir` so concurrent cold/warm runs never collide.
        let mut created: Option<(PathBuf, String)> = None;
        for _ in 0..64 {
            let mut rnd = [0u8; 6];
            getrandom::fill(&mut rnd)
                .map_err(|e| anyhow::anyhow!("CSPRNG failure creating worker sandbox: {e}"))?;
            let hex = format!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                rnd[0], rnd[1], rnd[2], rnd[3], rnd[4], rnd[5]
            );
            let candidate = parent.join(format!("w{worker_slot}-{hex}"));
            #[cfg(unix)]
            let res = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(&candidate)
            };
            #[cfg(not(unix))]
            let res = fs::create_dir(&candidate);
            match res {
                Ok(()) => {
                    created = Some((candidate, hex));
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("create worker tmp_dir {}", candidate.display()));
                }
            }
        }
        let Some((tmp_dir, hex)) = created else {
            bail!(
                "exhausted retries creating exclusive worker tmp_dir under {}",
                parent.display()
            );
        };

        // Process-unique disjoint port block of 100 ports per worker in [20000..49000).
        let (port_start, port_end) = allocate_port_block();

        let cov_data_file = if let Some(dir) = cov_shard_dir {
            #[cfg(unix)]
            {
                create_private_dir_recursive(dir)?;
            }
            #[cfg(not(unix))]
            {
                fs::create_dir_all(dir)?;
            }
            Some(dir.join(format!(".coverage.{worker_id}-{hex}")))
        } else {
            None
        };

        Ok(Self {
            worker_id: worker_id.to_owned(),
            tmp_dir,
            port_start,
            port_end,
            cov_data_file,
            pycache_prefix,
            #[cfg(windows)]
            worker_job: None,
            cleanup_on_drop: true,
        })
    }

    /// Keep the job alive through startup, handoff and teardown. Hosts that
    /// forbid nested jobs still have the supervisor's process-tree fallback.
    #[cfg(windows)]
    pub(crate) fn attach_worker(mut self, child: &tokio::process::Child) -> Self {
        self.worker_job = pyrn_win32::worker_job(child).ok();
        self
    }

    /// Disarm synchronous `Drop` removal and return `tmp_dir` so the caller can delete the
    /// ephemeral sandbox asynchronously on a blocking pool thread after the worker exits.
    ///
    /// Writes [`SANDBOX_DEFERRED_CLEANUP_MARKER`] first so [`spawn_stale_sandbox_sweep`] can
    /// later reclaim interrupted background removals without ever touching live daemon sandboxes.
    pub(crate) fn take_deferred_cleanup_dir(&mut self) -> Option<PathBuf> {
        if !self.cleanup_on_drop {
            return None;
        }
        if !self.tmp_dir.exists() {
            self.cleanup_on_drop = false;
            return None;
        }
        // Only hand off to asynchronous removal when we can mark the sandbox as pending cleanup;
        // otherwise keep `cleanup_on_drop = true` so `Drop` removes it synchronously.
        if fs::write(self.tmp_dir.join(SANDBOX_DEFERRED_CLEANUP_MARKER), b"").is_ok() {
            self.cleanup_on_drop = false;
            Some(self.tmp_dir.clone())
        } else {
            None
        }
    }

    /// Apply isolated environment variables to a Tokio child command.
    pub fn apply_env(&self, cmd: &mut tokio::process::Command, cov_sysmon: bool) {
        self.apply_env_with_cov_branch(cmd, cov_sysmon, false);
    }

    /// Apply isolated environment variables to a Tokio child command, selecting an appropriate
    /// `COVERAGE_CORE` when coverage capture is active (respecting explicit caller `COVERAGE_CORE`,
    /// letting `coverage.py` choose its branch-capable default core under `--cov-branch`, and
    /// injecting `COVERAGE_CORE=sysmon` for line coverage on all supported interpreters).
    pub fn apply_env_with_cov_branch(
        &self,
        cmd: &mut tokio::process::Command,
        cov_sysmon: bool,
        cov_branch: bool,
    ) {
        const LIVE_ADDRESS: &str = "DJANGO_LIVE_TEST_SERVER_ADDRESS";
        let mut live_address_configured = std::env::var_os(LIVE_ADDRESS).is_some();
        let mut cmd_cov_override: Option<Option<String>> = None;
        for (k, v) in cmd.as_std().get_envs() {
            // An explicit env_remove must also beat our per-worker default.
            if k == LIVE_ADDRESS
                || cfg!(windows) && k.to_string_lossy().eq_ignore_ascii_case(LIVE_ADDRESS)
            {
                live_address_configured = true;
            }
            if k.to_string_lossy().eq_ignore_ascii_case("COVERAGE_CORE") {
                cmd_cov_override = Some(
                    v.map(|os_v| os_v.to_string_lossy().trim().to_owned())
                        .filter(|s| !s.is_empty()),
                );
            }
        }
        let explicit_cov_core = match cmd_cov_override {
            Some(opt) => opt,
            None => std::env::var("COVERAGE_CORE")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty()),
        };
        for key in STRIPPED_ENV_KEYS {
            cmd.env_remove(key);
        }
        cmd.env("TMPDIR", &self.tmp_dir);
        cmd.env("TEMP", &self.tmp_dir);
        cmd.env("TMP", &self.tmp_dir);
        if let Some(ref pycache_prefix) = self.pycache_prefix {
            cmd.env("PYTHONPYCACHEPREFIX", pycache_prefix);
        }
        cmd.env("PYTHONFAULTHANDLER", "1");
        cmd.env("PYTHONUNBUFFERED", "1");
        // The protocol already uses UTF-8 sockets. Let Python choose its own
        // default text encoding, including on legacy Windows code pages.
        cmd.env("PYRN_WORKER_ID", &self.worker_id);
        cmd.env("PYRN_PORT_START", self.port_start.to_string());
        cmd.env("PYRN_PORT_END", self.port_end.to_string());
        if !live_address_configured {
            cmd.env(
                LIVE_ADDRESS,
                format!("127.0.0.1:{}-{}", self.port_start, self.port_end),
            );
        }
        if cov_sysmon {
            if let Some(core) = explicit_cov_core {
                cmd.env("COVERAGE_CORE", core);
            } else if !cov_branch {
                cmd.env("COVERAGE_CORE", "sysmon");
            }
            if let Some(ref cov_file) = self.cov_data_file {
                cmd.env("COVERAGE_FILE", cov_file);
            }
        }
    }
}

impl Drop for WorkerSandbox {
    fn drop(&mut self) {
        #[cfg(windows)]
        drop(self.worker_job.take());
        if self.cleanup_on_drop {
            let _ = fs::remove_dir_all(&self.tmp_dir);
        }
    }
}

/// Remove abandoned worker sandbox directories (`w*-*`) under `parent` that were explicitly
/// marked with [`SANDBOX_DEFERRED_CLEANUP_MARKER`] (post-exit deferred cleanup) longer than
/// `max_age` ago, never touching unmarked live cold or idle warm-daemon sandboxes.
fn sweep_stale_sandbox_dirs(parent: &Path, max_age: std::time::Duration) -> usize {
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return 0;
    };
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(parent) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_s) = name.to_str() else {
            continue;
        };
        if !(name_s.starts_with('w') && name_s.contains('-')) {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let Some(expected_uid) = current_unix_uid() else {
                continue;
            };
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() || meta.uid() != expected_uid {
                continue;
            }
        }
        let marker = entry.path().join(SANDBOX_DEFERRED_CLEANUP_MARKER);
        let Ok(marker_meta) = fs::symlink_metadata(&marker) else {
            continue;
        };
        if !marker_meta.file_type().is_file() {
            continue;
        }
        if let Ok(modified) = marker_meta.modified()
            && now.duration_since(modified).is_ok_and(|age| age > max_age)
            && fs::remove_dir_all(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// Opportunistically sweep abandoned post-exit deferred-cleanup worker sandbox directories on a
/// background blocking thread without touching live cold or warm-daemon sandboxes.
pub(crate) fn spawn_stale_sandbox_sweep(parent: PathBuf) {
    tokio::task::spawn_blocking(move || {
        let _ = sweep_stale_sandbox_dirs(&parent, std::time::Duration::from_secs(60));
    });
}

/// Return `true` when any coverage filter list contains a non-blank entry.
#[must_use]
pub fn has_non_empty_cov_filters(
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
) -> bool {
    cov_source
        .iter()
        .chain(cov_include.iter())
        .chain(cov_omit.iter())
        .any(|s| !s.trim().is_empty())
}

/// Validate per-invocation coverage filter combinations before spawning workers.
pub fn validate_cov_filters(cov_source: &[String], cov_include: &[String]) -> Result<()> {
    let has_source = cov_source.iter().any(|s| !s.trim().is_empty());
    let has_include = cov_include.iter().any(|s| !s.trim().is_empty());
    if has_source && has_include {
        bail!(
            "--cov-source and --cov-include are mutually exclusive in coverage.py; use --cov-source (optionally with --cov-omit) or --cov-include"
        );
    }
    Ok(())
}

/// Resolve an optional `--cov-config` path against `project_root` and verify it exists as a file.
pub fn resolve_cov_config(
    project_root: &Path,
    cov_config: Option<&Path>,
) -> Result<Option<PathBuf>> {
    let Some(raw) = cov_config else {
        return Ok(None);
    };
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        project_root.join(raw)
    };
    if !resolved.is_file() {
        bail!(
            "--cov-config file '{}' does not exist or is not a regular file",
            resolved.display()
        );
    }
    Ok(Some(clean_canonical_path(
        fs::canonicalize(&resolved).unwrap_or(resolved),
    )))
}

const COV_BATCH_RESULT_PREFIX: &str = "PYRN_COV_JSON:";

/// Single-process Python helper that combines `.coverage.*` shards, generates all requested report
/// formats (`term`, `xml`, `json`, `html`), enforces CLI `--cov-fail-under` AND config-file
/// `[report] fail_under`, and surfaces missing `coverage` / invalid `--cov-config` errors cleanly.
const COVERAGE_BATCH_PY: &str = r#"
import io, json, os, sys

def _install_selective_pycache(prefix, root_raw):
    import importlib._bootstrap_external as _ibe
    _orig = _ibe.cache_from_source
    _magic = _ibe.MAGIC_NUMBER
    _roots = []
    for _cand in (root_raw, os.path.realpath(root_raw)):
        _n = os.path.normcase(os.path.abspath(_cand))
        _s = _n if _n.endswith(os.sep) else _n + os.sep
        if (_n, _s) not in _roots:
            _roots.append((_n, _s))
    _ext_bases = []
    _in_repo_bases = []
    _src_excl = []
    def _is_in_roots(_p):
        for _rn, _rs in _roots:
            if _p == _rn or _p.startswith(_rs):
                return True
        return False
    for _p in (sys.base_prefix, sys.prefix):
        if not _p:
            continue
        for _cand in (_p, os.path.realpath(_p)):
            _n = os.path.normcase(os.path.abspath(_cand))
            _s = _n if _n.endswith(os.sep) else _n + os.sep
            if any(_n == _rn for _rn, _ in _roots):
                continue
            if _is_in_roots(_n):
                if _s not in _in_repo_bases:
                    _in_repo_bases.append(_s)
            else:
                if _s not in _ext_bases:
                    _ext_bases.append(_s)
    if sys.prefix:
        for _cand in (sys.prefix, os.path.realpath(sys.prefix)):
            _sp = os.path.normcase(os.path.join(os.path.abspath(_cand), "src"))
            _ss = _sp if _sp.endswith(os.sep) else _sp + os.sep
            if _ss not in _src_excl:
                _src_excl.append(_ss)
    _ext_bases_t = tuple(_ext_bases)
    _in_repo_bases_t = tuple(_in_repo_bases)
    _roots_t = tuple(_roots)
    _src_t = tuple(_src_excl)
    os.environ["PYTHONPYCACHEPREFIX"] = prefix
    sys.pycache_prefix = prefix
    def _classic_path(path, args, kwargs):
        prev = sys.pycache_prefix
        sys.pycache_prefix = None
        try:
            return _orig(path, *args, **kwargs)
        finally:
            sys.pycache_prefix = prev
    def _in_repo_pyc_fresh_readonly(src_path, pyc_path):
        try:
            st_pyc = os.stat(pyc_path)
            st_src = os.stat(src_path)
            with open(pyc_path, "rb") as _pf:
                hdr = _pf.read(16)
        except OSError:
            return False
        if len(hdr) < 16 or hdr[:4] != _magic:
            return False
        bitfield = int.from_bytes(hdr[4:8], "little")
        if (bitfield & 1) != 0:
            if (bitfield & 2) == 0:
                return False
            try:
                import importlib.util as _iu
                with open(src_path, "rb") as _sf:
                    return _iu.source_hash(_sf.read()) == hdr[8:16]
            except OSError:
                return False
        src_mtime = int.from_bytes(hdr[8:12], "little")
        src_size = int.from_bytes(hdr[12:16], "little")
        if src_mtime != (int(st_src.st_mtime) & 0xFFFFFFFF):
            return False
        if src_size != (st_src.st_size & 0xFFFFFFFF):
            return False
        return (int(st_pyc.st_mtime) - int(st_src.st_mtime)) > 2
    def _cfs(path, *args, **kwargs):
        ap = os.path.normcase(os.path.abspath(path))
        if _in_repo_bases_t and any(ap.startswith(_b) for _b in _in_repo_bases_t) and not any(ap.startswith(_e) for _e in _src_t):
            classic = _classic_path(path, args, kwargs)
            if _in_repo_pyc_fresh_readonly(path, classic):
                return classic
            return _orig(path, *args, **kwargs)
        for _rn, _rs in _roots_t:
            if ap == _rn or ap.startswith(_rs):
                return _orig(path, *args, **kwargs)
        if any(ap.startswith(_b) for _b in _ext_bases_t) and not any(ap.startswith(_e) for _e in _src_t):
            classic = _classic_path(path, args, kwargs)
            if os.path.isfile(classic):
                return classic
        return _orig(path, *args, **kwargs)
    _cfs.__wrapped__ = _orig
    _ibe.cache_from_source = _cfs

def _check_fail_under(total, fail_under, precision):
    if total is None or fail_under is None or fail_under <= 0.0:
        return None
    try:
        from coverage.results import format_fail_under_msg, should_fail_under
        if should_fail_under(total, fail_under, precision):
            return "Coverage failure: " + format_fail_under_msg(total, fail_under, precision)
        return None
    except Exception:
        if round(total, precision) < fail_under:
            return f"Coverage failure: total of {total:.{precision}f} is less than fail-under={fail_under:.{precision}f}"
        return None

def _main():
    req = json.loads(sys.argv[1])
    if req.get("selective_pycache") and req.get("pycache_prefix"):
        _install_selective_pycache(req["pycache_prefix"], req["project_root"])
    try:
        import coverage
    except Exception as exc:
        sys.stderr.write(f"coverage package is not installed or failed to import: {exc}\n")
        return 10

    rcfile = req.get("rcfile")
    config_file = rcfile if rcfile else True
    data_file = req["data_file"]
    try:
        cov = coverage.Coverage(data_file=data_file, config_file=config_file)
    except Exception as exc:
        sys.stderr.write(f"invalid coverage configuration: {exc}\n")
        return 11

    mode = req["mode"]
    merged = False
    if mode == "combine_and_report":
        shards = req.get("shards") or []
        append_existing = bool(req.get("append_existing", False))
        try:
            if append_existing:
                cov.load()
            if shards:
                cov.combine(shards, strict=True, keep=False)
                cov.save()
                merged = True
            elif append_existing:
                merged = True
        except Exception as exc:
            sys.stderr.write(f"coverage combine failed: {exc}\n")
            return 12
        if not merged or req.get("skip_reports", False):
            print("PYRN_COV_JSON:" + json.dumps({
                "merged": merged,
                "term_report": None,
                "generated_reports": [],
                "threshold_error": None,
            }))
            return 0
    else:
        try:
            cov.load()
            merged = True
        except Exception as exc:
            sys.stderr.write(f"coverage load failed: {exc}\n")
            return 12

    cli_fail_under = req.get("fail_under")
    if cli_fail_under is not None:
        cov.set_option("report:fail_under", cli_fail_under)
    effective_fail_under = float(cov.get_option("report:fail_under") or 0.0)
    precision = int(cov.get_option("report:precision") or 0)

    include = req.get("include") or None
    omit = req.get("omit") or None
    specs = req.get("specs") or []
    suppress_default_term = bool(req.get("suppress_default_term", False))

    common_kw = {}
    if include:
        common_kw["include"] = include
    if omit:
        common_kw["omit"] = omit

    term_report = None
    generated_reports = []
    threshold_error = None

    try:
        if not specs:
            if effective_fail_under > 0.0 or cli_fail_under is not None:
                buf = io.StringIO()
                total = cov.report(file=buf, **common_kw)
                err = _check_fail_under(total, effective_fail_under, precision)
                if err and threshold_error is None:
                    threshold_error = err
                if not suppress_default_term and cli_fail_under is not None:
                    text = buf.getvalue().rstrip()
                    if text:
                        term_report = text
        else:
            for spec in specs:
                kind = spec["kind"]
                if kind == "term":
                    buf = io.StringIO()
                    kw = dict(common_kw)
                    if spec.get("show_missing"):
                        kw["show_missing"] = True
                    if spec.get("skip_covered"):
                        kw["skip_covered"] = True
                    total = cov.report(file=buf, **kw)
                    err = _check_fail_under(total, effective_fail_under, precision)
                    if err and threshold_error is None:
                        threshold_error = err
                    text = buf.getvalue().rstrip()
                    if text:
                        term_report = text
                elif kind == "xml":
                    outfile = spec.get("output")
                    kw = dict(common_kw)
                    if outfile:
                        kw["outfile"] = outfile
                    total = cov.xml_report(**kw)
                    err = _check_fail_under(total, effective_fail_under, precision)
                    if err and threshold_error is None:
                        threshold_error = err
                    reported = outfile or cov.get_option("xml:output") or os.path.join(req["project_root"], "coverage.xml")
                    generated_reports.append(f"xml -> {reported}")
                elif kind == "json":
                    outfile = spec.get("output")
                    kw = dict(common_kw)
                    if outfile:
                        kw["outfile"] = outfile
                    total = cov.json_report(**kw)
                    err = _check_fail_under(total, effective_fail_under, precision)
                    if err and threshold_error is None:
                        threshold_error = err
                    reported = outfile or cov.get_option("json:output") or os.path.join(req["project_root"], "coverage.json")
                    generated_reports.append(f"json -> {reported}")
                elif kind == "html":
                    directory = spec.get("directory")
                    kw = dict(common_kw)
                    if directory:
                        kw["directory"] = directory
                    total = cov.html_report(**kw)
                    err = _check_fail_under(total, effective_fail_under, precision)
                    if err and threshold_error is None:
                        threshold_error = err
                    reported = directory or cov.get_option("html:directory") or os.path.join(req["project_root"], "htmlcov")
                    generated_reports.append(f"html -> {reported}")
    except Exception as exc:
        # pytest-cov compares an empty measurement with the requested floor
        # as zero coverage. Other report failures remain operational errors.
        if isinstance(exc, coverage.exceptions.NoDataError) and effective_fail_under > 0:
            threshold_error = _check_fail_under(0.0, effective_fail_under, precision)
        else:
            sys.stderr.write(f"coverage report failed: {exc}\n")
            return 13

    print("PYRN_COV_JSON:" + json.dumps({
        "merged": merged,
        "term_report": term_report,
        "generated_reports": generated_reports,
        "threshold_error": threshold_error,
    }))
    return 0

raise SystemExit(_main())
"#;

#[derive(Debug, Deserialize)]
struct CovBatchOutput {
    merged: bool,
    term_report: Option<String>,
    #[serde(default)]
    generated_reports: Vec<String>,
    threshold_error: Option<String>,
}

fn serialize_cov_specs_json(
    project_root: &Path,
    specs: &[CoverageReportKind],
) -> Result<(Vec<serde_json::Value>, bool)> {
    let suppress_default_term = specs.iter().any(|s| matches!(s, CoverageReportKind::None));
    let mut out = Vec::new();
    for spec in specs {
        match spec {
            CoverageReportKind::None => {}
            CoverageReportKind::Term {
                show_missing,
                skip_covered,
            } => {
                out.push(serde_json::json!({
                    "kind": "term",
                    "show_missing": show_missing,
                    "skip_covered": skip_covered,
                }));
            }
            CoverageReportKind::Xml { output } => {
                let explicit = output.as_deref().map(|raw| {
                    if raw.is_absolute() {
                        raw.to_path_buf()
                    } else {
                        project_root.join(raw)
                    }
                });
                if let Some(ref target) = explicit
                    && let Some(parent) = target.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                out.push(serde_json::json!({
                    "kind": "xml",
                    "output": explicit.map(|p| p.to_string_lossy().into_owned()),
                }));
            }
            CoverageReportKind::Json { output } => {
                let explicit = output.as_deref().map(|raw| {
                    if raw.is_absolute() {
                        raw.to_path_buf()
                    } else {
                        project_root.join(raw)
                    }
                });
                if let Some(ref target) = explicit
                    && let Some(parent) = target.parent()
                    && !parent.as_os_str().is_empty()
                {
                    fs::create_dir_all(parent)?;
                }
                out.push(serde_json::json!({
                    "kind": "json",
                    "output": explicit.map(|p| p.to_string_lossy().into_owned()),
                }));
            }
            CoverageReportKind::Html { directory } => {
                let explicit = directory.as_deref().map(|raw| {
                    if raw.is_absolute() {
                        raw.to_path_buf()
                    } else {
                        project_root.join(raw)
                    }
                });
                if let Some(ref target) = explicit {
                    fs::create_dir_all(target)?;
                }
                out.push(serde_json::json!({
                    "kind": "html",
                    "directory": explicit.map(|p| p.to_string_lossy().into_owned()),
                }));
            }
        }
    }
    Ok((out, suppress_default_term))
}

#[allow(clippy::too_many_arguments)]
async fn invoke_coverage_batch(
    python_exe: &str,
    project_root: &Path,
    mode: &str,
    data_file: &Path,
    shards: &[PathBuf],
    append_existing: bool,
    skip_reports: bool,
    cov_config: Option<&Path>,
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
    specs: &[CoverageReportKind],
    fail_under: Option<f64>,
    env_overrides: &BTreeMap<String, String>,
) -> Result<CovBatchOutput> {
    let resolved_rc = cov_config.map(|rc| {
        if rc.is_absolute() {
            rc.to_path_buf()
        } else {
            project_root.join(rc)
        }
    });
    let has_source = cov_source.iter().any(|s| !s.trim().is_empty());
    let include_list: Vec<String> = if !has_source {
        cov_include
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect()
    } else {
        Vec::new()
    };
    let omit_list: Vec<String> = cov_omit
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    // Coverage.py resolves its default configuration, sources and report
    // destinations relative to the caller, just like the worker capturing
    // the shards. A parent pytest.ini need not own the coverage threshold.
    let report_dir = crate::env_fp::env_get(env_overrides, crate::env_fp::INVOCATION_DIR_KEY)
        .map_or_else(|| project_root.to_owned(), |dir| project_root.join(dir));
    let (spec_json, suppress_default_term) = serialize_cov_specs_json(&report_dir, specs)?;

    let pycache_prefix = prepare_pycache_prefix(python_exe, project_root).ok();
    let selective = pycache_prefix.is_some()
        && should_use_selective_pycache_bootstrap(python_exe, project_root);

    let req_payload = serde_json::json!({
        "mode": mode,
        "project_root": project_root.to_string_lossy(),
        "data_file": data_file.to_string_lossy(),
        "shards": shards.iter().map(|p| p.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        "append_existing": append_existing,
        "skip_reports": skip_reports,
        "rcfile": resolved_rc.map(|p| p.to_string_lossy().into_owned()),
        "include": include_list,
        "omit": omit_list,
        "specs": spec_json,
        "suppress_default_term": suppress_default_term,
        "fail_under": fail_under,
        "selective_pycache": selective,
        "pycache_prefix": pycache_prefix.as_ref().map(|p| p.to_string_lossy().into_owned()),
    });

    let mut cmd = tokio::process::Command::new(python_exe);
    cmd.arg("-c")
        .arg(COVERAGE_BATCH_PY)
        .arg(req_payload.to_string())
        .current_dir(report_dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in env_overrides {
        if k == crate::env_fp::INVOCATION_DIR_KEY || v == crate::supervisor::ENV_REMOVE_SENTINEL {
            cmd.env_remove(k);
        } else {
            cmd.env(k, v);
        }
    }
    cmd.env("COVERAGE_FILE", data_file);
    if let Some(ref pycache) = pycache_prefix {
        cmd.env("PYTHONPYCACHEPREFIX", pycache);
    }

    let output = cmd
        .output()
        .await
        .with_context(|| format!("invoke `{python_exe}` for coverage processing"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    if !output.status.success() {
        let code = output
            .status
            .code()
            .map_or_else(|| "signal".to_owned(), |c| c.to_string());
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        bail!("coverage {mode} failed (exit {code}): {detail}");
    }

    let json_line = stdout
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix(COV_BATCH_RESULT_PREFIX))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "missing coverage helper result payload (stderr: {}, stdout: {})",
                stderr.trim(),
                stdout.trim()
            )
        })?;
    let parsed: CovBatchOutput =
        serde_json::from_str(json_line).context("decode coverage helper result payload")?;
    Ok(parsed)
}

/// Merge per-worker `.coverage.*` shards cleanly into `target_cov_file` using `coverage.py`.
/// Never writes inside `project_root` unless `target_cov_file` explicitly points there.
pub async fn merge_coverage_shards(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
) -> Result<Option<PathBuf>> {
    merge_coverage_shards_with_config(python_exe, project_root, shard_dir, target_cov_file, None)
        .await
}

/// Like [`merge_coverage_shards`], forwarding `--rcfile <cov_config>` when an explicit config file
/// was selected for the run.
pub async fn merge_coverage_shards_with_config(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
    cov_config: Option<&Path>,
) -> Result<Option<PathBuf>> {
    merge_coverage_shards_with_options(
        python_exe,
        project_root,
        shard_dir,
        target_cov_file,
        cov_config,
        false,
    )
    .await
}

/// Merge per-worker `.coverage.*` shards into `target_cov_file`, optionally forwarding
/// `--rcfile <cov_config>` and appending into an existing coverage data file (`cov_append`).
/// Also validates that `coverage` is installed and `cov_config` is well-formed even if zero
/// shards were produced so missing-package / malformed-config errors are never silently swallowed.
pub async fn merge_coverage_shards_with_options(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
    cov_config: Option<&Path>,
    cov_append: bool,
) -> Result<Option<PathBuf>> {
    let (merged, _) = merge_and_report_coverage_shards(
        python_exe,
        project_root,
        shard_dir,
        target_cov_file,
        cov_config,
        cov_append,
        &[],
        &[],
        &[],
        &[],
        None,
        true,
    )
    .await?;
    Ok(merged)
}

/// Merge `.coverage.*` shards AND run all requested coverage reports (`term`, `term-missing`,
/// `xml`, `json`, `html`) + CLI/config `fail_under` enforcement in ONE single Python subprocess.
#[allow(clippy::too_many_arguments)]
pub async fn merge_and_report_coverage_shards(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
    cov_config: Option<&Path>,
    cov_append: bool,
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
    specs: &[CoverageReportKind],
    fail_under: Option<f64>,
    skip_reports: bool,
) -> Result<(Option<PathBuf>, CoverageReportOutcome)> {
    let empty_env = BTreeMap::new();
    merge_and_report_coverage_shards_with_env(
        python_exe,
        project_root,
        shard_dir,
        target_cov_file,
        cov_config,
        cov_append,
        cov_source,
        cov_include,
        cov_omit,
        specs,
        fail_under,
        skip_reports,
        &empty_env,
    )
    .await
}

/// Like [`merge_and_report_coverage_shards`], applying per-run environment overrides (including
/// [`crate::supervisor::ENV_REMOVE_SENTINEL`] removals) to the coverage subprocess so `.coveragerc`
/// `${VAR}` substitutions and env-dependent output paths match the worker execution environment.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn merge_and_report_coverage_shards_with_env(
    python_exe: &str,
    project_root: &Path,
    shard_dir: &Path,
    target_cov_file: &Path,
    cov_config: Option<&Path>,
    cov_append: bool,
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
    specs: &[CoverageReportKind],
    fail_under: Option<f64>,
    skip_reports: bool,
    env_overrides: &BTreeMap<String, String>,
) -> Result<(Option<PathBuf>, CoverageReportOutcome)> {
    let mut shards = Vec::new();
    if let Ok(entries) = fs::read_dir(shard_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".coverage."))
            {
                shards.push(p);
            }
        }
    }
    shards.sort();

    let resolved_target = if target_cov_file.is_absolute() {
        target_cov_file.to_path_buf()
    } else {
        project_root.join(target_cov_file)
    };

    let appending_existing = cov_append && resolved_target.is_file();
    if !shards.is_empty() {
        if let Some(parent) = resolved_target.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        if !cov_append {
            let _ = fs::remove_file(&resolved_target);
        }
    }

    let res = invoke_coverage_batch(
        python_exe,
        project_root,
        "combine_and_report",
        &resolved_target,
        &shards,
        appending_existing,
        skip_reports,
        cov_config,
        cov_source,
        cov_include,
        cov_omit,
        specs,
        fail_under,
        env_overrides,
    )
    .await;
    // Always clean up ephemeral shard directory after combine finishes.
    let _ = fs::remove_dir_all(shard_dir);
    let parsed = res?;

    let merged_path = parsed.merged.then_some(resolved_target);
    let outcome = CoverageReportOutcome {
        term_report: parsed.term_report,
        generated_reports: parsed.generated_reports,
        threshold_error: parsed.threshold_error,
    };
    Ok((merged_path, outcome))
}

/// Parsed `--cov-report` output specification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoverageReportKind {
    /// Suppress default terminal coverage table (`--cov-report=` or `--cov-report=none`).
    None,
    Term {
        show_missing: bool,
        skip_covered: bool,
    },
    Xml {
        output: Option<PathBuf>,
    },
    Json {
        output: Option<PathBuf>,
    },
    Html {
        directory: Option<PathBuf>,
    },
}

/// Result of invoking `python -m coverage` post-merge reporting and threshold checks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoverageReportOutcome {
    pub term_report: Option<String>,
    pub generated_reports: Vec<String>,
    pub threshold_error: Option<String>,
}

/// Parse a single `--cov-report <SPEC>` argument (`""`/`none`, `term`, `term-missing`,
/// `xml[:PATH]`, `json[:PATH]`, `html[:DIR]`, plus optional `:skip-covered` on terminal reports).
pub fn parse_cov_report_spec(raw: &str) -> Result<CoverageReportKind> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(CoverageReportKind::None);
    }
    let (head, tail) = match trimmed.split_once(':') {
        Some((k, rest)) => (k.trim().to_ascii_lowercase(), Some(rest.trim())),
        None => (trimmed.to_ascii_lowercase(), None),
    };
    match head.as_str() {
        "term" | "term-missing" => {
            let show_missing = head == "term-missing";
            let skip_covered = match tail {
                None => false,
                Some(opt) if opt.eq_ignore_ascii_case("skip-covered") => true,
                Some(other) => bail!(
                    "invalid --cov-report modifier '{other}' for '{head}'; only ':skip-covered' is supported"
                ),
            };
            Ok(CoverageReportKind::Term {
                show_missing,
                skip_covered,
            })
        }
        "xml" => match tail {
            None => Ok(CoverageReportKind::Xml { output: None }),
            Some("") => {
                bail!("invalid --cov-report spec '{raw}': missing output path after 'xml:'")
            }
            Some(path) => Ok(CoverageReportKind::Xml {
                output: Some(PathBuf::from(path)),
            }),
        },
        "json" => match tail {
            None => Ok(CoverageReportKind::Json { output: None }),
            Some("") => {
                bail!("invalid --cov-report spec '{raw}': missing output path after 'json:'")
            }
            Some(path) => Ok(CoverageReportKind::Json {
                output: Some(PathBuf::from(path)),
            }),
        },
        "html" => match tail {
            None => Ok(CoverageReportKind::Html { directory: None }),
            Some("") => {
                bail!("invalid --cov-report spec '{raw}': missing output directory after 'html:'")
            }
            Some(dir) => Ok(CoverageReportKind::Html {
                directory: Some(PathBuf::from(dir)),
            }),
        },
        _ => bail!(
            "unsupported --cov-report format '{trimmed}'; expected term, term-missing, xml[:PATH], json[:PATH], or html[:DIR]"
        ),
    }
}

/// Validate and parse all `--cov-report` arguments before executing tests.
pub fn validate_cov_report_specs(specs: &[String]) -> Result<Vec<CoverageReportKind>> {
    let mut parsed = Vec::with_capacity(specs.len());
    for raw in specs {
        parsed.push(parse_cov_report_spec(raw)?);
    }
    Ok(parsed)
}

/// Validate `--cov-fail-under <PCT>` lies in `[0, 100]` and is finite.
pub fn validate_cov_fail_under(fail_under: Option<f64>) -> Result<Option<f64>> {
    let Some(pct) = fail_under else {
        return Ok(None);
    };
    if !pct.is_finite() || !(0.0..=100.0).contains(&pct) {
        bail!("--cov-fail-under must be a finite percentage between 0 and 100 (got {pct})");
    }
    Ok(Some(pct))
}

/// Execute requested post-merge coverage reports (`term`, `term-missing`, `xml`, `json`, `html`)
/// and enforce `--cov-fail-under` (plus any `fail_under` configured in `.coveragerc`/`pyproject.toml`)
/// inside a single Python subprocess.
#[allow(clippy::too_many_arguments)]
pub async fn generate_coverage_reports(
    python_exe: &str,
    project_root: &Path,
    data_file: &Path,
    cov_config: Option<&Path>,
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
    specs: &[CoverageReportKind],
    fail_under: Option<f64>,
) -> Result<CoverageReportOutcome> {
    let empty_env = BTreeMap::new();
    generate_coverage_reports_with_env(
        python_exe,
        project_root,
        data_file,
        cov_config,
        cov_source,
        cov_include,
        cov_omit,
        specs,
        fail_under,
        &empty_env,
    )
    .await
}

/// Like [`generate_coverage_reports`], forwarding per-run environment overrides (including
/// [`crate::supervisor::ENV_REMOVE_SENTINEL`] removals) to the coverage report subprocess.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn generate_coverage_reports_with_env(
    python_exe: &str,
    project_root: &Path,
    data_file: &Path,
    cov_config: Option<&Path>,
    cov_source: &[String],
    cov_include: &[String],
    cov_omit: &[String],
    specs: &[CoverageReportKind],
    fail_under: Option<f64>,
    env_overrides: &BTreeMap<String, String>,
) -> Result<CoverageReportOutcome> {
    let parsed = invoke_coverage_batch(
        python_exe,
        project_root,
        "report_only",
        data_file,
        &[],
        false,
        false,
        cov_config,
        cov_source,
        cov_include,
        cov_omit,
        specs,
        fail_under,
        env_overrides,
    )
    .await?;

    Ok(CoverageReportOutcome {
        term_report: parsed.term_report,
        generated_reports: parsed.generated_reports,
        threshold_error: parsed.threshold_error,
    })
}

/// Generate a random 128-bit hex session auth token for loopback TCP handshakes.
#[must_use]
pub fn generate_auth_token() -> String {
    let mut buf = [0u8; 16];
    let _ = getrandom::fill(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_keeps_explicit_environment_removals_and_default_live_server_ports() {
        let dir = tempfile::tempdir().unwrap();
        let sandbox = WorkerSandbox::create(dir.path(), 0, "w0", None).unwrap();
        let key = "DJANGO_LIVE_TEST_SERVER_ADDRESS";
        let mut cmd = tokio::process::Command::new("python");
        sandbox.apply_env(&mut cmd, false);
        let vars: std::collections::BTreeMap<_, _> = cmd.as_std().get_envs().collect();
        assert!(!vars.contains_key(std::ffi::OsStr::new("PYTHONUTF8")));
        let address = format!("127.0.0.1:{}-{}", sandbox.port_start, sandbox.port_end);
        assert_eq!(
            vars.get(std::ffi::OsStr::new(key)).copied().flatten(),
            std::env::var_os(key)
                .is_none()
                .then_some(std::ffi::OsStr::new(&address))
        );

        let mut cmd = tokio::process::Command::new("python");
        cmd.env_remove(key).env_remove("PYTHONUTF8");
        sandbox.apply_env(&mut cmd, false);
        for removed in [key, "PYTHONUTF8"] {
            assert!(
                cmd.as_std()
                    .get_envs()
                    .any(|(k, v)| k == removed && v.is_none())
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_worker_in_read_only_runtime_preserves_publication_error() {
        use std::os::unix::fs::PermissionsExt;

        if current_unix_uid() == Some(0) {
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        let cache = temp.path().join("cache");
        let prepare =
            || CacheLayout::prepare(Some(&cache), SlotRole::Agent, temp.path(), "python", "");
        let layout = prepare().unwrap();
        fs::remove_file(layout.worker_script).unwrap();
        fs::set_permissions(&layout.runtime_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let result = prepare();
        fs::set_permissions(&layout.runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            result
                .unwrap_err()
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::PermissionDenied)
        );
    }

    #[cfg(windows)]
    #[test]
    fn verify_worker_script_waits_for_reader_across_publication() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::time::Duration;

        let temp = tempfile::tempdir().unwrap();
        let unpublished = temp.path().join("worker.tmp");
        let published = temp.path().join("worker.py");
        let script = EMBEDDED_WORKER_PY.as_bytes();
        let digest = blake3::hash(script);
        fs::write(&unpublished, script).unwrap();

        const FILE_SHARE_WRITE: u32 = 2;
        const FILE_SHARE_DELETE: u32 = 4;
        let reader = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .open(&unpublished)
            .unwrap();
        fs::rename(&unpublished, &published).unwrap();
        let read_error = fs::read(&published).unwrap_err();
        assert!(is_worker_script_sharing_violation(&read_error.into()));

        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                drop(reader);
            });
            verify_worker_script_file(&published, &digest).expect("verify published script");
        });
    }

    #[test]
    fn parse_cov_report_spec_and_fail_under_validation() {
        assert_eq!(
            parse_cov_report_spec("term").unwrap(),
            CoverageReportKind::Term {
                show_missing: false,
                skip_covered: false
            }
        );
        assert_eq!(
            parse_cov_report_spec("term-missing").unwrap(),
            CoverageReportKind::Term {
                show_missing: true,
                skip_covered: false
            }
        );
        assert_eq!(
            parse_cov_report_spec("term-missing:skip-covered").unwrap(),
            CoverageReportKind::Term {
                show_missing: true,
                skip_covered: true
            }
        );
        assert_eq!(
            parse_cov_report_spec("xml").unwrap(),
            CoverageReportKind::Xml { output: None }
        );
        assert_eq!(
            parse_cov_report_spec("xml:reports/cov.xml").unwrap(),
            CoverageReportKind::Xml {
                output: Some(PathBuf::from("reports/cov.xml"))
            }
        );
        assert_eq!(
            parse_cov_report_spec("json:out/cov.json").unwrap(),
            CoverageReportKind::Json {
                output: Some(PathBuf::from("out/cov.json"))
            }
        );
        assert_eq!(
            parse_cov_report_spec("html:build/htmlcov").unwrap(),
            CoverageReportKind::Html {
                directory: Some(PathBuf::from("build/htmlcov"))
            }
        );
        // Preserves Windows drive-letter colons after the first delimiter.
        assert_eq!(
            parse_cov_report_spec(r"xml:C:\tmp\cov.xml").unwrap(),
            CoverageReportKind::Xml {
                output: Some(PathBuf::from(r"C:\tmp\cov.xml"))
            }
        );

        assert_eq!(parse_cov_report_spec("").unwrap(), CoverageReportKind::None);
        assert_eq!(
            parse_cov_report_spec("none").unwrap(),
            CoverageReportKind::None
        );
        assert_eq!(
            parse_cov_report_spec("NONE").unwrap(),
            CoverageReportKind::None
        );
        assert!(parse_cov_report_spec("xml:").is_err());
        assert!(parse_cov_report_spec("lcov:out.info").is_err());
        assert!(parse_cov_report_spec("term:bogus").is_err());

        assert_eq!(validate_cov_fail_under(None).unwrap(), None);
        assert_eq!(validate_cov_fail_under(Some(0.0)).unwrap(), Some(0.0));
        assert_eq!(validate_cov_fail_under(Some(92.5)).unwrap(), Some(92.5));
        assert_eq!(validate_cov_fail_under(Some(100.0)).unwrap(), Some(100.0));
        assert!(validate_cov_fail_under(Some(-0.1)).is_err());
        assert!(validate_cov_fail_under(Some(100.1)).is_err());
        assert!(validate_cov_fail_under(Some(f64::NAN)).is_err());
        assert!(validate_cov_fail_under(Some(f64::INFINITY)).is_err());
    }

    #[test]
    fn daemon_state_path_stable_across_migration_hash_and_segregated_by_role() {
        let base = tempfile::tempdir().expect("tempdir");
        let proj = base.path().join("example-proj");
        let l1 = CacheLayout::prepare(
            Some(base.path()),
            SlotRole::Agent,
            &proj,
            "python",
            "aaaa1111aaaa1111",
        )
        .expect("layout 1");
        let l2 = CacheLayout::prepare(
            Some(base.path()),
            SlotRole::Agent,
            &proj,
            "python",
            "bbbb2222bbbb2222",
        )
        .expect("layout 2");
        let lv = CacheLayout::prepare(
            Some(base.path()),
            SlotRole::Verify,
            &proj,
            "python",
            "aaaa1111aaaa1111",
        )
        .expect("layout verify");

        assert_eq!(l1.daemon_state_path, l2.daemon_state_path);
        assert_ne!(l1.sqlite_template_path, l2.sqlite_template_path);
        assert_ne!(l1.daemon_state_path, lv.daemon_state_path);
        assert_ne!(l1.cas_db_path, lv.cas_db_path);
    }

    #[test]
    fn pycache_scan_dir_filter_matches_root_only_build_exclusions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path();

        let root_target = root.join("target");
        let root_build_pkg = root.join("build");
        let nested_target = root.join("src").join("demo").join("target");
        let nested_dist = root.join("tests").join("dist");
        fs::create_dir_all(&root_target).expect("root target");
        fs::create_dir_all(&root_build_pkg).expect("root build pkg");
        fs::write(root_build_pkg.join("__init__.py"), "").expect("init");
        fs::create_dir_all(&nested_target).expect("nested target");
        fs::create_dir_all(&nested_dist).expect("nested dist");

        assert!(is_pycache_scan_ignored_dir(&root_target, "target", 1));
        assert!(!is_pycache_scan_ignored_dir(&root_build_pkg, "build", 1));
        assert!(!is_pycache_scan_ignored_dir(&nested_target, "target", 3));
        assert!(!is_pycache_scan_ignored_dir(&nested_dist, "dist", 2));
        assert!(is_pycache_scan_ignored_dir(
            &root.join("env").join("site-packages"),
            "site-packages",
            2
        ));
        assert!(is_pycache_scan_ignored_dir(&root.join(".pyrn"), ".pyrn", 1));
    }

    #[test]
    fn pep552_racy_pyc_detection_handles_window_and_hash_modes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let write_pyc = |name: &str, bitfield: u32, src_mtime: u32| -> PathBuf {
            let p = tmp.path().join(name);
            let mut hdr = [0u8; 16];
            hdr[4..8].copy_from_slice(&bitfield.to_le_bytes());
            hdr[8..12].copy_from_slice(&src_mtime.to_le_bytes());
            fs::write(&p, hdr).expect("write pyc hdr");
            p
        };

        let base_ts: u64 = 1_700_000_000;
        let ts_pyc = write_pyc("ts.pyc", 0, base_ts as u32);
        assert!(is_pyc_racily_written(
            &ts_pyc,
            base_ts,
            PYCACHE_EXT_RACY_SECS
        ));
        assert!(is_pyc_racily_written(
            &ts_pyc,
            base_ts + 1,
            PYCACHE_EXT_RACY_SECS
        ));
        assert!(is_pyc_racily_written(
            &ts_pyc,
            base_ts + u64::from(PYCACHE_EXT_RACY_SECS),
            PYCACHE_EXT_RACY_SECS
        ));
        assert!(!is_pyc_racily_written(
            &ts_pyc,
            base_ts + u64::from(PYCACHE_EXT_RACY_SECS) + 1,
            PYCACHE_EXT_RACY_SECS
        ));
        assert!(is_pyc_racily_written(
            &ts_pyc,
            base_ts + u64::from(PYCACHE_EXT_RACY_SECS) + 1,
            PYCACHE_LOCAL_RACY_SECS
        ));
        assert!(!is_pyc_racily_written(
            &ts_pyc,
            base_ts + u64::from(PYCACHE_LOCAL_RACY_SECS) + 1,
            PYCACHE_LOCAL_RACY_SECS
        ));
        assert!(!is_pyc_racily_written(
            &ts_pyc,
            base_ts + 86_400,
            PYCACHE_LOCAL_RACY_SECS
        ));

        // Checked hash-based `.pyc` validates content directly (not racy).
        let checked_hash = write_pyc("checked.pyc", 0b11, 0);
        assert!(!is_pyc_racily_written(
            &checked_hash,
            base_ts,
            PYCACHE_LOCAL_RACY_SECS
        ));

        // Unchecked hash-based `.pyc` never validates source changes (treat as racy).
        let unchecked_hash = write_pyc("unchecked.pyc", 0b01, 0);
        assert!(is_pyc_racily_written(
            &unchecked_hash,
            base_ts,
            PYCACHE_EXT_RACY_SECS
        ));

        assert!(is_installed_env_mirror_rel(
            "opt/venv/lib/python3.12/site-packages/_pytest/main.cpython-312.pyc"
        ));
        assert!(is_installed_env_mirror_rel(
            "usr/lib/python3/dist-packages/pkg/mod.cpython-312.pyc"
        ));
        assert!(is_installed_env_mirror_rel(
            "ProgramFiles/Python312/Lib/json/__init__.cpython-312.pyc"
        ));
        assert!(!is_installed_env_mirror_rel(
            "tmp/ext_site_packages/ext_live_dep.cpython-312.pyc"
        ));
    }

    #[test]
    fn stale_sandbox_sweep_only_deletes_marked_deferred_sandboxes_never_live_ones() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let parent = tmp.path();

        // Live worker sandbox (such as an idle warm daemon worker) has no cleanup marker and must
        // keep TMPDIR empty while active.
        let live_sb =
            WorkerSandbox::create(parent, 0, "w0-hermetic", None).expect("create live sandbox");
        assert_eq!(
            fs::read_dir(&live_sb.tmp_dir)
                .expect("read live tmp_dir")
                .count(),
            0,
            "active worker TMPDIR must not contain deferred-cleanup markers"
        );

        // Even when the sweep threshold is tiny and the live sandbox is older than max_age,
        // unmarked sandboxes must never be removed.
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(
            sweep_stale_sandbox_dirs(parent, std::time::Duration::from_millis(1)),
            0
        );
        assert!(
            live_sb.tmp_dir.is_dir(),
            "sweep must never delete an unmarked live sandbox directory"
        );

        // A sandbox handed off via `take_deferred_cleanup_dir` writes the marker so abandoned
        // background removals can be reclaimed once aged past max_age without racing fresh ones.
        let mut deferred_sb =
            WorkerSandbox::create(parent, 1, "w1-hermetic", None).expect("create deferred sandbox");
        let deferred_dir = deferred_sb
            .take_deferred_cleanup_dir()
            .expect("take deferred dir");
        let marker = deferred_dir.join(SANDBOX_DEFERRED_CLEANUP_MARKER);
        assert!(marker.is_file(), "deferred cleanup must write marker file");

        // Fresh deferred sandbox is not swept immediately.
        assert_eq!(
            sweep_stale_sandbox_dirs(parent, std::time::Duration::from_secs(60)),
            0
        );
        assert!(deferred_dir.is_dir());

        // Once the marker is older than max_age, sweep deletes ONLY the marked deferred sandbox.
        let old_ts = SystemTime::now() - std::time::Duration::from_secs(120);
        fs::File::options()
            .write(true)
            .open(&marker)
            .expect("open marker")
            .set_modified(old_ts)
            .expect("backdate marker");
        assert_eq!(
            sweep_stale_sandbox_dirs(parent, std::time::Duration::from_secs(60)),
            1
        );
        assert!(
            !deferred_dir.exists(),
            "aged marked deferred sandbox should be removed"
        );
        assert!(
            live_sb.tmp_dir.is_dir(),
            "live unmarked sandbox must still exist after sweeping abandoned deferred sandbox"
        );
    }

    #[test]
    fn runtime_fp_preserves_distinct_venv_symlinks_while_normalizing_path_spellings() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let proj = tmp.path().join("proj");
        let base_bin = tmp.path().join("base_python");
        let venv_a_bin = tmp.path().join("venv_a").join("bin");
        let venv_b_bin = tmp.path().join("venv_b").join("bin");
        fs::create_dir_all(&proj).expect("proj");
        fs::create_dir_all(&venv_a_bin).expect("venv_a/bin");
        fs::create_dir_all(&venv_b_bin).expect("venv_b/bin");
        fs::write(&base_bin, b"base").expect("base binary");

        let py_a = venv_a_bin.join("python");
        let py_b = venv_b_bin.join("python");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&base_bin, &py_a).expect("symlink py_a");
            std::os::unix::fs::symlink(&base_bin, &py_b).expect("symlink py_b");
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&base_bin, &py_a).is_err() {
                fs::write(&py_a, b"shim-a").expect("write py_a");
            }
            if std::os::windows::fs::symlink_file(&base_bin, &py_b).is_err() {
                fs::write(&py_b, b"shim-b").expect("write py_b");
            }
        }

        let cache_base = tmp.path().join("cache");
        let py_a_str = py_a.to_string_lossy().into_owned();
        let py_b_str = py_b.to_string_lossy().into_owned();

        let layout_a = CacheLayout::prepare(
            Some(&cache_base),
            SlotRole::Agent,
            &proj,
            &py_a_str,
            "0000000000000000",
        )
        .expect("layout_a");
        let layout_b = CacheLayout::prepare(
            Some(&cache_base),
            SlotRole::Agent,
            &proj,
            &py_b_str,
            "0000000000000000",
        )
        .expect("layout_b");

        assert_ne!(
            layout_a.runtime_fp, layout_b.runtime_fp,
            "distinct venv symlinks pointing to the same base interpreter must keep distinct runtime_fp"
        );
        assert_ne!(
            layout_a.daemon_state_path, layout_b.daemon_state_path,
            "distinct venvs must keep distinct daemon.json paths"
        );
        assert_ne!(
            short_pycache_prefix(&py_a_str, &proj),
            short_pycache_prefix(&py_b_str, &proj),
            "distinct venvs must keep distinct PYTHONPYCACHEPREFIX paths"
        );

        // Equivalent path spellings (forward slashes, `.` segment, parent `..` segment) must still
        // hash to the exact same `runtime_fp` and `daemon.json` path.
        let dot_spelling = venv_a_bin.join(".").join("python");
        let dot_str = dot_spelling.to_string_lossy().replace('\\', "/");
        let layout_a_alt = CacheLayout::prepare(
            Some(&cache_base),
            SlotRole::Agent,
            &proj,
            &dot_str,
            "0000000000000000",
        )
        .expect("layout_a_alt");
        assert_eq!(layout_a.runtime_fp, layout_a_alt.runtime_fp);
        assert_eq!(layout_a.daemon_state_path, layout_a_alt.daemon_state_path);
        assert_eq!(
            short_pycache_prefix(&py_a_str, &proj),
            short_pycache_prefix(&dot_str, &proj)
        );
    }

    #[test]
    fn selective_pycache_bootstrap_allows_in_repo_venv_and_rejects_root_interpreter() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let proj = tmp.path().join("proj");
        let venv_bin = if cfg!(windows) {
            proj.join(".venv").join("Scripts")
        } else {
            proj.join(".venv").join("bin")
        };
        fs::create_dir_all(&venv_bin).expect("create venv bin");
        fs::write(proj.join(".venv").join("pyvenv.cfg"), b"home = /usr/bin\n")
            .expect("write pyvenv.cfg");
        let venv_py = if cfg!(windows) {
            venv_bin.join("python.exe")
        } else {
            venv_bin.join("python")
        };
        fs::write(&venv_py, b"stub").expect("write venv py");
        let root_py = if cfg!(windows) {
            proj.join("python.exe")
        } else {
            proj.join("python")
        };
        fs::write(&root_py, b"stub").expect("write root py");
        let tools_dir = proj.join("tools");
        fs::create_dir_all(&tools_dir).expect("create tools dir");
        let batch_wrapper = tools_dir.join("fake_python.cmd");
        fs::write(&batch_wrapper, b"@echo off\r\n").expect("write cmd wrapper");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&venv_py, &root_py, &batch_wrapper] {
                let mut perms = fs::metadata(p).unwrap().permissions();
                perms.set_mode(0o755);
                fs::set_permissions(p, perms).unwrap();
            }
        }

        assert!(
            should_use_selective_pycache_bootstrap(&venv_py.to_string_lossy(), &proj),
            "in-repo .venv interpreter must enable read-only selective pycache bootstrap"
        );
        assert!(
            !should_use_selective_pycache_bootstrap(&root_py.to_string_lossy(), &proj),
            "degenerate interpreter directly at project_root must stay disabled"
        );
        assert!(
            !should_use_selective_pycache_bootstrap(&batch_wrapper.to_string_lossy(), &proj),
            "in-repo batch/wrapper script without pyvenv.cfg must stay disabled"
        );
    }

    #[cfg(unix)]
    #[test]
    fn ensure_private_user_dir_enforces_0700_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let tmp = tempfile::tempdir().expect("tempdir");
        let priv_dir = tmp.path().join("priv_cache");
        ensure_private_user_dir(&priv_dir).expect("create private dir");
        let mode = fs::symlink_metadata(&priv_dir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700, "private pycache dir must be 0700");

        // Widened permissions (0755) are tightened back to 0700.
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_user_dir(&priv_dir).expect("tighten perms");
        let tightened = fs::symlink_metadata(&priv_dir)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tightened, 0o700);

        // Symlinked cache directory must be rejected.
        let target_dir = tmp.path().join("target");
        fs::create_dir_all(&target_dir).unwrap();
        let sym_dir = tmp.path().join("sym_cache");
        symlink(&target_dir, &sym_dir).unwrap();
        assert!(
            ensure_private_user_dir(&sym_dir).is_err(),
            "symlinked pycache dir must be rejected"
        );
    }

    #[test]
    fn selective_pycache_helpers_preserve_py315_and_legacy_cache_from_source_signatures() {
        let python = std::env::var("PYRN_TEST_PYTHON")
            .ok()
            .filter(|p| !p.is_empty())
            .into_iter()
            .chain(["python".to_owned(), "python3".to_owned()])
            .find(|cand| {
                std::process::Command::new(cand)
                    .args(["-c", "import sys; assert sys.version_info >= (3, 12)"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
        let Some(python) = python else {
            return;
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let boot_file = tmp.path().join("boot.py");
        let cov_file = tmp.path().join("cov_batch.py");
        let harness = tmp.path().join("harness.py");
        fs::write(&boot_file, SELECTIVE_PYCACHE_BOOTSTRAP_PY).expect("write boot snippet");
        fs::write(&cov_file, COVERAGE_BATCH_PY).expect("write coverage snippet");

        let harness_src = r#"
import importlib._bootstrap_external as ibe
import inspect
import os
import pathlib
import sys

root = pathlib.Path(sys.argv[1])
boot_src = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
cov_src = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")

cov_head, cov_sep, _ = cov_src.partition("raise SystemExit(_main())")
assert cov_sep, "COVERAGE_BATCH_PY must end with raise SystemExit(_main())"

repo = root / "repo"
venv = repo / ".venv"
ext = root / "ext_prefix"
outside = root / "outside"
prefix = root / "pycache_prefix"
target = root / "worker_stub.py"

for d in (
    repo,
    venv / "lib" / "site-packages" / "__pycache__",
    ext / "lib" / "__pycache__",
    outside,
    prefix,
):
    d.mkdir(parents=True, exist_ok=True)

repo_mod = repo / "mod.py"
fresh_mod = venv / "lib" / "site-packages" / "fresh.py"
stale_mod = venv / "lib" / "site-packages" / "stale.py"
cached_mod = ext / "lib" / "cached.py"
uncached_mod = ext / "lib" / "uncached.py"
outside_mod = outside / "other.py"

for p in (repo_mod, fresh_mod, stale_mod, cached_mod, uncached_mod, outside_mod):
    p.write_text("VALUE = 1\n", encoding="utf-8")

target.write_text("RAN_STUB = True\n", encoding="utf-8")

def _make_pyc_path(src_path, opt_label):
    sp = pathlib.Path(src_path)
    suffix = f".opt-{opt_label}" if opt_label else ""
    name = f"{sp.stem}.testtag{suffix}.pyc"
    if sys.pycache_prefix is None:
        return str(sp.parent / "__pycache__" / name)
    return str(pathlib.Path(sys.pycache_prefix) / sp.parent.name / name)

fresh_st = os.stat(fresh_mod)
fresh_pyc = fresh_mod.parent / "__pycache__" / "fresh.testtag.pyc"
fresh_pyc.write_bytes(
    ibe.MAGIC_NUMBER
    + (0).to_bytes(4, "little")
    + (int(fresh_st.st_mtime) & 0xFFFFFFFF).to_bytes(4, "little")
    + (fresh_st.st_size & 0xFFFFFFFF).to_bytes(4, "little")
)
os.utime(fresh_pyc, (fresh_st.st_mtime + 10, fresh_st.st_mtime + 10))

cached_pyc = cached_mod.parent / "__pycache__" / "cached.testtag.pyc"
cached_pyc.write_bytes(b"pyc")

def _assert_type_error(fn, *a, **kw):
    try:
        fn(*a, **kw)
    except TypeError:
        return
    raise AssertionError(f"expected TypeError for args={a!r} kwargs={kw!r}")

def _install_boot():
    ns = {"__name__": "__main__"}
    sys.argv = ["<boot>", str(prefix), str(repo), str(target)]
    exec(boot_src, ns)
    assert ns.get("RAN_STUB") is True

def _install_cov():
    ns = {"__name__": "cov_batch_test"}
    exec(cov_head, ns)
    ns["_install_selective_pycache"](str(prefix), str(repo))

orig_cfs = ibe.cache_from_source
orig_prefix = sys.prefix
orig_base_prefix = sys.base_prefix
orig_pycache = sys.pycache_prefix
orig_argv = list(sys.argv)
orig_sys_path = list(sys.path)
orig_env = os.environ.get("PYTHONPYCACHEPREFIX")

try:
    for helper_name, installer in (("bootstrap", _install_boot), ("coverage_batch", _install_cov)):
        for mode in ("py315", "legacy"):
            calls = []
            if mode == "py315":
                def _stub_orig(path, *, optimization=None):
                    calls.append((path, sys.pycache_prefix, optimization))
                    opt = "" if optimization in (None, "", 0) else str(optimization)
                    return _make_pyc_path(path, opt)
            else:
                def _stub_orig(path, debug_override=None, *, optimization=None):
                    if debug_override is not None and optimization is not None:
                        raise TypeError("Cannot set both debug_override and optimization")
                    calls.append((path, sys.pycache_prefix, debug_override, optimization))
                    if debug_override is not None:
                        opt = "" if debug_override else "1"
                    elif optimization in (None, "", 0):
                        opt = ""
                    else:
                        opt = str(optimization)
                    return _make_pyc_path(path, opt)

            ibe.cache_from_source = _stub_orig
            sys.prefix = str(venv)
            sys.base_prefix = str(ext)
            sys.pycache_prefix = None
            sys.path[:] = list(orig_sys_path)
            installer()
            cfs = ibe.cache_from_source
            assert cfs is not _stub_orig, f"{helper_name}/{mode}: redirector not installed"
            assert inspect.signature(cfs) == inspect.signature(_stub_orig), (
                f"{helper_name}/{mode}: signature mismatch: {inspect.signature(cfs)} != {inspect.signature(_stub_orig)}"
            )

            prefix_norm = os.path.normcase(os.path.abspath(str(prefix)))
            is_prefixed = lambda p: os.path.normcase(os.path.abspath(p)).startswith(prefix_norm)

            assert is_prefixed(cfs(str(repo_mod))), f"{helper_name}/{mode}: repo_mod not prefixed"
            opt_out = cfs(str(repo_mod), optimization=1)
            assert is_prefixed(opt_out) and ".opt-1.pyc" in opt_out
            assert is_prefixed(cfs(path=str(repo_mod))), f"{helper_name}/{mode}: keyword path failed"
            assert cfs(str(fresh_mod)) == str(fresh_pyc), f"{helper_name}/{mode}: fresh venv pyc not reused"
            assert is_prefixed(cfs(str(stale_mod))), f"{helper_name}/{mode}: stale venv pyc not prefixed"
            assert cfs(str(cached_mod)) == str(cached_pyc), f"{helper_name}/{mode}: ext cached pyc not reused"
            assert is_prefixed(cfs(str(uncached_mod))), f"{helper_name}/{mode}: ext uncached pyc not prefixed"
            assert is_prefixed(cfs(str(outside_mod))), f"{helper_name}/{mode}: outside mod not prefixed"

            if mode == "py315":
                _assert_type_error(cfs, str(repo_mod), True)
                _assert_type_error(cfs, str(repo_mod), None)
                _assert_type_error(cfs, str(repo_mod), debug_override=None)
                _assert_type_error(cfs, str(fresh_mod), True)
            else:
                calls.clear()
                assert is_prefixed(cfs(str(repo_mod), True))
                assert calls[-1][2] is True and calls[-1][3] is None
                false_out = cfs(str(repo_mod), False)
                assert is_prefixed(false_out) and ".opt-1.pyc" in false_out
                assert calls[-1][2] is False
                assert is_prefixed(cfs(str(repo_mod), None))
                assert calls[-1][2] is None
                assert is_prefixed(cfs(str(repo_mod), debug_override=True))
                assert calls[-1][2] is True
                opt2_out = cfs(str(repo_mod), optimization=2)
                assert is_prefixed(opt2_out) and ".opt-2.pyc" in opt2_out
                assert cfs(str(fresh_mod), True) == str(fresh_pyc)
                assert calls[-1][1] is None and calls[-1][2] is True
                calls.clear()
                assert is_prefixed(cfs(str(stale_mod), False))
                assert len(calls) == 2 and all(c[2] is False for c in calls)
                assert cfs(str(cached_mod), True) == str(cached_pyc)
                _assert_type_error(cfs, str(repo_mod), True, optimization=1)
finally:
    ibe.cache_from_source = orig_cfs
    sys.prefix = orig_prefix
    sys.base_prefix = orig_base_prefix
    sys.pycache_prefix = orig_pycache
    sys.argv = orig_argv
    sys.path[:] = orig_sys_path
    if orig_env is None:
        os.environ.pop("PYTHONPYCACHEPREFIX", None)
    else:
        os.environ["PYTHONPYCACHEPREFIX"] = orig_env
"#;
        fs::write(&harness, harness_src).expect("write harness");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).expect("create work dir");

        let out = std::process::Command::new(&python)
            .arg(&harness)
            .arg(&work_dir)
            .arg(&boot_file)
            .arg(&cov_file)
            .output()
            .expect("run selective pycache signature harness");
        assert!(
            out.status.success(),
            "harness failed ({}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn selective_pycache_caches_worker_bytecode_and_memoizes_readonly_cfs() {
        let python = std::env::var("PYRN_TEST_PYTHON")
            .ok()
            .filter(|s| !s.is_empty())
            .into_iter()
            .chain(["python".to_owned(), "python3".to_owned()])
            .find(|cand| {
                std::process::Command::new(cand)
                    .args(["-c", "import sys; assert sys.version_info >= (3, 12)"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status()
                    .is_ok_and(|s| s.success())
            });
        let Some(python) = python else {
            return;
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let boot_file = tmp.path().join("boot.py");
        let harness = tmp.path().join("harness.py");
        fs::write(&boot_file, SELECTIVE_PYCACHE_BOOTSTRAP_PY).expect("write boot snippet");

        let harness_src = r#"
import builtins
import importlib
import importlib._bootstrap_external as ibe
import os
import pathlib
import py_compile
import stat
import sys

root = pathlib.Path(sys.argv[1])
boot_src = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")

repo = root / "repo"
venv = repo / ".venv"
venv_src = venv / "src" / "editable_pkg"
ext = root / "ext_prefix"
outside = root / "outside"
prefix = root / "pycache_prefix"
script_dir = root / "worker_dir"

for d in (
    repo,
    venv / "lib" / "site-packages" / "__pycache__",
    venv_src / "__pycache__",
    ext / "lib" / "__pycache__",
    outside,
    prefix,
    script_dir,
):
    d.mkdir(parents=True, exist_ok=True)
if hasattr(os, "chmod"):
    for d in (prefix, script_dir):
        os.chmod(d, 0o700)

script = script_dir / "pyrn_worker_0123456789abcdef.py"
script.write_text("RESULT = 'v111'\nCO_FILE = __file__\n", encoding="utf-8")

orig_compile = builtins.compile
compile_calls = []

def counting_compile(source, filename, mode, *a, **kw):
    if os.path.abspath(str(filename)) == os.path.abspath(str(script)):
        compile_calls.append(filename)
    return orig_compile(source, filename, mode, *a, **kw)

orig_cfs = ibe.cache_from_source
orig_prefix = sys.prefix
orig_base_prefix = sys.base_prefix
orig_pycache = sys.pycache_prefix
orig_argv = list(sys.argv)
orig_sys_path = list(sys.path)
orig_env = os.environ.get("PYTHONPYCACHEPREFIX")
orig_dwb = sys.dont_write_bytecode

def run_boot(target_script):
    ns = {"__name__": "__main__"}
    sys.argv = ["<boot>", str(prefix), str(repo), str(target_script)]
    exec(boot_src, ns)
    return ns

try:
    builtins.compile = counting_compile
    sys.dont_write_bytecode = False

    # 1. Cold boot compiles and atomically writes .pyc with 0600 on POSIX.
    ns1 = run_boot(script)
    assert ns1["RESULT"] == "v111"
    assert ns1["CO_FILE"] == str(script)
    assert len(compile_calls) == 1
    pycs = sorted(script_dir.glob("pyrn_worker_0123456789abcdef.*.pyc"))
    assert len(pycs) == 1, f"expected 1 worker pyc, got {pycs}"
    assert not list(script_dir.glob("*.tmp.*")), "leaked temp pyc file"
    pyc_path = pycs[0]
    if hasattr(os, "getuid"):
        assert (stat.S_IMODE(os.lstat(pyc_path).st_mode) & 0o077) == 0

    # 2. Warm boot loads cached .pyc without calling compile().
    ibe.cache_from_source = orig_cfs
    ns2 = run_boot(script)
    assert ns2["RESULT"] == "v111"
    assert ns2["CO_FILE"] == str(script)
    assert len(compile_calls) == 1, f"expected cache hit without compile, got {compile_calls}"

    # 3. Same-size edit with pinned exact mtime_ns invalidates via source_hash.
    st_before = os.stat(script)
    script.write_text("RESULT = 'v222'\nCO_FILE = __file__\n", encoding="utf-8")
    os.utime(script, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
    assert os.stat(script).st_size == st_before.st_size
    assert os.stat(script).st_mtime_ns == st_before.st_mtime_ns
    ibe.cache_from_source = orig_cfs
    ns3 = run_boot(script)
    assert ns3["RESULT"] == "v222"
    assert len(compile_calls) == 2

    # 4. Corrupt payload bytes are rejected before marshal.loads and fall back safely.
    raw = bytearray(pyc_path.read_bytes())
    raw[-1] ^= 0xFF
    pyc_path.write_bytes(bytes(raw))
    ibe.cache_from_source = orig_cfs
    ns4 = run_boot(script)
    assert ns4["RESULT"] == "v222"
    assert len(compile_calls) == 3

    # 5. Wrong magic header falls back safely and heals the cache.
    raw2 = bytearray(pyc_path.read_bytes())
    raw2[0] ^= 0xAA
    pyc_path.write_bytes(bytes(raw2))
    ibe.cache_from_source = orig_cfs
    ns5 = run_boot(script)
    assert ns5["RESULT"] == "v222"
    assert len(compile_calls) == 4
    ibe.cache_from_source = orig_cfs
    ns5b = run_boot(script)
    assert ns5b["RESULT"] == "v222"
    assert len(compile_calls) == 4, "healed pyc should hit on retry"

    # 6. POSIX: world-readable 0644 pyc or symlink is rejected and recompiled safely.
    if hasattr(os, "getuid"):
        os.chmod(pyc_path, 0o644)
        ibe.cache_from_source = orig_cfs
        ns6 = run_boot(script)
        assert ns6["RESULT"] == "v222"
        assert len(compile_calls) == 5
        assert (stat.S_IMODE(os.lstat(pyc_path).st_mode) & 0o077) == 0

        decoy = root / "decoy.pyc"
        decoy.write_bytes(pyc_path.read_bytes())
        pyc_path.unlink()
        os.symlink(decoy, pyc_path)
        ibe.cache_from_source = orig_cfs
        ns6b = run_boot(script)
        assert ns6b["RESULT"] == "v222"
        assert len(compile_calls) == 6
        assert not pyc_path.is_symlink()

    # 7. Script inside repo writes .pyc strictly under prefix/.pyrn-worker-pyc (0 .pyc in repo).
    in_repo_script = repo / "in_repo_worker.py"
    in_repo_script.write_text("IN_REPO = 42\n", encoding="utf-8")
    ibe.cache_from_source = orig_cfs
    ns7 = run_boot(in_repo_script)
    assert ns7["IN_REPO"] == 42
    assert not list(repo.rglob("*.pyc")), "must never write .pyc inside repo"
    assert list((prefix / ".pyrn-worker-pyc").glob("in_repo_worker.*.pyc"))

    # 8. dont_write_bytecode skips writing a new .pyc.
    no_bc_dir = root / "no_bc_dir"
    no_bc_dir.mkdir()
    if hasattr(os, "chmod"):
        os.chmod(no_bc_dir, 0o700)
    no_bc_script = no_bc_dir / "pyrn_worker_nobc.py"
    no_bc_script.write_text("NOBC = True\n", encoding="utf-8")
    sys.dont_write_bytecode = True
    ibe.cache_from_source = orig_cfs
    ns8 = run_boot(no_bc_script)
    assert ns8["NOBC"] is True
    assert not list(no_bc_dir.glob("*.pyc"))
    sys.dont_write_bytecode = False

    # 8b. BaseException (e.g. KeyboardInterrupt) during atomic write cleans temp file and propagates.
    ki_dir = root / "ki_dir"
    ki_dir.mkdir()
    if hasattr(os, "chmod"):
        os.chmod(ki_dir, 0o700)
    ki_script = ki_dir / "pyrn_worker_ki.py"
    ki_script.write_text("KI = 1\n", encoding="utf-8")
    orig_replace = os.replace
    def raise_ki(src, dst):
        raise KeyboardInterrupt("simulated interrupt")
    os.replace = raise_ki
    try:
        ibe.cache_from_source = orig_cfs
        try:
            run_boot(ki_script)
            raise AssertionError("expected KeyboardInterrupt to propagate")
        except KeyboardInterrupt:
            pass
    finally:
        os.replace = orig_replace
    assert not list(ki_dir.glob("*.tmp.*")), "leaked temp pyc after KeyboardInterrupt"
    assert not list(ki_dir.glob("*.pyc")), "partial pyc should not exist after KeyboardInterrupt"

    # 9. P3: _cfs dict memoization caches read-only external venv/stdlib only (never in-repo .venv).
    repo_mod = repo / "mod.py"
    fresh_mod = venv / "lib" / "site-packages" / "fresh.py"
    editable_mod = venv_src / "edit.py"
    cached_mod = ext / "lib" / "cached.py"
    outside_mod = outside / "other.py"
    for p in (repo_mod, fresh_mod, editable_mod, cached_mod, outside_mod):
        p.write_text("X = 1\n", encoding="utf-8")

    fresh_st = os.stat(fresh_mod)
    fresh_pyc = fresh_mod.parent / "__pycache__" / "fresh.t.pyc"
    fresh_pyc.write_bytes(
        ibe.MAGIC_NUMBER
        + (0).to_bytes(4, "little")
        + (int(fresh_st.st_mtime) & 0xFFFFFFFF).to_bytes(4, "little")
        + (fresh_st.st_size & 0xFFFFFFFF).to_bytes(4, "little")
    )
    os.utime(fresh_pyc, (fresh_st.st_mtime + 10, fresh_st.st_mtime + 10))
    cached_pyc = cached_mod.parent / "__pycache__" / "cached.t.pyc"
    cached_pyc.write_bytes(b"pyc")

    orig_calls = []
    def stub_orig(path, *, optimization=None):
        orig_calls.append((path, sys.pycache_prefix, type(optimization).__name__, optimization))
        sp = pathlib.Path(path)
        suf = "" if optimization in (None, "", 0) else f".opt-{optimization}"
        if isinstance(optimization, bool):
            suf = f".opt-bool-{int(optimization)}"
        name = f"{sp.stem}.t{suf}.pyc"
        if sys.pycache_prefix is None:
            return str(sp.parent / "__pycache__" / name)
        return str(pathlib.Path(sys.pycache_prefix) / sp.parent.name / name)

    ibe.cache_from_source = stub_orig
    sys.prefix = str(venv)
    sys.base_prefix = str(ext)
    run_boot(script)
    cfs = ibe.cache_from_source

    orig_calls.clear()
    assert cfs(str(cached_mod)) == str(cached_pyc)
    assert cfs(str(cached_mod)) == str(cached_pyc)
    assert cfs(str(cached_mod)) == str(cached_pyc)
    assert len(orig_calls) == 1, f"expected cached_mod memoized, got {orig_calls}"

    # In-repo .venv paths are NOT memoized so source edits immediately redirect to pycache_prefix.
    orig_calls.clear()
    assert cfs(str(fresh_mod)) == str(fresh_pyc)
    assert cfs(str(fresh_mod)) == str(fresh_pyc)
    assert len(orig_calls) == 2, f"expected in-repo fresh_mod revalidated each call, got {orig_calls}"
    orig_calls.clear()
    assert cfs(str(fresh_mod), optimization=0) == str(fresh_pyc)
    assert cfs(str(fresh_mod), optimization=0) == str(fresh_pyc)
    assert len(orig_calls) == 2, f"expected in-repo fresh_mod kw call revalidated, got {orig_calls}"
    fresh_mod.write_text("X = 2222\n", encoding="utf-8")
    stale_after_edit = cfs(str(fresh_mod))
    assert stale_after_edit != str(fresh_pyc), "edited in-repo venv module must not reuse classic pyc"
    assert os.path.normcase(stale_after_edit).startswith(os.path.normcase(str(prefix)))

    # optimization int vs bool keys stay distinct (False != 0).
    orig_calls.clear()
    r_zero = cfs(str(cached_mod), optimization=0)
    r_false = cfs(str(cached_mod), optimization=False)
    assert r_zero != r_false, f"bool vs int optimization collided: {r_zero!r} == {r_false!r}"
    assert cfs(str(cached_mod), optimization=0) == r_zero
    assert cfs(str(cached_mod), optimization=False) == r_false
    assert len(orig_calls) == 3  # 1 classic for 0 (exists), 1 classic + 1 prefixed for False (missing)

    # Mutating sys.pycache_prefix bypasses cache.
    orig_calls.clear()
    sys.pycache_prefix = None
    _ = cfs(str(cached_mod))
    assert len(orig_calls) == 1
    sys.pycache_prefix = str(prefix)

    # Mutable repo, editable <venv>/src, and outside paths are NEVER cached.
    for uncached_target in (repo_mod, editable_mod, outside_mod):
        orig_calls.clear()
        cfs(str(uncached_target))
        cfs(str(uncached_target))
        assert len(orig_calls) == 2, f"{uncached_target} should not be cached: {orig_calls}"

    # 10. Real importlib.reload() on mutated in-repo .venv modules preserves classic .pyc read-only.
    venv_sp = venv / "lib" / "site-packages"
    ts_mod_path = venv_sp / "pyrn_unit_reload_ts.py"
    hash_mod_path = venv_sp / "pyrn_unit_reload_hash.py"
    del_mod_path = venv_sp / "pyrn_unit_reload_del.py"
    ts_mod_path.write_text("VAL = 'ts_v1'\n", encoding="utf-8")
    hash_mod_path.write_text("VAL = 'h1'\n", encoding="utf-8")
    del_mod_path.write_text("VAL = 'd1'\n", encoding="utf-8")

    ibe.cache_from_source = orig_cfs
    sys.pycache_prefix = None
    ts_pyc = pathlib.Path(
        py_compile.compile(
            str(ts_mod_path),
            cfile=orig_cfs(str(ts_mod_path)),
            doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP,
        )
    )
    ts_src_st = os.stat(ts_mod_path)
    os.utime(ts_pyc, (ts_src_st.st_mtime + 10, ts_src_st.st_mtime + 10))
    hash_pyc = pathlib.Path(
        py_compile.compile(
            str(hash_mod_path),
            cfile=orig_cfs(str(hash_mod_path)),
            doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH,
        )
    )
    del_pyc = pathlib.Path(
        py_compile.compile(
            str(del_mod_path),
            cfile=orig_cfs(str(del_mod_path)),
            doraise=True,
            invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP,
        )
    )
    del_src_st = os.stat(del_mod_path)
    os.utime(del_pyc, (del_src_st.st_mtime + 10, del_src_st.st_mtime + 10))

    ts_pyc_before = ts_pyc.read_bytes()
    ts_pyc_mtime_before = os.stat(ts_pyc).st_mtime_ns
    hash_pyc_before = hash_pyc.read_bytes()
    hash_pyc_mtime_before = os.stat(hash_pyc).st_mtime_ns

    sys.prefix = str(venv)
    sys.base_prefix = str(ext)
    run_boot(script)
    sys.path.insert(0, str(venv_sp))
    for _mname in ("pyrn_unit_reload_ts", "pyrn_unit_reload_hash", "pyrn_unit_reload_del"):
        sys.modules.pop(_mname, None)
    try:
        m_ts = importlib.import_module("pyrn_unit_reload_ts")
        assert m_ts.VAL == "ts_v1"
        assert ibe.cache_from_source(str(ts_mod_path)) == str(ts_pyc)
        ts_mod_path.write_text("VAL = 'ts_v2_reloaded'\n", encoding="utf-8")
        os.utime(ts_mod_path, (ts_src_st.st_mtime + 20, ts_src_st.st_mtime + 20))
        importlib.invalidate_caches()
        m_ts = importlib.reload(m_ts)
        assert m_ts.VAL == "ts_v2_reloaded"
        assert ts_pyc.read_bytes() == ts_pyc_before, "classic timestamp .pyc was overwritten"
        assert os.stat(ts_pyc).st_mtime_ns == ts_pyc_mtime_before
        ts_redir = pathlib.Path(ibe.cache_from_source(str(ts_mod_path)))
        assert os.path.normcase(str(ts_redir)).startswith(os.path.normcase(str(prefix)))
        assert ts_redir.is_file(), f"expected redirected timestamp pyc at {ts_redir}"
        assert int.from_bytes(ts_redir.read_bytes()[4:8], "little") == 3

        # Checked hash-based .pyc with same-size edit and pinned exact mtime_ns.
        m_hash = importlib.import_module("pyrn_unit_reload_hash")
        assert m_hash.VAL == "h1"
        assert ibe.cache_from_source(str(hash_mod_path)) == str(hash_pyc)
        h_st = os.stat(hash_mod_path)
        hash_mod_path.write_text("VAL = 'h2'\n", encoding="utf-8")
        os.utime(hash_mod_path, ns=(h_st.st_atime_ns, h_st.st_mtime_ns))
        assert os.stat(hash_mod_path).st_size == h_st.st_size
        assert os.stat(hash_mod_path).st_mtime_ns == h_st.st_mtime_ns
        importlib.invalidate_caches()
        m_hash = importlib.reload(m_hash)
        assert m_hash.VAL == "h2"
        assert hash_pyc.read_bytes() == hash_pyc_before, "classic hash .pyc was overwritten"
        assert os.stat(hash_pyc).st_mtime_ns == hash_pyc_mtime_before
        hash_redir = pathlib.Path(ibe.cache_from_source(str(hash_mod_path)))
        assert os.path.normcase(str(hash_redir)).startswith(os.path.normcase(str(prefix)))
        assert hash_redir.is_file(), f"expected redirected hash pyc at {hash_redir}"

        # Deleting classic .pyc before reload must not recreate it inside .venv.
        m_del = importlib.import_module("pyrn_unit_reload_del")
        assert m_del.VAL == "d1"
        del_pyc.unlink()
        importlib.invalidate_caches()
        m_del = importlib.reload(m_del)
        assert m_del.VAL == "d1"
        assert not del_pyc.exists(), "deleted classic .pyc was recreated inside .venv"
        del_redir = pathlib.Path(ibe.cache_from_source(str(del_mod_path)))
        assert os.path.normcase(str(del_redir)).startswith(os.path.normcase(str(prefix)))
        assert del_redir.is_file(), f"expected redirected pyc after delete at {del_redir}"
    finally:
        for _mname in ("pyrn_unit_reload_ts", "pyrn_unit_reload_hash", "pyrn_unit_reload_del"):
            sys.modules.pop(_mname, None)
finally:
    builtins.compile = orig_compile
    ibe.cache_from_source = orig_cfs
    sys.prefix = orig_prefix
    sys.base_prefix = orig_base_prefix
    sys.pycache_prefix = orig_pycache
    sys.argv = orig_argv
    sys.path[:] = orig_sys_path
    sys.dont_write_bytecode = orig_dwb
    if orig_env is None:
        os.environ.pop("PYTHONPYCACHEPREFIX", None)
    else:
        os.environ["PYTHONPYCACHEPREFIX"] = orig_env
"#;
        fs::write(&harness, harness_src).expect("write harness");
        let work_dir = tmp.path().join("work");
        fs::create_dir_all(&work_dir).expect("create work dir");

        let out = std::process::Command::new(&python)
            .arg(&harness)
            .arg(&work_dir)
            .arg(&boot_file)
            .output()
            .expect("run worker bytecode cache & cfs memoization harness");
        assert!(
            out.status.success(),
            "harness failed ({}):\nstdout:\n{}\nstderr:\n{}",
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
