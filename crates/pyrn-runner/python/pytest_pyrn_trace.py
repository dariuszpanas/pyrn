"""Standalone Python 3.12+ PEP 669 `sys.monitoring` + PEP 578 `sys.addaudithook` +
transparent `os.environ` read-proxy TIA tracer plugin for pytest (`pytest_pyrn_trace`).

Matches `pyrn_core::dynamic::DynamicTraceFile` / `DynamicTestTrace` schema identically.
Zero monkeypatching of `builtins.open`, `io.open`, `subprocess.Popen`, or `socket`.
Read-only safe on target repositories: pass `--pyrn-trace-out <external_path.json>`.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import BuiltinFunctionType, FunctionType, GetSetDescriptorType, MethodType
from typing import Any

import pytest

from pyrn_worker_calls import _DependencyCalls

# Keep the real builtin and its stack depth even while a test patches sys.
_getframe = getattr(sys, "_getframe", None)

_DEFAULT_TAINTED_MARKERS: frozenset[str] = frozenset()
_DEFAULT_TAINTED_FIXTURES: frozenset[str] = frozenset({"live_server"})
_CTYPES_INIT_EXEMPT_EVENTS = frozenset({"ctypes.dlopen", "ctypes.dlsym"})
_SOCKETPAIR_EXEMPT_EVENTS = frozenset({"socket.connect", "socket.bind"})
_DIRECT_TAINT_AUDIT_EVENTS = frozenset(
    {
        # Even an existing path can be inline code or an opaque command argument.
        # Record the process event only. Actual file reads have separate audit events.
        "subprocess.Popen",
        "os.system",
        "os.exec",
        "os.spawn",
        "os.posix_spawn",
        "os.fork",
        "os.forkpty",
        "os.kill",
        "os.killpg",
        "os.startfile",
        "os.startfile/2",
        "pty.spawn",
        "_winapi.CreateProcess",
        "_posixsubprocess.fork_exec",
        "webbrowser.open",
        "socket.sendto",
        "socket.sendmsg",
        "socket.getaddrinfo",
        "socket.getnameinfo",
        "socket.gethostbyname",
        "socket.gethostbyaddr",
        "socket.getservbyname",
        "socket.getservbyport",
        "socket.sethostname",
        "urllib.Request",
        "http.client.connect",
        "http.client.send",
        "ftplib.connect",
        "ftplib.sendcmd",
        "smtplib.connect",
        "smtplib.send",
        "imaplib.open",
        "imaplib.send",
        "poplib.connect",
        "poplib.putline",
        "nntplib.connect",
        "nntplib.putline",
        "telnetlib.Telnet.open",
        "telnetlib.Telnet.write",
        "syslog.openlog",
        "syslog.syslog",
        "syslog.setlogmask",
        "fcntl.ioctl",
        "ctypes.dlsym/handle",
        "ctypes.call_function",
        "winreg.OpenKey",
        "winreg.CreateKey",
        "winreg.DeleteKey",
        "winreg.DeleteValue",
        "winreg.SetValue",
        "winreg.LoadKey",
        "winreg.SaveKey",
    }
)
_AUDIT_EVENTS = (
    frozenset(
        {
            "open",
            "os.listdir",
            "os.scandir",
            "sqlite3.connect",
            "glob.glob/2",
            "pathlib.Path.glob",
            "pathlib.Path.rglob",
        }
    )
    | _SOCKETPAIR_EXEMPT_EVENTS
    | _CTYPES_INIT_EXEMPT_EVENTS
    | _DIRECT_TAINT_AUDIT_EVENTS
)
_IGNORED_TRACE_ENV_KEYS = frozenset(
    {
        "TMP",
        "TEMP",
        "TMPDIR",
        "PYTEST_CURRENT_TEST",
        "PYTHONPYCACHEPREFIX",
        "PYRN_WORKER_ID",
        "PYRN_PORT_START",
        "PYRN_PORT_END",
        "DJANGO_LIVE_TEST_SERVER_ADDRESS",
        "COVERAGE_FILE",
        "COVERAGE_CORE",
        "COV_CORE_SOURCE",
        "COV_CORE_CONFIG",
        "COV_CORE_DATAFILE",
    }
)
_BENIGN_EXTERNAL_EXTENSIONS = (
    ".pyc",
    ".pyo",
    ".pyd",
    ".so",
    ".dll",
    ".dylib",
    ".pth",
)


def _normalize_repo_rel(
    path_like: object,
    root_str: str,
    root_lower: str,
    *,
    allow_root: bool = False,
) -> str | None:
    if not isinstance(path_like, (str, os.PathLike)):
        return None
    try:
        raw = os.fspath(path_like)
    except TypeError:
        return None
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", errors="ignore")
        except Exception:
            return None
    if not raw or raw.startswith("<"):
        return None
    abs_path = os.path.abspath(raw)
    root_bare = root_str.rstrip("\\/")
    if sys.platform == "win32":
        abs_lower = abs_path.lower()
        if abs_lower == root_lower.rstrip("\\/"):
            return "." if allow_root else None
        if not abs_lower.startswith(root_lower):
            return None
    else:
        if abs_path == root_bare:
            return "." if allow_root else None
        if not abs_path.startswith(root_str):
            return None
    rel = abs_path[len(root_str) :].lstrip("\\/").replace("\\", "/")
    if not rel:
        return "." if allow_root else None
    if rel.startswith(".venv/") or "/.venv/" in rel or rel.startswith(".git/"):
        return None
    return rel


def _normalize_trace_repo_rel(
    path_like: object,
    root_str: str,
    root_lower: str,
    real_root_str: str,
    real_root_lower: str,
    raw_root_str: str = "",
    raw_root_lower: str = "",
    *,
    allow_root: bool = False,
) -> tuple[str | None, bool]:
    """Normalize a traced code/asset path to `(repo_rel, is_symlink)`.

    Allows canonicalization without taint ONLY for pure repo-root aliases (e.g. macOS `/var` ->
    `/private/var`) where lexical and canonical repo-relative paths match. Any other symlink
    (including `__editable__.*` in-repo symlinks) returns `is_symlink=True` and preserves the
    lexical in-repo path when present so retargeting a symlink cannot serve stale cached results.
    """
    if not isinstance(path_like, (str, os.PathLike)):
        return None, False
    try:
        raw = os.fspath(path_like)
    except TypeError:
        return None, False
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", errors="ignore")
        except Exception:
            return None, False
    if not raw or raw.startswith("<"):
        return None, False
    abs_path = os.path.abspath(raw)
    lex_rel = _normalize_repo_rel(abs_path, root_str, root_lower, allow_root=allow_root)
    raw_lex_rel = (
        _normalize_repo_rel(abs_path, raw_root_str, raw_root_lower, allow_root=allow_root)
        if (lex_rel is None and raw_root_str and raw_root_str != root_str)
        else lex_rel
    )
    with contextlib.suppress(OSError):
        real_path = os.path.realpath(abs_path)
        if real_path != abs_path:
            real_rel = _normalize_repo_rel(
                real_path, real_root_str, real_root_lower, allow_root=allow_root
            )
            if real_rel is not None and raw_lex_rel is not None:
                same_rel = (
                    raw_lex_rel.lower() == real_rel.lower()
                    if sys.platform == "win32"
                    else raw_lex_rel == real_rel
                )
                if same_rel:
                    return real_rel, False
            if raw_lex_rel is not None:
                return raw_lex_rel, True
            if real_rel is not None:
                return real_rel, True
            return None, False
    return raw_lex_rel, False


_STDLIB_DIR_NORM = (
    os.path.normcase(os.path.normpath(os.path.dirname(os.__file__))).rstrip(os.sep) + os.sep
)
_STDLIB_DIR_REAL_NORM = (
    os.path.normcase(os.path.normpath(os.path.realpath(os.path.dirname(os.__file__)))).rstrip(
        os.sep
    )
    + os.sep
)
_SOCKETPAIR_STDLIB_FILES = frozenset(
    {"socket.py", "windows_utils.py", "proactor_events.py", "selector_events.py"}
)
_SOCKETPAIR_FUNC_NAMES = frozenset({"socketpair", "_fallback_socketpair", "_make_self_pipe"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def _build_non_benign_venv_src_prefixes(root: Path) -> tuple[str, ...]:
    """Return normalized `<venv>/src/` prefixes for editable VCS checkouts inside virtualenvs."""
    root_norms: set[str] = set()
    for variant in (os.path.abspath(str(root)), os.path.realpath(str(root))):
        rn = os.path.normcase(os.path.normpath(variant))
        if rn:
            root_norms.add(rn)

    venv_roots = (sys.prefix, sys.exec_prefix, str(root / ".venv"))
    prefixes: set[str] = set()
    for vroot in venv_roots:
        if not vroot:
            continue
        for variant in (os.path.abspath(vroot), os.path.realpath(vroot)):
            vnorm = os.path.normcase(os.path.normpath(variant))
            if not vnorm or vnorm in root_norms:
                continue
            src_dir = os.path.join(vnorm, "src")
            prefixes.add(src_dir if src_dir.endswith(os.sep) else src_dir + os.sep)
    return tuple(sorted(prefixes))


def _build_benign_external_prefixes(root: Path) -> tuple[str, ...]:
    import site
    import sysconfig

    candidates: list[str] = [
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        os.path.dirname(os.__file__),
        str(Path(__file__).resolve().parent),
        str(root / ".venv"),
        str(root / ".pytest_cache"),
    ]
    pycache = os.environ.get("PYTHONPYCACHEPREFIX")
    if pycache:
        candidates.append(pycache)
    cov_file = os.environ.get("COVERAGE_FILE")
    if cov_file:
        candidates.append(os.path.dirname(os.path.abspath(cov_file)))
    with contextlib.suppress(Exception):
        sc_paths = sysconfig.get_paths()
        for k in ("stdlib", "platstdlib", "purelib", "platlib"):
            if sc_paths.get(k):
                candidates.append(sc_paths[k])
    if hasattr(site, "getsitepackages"):
        with contextlib.suppress(Exception):
            candidates.extend(site.getsitepackages())
    if hasattr(site, "getusersitepackages"):
        with contextlib.suppress(Exception):
            usp = site.getusersitepackages()
            if isinstance(usp, str):
                candidates.append(usp)
    if sys.platform == "win32":
        sysroot = os.environ.get("SYSTEMROOT") or os.environ.get("WINDIR")
        if sysroot:
            candidates.append(sysroot)
    else:
        candidates.extend(
            (
                "/dev",
                "/proc",
                "/sys",
                "/usr/lib",
                "/usr/share/zoneinfo",
                "/lib",
                "/etc/ssl",
                "/System/Library",
            )
        )
    return _normalized_prefixes(candidates)


def _scratch_prefixes() -> tuple[str, ...]:
    candidates = [os.environ.get(key, "") for key in ("TMP", "TEMP", "TMPDIR")]
    with contextlib.suppress(Exception):
        candidates.append(tempfile.gettempdir())
    return _normalized_prefixes(candidates)


def _normalized_prefixes(candidates: list[str]) -> tuple[str, ...]:
    prefixes: set[str] = set()
    for cand in candidates:
        if not cand:
            continue
        for variant in (os.path.abspath(cand), os.path.realpath(cand)):
            norm = os.path.normcase(os.path.normpath(variant))
            if norm:
                prefixes.add(norm if norm.endswith(os.sep) else norm + os.sep)
    return tuple(sorted(prefixes))


def _is_benign_external_path(
    path_like: object,
    root_str: str,
    root_lower: str,
    benign_prefixes: tuple[str, ...],
    non_benign_prefixes: tuple[str, ...] = (),
) -> bool:
    if not isinstance(path_like, (str, os.PathLike)):
        return True
    try:
        raw = os.fspath(path_like)
    except TypeError:
        return True
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8", errors="ignore")
        except Exception:
            return True
    if not raw or raw.startswith("<"):
        return True
    if raw.startswith(("\\\\.\\", "\\\\?\\PIPE\\")):
        return True
    abs_path = os.path.abspath(raw)
    norm = os.path.normcase(os.path.normpath(abs_path))
    if norm == os.path.normcase(os.path.normpath(os.devnull)):
        return True
    # Git metadata is outside the indexed tree even inside the checkout.
    if f"{os.sep}.git{os.sep}" in norm:
        return False
    base = os.path.basename(norm)
    if (
        base in ("pyvenv.cfg", "localtime", "hosts", "resolv.conf", "nsswitch.conf")
        or base.startswith(".coverage")
        or norm.endswith(_BENIGN_EXTERNAL_EXTENSIONS)
        or f"{os.sep}__pycache__{os.sep}" in norm
        or ".dist-info" in norm
        or ".egg-info" in norm
    ):
        return True
    for nb_pref in non_benign_prefixes:
        if norm.startswith(nb_pref) or norm == nb_pref.rstrip(os.sep):
            return False
    root_norm = os.path.normcase(os.path.normpath(root_str.rstrip("\\/")))
    root_prefix = root_norm if root_norm.endswith(os.sep) else root_norm + os.sep
    if norm == root_norm or norm.startswith(root_prefix):
        return True
    for pref in benign_prefixes:
        if norm.startswith(pref) or norm == pref.rstrip(os.sep):
            return True
    with contextlib.suppress(OSError):
        real = os.path.realpath(abs_path)
        norm_real = os.path.normcase(os.path.normpath(real))
        if norm_real != norm:
            if f"{os.sep}.git{os.sep}" in norm_real:
                return False
            for nb_pref in non_benign_prefixes:
                if norm_real.startswith(nb_pref) or norm_real == nb_pref.rstrip(os.sep):
                    return False
            if norm_real == root_norm or norm_real.startswith(root_prefix):
                return True
            for pref in benign_prefixes:
                if norm_real.startswith(pref) or norm_real == pref.rstrip(os.sep):
                    return True
    return False


def _is_stdlib_socketpair_connect(args: tuple[Any, ...]) -> bool:
    """Return True iff a `socket.connect` audit event is CPython stdlib `socketpair()` / asyncio self-pipe loopback setup."""
    addr = args[1] if len(args) > 1 else None
    if not isinstance(addr, tuple) or len(addr) < 2:
        return False
    host = addr[0]
    if not isinstance(host, str) or host not in _LOOPBACK_HOSTS:
        return False
    try:
        frame = _getframe(2)
    except ValueError:
        return False
    if frame is None:
        return False
    code = frame.f_code
    if code.co_name not in _SOCKETPAIR_FUNC_NAMES:
        return False
    fname = code.co_filename
    if not fname or fname.startswith("<"):
        return False
    norm_f = os.path.normcase(os.path.normpath(fname))
    if os.path.basename(norm_f) not in _SOCKETPAIR_STDLIB_FILES:
        return False
    return norm_f.startswith(_STDLIB_DIR_NORM) or norm_f.startswith(_STDLIB_DIR_REAL_NORM)


_CTYPES_INIT_SUFFIX = os.sep + "ctypes" + os.sep + "__init__.py"


def _is_stdlib_ctypes_init() -> bool:
    """Return True iff a `ctypes.dlopen` / `ctypes.dlsym` audit event originates from CPython stdlib `ctypes/__init__.py` module initialization."""
    try:
        frame = _getframe(2)
    except ValueError:
        return False
    depth = 0
    while frame is not None and depth < 8:
        code = frame.f_code
        fname = code.co_filename
        if fname and not fname.startswith("<"):
            norm_f = os.path.normcase(os.path.normpath(fname))
            if norm_f.endswith(_CTYPES_INIT_SUFFIX) and (
                norm_f.startswith(_STDLIB_DIR_NORM) or norm_f.startswith(_STDLIB_DIR_REAL_NORM)
            ):
                if code.co_name == "<module>":
                    return True
                frame = frame.f_back
                depth += 1
                continue
            return False
        frame = frame.f_back
        depth += 1
    return False


_PLUGIN_SELF_FILE = os.path.normcase(os.path.normpath(os.path.abspath(__file__)))


def _looks_like_test_rel(rel_path: str) -> bool:
    base = rel_path.rsplit("/", 1)[-1]
    return base.startswith("test_") or base.endswith("_test.py")


_EXTERNAL_IMPORT = "<external import>"


def _repo_caller_rel(
    root_str: str,
    root_lower: str,
    real_root_str: str = "",
    real_root_lower: str = "",
    raw_root_str: str = "",
    raw_root_lower: str = "",
    *,
    via_dependency: bool = False,
    helper_callers: list | None = None,
) -> str | None:
    """Find the checkout caller or shared import that owns a trace event."""
    try:
        frame = _getframe(2)
    except ValueError:
        return None
    rr_str = real_root_str or root_str
    rr_lower = real_root_lower or root_lower
    external_body = False
    external_helper = None
    while frame is not None:
        if frame.f_globals is _DependencyCalls.on_call.__globals__:
            frame = frame.f_back
            continue
        fname = frame.f_code.co_filename
        if fname:
            if fname.startswith("<frozen importlib") or fname.startswith("<frozen zipimport"):
                # Keep loader I/O out of application traces. Once an imported
                # module itself ran, follow its loader back to the importer.
                if not external_body:
                    return None
            elif not fname.startswith("<"):
                norm_f = os.path.normcase(os.path.normpath(fname))
                if norm_f != _PLUGIN_SELF_FILE:
                    rel, _ = _normalize_trace_repo_rel(
                        fname,
                        root_str,
                        root_lower,
                        rr_str,
                        rr_lower,
                        raw_root_str,
                        raw_root_lower,
                    )
                    if helper_callers is not None and external_helper:
                        helper_callers.append((frame, external_helper))
                    if rel is not None:
                        if via_dependency and not (external_body or external_helper):
                            # A dependency can cache a callback supplied by the
                            # checkout. Let the call observer inspect its caller.
                            if helper_callers is not None:
                                helper_callers.append((frame, None))
                            return None
                        # Subsequent imports can reuse this module via sys.modules
                        # without repeating the observed read. Keep the input in
                        # the shared module capture, even for a test-file importer.
                        return _EXTERNAL_IMPORT if external_body else rel
                    mod_name = frame.f_globals.get("__name__", "") if frame.f_globals else ""
                    # pytest.importorskip can itself be the import boundary.
                    if not external_body and isinstance(mod_name, str) and (
                        mod_name == "_pytest"
                        or mod_name.startswith("_pytest.")
                        or mod_name == "pluggy"
                        or mod_name.startswith("pluggy.")
                        or mod_name == "iniconfig"
                        or mod_name.startswith("iniconfig.")
                    ):
                        return None
                    if frame.f_code.co_name == "<module>":
                        external_body = True
                    elif via_dependency and (type(mod_name) is not str or
                            mod_name.partition(".")[0] not in sys.stdlib_module_names):
                        external_helper = frame
        frame = frame.f_back
    return None


def _is_internal_environ_snapshot_frame() -> bool:
    try:
        frame = _getframe(2)
    except ValueError:
        return False
    depth = 0
    while frame is not None and depth < 8:
        fname = frame.f_code.co_filename
        if fname and not fname.startswith("<"):
            norm_f = os.path.normcase(os.path.normpath(fname))
            if norm_f == _PLUGIN_SELF_FILE:
                return True
        mod_name = (
            frame.f_globals.get("__name__", "")
            if isinstance(frame.f_globals, dict)
            else ""
        )
        if mod_name == "unittest.mock" and frame.f_code.co_name in (
            "_patch_dict",
            "_unpatch_dict",
        ):
            return True
        if mod_name not in ("os", "_collections_abc", "collections.abc", "unittest.mock"):
            return False
        frame = frame.f_back
        depth += 1
    return False


def _decode_environ_trace_key(key: Any) -> tuple[str | None, bool]:
    if isinstance(key, str):
        cand = key.upper() if sys.platform == "win32" else key
        try:
            cand.encode("utf-8")
            return cand, False
        except UnicodeEncodeError:
            return None, True
    if isinstance(key, (bytes, bytearray)):
        try:
            cand = bytes(key).decode("utf-8")
            return (cand.upper() if sys.platform == "win32" else cand), False
        except UnicodeDecodeError:
            return None, True
    return None, False


@dataclass
class _ActiveTestCapture:
    nodeid: str
    file_path: str
    executed_py_files: set[str] = field(default_factory=set)
    executed_symbols: set[str] = field(default_factory=set)
    read_assets: set[str] = field(default_factory=set)
    listed_dirs: set[str] = field(default_factory=set)
    env_vars_read: set[str] = field(default_factory=set)
    taint_reasons: set[str] = field(default_factory=set)
    fixtures: list[str] = field(default_factory=list)
    markers: list[str] = field(default_factory=list)
    start_ns: int = 0
    duration_ms: float = 0.0
    outcome: str = "unknown"


class _CollectionCapture:
    __slots__ = ("read_assets", "listed_dirs", "env_vars_read", "taint_reasons")

    def __init__(self) -> None:
        self.read_assets: set[str] = set()
        self.listed_dirs: set[str] = set()
        self.env_vars_read: set[str] = set()
        self.taint_reasons: set[str] = set()


_ACTIVE_TRACER: _PyrnTracer | None = None
_AUDIT_HOOK_ATTEMPTED = False
_AUDIT_HOOK_INSTALLED = False
_UNVERIFIED_AUDIT_CALLBACK = False
_AUDIT_HOOK_PROBE: object | None = None
_AUDIT_HOOK_PROBE_EVENT = "pyrn.standalone_audit_hook_probe"
_ENVIRON_HOOK_INSTALLED = False


def _unquote_file_uri(s: str) -> str:
    if "%" not in s:
        return s
    out = bytearray()
    raw = s.encode("utf-8", errors="surrogateescape")
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == 0x25 and i + 2 < n:
            try:
                out.append(int(raw[i + 1 : i + 3], 16))
                i += 3
                continue
            except ValueError:
                pass
        out.append(raw[i])
        i += 1
    return out.decode("utf-8", errors="surrogateescape")


def _resolve_sqlite_connect_target(db_arg: object) -> tuple[str | None, bool]:
    if db_arg is None or not isinstance(db_arg, (str, bytes, os.PathLike)):
        return None, False
    try:
        raw = os.fsdecode(db_arg)
    except (TypeError, ValueError):
        return None, True
    if not raw or raw == ":memory:":
        return None, False
    if raw.startswith("file:"):
        uri_body = raw[5:].partition("#")[0]
        uri_path, sep, query = uri_body.partition("?")
        if sep:
            last_mode: str | None = None
            for part in query.split("&"):
                if not part:
                    continue
                k, eq, v = part.partition("=")
                if not eq:
                    continue
                key = _unquote_file_uri(k)
                if key == "mode":
                    last_mode = _unquote_file_uri(v)
                elif key == "vfs":
                    return None, True
            if last_mode == "memory":
                return (raw, False) if os.path.exists(raw) else (None, False)
        if uri_path.startswith("//"):
            rest = uri_path[2:]
            slash = rest.find("/")
            if slash < 0:
                return None, True
            authority = rest[:slash].lower()
            if authority not in ("", "localhost"):
                return None, True
            path_part = _unquote_file_uri(rest[slash:])
        else:
            path_part = _unquote_file_uri(uri_path)
        if (
            sys.platform == "win32"
            and len(path_part) >= 3
            and path_part[0] == "/"
            and path_part[1].isalpha()
            and path_part[2] == ":"
        ):
            path_part = path_part[1:]
        if not path_part or path_part == ":memory:":
            return None, False
        return path_part, False
    return raw, False


def _record_audit_taint(
    tracer: _PyrnTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
    reason: str,
) -> None:
    if cap is not None:
        add_taint = getattr(tracer, "_add_cap_taint", None)
        if add_taint is not None:
            add_taint(cap, reason)
        else:
            cap.taint_reasons.add(reason)
    elif col_cap is not None:
        caller_rel = _repo_caller_rel(
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
        )
        if caller_rel is None and tracer._calls.plugin_input():
            caller_rel = _EXTERNAL_IMPORT
        if caller_rel is not None:
            col_cap.taint_reasons.add(reason)
            tracer.record_import_taint(caller_rel, reason)


def _record_audit_external_taint(
    tracer: _PyrnTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
) -> None:
    _record_audit_taint(tracer, cap, col_cap, "dynamic:external_file_read")


def _record_audit_asset_path(
    tracer: _PyrnTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
    path_arg: str | os.PathLike[str],
) -> bool:
    if cap is not None:
        rel, is_symlink = _normalize_trace_repo_rel(
            path_arg,
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
        )
        if rel is not None:
            if not rel.endswith(".pyc"):
                tracer._add_cap_asset(cap, rel)
                if is_symlink:
                    tracer._add_cap_taint(cap, "dynamic:symlink_read")
            return True
        elif not _is_benign_external_path(
            path_arg,
            tracer.root_str,
            tracer.root_lower,
            tracer.benign_external_prefixes,
            tracer.non_benign_venv_src_prefixes,
        ):
            tracer._add_cap_taint(cap, "dynamic:external_file_read")
    elif col_cap is not None:
        caller_rel = _repo_caller_rel(
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
        )
        plugin_read = caller_rel is None and tracer._calls.plugin_input()
        if plugin_read:
            caller_rel = _EXTERNAL_IMPORT
        if caller_rel is not None:
            rel, is_symlink = _normalize_trace_repo_rel(
                path_arg,
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
            )
            if rel is not None:
                if not rel.endswith(".pyc"):
                    col_cap.read_assets.add(rel)
                    tracer.record_import_asset(caller_rel, rel)
                    if is_symlink:
                        col_cap.taint_reasons.add("dynamic:symlink_read")
                        tracer.record_import_taint(caller_rel, "dynamic:symlink_read")
                return True
            elif not _is_benign_external_path(
                path_arg,
                tracer.root_str,
                tracer.root_lower,
                tracer.plugin_prefixes if plugin_read else tracer.benign_external_prefixes,
                tracer.non_benign_venv_src_prefixes,
            ):
                col_cap.taint_reasons.add("dynamic:external_file_read")
                tracer.record_import_taint(caller_rel, "dynamic:external_file_read")
    return False


def _record_audit_dir_path(
    tracer: _PyrnTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
    path_arg: str | os.PathLike[str],
) -> None:
    if cap is not None:
        rel, is_symlink = _normalize_trace_repo_rel(
            path_arg,
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
            allow_root=True,
        )
        if rel is not None:
            tracer._add_cap_dir(cap, rel)
            if is_symlink:
                tracer._add_cap_taint(cap, "dynamic:symlink_read")
        elif not _is_benign_external_path(
            path_arg,
            tracer.root_str,
            tracer.root_lower,
            tracer.benign_external_prefixes,
            tracer.non_benign_venv_src_prefixes,
        ):
            _record_audit_external_taint(tracer, cap, None)
    elif col_cap is not None:
        caller_rel = _repo_caller_rel(
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
        )
        plugin_read = caller_rel is None and tracer._calls.plugin_input()
        if plugin_read:
            caller_rel = _EXTERNAL_IMPORT
        if caller_rel is not None:
            rel, is_symlink = _normalize_trace_repo_rel(
                path_arg,
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
                allow_root=True,
            )
            if rel is not None:
                col_cap.listed_dirs.add(rel)
                tracer.record_import_dir(caller_rel, rel)
                if is_symlink:
                    col_cap.taint_reasons.add("dynamic:symlink_read")
                    tracer.record_import_taint(caller_rel, "dynamic:symlink_read")
            elif not _is_benign_external_path(
                path_arg,
                tracer.root_str,
                tracer.root_lower,
                tracer.plugin_prefixes if plugin_read else tracer.benign_external_prefixes,
                tracer.non_benign_venv_src_prefixes,
            ):
                col_cap.taint_reasons.add("dynamic:external_file_read")
                tracer.record_import_taint(caller_rel, "dynamic:external_file_read")


def _glob_wildcard_dir_probe(target_path: str) -> str:
    parts = target_path.replace("\\", "/").split("/")
    prefix_parts: list[str] = []
    for seg in parts:
        if any(ch in seg for ch in "*?["):
            break
        prefix_parts.append(seg)
    dir_probe = "/".join(prefix_parts) or "."
    if len(dir_probe) == 2 and dir_probe[1] == ":" and dir_probe[0].isalpha():
        dir_probe += "/"
    elif target_path.startswith("/") and not dir_probe.startswith("/"):
        dir_probe = "/" + dir_probe
    return dir_probe


def _install_audit_hook() -> None:
    global _AUDIT_HOOK_ATTEMPTED, _AUDIT_HOOK_INSTALLED, _AUDIT_HOOK_PROBE
    if _AUDIT_HOOK_ATTEMPTED:
        return
    _AUDIT_HOOK_ATTEMPTED = True
    probe = object()
    _AUDIT_HOOK_PROBE = probe
    try:
        # An earlier audit hook can reject registration without raising here.
        sys.addaudithook(_audit_hook)
        sys.audit(_AUDIT_HOOK_PROBE_EVENT, probe)
    except Exception:
        _AUDIT_HOOK_INSTALLED = False
    finally:
        _AUDIT_HOOK_PROBE = None


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    global _AUDIT_HOOK_INSTALLED, _UNVERIFIED_AUDIT_CALLBACK
    if event == _AUDIT_HOOK_PROBE_EVENT:
        if _AUDIT_HOOK_PROBE is not None and len(args) == 1 and args[0] is _AUDIT_HOOK_PROBE:
            _AUDIT_HOOK_INSTALLED = True
        return
    if event == "sys.addaudithook":
        # A later callback can run Python code with monitoring suppressed.
        # CPython sends this event before registration and may decline the hook.
        _UNVERIFIED_AUDIT_CALLBACK = True
        return
    tracer = _ACTIVE_TRACER
    if tracer is None or not tracer.enable_audit or event not in _AUDIT_EVENTS:
        return
    cap = tracer.active
    col_cap = tracer.collect_cap if cap is None else None
    if cap is None and col_cap is None:
        return

    if event == "open":
        path_arg = args[0] if args else None
        if not isinstance(path_arg, (str, bytes, os.PathLike)):
            return
        if not isinstance(path_arg, str):
            try:
                path_arg = os.fsdecode(path_arg)
            except (TypeError, ValueError):
                _record_audit_external_taint(tracer, cap, col_cap)
                return
        if (
            not path_arg
            or path_arg.startswith("<")
            or path_arg.endswith(".pyc")
            or (sys.platform == "win32" and len(path_arg) >= 4 and path_arg[-4:].lower() == ".pyc")
        ):
            return
        mode = args[1] if len(args) > 1 and isinstance(args[1], str) else "r"
        if "w" not in mode and ("a" not in mode or "+" in mode):
            if cap is not None:
                rel, is_symlink = _normalize_trace_repo_rel(
                    path_arg,
                    tracer.root_str,
                    tracer.root_lower,
                    tracer.real_root_str,
                    tracer.real_root_lower,
                    tracer.raw_root_str,
                    tracer.raw_root_lower,
                )
                if rel is not None:
                    if not rel.endswith(".pyc"):
                        tracer._add_cap_asset(cap, rel)
                        if is_symlink:
                            tracer._add_cap_taint(cap, "dynamic:symlink_read")
                elif not _is_benign_external_path(
                    path_arg,
                    tracer.root_str,
                    tracer.root_lower,
                    tracer.benign_external_prefixes,
                    tracer.non_benign_venv_src_prefixes,
                ):
                    tracer._add_cap_taint(cap, "dynamic:external_file_read")
            elif col_cap is not None:
                caller_rel = _repo_caller_rel(
                    tracer.root_str,
                    tracer.root_lower,
                    tracer.real_root_str,
                    tracer.real_root_lower,
                    tracer.raw_root_str,
                    tracer.raw_root_lower,
                )
                plugin_read = caller_rel is None and tracer._calls.plugin_input()
                if plugin_read:
                    caller_rel = _EXTERNAL_IMPORT
                if caller_rel is not None:
                    rel, is_symlink = _normalize_trace_repo_rel(
                        path_arg,
                        tracer.root_str,
                        tracer.root_lower,
                        tracer.real_root_str,
                        tracer.real_root_lower,
                        tracer.raw_root_str,
                        tracer.raw_root_lower,
                    )
                    if rel is not None:
                        if not rel.endswith(".pyc"):
                            col_cap.read_assets.add(rel)
                            tracer.record_import_asset(caller_rel, rel)
                            if is_symlink:
                                col_cap.taint_reasons.add("dynamic:symlink_read")
                                tracer.record_import_taint(caller_rel, "dynamic:symlink_read")
                    elif not _is_benign_external_path(
                        path_arg,
                        tracer.root_str,
                        tracer.root_lower,
                        tracer.plugin_prefixes if plugin_read else tracer.benign_external_prefixes,
                        tracer.non_benign_venv_src_prefixes,
                    ):
                        col_cap.taint_reasons.add("dynamic:external_file_read")
                        tracer.record_import_taint(caller_rel, "dynamic:external_file_read")
    elif event in ("os.listdir", "os.scandir"):
        path_arg = args[0] if (args and args[0] is not None) else "."
        if isinstance(path_arg, int) or not isinstance(path_arg, (str, bytes, os.PathLike)):
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        try:
            dir_str = os.fsdecode(path_arg)
        except (TypeError, ValueError):
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        _record_audit_dir_path(tracer, cap, col_cap, dir_str)
    elif event == "sqlite3.connect":
        db_target, force_external = _resolve_sqlite_connect_target(args[0] if args else None)
        if force_external:
            _record_audit_external_taint(tracer, cap, col_cap)
        elif db_target is not None:
            if _record_audit_asset_path(tracer, cap, col_cap, db_target):
                for suffix in ("-wal", "-shm", "-journal"):
                    sidecar = f"{db_target}{suffix}"
                    try:
                        has_sidecar = os.path.lexists(sidecar)
                    except (OSError, ValueError):
                        has_sidecar = False
                    if has_sidecar:
                        _record_audit_asset_path(tracer, cap, col_cap, sidecar)
                _record_audit_taint(tracer, cap, col_cap, "dynamic:sqlite3.connect")
    elif event == "glob.glob/2":
        path_arg = args[0] if args else None
        root_dir = args[2] if len(args) > 2 else None
        dir_fd = args[3] if len(args) > 3 else None
        if dir_fd is not None:
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        if not isinstance(path_arg, (str, bytes, os.PathLike)):
            return
        try:
            pat_raw = os.fsdecode(path_arg)
            if root_dir is not None:
                if not isinstance(root_dir, (str, bytes, os.PathLike)):
                    _record_audit_external_taint(tracer, cap, col_cap)
                    return
                target_path = os.path.join(os.fsdecode(root_dir), pat_raw)
            else:
                target_path = pat_raw
        except (TypeError, ValueError):
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        if not pat_raw:
            return
        if any(ch in pat_raw for ch in "*?["):
            _record_audit_dir_path(tracer, cap, col_cap, _glob_wildcard_dir_probe(target_path))
        else:
            _record_audit_asset_path(tracer, cap, col_cap, target_path)
    elif event in ("pathlib.Path.glob", "pathlib.Path.rglob"):
        base_arg = args[0] if args else None
        pat_arg = args[1] if len(args) > 1 else ""
        if not isinstance(base_arg, (str, bytes, os.PathLike)) or not isinstance(
            pat_arg, (str, bytes, os.PathLike)
        ):
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        try:
            base_str = os.fsdecode(base_arg)
            pat_str = os.fsdecode(pat_arg)
        except (TypeError, ValueError):
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        if event == "pathlib.Path.rglob":
            _record_audit_dir_path(tracer, cap, col_cap, base_str or ".")
            if pat_str and ".." in pat_str.replace("\\", "/").split("/"):
                _record_audit_dir_path(
                    tracer,
                    cap,
                    col_cap,
                    _glob_wildcard_dir_probe(os.path.join(base_str, pat_str)),
                )
        else:
            target_path = os.path.join(base_str, pat_str) if pat_str else (base_str or ".")
            if any(ch in pat_str for ch in "*?["):
                _record_audit_dir_path(tracer, cap, col_cap, _glob_wildcard_dir_probe(target_path))
            else:
                _record_audit_asset_path(tracer, cap, col_cap, target_path)
    elif event in _SOCKETPAIR_EXEMPT_EVENTS:
        if _is_stdlib_socketpair_connect(args):
            return
        reason = f"dynamic:{event}"
        if cap is not None:
            tracer._add_cap_taint(cap, reason)
        elif col_cap is not None:
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
            )
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)
    elif event in _CTYPES_INIT_EXEMPT_EVENTS:
        if _is_stdlib_ctypes_init():
            return
        reason = f"dynamic:{event}"
        if cap is not None:
            tracer._add_cap_taint(cap, reason)
        elif col_cap is not None:
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
            )
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)
    elif event in _DIRECT_TAINT_AUDIT_EVENTS:
        norm_event = "os.startfile" if event == "os.startfile/2" else event
        reason = f"dynamic:{norm_event}"
        if cap is not None:
            tracer._add_cap_taint(cap, reason)
        elif col_cap is not None:
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
            )
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)


def _install_environ_read_proxy() -> None:
    global _ENVIRON_HOOK_INSTALLED
    if _ENVIRON_HOOK_INSTALLED:
        return
    environ_cls = type(os.environ)
    environ_b = getattr(os, "environb", None)
    orig = environ_cls.__getitem__
    orig_iter = environ_cls.__iter__
    orig_copy = environ_cls.copy

    def _is_target_env(obj: Any) -> bool:
        return obj is os.environ or (environ_b is not None and obj is environ_b)

    def _record_taint(tracer: _PyrnTracer, reason: str) -> None:
        cap = tracer.active
        if cap is not None:
            add_taint = getattr(tracer, "_add_cap_taint", None)
            if add_taint is not None:
                add_taint(cap, reason)
            else:
                cap.taint_reasons.add(reason)
            return
        col_cap = tracer.collect_cap
        if col_cap is not None:
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
            )
            if caller_rel is None and tracer._calls.plugin_input():
                caller_rel = _EXTERNAL_IMPORT
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)

    def _record_key(tracer: _PyrnTracer, norm_key: str) -> None:
        if norm_key in _IGNORED_TRACE_ENV_KEYS:
            return
        cap = tracer.active
        if cap is not None:
            add_env = getattr(tracer, "_add_cap_env", None)
            if add_env is not None:
                add_env(cap, norm_key)
            else:
                cap.env_vars_read.add(norm_key)
            return
        col_cap = tracer.collect_cap
        if col_cap is not None:
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
            )
            if caller_rel is None and tracer._calls.plugin_input():
                caller_rel = _EXTERNAL_IMPORT
            if caller_rel is not None:
                col_cap.env_vars_read.add(norm_key)
                tracer.record_import_env(caller_rel, norm_key)

    def _traced_getitem(self: Any, key: Any) -> Any:
        tracer = _ACTIVE_TRACER
        if tracer is None or not _is_target_env(self):
            return orig(self, key)
        if tracer.active is None and tracer.collect_cap is None:
            return orig(self, key)
        if _is_internal_environ_snapshot_frame():
            return orig(self, key)

        norm_key, non_utf8_taint = _decode_environ_trace_key(key)
        if norm_key in ("COLUMNS", "LINES") and tracer._calls.terminal_progress_read():
            return orig(self, key)
        try:
            val = orig(self, key)
        except KeyError:
            if non_utf8_taint:
                _record_taint(tracer, "dynamic:environ_bytes")
            elif norm_key is not None:
                _record_key(tracer, norm_key)
            raise
        if non_utf8_taint:
            _record_taint(tracer, "dynamic:environ_bytes")
        elif norm_key is not None:
            _record_key(tracer, norm_key)
        return val

    def _traced_iter(self: Any) -> Any:
        tracer = _ACTIVE_TRACER
        if (
            tracer is not None
            and _is_target_env(self)
            and (tracer.active is not None or tracer.collect_cap is not None)
            and not _is_internal_environ_snapshot_frame()
        ):
            _record_taint(tracer, "dynamic:environ_iter")
        return orig_iter(self)

    def _traced_copy(self: Any) -> Any:
        tracer = _ACTIVE_TRACER
        if (
            tracer is not None
            and _is_target_env(self)
            and (tracer.active is not None or tracer.collect_cap is not None)
            and not _is_internal_environ_snapshot_frame()
        ):
            _record_taint(tracer, "dynamic:environ_iter")
            return {k: orig(self, k) for k in orig_iter(self)}
        return orig_copy(self)

    environ_cls.__getitem__ = _traced_getitem  # type: ignore[method-assign]
    environ_cls.__iter__ = _traced_iter  # type: ignore[method-assign]
    environ_cls.copy = _traced_copy  # type: ignore[method-assign]
    _ENVIRON_HOOK_INSTALLED = True


def _top_sym_from_qualname(qualname: str) -> str:
    if not qualname:
        return "<module>"
    return qualname.split(".", 1)[0]


def _expand_reflect_symbol_lines(raw: Any) -> dict[str, frozenset[int]] | None:
    if raw is None or not isinstance(raw, dict):
        return None
    out: dict[str, frozenset[int]] = {}
    for sym_key, spans in raw.items():
        if not isinstance(sym_key, str) or sym_key.startswith("\x00gctx:") or not isinstance(spans, list):
            continue
        lines: set[int] = set()
        for span in spans:
            if isinstance(span, (list, tuple)) and len(span) == 2:
                try:
                    s, e = int(span[0]), int(span[1])
                except (TypeError, ValueError):
                    continue
                if s > e:
                    s, e = e, s
                lines.update(range(s, e + 1))
        if lines:
            out[sym_key] = frozenset(lines)
    return out


def _code_overlaps_lines(code: Any, lines: frozenset[int]) -> bool:
    if not lines:
        return True
    try:
        for _start, _end, ln in code.co_lines():
            if ln is not None and ln in lines:
                return True
        return False
    except Exception:
        return True


class _PyrnTracer:
    def __init__(
        self,
        root: Path,
        out_path: Path,
        granularity: str = "file",
        capture_symbols: bool = True,
        enable_audit: bool = True,
        tainted_markers: frozenset[str] = _DEFAULT_TAINTED_MARKERS,
        tainted_fixtures: frozenset[str] = _DEFAULT_TAINTED_FIXTURES,
        reflect_symbol_lines: dict[str, Any] | None = None,
    ) -> None:
        from _pytest.nodes import Node

        self._item_dict = vars(Node).get("__dict__")
        self.root = root.resolve()
        root_s = str(self.root)
        if not root_s.endswith(os.sep):
            root_s = root_s + os.sep
        self.root_str = root_s
        self.root_lower = root_s.lower()
        real_root_s = os.path.realpath(str(root))
        if not real_root_s.endswith(os.sep):
            real_root_s = real_root_s + os.sep
        self.real_root_str = real_root_s
        self.real_root_lower = real_root_s.lower()
        raw_root_s = os.path.abspath(str(root))
        if not raw_root_s.endswith(os.sep):
            raw_root_s = raw_root_s + os.sep
        self.raw_root_str = raw_root_s
        self.raw_root_lower = raw_root_s.lower()
        # Standalone pytest lacks PyRN's isolated worker temp directory.
        # A plugin can read persistent settings under the system temp root.
        self.plugin_prefixes = _build_benign_external_prefixes(self.root)
        self.benign_external_prefixes = self.plugin_prefixes + _scratch_prefixes()
        self.non_benign_venv_src_prefixes = _build_non_benign_venv_src_prefixes(self.root)
        self.out_path = out_path
        self.granularity = granularity
        self.capture_symbols = bool(capture_symbols or granularity == "symbol")
        self.enable_audit = enable_audit
        self.tainted_markers = tainted_markers
        self.tainted_fixtures = tainted_fixtures
        self.active: _ActiveTestCapture | None = None
        self.collect_cap: _CollectionCapture | None = _CollectionCapture()
        self._import_env_by_file: dict[str, set[str]] = {}
        self._import_assets_by_file: dict[str, set[str]] = {}
        self._import_dirs_by_file: dict[str, set[str]] = {}
        self._import_taints_by_file: dict[str, set[str]] = {}
        self._import_syms_by_file: dict[str, set[str]] = {}
        self._import_py_files: set[str] = set()
        self._in_boot_phase: bool = True
        self._boot_py_files: set[str] = set()
        self._collected_test_files: set[str] = set()
        self._reflect_lines_opt: str = ""
        self.untraced_imports_occurred: bool = False
        self._reflect_lines: dict[str, frozenset[int]] | None = _expand_reflect_symbol_lines(
            reflect_symbol_lines
        )
        self._line_armed_codes: dict[int, tuple[Any, str, str, frozenset[int]]] = {}
        self._fixture_capture_stack: list[dict[str, set[str]]] = []
        self._cached_fixture_caps: dict[Any, dict[str, set[str]]] = {}
        self._active_item: Any = None
        self.last_file_path: str | None = None
        self.file_py_accum: set[str] = set()
        self.file_sym_accum: set[str] = set()
        self.file_taint_accum: set[str] = set()
        self.records: list[dict[str, Any]] = []
        self.session_start_ns = time.perf_counter_ns()
        self.tool_id: int | None = None
        self.repo_tool_id: int | None = None
        # Track code objects strictly by `id(code)` (while holding strong refs) because
        # structurally identical functions in different files have `code_a == code_b`!
        self._calls = _DependencyCalls(self, {id(globals()), id(_DependencyCalls.on_call.__globals__)})
        self._repo_code_rels: dict[int, tuple[Any, str, bool]] = {}
        self._fired_repo_codes: dict[int, Any] = {}
        self.backend = "none"
        self.restart_count = 0
        self._filename_cache: dict[str, tuple[str | None, bool]] = {}
        self._installed = False

    def record_import_env(self, caller_rel: str, key: str) -> None:
        if caller_rel != _EXTERNAL_IMPORT and self._calls.remember("env_vars_read", key):
            caller_rel = _EXTERNAL_IMPORT
        self._import_env_by_file.setdefault(caller_rel, set()).add(key)

    def record_import_asset(self, caller_rel: str, rel: str) -> None:
        if caller_rel != _EXTERNAL_IMPORT and self._calls.remember("read_assets", rel):
            caller_rel = _EXTERNAL_IMPORT
        self._import_assets_by_file.setdefault(caller_rel, set()).add(rel)

    def record_import_dir(self, caller_rel: str, rel: str) -> None:
        if caller_rel != _EXTERNAL_IMPORT and self._calls.remember("listed_dirs", rel):
            caller_rel = _EXTERNAL_IMPORT
        self._import_dirs_by_file.setdefault(caller_rel, set()).add(rel)

    def record_import_taint(self, caller_rel: str, reason: str) -> None:
        self._import_taints_by_file.setdefault(caller_rel, set()).add(reason)

    def _is_shared_input(self, field: str, value: str) -> bool:
        if field == "env_vars_read":
            captures = self._import_env_by_file
        elif field == "read_assets":
            captures = self._import_assets_by_file
        elif field == "listed_dirs":
            captures = self._import_dirs_by_file
        else:
            captures = self._import_taints_by_file
        return value in captures.get(_EXTERNAL_IMPORT, ())

    def _dependency_owner(self, callers):
        return _repo_caller_rel(
            self.root_str, self.root_lower, self.real_root_str, self.real_root_lower,
            self.raw_root_str, self.raw_root_lower, via_dependency=True, helper_callers=callers,
        )

    def _add_cap_asset(self, cap: _ActiveTestCapture, rel: str, replay=None) -> None:
        cap.read_assets.add(rel)
        if self._calls.remember("read_assets", rel, replay):
            self.record_import_asset(_EXTERNAL_IMPORT, rel)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["assets"].add(rel)

    def _add_cap_dir(self, cap: _ActiveTestCapture, rel: str, replay=None) -> None:
        cap.listed_dirs.add(rel)
        if self._calls.remember("listed_dirs", rel, replay):
            self.record_import_dir(_EXTERNAL_IMPORT, rel)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["dirs"].add(rel)

    def _add_cap_env(self, cap: _ActiveTestCapture, key: str, replay=None) -> None:
        cap.env_vars_read.add(key)
        if self._calls.remember("env_vars_read", key, replay):
            self.record_import_env(_EXTERNAL_IMPORT, key)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["env"].add(key)

    def _add_cap_taint(self, cap: _ActiveTestCapture, reason: str, replay=None) -> None:
        cap.taint_reasons.add(reason)
        if reason in (
            "dynamic:external_file_read", "dynamic:symlink_read", "dynamic:environ_iter"
        ) and self._calls.remember("taint_reasons", reason, replay):
            self.record_import_taint(_EXTERNAL_IMPORT, reason)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["taint"].add(reason)

    def _is_sibling_test_file(self, src_rel: str) -> bool:
        if self._collected_test_files:
            return src_rel in self._collected_test_files
        return _looks_like_test_rel(src_rel)

    def _merge_collection_capture(self, cap: _ActiveTestCapture) -> None:
        if self.tool_id is None:
            cap.taint_reasons.add("dynamic:sys_monitoring_unavailable")
        if self.enable_audit and not _AUDIT_HOOK_INSTALLED:
            cap.taint_reasons.add("dynamic:audit_hook_unavailable")
        if self.enable_audit and _UNVERIFIED_AUDIT_CALLBACK:
            cap.taint_reasons.add("dynamic:unverified_audit_callback")
        if self.untraced_imports_occurred:
            cap.taint_reasons.add("dynamic:untraced_pre_import")
        exec_py = cap.executed_py_files
        exec_py.update(self._boot_py_files)
        for src_rel in list(self._import_py_files):
            if src_rel == "conftest.py" or (
                src_rel.endswith("/conftest.py")
                and cap.file_path.startswith(src_rel[: -len("conftest.py")])
            ):
                exec_py.add(src_rel)
        for src_rel, env_keys in list(self._import_env_by_file.items()):
            if (
                src_rel == cap.file_path
                or not self._is_sibling_test_file(src_rel)
                or src_rel in exec_py
            ):
                cap.env_vars_read.update(env_keys)
        for src_rel, assets in list(self._import_assets_by_file.items()):
            if (
                src_rel == cap.file_path
                or not self._is_sibling_test_file(src_rel)
                or src_rel in exec_py
            ):
                cap.read_assets.update(assets)
        for src_rel, dirs in list(self._import_dirs_by_file.items()):
            if (
                src_rel == cap.file_path
                or not self._is_sibling_test_file(src_rel)
                or src_rel in exec_py
            ):
                cap.listed_dirs.update(dirs)
        for src_rel, taints in list(self._import_taints_by_file.items()):
            if (
                src_rel == cap.file_path
                or not self._is_sibling_test_file(src_rel)
                or src_rel in exec_py
            ):
                cap.taint_reasons.update(taints)
        if self.capture_symbols:
            for src_rel, syms in list(self._import_syms_by_file.items()):
                if (
                    src_rel == cap.file_path
                    or not self._is_sibling_test_file(src_rel)
                    or src_rel in exec_py
                ):
                    cap.executed_symbols.update(syms)

    def _format_backend(self) -> str:
        audit_suffix = "+audit+environ" if self.enable_audit and _AUDIT_HOOK_INSTALLED else "+environ"
        if self.tool_id is None:
            return f"no-sys-monitoring{audit_suffix}"
        mode = "LOCAL" if self.repo_tool_id is not None else "DISABLE"
        sym_suffix = "+symbols" if self.capture_symbols else ""
        line_suffix = (
            "+reflect_lines" if (self.capture_symbols and self._reflect_lines is not None) else ""
        )
        prefix = "no-boot-capture+" if self.untraced_imports_occurred else ""
        return (
            f"{prefix}sys.monitoring.PY_START+{mode}({self.granularity}){audit_suffix}"
            f"{sym_suffix}{line_suffix}"
        )

    def check_preimported_repo_modules(self, extra_plugins: Any = ()) -> bool:
        """Mark `untraced_imports_occurred` if any in-repo Python module (other than this plugin
        or benign stdlib/venv/cache paths) was already loaded before tracing started."""
        candidates: list[str] = []
        for mod in list(sys.modules.values()):
            if mod is None:
                continue
            fname = getattr(mod, "__file__", None)
            if isinstance(fname, str) and fname:
                candidates.append(fname)
            else:
                spec = getattr(mod, "__spec__", None)
                origin = getattr(spec, "origin", None) if spec is not None else None
                if isinstance(origin, str) and origin and origin not in ("built-in", "frozen"):
                    candidates.append(origin)
        for plugin in list(extra_plugins):
            fname = getattr(plugin, "__file__", None)
            if isinstance(fname, str) and fname:
                candidates.append(fname)
        root_norms = tuple(
            rn if rn.endswith(os.sep) else rn + os.sep
            for rn in (
                os.path.normcase(os.path.normpath(v))
                for v in (self.root_str, self.real_root_str, self.raw_root_str)
                if v
            )
            if rn
        )
        # Only exempt benign prefixes located *inside* the repo (e.g. an in-repo `.venv/` or
        # `.pytest_cache/`), never an enclosing parent tempdir like `/tmp/` or `%TEMP%/`.
        in_repo_benign_prefixes = tuple(
            pref
            for pref in self.benign_external_prefixes
            if any(pref.startswith(rn) for rn in root_norms)
        )
        for fname in candidates:
            if fname.startswith("<"):
                continue
            abs_f = os.path.abspath(fname)
            norm_f = os.path.normcase(os.path.normpath(abs_f))
            if norm_f == _PLUGIN_SELF_FILE:
                continue
            rel, _ = self._rel_cached(fname)
            if rel is None:
                continue
            is_non_benign_venv = any(
                norm_f.startswith(nb) or norm_f == nb.rstrip(os.sep)
                for nb in self.non_benign_venv_src_prefixes
            )
            if not is_non_benign_venv and any(
                norm_f.startswith(pref) or norm_f == pref.rstrip(os.sep)
                for pref in in_repo_benign_prefixes
            ):
                continue
            self.untraced_imports_occurred = True
            self.backend = self._format_backend()
            return True
        return False

    def _emit_reflect_line_taint(self, rel: str, sym_key: str) -> None:
        tag = f"dynamic:reflect_line:{sym_key}"
        cap = self.active
        if cap is not None:
            cap.taint_reasons.add(tag)
            if self.granularity == "file":
                self.file_taint_accum.add(tag)
            for frame in self._fixture_capture_stack:
                frame["taint"].add(tag)
        else:
            self._import_taints_by_file.setdefault(rel, set()).add(tag)
            if self.collect_cap is not None:
                self.collect_cap.taint_reasons.add(tag)

    def _arm_reflect_line_if_needed(self, code: Any, rel: str, is_active: bool) -> bool:
        if self._reflect_lines is None:
            return False
        sym_key = f"{rel}::{_top_sym_from_qualname(code.co_qualname)}"
        tainted_lines = self._reflect_lines.get(sym_key)
        if tainted_lines is None:
            return False
        if not _code_overlaps_lines(code, tainted_lines):
            return False
        repo_tid = self.repo_tool_id
        if repo_tid is None:
            self._emit_reflect_line_taint(rel, sym_key)
            return False
        mon = sys.monitoring
        self._line_armed_codes[id(code)] = (code, rel, sym_key, tainted_lines)
        ev = mon.events.LINE if is_active else (mon.events.PY_START | mon.events.LINE)
        try:
            mon.set_local_events(repo_tid, code, ev)
            return True
        except Exception:
            self._line_armed_codes.pop(id(code), None)
            self._emit_reflect_line_taint(rel, sym_key)
            return False

    def _on_repo_line(self, code: Any, lineno: int | None) -> Any:
        entry = self._line_armed_codes.get(id(code))
        if entry is None:
            return sys.monitoring.DISABLE
        _, rel, sym_key, tainted_lines = entry
        if lineno is not None and lineno not in tainted_lines:
            return sys.monitoring.DISABLE
        self._emit_reflect_line_taint(rel, sym_key)
        return None

    def _rel_cached(self, filename: str) -> tuple[str | None, bool]:
        cached = self._filename_cache.get(filename)
        if cached is not None:
            return cached
        res = _normalize_trace_repo_rel(
            filename,
            self.root_str,
            self.root_lower,
            self.real_root_str,
            self.real_root_lower,
            self.raw_root_str,
            self.raw_root_lower,
        )
        self._filename_cache[filename] = res
        return res

    def install(self, extra_plugins: Any = ()) -> None:
        global _ACTIVE_TRACER
        if self._installed:
            return
        self._installed = True
        self.check_preimported_repo_modules(extra_plugins)
        _ACTIVE_TRACER = self

        if type(_getframe) is not BuiltinFunctionType:
            self.backend = self._format_backend()
            return
        mon = sys.monitoring
        claimed: list[int] = []
        for candidate in (mon.OPTIMIZER_ID, 4, 3, 2):
            try:
                name = "pyrn-tia" if not claimed else "pyrn-tia-repo"
                mon.use_tool_id(candidate, name)
                claimed.append(candidate)
                if len(claimed) == 2:
                    break
            except ValueError:
                continue
        if claimed:
            mon.register_callback(claimed[0], mon.events.CALL, self._calls.on_call)
            mon.register_callback(claimed[0], mon.events.PY_RETURN, self._calls.replay_body)
            mon.register_callback(claimed[0], mon.events.PY_RESUME, self._calls.replay_body)
        if len(claimed) == 2:
            self.tool_id, self.repo_tool_id = claimed[0], claimed[1]
            mon.register_callback(
                self.tool_id, mon.events.PY_START, self._on_discover_py_start
            )
            mon.register_callback(
                self.repo_tool_id, mon.events.PY_START, self._on_repo_py_start
            )
            mon.register_callback(self.repo_tool_id, mon.events.LINE, self._on_repo_line)
            mon.set_events(self.tool_id, mon.events.PY_START)
        elif len(claimed) == 1:
            self.tool_id = claimed[0]
            mon.register_callback(self.tool_id, mon.events.PY_START, self._on_py_start)
            mon.set_events(self.tool_id, mon.events.PY_START)
        if self.enable_audit:
            _install_audit_hook()
        self.backend = self._format_backend()
        _install_environ_read_proxy()

    def uninstall(self) -> None:
        global _ACTIVE_TRACER
        if not self._installed:
            return
        self.backend = self._format_backend()
        self._installed = False
        self.active = None
        self.collect_cap = None
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None
        mon = sys.monitoring
        if self.repo_tool_id is not None:
            with contextlib.suppress(Exception):
                for code, _, _ in list(self._repo_code_rels.values()):
                    with contextlib.suppress(Exception):
                        mon.set_local_events(self.repo_tool_id, code, 0)
                mon.set_events(self.repo_tool_id, 0)
                mon.register_callback(self.repo_tool_id, mon.events.PY_START, None)
                mon.register_callback(self.repo_tool_id, mon.events.LINE, None)
                mon.free_tool_id(self.repo_tool_id)
            self.repo_tool_id = None
        if self.tool_id is not None:
            with contextlib.suppress(Exception):
                mon.set_events(self.tool_id, 0)
                self._calls.close(self.tool_id)
                mon.register_callback(self.tool_id, mon.events.PY_START, None)
                mon.free_tool_id(self.tool_id)
            self.tool_id = None
        self._repo_code_rels.clear()
        self._fired_repo_codes.clear()
        self._line_armed_codes.clear()

    def _record_import_code_hit(
        self, rel: str, code: Any, is_symlink: bool = False
    ) -> None:
        self._import_py_files.add(rel)
        if self._in_boot_phase:
            self._boot_py_files.add(rel)
        if self.capture_symbols:
            self._import_syms_by_file.setdefault(rel, set()).add(f"{rel}::{code.co_qualname}")
        if is_symlink:
            self._import_taints_by_file.setdefault(rel, set()).add("dynamic:symlink_code")

    def _record_repo_hit(
        self, cap: _ActiveTestCapture, rel: str, code: Any, is_symlink: bool = False
    ) -> None:
        cap.executed_py_files.add(rel)
        if self.granularity == "file":
            self.file_py_accum.add(rel)
        if is_symlink:
            cap.taint_reasons.add("dynamic:symlink_code")
            if self.granularity == "file":
                self.file_taint_accum.add("dynamic:symlink_code")
        sym: str | None = None
        if self.capture_symbols:
            sym = f"{rel}::{code.co_qualname}"
            cap.executed_symbols.add(sym)
            if self.granularity == "file":
                self.file_sym_accum.add(sym)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["py"].add(rel)
                if is_symlink:
                    frame["taint"].add("dynamic:symlink_code")
                if sym is not None:
                    frame["sym"].add(sym)

    def _rearm_fired_repo_codes(self, count_restart: bool = False) -> None:
        if self.tool_id is None:
            return
        mon = sys.monitoring
        if self.repo_tool_id is not None:
            if self._fired_repo_codes:
                py_start = mon.events.PY_START
                line_ev = mon.events.LINE
                repo_tid = self.repo_tool_id
                armed = self._line_armed_codes
                for cid, code in list(self._fired_repo_codes.items()):
                    mon.set_local_events(
                        repo_tid, code, (py_start | line_ev) if cid in armed else py_start
                    )
                self._fired_repo_codes.clear()
                if count_restart:
                    self.restart_count += 1
        else:
            mon.restart_events()
            if count_restart:
                self.restart_count += 1

    def begin_fixture_setup(self, fixturedef: Any) -> Any:
        if getattr(fixturedef, "scope", "function") == "function":
            return None
        self._rearm_fired_repo_codes(count_restart=False)
        frame: dict[str, set[str]] = {
            "py": set(),
            "sym": set(),
            "taint": set(),
            "assets": set(),
            "dirs": set(),
            "env": set(),
        }
        self._fixture_capture_stack.append(frame)
        return frame

    def end_fixture_setup(self, fixturedef: Any, token: Any) -> None:
        if token is None:
            return
        frame = token
        if self._fixture_capture_stack and self._fixture_capture_stack[-1] is frame:
            self._fixture_capture_stack.pop()
        elif frame in self._fixture_capture_stack:
            self._fixture_capture_stack.remove(frame)
        for outer in self._fixture_capture_stack:
            for k, vals in frame.items():
                outer[k].update(vals)
        fid = id(fixturedef)
        fkey = (
            str(getattr(fixturedef, "argname", "")),
            str(getattr(fixturedef, "baseid", "")),
            str(getattr(fixturedef, "scope", "")),
        )
        self._cached_fixture_caps[fid] = frame
        self._cached_fixture_caps[fkey] = frame
        addfin = getattr(fixturedef, "addfinalizer", None)
        if callable(addfin):

            def _drop_cached(
                _fid: int = fid,
                _fkey: tuple[str, str, str] = fkey,
                _frame: dict[str, set[str]] = frame,
            ) -> None:
                active_cap = self.active
                if active_cap is not None:
                    self._merge_cached_fixtures(active_cap)
                if self._cached_fixture_caps.get(_fid) is _frame:
                    self._cached_fixture_caps.pop(_fid, None)
                if self._cached_fixture_caps.get(_fkey) is _frame:
                    self._cached_fixture_caps.pop(_fkey, None)

            with contextlib.suppress(Exception):
                addfin(_drop_cached)

    def _merge_cached_fixtures(self, cap: _ActiveTestCapture) -> None:
        item = self._active_item
        if item is None or not self._cached_fixture_caps:
            return
        seen_frames: set[int] = set()
        fnames = set(cap.fixtures)
        fnames.update(getattr(item, "fixturenames", ()))
        maps: list[Any] = []
        finfo = getattr(item, "_fixtureinfo", None)
        if finfo is not None:
            n2f = getattr(finfo, "name2fixturedefs", None)
            if isinstance(n2f, dict):
                maps.append(n2f)
        req = getattr(item, "_request", None)
        if req is not None:
            a2f = getattr(req, "_arg2fixturedefs", None)
            if isinstance(a2f, dict):
                maps.append(a2f)
        for mapping in maps:
            for fname in fnames:
                fdefs = mapping.get(fname)
                if not fdefs:
                    continue
                for fdef in fdefs:
                    if getattr(fdef, "scope", "function") == "function":
                        continue
                    fcap = self._cached_fixture_caps.get(id(fdef))
                    if fcap is None and getattr(fdef, "cached_result", None) is not None:
                        fkey = (
                            str(getattr(fdef, "argname", "")),
                            str(getattr(fdef, "baseid", "")),
                            str(getattr(fdef, "scope", "")),
                        )
                        fcap = self._cached_fixture_caps.get(fkey)
                    if fcap is None or id(fcap) in seen_frames:
                        continue
                    seen_frames.add(id(fcap))
                    cap.executed_py_files.update(fcap["py"])
                    cap.executed_symbols.update(fcap["sym"])
                    cap.taint_reasons.update(fcap["taint"])
                    cap.read_assets.update(fcap["assets"])
                    cap.listed_dirs.update(fcap["dirs"])
                    cap.env_vars_read.update(fcap["env"])
                    if self.granularity == "file":
                        self.file_py_accum.update(fcap["py"])
                        self.file_sym_accum.update(fcap["sym"])
                        self.file_taint_accum.update(fcap["taint"])

    def _on_discover_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        rel, is_symlink = self._rel_cached(code.co_filename)
        if self._calls.observe_start(code, _getframe(1), rel is None):
            return None
        if rel is not None:
            cid = id(code)
            self._repo_code_rels[cid] = (code, rel, is_symlink)
            cap = self.active
            if cap is not None:
                self._fired_repo_codes[cid] = code
                self._record_repo_hit(cap, rel, code, is_symlink)
                self._arm_reflect_line_if_needed(code, rel, is_active=True)
            else:
                self._record_import_code_hit(rel, code, is_symlink)
                if not self._arm_reflect_line_if_needed(code, rel, is_active=False):
                    repo_tid = self.repo_tool_id
                    if repo_tid is not None:
                        sys.monitoring.set_local_events(
                            repo_tid, code, sys.monitoring.events.PY_START
                        )
        return sys.monitoring.DISABLE

    def _on_repo_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        cid = id(code)
        entry = self._repo_code_rels.get(cid)
        if entry is not None:
            rel, is_symlink = entry[1], entry[2]
        else:
            rel, is_symlink = self._rel_cached(code.co_filename)
            if rel is not None:
                self._repo_code_rels[cid] = (code, rel, is_symlink)
        cap = self.active
        if cap is None:
            if rel is not None:
                self._record_import_code_hit(rel, code, is_symlink)
            return None
        repo_tid = self.repo_tool_id
        if repo_tid is not None:
            keep_ev = sys.monitoring.events.LINE if cid in self._line_armed_codes else 0
            sys.monitoring.set_local_events(repo_tid, code, keep_ev)
        self._fired_repo_codes[cid] = code
        if rel is not None:
            self._record_repo_hit(cap, rel, code, is_symlink)
        return None

    def _on_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        rel, is_symlink = self._rel_cached(code.co_filename)
        if self._calls.observe_start(code, _getframe(1), rel is None):
            return None
        if rel is not None:
            cap = self.active
            if cap is not None:
                self._record_repo_hit(cap, rel, code, is_symlink)
                self._arm_reflect_line_if_needed(code, rel, is_active=True)
            else:
                self._record_import_code_hit(rel, code, is_symlink)
                self._arm_reflect_line_if_needed(code, rel, is_active=False)
        return sys.monitoring.DISABLE

    def _hypothesis_taint(self, item: Any, markers: list[str]) -> str | None:
        if any(type(marker) is str and marker == "hypothesis" for marker in markers):
            return "dynamic:hypothesis"

        if type(self._item_dict) is not GetSetDescriptorType:
            return "dynamic:hypothesis_marker_unverified"

        # Pytest caches the collected callable in _obj. Read it through Node's
        # native dictionary descriptor so inspection never resolves item.obj.
        # Iterate exact string keys to avoid invoking user-defined equality.
        try:
            for name, func in dict.items(self._item_dict.__get__(item)):
                if type(name) is str and name == "_obj":
                    break
            else:
                return None

            if type(func) is MethodType:
                func = func.__func__
            if type(func) is not FunctionType:
                return "dynamic:hypothesis_marker_unverified"

            for name, value in dict.items(func.__dict__):
                if type(name) is str and name == "is_hypothesis_test":
                    if value is True:
                        return "dynamic:hypothesis"
                    if value is not False:
                        return "dynamic:hypothesis_marker_unverified"
                    break
        except (RuntimeError, TypeError):
            # An attribute dictionary changed during inspection or was unavailable.
            return "dynamic:hypothesis_marker_unverified"
        return None

    def begin_test(self, item: pytest.Item) -> None:
        rel_file = _normalize_repo_rel(item.path, self.root_str, self.root_lower) or str(item.path)
        markers = sorted({m.name for m in item.iter_markers()})
        fixtures = sorted(set(getattr(item, "fixturenames", ())))
        taints: set[str] = set()
        for m in markers:
            if m in self.tainted_markers:
                taints.add(f"marker:{m}")
        for f in fixtures:
            if f in self.tainted_fixtures:
                taints.add(f"fixture:{f}")
        hypothesis_taint = self._hypothesis_taint(item, markers)
        if hypothesis_taint is not None:
            taints.add(hypothesis_taint)

        should_restart = self.granularity in ("test", "symbol") or rel_file != self.last_file_path
        if rel_file != self.last_file_path:
            self.last_file_path = rel_file
            self.file_py_accum.clear()
            self.file_sym_accum.clear()
            self.file_taint_accum.clear()

        self._active_item = item
        self._calls.reset_pending()
        self.active = _ActiveTestCapture(
            nodeid=item.nodeid,
            file_path=rel_file,
            fixtures=fixtures,
            markers=markers,
            taint_reasons=taints,
            start_ns=time.perf_counter_ns(),
        )

        if should_restart:
            self._rearm_fired_repo_codes(count_restart=True)

    def end_test(self, outcome: str) -> None:
        cap = self.active
        self.active = None
        if cap is None:
            self._active_item = None
            return
        self._merge_cached_fixtures(cap)
        self._active_item = None
        self._merge_collection_capture(cap)
        cap.duration_ms = (time.perf_counter_ns() - cap.start_ns) / 1_000_000.0
        cap.outcome = outcome
        exec_py = (
            sorted(self.file_py_accum | cap.executed_py_files)
            if self.granularity == "file"
            else sorted(cap.executed_py_files)
        )
        exec_sym = (
            sorted(self.file_sym_accum | cap.executed_symbols)
            if self.granularity == "file"
            else sorted(cap.executed_symbols)
        )
        taint_reasons = (
            sorted(self.file_taint_accum | cap.taint_reasons)
            if self.granularity == "file"
            else sorted(cap.taint_reasons)
        )
        rec: dict[str, Any] = {
            "nodeid": cap.nodeid,
            "file_path": cap.file_path,
            "outcome": cap.outcome,
            "duration_ms": round(cap.duration_ms, 3),
        }
        if exec_py:
            rec["executed_py_files"] = exec_py
        if exec_sym:
            rec["executed_symbols"] = exec_sym
        if cap.read_assets:
            rec["read_assets"] = sorted(cap.read_assets)
        if cap.listed_dirs:
            rec["listed_dirs"] = sorted(cap.listed_dirs)
        if cap.env_vars_read:
            rec["env_vars_read"] = sorted(cap.env_vars_read)
        if cap.fixtures:
            rec["fixtures"] = cap.fixtures
        if cap.markers:
            rec["markers"] = cap.markers
        if taint_reasons:
            rec["taint_reasons"] = taint_reasons
        self.records.append(rec)

    def flush(self, *, redact_env: bool = False) -> None:
        total_wall_ms = (time.perf_counter_ns() - self.session_start_ns) / 1_000_000.0
        shared_fields = (
            "executed_py_files",
            "executed_symbols",
            "read_assets",
            "listed_dirs",
            "env_vars_read",
            "fixtures",
            "markers",
            "taint_reasons",
        )
        records = [dict(r) for r in self.records]
        if redact_env:
            for record in records:
                if record.pop("env_vars_read", None):
                    taints = set(record.get("taint_reasons", []))
                    taints.add("dynamic:redacted_env_v1")
                    record["taint_reasons"] = sorted(taints)
        if self.enable_audit and _UNVERIFIED_AUDIT_CALLBACK:
            for record in records:
                taints = set(record.get("taint_reasons", []))
                taints.add("dynamic:unverified_audit_callback")
                record["taint_reasons"] = sorted(taints)
        by_file: dict[str, list[int]] = {}
        for idx, rec in enumerate(records):
            fp = rec.get("file_path") or ""
            if fp:
                by_file.setdefault(fp, []).append(idx)
        file_shared: dict[str, dict[str, list[str]]] = {}
        for fp, idxs in sorted(by_file.items()):
            if len(idxs) < 2:
                continue
            shared: dict[str, list[str]] = {}
            for fld in shared_fields:
                first_vals = records[idxs[0]].get(fld)
                if not first_vals:
                    continue
                common = set(first_vals)
                for i in idxs[1:]:
                    vals = records[i].get(fld)
                    if not vals:
                        common.clear()
                        break
                    common.intersection_update(vals)
                    if not common:
                        break
                if common:
                    shared[fld] = sorted(common)
            if not shared:
                continue
            for i in idxs:
                rec = records[i]
                for fld, common_list in shared.items():
                    common_set = set(common_list)
                    rem = [v for v in rec.get(fld, ()) if v not in common_set]
                    if rem:
                        rec[fld] = rem
                    else:
                        rec.pop(fld, None)
            file_shared[fp] = shared

        payload: dict[str, Any] = {
            "schema_version": 2,
            "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
            "monitoring_backend": self.backend,
            "restart_events_calls": self.restart_count,
            "total_wall_ms": round(total_wall_ms, 2),
        }
        if file_shared:
            payload["file_shared"] = file_shared
        payload["tests"] = records
        self.out_path.parent.mkdir(parents=True, exist_ok=True)
        self.out_path.write_text(
            json.dumps(payload, separators=(",", ":")), encoding="utf-8"
        )


_TRACER_KEY: pytest.StashKey[_PyrnTracer] = pytest.StashKey()
_OUTCOME_KEY: pytest.StashKey[list[str]] = pytest.StashKey()


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("pyrn TIA tracer")
    group.addoption(
        "--pyrn-trace-out",
        default=None,
        help="Write PEP 669 sys.monitoring dynamic TIA trace JSON to this path",
    )
    group.addoption(
        "--pyrn-redact-trace-env",
        action="store_true",
        default=False,
        help="Omit environment names from exported traces and rerun affected tests on replay",
    )
    group.addoption(
        "--pyrn-granularity",
        choices=("file", "test", "symbol"),
        default="file",
        help="Restart sys.monitoring one-shot events per test 'file' (low overhead), per 'test', or per 'symbol'",
    )
    group.addoption(
        "--pyrn-trace-symbols",
        action="store_true",
        default=True,
        help="Record per-code-object qualnames (enabled by default for +symbols attestation)",
    )
    group.addoption(
        "--pyrn-no-trace-symbols",
        action="store_true",
        default=False,
        help="Disable per-code-object qualname recording (omits +symbols; fails closed on reflect taints)",
    )
    group.addoption(
        "--pyrn-reflect-lines",
        default=None,
        help="Optional JSON file mapping 'rel::top_sym' to [[start_line, end_line], ...] spans for targeted local LINE tracing",
    )
    group.addoption(
        "--pyrn-no-audit",
        action="store_true",
        default=False,
        help="Disable PEP 578 sys.addaudithook",
    )
    group.addoption(
        "--pyrn-tainted-markers",
        default=None,
        help="Comma-separated pytest marker names treated as non-cacheable taints",
    )
    group.addoption(
        "--pyrn-tainted-fixtures",
        default=None,
        help="Comma-separated pytest fixture names treated as non-cacheable taints (default: live_server)",
    )


def _parse_csv_option(raw: str | None, default: frozenset[str]) -> frozenset[str]:
    if raw is None:
        return default
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def _build_tracer_from_options(
    root: Path,
    out: str,
    granularity: str,
    capture_symbols: bool,
    enable_audit: bool,
    tainted_markers_raw: str | None,
    tainted_fixtures_raw: str | None,
    reflect_lines_opt: str | None,
) -> _PyrnTracer:
    tainted_markers = _parse_csv_option(tainted_markers_raw, _DEFAULT_TAINTED_MARKERS)
    tainted_fixtures = _parse_csv_option(tainted_fixtures_raw, _DEFAULT_TAINTED_FIXTURES)
    reflect_lines_data: dict[str, Any] | None = None
    if reflect_lines_opt:
        reflect_lines_data = json.loads(Path(str(reflect_lines_opt)).read_text(encoding="utf-8"))
    tracer = _PyrnTracer(
        root=root,
        out_path=Path(str(out)),
        granularity=granularity,
        capture_symbols=capture_symbols,
        enable_audit=enable_audit,
        tainted_markers=tainted_markers,
        tainted_fixtures=tainted_fixtures,
        reflect_symbol_lines=reflect_lines_data,
    )
    tracer._reflect_lines_opt = str(reflect_lines_opt or "")
    return tracer


def _norm_root_key(path: Path) -> str:
    return os.path.normcase(os.path.normpath(os.path.realpath(str(path))))


@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(
    early_config: pytest.Config, parser: pytest.Parser, args: list[str]
) -> None:
    if early_config.stash.get(_TRACER_KEY, None) is not None:
        return
    ns = early_config.known_args_namespace
    out = getattr(ns, "pyrn_trace_out", None)
    if not out:
        try:
            parsed_ns = parser.parse_known_args(args)
        except SystemExit:
            return
        out = getattr(parsed_ns, "pyrn_trace_out", None)
        if out:
            ns = parsed_ns
    if not out:
        return
    capture_symbols = bool(getattr(ns, "pyrn_trace_symbols", True)) and not bool(
        getattr(ns, "pyrn_no_trace_symbols", False)
    )
    tracer = _build_tracer_from_options(
        root=Path(str(early_config.rootpath)),
        out=str(out),
        granularity=str(getattr(ns, "pyrn_granularity", "file") or "file"),
        capture_symbols=capture_symbols,
        enable_audit=not bool(getattr(ns, "pyrn_no_audit", False)),
        tainted_markers_raw=getattr(ns, "pyrn_tainted_markers", None),
        tainted_fixtures_raw=getattr(ns, "pyrn_tainted_fixtures", None),
        reflect_lines_opt=getattr(ns, "pyrn_reflect_lines", None),
    )
    tracer.install(extra_plugins=early_config.pluginmanager.get_plugins())
    early_config.stash[_TRACER_KEY] = tracer
    early_config.add_cleanup(lambda: _close_tracer(early_config))


def pytest_configure(config: pytest.Config) -> None:
    out = config.getoption("pyrn_trace_out")
    if not out:
        early = config.stash.get(_TRACER_KEY, None)
        if early is not None:
            early.uninstall()
            del config.stash[_TRACER_KEY]
        return
    capture_symbols = bool(config.getoption("pyrn_trace_symbols")) and not bool(
        config.getoption("pyrn_no_trace_symbols")
    )
    enable_audit = not bool(config.getoption("pyrn_no_audit"))
    reflect_lines_opt = config.getoption("pyrn_reflect_lines")
    final_root = Path(str(config.rootpath))
    existing = config.stash.get(_TRACER_KEY, None)
    if existing is not None:
        existing.out_path = Path(str(out))
        existing.granularity = str(config.getoption("pyrn_granularity"))
        existing.tainted_markers = _parse_csv_option(
            config.getoption("pyrn_tainted_markers"), _DEFAULT_TAINTED_MARKERS
        )
        existing.tainted_fixtures = _parse_csv_option(
            config.getoption("pyrn_tainted_fixtures"), _DEFAULT_TAINTED_FIXTURES
        )
        if (
            _norm_root_key(final_root) != _norm_root_key(existing.root)
            or (enable_audit and not existing.enable_audit)
            or (capture_symbols and not existing.capture_symbols)
            or (str(reflect_lines_opt or "") != existing._reflect_lines_opt)
        ):
            existing.untraced_imports_occurred = True
        existing.enable_audit = enable_audit
        if enable_audit:
            _install_audit_hook()
        if not capture_symbols and existing.granularity != "symbol":
            existing.capture_symbols = False
        existing.backend = existing._format_backend()
        return
    # Plugin loaded after `pytest_load_initial_conftests` (e.g. via `pytest_plugins` inside a
    # `conftest.py`) or `--pyrn-trace-out` was enabled only at configure time: initial conftest
    # imports were NOT observed, so fail closed on verification attestation.
    tracer = _build_tracer_from_options(
        root=final_root,
        out=str(out),
        granularity=str(config.getoption("pyrn_granularity")),
        capture_symbols=capture_symbols,
        enable_audit=enable_audit,
        tainted_markers_raw=config.getoption("pyrn_tainted_markers"),
        tainted_fixtures_raw=config.getoption("pyrn_tainted_fixtures"),
        reflect_lines_opt=reflect_lines_opt,
    )
    tracer.untraced_imports_occurred = True
    tracer.install(extra_plugins=config.pluginmanager.get_plugins())
    config.stash[_TRACER_KEY] = tracer
    config.add_cleanup(lambda: _close_tracer(config))


@pytest.hookimpl(tryfirst=True)
def pytest_collection(session: pytest.Session) -> None:
    tracer = session.config.stash.get(_TRACER_KEY, None)
    if tracer is not None:
        tracer._in_boot_phase = False


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(
    session: pytest.Session, config: pytest.Config, items: list[pytest.Item]
) -> None:
    del session
    tracer = config.stash.get(_TRACER_KEY, None)
    if tracer is None:
        return
    for item in items:
        rel_file = _normalize_repo_rel(item.path, tracer.root_str, tracer.root_lower)
        if rel_file is not None:
            tracer._collected_test_files.add(rel_file)


def _close_tracer(config: pytest.Config) -> None:
    tracer = config.stash.get(_TRACER_KEY, None)
    if tracer is not None:
        del config.stash[_TRACER_KEY]
        tracer.uninstall()
        tracer.flush(redact_env=config.getoption("pyrn_redact_trace_env"))


@pytest.hookimpl(hookwrapper=True)
def pytest_fixture_setup(fixturedef: Any, request: Any) -> Any:
    tracer = request.config.stash.get(_TRACER_KEY, None)
    token = tracer.begin_fixture_setup(fixturedef) if tracer is not None else None
    try:
        yield
    finally:
        if tracer is not None and token is not None:
            tracer.end_fixture_setup(fixturedef, token)


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item: pytest.Item, nextitem: pytest.Item | None) -> Any:
    del nextitem
    tracer = item.config.stash.get(_TRACER_KEY, None)
    if tracer is None:
        yield
        return
    tracer.begin_test(item)
    outcome_holder = ["passed"]
    item.stash[_OUTCOME_KEY] = outcome_holder
    try:
        yield
    finally:
        tracer.end_test(outcome_holder[0])


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> Any:
    del call
    outcome = yield
    report: pytest.TestReport = outcome.get_result()
    holder = item.stash.get(_OUTCOME_KEY, None)
    if holder is not None:
        if report.failed:
            holder[0] = "failed"
        elif report.skipped and holder[0] != "failed":
            holder[0] = "skipped"
