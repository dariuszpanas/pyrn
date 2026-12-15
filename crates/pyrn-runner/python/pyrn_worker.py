#!/usr/bin/env python3
"""Persistent isolated pytest worker controlled by Rust `pyrn-runner` over loopback TCP NDJSON.

Key capabilities:
- Single persistent `pytest.Config` + `pytest.Session` per worker process (amortizes interpreter
  boot, `conftest.py` loading, `django.setup()`, and session fixtures across work units and
  warm daemon runs).
- Incremental per-unit collection via `session.perform_collect(args=...)` with exact pytest 9.x
  parity (markers, fixtures, hooks, parametrization, `unittest.TestCase`, assertion rewriting).
- Session fixture keep-alive across units via `SetupState.teardown_exact(keepalive_sentinel)`.
- BLAKE3-keyed SQLite template snapshot cloning for BOTH:
    1. In-memory `:memory:` Django test DBs (`BaseDatabaseCreation.create_test_db` via
       `sqlite3.Connection.backup()`, plus ~2.5 ms between-unit reset).
    2. File-backed fresh SQLite DBs (`BaseDatabaseCreation.create_test_db` AND fresh empty
       `django.core.management.commands.migrate.Command.handle` calls such as per-test
       owned SQLite fixtures), with strict BLAKE3 `migrations_hash` + runtime settings keying
       and automatic fail-safe fallback.
- Conservative Hybrid Direct Fast-Path for provably pure zero-fixture pytest functions, with
  zero hardcoded repository fixture names and opt-in `.pyrn.toml` `pure_autouse_guards`.
- Optional built-in PEP 669 `sys.monitoring` (`PY_START` + `DISABLE`) + PEP 578
  `sys.addaudithook` + transparent `os._Environ.__getitem__` read proxy emitting
  `pyrn_core::dynamic::DynamicTestTrace` records per test.
- Optional built-in `--cov-sysmon` coverage capture using CPython 3.12 `COVERAGE_CORE=sysmon`
  into per-worker isolated `COVERAGE_FILE` shards (merged once by Rust at run end).
- Per-test `test_start` heartbeats so the Rust supervisor enforces hard watchdogs and exact
  crash/hang attribution with automatic re-queueing of remaining tests.
"""

from __future__ import annotations

import contextlib
import gc as _gc
import io
import json
import os
import socket
import sys
import time
from collections import namedtuple
from pathlib import Path
from types import BuiltinFunctionType, CodeType, FunctionType, GetSetDescriptorType, MemberDescriptorType, MethodType, ModuleType

_FOLLOW_PYTHON_CHILDREN = os.environ.pop("PYRN_FOLLOW_PYTHON_CHILDREN", None) == "1"
if _FOLLOW_PYTHON_CHILDREN:
    import ast as _child_ast
    import hashlib as _child_hashlib
    import subprocess as _child_process

    _CHILD_PYTHON = sys.executable
    _CHILD_RUN = _child_process.run.__code__
    _CHILD_INIT = _child_process.Popen.__init__.__code__
    _CHILD_EXEC = _child_process.Popen._execute_child.__code__
    _CHILD_RESULT = _child_process.CompletedProcess
    _CHILD_COMMAND_LINE = _child_process.list2cmdline
    _CHILD_SHA256 = _child_hashlib.sha256
    _CHILD_FRAME = sys._getframe


# CPython keeps this list in interpreter state. Reassigning the gc module's
# attribute after bootstrap does not replace the list used for collection.
_BOOT_GC_CALLBACKS = vars(_gc).get("callbacks") if type(_gc) is ModuleType else None


def _observed_gc_callbacks_empty() -> bool:
    return type(_BOOT_GC_CALLBACKS) is list and not _BOOT_GC_CALLBACKS


# Built-in pytest-django / pytest autouse guards that are strict no-ops for pure tests in modules
# that do not import/touch Django mail, sites, urlconf, or templates.
# NOTE: Module origin (`pytest_django.*` / `_pytest.*`) is ALWAYS verified at runtime so a
# user-defined fixture in any repo's conftest.py can NEVER be elided by name collision.
_ELIDABLE_BUILTIN_AUTOUSE = frozenset(
    {
        "_dj_autoclear_mailbox",
        "_django_clear_site_cache",
        "_django_db_marker",
        "_django_isolate_apps",
        "_django_set_urlconf",
        "_django_setup_unittest",
        "_fail_for_invalid_template_variable",
        "_live_server_helper",
        "_template_string_if_invalid_marker",
        "django_db_blocker",
        "django_test_environment",
        "monkeypatch",
        "request",
    }
)

_UNSAFE_FAST_PATH_MODULE_TOKENS = (
    "django.core.mail",
    "override_settings",
    "modify_settings",
    "django.contrib.sites",
    "set_urlconf",
    "django.template",
)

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
_DIRECTORY_AUDIT_EVENTS = frozenset(
    {"os.listdir", "os.scandir", "glob.glob", "glob.glob/2", "pathlib.Path.glob", "pathlib.Path.rglob"}
)
_AUDIT_EVENTS = (
    frozenset({"open", "sqlite3.connect"})
    | _DIRECTORY_AUDIT_EVENTS
    | _SOCKETPAIR_EXEMPT_EVENTS
    | _CTYPES_INIT_EXEMPT_EVENTS
    | _DIRECT_TAINT_AUDIT_EVENTS
)

# Ephemeral per-worker isolation env vars MUST be excluded from `env_vars_read` so two workers
# with distinct sandbox temp dirs/port ranges produce identical CAS cache keys.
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
        "RUNNER_PROTO_WORKER_ID",
        "RUNNER_PROTO_PORT_START",
        "RUNNER_PROTO_PORT_END",
        "DJANGO_LIVE_TEST_SERVER_ADDRESS",
        "COVERAGE_FILE",
        "COVERAGE_CORE",
        "COV_CORE_SOURCE",
        "COV_CORE_CONFIG",
        "COV_CORE_DATAFILE",
    }
)


class _DevNullStream(io.StringIO):
    """Constant-memory sink for pytest's internal TerminalReporter output."""

    def write(self, s: str) -> int:
        return len(s)

    def writelines(self, lines: Any) -> None:
        return None


def _sanitize_surrogates(obj: Any) -> Any:
    """Replace lone UTF-16 surrogates so JSON encodes cleanly to strict UTF-8 for Rust serde_json."""
    if isinstance(obj, str):
        return obj.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(obj, dict):
        return {
            (_sanitize_surrogates(k) if isinstance(k, str) else k): _sanitize_surrogates(v)
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_sanitize_surrogates(v) for v in obj]
    if isinstance(obj, tuple):
        return tuple(_sanitize_surrogates(v) for v in obj)
    return obj


class _JsonChannel:
    """Line-delimited JSON channel over a dedicated loopback TCP socket."""

    def __init__(self, host: str, port: int) -> None:
        self._sock = socket.create_connection((host, port), timeout=30.0)
        self._sock.settimeout(None)
        try:
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        self._rfile = self._sock.makefile("r", encoding="utf-8", newline="\n")
        self._wfile = self._sock.makefile("wb")

    def send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        try:
            encoded = (line + "\n").encode("utf-8")
        except UnicodeEncodeError:
            line = json.dumps(
                _sanitize_surrogates(payload),
                separators=(",", ":"),
                ensure_ascii=False,
            )
            encoded = (line + "\n").encode("utf-8", errors="replace")
        self._wfile.write(encoded)
        self._wfile.flush()

    def recv(self) -> dict[str, Any] | None:
        line = self._rfile.readline()
        if not line:
            return None
        return json.loads(line)

    def close(self) -> None:
        for handle in (self._wfile, self._rfile, self._sock):
            try:
                handle.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Dynamic PEP 669 + PEP 578 + transparent os.environ read-proxy tracer
# ---------------------------------------------------------------------------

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

    - Normal in-repo paths (no symlink traversed) return `(rel, False)`.
    - Paths aliased solely through a symlinked project root (e.g. macOS `/var` -> `/private/var`)
      where the lexical and real relative paths match return `(real_rel, False)`.
    - Any symlink where lexical and canonical repo-relative paths diverge (including in-repo
      `__editable__.*` symlinks, `active.json -> a.json`, out-of-repo junctions such as
      `linked_pkg -> ../ext_linked`, or external symlinks pointing into the repo) returns
      `is_symlink=True` (preserving the lexical in-repo path when present) so retargeting a
      symlink can never serve a stale cached result.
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
    """Return normalized `<venv>/src/` prefixes for editable VCS checkouts inside virtualenvs.

    `pip install -e git+...` installs editable checkouts under `<venv>/src/<pkg>/`.
    Reads of non-code data files there MUST still trigger `dynamic:external_file_read`
    even though the surrounding `sys.prefix` / `.venv` directory is otherwise benign.
    """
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


def _build_benign_external_prefixes(
    root: Path, extra_dirs: tuple[str, ...] = ()
) -> tuple[str, ...]:
    """Build normalized directory prefixes whose reads do not taint CAS caching."""
    import site
    import sysconfig
    import tempfile

    candidates: list[str] = [
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        os.path.dirname(os.__file__),
        str(Path(__file__).resolve().parent),
        str(root / ".venv"),
        str(root / ".git"),
        str(root / ".pytest_cache"),
        *extra_dirs,
    ]
    with contextlib.suppress(Exception):
        candidates.append(tempfile.gettempdir())
    for env_k in ("TMP", "TEMP", "TMPDIR", "PYTHONPYCACHEPREFIX"):
        val = os.environ.get(env_k)
        if val:
            candidates.append(val)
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
    root_norm_prefix: tuple[str, str] | None = None,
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
    if root_norm_prefix is not None:
        root_norm, root_prefix = root_norm_prefix
    else:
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
        frame = sys._getframe(2)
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
        frame = sys._getframe(2)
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


_WORKER_SELF_FILE = os.path.normcase(os.path.normpath(os.path.abspath(__file__)))
_WORKER_MODULE_CODE = sys._getframe().f_code if hasattr(sys, "_getframe") else None
_CALLER_CACHE_MISS: Any = object()


def _repo_caller_rel(
    root_str: str,
    root_lower: str,
    real_root_str: str = "",
    real_root_lower: str = "",
    raw_root_str: str = "",
    raw_root_lower: str = "",
    caller_cache: dict[str, str | None] | None = None,
) -> str | None:
    """Return the repo-relative path of the innermost repo frame, or None for pytest/importlib internals."""
    try:
        frame = sys._getframe(2)
    except ValueError:
        return None
    rr_str = real_root_str or root_str
    rr_lower = real_root_lower or root_lower
    depth = 0
    while frame is not None and depth < 32:
        fname = frame.f_code.co_filename
        if fname:
            if fname.startswith("<frozen importlib") or fname.startswith("<frozen zipimport"):
                return None
            if not fname.startswith("<"):
                cached = (
                    caller_cache.get(fname, _CALLER_CACHE_MISS)
                    if caller_cache is not None
                    else _CALLER_CACHE_MISS
                )
                if cached is _CALLER_CACHE_MISS:
                    norm_f = os.path.normcase(os.path.normpath(fname))
                    if norm_f == _WORKER_SELF_FILE:
                        cached = ""
                    else:
                        rel, _ = _normalize_trace_repo_rel(
                            fname,
                            root_str,
                            root_lower,
                            rr_str,
                            rr_lower,
                            raw_root_str,
                            raw_root_lower,
                        )
                        cached = rel
                    if (
                        caller_cache is not None
                        and os.path.isabs(fname)
                        and len(caller_cache) < 16384
                    ):
                        caller_cache[fname] = cached
                if cached != "":
                    if cached is not None:
                        return cached
                    mod_name = frame.f_globals.get("__name__", "") if frame.f_globals else ""
                    if isinstance(mod_name, str) and (
                        mod_name == "_pytest"
                        or mod_name.startswith("_pytest.")
                        or mod_name == "pluggy"
                        or mod_name.startswith("pluggy.")
                        or mod_name == "iniconfig"
                        or mod_name.startswith("iniconfig.")
                    ):
                        return None
        frame = frame.f_back
        depth += 1
    return None


_CHILD_LAUNCHER = "d1b0c43e06d4a92e52f2f9997d64b56bf47ed6a0991350ba2b434dedcf467f4d"
_CHILD_EVENTS = frozenset((
    "subprocess.Popen", "_winapi.CreateProcess", "_posixsubprocess.fork_exec", "os.posix_spawn",
))


def _literal_child_parent(tracer, cap, caller, mode, argv):
    """Bind the observed invocation to one direct, literal test call."""
    ast = _child_ast
    parent = tracer.root / cap.file_path
    if (Path.cwd() != tracer.root or parent.resolve(strict=True) != parent
            or Path(caller.f_code.co_filename).resolve(strict=True) != parent
            or parent.stat().st_size > 65536):
        return None
    source = parent.read_bytes()
    body = ast.parse(source).body
    if len(body) != 2 or not isinstance(body[0], ast.ImportFrom):
        return None
    imp, test = body
    if (imp.module != "pyrn.child" or imp.level or len(imp.names) != 1
            or imp.names[0].name != mode or imp.names[0].asname
            or not isinstance(test, ast.FunctionDef) or test.decorator_list
            or test.name != caller.f_code.co_name or cap.nodeid != cap.file_path + "::" + test.name
            or test.args.args or test.args.posonlyargs or test.args.kwonlyargs
            or test.args.vararg or test.args.kwarg or test.returns or len(test.body) < 2):
        return None
    assign, *checks = test.body
    if (not isinstance(assign, ast.Assign) or len(assign.targets) != 1
            or not isinstance(assign.targets[0], ast.Name)):
        return None
    call = assign.value
    if (not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name)
            or call.func.id != mode or not call.args or len(call.args) > 17
            or not all(isinstance(arg, ast.Constant) and type(arg.value) is str for arg in call.args)
            or any(kw.arg != "check" or not isinstance(kw.value, ast.Constant)
                   or type(kw.value.value) is not bool for kw in call.keywords)):
        return None
    entry, *args = [arg.value for arg in call.args]
    if mode == "run_module":
        entry = entry.replace(".", "/") + ".py"
    if [entry, *args] != argv[9:]:
        return None
    for stmt in checks:
        if not isinstance(stmt, ast.Assert) or stmt.msg is not None:
            return None
        for n in ast.walk(stmt.test):
            if isinstance(n, ast.Name) and n.id != assign.targets[0].id:
                return None
            if isinstance(n, ast.Attribute) and n.attr not in ("stdout", "stderr", "returncode", "strip"):
                return None
            if isinstance(n, ast.Call) and (
                not isinstance(n.func, ast.Attribute) or n.func.attr != "strip" or n.args or n.keywords
            ):
                return None
            if not isinstance(n, (
                ast.Compare, ast.Eq, ast.NotEq, ast.In, ast.NotIn, ast.Load, ast.Attribute,
                ast.Name, ast.Constant, ast.Call,
            )):
                return None
    return _CHILD_SHA256(source).hexdigest()


class _ChildLaunch:
    """Pair one audited Popen with the corresponding subprocess.run return."""

    def __init__(self, tracer, cap, frame, args):
        self.proof = None
        self.native = None
        run = frame.f_back.f_back
        helper = run.f_back
        if (frame.f_code is not _CHILD_EXEC or frame.f_back.f_code is not _CHILD_INIT
                or run.f_code is not _CHILD_RUN or helper.f_globals.get("__name__") != "pyrn.child"
                or helper.f_code.co_name != "run_script" or args[3] is not None
                or args[2] != ("." if os.name == "posix" else None)):
            raise ValueError()
        argv = run.f_locals["popenargs"][0]
        if (type(argv) is not list or not 10 <= len(argv) <= 26 or not all(type(a) is str for a in argv)
                or argv[:7] != [_CHILD_PYTHON, "-I", "-S", "-B", "-X", "utf8", "-c"]
                or len(argv[7]) > 16384 or _CHILD_SHA256(argv[7].encode()).hexdigest() != _CHILD_LAUNCHER
                or len(argv[8]) != 24 or not argv[8].isascii() or not os.path.isabs(_CHILD_PYTHON)):
            raise ValueError()
        if os.name == "nt":
            if args[0] is not None or args[1] != _CHILD_COMMAND_LINE(argv):
                raise ValueError()
        elif args[0] != _CHILD_PYTHON or type(args[1]) is not list or args[1] != argv:
            raise ValueError()
        mode = "run_script"
        caller = helper.f_back
        if caller.f_globals is helper.f_globals and caller.f_code.co_name == "run_module":
            mode = "run_module"
            caller = caller.f_back
        self.parent_digest = _literal_child_parent(tracer, cap, caller, mode, argv)
        if self.parent_digest is None:
            raise ValueError()
        self.entry = argv[9]
        self.prefix = b"\x1epyrn:" + argv[8].encode("ascii") + b":"
        self.launch_frame = id(frame)
        self.run_frame = id(run)
        tracer._arm_metadata_root_code(_CHILD_RUN, sys.monitoring.events.PY_RETURN)

    def finish(self, cap, frame, result):
        if (self.run_frame != id(frame) or type(result) is not _CHILD_RESULT
                or result.returncode != 0 or type(result.stderr) is not bytes
                or len(result.stderr) > 4096 or not result.stderr.startswith(self.prefix)
                or (os.name == "nt" and self.native != "_winapi.CreateProcess")):
            return
        data = result.stderr[len(self.prefix):]
        inputs = json.loads(data)
        if (type(inputs) is not dict or not 1 <= len(inputs) <= 9 or self.entry not in inputs
                or not all(type(digest) is str and len(digest) == 64 for digest in inputs.values())):
            return
        cap.read_assets.update(inputs)
        self.proof = {
            "version": 1, "entry": self.entry, "parent_sha256": self.parent_digest,
            "inputs": inputs, "manifest_sha256": _CHILD_SHA256(data).hexdigest(),
        }


class _ActiveTestCapture:
    __slots__ = (
        "nodeid",
        "file_path",
        "executed_py_files",
        "executed_symbols",
        "read_assets",
        "boot_absent_assets",
        "listed_dirs",
        "module_finders",
        "run_module_source",
        "child_launch",
        "metadata_inventory_dirs",
        "metadata_root_absent",
        "env_vars_read",
        "taint_reasons",
        "fixtures",
        "markers",
        "start_ns",
    )

    def __init__(
        self,
        nodeid: str,
        file_path: str,
        fixtures: list[str],
        markers: list[str],
        taint_reasons: set[str],
        start_ns: int,
    ) -> None:
        self.nodeid = nodeid
        self.file_path = file_path
        self.executed_py_files: set[str] = set()
        self.executed_symbols: set[str] = set()
        self.read_assets: set[str] = set()
        self.boot_absent_assets: set[str] = set()
        self.listed_dirs: set[str] = set()
        self.module_finders: set[str] = set()
        self.run_module_source: str | None = None
        self.child_launch: _ChildLaunch | None = None
        self.metadata_inventory_dirs: set[str] = set()
        self.metadata_root_absent = False
        self.env_vars_read: set[str] = set()
        self.taint_reasons = taint_reasons
        self.fixtures = fixtures
        self.markers = markers
        self.start_ns = start_ns


class _CollectionCapture:
    __slots__ = (
        "read_assets", "listed_dirs", "unowned_dirs", "metadata_inventory_dirs", "finder_dirs",
        "metadata_root_absent", "env_vars_read", "taint_reasons",
    )

    def __init__(self) -> None:
        self.read_assets: set[str] = set()
        self.listed_dirs: set[str] = set()
        self.unowned_dirs: dict[str, int] = {}
        self.finder_dirs: set[str] = set()
        self.metadata_inventory_dirs: set[str] = set()
        self.metadata_root_absent = False
        self.env_vars_read: set[str] = set()
        self.taint_reasons: set[str] = set()


class _ImportCapture(_CollectionCapture):
    __slots__ = ("executed_symbols",)

    def __init__(self) -> None:
        super().__init__()
        self.executed_symbols: set[str] = set()

    def merge_into(
        self, target: _ImportCapture | _ActiveTestCapture, capture_symbols: bool
    ) -> None:
        target.read_assets.update(self.read_assets)
        target.listed_dirs.update(self.listed_dirs)
        target.metadata_inventory_dirs.update(self.metadata_inventory_dirs)
        target.metadata_root_absent |= self.metadata_root_absent
        target.env_vars_read.update(self.env_vars_read)
        target.taint_reasons.update(self.taint_reasons)
        if capture_symbols:
            target.executed_symbols.update(self.executed_symbols)


class _ImportCaptures:
    """Persistent import evidence from modules already loaded in this worker."""

    def __init__(self) -> None:
        self._modules: dict[str, _ImportCapture] = {}
        self._tests: dict[str, _ImportCapture] = {}
        self._module_revision = object()
        self._shared: tuple[object | None, _ImportCapture] = (None, _ImportCapture())

    def record(self, path: str, field: str, value: str) -> None:
        capture = self._modules.get(path)
        shared = capture is not None
        if capture is None:
            capture = self._tests.get(path)
            if capture is None:
                shared = not _looks_like_test_rel(path)
                captures = self._modules if shared else self._tests
                capture = captures.setdefault(path, _ImportCapture())
        if field == "metadata_root_absent":
            if not capture.metadata_root_absent:
                capture.metadata_root_absent = True
                if shared:
                    self._module_revision = object()
            return
        values = getattr(capture, field)
        if value not in values:
            values.add(value)
            if shared:
                self._module_revision = object()

    def discard(self, path: str) -> None:
        self._tests.pop(path, None)
        if self._modules.pop(path, None) is not None:
            self._module_revision = object()

    def merge_into(self, target: _ActiveTestCapture, capture_symbols: bool) -> None:
        revision = self._module_revision
        summarized_revision, common = self._shared
        if summarized_revision is not revision:
            common = _ImportCapture()
            for capture in list(self._modules.values()):
                capture.merge_into(common, capture_symbols=True)
            # Keep the revision from before the merge so any observation added
            # by another thread during the merge invalidates the next lookup.
            self._shared = (revision, common)
        common.merge_into(target, capture_symbols)

        # Inherit test-module reads only from this file or a test file the case
        # actually entered, such as a helper imported from a sibling module.
        for path in target.executed_py_files | {target.file_path}:
            capture = self._tests.get(path)
            if capture is not None:
                capture.merge_into(target, capture_symbols)


_ACTIVE_TRACER: _WorkerTracer | None = None
_COLLECTION_ASSET_OBSERVER: _WorkerTracer | None = None
_EARLY_PYTEST_ASSET_OBSERVER: _EarlyPytestAssets | None = None
_AUDIT_HOOK_ATTEMPTED = False
_AUDIT_HOOK_INSTALLED = False
_UNVERIFIED_AUDIT_CALLBACK = False
_PENDING_FORK_AUDIT_CALL: tuple[Any, int, Any] | None = None
_FORK_AUDIT_GUARD: Any = None
_AUDIT_HOOK_PROBE: object | None = None
_AUDIT_HOOK_PROBE_EVENT = "pyrn.worker.audit_probe"
_ENVIRON_HOOK_INSTALLED = False
_ORIG_ENVIRON_GETITEM: Any = None
_ORIG_ENVIRON_ITER: Any = None
_ORIG_ENVIRON_COPY: Any = None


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
    tracer: _WorkerTracer,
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
            tracer._caller_filename_cache,
        )
        if caller_rel is not None:
            col_cap.taint_reasons.add(reason)
            tracer.record_import_taint(caller_rel, reason)


def _record_audit_external_taint(
    tracer: _WorkerTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
) -> None:
    _record_audit_taint(tracer, cap, col_cap, "dynamic:external_file_read")


def _record_audit_asset_path(
    tracer: _WorkerTracer,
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
            tracer._root_norm_prefix,
        ):
            tracer._add_cap_taint(cap, "dynamic:external_file_read")
    elif col_cap is not None:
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
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
                tracer._caller_filename_cache,
            )
            if caller_rel is not None:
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
            tracer.benign_external_prefixes,
            tracer.non_benign_venv_src_prefixes,
            tracer._root_norm_prefix,
        ):
            _record_audit_external_taint(tracer, None, col_cap)
    return False


_UNVERIFIED_DIRECTORY_PATH_TAINT = "dynamic:unverified_directory_path"


def _record_directory_error(
    tracer: _WorkerTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
) -> None:
    # An fd or an unresolvable path in a plugin may refer to any checkout directory.
    if cap is None and col_cap is not None and _custom_collection_hook_active(tracer):
        tracer._retained_collection_cap.taint_reasons.add(_UNVERIFIED_DIRECTORY_PATH_TAINT)
    _record_audit_external_taint(tracer, cap, col_cap)


def _record_audit_dir_path(
    tracer: _WorkerTracer,
    cap: _TestCapture | None,
    col_cap: _CollectionCapture | None,
    path_arg: str,
    event: str | None = None,
) -> None:
    # A proof must refer to the path that the OS enumerates. The shared trace
    # normalizer folds backslashes and parent traversal, and JSON trace strings
    # must be representable in Rust.
    slash_path = path_arg.replace(os.sep, "/")
    unverified = (
        "\\" in slash_path
        or ".." in slash_path.split("/")
        or path_arg.startswith("<")
        or (not path_arg.isascii() and any(0xD800 <= ord(ch) <= 0xDFFF for ch in path_arg))
    )
    rel, is_symlink = (
        (None, False)
        if unverified
        else _normalize_trace_repo_rel(
            path_arg,
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
            allow_root=True,
        )
    )
    if rel is None and not unverified:
        if not _is_benign_external_path(
            path_arg,
            tracer.root_str,
            tracer.root_lower,
            tracer.benign_external_prefixes,
            tracer.non_benign_venv_src_prefixes,
            tracer._root_norm_prefix,
        ):
            _record_directory_error(tracer, cap, col_cap)
        return

    taint = None
    if unverified:
        taint = _UNVERIFIED_DIRECTORY_PATH_TAINT
    elif is_symlink:
        taint = "dynamic:symlink_read"
    if cap is not None:
        call = tracer._pending_module
        if (
            call is not None and call.cap is cap and call.audited is None
            and rel and rel != "." and taint is None and event == "os.listdir"
            and call.source.startswith(rel + "/") and call.scan.pending is not None
        ):
            # A normal scan of the same path still wins. An interrupted scan
            # cannot retire its count and an incomplete call stays reflective.
            call.unowned_dirs[rel] = call.unowned_dirs.get(rel, 0) + 1
            call.finder_dirs.add(rel)
            with contextlib.suppress(Exception):
                call.scan.audit(call.scan.get_frame(2), cap, rel, event, path_arg, call)
            return
        if rel is not None:
            tracer._add_cap_dir(cap, rel)
        if taint is not None:
            tracer._add_cap_taint(cap, taint)
    elif col_cap is not None:
        caller_rel = _repo_caller_rel(
            tracer.root_str,
            tracer.root_lower,
            tracer.real_root_str,
            tracer.real_root_lower,
            tracer.raw_root_str,
            tracer.raw_root_lower,
            tracer._caller_filename_cache,
        )
        if caller_rel is not None:
            if rel is not None:
                col_cap.listed_dirs.add(rel)
                tracer.record_import_dir(caller_rel, rel)
            if taint is not None:
                col_cap.taint_reasons.add(taint)
                tracer.record_import_taint(caller_rel, taint)
        elif _custom_collection_hook_active(tracer):
            # Pluggy also enumerates entry points while registering plugins.
            # Keep its own distribution search on the framework path. An
            # actual scan by the hook (even on the same stack) stays broad.
            if (
                rel == "." and taint is None and path_arg == str(tracer.root)
                and not tracer._metadata_root_boot_watch and tracer._entrypoint_lookup is not None
            ):
                with contextlib.suppress(Exception):
                    if tracer._entrypoint_lookup(event):
                        return
            # A plugin can keep DirEntry data in pytestconfig or module state.
            # Its scan matters even if no test also looks up metadata here.
            retained = tracer._retained_collection_cap
            scan = tracer._stock_directory_monitor
            if (
                rel is not None and rel != "." and taint is None and event == "os.listdir"
                and scan is not None and scan.pending is not None
            ):
                # Charge the listing to the whole session before checking it.
                # A failed or interrupted call leaves the ordinary veto intact.
                retained.unowned_dirs[rel] = retained.unowned_dirs.get(rel, 0) + 1
                retained.finder_dirs.add(rel)
                with contextlib.suppress(Exception):
                    scan.audit(scan.get_frame(2), col_cap, rel, event, path_arg, retained)
                return
            if rel is not None:
                retained.listed_dirs.add(rel)
            if taint is not None:
                retained.taint_reasons.add(taint)
        elif rel is not None and rel != "." and tracer._metadata_root_guard is not None:
            # Count every veto immediately. Only a verified return may retire
            # its own observation, even if another reader used the same path.
            col_cap.unowned_dirs[rel] = col_cap.unowned_dirs.get(rel, 0) + 1
            scan = tracer._stock_directory_monitor
            if scan is not None and scan.scandir is not None and taint is None and event is not None:
                with contextlib.suppress(Exception):
                    scan.audit(scan.get_frame(2), col_cap, rel, event, path_arg)


def _glob_wildcard_dir_probe(target_path: str) -> str:
    parts = target_path.replace(os.sep, "/").split("/")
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


_SIGNATURE_MONITOR_EPOCH = 0
_MAX_EARLY_PYTEST_ASSETS = 1024


def _is_confirmed_absent_boot_read(path: str, flags: object) -> bool:
    # The audit event precedes the open. An open that can create or truncate the
    # file is not evidence of a read of an absent file.
    if type(flags) is not int or flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC):
        return False
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        pass
    return False


def _audit_open_path(args: tuple[Any, ...]) -> str | None:
    path_arg = args[0] if args else None
    if not isinstance(path_arg, (str, bytes, os.PathLike)):
        return None
    path = path_arg if isinstance(path_arg, str) else os.fsdecode(path_arg)
    if (
        not path
        or path.startswith("<")
        or path.endswith(".pyc")
        or (sys.platform == "win32" and len(path) >= 4 and path[-4:].lower() == ".pyc")
    ):
        return None
    return path


def _is_boot_site_asset(path: str, is_symlink: bool, tracer: _WorkerTracer) -> bool:
    asset_path = os.path.normpath(os.path.join(tracer.real_root_str, path))
    return not is_symlink and any(
        _is_under_dir(asset_path, site_dir) for site_dir in tracer.boot_site_dirs
    )


class _EarlyPytestAssets:
    """Collect read witnesses before the main tracer can import pytest types."""

    def __init__(self, project_root: Path, raw_root: Path) -> None:
        root = os.path.join(str(project_root), "")
        raw = os.path.join(str(raw_root), "")
        self._roots = (root, root.lower(), root, root.lower(), raw, raw.lower())
        self._read_assets: dict[str, bool] = {}
        self._absent_assets: set[str] = set()
        self._uncertain = False

    def record_open(self, args: tuple[Any, ...]) -> None:
        if self._uncertain:
            return
        try:
            path = _audit_open_path(args)
        except (TypeError, ValueError):
            self._uncertain = True
            return
        if path is None:
            return
        mode = args[1] if len(args) > 1 else None
        flags = args[2] if len(args) > 2 else None
        if type(flags) is int and flags & (os.O_WRONLY | os.O_RDWR) == os.O_WRONLY:
            return
        if not isinstance(mode, str) and not os.path.isabs(path):
            # The os.open audit event does not expose dir_fd.
            self._uncertain = True
            return
        rel, is_symlink = _normalize_trace_repo_rel(path, *self._roots)
        if rel is None:
            return
        absent = not is_symlink and _is_confirmed_absent_boot_read(path, flags)
        already_recorded = rel in (self._absent_assets if absent else self._read_assets)
        if not already_recorded and len(self._read_assets) + len(self._absent_assets) >= _MAX_EARLY_PYTEST_ASSETS:
            self._uncertain = True
            return
        if absent:
            self._absent_assets.add(rel)
        else:
            self._read_assets[rel] = is_symlink or self._read_assets.get(rel, False)

    def merge_into(self, tracer: _WorkerTracer) -> bool:
        """Transfer inputs and report state the daemon must avoid retaining."""
        cap = tracer._boot_collect_cap
        needs_fresh_worker = self._uncertain
        if self._uncertain:
            cap.taint_reasons.add("dynamic:external_file_read")
        for rel, is_symlink in self._read_assets.items():
            if _is_boot_site_asset(rel, is_symlink, tracer):
                continue
            needs_fresh_worker = True
            tracer._fixture_sources.discard(rel)
            cap.read_assets.add(rel)
            if is_symlink:
                cap.taint_reasons.add("dynamic:symlink_read")
        tracer._boot_absent_assets.update(
            rel for rel in self._absent_assets if not _is_boot_site_asset(rel, False, tracer)
        )
        return needs_fresh_worker


def _install_audit_hook() -> None:
    global _AUDIT_HOOK_ATTEMPTED, _AUDIT_HOOK_INSTALLED, _AUDIT_HOOK_PROBE
    if _AUDIT_HOOK_ATTEMPTED:
        return
    _AUDIT_HOOK_ATTEMPTED = True
    _AUDIT_HOOK_PROBE = object()
    try:
        # An existing hook can veto registration with a RuntimeError that CPython
        # suppresses. Require a receipt from our own hook before trusting audit reads.
        sys.addaudithook(_audit_hook)
        sys.audit(_AUDIT_HOOK_PROBE_EVENT, _AUDIT_HOOK_PROBE)
    except Exception:
        _AUDIT_HOOK_INSTALLED = False
    finally:
        _AUDIT_HOOK_PROBE = None


@contextlib.contextmanager
def _capture_early_pytest_assets(observer: _EarlyPytestAssets | None) -> Any:
    global _EARLY_PYTEST_ASSET_OBSERVER
    if observer is not None:
        _install_audit_hook()
        _EARLY_PYTEST_ASSET_OBSERVER = observer
    try:
        yield
    finally:
        _EARLY_PYTEST_ASSET_OBSERVER = None


def _fork_audit_verifier() -> Any:
    """Recognize filelock's event filter without replacing the interpreter's audit API."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None
    import _sha2
    import _thread
    import marshal

    register, get_frame, get_ident = sys.addaudithook, sys._getframe, _thread.get_ident
    sha256, dump_code = _sha2.sha256, marshal.dumps
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (register, sys, "addaudithook"), (get_frame, sys, "_getframe"),
            (get_ident, _thread, "get_ident"), (sha256, _sha2, "sha256"), (dump_code, marshal, "dumps"),
        )
    ):
        return None

    native_type, text, mapping, native_len, native_any = type, str, dict, len, any
    base, frozen = object, frozenset

    def idle_fork_state(state: Any) -> bool:
        # The active test already receives dynamic:os.fork (or the equivalent).
        # Verify the hook can only read ordinary, empty lock tables. A descriptor,
        # an opaque lookup or a possible call to RuntimeError invalidates the run.
        cls = native_type(state)
        if native_type(cls) is not native_type or cls.__bases__ != (base,):
            return False
        members = cls.__dict__
        if native_any(name in members for name in ("__getattribute__", "__getattr__", "transitions", "fork_owner_depths")):
            return False
        descriptor = members.get("__dict__")
        if native_type(descriptor) is not GetSetDescriptorType or descriptor.__objclass__ is not cls:
            return False
        fields = descriptor.__get__(state)
        if native_type(fields) is not mapping or native_any(native_type(k) is not text for k in fields):
            return False
        for key in ("transitions", "fork_owner_depths"):
            table = fields.get(key)
            if native_type(table) is not mapping or table:
                return False
        return True

    def verify(fn: Any) -> Any:
        # Reviewed CPython 3.12 _audit_fork_safety from filelock 4.3.1 and 4.5.0.
        # Include the complete code object, normalizing just its location.
        if native_type(fn) is not FunctionType:
            return None
        original = fn.__code__
        code = original.replace(co_filename="", co_firstlineno=0)
        if sha256(dump_code(code, 2)).hexdigest() != "d51ac19941a630c617df297c28dd47629034fe2b9b12c7f35f83406487082813":
            return None
        defaults = fn.__kwdefaults__
        if native_type(defaults) is not mapping or native_any(native_type(k) is not text for k in defaults):
            return None
        events, state = defaults.get("_fork_events"), defaults.get("_state")
        if (
            native_type(events) is not frozen or native_any(native_type(e) is not text for e in events)
            or events != {"os.fork", "os.forkpty"} or defaults.get("_get_ident") is not get_ident
            or not idle_fork_state(state)
        ):
            return None

        def unchanged(event: str, args: tuple[Any, ...]) -> bool:
            # CPython audits code and default rebinding, but in-place edits and
            # __cantrace__ changes can be transient. Check before every dispatch.
            # Reading fn.__kwdefaults__ here would itself emit an audit event.
            if native_type(event) is not text or native_len(defaults) != 3:
                return False
            if event in ("object.__setattr__", "object.__delattr__") and args and args[0] is fn:
                return False
            attrs = fn.__dict__
            if native_type(attrs) is not mapping or attrs:
                return False
            for key in defaults:
                if native_type(key) is not text:
                    return False
            if (
                defaults.get("_fork_events") is not events or defaults.get("_state") is not state
                or defaults.get("_get_ident") is not get_ident
            ):
                return False
            if event in events or event == "_posixsubprocess.fork_exec":
                return _ACTIVE_TRACER is not None and _ACTIVE_TRACER.active is not None and idle_fork_state(state)
            return True

        if fn.__code__ is not original or fn.__kwdefaults__ is not defaults:
            return None
        return unchanged if unchanged("", ()) else None

    return register, get_frame, verify


_FORK_AUDIT_VERIFIER = None
with contextlib.suppress(Exception):
    _FORK_AUDIT_VERIFIER = _fork_audit_verifier()


def _clear_fork_audit_call(_code: Any, _offset: int, _callee: Any, _arg: Any) -> None:
    global _PENDING_FORK_AUDIT_CALL
    _PENDING_FORK_AUDIT_CALL = None


def _fixture_source_loader() -> Any:
    """Recognize the actual CPython source-loader stack, never just a .py suffix."""
    try:
        from importlib.machinery import SourceFileLoader

        codes = (
            SourceFileLoader.get_data.__code__,
            SourceFileLoader.get_code.__code__,
            SourceFileLoader.exec_module.__code__,
        )
        get_frame = sys._getframe
        if type(get_frame) is not BuiltinFunctionType or any(
            code.co_filename != "<frozen importlib._bootstrap_external>" for code in codes
        ):
            return None
    except (AttributeError, ImportError):
        return None

    def matches(path: Any) -> bool:
        try:
            frame = get_frame(2)
            loader = frame.f_locals.get("self")
            if type(loader) is not SourceFileLoader or type(path) is not str or type(loader.path) is not str:
                return False
            if loader.path != path:
                return False
            for code in codes:
                if frame.f_code is not code or frame.f_locals.get("self") is not loader:
                    return False
                frame = frame.f_back
            return True
        except Exception:
            return False

    return matches


_FIXTURE_SOURCE_LOADER = _fixture_source_loader()


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    global _AUDIT_HOOK_INSTALLED, _UNVERIFIED_AUDIT_CALLBACK, _SIGNATURE_MONITOR_EPOCH
    global _PENDING_FORK_AUDIT_CALL, _FORK_AUDIT_GUARD
    if (
        event == _AUDIT_HOOK_PROBE_EVENT and _AUDIT_HOOK_PROBE is not None
        and len(args) == 1 and args[0] is _AUDIT_HOOK_PROBE
    ):
        _AUDIT_HOOK_INSTALLED = True
        return
    if event == "sys.addaudithook":
        # The event contains no arguments. Require the actual native CALL and
        # callback at this exact frame and offset before accepting a single hook.
        pending, _PENDING_FORK_AUDIT_CALL = _PENDING_FORK_AUDIT_CALL, None
        if pending is not None and _FORK_AUDIT_GUARD is None and not _UNVERIFIED_AUDIT_CALLBACK:
            with contextlib.suppress(Exception):
                _, get_frame, verify = _FORK_AUDIT_VERIFIER
                frame, offset, fn = pending
                if frame is get_frame(1) and frame.f_lasti == offset:
                    _FORK_AUDIT_GUARD = verify(fn)
                    if _FORK_AUDIT_GUARD is not None:
                        return
        _UNVERIFIED_AUDIT_CALLBACK = True
        return
    if _FORK_AUDIT_GUARD is not None and not _UNVERIFIED_AUDIT_CALLBACK:
        try:
            if not _FORK_AUDIT_GUARD(event, args):
                _UNVERIFIED_AUDIT_CALLBACK = True
        except Exception:
            _UNVERIFIED_AUDIT_CALLBACK = True
    if event in ("sys.monitoring.register_callback", "sys.setprofile", "sys.settrace"):
        _SIGNATURE_MONITOR_EPOCH += 1
    if _EARLY_PYTEST_ASSET_OBSERVER is not None:
        if event == "open":
            _EARLY_PYTEST_ASSET_OBSERVER.record_open(args)
        return
    tracer = _ACTIVE_TRACER
    observe_collection_only = tracer is None
    if observe_collection_only:
        tracer = _COLLECTION_ASSET_OBSERVER
        if tracer is None or (
            event != "open"
            and (event not in _DIRECTORY_AUDIT_EVENTS or not _custom_collection_hook_active(tracer))
        ):
            return
    if event == "exec" and (call := getattr(tracer, "_pending_module", None)) is not None:
        with contextlib.suppress(Exception):
            call.audit(call.scan.get_frame(1), args[0])
    if event == "exec" and getattr(tracer, "_guarded_signatures", None):
        tracer.record_guarded_signature_evaluation()
    if event in ("code.__new__", "function.__new__") and tracer._type_registry_snapshots:
        if tracer.active is not None:
            tracer._add_cap_taint(tracer.active, f"dynamic:{event}")
        elif tracer.collect_cap is not None:
            rel = _repo_caller_rel(
                tracer.root_str, tracer.root_lower, tracer.real_root_str, tracer.real_root_lower,
                tracer.raw_root_str, tracer.raw_root_lower, tracer._caller_filename_cache,
            )
            if rel is not None:
                tracer._emit_repo_code_taint(rel, f"dynamic:{event}")
        return
    if (
        event == "object.__setattr__"
        and len(args) == 3
        and type(args[1]) is str
        and args[1] == "__code__"
        and getattr(tracer, "_verified_reexports", None)
    ):
        tracer.invalidate_reexport_code(args[0])
    if event not in _AUDIT_EVENTS:
        return
    cap = None if observe_collection_only else tracer.active
    col_cap = tracer.collect_cap if cap is None else None
    if observe_collection_only:
        col_cap = tracer._retained_collection_cap
    if cap is None and col_cap is None:
        return

    if event == "open":
        try:
            path_arg = _audit_open_path(args)
        except (TypeError, ValueError):
            _record_audit_external_taint(tracer, cap, col_cap)
            return
        if path_arg is None:
            return
        mode_arg = args[1] if len(args) > 1 else None
        mode = mode_arg if isinstance(mode_arg, str) else "r"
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
                    tracer._root_norm_prefix,
                ):
                    tracer._add_cap_taint(cap, "dynamic:external_file_read")
            elif col_cap is not None:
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
                    if rel.endswith(".pyc"):
                        return
                    if rel in tracer._fixture_sources and (
                        is_symlink or _FIXTURE_SOURCE_LOADER is None or not _FIXTURE_SOURCE_LOADER(path_arg)
                    ):
                        # A single ordinary read always dominates the loader's read.
                        tracer._fixture_sources.discard(rel)
                    caller_rel = _repo_caller_rel(
                        tracer.root_str,
                        tracer.root_lower,
                        tracer.real_root_str,
                        tracer.real_root_lower,
                        tracer.raw_root_str,
                        tracer.raw_root_lower,
                        tracer._caller_filename_cache,
                    )
                    if caller_rel is not None:
                        if observe_collection_only:
                            return
                        col_cap.read_assets.add(rel)
                        tracer.record_import_asset(caller_rel, rel, checked_loader=True)
                        if is_symlink:
                            col_cap.taint_reasons.add("dynamic:symlink_read")
                            tracer.record_import_taint(caller_rel, "dynamic:symlink_read")
                    elif col_cap is tracer._boot_collect_cap or (
                        (observe_collection_only or col_cap is tracer._unit_collect_cap)
                        and _custom_collection_hook_active(tracer)
                    ):
                        # External pytest hooks can read checkout data without a checkout caller.
                        # A hook can retain state after the current work unit completes.
                        retained = (
                            tracer._retained_collection_cap
                            if col_cap is not tracer._boot_collect_cap
                            else col_cap
                        )
                        # Site packages in an in-checkout venv belong to the environment.
                        if _is_boot_site_asset(rel, is_symlink, tracer):
                            return
                        # Pytest's own configuration is already fingerprinted.
                        # Keep all other reads, including external plugins.
                        if (
                            col_cap is tracer._boot_collect_cap
                            and rel == "pyproject.toml"
                            and not is_symlink
                            and tracer._workspace_config_read is not None
                            and tracer._workspace_config_read()
                        ):
                            return
                        flags = args[2] if len(args) > 2 else None
                        if (
                            retained is tracer._retained_collection_cap
                            and type(flags) is int
                            and flags & (os.O_WRONLY | os.O_RDWR) == os.O_WRONLY
                        ):
                            return
                        # A relative os.open can use dir_fd, which the audit event omits.
                        known_base = isinstance(mode_arg, str) or os.path.isabs(path_arg)
                        if (
                            col_cap is tracer._boot_collect_cap
                            and not is_symlink
                            and known_base
                            and _is_confirmed_absent_boot_read(path_arg, flags)
                        ):
                            tracer._boot_absent_assets.add(rel)
                            return
                        retained.read_assets.add(rel)
                        if is_symlink:
                            retained.taint_reasons.add("dynamic:symlink_read")
                        if retained is tracer._retained_collection_cap and not known_base:
                            retained.taint_reasons.add("dynamic:external_file_read")
                elif not observe_collection_only and not _is_benign_external_path(
                    path_arg,
                    tracer.root_str,
                    tracer.root_lower,
                    tracer.benign_external_prefixes,
                    tracer.non_benign_venv_src_prefixes,
                    tracer._root_norm_prefix,
                ):
                    caller_rel = _repo_caller_rel(
                        tracer.root_str,
                        tracer.root_lower,
                        tracer.real_root_str,
                        tracer.real_root_lower,
                        tracer.raw_root_str,
                        tracer.raw_root_lower,
                        tracer._caller_filename_cache,
                    )
                    if caller_rel is not None:
                        col_cap.taint_reasons.add("dynamic:external_file_read")
                        tracer.record_import_taint(caller_rel, "dynamic:external_file_read")
    elif event in ("os.listdir", "os.scandir"):
        path_arg = args[0] if (args and args[0] is not None) else "."
        if isinstance(path_arg, int) or not isinstance(path_arg, (str, bytes, os.PathLike)):
            _record_directory_error(tracer, cap, col_cap)
            return
        try:
            dir_str = os.fsdecode(path_arg)
        except (TypeError, ValueError):
            _record_directory_error(tracer, cap, col_cap)
            return
        # Only the exact native call in a pending stock lookup can defer its listing.
        # A failed or interrupted lookup flushes the original stat as a broad dependency.
        if event == "os.listdir" and tracer._metadata_root_listing is not None and type(path_arg) is str:
            with contextlib.suppress(Exception):
                listing = tracer._metadata_root_listing
                use = tracer._metadata_root_use
                if (
                    use is not None and listing.inventory_use is use
                    and use.cap is (cap if cap is not None else col_cap)
                    and listing.saw_listdir and not listing.audited and path_arg == dir_str == use.path
                    and tracer._metadata_root_guard[0](1) is listing.child and listing.child.f_lasti == _METADATA_LISTDIR
                ):
                    listing.audited = True
                    return
        _record_audit_dir_path(tracer, cap, col_cap, dir_str, event if type(path_arg) is str else None)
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
    elif event == "glob.glob/2" or (event == "glob.glob" and sys.version_info < (3, 10)):
        path_arg = args[0] if args else None
        root_dir = args[2] if (event == "glob.glob/2" and len(args) > 2) else None
        dir_fd = args[3] if (event == "glob.glob/2" and len(args) > 3) else None
        if dir_fd is not None:
            _record_directory_error(tracer, cap, col_cap)
            return
        if not isinstance(path_arg, (str, bytes, os.PathLike)):
            return
        try:
            pat_raw = os.fsdecode(path_arg)
            if root_dir is not None:
                if not isinstance(root_dir, (str, bytes, os.PathLike)):
                    _record_directory_error(tracer, cap, col_cap)
                    return
                target_path = os.path.join(os.fsdecode(root_dir), pat_raw)
            else:
                target_path = pat_raw
        except (TypeError, ValueError):
            _record_directory_error(tracer, cap, col_cap)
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
            _record_directory_error(tracer, cap, col_cap)
            return
        try:
            base_str = os.fsdecode(base_arg)
            pat_str = os.fsdecode(pat_arg)
        except (TypeError, ValueError):
            _record_directory_error(tracer, cap, col_cap)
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
                tracer._caller_filename_cache,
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
                tracer._caller_filename_cache,
            )
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)
    elif event in _DIRECT_TAINT_AUDIT_EVENTS:
        norm_event = "os.startfile" if event == "os.startfile/2" else event
        reason = f"dynamic:{norm_event}"
        if cap is not None:
            if _FOLLOW_PYTHON_CHILDREN and event in _CHILD_EVENTS:
                # Always retain the process taint, including in serialized traces.
                # Only the graph can discharge it against a matching project tree.
                child, cap.child_launch = cap.child_launch, None
                with contextlib.suppress(Exception):
                    frame = _CHILD_FRAME(1)
                    if event == "subprocess.Popen":
                        if (not cap.taint_reasons and tracer.capture_symbols and not _UNVERIFIED_AUDIT_CALLBACK
                                and (tracer.granularity == "test" or not tracer.file_taint_accum)):
                            cap.child_launch = _ChildLaunch(tracer, cap, frame, args)
                    elif (child is not None and child.native is None and child.proof is None
                          and child.launch_frame == id(frame) and frame.f_code is _CHILD_EXEC):
                        child.native = event
                        cap.child_launch = child
            tracer._add_cap_taint(cap, reason)
        elif col_cap is not None:
            caller_rel = _repo_caller_rel(
                tracer.root_str,
                tracer.root_lower,
                tracer.real_root_str,
                tracer.real_root_lower,
                tracer.raw_root_str,
                tracer.raw_root_lower,
                tracer._caller_filename_cache,
            )
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)


def _is_internal_environ_snapshot_frame() -> bool:
    """Return True when an `os.environ` read/iteration originates inside worker bookkeeping
    or `unittest.mock.patch.dict` save/restore (`_patch_dict` / `_unpatch_dict`).
    """
    try:
        frame = sys._getframe(2)
    except ValueError:
        return False
    depth = 0
    while frame is not None and depth < 8:
        fname = frame.f_code.co_filename
        if fname and not fname.startswith("<"):
            norm_f = os.path.normcase(os.path.normpath(fname))
            if norm_f == _WORKER_SELF_FILE:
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
    """Normalize a `str` or `bytes` `os.environ` / `os.environb` lookup key.

    Returns `(normalized_key, non_utf8_taint)`.
    """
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


def _install_environ_read_proxy() -> None:
    """Wrap `os._Environ` (`__getitem__`, `__iter__`, `copy`) in place without replacing
    `os.environ` or `os.environb`.

    Preserves `id(os.environ)`, `isinstance`, `monkeypatch.setenv`, and `mock.patch.dict`
    while transparently capturing `os.environ[k]`, `os.environ.get(k)`, `os.getenv(k)`,
    `k in os.environ`, POSIX `os.environb` / `os.getenvb`, and bulk iteration/copy reads
    (`for k in os.environ`, `os.environ.keys()`, `os.environ.items()`, `dict(os.environ)`,
    `os.environ.copy()`).
    """
    global _ENVIRON_HOOK_INSTALLED, _ORIG_ENVIRON_GETITEM, _ORIG_ENVIRON_ITER, _ORIG_ENVIRON_COPY
    if _ENVIRON_HOOK_INSTALLED:
        return
    environ_cls = type(os.environ)
    environ_b = getattr(os, "environb", None)
    orig = environ_cls.__getitem__
    orig_iter = environ_cls.__iter__
    orig_copy = environ_cls.copy
    _ORIG_ENVIRON_GETITEM = orig
    _ORIG_ENVIRON_ITER = orig_iter
    _ORIG_ENVIRON_COPY = orig_copy

    def _is_target_env(obj: Any) -> bool:
        return obj is os.environ or (environ_b is not None and obj is environ_b)

    def _record_taint_for_active_or_collect(tracer: _WorkerTracer, reason: str) -> None:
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
                tracer._caller_filename_cache,
            )
            if caller_rel is not None:
                col_cap.taint_reasons.add(reason)
                tracer.record_import_taint(caller_rel, reason)

    def _record_key_for_active_or_collect(tracer: _WorkerTracer, norm_key: str) -> None:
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
                tracer._caller_filename_cache,
            )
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

        try:
            val = orig(self, key)
        except KeyError:
            if non_utf8_taint:
                _record_taint_for_active_or_collect(tracer, "dynamic:environ_bytes")
            elif norm_key is not None:
                _record_key_for_active_or_collect(tracer, norm_key)
            raise
        if non_utf8_taint:
            _record_taint_for_active_or_collect(tracer, "dynamic:environ_bytes")
        elif norm_key is not None:
            _record_key_for_active_or_collect(tracer, norm_key)
        return val

    def _traced_iter(self: Any) -> Any:
        tracer = _ACTIVE_TRACER
        if (
            tracer is not None
            and _is_target_env(self)
            and (tracer.active is not None or tracer.collect_cap is not None)
            and not _is_internal_environ_snapshot_frame()
        ):
            _record_taint_for_active_or_collect(tracer, "dynamic:environ_iter")
        return orig_iter(self)

    def _traced_copy(self: Any) -> Any:
        tracer = _ACTIVE_TRACER
        if (
            tracer is not None
            and _is_target_env(self)
            and (tracer.active is not None or tracer.collect_cap is not None)
            and not _is_internal_environ_snapshot_frame()
        ):
            _record_taint_for_active_or_collect(tracer, "dynamic:environ_iter")
            # Snapshot via saved `orig_iter`/`orig` so `copy()` does not spuriously populate
            # `env_vars_read` with every ambient host variable alongside `dynamic:environ_iter`.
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


_GCTX_PREFIX = "\x00gctx:"
_CWD_ABSPATH_PREFIX = "\x00cwd:"
_FIXTURE_IMPORT_PREFIX = "\x00fixture-import:"
_REEXPORT_PREFIX = "\x00reexport:"
_TYPE_EXPORT_PREFIX = "\x00type-export:"
_TYPE_REGISTRY_PREFIX = "\x00type-registry:"
_DATACLASS_FIELDS_PREFIX = "\x00dataclass-fields:"
_INTERPRETER_PREFIX_LINES = "\x00prefix:"
_INTERPRETER_PREFIX_VALUE = "\x00prefix-value:"


def _abspath_guards() -> tuple[Any, Any, Any]:
    """Capture the reviewed CPython 3.12 path functions before pytest starts."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None, None, None

    import _imp
    import _thread
    import builtins
    import marshal
    from dis import _unpack_opargs, opmap

    is_windows = os.name == "nt"
    if is_windows:
        import nt as native_os
        import ntpath as path_module

        names = ("abspath",)
        parent_names = ("dirname", "split", "splitroot", "_get_bothseps")
        native_names = ("getcwd", "fspath", "_path_normpath", "_getfullpathname")
    elif os.name == "posix":
        import posix as native_os
        import posixpath as path_module

        names = ("abspath", "isabs", "_get_sep")
        parent_names = ("dirname",)
        native_names = ("getcwd", "fspath", "_path_normpath")
    else:
        return None, None, None

    os_dict = vars(os)
    path_dict = vars(path_module)
    native = {name: vars(native_os).get(name) for name in native_names}
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not native_os or fn.__name__ != name
        for name, fn in native.items()
    ):
        return None, None, None
    native_normpath = native["_path_normpath"]

    try:
        frozen = _imp.get_frozen_object(path_module.__name__)
        frozen_codes = tuple(
            code for code in frozen.co_consts
            if type(code) is CodeType
            and (
                (code.co_name in names and (not is_windows or "_getfullpathname" in code.co_names))
                or (code.co_name == "normpath" and "_path_normpath" in code.co_names)
                or code.co_name in parent_names
            )
        )

        def matches_frozen(name: str, fn: Any) -> bool:
            return type(fn) is FunctionType and any(
                code.co_name == name and marshal.dumps(fn.__code__, 2) == marshal.dumps(code, 2)
                for code in frozen_codes
            )

        functions = tuple(path_dict[name] for name in names)
        for name, fn in zip(names, functions):
            if not matches_frozen(name, fn):
                return None, None, None
        path_normpath = path_dict["normpath"]
        if path_normpath is not native_normpath and not matches_frozen("normpath", path_normpath):
            return None, None, None
    except (AttributeError, ImportError, KeyError, TypeError, ValueError):
        return None, None, None

    if (
        type(isinstance) is not BuiltinFunctionType
        or isinstance.__self__ is not builtins
        or isinstance.__name__ != "isinstance"
    ):
        return None, None, None
    cwd = native["getcwd"]
    os_bindings = {"path": path_module, "getcwd": cwd, "fspath": native["fspath"]}
    path_bindings = dict(zip(names, functions), os=os, normpath=path_normpath)
    if path_normpath is not native_normpath:
        path_bindings["_path_normpath"] = native_normpath
        functions += (path_normpath,)
    fullpath = native.get("_getfullpathname")
    if is_windows:
        path_bindings["_getfullpathname"] = fullpath
    builtins_dict = vars(builtins)
    builtin_bindings = {"isinstance": isinstance, "bytes": type(b"")}
    function_codes = tuple((fn, fn.__code__) for fn in functions)
    parent_functions = {name: path_dict.get(name) for name in parent_names}
    parent_builtin_bindings = {name: builtins_dict.get(name) for name in ("hasattr", "len")}
    parent_codes = None
    if all(matches_frozen(name, fn) for name, fn in parent_functions.items()) and all(
        type(fn) is BuiltinFunctionType and fn.__self__ is builtins and fn.__name__ == name
        for name, fn in parent_builtin_bindings.items()
    ):
        parent_codes = tuple((fn, fn.__code__) for fn in parent_functions.values())
    thread_count = _thread._count
    sys_dict = vars(sys)
    startup_prefix = sys.prefix
    startup_prefix_hex = None
    if (
        type(startup_prefix) is str
        and "sitecustomize" not in sys.modules
        and "usercustomize" not in sys.modules
    ):
        with contextlib.suppress(UnicodeError):
            startup_prefix_hex = startup_prefix.encode("utf-8").hex()
    load_name = opmap["LOAD_NAME"]
    load_global = opmap["LOAD_GLOBAL"]
    load_attr = opmap["LOAD_ATTR"]
    store_name = opmap["STORE_NAME"]
    store_fast = opmap["STORE_FAST"]
    cwd_assignment = [
        (load_name, "os"),
        (load_attr, ("path", 0)),
        (load_attr, ("abspath", 1)),
        (opmap["PUSH_NULL"], None),
        (load_name, "os"),
        (load_attr, ("getcwd", 0)),
        (opmap["CALL"], 0),
        (opmap["CALL"], 1),
        (store_name, None),
    ]
    prefix_assignment = [
        (load_global, ("os", 0)),
        (load_attr, ("path", 0)),
        (load_attr, ("abspath", 1)),
        (load_global, ("sys", 0)),
        (load_attr, ("prefix", 0)),
        (opmap["CALL"], 1),
        (store_fast, None),
    ]
    permitted_tail = {opmap["JUMP_FORWARD"], opmap["JUMP_BACKWARD"], opmap["RETURN_CONST"]}

    def match_assignment(frame: Any, line: int, expected_opcodes: list) -> bool:
        # Check the live code as well as the source plan. Inspect only opcode
        # numbers and names, never the representation of a code constant.
        code = frame.f_code
        names = code.co_names
        if any(type(name) is not str for name in names):
            return False
        ranges = [(start, end) for start, end, ln in code.co_lines() if ln == line]
        opcodes = []
        for offset, op, arg in _unpack_opargs(code.co_code):
            if offset < frame.f_lasti:
                continue
            if not any(start <= offset < end for start, end in ranges):
                break
            if op == load_name:
                arg = names[arg]
            elif op in (load_attr, load_global):
                arg = (names[arg >> 1], arg & 1)
            elif op in (store_name, store_fast):
                arg = None
            opcodes.append((op, arg))
        end = len(expected_opcodes)
        return opcodes[:end] == expected_opcodes and all(op in permitted_tail for op, _ in opcodes[end:])

    def match_bindings(values: dict, expected: dict, absent: tuple = ()) -> bool:
        # Traverse raw entries so even non-string keys cannot run equality callbacks.
        n = 0
        for key, value in dict.items(values):
            if type(key) is not str or key in absent:
                return False
            if key in expected:
                if value is not expected[key]:
                    return False
                n += 1
        return n == len(expected)

    def reviewed_bindings(frame: Any, names: dict) -> bool:
        return (
            not thread_count()
            and type(os) is ModuleType
            and type(path_module) is ModuleType
            and type(frame.f_globals) is dict
            and match_bindings(frame.f_globals, names)
            and match_bindings(os_dict, os_bindings)
            and match_bindings(path_dict, path_bindings, tuple(builtin_bindings))
            and match_bindings(builtins_dict, builtin_bindings)
            and all(
                fn.__code__ is code
                and fn.__globals__ is path_dict
                and fn.__builtins__ is builtins_dict
                for fn, code in function_codes
            )
        )

    def stable_absolute_path(path: str) -> bool:
        if fullpath is None:
            return path.startswith("/") and native_normpath(path) == path
        # Require a normal drive path on which both native calls in ntpath's
        # primary branch succeed and preserve the path exactly.
        return (
            len(path) >= 3
            and path[0].isascii()
            and path[0].isalpha()
            and path[1:3] == ":\\"
            and native_normpath(path) == path
            and fullpath(path) == path
        )

    def check_cwd(frame: Any, root: str, line: int) -> bool:
        return (
            frame.f_locals is frame.f_globals
            and match_assignment(frame, line, cwd_assignment)
            and reviewed_bindings(frame, {"os": os})
            and cwd() == root
            and (fullpath is None or stable_absolute_path(root))
        )

    def check_prefix(frame: Any, prefix_hex: str, line: int) -> bool:
        return (
            startup_prefix_hex is not None
            and startup_prefix_hex == prefix_hex
            and match_assignment(frame, line, prefix_assignment)
            and reviewed_bindings(frame, {"os": os, "sys": sys})
            and type(sys) is ModuleType
            and match_bindings(sys_dict, {"prefix": startup_prefix})
            and stable_absolute_path(startup_prefix)
        )

    def checked_parent(frame: Any, path: str) -> str | None:
        if not (
            type(sys) is ModuleType and parent_codes is not None and type(path) is type("")
            and reviewed_bindings(frame, {"os": os, "sys": sys})
            and frame.f_builtins is builtins_dict
            and match_bindings(frame.f_globals, {}, ("hasattr",))
            and match_bindings(path_dict, parent_functions, ("len", "isinstance", "bytes"))
            and match_bindings(builtins_dict, parent_builtin_bindings)
            and all(fn.__code__ is code and fn.__globals__ is path_dict and fn.__builtins__ is builtins_dict
                    for fn, code in parent_codes)
            and stable_absolute_path(path)
        ):
            return None
        separator = "\\" if is_windows else "/"
        parent, _, filename = path.rpartition(separator)
        if not filename:
            return None
        return parent + separator if len(parent) == (2 if is_windows else 0) else parent

    return check_cwd, check_prefix, checked_parent if parent_codes is not None else None


_CHECK_CWD_ABSPATH, _CHECK_INTERPRETER_PREFIX, _CHECK_LOADED_MODULE_PARENT = _abspath_guards()


def _loaded_module_path_shape() -> Any:
    """Recognize the loaded-module branch before monitoring its path read."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None

    from dis import _parse_exception_table, _unpack_opargs, opmap

    native_type, exact_str = type, type("")

    def example(import_name):
        mod = sys.modules.get(import_name)
        if mod is not None and hasattr(mod, "__file__") and mod.__file__ is not None:
            return os.path.dirname(os.path.abspath(mod.__file__))

    loads_global = opmap["LOAD_GLOBAL"], opmap["LOAD_ATTR"]
    load_const, return_value = opmap["LOAD_CONST"], opmap["RETURN_VALUE"]
    leave_branch = opmap["POP_JUMP_IF_NONE"], opmap["POP_JUMP_IF_FALSE"]

    def prefix(code):
        steps = []
        for offset, opcode, operand in _unpack_opargs(code.co_code):
            if opcode in loads_global:
                name = code.co_names[operand >> 1]
                if native_type(name) is not exact_str:
                    return ()
                operand = name, operand & 1
            elif opcode == load_const:
                operand = code.co_consts[operand]
                if operand is not None and native_type(operand) is not exact_str:
                    return ()
            steps.append((offset, opcode, operand))
            if opcode == return_value:
                break
        if not steps or steps[-1][1] != return_value:
            return ()
        last = steps[-1][0]
        # A false guard can target any later fallback, including one with a
        # different first instruction. It must leave the reviewed branch.
        if any(offset + 2 + 2 * operand <= last for offset, opcode, operand in steps if opcode in leave_branch):
            return ()
        return tuple((offset, opcode, None if opcode in leave_branch else operand)
                     for offset, opcode, operand in steps)

    reference = prefix(example.__code__)
    lookup_offset = reference[1][0]
    return_offset = reference[-1][0]
    lookup_line = example.__code__.co_firstlineno + 1
    path_line = lookup_line + 2
    path_offset = next(start for start, _, line in example.__code__.co_lines() if line == path_line)

    def match(code, tainted_lines):
        locals_used = code.co_varnames[:2]
        if (
            code.co_argcount != 1 or any(native_type(name) is not exact_str for name in locals_used)
            or locals_used != ("import_name", "mod")
            or any(native_type(name) is not exact_str for name in code.co_names)
            or not {"modules", "__file__", "abspath", "dirname"}.issubset(code.co_names)
            or prefix(code) != reference
            or any(entry.start <= return_offset for entry in _parse_exception_table(code))
        ):
            return None
        starts = {start: line for start, _, line in code.co_lines()}
        first_line = starts.get(lookup_offset)
        branch_line = starts.get(path_offset)
        if first_line is None or branch_line is None or first_line == branch_line or branch_line not in tainted_lines:
            return None
        return first_line, branch_line, return_offset

    return match


_MATCH_LOADED_MODULE_PATH = _loaded_module_path_shape()


def _native_class_lookup_guard() -> Any:
    """Recognize the native __class__ descriptor and its attribute lookup."""
    native_type, native_str = type, type("")
    class_dict = vars(type)["__dict__"]
    class_mro = vars(type)["__mro__"]
    native_class = vars(object)["__class__"]
    native_getattr = vars(object)["__getattribute__"]
    native_type_getattr = vars(type)["__getattribute__"]

    def check(cls: type, *, require_metaclass: bool = False) -> bool:
        parents = class_mro.__get__(cls)
        metaclass = any(parent is native_type for parent in parents)
        if require_metaclass and not metaclass:
            return False
        getter = native_type_getattr if metaclass else native_getattr
        resolved_class = resolved_getattr = False
        for parent in parents:
            if parent is native_str:
                return False
            for name, member in class_dict.__get__(parent).items():
                if type(name) is not native_str:
                    return False
                if name == "__class__" and not resolved_class:
                    if member is not native_class:
                        return False
                    resolved_class = True
                if name == "__getattribute__" and not resolved_getattr:
                    if member is not getter:
                        return False
                    resolved_getattr = True
        return resolved_class and resolved_getattr

    return check


def _resolved_type_eval_guard() -> Any:
    """Verify the CPython 3.12 typing evaluator branch that returns a resolved class."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None

    import _thread
    import builtins
    import types
    import typing
    from dis import get_instructions

    if type(typing) is not ModuleType or type(types) is not ModuleType:
        return None
    evaluator = typing._eval_type
    if type(evaluator) is not FunctionType or evaluator.__globals__ is not vars(typing):
        return None
    code = evaluator.__code__
    eval_defaults = evaluator.__defaults__
    eval_kwdefaults = evaluator.__kwdefaults__
    if (
        code.co_argcount != 4
        or code.co_kwonlyargcount != 1
        or code.co_freevars
        or code.co_exceptiontable
        or type(eval_defaults) is not tuple
        or len(eval_defaults) != 1
        or eval_defaults[0] is not None
        or type(eval_kwdefaults) is not dict
        or len(eval_kwdefaults) != 1
        or any(type(key) is not str for key in eval_kwdefaults)
    ):
        return None
    recursive_guard = eval_kwdefaults.get("recursive_guard")
    if type(recursive_guard) is not frozenset or recursive_guard:
        return None

    literal_types = (bool, int, float, complex, str, bytes, CodeType, type(None), type(Ellipsis))

    def instructions(code: CodeType) -> tuple[Any, ...]:
        # dis formats constant operands. Verify their types before it can call repr().
        pending = list(code.co_consts)
        while pending:
            value = pending.pop()
            cls = type(value)
            if cls is tuple or cls is frozenset:
                pending.extend(value)
            elif not any(cls is literal for literal in literal_types):
                raise ValueError("unknown code constant")
        return tuple(op for op in get_instructions(code) if op.opname != "EXTENDED_ARG")

    def operands(ops: tuple[Any, ...]) -> tuple[tuple[str, Any], ...]:
        return tuple((op.opname, op.argval) for op in ops)

    operations = instructions(code)
    entry = next(i for i, op in enumerate(operations) if op.opname != "MAKE_CELL")
    argument = code.co_varnames[0]
    first_check = operations[entry : entry + 6]
    if operands(first_check[:5]) != (
        ("RESUME", 0), ("LOAD_GLOBAL", "isinstance"), ("LOAD_FAST", argument),
        ("LOAD_GLOBAL", "ForwardRef"), ("CALL", 2),
    ) or first_check[5].opname != "POP_JUMP_IF_FALSE":
        return None
    by_offset = {op.offset: index for index, op in enumerate(operations)}
    second_start = by_offset[first_check[5].argval]
    second_check = operations[second_start : second_start + 9]
    if operands(second_check[:8]) != (
        ("LOAD_GLOBAL", "isinstance"), ("LOAD_FAST", argument),
        ("LOAD_GLOBAL", "_GenericAlias"), ("LOAD_GLOBAL", "GenericAlias"),
        ("LOAD_GLOBAL", "types"), ("LOAD_ATTR", "UnionType"), ("BUILD_TUPLE", 3), ("CALL", 2),
    ) or second_check[8].opname != "POP_JUMP_IF_FALSE":
        return None
    return_start = by_offset[second_check[8].argval]
    if operands(operations[return_start : return_start + 2]) != (
        ("LOAD_FAST", argument), ("RETURN_VALUE", None),
    ):
        return None

    native_isinstance = builtins.isinstance
    thread_count = _thread._count
    gettrace = sys.gettrace
    getprofile = sys.getprofile
    get_tool = sys.monitoring.get_tool
    for function, owner, name in (
        (native_isinstance, builtins, "isinstance"), (thread_count, _thread, "_count"),
        (gettrace, sys, "gettrace"), (getprofile, sys, "getprofile"),
        (get_tool, sys.monitoring, "get_tool"),
    ):
        if type(function) is not BuiltinFunctionType or function.__self__ is not owner or function.__name__ != name:
            return None

    stock_typing = vars(typing)
    stock_types = vars(types)
    stock_builtins = evaluator.__builtins__
    class_bindings = ("ForwardRef", "_GenericAlias", "GenericAlias")
    checked_types = tuple(stock_typing[name] for name in class_bindings) + (types.UnionType,)
    if any(type(klass) is not type for klass in checked_types):
        return None

    plans: dict[tuple[int, int], tuple[CodeType, Any]] = {}
    forwarding_plans: dict[int, tuple[CodeType, str | None]] = {}
    pending: tuple[int, CodeType, frozenset[int], Any, tuple[tuple[int, int], ...]] | None = None
    stock_sys = vars(sys)
    version_info = stock_sys["version_info"]
    version_type = type(version_info)
    native_version = (
        type(version_type) is type
        and version_type.__module__ == "sys"
        and version_type.__name__ == "version_info"
        and bool(version_type.__flags__ & (1 << 8))
    )

    def load_value(op: Any) -> bool:
        return op.opname == "LOAD_FAST" or (op.opname == "LOAD_GLOBAL" and not op.arg & 1)

    def passive_namespace(op: Any) -> bool:
        # Loading an arbitrary global could fall through to custom builtins.
        return (
            op.opname == "LOAD_FAST" or (op.opname, op.arg) == ("BUILD_MAP", 0)
            or (op.opname == "LOAD_CONST" and op.argval is None)
        )

    def direct_call(ops: tuple[Any, ...]) -> bool:
        if len(ops) != 7:
            return False
        module, attribute, argument, namespace1, namespace2, call, finish = ops
        return (
            module.opname == "LOAD_GLOBAL"
            and attribute.opname == "LOAD_ATTR"
            and attribute.argval == "_eval_type"
            and (module.arg & 1) != (attribute.arg & 1)
            and load_value(argument)
            and passive_namespace(namespace1)
            and passive_namespace(namespace2)
            and call.opname == "CALL"
            and call.arg == 3
            and finish.opname in ("STORE_FAST", "RETURN_VALUE")
        )

    def plan(caller: CodeType, line: int) -> Any:
        ops = instructions(caller)
        for index, start in enumerate(ops):
            if start.positions.lineno != line or start.opname != "LOAD_GLOBAL":
                continue
            # A directly imported _eval_type has neither a LOAD_ATTR nor the
            # fourth argument of the version-dispatch wrapper. A branch can
            # jump to this load, but never into the arguments or the call.
            imported = (
                start.argval == "_eval_type" and start.arg & 1
                and index + 4 < len(ops) and ops[index + 4].opname == "CALL"
            )
            size = 6 if imported else 7
            site = ops[index : index + size]
            if (
                len(site) != size
                or any(op.is_jump_target for op in site[1:])
                or (index and ops[index - 1].positions.lineno == line)
                or (index + size < len(ops) and ops[index + size].positions.lineno == line)
            ):
                return None
            # CPython emits a LINE event on argument lines and again when
            # CALL returns to the expression's opening source line.
            continuations = tuple(
                (op.offset, op.positions.lineno)
                for previous, op in zip(site, site[1:])
                if op.positions.lineno is not None and op.positions.lineno != previous.positions.lineno
            )
            if direct_call(site):
                arg = site[2]
                return start.offset, start.argval, arg.opname, arg.argval, "module", continuations
            argument, *namespaces, call, finish = site[1:]
            if (
                start.argval == "_eval_type"
                and start.arg & 1
                and load_value(argument)
                and all(passive_namespace(load) for load in namespaces)
                and call.opname == "CALL"
                and call.arg == (3 if imported else 4)
                and finish.opname in ("STORE_FAST", "RETURN_VALUE")
            ):
                kind = "import" if imported else "wrapper"
                return start.offset, start.argval, argument.opname, argument.argval, kind, continuations
            return None
        return None

    def forwarded_typing_module(wrapper_code: CodeType) -> str | None:
        if (
            wrapper_code.co_argcount != 4
            or wrapper_code.co_kwonlyargcount
            or wrapper_code.co_freevars
            or wrapper_code.co_exceptiontable
        ):
            return None
        ops = instructions(wrapper_code)
        if operands(ops[:1]) != (("RESUME", 0),):
            return None
        index = 1
        positions = {op.offset: i for i, op in enumerate(ops)}
        # A version-dispatch wrapper can forward through the identical direct call.
        for version in ((3, 14), (3, 13)):
            branch = ops[index : index + 5]
            if (
                len(branch) != 5
                or operands(branch[:4]) != (
                    ("LOAD_GLOBAL", "sys"), ("LOAD_ATTR", "version_info"),
                    ("LOAD_CONST", version), ("COMPARE_OP", ">="),
                )
                or branch[0].arg & 1
                or branch[1].arg & 1
                or branch[4].opname != "POP_JUMP_IF_FALSE"
            ):
                return None
            index = positions[branch[4].argval]
        tail = ops[index:]
        if (
            not direct_call(tail)
            or tail[-1].opname != "RETURN_VALUE"
            or operands(tail[2:5]) != tuple(
                ("LOAD_FAST", name) for name in wrapper_code.co_varnames[:3]
            )
        ):
            return None
        return tail[0].argval

    native_class_lookup = _native_class_lookup_guard()

    def check(
        frame: Any, line: int, tool_ids: tuple[int | None, int | None], tainted_lines: frozenset[int]
    ) -> bool:
        nonlocal pending
        previous, pending = pending, None
        if not _observed_gc_callbacks_empty():
            return False
        caller = frame.f_code
        offset = frame.f_lasti
        frame_id = id(frame)
        if (
            previous is not None
            and previous[0] == frame_id
            and previous[1] is caller
            and previous[2] is tainted_lines
            and previous[4][0] == (offset, line)
        ):
            result = previous[3]
            remaining = previous[4][1:]
        else:
            key = id(caller), line
            entry = plans.get(key)
            if entry is None:
                entry = caller, plan(caller, line)
                if len(plans) >= 128:
                    plans.clear()
                plans[key] = entry
            result = entry[1]
            if result is None or offset != result[0]:
                return False
            remaining = tuple(event for event in result[5] if event[1] in tainted_lines)
        _, target_name, arg_op, arg_name, kind, _ = result
        if thread_count() or gettrace() is not None or getprofile() is not None:
            return False
        if any(get_tool(i) is not None for i in range(6) if i not in tool_ids):
            return False
        globals_ = frame.f_globals
        locals_ = frame.f_locals if arg_op == "LOAD_FAST" else globals_
        if not plain_namespace(globals_) or (locals_ is not globals_ and not plain_namespace(locals_)):
            return False
        value = locals_.get(arg_name)
        cls = type(value)
        if (
            (cls is not type and not native_class_lookup(cls, require_metaclass=True))
            or type(typing) is not ModuleType
            or type(types) is not ModuleType
        ):
            return False
        binding = target_name
        if kind == "wrapper":
            wrapper = globals_.get(target_name)
            if (
                not native_version
                or type(wrapper) is not FunctionType
                or wrapper.__globals__ is not globals_
                or globals_.get("sys") is not sys
                or type(sys) is not ModuleType
                or not plain_namespace(stock_sys)
                or stock_sys.get("version_info") is not version_info
            ):
                return False
            wrapper_code = wrapper.__code__
            forward_entry = forwarding_plans.get(id(wrapper_code))
            if forward_entry is None:
                forward_entry = wrapper_code, forwarded_typing_module(wrapper_code)
                if len(forwarding_plans) >= 128:
                    forwarding_plans.clear()
                forwarding_plans[id(wrapper_code)] = forward_entry
            binding = forward_entry[1]
            if binding is None:
                return False
        verified = (
            # Import bindings and typing._eval_type can change independently.
            globals_.get(binding) is (evaluator if kind == "import" else typing)
            and all(plain_namespace(namespace) for namespace in (stock_typing, stock_types, stock_builtins))
            and all(type(klass) is type for klass in checked_types)
            and not native_isinstance(value, checked_types)
            and stock_typing.get("_eval_type") is evaluator
            and evaluator.__code__ is code
            and evaluator.__builtins__ is stock_builtins
            and evaluator.__defaults__ is eval_defaults
            and evaluator.__kwdefaults__ is eval_kwdefaults
            and len(eval_kwdefaults) == 1
            and all(type(key) is str for key in eval_kwdefaults)
            and eval_kwdefaults.get("recursive_guard") is recursive_guard
            and stock_typing.get("isinstance", stock_builtins.get("isinstance")) is native_isinstance
            and stock_typing.get("types") is types
            and stock_types.get("UnionType") is checked_types[3]
            and all(stock_typing.get(name) is value for name, value in zip(class_bindings, checked_types))
        )
        # Record only the next events of this straight-line expression. Any
        # mismatch consumes the witness, and we never hold the frame alive.
        if verified and remaining:
            pending = frame_id, caller, tainted_lines, result, remaining
        return verified

    def plain_namespace(namespace: Any) -> bool:
        return type(namespace) is dict and all(type(key) is str for key in namespace)

    return check


def _signature_timeout_guard(sha256: Any, dump_code: Any) -> Any:
    """Check whether the active pytest-timeout timer stays in one blocking wait."""
    import _thread
    import threading

    current_frames = sys._current_frames
    get_frame = sys._getframe
    thread_count = _thread._count
    thread_identity = _thread.get_ident
    allocate_lock = _thread.allocate_lock
    monitoring = sys.monitoring
    set_local_events = monitoring.set_local_events
    register_callback = monitoring.register_callback
    return_event = monitoring.events.PY_RETURN
    if type(return_event) is not int or return_event != 4:
        return None
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (current_frames, sys, "_current_frames"),
            (get_frame, sys, "_getframe"),
            (thread_count, _thread, "_count"),
            (thread_identity, _thread, "get_ident"),
            (allocate_lock, _thread, "allocate_lock"),
            (set_local_events, monitoring, "set_local_events"),
            (register_callback, monitoring, "register_callback"),
        )
    ):
        return None

    def normalized(code: CodeType) -> CodeType:
        return code.replace(co_filename="", co_consts=tuple(
            normalized(value) if type(value) is CodeType else value for value in code.co_consts
        ))

    def digest(code: CodeType) -> str:
        return sha256(dump_code(normalized(code), 2)).hexdigest()

    timer_type, thread_type, condition_type, event_type = (
        threading.Timer, threading.Thread, threading.Condition, threading.Event
    )
    if any(type(cls) is not type for cls in (timer_type, thread_type, condition_type, event_type)):
        return None
    thread_dict = vars(thread_type).get("__dict__")
    lock_type = type(allocate_lock())
    if type(thread_dict) is not GetSetDescriptorType or thread_dict.__objclass__ is not thread_type:
        return None
    condition_wait = vars(condition_type).get("wait")
    event_wait = vars(event_type).get("wait")
    timer_run = vars(timer_type).get("run")
    if any(
        type(fn) is not FunctionType or digest(fn.__code__) != expected
        for fn, expected in (
            (condition_wait, "a7585c57b79912ed54fd164c07d921fa4bfb6aef2f2ea9804eef81d64a1abc41"),
            (event_wait, "ba2cd1bbd0e1bb92777413ef94e8828bd96e5351664d72b25934909ea6622651"),
            (timer_run, "ea7611319ee87a3478ec064a58e977e0a85161926c81902cb4530c25543b70f8"),
        )
    ):
        return None
    wait_code, event_code, timer_code = (
        condition_wait.__code__, event_wait.__code__, timer_run.__code__
    )
    # The reviewed CPython 3.12 Condition.wait calls the exact native lock
    # once at this offset when given a positive timeout.
    timed_acquire = 278
    approved_callback: CodeType | None = None

    def still_blocked(ticket: tuple[int, Any]) -> bool:
        ident, waiter = ticket
        frames = current_frames()
        return (
            thread_count() == 1
            and len(frames) == 2
            and thread_identity() in frames
            and frames.get(ident) is waiter
            and waiter.f_lasti == timed_acquire
        )

    def checkpoint(item: Any) -> tuple[int, Any] | None:
        nonlocal approved_callback
        if item is None or thread_count() != 1:
            return None
        frames = current_frames()
        frames.pop(thread_identity(), None)
        if len(frames) != 1:
            return None
        ident, waiter = frames.popitem()
        event = waiter.f_back
        running_timer = event.f_back if event is not None else None
        if (
            waiter.f_code is not wait_code
            or waiter.f_lasti != timed_acquire
            or event is None
            or event.f_code is not event_code
            or running_timer is None
            or running_timer.f_code is not timer_code
        ):
            return None
        wait_locals, timer_locals = waiter.f_locals, running_timer.f_locals
        if any(
            type(values) is not dict or any(type(key) is not str for key in values)
            for values in (wait_locals, timer_locals)
        ):
            return None
        lock = wait_locals.get("waiter")
        interval = wait_locals.get("timeout")
        timer = timer_locals.get("self")
        if type(lock) is not lock_type or type(interval) not in (float, int) or not interval > 0:
            return None
        if type(timer) is not timer_type:
            return None
        fields = thread_dict.__get__(timer, timer_type)
        if type(fields) is not dict or any(type(key) is not str for key in fields):
            return None
        callback = fields.get("function")
        args = fields.get("args")
        kwargs = fields.get("kwargs")
        if (
            type(callback) is not FunctionType
            or type(args) is not tuple
            or len(args) != 2
            or args[0] is not item
            or type(kwargs) is not dict
            or kwargs
        ):
            return None
        scope = callback.__globals__
        if any(type(key) is not str for key in scope):
            return None
        module_name = scope.get("__name__")
        if (
            type(module_name) is not str or module_name != "pytest_timeout"
            or scope.get("timeout_timer") is not callback
        ):
            return None
        callback_code = callback.__code__
        if callback_code is not approved_callback:
            # Stock pytest-timeout 2.4.0 thread callback.
            if digest(callback_code) != "35c4d2bb4a5707516d213964521d3e9ddb2cd16fe668a70c3662f4c2eb7f5359":
                return None
            approved_callback = callback_code
        ticket = (ident, waiter)
        return ticket if still_blocked(ticket) else None

    def watch_return(tool_id: int, code: CodeType, callback: Any) -> None:
        register_callback(tool_id, return_event, callback)
        set_local_events(tool_id, code, return_event if callback is not None else 0)

    return checkpoint, still_blocked, get_frame, watch_return


_TRIO_WORKER_CODE_DIGEST = "d6034cc5602110c90e75bba7668b219b830dcec3af0324dcaf44ef4f3e7d0713"
_TRIO_LOCK_WAIT_OFFSET = 58


def _signature_trio_guard(sha256: Any, dump_code: Any) -> Any:
    """Observe native lock calls in the reviewed Trio 0.32.0 worker loop."""
    import _thread

    mon = sys.monitoring
    register, set_local = mon.register_callback, mon.set_local_events
    get_local, get_global, get_tool = mon.get_local_events, mon.get_events, mon.get_tool
    get_frame, frames_now, get_trace, get_profile = (
        sys._getframe, sys._current_frames, sys.gettrace, sys.getprofile,
    )
    count, ident, allocate = _thread._count, _thread.get_ident, _thread.allocate_lock
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (register, mon, "register_callback"), (set_local, mon, "set_local_events"),
            (get_local, mon, "get_local_events"), (get_global, mon, "get_events"),
            (get_tool, mon, "get_tool"), (get_frame, sys, "_getframe"),
            (frames_now, sys, "_current_frames"), (get_trace, sys, "gettrace"),
            (get_profile, sys, "getprofile"), (count, _thread, "_count"),
            (ident, _thread, "get_ident"), (allocate, _thread, "allocate_lock"),
        )
    ):
        return None
    call, c_return, c_raise = mon.events.CALL, mon.events.C_RETURN, mon.events.C_RAISE
    events = (call, c_return, c_raise)
    if any(type(event) is not int for event in events) or events != (16, 32768, 65536):
        return None

    lock_type = type(allocate())
    acquire, locked = lock_type.acquire, lock_type.locked
    code: CodeType | None = None
    tool: int | None = None
    epoch = -1
    waiting: dict[int, tuple[Any, Any]] = {}

    def entered(frame_code: CodeType, offset: int, callee: Any, receiver: Any) -> None:
        if frame_code is not code or offset != _TRIO_LOCK_WAIT_OFFSET:
            return
        thread = ident()
        waiting.pop(thread, None)
        if (
            epoch == _SIGNATURE_MONITOR_EPOCH
            and callee is acquire and type(receiver) is lock_type
            and get_trace() is None and get_profile() is None
        ):
            frame = get_frame(1)
            if frame.f_code is code and frame.f_lasti == offset:
                # Each acquisition gets its own identity, even when a job leaves
                # the worker in the same frame, at the same offset, on the same lock.
                waiting[thread] = (frame, receiver)

    def exited(frame_code: CodeType, offset: int, _callee: Any, _receiver: Any) -> None:
        if frame_code is code and offset == _TRIO_LOCK_WAIT_OFFSET:
            waiting.pop(ident(), None)

    callbacks = ((call, entered), (c_return, exited), (c_raise, exited))

    def arm(candidate: CodeType, tool_id: int, arm_return: Any) -> None:
        nonlocal code, tool, epoch
        if (
            code is not None
            or type(candidate.co_filename) is not str
            or not candidate.co_filename.replace(chr(92), "/").endswith("/trio/_core/_thread_cache.py")
            or sha256(dump_code(candidate.replace(co_filename=""), 2)).hexdigest() != _TRIO_WORKER_CODE_DIGEST
            or get_tool(tool_id) != "pyrn-worker-tia-repo"
            or get_local(tool_id, candidate) or get_global(tool_id)
            or not arm_return()
        ):
            return
        previous = []
        try:
            for event, callback in callbacks:
                old = register(tool_id, event, callback)
                previous.append((event, old))
                if old is not None:
                    return
            # Arm on PY_START, before any acquisition. A C call already in
            # progress when CALL is enabled need not emit a return event.
            set_local(tool_id, candidate, call)
            code, tool, epoch = candidate, tool_id, _SIGNATURE_MONITOR_EPOCH
        finally:
            if code is None:
                for event, old in reversed(previous):
                    register(tool_id, event, old)

    def disarm() -> None:
        nonlocal code, tool
        waiting.clear()
        if tool is not None:
            with contextlib.suppress(Exception):
                set_local(tool, code, 0)
            for event, _ in callbacks:
                with contextlib.suppress(Exception):
                    register(tool, event, None)
            code, tool = None, None

    def observed_frames() -> dict | None:
        if tool is None or epoch != _SIGNATURE_MONITOR_EPOCH:
            return None
        frames = frames_now()
        if (
            frames.pop(ident(), None) is None
            or not frames or len(frames) != count()
            or epoch != _SIGNATURE_MONITOR_EPOCH
            or sys.monitoring is not mon or get_tool(tool) != "pyrn-worker-tia-repo"
            or get_local(tool, code) != call or get_global(tool)
        ):
            return None
        return frames

    def still_waiting(frame: Any, call: tuple[Any, Any]) -> bool:
        return frame is call[0] and frame.f_lasti == _TRIO_LOCK_WAIT_OFFSET and locked(call[1])

    def checkpoint() -> Any:
        frames = observed_frames()
        if frames is None:
            return None
        calls = {}
        for thread, frame in frames.items():
            call = waiting.get(thread)
            if call is None or not still_waiting(frame, call):
                return None
            calls[thread] = call

        def uninterrupted() -> bool:
            current = observed_frames()
            return current is not None and current.keys() == calls.keys() and all(
                waiting.get(thread) is call and still_waiting(current[thread], call)
                for thread, call in calls.items()
            )

        return uninterrupted

    return arm, checkpoint, disarm


def _native_reentry_guard() -> Any:
    """Detect signal handlers, audit callbacks, and GC across a native-read proof."""
    import _signal
    import faulthandler

    native_type = type
    integer_type, tuple_type = native_type(0), native_type(())
    callbacks = _BOOT_GC_CALLBACKS
    if native_type(callbacks) is not native_type([]):
        return None
    gc_stats, get_signal = _gc.get_stats, _signal.getsignal
    valid_signals, default_interrupt = _signal.valid_signals, _signal.default_int_handler
    faults_enabled = faulthandler.is_enabled
    if any(
        native_type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (gc_stats, _gc, "get_stats"),
            (get_signal, _signal, "getsignal"),
            (faults_enabled, faulthandler, "is_enabled"),
            (valid_signals, _signal, "valid_signals"),
            (default_interrupt, _signal, "default_int_handler"),
        )
    ):
        return None

    signals = tuple_type(valid_signals())
    fatal_signals = frozenset(
        signum for name in ("SIGILL", "SIGFPE", "SIGSEGV", "SIGBUS", "SIGABRT")
        if native_type(signum := vars(_signal).get(name)) is integer_type
    )
    uncatchable_signals = ()
    if native_type(sys) is ModuleType and sys.platform == "darwin":
        import posix

        uname = posix.uname
        if (
            native_type(uname) is BuiltinFunctionType and uname.__self__ is posix
            and uname.__name__ == "uname" and uname().sysname == "Darwin"
        ):
            # Darwin reports None for SIGKILL and SIGSTOP. Neither can run a handler.
            uncatchable_signals = (9, 17)

    alarm = vars(_signal).get("SIGALRM")

    def stock_signal_handlers(watched) -> bool:
        for signum in signals:
            handler = get_signal(signum)
            if watched is not None and signum == alarm:
                if handler is not watched:
                    return False
                continue
            if handler is None and (
                signum in uncatchable_signals or (signum in fatal_signals and faults_enabled())
            ):
                continue
            if handler is not default_interrupt and not (
                native_type(handler) is integer_type and handler in (0, 1)
            ):
                return False
        return True

    def gc_collections() -> tuple[int, ...]:
        return tuple_type(stat["collections"] for stat in gc_stats())

    def checkpoint(watched=None) -> Any:
        if _UNVERIFIED_AUDIT_CALLBACK or callbacks or not stock_signal_handlers(watched):
            return None
        collections = gc_collections()

        def unchanged() -> bool:
            # An empty callback list still permits cyclic finalizers.
            return (
                not _UNVERIFIED_AUDIT_CALLBACK and not callbacks
                and stock_signal_handlers(watched) and gc_collections() == collections
            )

        return unchanged

    return checkpoint


_MetadataLookupMonitor = namedtuple(
    "_MetadataLookupMonitor", "get_frame get_local set_local call_event stat stat_offset matches"
)


def _metadata_lookup_monitor() -> Any:
    """Observe the stock stat preceding both cached and fresh metadata lookups."""
    if sys.implementation.name != "cpython" or sys.version_info < (3, 12):
        return None
    from dis import get_instructions

    if os.name == "nt":
        import nt as native_os
    elif os.name == "posix":
        import posix as native_os
    else:
        return None

    mon = sys.monitoring
    get_frame = sys._getframe
    get_local, set_local = mon.get_local_events, mon.set_local_events
    stat = native_os.stat
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (get_frame, sys, "_getframe"),
            (get_local, mon, "get_local_events"),
            (set_local, mon, "set_local_events"),
            (stat, native_os, "stat"),
        )
    ):
        return None

    source = (
        "import os\n"
        "def mtime(self):\n"
        "    with suppress(OSError):\n"
        "        return os.stat(self.root).st_mtime\n"
        "    self.lookup.cache_clear()\n"
    )
    # Compile, but never execute, the stock source under this interpreter.
    template = next(code for code in compile(source, "<metadata mtime>", "exec").co_consts if type(code) is CodeType)
    after_stat = False
    stat_offset = None
    for instruction in get_instructions(template):
        if instruction.opname == "LOAD_ATTR" and instruction.argval == "stat":
            after_stat = True
        elif after_stat and instruction.opname == "CALL":
            stat_offset = instruction.offset
            break
    if stat_offset is None:
        return None

    def matches(frame: Any, code: CodeType) -> bool:
        # The same source shape is compiled by the running interpreter so CALL
        # offsets do not depend on a particular CPython release's inline caches.
        if (
            frame.f_code is not code or code.co_code != template.co_code
            or code.co_exceptiontable != template.co_exceptiontable
            or len(code.co_consts) != 1 or code.co_consts[0] is not None
            or not all(type(name) is str for name in (*code.co_names, *code.co_varnames))
            or code.co_names != template.co_names or code.co_varnames != template.co_varnames
        ):
            return False
        registry = sys.modules
        if type(registry) is not dict or any(type(key) is not str for key in registry):
            return False
        metadata = registry.get("importlib.metadata")
        if type(metadata) is not ModuleType or frame.f_globals is not vars(metadata):
            return False
        namespace = frame.f_globals
        if any(type(key) is not str for key in namespace):
            return False
        fastpath = namespace.get("FastPath")
        if type(fastpath) is not type:
            return False
        members = type.__dict__["__dict__"].__get__(fastpath)
        if any(type(key) is not str for key in members):
            return False
        prop = members.get("mtime")
        return type(prop) is property and type(prop.fget) is FunctionType and prop.fget.__code__ is code

    return _MetadataLookupMonitor(get_frame, get_local, set_local, mon.events.CALL, stat, stat_offset, matches)


_METADATA_CHILDREN_CODE = "6cbf3e7ee734499fbe6e1aa6e85e99bedb9eb64ec9930cc499f542d1ec5c7f30"
_METADATA_LOOKUP_CODE = "0635e42ee3dbe934be6f136920acc8167d04f00c74ba15e03c078092a9ee9fb1"
_METADATA_FREEZE_CODE = "2c8d704892e377970e65703fe9af65bc5ba64930f2a6da341ba78e135fff3aef"
_METADATA_LISTDIR = 94
_METADATA_CHILDREN_CALLER = 254
_METADATA_CHILDREN_RETURN = 120
_METADATA_LOOKUP_RETURN = 874
_METADATA_LOOKUP_IMPL_CODE = "6e60f983b0edff71d337bab2bcdc8710513f18239dc2e932cc2b8175c3ce55ff"
_METADATA_METHOD_CACHE_CODE = "dadfcbd0dc433ab288b12aa106c412ac255631af847997ebb9d4cccfa89889c9"
_METADATA_FASTPATH_SEARCH_CODE = "71ea8de60887f6962d62fdfb240dae48efab64783aee92afc332544c23100b36"
_METADATA_FINDER_GENERATOR_CODE = "bc4f16ddd5113dd9a6dd525a0a7772c6da209fb604824dce80524c10a5d2a668"
_METADATA_LOOKUP_SEARCH_CODE = "79d2854fa0140501fd4135c4b5eeaf989200b4598639d9aac8a3e7d31987ae62"
_METADATA_MISSING_CODE = "796c5b16410575091eee7abb598e634bf6a5991f7bd4655ae897c899b97ceb6e"
_METADATA_PREPARED_BOOL_CODE = "d603cd2fbffc9da968ff6b60d5d99c076c03ec26d7fe4f76f0476d3ed467e15a"
# CPython 3.12.15 reports either LOAD_ATTR itself or its last cache
# entry while the stock FastPath.mtime property is running.
_METADATA_FASTPATH_MTIME_CALLERS = (26, 44)
_METADATA_FASTPATH_MEMO_CALL = 46
_METADATA_FINDER_SEARCH_CALLER = 46
_METADATA_SEARCH_LOOKUP = 82
_METADATA_SEARCH_RETURN = 372
_MAX_VERIFIED_DIRECTORY_NAMES = 4096


class _MetadataRootListing:
    """A candidate-free directory read while constructing a stock Lookup."""

    def __init__(
        self, child: Any, parent: Any, confirmed: Any, finish: Any, child_events: int, parent_events: int
    ) -> None:
        self.child = child
        self.parent = parent
        self.confirmed = confirmed
        self.finish = finish
        self.child_events = child_events
        self.parent_events = parent_events
        self.saw_listdir = False
        self.audited = False
        self.candidate_free = False
        self.inventory_use: _MetadataRootUse | None = None


class _MetadataRootUse:
    def __init__(
        self, parent: Any, cap: _ActiveTestCapture | _CollectionCapture, caller: str | None,
        receipt: tuple | None, unchanged: Any, path: str, rel: str,
    ) -> None:
        self.parent = parent
        self.cap = cap
        self.caller = caller
        self.receipt = receipt
        self.unchanged = unchanged
        self.path = path
        self.rel = rel
        self.called_cache = False
        self.search: Any = None


class _RunModuleCall:
    """One standalone runpy call. Keep the reflective warning until its return is proved."""

    def __init__(self, tracer, frame, line, rel, sym_key):
        self.caller, self.rel, self.sym_key = frame, rel, sym_key
        self.scan = scan = tracer._stock_directory_monitor
        self.cap = tracer.active
        self.alarm = None
        self.audited = self.started = None
        self.unowned_dirs: dict[str, int] = {}
        self.finder_dirs: set[str] = set()
        self.epoch = _SIGNATURE_MONITOR_EPOCH
        if (
            scan is None or not scan.quiet(*scan.tools) or _UNVERIFIED_AUDIT_CALLBACK
            or self.cap is None or self.cap.file_path != rel or self.cap.run_module_source is not None
            or tracer.granularity == "file"
            or tracer._fixture_capture_stack or rel in tracer._stale_reflect_files
            or frame.f_code.co_qualname != self.cap.nodeid.partition("::")[2].partition("[")[0]
        ):
            raise ValueError
        # Validate the whole line. A second reflective operation on the same
        # line must never borrow this call's proof.
        if scan.get_instructions.__code__ is not scan.instructions_code:
            raise ValueError
        ops = [op for op in scan.get_instructions(frame.f_code) if op.positions.lineno == line]
        # CPython assigns the implicit return to the final expression's
        # exact span. A separate return on the same line has its own span.
        if (
            len(ops) >= 2 and ops[-1].opname == "RETURN_CONST" and ops[-1].argval is None
            and ops[-2].opname == "POP_TOP" and ops[-2].positions.col_offset is not None
            and ops[-1].positions == ops[-2].positions
        ):
            ops.pop()
        if (
            ops[0].offset != frame.f_lasti or ops[0].opname != "LOAD_GLOBAL" or ops[0].argval != "runpy"
            or ops[1].opname != "LOAD_ATTR" or ops[1].argval != "run_module"
            or ops[2].opname != "LOAD_CONST" or type(ops[2].argval) is not str
            or [op.opname for op in ops[-4:]] != ["LOAD_CONST", "KW_NAMES", "CALL", "POP_TOP"]
            or ops[-4].argval != "__main__" or ops[-3].argval != ("run_name",) or ops[-2].arg != 2
        ):
            raise ValueError
        # The parent of a Python frame points to the last CALL cache entry.
        self.offset = ops[-1].offset - 2
        name = ops[2].argval
        if len(ops) != 7:
            if (
                len(ops) != 10 or not name.endswith(".") or ops[3].opname != "LOAD_FAST"
                or ops[4].opname != "FORMAT_VALUE" or ops[4].arg != 0
                or ops[5].opname != "BUILD_STRING" or ops[5].arg != 2
                or tracer._direct_param_trace is None
            ):
                raise ValueError
            param = ops[3].argval
            value = frame.f_locals[param]
            if (
                type(value) is not str or not value.isidentifier()
                or param not in tracer._direct_param_trace[1]()
                or tracer._direct_param_trace[2].get(param) is not value
            ):
                raise ValueError
            name += value
        if not name.isascii() or not all(part.isidentifier() for part in name.split(".")):
            raise ValueError
        self.name = name
        self.source = name.replace(".", "/") + ".py"
        self.path = scan.root + self.source
        self.paths = self.search_path()
        module = frame.f_globals["runpy"]
        if type(module) is not ModuleType or sys.modules["runpy"] is not module:
            raise ValueError
        self.namespace = vars(module)
        if not self.stock_bindings():
            raise ValueError
        frozen = {c.co_name: c for c in scan.frozen("runpy").co_consts if type(c) is CodeType}
        self.functions = {}
        for key in ("run_module", "_get_module_details", "_run_code"):
            fn = self.namespace[key]
            if (
                type(fn) is not FunctionType or fn.__globals__ is not self.namespace
                or fn.__builtins__ is not scan.builtins or fn.__closure__ is not None
                or scan.dumps(fn.__code__, 2) != scan.dumps(frozen[key], 2)
            ):
                raise ValueError
            self.functions[key] = fn, fn.__code__
        self.code = self.functions["run_module"][1]
        tracer._arm_metadata_root_code(self.code, sys.monitoring.events.PY_RETURN)
        if scan.checkpoint() is None:
            self.watch_timeout(tracer)
            if self.alarm is None:
                raise ValueError

    def search_path(self):
        scan = self.scan
        if type(sys.path) is not list or any(type(entry) is not str for entry in sys.path):
            raise ValueError
        paths = tuple(sys.path)
        # A newly added external directory could provide a shadowing package
        # on replay without any checkout input changing.
        if tuple(p for p in paths if not (p == scan.root[:-1] or p.startswith(scan.root))) != scan.external_paths:
            raise ValueError
        return paths

    def package_paths_match(self):
        if self.search_path() != self.paths:
            return False
        # Check the actual search locations, including already loaded
        # packages. A namespace can include the same checkout root twice.
        scan = self.scan
        parts = self.name.split(".")
        for i in range(1, len(parts)):
            package = sys.modules[".".join(parts[:i])]
            if type(package) is not ModuleType:
                return False
            paths = vars(package)["__path__"]
            if type(paths) is scan.namespace_path:
                paths = scan.instance_dict(paths, scan.namespace_path)["_path"]
            expected = scan.root + "/".join(parts[:i])
            if type(paths) is not list or not paths or any(type(p) is not str or p != expected for p in paths):
                return False
        return True

    def stock_bindings(self):
        scan = self.scan
        return (
            self.namespace.get("exec", scan.builtins["exec"]) is scan.execute
            and scan.builtins["compile"] is scan.compile and io.open is scan.read
            and scan.external["SourceFileLoader"] is scan.source_loader
            and scan.member(scan.source_loader, "get_code") is scan.get_code
            and scan.get_code.__code__ is scan.loader_code
        )

    def watch_timeout(self, tracer):
        # pytest-timeout 2.4.0 uses SIGALRM while running an item. Watch the
        # actual handler without changing the deadline or replacing the signal.
        handler = self.scan.get_alarm()
        if type(handler) is not FunctionType or not self.scan.matches(
            handler.__code__, "a7f3faff37a20a04102b931cb5451d402552149ac88fc1adbb69986a7aec5f56"
        ):
            return
        namespace = handler.__globals__
        timeout = namespace.get("timeout_sigalrm")
        if (
            sys.modules.get("pytest_timeout") is None or namespace is not vars(sys.modules["pytest_timeout"])
            or type(timeout) is not FunctionType or timeout.__globals__ is not namespace
            or not self.scan.matches(timeout.__code__, "973f1b034bfc08c20f94e7958bfe5f55e61fdfe4254822fd5c4c6a427ebb6cb5")
            or handler.__closure__[0].cell_contents is not tracer._active_item
        ):
            return
        delay, interval = self.scan.get_timer()
        if interval != 0 or delay <= 0 or self.scan.checkpoint(handler) is None:
            return
        tracer._arm_metadata_root_code(handler.__code__, sys.monitoring.events.PY_START)
        self.alarm = handler, handler.__code__, timeout, timeout.__code__, delay

    def deadline_unchanged(self):
        if self.alarm is None:
            return True
        handler, code, timeout, timeout_code, delay = self.alarm
        left, interval = self.scan.get_timer()
        return (
            0 < left <= delay and interval == 0 and self.scan.get_alarm() is handler
            and handler.__code__ is code and handler.__globals__.get("timeout_sigalrm") is timeout
            and timeout.__code__ is timeout_code
        )

    def audit(self, frame, code):
        # The exec event and the actual module entry must agree on both
        # the code object and the frame of the frozen helper that runs it.
        parent = frame.f_back
        if (
            self.audited is None and frame.f_code is self.functions["_run_code"][1]
            and frame.f_globals is self.namespace and frame.f_lasti == 220
            and parent.f_code is self.code and parent.f_globals is self.namespace and parent.f_lasti == 98
            and parent.f_back is self.caller and self.caller.f_lasti == self.offset
            and type(code) is CodeType and code.co_filename == self.path and code.co_name == "<module>"
            and parent.f_locals.get("code") is code and frame.f_locals.get("code") is code
            and self.package_paths_match()
        ):
            self.audited = frame, code

    def enter(self, frame):
        if self.audited is not None and self.audited[0] is frame.f_back and self.audited[1] is frame.f_code:
            self.started = frame.f_globals

    def finish(self, tracer, frame, result):
        scan = self.scan
        local = frame.f_locals
        if (
            self.started is None or self.started is not result or tracer.active is not self.cap
            or frame.f_back is not self.caller or self.caller.f_lasti != self.offset
            or self.audited[0].f_back is not frame or self.audited[1] is not local["code"]
            # Import analysis skips hazards inside __main__ guards. Executing
            # a script with such a guard needs a different dependency proof.
            or "__name__" in local["code"].co_names
            or local["init_globals"] is not None or local["alter_sys"] is not False
            or type(local["mod_name"]) is not str or local["mod_name"] != self.name
            or type(local["run_name"]) is not str or local["run_name"] != "__main__"
            or any(self.namespace[k] is not fn or fn.__code__ is not c for k, (fn, c) in self.functions.items())
            or self.epoch != _SIGNATURE_MONITOR_EPOCH or not scan.quiet(*scan.tools) or _UNVERIFIED_AUDIT_CALLBACK
            or not self.stock_bindings() or not self.deadline_unchanged() or not self.package_paths_match()
            or self.source not in self.cap.executed_py_files
            or self.source + "::<module>" not in self.cap.executed_symbols
            or self.source in tracer._stale_reflect_files or self.rel in tracer._stale_reflect_files
        ):
            return False
        spec = scan.instance_dict(local["mod_spec"], scan.spec_type)
        loader_cls = scan.source_loader
        slot = scan.member(loader_cls, "__dict__")
        if type(spec["loader"]) is not loader_cls or type(slot) is not GetSetDescriptorType:
            return False
        loader = slot.__get__(spec["loader"])
        if (
            type(spec["origin"]) is not str or spec["origin"] != self.path
            or type(loader["path"]) is not str or loader["path"] != self.path
            or type(loader["name"]) is not str or loader["name"] != self.name
            or set(loader) != {"name", "path"}
            or type(spec["name"]) is not str or spec["name"] != self.name
            or spec["submodule_search_locations"] is not None or result.get("__spec__") is not local["mod_spec"]
        ):
            return False
        # Bind the executed code itself. A source filename alone is also
        # compatible with a stale bytecode cache or a substituted loader.
        missing = self.resolve_inputs(tracer)
        if missing is None or scan.lstat(self.path).st_mode & 0o170000 != 0o100000:
            return False
        with scan.read(self.path, "rb") as src:
            original = scan.compile(src.read().decode("utf-8-sig"), self.path, "exec", dont_inherit=True)
        if scan.dumps(local["code"], 2) != scan.dumps(original, 2):
            return False
        tracer._add_cap_asset(self.cap, self.source)
        self.cap.boot_absent_assets.update(missing)
        self.cap.run_module_source = self.source
        self.cap.module_finders.update(self.finder_dirs)
        self.cap.listed_dirs.update(self.unowned_dirs)
        return True

    def resolve_inputs(self, tracer):
        scan = self.scan
        # Namespace parents and a same-name package can change resolution
        # without modifying the executed file. Verify their absence on replay.
        stem = self.source[:-3]
        extensions = scan.extensions
        missing = {stem, *(stem + suffix for suffix in extensions)}
        prefixes = stem.split("/")
        for i in range(1, len(prefixes)):
            folder = "/".join(prefixes[:i])
            init = folder + "/__init__.py"
            if scan.lstat(scan.root + folder).st_mode & 0o170000 != 0o040000:
                return None
            try:
                stat = scan.lstat(scan.root + init)
            except FileNotFoundError:
                missing.update((init, init + "c", folder + ".py", folder + ".pyc"))
                missing.update(folder + suffix for suffix in extensions)
            else:
                if stat.st_mode & 0o170000 != 0o100000 or stat.st_size:
                    return None
                tracer._add_cap_asset(self.cap, init)
            missing.update(folder + "/__init__" + suffix for suffix in extensions)
        # An extra search root inside the checkout can introduce another
        # namespace portion or shadow the original package on the next run.
        for entry in self.paths:
            if not entry.startswith("/"):
                return None
            if entry.startswith(scan.root) and entry != scan.root:
                directory = entry[len(scan.root):].rstrip("/")
                if any(part in ("", ".", "..") for part in directory.split("/")):
                    return None
                candidate = directory + "/" + prefixes[0]
                missing.update(candidate + suffix for suffix in ("", ".py", ".pyc", *extensions))
        for path in missing:
            try:
                scan.lstat(scan.root + path)
            except FileNotFoundError:
                continue
            return None
        return missing


class _StockDirectoryMonitor:
    """Discharge only the unowned listing in a completed stock collection call.

    The import finder inside a custom hook still binds the directory and
    its contents. Only a distinct verified metadata lookup can omit contents.
    """

    def __init__(self, tracer, get_frame, native, matches, quiet, checkpoint, instance_dict, member):
        import builtins
        import pathlib
        import pluggy

        import _imp
        import _signal
        import dis
        import marshal

        self.pending = None
        self.matches = matches
        alarm, timer = _signal.getsignal, _signal.getitimer
        if type(timer) is not BuiltinFunctionType or timer.__self__ is not _signal or timer.__name__ != "getitimer":
            raise ValueError("unverified signal timer")
        self.get_alarm = lambda signum=_signal.SIGALRM: alarm(signum)
        self.get_timer = lambda which=_signal.ITIMER_REAL: timer(which)
        self.get_frame = get_frame
        self.checkpoint = checkpoint
        self.instance_dict = instance_dict
        self.member = member
        self.root = tracer.root_str
        self.quiet = quiet
        self.tools = (tracer.tool_id, tracer.repo_tool_id)
        self.builtins = vars(builtins)
        self.native = native
        self.listdir, self.scan, self.entry = native.listdir, native.scandir, native.DirEntry
        self.posix_path = pathlib.PosixPath
        self.fspath = self.posix_path.__fspath__
        self.path_str = self.posix_path.__str__
        self.cache = sys.path_importer_cache
        self.external = vars(sys.modules["_frozen_importlib_external"])
        self.finder = self.external["FileFinder"]
        self.path_finder = self.external["PathFinder"]
        self.main = vars(sys.modules["_pytest.main"])
        self.pathlib = vars(sys.modules["_pytest.pathlib"])
        self.directory = self.main["Dir"]
        self.scan_fn = self.pathlib["scandir"]
        self.sort_key, = self.scan_fn.__defaults__
        self.fill = self.finder._fill_cache.__code__
        self.find = self.finder.find_spec.__code__
        self.get_spec = self.path_finder._get_spec.__code__
        self.find_spec = self.path_finder.find_spec.__code__
        # Pin native operations before loading conftests and project plugins.
        self.get_instructions = dis.get_instructions
        self.instructions_code = dis.get_instructions.__code__
        self.frozen = _imp.get_frozen_object
        self.dumps = marshal.dumps
        self.read = io.open
        self.compile = builtins.compile
        self.execute = builtins.exec
        self.lstat = native.lstat
        self.extensions = tuple(_imp.extension_suffixes())
        self.external_paths = tuple(
            p for p in sys.path if type(p) is str and not (p == self.root[:-1] or p.startswith(self.root))
        )
        self.namespace_path = self.external["_NamespacePath"]
        self.source_loader = self.external["SourceFileLoader"]
        self.spec_type = sys.modules["_frozen_importlib"].ModuleSpec
        self.get_code = self.source_loader.get_code
        self.loader_code = self.get_code.__code__
        self.scandir = None
        # These fingerprints cover the bytecode, nested code and the call and
        # return offsets below. Never use filenames or qualnames as evidence.
        if (
            not matches(self.fill, "71c0e2704c5a0ecda2df101beb5e89cb5ecc19c00503affbb6701d922cc3adca")
            or not matches(self.find, "c3231fbe996452a1da4e64ba5ea017d62b51efd6383384f69ea4ad89b31446fb")
            or not matches(self.get_spec, "2d49fd1e671ce3c2f8638c834039ae8d4d09cd26ee7190d3327db904000a604e")
            or not matches(self.find_spec, "176c84c81f821ff6c15924840a8ecc9dfd94b961fbb885d47355327f47dcf37c")
        ):
            raise ValueError("unverified import machinery")
        if sys.modules["pytest"].__version__ == "9.2.0":
            # Only the frozen importer is reviewed here. Do not retire
            # unowned metadata vetoes or assume anything about pytest scans.
            tracer._arm_metadata_root_code(self.fill, sys.monitoring.events.CALL | sys.monitoring.events.PY_RETURN)
            return
        self.scandir = self.scan_fn.__code__
        self.collect = self.directory.collect.__code__
        if (
            sys.modules["pytest"].__version__ != "9.1.1"
            or type(self.scan) is not BuiltinFunctionType or self.scan.__self__ is not native
            or self.scan.__name__ != "scandir"
            or not matches(self.scandir, "2deadf0916545dfe93db399708f0814c2645b9330f2f4d1f6030c743d54b5227")
            or not matches(self.collect, "05e4e480eceff55f6c8b287f1dbf494f57da3c6c557cf08efb534a7682466345")
            or not matches(self.sort_key.__code__, "57ca5572954444bb70309a35a50c2c8102dfbc5d2758f96d4f07d495ad117238")
        ):
            raise ValueError("unverified directory collector")
        self.sort_code = self.sort_key.__code__
        # Capture known hooks before _prepareconfig loads conftests or plugins.
        self.config = sys.modules["_pytest.config"].Config
        self.manager = sys.modules["_pytest.config"].PytestPluginManager
        self.relay, self.caller, self.impl = pluggy.HookRelay, pluggy.HookCaller, pluggy.HookImpl
        self.hooks = {}
        for name, owners in (
            ("pytest_ignore_collect", (sys.modules["_pytest.main"], _WorkerPlugin)),
            ("pytest_collect_directory", (sys.modules["_pytest.main"], sys.modules["_pytest.python"])),
            ("pytest_collect_file", (sys.modules["_pytest.python"], sys.modules["_pytest.doctest"])),
            ("pytest_pycollect_makemodule", (sys.modules["_pytest.python"],)),
            ("pytest_make_collect_report", (
                sys.modules["_pytest.runner"], sys.modules["_pytest.capture"].CaptureManager,
                sys.modules["_pytest.fixtures"].FixtureManager,
            )),
        ):
            functions = [vars(owner)[name] for owner in owners]
            self.hooks[name] = [(fn, fn.__code__) for fn in functions]
        for code in (self.fill, self.scandir):
            tracer._arm_metadata_root_code(code, sys.monitoring.events.CALL | sys.monitoring.events.PY_RETURN)

    def stock_hooks(self, config):
        if type(config) is not self.config:
            return False
        manager = vars(config)["pluginmanager"]
        if type(manager) is not self.manager:
            return False
        relay = vars(manager)["hook"]
        if type(relay) is not self.relay:
            return False
        for name, allowed in self.hooks.items():
            caller = vars(relay)[name]
            if type(caller) is not self.caller or type(caller._hookimpls) is not list:
                return False
            for impl in caller._hookimpls:
                if type(impl) is not self.impl:
                    return False
                fn = impl.function
                if type(fn) is MethodType:
                    fn = fn.__func__
                if not any(fn is expected and fn.__code__ is code for expected, code in allowed):
                    return False
        return True

    def stock_caller(self, frame, path):
        parent = frame.f_back
        if not self.quiet(*self.tools) or frame.f_builtins is not self.builtins or parent.f_builtins is not self.builtins:
            return False
        if frame.f_code is self.fill:
            finder = frame.f_locals["self"]
            attrs = self.instance_dict(finder, self.finder)
            if attrs is None or type(attrs.get("path")) is not str or attrs["path"] != path:
                return False
            return (
                sys.path_importer_cache is self.cache and self.cache.get(path) is finder
                and self.member(self.finder, "path") is None and "_fill_cache" not in attrs
                and self.member(self.finder, "_fill_cache").__code__ is self.fill
                and self.member(self.finder, "find_spec").__code__ is self.find
                and self.external["_os"] is self.native and self.native.listdir is self.listdir
                and frame.f_globals is self.external and parent.f_locals["self"] is finder
                and parent.f_code is self.find and parent.f_lasti == 212 and parent.f_globals is self.external
                and parent.f_back.f_code is self.get_spec and parent.f_back.f_lasti == 122
                and parent.f_back.f_back.f_code is self.find_spec and parent.f_back.f_back.f_lasti == 72
            )
        return (
            frame.f_globals is self.pathlib and parent.f_globals is self.main
            and parent.f_code is self.collect and parent.f_lasti == 92
            and type(parent.f_locals["self"]) is self.directory
            and self.member(self.directory, "collect").__code__ is self.collect
            and self.main["scandir"] is self.pathlib["scandir"] is self.scan_fn
            and self.scan_fn.__code__ is self.scandir and self.pathlib["os"] is os
            and os.scandir is self.native.scandir is self.scan
            and self.member(self.posix_path, "__fspath__") is self.fspath
            and self.member(self.posix_path, "__str__") is self.path_str
            and frame.f_locals["sort_key"] is self.sort_key and self.sort_key.__code__ is self.sort_code
            and self.stock_hooks(parent.f_locals["config"])
        )

    def begin(self, frame, offset, callee, arg, cap, call=None):
        if frame.f_code is self.fill and offset == 104 and callee is self.listdir and type(arg) is str:
            if not arg.startswith(self.root):
                return
            path, event = arg, "os.listdir"
        elif frame.f_code is self.scandir and offset == 40 and callee is self.scan and type(arg) is self.posix_path:
            # Use the string from the native audit event. Do not invoke the
            # path protocol a second time from a monitoring callback.
            if arg is not frame.f_locals["path"]:
                return
            path, event = None, "os.scandir"
        else:
            # Includes the helper's _ignore_error call after entry.is_file failed.
            return
        if not self.stock_caller(frame, path):
            return
        alarm = call.alarm[0] if call is not None and call.alarm is not None else None
        unchanged = self.checkpoint(alarm)
        if unchanged is not None:
            self.pending = (frame, cap, path, event, unchanged, None, None)

    def audit(self, frame, cap, rel, event, path, retained=None):
        if self.pending is None:
            return
        child, owner, expected, kind, unchanged, seen, _ = self.pending
        if (
            frame is child and cap is owner and seen is None and event == kind
            and frame.f_lasti == (104 if event == "os.listdir" else 40)
            and path == self.root + rel and (expected is None or path == expected)
        ):
            self.pending = (frame, cap, path, event, unchanged, rel, retained)
        else:
            self.pending = None

    def finish(self, pending, frame, offset, result, cap):
        child, owner, path, event, unchanged, rel, retained = pending
        if frame is not child or cap is not owner or rel is None or not self.stock_caller(frame, path):
            return
        if event == "os.listdir":
            # FileFinder catches missing and unreadable directories as [].
            if offset not in (526, 528) or result is not None:
                return
            entries, kind = frame.f_locals["contents"], str
        else:
            # Only the normal sorted return, never the missing-directory branch.
            if offset != 194 or result is not frame.f_locals["entries"]:
                return
            entries, kind = result, self.entry
        if type(entries) is list and entries and all(type(e) is kind for e in entries) and unchanged():
            if retained is not None:
                cap = retained
            if cap.unowned_dirs[rel] == 1:
                del cap.unowned_dirs[rel]
            else:
                cap.unowned_dirs[rel] -= 1


def _metadata_root_guard(tracer: _WorkerTracer) -> Any:
    """Verify stock empty metadata lookup provenance on CPython 3.12.15."""
    if sys.implementation.name != "cpython" or sys.version_info[:3] != (3, 12, 15):
        return None

    import _collections
    import _functools
    import itertools
    import _thread
    import abc
    import builtins
    import marshal
    from _sha2 import sha256

    if os.name == "nt":
        import nt as native_os
    elif os.name == "posix":
        import posix as native_os
    else:
        return None

    mon = sys.monitoring
    get_frame, get_trace, get_profile = sys._getframe, sys.gettrace, sys.getprofile
    get_tool, get_local, set_local = mon.get_tool, mon.get_local_events, mon.set_local_events
    listdir, thread_count = native_os.listdir, _thread._count
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (get_frame, sys, "_getframe"), (get_trace, sys, "gettrace"), (get_profile, sys, "getprofile"),
            (get_tool, mon, "get_tool"), (get_local, mon, "get_local_events"),
            (set_local, mon, "set_local_events"), (thread_count, _thread, "_count"),
            (listdir, native_os, "listdir"),
        )
    ):
        return None

    checkpoint = _native_reentry_guard()
    if checkpoint is None:
        return None

    native_type, native_str, native_dict = type, type(""), type({})
    native_list, native_bool = type([]), type(False)
    native_any, native_all, native_tuple, native_len, native_id, native_zip = any, all, tuple, len, id, zip
    native_object, native_exception, native_chain = object, Exception, itertools.chain
    # A stock C type cannot have its methods replaced at runtime.
    if native_type(native_chain) is not type or not native_chain.__flags__ & (1 << 8):
        return None
    class_dict = vars(type)["__dict__"]
    class_mro = vars(type)["__mro__"]
    class_get = type.__getattribute__
    builtin_dict = vars(builtins)
    builtin_bindings = {
        "all": native_all, "any": native_any, "bool": native_bool, "dict": native_dict, "getattr": getattr,
        "len": native_len, "list": native_list, "str": native_str, "super": super,
        "tuple": native_tuple, "type": native_type,
    }
    module_registry = sys.modules
    suppress = contextlib.suppress
    defaultdict = _collections.defaultdict
    return_event = mon.events.PY_RETURN
    dump = marshal.dumps
    fingerprints: dict[int, tuple[CodeType, str]] = {}
    tool_ids = tuple(range(6))
    suppress_codes = {
        "__init__": "2bf8f1602cf3bd5a3b72e14a002c03564753c4c4f45b043a6310ef5496d867a0",
        "__enter__": "fc4a8a7f7114779a1d294e0897a48a2ea1bd5cb8dfdd9cbda7591632f9aeb405",
        "__exit__": "6781b090a8de9d2237ddb208c18f98606ad4a94c718d3e467a480652bd979ac7",
    }

    def normalized_code(code: CodeType) -> CodeType:
        return code.replace(
            co_filename="",
            co_consts=native_tuple(
                normalized_code(value) if native_type(value) is CodeType else value
                for value in code.co_consts
            ),
        )

    def matches_code(code: CodeType, expected: str) -> bool:
        key = native_id(code)
        known = fingerprints.get(key)
        if known is not None:
            return known[0] is code and known[1] == expected
        if sha256(dump(normalized_code(code), 2)).hexdigest() != expected:
            return False
        fingerprints[key] = (code, expected)
        return True

    def reviewed_child(code: CodeType) -> bool:
        return code.co_qualname == "FastPath.children" and matches_code(code, _METADATA_CHILDREN_CODE)

    def plain_mapping(value: Any) -> bool:
        return native_type(value) is native_dict and native_all(native_type(key) is native_str for key in value)

    def member(cls: type, name: str) -> Any:
        for base in class_mro.__get__(cls):
            namespace = class_dict.__get__(base)
            if not native_all(native_type(key) is native_str for key in namespace):
                return None
            if name in namespace:
                return namespace[name]
        return None

    def stock_class(cls: Any, bases: tuple[type, ...], getter: Any, meta: type = type) -> bool:
        if (
            native_type(cls) is not meta or member(meta, "__getattribute__") is not class_get
            or member(meta, "__call__") is not native_type.__call__
        ):
            return False
        mro = class_mro.__get__(cls)
        return (
            native_len(mro) == native_len(bases) + 1
            and native_all(actual is expected for actual, expected in native_zip(mro[1:], bases))
            and native_all(
                native_type(key) is native_str and key != "__getattr__"
                for base in mro for key in class_dict.__get__(base)
            )
            and member(cls, "__getattribute__") is getter
            and member(cls, "__setattr__") is native_object.__setattr__
        )

    def stock_method(cls: type, name: str, expected: str) -> bool:
        fn = member(cls, name)
        return native_type(fn) is FunctionType and matches_code(fn.__code__, expected)

    def instance_dict(obj: Any, cls: type) -> dict | None:
        if native_type(obj) is not cls:
            return None
        descriptor = class_dict.__get__(cls).get("__dict__")
        if (
            native_type(descriptor) is not GetSetDescriptorType
            or descriptor.__objclass__ is not cls or descriptor.__name__ != "__dict__"
        ):
            return None
        namespace = descriptor.__get__(obj)
        return namespace if plain_mapping(namespace) else None

    def stock_metadata() -> dict | None:
        if sys.modules is not module_registry or not plain_mapping(module_registry):
            return None
        metadata = module_registry.get("importlib.metadata")
        if native_type(metadata) is not ModuleType or not plain_mapping(metadata.__dict__):
            return None
        return metadata.__dict__

    def entrypoint_lookup(event: str | None) -> bool:
        namespace = stock_metadata()
        # Skip this check, the directory recorder and the audit or stat callback.
        frame = get_frame(3)
        if namespace is None or frame.f_globals is not namespace:
            return False
        if event == "os.listdir":
            if not reviewed_child(frame.f_code) or frame.f_lasti != _METADATA_LISTDIR:
                return False
            for digest in (_METADATA_LOOKUP_CODE, _METADATA_LOOKUP_IMPL_CODE, _METADATA_METHOD_CACHE_CODE):
                frame = frame.f_back
                if not matches_code(frame.f_code, digest):
                    return False
        elif event is not None or native_id(frame.f_code) not in tracer._metadata_lookup_codes:
            return False
        for digest in (_METADATA_FASTPATH_SEARCH_CODE, _METADATA_FINDER_GENERATOR_CODE):
            frame = frame.f_back
            if frame.f_globals is not namespace or not matches_code(frame.f_code, digest):
                return False
        return frame.f_back.f_code is tracer._entrypoint_loader

    tracer._entrypoint_lookup = entrypoint_lookup

    def quiet(tool: int, repo_tool: int) -> bool:
        return (
            native_type(sys) is ModuleType and _AUDIT_HOOK_INSTALLED
            and not thread_count() and get_trace() is None and get_profile() is None
            and sys.monitoring is mon and get_tool(tool) == "pyrn-worker-tia"
            and get_tool(repo_tool) == "pyrn-worker-tia-repo"
            and not native_any(get_tool(tid) is not None for tid in tool_ids if tid not in (tool, repo_tool))
        )

    def frozen_tables(values: dict, info_class: type, infos: Any, eggs: Any) -> bool:
        freeze = member(info_class, "freeze")
        missing = member(info_class, "__missing__")
        collection_module = module_registry.get("importlib.metadata._collections")
        if native_type(collection_module) is not ModuleType or not plain_mapping(collection_module.__dict__):
            return False
        collection_globals = collection_module.__dict__
        if not (
            values.get("infos") is infos and values.get("eggs") is eggs
            and stock_class(info_class, (defaultdict, native_dict, native_object), defaultdict.__getattribute__)
            and member(info_class, "default_factory") is defaultdict.default_factory
            and member(info_class, "_frozen") is None and member(info_class, "values") is native_dict.values
            and member(info_class, "__getitem__") is native_dict.__getitem__
            and stock_method(info_class, "freeze", _METADATA_FREEZE_CODE)
            and stock_method(info_class, "__missing__", _METADATA_MISSING_CODE)
            and missing.__globals__ is collection_globals and missing.__builtins__ is builtin_dict
            and missing.__closure__ is not None and native_len(missing.__closure__) == 1
            and missing.__closure__[0].cell_contents is info_class
            and all(collection_globals.get(name, builtin_dict.get(name)) is builtin_bindings[name]
                    for name in ("getattr", "super"))
        ):
            return False
        expected = freeze.__code__.co_consts[1]
        for table in (infos, eggs):
            table_values = instance_dict(table, info_class)
            if (
                table_values is None or set(table_values) != {"_frozen"}
                or table.default_factory is not native_list or native_dict.__len__(table)
            ):
                return False
            read_missing = table_values["_frozen"]
            if (
                native_type(read_missing) is not FunctionType
                or read_missing.__code__ is not expected
                or read_missing.__closure__ is None or native_len(read_missing.__closure__) != 1
                or read_missing.__closure__[0].cell_contents is not table
            ):
                return False
        return True

    def start(
        child: Any, root_path: str, tool: int, repo_tool: int, fresh: _MetadataRootUse | None
    ) -> _MetadataRootListing | None:
        parent = child.f_back
        if (
            parent is None or parent.f_lasti != _METADATA_CHILDREN_CALLER
            or parent.f_code.co_qualname != "Lookup.__init__"
            or not matches_code(parent.f_code, _METADATA_LOOKUP_CODE)
            or not plain_mapping(module_registry) or sys.modules is not module_registry
        ):
            return None
        namespace = stock_metadata()
        producer = parent.f_back
        if (
            namespace is None or child.f_globals is not namespace or parent.f_globals is not namespace
            or producer is None or producer.f_globals is not namespace
            or not matches_code(producer.f_code, _METADATA_LOOKUP_IMPL_CODE)
        ):
            return None
        path_class = namespace.get("FastPath")
        lookup_class = namespace.get("Lookup")
        info_class = namespace.get("FreezableDefaultDict")

        def bindings() -> bool:
            return (
                native_type(os) is ModuleType and os.listdir is listdir and namespace.get("os") is os
                and child.f_builtins is builtin_dict and parent.f_builtins is builtin_dict
                and plain_mapping(builtin_dict)
                and native_all(builtin_dict.get(name) is fn for name, fn in builtin_bindings.items())
                and namespace.get("Exception", builtin_dict.get("Exception")) is native_exception
                and namespace.get("suppress") is suppress
                and stock_class(
                    suppress, (contextlib.AbstractContextManager, abc.ABC, native_object),
                    native_object.__getattribute__, abc.ABCMeta,
                )
                and member(suppress, "__new__") is native_object.__new__
                and member(suppress, "_exceptions") is None
                and native_all(stock_method(suppress, name, digest) for name, digest in suppress_codes.items())
                and stock_class(path_class, (native_object,), native_object.__getattribute__)
                and member(path_class, "root") is None
                and stock_class(lookup_class, (native_object,), native_object.__getattribute__)
                and member(lookup_class, "infos") is None and member(lookup_class, "eggs") is None
                and stock_class(info_class, (defaultdict, native_dict, native_object), defaultdict.__getattribute__)
                and member(info_class, "default_factory") is defaultdict.default_factory
                and member(info_class, "_frozen") is None
                and stock_method(info_class, "freeze", _METADATA_FREEZE_CODE)
            )

        if not quiet(tool, repo_tool) or not bindings():
            return None
        child_events = get_local(tool, child.f_code)
        parent_events = get_local(tool, parent.f_code)
        child_mask = return_event | mon.events.CALL
        if child_events not in (0, child_mask) or parent_events not in (0, return_event):
            return None
        unchanged = checkpoint()
        if unchanged is None:
            return None
        epoch = _SIGNATURE_MONITOR_EPOCH
        child_locals, parent_locals = child.f_locals, parent.f_locals
        if not plain_mapping(child_locals) or not plain_mapping(parent_locals):
            return None
        path_obj = child_locals.get("self")
        lookup = parent_locals.get("self")
        path_values = instance_dict(path_obj, path_class)
        lookup_values = instance_dict(lookup, lookup_class)
        if (
            path_values is None or lookup_values is None or parent_locals.get("path") is not path_obj
            or native_type(parent_locals.get("base_is_egg")) is not native_bool
        ):
            return None
        root = path_values.get("root")
        infos, eggs = lookup_values.get("infos"), lookup_values.get("eggs")
        cache = path_values.get("lookup")
        if (
            native_type(root) is not native_str or root != root_path or set(path_values) != {"root", "lookup"}
            or native_type(cache) is not _functools._lru_cache_wrapper
        ):
            return None
        if not plain_mapping(producer.f_locals) or producer.f_locals.get("self") is not path_obj:
            return None
        wrapped = vars(cache).get("__wrapped__") if plain_mapping(vars(cache)) else None
        if (
            native_type(wrapped) is not MethodType or wrapped.__self__ is not path_obj
            or wrapped.__func__.__code__ is not producer.f_code
        ):
            return None
        if fresh is not None:
            # On the first lookup the stdlib wrapper installs the instance cache,
            # then calls it with the stat result. A suppressed stat error yields None.
            wrapper = producer.f_back
            method = member(path_class, "lookup")
            module = module_registry.get("importlib.metadata._functools")
            if (
                wrapper is None or wrapper.f_back is not fresh.parent
                or native_type(method) is not FunctionType or wrapper.f_code is not method.__code__
                or not matches_code(wrapper.f_code, _METADATA_METHOD_CACHE_CODE)
                or native_type(module) is not ModuleType or wrapper.f_globals is not vars(module)
                or wrapper.f_builtins is not builtin_dict or not plain_mapping(wrapper.f_locals)
            ):
                return None
            state = wrapper.f_locals
            args = state.get("args")
            if (
                state.get("self") is not path_obj or state.get("cached_method") is not cache
                or state.get("bound_method") is not wrapped or state.get("method") is not wrapped.__func__
                or native_type(args) is not native_tuple or native_len(args) != 1 or native_type(args[0]) is not float
            ):
                return None

        def ordinary_info(obj: Any) -> bool:
            values = instance_dict(obj, info_class)
            return (
                values is not None and "freeze" not in values
                and obj.default_factory is native_list and native_dict.__len__(obj) == 0
            )

        def confirmed(frozen: bool = False) -> bool:
            return (
                epoch == _SIGNATURE_MONITOR_EPOCH and unchanged() and quiet(tool, repo_tool)
                and get_local(tool, child.f_code) == child_mask and get_local(tool, parent.f_code) == return_event
                and stock_metadata() is namespace and bindings()
                and instance_dict(path_obj, path_class) is path_values and path_values.get("root") is root
                and path_values.get("lookup") is cache and instance_dict(lookup, lookup_class) is lookup_values
                and lookup_values.get("infos") is infos and lookup_values.get("eggs") is eggs
                and (frozen_tables(lookup_values, info_class, infos, eggs) if frozen
                     else ordinary_info(infos) and ordinary_info(eggs))
                and unchanged()
            )

        def finish() -> tuple | None:
            if confirmed(True):
                return path_obj, lookup, cache, infos, eggs
            return None

        listing = None
        try:
            set_local(tool, child.f_code, child_mask)
            set_local(tool, parent.f_code, return_event)
            if confirmed():
                listing = _MetadataRootListing(child, parent, confirmed, finish, child_events, parent_events)
            return listing
        finally:
            if listing is None:
                set_local(tool, child.f_code, child_events)
                set_local(tool, parent.f_code, parent_events)

    def memo_parent(parent: Any, receipt: tuple | None, tool: int, repo_tool: int, path: str) -> bool:
        namespace = stock_metadata()
        if (
            namespace is None or parent is None or parent.f_globals is not namespace
            or parent.f_builtins is not builtin_dict or not quiet(tool, repo_tool)
            or not matches_code(parent.f_code, _METADATA_FASTPATH_SEARCH_CODE)
        ):
            return False
        # The stock finder consumes the iterator directly. Leave caller-owned
        # FastPath iterators broad because their consumer can run later.
        caller = parent.f_back
        if (
            caller is None or caller.f_globals is not namespace or caller.f_lasti != _METADATA_FINDER_SEARCH_CALLER
            or not matches_code(caller.f_code, _METADATA_FINDER_GENERATOR_CODE)
        ):
            return False
        path_class = namespace.get("FastPath")
        if (
            not stock_class(path_class, (native_object,), native_object.__getattribute__)
            or not stock_method(path_class, "search", _METADATA_FASTPATH_SEARCH_CODE)
            or member(path_class, "root") is not None
        ):
            return False
        caller_values, parent_values = caller.f_locals, parent.f_locals
        if not plain_mapping(caller_values) or not plain_mapping(parent_values):
            return False
        path_obj = parent_values.get("self")
        values = instance_dict(path_obj, path_class)
        if (
            caller_values.get("path") is not path_obj or caller_values.get("prepared") is not parent_values.get("name")
            or values is None or native_type(values.get("root")) is not native_str or values["root"] != path
        ):
            return False
        if receipt is None:
            # No previous proof. Only a first invocation of the stock method cache
            # can establish one, never an already installed but unobserved cache.
            return set(values) == {"root"} and stock_method(path_class, "lookup", _METADATA_METHOD_CACHE_CODE)
        return path_obj is receipt[0] and set(values) == {"root", "lookup"} and values.get("lookup") is receipt[2]

    def memo_search(frame: Any, use: _MetadataRootUse, tool: int, repo_tool: int) -> bool:
        parent, receipt = use.parent, use.receipt
        if receipt is None or not memo_parent(parent, receipt, tool, repo_tool, use.path):
            return False
        namespace = parent.f_globals
        if (
            frame.f_back is not parent or parent.f_lasti != _METADATA_SEARCH_LOOKUP
            or frame.f_globals is not namespace or frame.f_builtins is not builtin_dict
            or not matches_code(frame.f_code, _METADATA_LOOKUP_SEARCH_CODE)
            or not plain_mapping(frame.f_locals) or not plain_mapping(builtin_dict)
            or not native_all(builtin_dict.get(name) is fn for name, fn in builtin_bindings.items())
            or namespace.get("itertools") is not itertools or vars(itertools).get("chain") is not native_chain
        ):
            return False
        _, lookup, _, infos, eggs = receipt
        lookup_class = namespace.get("Lookup")
        info_class = namespace.get("FreezableDefaultDict")
        if (
            frame.f_locals.get("self") is not lookup
            or not stock_class(lookup_class, (native_object,), native_object.__getattribute__)
            or not stock_method(lookup_class, "search", _METADATA_LOOKUP_SEARCH_CODE)
            or member(lookup_class, "infos") is not None or member(lookup_class, "eggs") is not None
        ):
            return False
        values = instance_dict(lookup, lookup_class)
        prepared = frame.f_locals.get("prepared")
        prepared_class = namespace.get("Prepared")
        if not (
            stock_class(prepared_class, (native_object,), native_object.__getattribute__)
            and stock_method(prepared_class, "__bool__", _METADATA_PREPARED_BOOL_CODE)
            and all(member(prepared_class, name) is None for name in ("name", "normalized", "legacy_normalized"))
            and namespace.get("bool", builtin_dict.get("bool")) is native_bool
        ):
            return False
        prepared_bool = member(prepared_class, "__bool__")
        if prepared_bool.__globals__ is not namespace or prepared_bool.__builtins__ is not builtin_dict:
            return False
        names = instance_dict(prepared, prepared_class)
        if names is None or not all(
            native_type(name) is native_str or name is None
            for name in (names.get("name"), names.get("normalized"), names.get("legacy_normalized"))
        ):
            return False
        return values is not None and set(values) == {"infos", "eggs"} and frozen_tables(values, info_class, infos, eggs)

    if sys.platform == "linux" and tracer.capture_symbols:
        with suppress(Exception):
            tracer._stock_directory_monitor = _StockDirectoryMonitor(
                tracer, get_frame, native_os, matches_code, quiet, checkpoint, instance_dict, member,
            )
    return get_frame, listdir, reviewed_child, start, memo_parent, memo_search, checkpoint, native_chain


def _endpoint_context_memo_return(code: CodeType) -> int | None:
    # Match the FastAPI helper without importing FastAPI or executing its code.
    # Compile on the running interpreter so instruction offsets can vary.
    source = '''
import inspect

def _extract_endpoint_context(func):
    """Extract endpoint context with caching to avoid repeated file I/O."""
    func_id = id(func)
    if func_id in _endpoint_context_cache:
        return _endpoint_context_cache[func_id]
    try:
        ctx: EndpointContext = {}
        if (source_file := inspect.getsourcefile(func)) is not None:
            ctx["file"] = source_file
        if (line_number := inspect.getsourcelines(func)[1]) is not None:
            ctx["line"] = line_number
        if (func_name := getattr(func, "__name__", None)) is not None:
            ctx["function"] = func_name
    except Exception:
        ctx = EndpointContext()
    _endpoint_context_cache[func_id] = ctx
    return ctx
'''
    compiled = compile(source, "<FastAPI endpoint context>", "exec", dont_inherit=True)
    template = next(value for value in compiled.co_consts if type(value) is CodeType)
    matches = (
        code.co_code == template.co_code
        and code.co_exceptiontable == template.co_exceptiontable
        and code.co_argcount == template.co_argcount
        and code.co_flags == template.co_flags
        and all(type(name) is str for name in (*code.co_names, *code.co_varnames))
        and code.co_names == template.co_names
        and code.co_varnames == template.co_varnames
        and all(value is None or type(value) is str or type(value) is int for value in code.co_consts)
        and code.co_consts == template.co_consts
    )
    if not matches:
        return None
    from dis import get_instructions

    # The first return is the early exit from the cache-hit branch.
    returns = [ins.offset for ins in get_instructions(template) if ins.opname == "RETURN_VALUE"]
    return returns[0] if len(returns) == 2 else None


def _loaded_module_path_guard() -> Any:
    if type(sys) is not ModuleType or _MATCH_LOADED_MODULE_PATH is None or _CHECK_LOADED_MODULE_PARENT is None:
        return None

    import _thread
    import builtins

    mon = sys.monitoring
    get_frame, get_trace, get_profile = sys._getframe, sys.gettrace, sys.getprofile
    get_tool, get_local, thread_count = mon.get_tool, mon.get_local_events, _thread._count
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (get_frame, sys, "_getframe"), (get_trace, sys, "gettrace"), (get_profile, sys, "getprofile"),
            (get_tool, mon, "get_tool"), (get_local, mon, "get_local_events"),
            (thread_count, _thread, "_count"),
        )
    ):
        return None
    checkpoint = _native_reentry_guard()
    if checkpoint is None:
        return None

    native_type, dict_type, str_type, native_any, native_id = type, type({}), type(""), any, id
    module_type = ModuleType
    registry = sys.modules
    builtin_dict = builtins.__dict__
    checked_builtins = {
        name: builtin_dict[name] for name in ("all", "any", "dict", "len", "str", "tuple", "type")
    }
    tool_ids, caller_layers = tuple(range(6)), range(8)
    line, return_event = mon.events.LINE, mon.events.PY_RETURN

    def plain_mapping(value) -> bool:
        return native_type(value) is dict_type and not native_any(native_type(key) is not str_type for key in value)

    def start(frame, discovery_tool, repo_tool, known_sources):
        def quiet() -> bool:
            return (
                native_type(sys) is module_type and _AUDIT_HOOK_INSTALLED
                and not thread_count() and get_trace() is None and get_profile() is None
                and sys.monitoring is mon and discovery_tool is not None and repo_tool is not None
                and not native_any(get_tool(tid) is not None for tid in tool_ids if tid not in (discovery_tool, repo_tool))
                and get_local(discovery_tool, frame.f_code) == return_event and get_local(repo_tool, frame.f_code) & line
                and plain_mapping(builtin_dict)
                and not native_any(builtin_dict.get(name) is not fn for name, fn in checked_builtins.items())
            )

        if not quiet():
            return None
        unchanged = checkpoint()
        if unchanged is None:
            return None
        epoch = _SIGNATURE_MONITOR_EPOCH
        local = frame.f_locals
        if not plain_mapping(local) or sys.modules is not registry or not plain_mapping(registry):
            return None
        name = local.get("import_name")
        if native_type(name) is not str_type:
            return None
        module = registry.get(name)
        if native_type(module) is not module_type:
            return None
        namespace = module.__dict__
        if not plain_mapping(namespace):
            return None
        source_name = namespace.get("__name__")
        path = namespace.get("__file__")
        if native_type(path) is not str_type or native_type(source_name) is not str_type or source_name != name:
            return None

        caller = frame.f_back
        for _ in caller_layers:
            if caller is None:
                return None
            code = caller.f_code
            source = known_sources.get(native_id(code))
            if (
                caller.f_globals is namespace and native_type(code.co_filename) is str_type
                and code.co_filename == path and source is not None and source[0] is code and not source[2]
            ):
                break
            caller = caller.f_back
        else:
            return None
        parent = _CHECK_LOADED_MODULE_PARENT(frame, path)
        if parent is None or not unchanged() or epoch != _SIGNATURE_MONITOR_EPOCH:
            return None

        def confirmed() -> bool:
            current = frame.f_locals
            return (
                quiet() and epoch == _SIGNATURE_MONITOR_EPOCH and plain_mapping(current)
                and current.get("import_name") is name and current.get("mod") is module
                and sys.modules is registry and plain_mapping(registry) and registry.get(name) is module
                and module.__dict__ is namespace and plain_mapping(namespace)
                and namespace.get("__name__") is source_name and namespace.get("__file__") is path
                and _CHECK_LOADED_MODULE_PARENT(frame, path) == parent and unchanged()
            )

        return confirmed, source[1], parent

    return get_frame, start


def _resolved_signature_guard() -> Any:
    """Verify the branch of CPython signature inspection that reads resolved annotations."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None

    import _collections
    import _functools
    import _sha2
    import _thread
    import builtins
    import enum
    import functools
    import inspect
    import marshal
    import types

    sha256 = _sha2.sha256
    dump_code = marshal.dumps
    compile_code = compile
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not owner or fn.__name__ != name
        for fn, owner, name in (
            (sha256, _sha2, "sha256"),
            (dump_code, marshal, "dumps"),
            (compile_code, builtins, "compile"),
        )
    ):
        return None

    def reviewed_code(module: ModuleType, filename: str, digest: str, entry: Any) -> dict:
        source_path = Path(os.__file__).resolve().parent / filename
        source = source_path.read_bytes().replace(b"\r\n", b"\n")
        if (
            sha256(source).hexdigest() != digest
            or type(module) is not ModuleType
            or Path(module.__file__).resolve() != source_path.resolve()
            or Path(entry.__code__.co_filename).resolve() != source_path.resolve()
        ):
            raise ValueError("unrecognized CPython standard library")
        compiled = compile_code(source, entry.__code__.co_filename, "exec", dont_inherit=True)
        return {value.co_name: value for value in compiled.co_consts if type(value) is CodeType}

    def method_code(codes: dict, cls: str, method: str) -> CodeType:
        return next(
            value
            for value in codes[cls].co_consts
            if type(value) is CodeType and value.co_name == method
        )

    try:
        # These sources are shared by the reviewed Windows and POSIX CPython 3.12 builds.
        module_codes = reviewed_code(
            inspect,
            "inspect.py",
            "5c54ebf0bfdc25397750e5d0f63800751650ee50e65325ff3ea4069c9bfa5f75",
            inspect.signature,
        )
        enum_codes = reviewed_code(
            enum,
            "enum.py",
            "f35e542d8c4c1d2b5e910138d726fa48774925f3c4dc5462793ebcb66aa55501",
            enum.EnumType.__call__,
        )
        signature_type = inspect.Signature
        parameter_type = inspect.Parameter
        if (
            type(signature_type) is not type
            or type(parameter_type) is not type
            or signature_type.__bases__ != (object,)
            or parameter_type.__bases__ != (object,)
        ):
            return None
        module_names = (
            "signature",
            "_signature_from_callable",
            "_signature_from_function",
            "get_annotations",
            "isfunction",
            "unwrap",
        )
        module_dict = vars(inspect)
        enum_dict = vars(enum)
        stdlib_functions = [
            (module_dict[name], module_codes[name], module_dict) for name in module_names
        ]
        from_callable = vars(signature_type)["from_callable"]
        parameter_name = vars(parameter_type)["name"]
        if type(from_callable) is not classmethod or type(parameter_name) is not property:
            return None
        for cls, method, value in (
            ("Signature", "from_callable", from_callable.__func__),
            ("Signature", "__init__", vars(signature_type)["__init__"]),
            ("Parameter", "__init__", vars(parameter_type)["__init__"]),
            ("Parameter", "name", parameter_name.fget),
        ):
            stdlib_functions.append((value, method_code(module_codes, cls, method), module_dict))
        enum_call = vars(enum.EnumType)["__call__"]
        enum_new_descriptor = vars(enum.Enum)["__new__"]
        if type(enum_new_descriptor) is not staticmethod:
            return None
        enum_new = enum_new_descriptor.__func__
        stdlib_functions.extend(
            (
                (enum_call, method_code(enum_codes, "EnumType", "__call__"), enum_dict),
                (enum_new, method_code(enum_codes, "Enum", "__new__"), enum_dict),
            )
        )
        if any(
            type(fn) is not FunctionType or dump_code(fn.__code__, 2) != dump_code(expected, 2)
            for fn, expected, _ in stdlib_functions
        ):
            return None
    except (AttributeError, KeyError, OSError, StopIteration, TypeError, ValueError):
        return None

    native_class_lookup = _native_class_lookup_guard()
    generic_alias_type = type(type([])[type(0)])
    union_type = type(type(0) | type(""))
    builtin_dict = vars(builtins)
    builtin_types = {
        "type": type,
        "str": type(""),
        "dict": type({}),
        "AttributeError": AttributeError,
        "enumerate": enumerate,
    }
    builtin_names = ("isinstance", "getattr", "hasattr", "callable", "id", "len")
    builtin_functions = {name: builtin_dict.get(name) for name in builtin_names}
    if any(
        type(fn) is not BuiltinFunctionType or fn.__self__ is not builtins or fn.__name__ != name
        for name, fn in builtin_functions.items()
    ):
        return None
    builtin_bindings = builtin_types | builtin_functions
    empty = module_dict["_empty"]
    kind = module_dict["_ParameterKind"]
    kind_names = (
        "_POSITIONAL_ONLY",
        "_POSITIONAL_OR_KEYWORD",
        "_VAR_POSITIONAL",
        "_KEYWORD_ONLY",
        "_VAR_KEYWORD",
    )
    kind_values = {name: module_dict[name] for name in kind_names}
    partial = _functools.partial
    ordered_dict = _collections.OrderedDict
    iskeyword = module_dict["iskeyword"]
    if (
        type(kind) is not enum.EnumType
        or any(type(value) is not kind for value in kind_values.values())
        or type(iskeyword) is not BuiltinFunctionType
        or iskeyword.__name__ != "__contains__"
        or type(iskeyword.__self__) is not frozenset
        or any(
            type(cls) is not type or not cls.__flags__ & (1 << 8) for cls in (partial, ordered_dict)
        )
    ):
        return None
    module_bindings = {name: module_dict[name] for name in module_names}
    module_bindings.update(
        Signature=signature_type,
        Parameter=parameter_type,
        functools=functools,
        types=types,
        sys=sys,
        OrderedDict=ordered_dict,
        iskeyword=iskeyword,
        _empty=empty,
        _ParameterKind=kind,
        CO_VARARGS=4,
        CO_VARKEYWORDS=8,
        **kind_values,
    )
    signature_bindings = {
        "from_callable": from_callable,
        "_parameter_cls": parameter_type,
        "__init__": vars(signature_type)["__init__"],
        "_parameters": vars(signature_type)["_parameters"],
        "_return_annotation": vars(signature_type)["_return_annotation"],
    }
    parameter_bindings = {
        name: vars(parameter_type)[name]
        for name in ("__init__", "_name", "_kind", "_default", "_annotation", "name")
    }
    for cls, fields in (
        (signature_type, ("_parameters", "_return_annotation")),
        (parameter_type, ("_name", "_kind", "_default", "_annotation")),
    ):
        for name in fields:
            member = vars(cls)[name]
            if (
                type(member) is not types.MemberDescriptorType
                or member.__objclass__ is not cls
                or member.__name__ != name
            ):
                return None
    extra_methods = ("__new__", "__getattribute__", "__getattr__", "__setattr__")
    # The additional work of eval_str=True must see the same bindings as the
    # inspected source, including the native isinstance used for each value.
    sys_bindings = {
        name: vars(sys)[name] for name in ("gettrace", "getprofile", "getrecursionlimit")
    }
    monitoring = sys.monitoring
    get_tool = monitoring.get_tool
    thread_count = vars(_thread).get("_count")
    if (
        type(thread_count) is not BuiltinFunctionType
        or thread_count.__name__ != "_count"
        or thread_count.__self__ is not _thread
        or any(
            type(fn) is not BuiltinFunctionType or fn.__name__ != name or fn.__self__ is not sys
            for name, fn in sys_bindings.items()
        )
        or type(get_tool) is not BuiltinFunctionType
        or get_tool.__name__ != "get_tool"
        or get_tool.__self__ is not monitoring
    ):
        return None
    bindings = tuple((fn, fn.__code__, scope) for fn, _, scope in stdlib_functions)
    options = {"globals": None, "locals": None, "eval_str": False}
    wrapped_options = dict(options, follow_wrapped=True)
    enum_not_given = enum_dict["_not_given"]
    defaults = (
        (module_dict["signature"], None, wrapped_options),
        (from_callable.__func__, None, wrapped_options),
        (
            module_dict["_signature_from_callable"],
            None,
            dict(options, follow_wrapper_chains=True, skip_bound_arg=True),
        ),
        (module_dict["_signature_from_function"], (True, None, None, False), None),
        (module_dict["get_annotations"], None, options),
        (module_dict["unwrap"], None, {"stop": None}),
        (module_dict["isfunction"], None, None),
        (
            signature_bindings["__init__"],
            (None,),
            {"return_annotation": empty, "__validate_parameters__": True},
        ),
        (parameter_bindings["__init__"], None, {"default": empty, "annotation": empty}),
        (
            enum_call,
            (enum_not_given,),
            {"module": None, "qualname": None, "type": None, "start": 1, "boundary": None},
        ),
        (enum_new, None, None),
    )
    # CPython 3.12 wordcode. Decode this small shape without importing a disassembler
    # or resolving any argument representations from project code.
    load_global, load_fast, load_attr, load_const = 116, 124, 106, 100
    kw_names, call_opcode = 172, 171
    result_opcodes = (125, 83, 1)  # STORE_FAST, RETURN_VALUE, POP_TOP
    permitted_tail = {110, 121}  # JUMP_FORWARD, RETURN_CONST

    def matching(values: Any, expected: dict, absent: Any = ()) -> bool:
        seen = 0
        for key, value in values.items():
            if type(key) is not str or key in absent:
                return False
            if key in expected:
                if value is not expected[key]:
                    return False
                seen += 1
        return seen == len(expected)

    def lookup(values: dict, name: str) -> Any:
        # Read exact string keys without invoking key comparisons on unknown objects.
        slot = None
        for key, value in dict.items(values):
            if type(key) is not str:
                return None
            if key == name:
                slot = value
        return slot

    def matches_defaults(fn: Any, positional: tuple | None, keywords: dict | None) -> bool:
        supplied = fn.__defaults__
        named = fn.__kwdefaults__
        return (
            supplied is None
            if positional is None
            else (
                type(supplied) is tuple
                and len(supplied) == len(positional)
                and all(actual is expected for actual, expected in zip(supplied, positional))
            )
        ) and (
            named is None
            if keywords is None
            else (type(named) is dict and len(named) == len(keywords) and matching(named, keywords))
        )

    def resolved_value(value: Any) -> bool:
        cls = type(value)
        # These exact native annotation types use their own __class__ descriptor.
        if cls is type or cls is generic_alias_type or cls is union_type or value is None:
            return True
        # CPython isinstance can consult __class__ on a non-string value. Allow
        # native lookup only when __class__ has its ordinary data descriptor.
        return native_class_lookup(cls)

    def bound_argument_guard() -> Any:
        """Verify the signature helpers that remove a bound positional parameter."""
        import itertools

        if any(type(module) is not ModuleType for module in (itertools, enum, types)):
            return None

        # These helpers run before and during partial binding, even for a
        # simple positional argument. Keep their checks off the plain-function path.
        module_helpers = (
            "isclass", "ismethod", "ismethoddescriptor", "isbuiltin",
            "_signature_is_functionlike", "_signature_is_builtin", "_signature_get_partial",
        )
        bound_type = module_dict["BoundArguments"]
        void = module_dict["_void"]
        chain = vars(itertools)["chain"]
        int_enum = enum_dict["IntEnum"]
        type_dict = vars(type)
        native_bases, native_mro, native_class_dict = (
            type_dict["__bases__"], type_dict["__mro__"], type_dict["__dict__"],
        )
        member_type = types.MemberDescriptorType
        non_user_callables = module_dict["_NonUserDefinedCallables"]
        native_callable_types = (
            type(object.__repr__), type(object().__repr__), type(vars(dict)["fromkeys"]),
            BuiltinFunctionType,
        )
        if (
            type(bound_type) is not type
            or type(void) is not type
            or type(int_enum) is not type(kind)
            or type(member_type) is not type
            or not member_type.__flags__ & (1 << 8)
            or member_type.__module__ != "builtins" or member_type.__name__ != "member_descriptor"
            or type(chain) is not type
            or not chain.__flags__ & (1 << 8)
            or chain.__module__ != "itertools" or chain.__name__ != "chain"
            or partial.__module__ != "functools" or partial.__name__ != "partial"
            or type(non_user_callables) is not tuple
            or len(non_user_callables) != len(native_callable_types)
            or any(
                actual is not native
                for actual, native in zip(non_user_callables, native_callable_types)
            )
        ):
            return None

        def native_members(cls, names):
            namespace = native_class_dict.__get__(cls)
            members = {name: namespace[name] for name in names}
            if any(
                type(member) is not member_type
                or member.__objclass__ is not cls or member.__name__ != name
                for name, member in members.items()
            ):
                raise ValueError("unrecognized member descriptor in partial binding")
            return members

        native_members(partial, ("func", "args", "keywords"))
        signature_namespace = native_class_dict.__get__(signature_type)
        parameter_namespace = native_class_dict.__get__(parameter_type)
        signature_extra = {
            name: signature_namespace[name]
            for name in ("parameters", "bind_partial", "_bind", "replace")
        }
        signature_extra["_bound_arguments_cls"] = bound_type
        parameter_extra = {name: parameter_namespace[name] for name in ("kind", "default")}
        bound_members = native_members(bound_type, ("arguments", "_signature"))
        bound_members["__init__"] = native_class_dict.__get__(bound_type)["__init__"]
        helper_bindings = {name: module_dict[name] for name in module_helpers}
        bound_method = module_dict.get("_signature_bound_method")
        bound_method_code = None
        if (
            type(bound_method) is FunctionType
            and dump_code(bound_method.__code__, 2) == dump_code(module_codes["_signature_bound_method"], 2)
        ):
            bound_method_code = bound_method.__code__
        helper_specs = [
            (fn, module_codes[name], ((),) if name == "_signature_get_partial" else None, None)
            for name, fn in helper_bindings.items()
        ]
        for cls, scope, name in (
            ("Signature", signature_extra, "parameters"),
            ("Parameter", parameter_extra, "kind"),
            ("Parameter", parameter_extra, "default"),
        ):
            getter = scope[name]
            if type(getter) is not property:
                return None
            helper_specs.append((getter.fget, method_code(module_codes, cls, name), None, None))
        helper_specs.extend(
            (
                signature_extra[name], method_code(module_codes, "Signature", name), None, defaults,
            )
            for name, defaults in (
                ("bind_partial", None),
                ("_bind", {"partial": False}),
                ("replace", {"parameters": void, "return_annotation": void}),
            )
        )
        bound_init_code = method_code(module_codes, "BoundArguments", "__init__")
        helper_specs.append((bound_members["__init__"], bound_init_code, None, None))
        if any(
            type(fn) is not FunctionType or dump_code(fn.__code__, 2) != dump_code(expected, 2)
            for fn, expected, _, _ in helper_specs
        ):
            return None
        helper_codes = tuple(
            (fn, fn.__code__, defaults, keywords) for fn, _, defaults, keywords in helper_specs
        )
        helper_bindings.update(BoundArguments=bound_type, itertools=itertools, _void=void)
        helper_bindings["_NonUserDefinedCallables"] = non_user_callables

        native_iterators = {name: builtin_dict.get(name) for name in ("iter", "next")}
        if any(
            type(fn) is not BuiltinFunctionType or fn.__self__ is not builtins or fn.__name__ != name
            for name, fn in native_iterators.items()
        ):
            return None
        partial_builtins = {
            "object": object, "tuple": tuple, "TypeError": TypeError, "ValueError": ValueError,
            "StopIteration": StopIteration, "KeyError": KeyError, **native_iterators,
        }
        if any(
            type(cls) is not type or not cls.__flags__ & (1 << 8)
            or cls.__module__ != "builtins" or cls.__name__ != name
            for name, cls in partial_builtins.items() if name not in native_iterators
        ):
            return None
        kind_lookup_hooks = ("__getattribute__", "__getattr__")
        int_namespace = native_class_dict.__get__(int)
        native_comparisons = {
            name: int_namespace[name] for name in ("__eq__", "__ne__", "__lt__", "__gt__")
        }
        native_str = type("")
        primitive_types = (type(None), type(False), type(0), native_str, type(b""))

        def directly_inherits(cls, base):
            bases = native_bases.__get__(cls)
            return len(bases) == 1 and bases[0] is base

        def stock_kind_comparisons():
            # Signature.replace builds another Signature and validates the order
            # of its retained parameters, including reflected comparisons.
            mro = native_mro.__get__(kind)
            for name, expected in native_comparisons.items():
                for cls in mro:
                    scope = native_class_dict.__get__(cls)
                    if name in scope:
                        if scope[name] is not expected:
                            return False
                        break
                else:
                    return False
            return True

        def unwrap_bound(target, still_parked, checkpoint):
            if (
                (still_parked is None and thread_count())
                or any(type(module) is not ModuleType for module in (itertools, enum, types, inspect))
            ):
                return None
            is_partial = type(target) is partial
            if is_partial:
                wrapped, args, keywords = target.func, target.args, target.keywords
                namespace = target.__dict__
                if (
                    type(namespace) is not dict or namespace
                    or type(args) is not tuple or len(args) != 1
                    or not any(type(args[0]) is primitive for primitive in primitive_types)
                    or type(keywords) is not dict or keywords
                ):
                    return None
            else:
                wrapped = target
            is_method = type(wrapped) is MethodType
            if is_method:
                # CPython recurses on the underlying callable, then drops the
                # receiver with Signature.replace. Never look up the method
                # again on the receiver or resolve an application descriptor.
                if (
                    checkpoint is None or bound_method_code is None
                    or lookup(module_dict, "_signature_bound_method") is not bound_method
                    or bound_method.__code__ is not bound_method_code
                    or bound_method.__globals__ is not module_dict
                    or bound_method.__builtins__ is not builtin_dict
                    or not matches_defaults(bound_method, None, None)
                ):
                    return None
                fn = wrapped.__func__
            else:
                fn = wrapped

            def same_binding():
                return (not is_method or wrapped.__func__ is fn) and (
                    not is_partial or (
                        target.func is wrapped and target.args is args
                        and target.keywords is keywords and not keywords
                        and target.__dict__ is namespace and not namespace
                    )
                )

            if (
                type(fn) is not FunctionType
                or type(fn.__dict__) is not dict
                or (fn.__defaults__ is not None and type(fn.__defaults__) is not tuple)
            ):
                return None
            code = fn.__code__
            annotations = fn.__annotations__
            int_enum_bases = native_bases.__get__(int_enum)
            required_args = 2 if is_method and is_partial else 1
            if (
                code.co_argcount < required_args or code.co_kwonlyargcount
                or code.co_flags & (4 | 8)  # CO_VARARGS | CO_VARKEYWORDS
                or any(
                    type(name) is not str or not name.isidentifier() or iskeyword(name)
                    for name in code.co_varnames[:code.co_argcount]
                )
                or type(annotations) is not dict
                or any(
                    any(base is native_str for base in native_mro.__get__(type(annotation)))
                    for annotation in dict.values(annotations)
                )
                or not directly_inherits(bound_type, object) or not directly_inherits(void, object)
                or not directly_inherits(kind, int_enum) or not int_enum_bases or int_enum_bases[0] is not int
                or not matching(native_class_dict.__get__(kind), {}, kind_lookup_hooks)
                or not matching(native_class_dict.__get__(int_enum), {}, kind_lookup_hooks)
                or not stock_kind_comparisons()
                or not matching(module_dict, helper_bindings, partial_builtins)
                or not matching(builtin_dict, partial_builtins)
                or not matching(vars(types), {"CodeType": CodeType, "BuiltinFunctionType": BuiltinFunctionType})
                or not matching(vars(itertools), {"chain": chain})
                or not matching(native_class_dict.__get__(signature_type), signature_extra, ("__del__",))
                or not matching(native_class_dict.__get__(parameter_type), parameter_extra, ("__del__",))
                or not matching(
                    native_class_dict.__get__(bound_type), bound_members, (*extra_methods, "__del__"),
                )
                or any(
                    helper.__code__ is not code or helper.__globals__ is not module_dict
                    or helper.__builtins__ is not builtin_dict
                    or not matches_defaults(helper, positional, named)
                    for helper, code, positional, named in helper_codes
                )
            ):
                return None
            return fn, same_binding

        return unwrap_bound

    check_bound = None
    with contextlib.suppress(AttributeError, KeyError, StopIteration, TypeError, ValueError):
        check_bound = bound_argument_guard()

    def operand(frame: Any, line: int) -> Any:
        code = frame.f_code
        if frame.f_lasti < 0 or code.co_code[frame.f_lasti] != load_global:
            return None
        ranges = [(start, end) for start, end, lineno in code.co_lines() if lineno == line]
        if (
            not ranges
            or ranges[0][0] != frame.f_lasti
            or any(previous[1] != current[0] for previous, current in zip(ranges, ranges[1:]))
        ):
            return None
        encoded = code.co_code[ranges[0][0] : ranges[-1][1]]
        ops = [(op, arg) for op, arg in zip(encoded[::2], encoded[1::2]) if op != 0]
        if len(ops) < 7 or any(op not in permitted_tail for op, _ in ops[7:]):
            return None
        first, attr, obj, flag, keys, call, store = ops[:7]
        names = code.co_names
        consts = code.co_consts
        if (
            first[0] != load_global
            or first[1] & 1 != 1
            or type(names[first[1] >> 1]) is not str
            or names[first[1] >> 1] != "inspect"
            or attr[0] != load_attr
            or attr[1] & 1
            or type(names[attr[1] >> 1]) is not str
            or names[attr[1] >> 1] != "signature"
            or flag[0] != load_const
            or consts[flag[1]] is not True
            or keys[0] != kw_names
            or call != (call_opcode, 2)
            or store[0] not in result_opcodes
        ):
            return None
        keywords = consts[keys[1]]
        if (
            type(keywords) is not tuple
            or len(keywords) != 1
            or type(keywords[0]) is not str
            or keywords[0] != "eval_str"
            or type(frame.f_globals) is not dict
            or lookup(frame.f_globals, "inspect") is not inspect
        ):
            return None
        if obj[0] == load_fast and type(frame.f_locals) is dict:
            name = code.co_varnames[obj[1]]
            return lookup(frame.f_locals, name) if type(name) is str else None
        if obj[0] == load_global and obj[1] & 1 == 0:
            name = names[obj[1] >> 1]
            return lookup(frame.f_globals, name) if type(name) is str else None
        return None

    timeout_guard = trio_guard = None
    with contextlib.suppress(Exception):
        timeout_guard = _signature_timeout_guard(sha256, dump_code)
    if timeout_guard is not None:
        with contextlib.suppress(Exception):
            trio_guard = _signature_trio_guard(sha256, dump_code)
    binding_checkpoint = None
    if (
        timeout_guard is not None and check_bound is not None
        and type(partial) is type and partial.__flags__ & (1 << 8)
    ):
        with contextlib.suppress(Exception):
            binding_checkpoint = _native_reentry_guard()

    def check(
        frame: Any, line: int, tool_ids: tuple[int | None, int | None], active_item: Any,
        collecting: bool,
    ) -> tuple[CodeType, Any] | None:
        if not _observed_gc_callbacks_empty():
            return None
        target = operand(frame, line)
        target_is_function = type(target) is FunctionType
        if target_is_function:
            fn = target
            positional_defaults = fn.__defaults__
            # Inspect evaluates the truth, length and indexed values of these defaults.
            if positional_defaults is not None and type(positional_defaults) is not type(()):
                return None
        elif check_bound is None or (type(target) is not partial and type(target) is not MethodType):
            return None
        still_parked = unchanged = None
        threaded = thread_count()
        if type(target) is MethodType or (
            type(target) is partial and (threaded or type(target.func) is MethodType)
        ):
            unchanged = binding_checkpoint() if binding_checkpoint is not None else None
            if unchanged is None:
                return None
        if threaded:
            if collecting and trio_guard is not None:
                still_parked = trio_guard[1]()
            elif target_is_function and active_item is not None and timeout_guard is not None:
                ticket = timeout_guard[0](active_item)
                if ticket is not None:
                    still_parked = lambda: timeout_guard[1](ticket)
            if still_parked is None or operand(frame, line) is not target:
                return None
        if not target_is_function:
            if (
                sys_bindings["gettrace"]() is not None
                or sys_bindings["getprofile"]() is not None
                or any(get_tool(index) is not None for index in range(6) if index not in tool_ids)
            ):
                return None
            checked = check_bound(target, still_parked, unchanged)
            if checked is None or (still_parked is None and thread_count()):
                return None
            fn, same_binding = checked
        # matching() iterates .items(). A function can replace its attribute
        # dictionary with a subclass whose method signature inspection never calls.
        attributes = fn.__dict__
        if type(attributes) is not builtin_types["dict"]:
            return None
        annotations = fn.__annotations__
        kwdefaults = fn.__kwdefaults__
        member_map = vars(kind).get("_member_map_")
        if (
            sys_bindings["gettrace"]() is not None
            or sys_bindings["getprofile"]() is not None
            or any(get_tool(index) is not None for index in range(6) if index not in tool_ids)
            or any(type(module) is not ModuleType for module in (inspect, types, functools, sys))
            or len(signature_type.__bases__) != 1
            or signature_type.__bases__[0] is not object
            or len(parameter_type.__bases__) != 1
            or parameter_type.__bases__[0] is not object
            or not matching(
                attributes,
                {},
                ("__wrapped__", "__signature__", "_partialmethod", "__text_signature__"),
            )
            or type(fn.__type_params__) is not tuple
            or fn.__type_params__
            or any(type(name) is not str for name in fn.__code__.co_varnames)
            or (
                kwdefaults is not None
                and (
                    type(kwdefaults) is not dict or any(type(key) is not str for key in kwdefaults)
                )
            )
            or type(annotations) is not dict
            or any(
                type(key) is not str or not resolved_value(value)
                for key, value in dict.items(annotations)
            )
            or not matching(module_dict, module_bindings, builtin_bindings)
            or not matching(builtin_dict, builtin_bindings)
            or not matching(
                vars(types),
                {
                    "FunctionType": FunctionType,
                    "ModuleType": ModuleType,
                    "MethodType": MethodType,
                    "MappingProxyType": type(vars(object)),
                },
            )
            or not matching(vars(sys), sys_bindings)
            or not matching(vars(functools), {"partial": partial})
            or not matching(vars(signature_type), signature_bindings, extra_methods)
            or not matching(vars(parameter_type), parameter_bindings, extra_methods)
            or type(member_map) is not dict
            or not member_map
            or not matching(vars(kind), {"__new__": enum_new, "_member_map_": member_map})
            or len(type(kind).__bases__) != 1
            or type(kind).__bases__[0] is not type
            or not matching(enum_dict, {"_not_given": enum_not_given}, builtin_bindings)
            or not matching(vars(type(kind)), {"__call__": enum_call}, ("__getattribute__",))
            or any(
                fn.__code__ is not expected
                or fn.__globals__ is not scope
                or fn.__builtins__ is not builtin_dict
                for fn, expected, scope in bindings
            )
            or any(
                not matches_defaults(fn, positional, keywords)
                for fn, positional, keywords in defaults
            )
        ):
            return None
        target_code = fn.__code__
        if unchanged is not None:
            def binding_intact() -> bool:
                quiet = not thread_count() if still_parked is None else still_parked()
                return quiet and fn.__code__ is target_code and same_binding() and unchanged()

            if operand(frame, line) is not target or not binding_intact():
                return None

            def confirmed(signature_frame: Any, result: Any) -> bool:
                local = signature_frame.f_locals
                return (
                    type(result) is signature_type and type(local) is dict and lookup(local, "obj") is target
                    and binding_intact()
                )

            return target_code, confirmed
        if still_parked is not None:
            return target_code, lambda _frame, _result: still_parked()
        return target_code, None

    return_proof = (
        (module_dict["signature"].__code__, *timeout_guard[2:])
        if timeout_guard is not None else None
    )
    return check, module_dict["get_annotations"].__code__, return_proof, trio_guard


def _expand_reflect_symbol_lines(
    raw: Any,
) -> tuple[
    dict[str, frozenset[int]] | None,
    dict[str, frozenset[int]] | None,
    dict[str, frozenset[int]] | None,
    dict[str, frozenset[int]],
    str | None,
]:
    if raw is None or not isinstance(raw, dict):
        return None, None, None, {}, None
    out: dict[str, frozenset[int]] = {}
    gctx_out: dict[str, frozenset[int]] = {}
    cwd_out: dict[str, frozenset[int]] = {}
    prefix_out: dict[str, frozenset[int]] = {}
    prefix_values = []
    gctx_valid = True
    guarded_plans = (
        (_CWD_ABSPATH_PREFIX, cwd_out),
        (_GCTX_PREFIX, gctx_out),
        (_INTERPRETER_PREFIX_LINES, prefix_out),
    )
    for sym_key, spans in raw.items():
        if not isinstance(sym_key, str):
            gctx_valid = False
            continue
        if sym_key.startswith((_REEXPORT_PREFIX, _TYPE_EXPORT_PREFIX, _DATACLASS_FIELDS_PREFIX, _TYPE_REGISTRY_PREFIX, _FIXTURE_IMPORT_PREFIX)):
            continue
        if sym_key.startswith(_INTERPRETER_PREFIX_VALUE):
            value = sym_key[len(_INTERPRETER_PREFIX_VALUE):]
            if spans != [] or not value or len(value) % 2 or not all(c in "0123456789abcdef" for c in value):
                gctx_valid = False
            prefix_values.append(value)
            continue
        plan = next((entry for entry in guarded_plans if sym_key.startswith(entry[0])), None)
        if plan is not None:
            prefix, guarded = plan
            base_sym = sym_key[len(prefix) :]
            if not isinstance(spans, list) or not spans or "::" not in base_sym:
                gctx_valid = False
                continue
            rel_part, sym_part = base_sym.rsplit("::", 1)
            valid_prefix_qualname = prefix == _INTERPRETER_PREFIX_LINES and all(
                part.isidentifier() for part in sym_part.split(".")
            )
            if not rel_part or not sym_part or (
                sym_part != "<module>" and not sym_part.isidentifier() and not valid_prefix_qualname
            ):
                gctx_valid = False
                continue
            glines: set[int] = set()
            span_ok = True
            for span in spans:
                if (
                    not isinstance(span, (list, tuple))
                    or len(span) != 2
                    or isinstance(span[0], bool)
                    or isinstance(span[1], bool)
                    or not isinstance(span[0], int)
                    or not isinstance(span[1], int)
                    or span[0] < 1
                    or span[1] < 1
                ):
                    span_ok = False
                    break
                s, e = span[0], span[1]
                if s > e:
                    s, e = e, s
                glines.update(range(s, e + 1))
            if not span_ok or not glines:
                gctx_valid = False
                continue
            frozen_g = frozenset(glines)
            prev_g = guarded.get(base_sym)
            guarded[base_sym] = frozen_g if prev_g is None else (prev_g | frozen_g)
            continue
        if not isinstance(spans, list):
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
        if not lines:
            continue
        frozen = frozenset(lines)
        prev = out.get(sym_key)
        out[sym_key] = frozen if prev is None else (prev | frozen)
    if not gctx_valid:
        return out, None, None, {}, None
    prefix_value = prefix_values[0] if len(prefix_values) == 1 else None
    return out, gctx_out, cwd_out, prefix_out, prefix_value


def _reexport_plans(raw: Any) -> dict[str, dict[int, tuple[str, ...] | None]]:
    plans: dict[str, dict[int, tuple[str, ...] | None]] = {}
    if not isinstance(raw, dict):
        return plans
    for key, spans in raw.items():
        if type(key) is not str or not key.startswith(_REEXPORT_PREFIX):
            continue
        witness = key[len(_REEXPORT_PREFIX):]
        parts = witness.split("\x00")
        if len(parts) != 8 or not all(parts):
            continue
        owner, line, binding, receiver, member, owner_module, provider_file, provider_module = parts
        if (
            not all(name.isidentifier() for name in (binding, receiver, member))
            or (member.startswith("__") and member.endswith("__"))
            or not line.isascii()
            or not line.isdigit()
            or len(line) > 10
        ):
            continue
        lineno = int(line)
        if lineno < 1 or spans != [[lineno, lineno]]:
            continue
        sites = plans.setdefault(f"{owner}::<module>", {})
        sites[lineno] = (
            None if lineno in sites else (witness, binding, receiver, member, owner_module, provider_file, provider_module)
        )
    return plans


_TypeExportPlan = namedtuple("_TypeExportPlan", "witness rel binding alias definition")


def _type_export_plans(raw: Any) -> dict[str, _TypeExportPlan]:
    plans = {}
    if type(raw) is not dict:
        return plans
    for key, spans in raw.items():
        if type(key) is not str or not key.startswith(_TYPE_EXPORT_PREFIX):
            continue
        parts = key[len(_TYPE_EXPORT_PREFIX):].split("\x00")
        if len(parts) != 3 or not all(parts):
            continue
        rel, binding, digest = parts
        if (
            not binding.isidentifier() or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)
            or type(spans) is not list or len(spans) != 2
            or not all(
                type(pair) is list and len(pair) == 2 and all(type(n) is int for n in pair)
                and pair[0] == pair[1] for pair in spans
            )
            or not 0 < spans[0][0] < spans[1][0]
        ):
            continue
        # Only a single, unambiguous export per module is reviewed.
        plans[rel] = None if rel in plans else _TypeExportPlan(key, rel, binding, spans[0][0], spans[1][0])
    return {rel: plan for rel, plan in plans.items() if plan is not None}


def _type_export_owner(scope: dict) -> bool:
    # Never resolve an attribute on a user module or compare a user dictionary key.
    if type(scope) is not dict or not all(type(key) is str for key in scope):
        return False
    name = scope.get("__name__")
    if type(name) is not str or type(sys) is not ModuleType or type(sys.modules) is not dict:
        return False
    for key, owner in dict.items(sys.modules):
        if type(key) is str and key == name:
            return type(owner) is ModuleType and vars(owner) is scope
    return False


_TypeRegistryPlan = namedtuple(
    "_TypeRegistryPlan", "witness rel binding module shape declaration consumers"
)
_TypeRegistrySnapshot = namedtuple(
    "_TypeRegistrySnapshot", "plan owner scope code expected members"
)


def _type_registry_plans(raw: Any) -> dict[str, list[_TypeRegistryPlan]]:
    plans: dict[str, list[_TypeRegistryPlan]] = {}
    if type(raw) is not dict:
        return plans
    for key, spans in raw.items():
        if type(key) is not str or not key.startswith(_TYPE_REGISTRY_PREFIX):
            continue
        parts = key[len(_TYPE_REGISTRY_PREFIX):].split("\x00")
        if len(parts) != 5 or not all(parts):
            continue
        rel, name, witness, module, shape = parts
        if (
            not name.isascii() or not name.isidentifier() or shape not in ("set", "tuple")
            or len(witness) != 64 or any(c not in "0123456789abcdef" for c in witness)
        ):
            continue
        if type(spans) is not list or len(spans) < 2 or not all(
            type(span) is list and len(span) == 2
            and all(type(line) is int for line in span)
            and 1 <= span[0] <= span[1] <= span[0] + 128
            for span in spans
        ):
            continue
        plan = _TypeRegistryPlan(
            witness, rel, name, module, shape, tuple(spans[0]),
            tuple(tuple(span) for span in spans[1:]),
        )
        plans.setdefault(rel, []).append(plan)
    return plans


def _type_registry_guard() -> Any:
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None
    import _thread
    import builtins
    from dis import _unpack_opargs, opname
    import types
    import weakref

    stock_isinstance = builtins.isinstance
    native_thread_count = _thread._count
    native_gettrace, native_getprofile = sys.gettrace, sys.getprofile
    monitoring = sys.monitoring
    native_get_tool = monitoring.get_tool
    if not all(
        type(function) is BuiltinFunctionType and function.__self__ is owner and function.__name__ == name
        for function, owner, name in (
            (stock_isinstance, builtins, "isinstance"), (native_thread_count, _thread, "_count"),
            (native_gettrace, sys, "gettrace"), (native_getprofile, sys, "getprofile"),
            (native_get_tool, monitoring, "get_tool"),
        )
    ):
        return None
    passive_modules = (types, weakref)
    safe_instance_types = (
        object, type, str, bytes, int, bool, float, list, tuple, dict, set, frozenset,
        type(None), FunctionType, BuiltinFunctionType, MethodType, CodeType,
    )
    cache: dict[int, tuple[CodeType, dict[int, int], list[tuple[str, int]]]] = {}

    def plain_dict(scope):
        return type(scope) is dict and all(type(key) is str for key in scope)

    def instruction_entry(frame):
        code = frame.f_code
        entry = cache.get(id(code))
        if entry is None:
            indexes, ops = {}, []
            for offset, opcode, argument in _unpack_opargs(code.co_code):
                if opname[opcode] == "EXTENDED_ARG":
                    continue
                indexes[offset] = len(ops)
                ops.append((opname[opcode], argument))
            entry = cache[id(code)] = (code, indexes, ops)
        _, indexes, ops = entry
        return ops, indexes.get(frame.f_lasti)

    def quiet_interpreter(tools):
        return (
            native_thread_count() == 0 and native_gettrace() is None and native_getprofile() is None
            and all(native_get_tool(index) is None for index in range(6) if index not in tools)
        )

    def lookup_owner(plan, scope):
        if not plain_dict(scope) or not plain_dict(sys.modules):
            return None
        owner = sys.modules.get(plan.module)
        return owner if type(owner) is ModuleType and vars(owner) is scope else None

    def declaration(frame, plan, tools):
        scope, builtin_scope = frame.f_globals, frame.f_builtins
        if (
            not quiet_interpreter(tools) or frame.f_code.co_name != "<module>"
            or frame.f_locals is not scope or not plain_dict(builtin_scope)
        ):
            return None
        owner = lookup_owner(plan, scope)
        if owner is None or plan.binding in scope:
            return None
        instructions, index = instruction_entry(frame)
        if index is None:
            return None
        names = frame.f_code.co_names
        elements = []
        for op_index in range(index, min(index + 96, len(instructions) - 1)):
            op, arg = instructions[op_index]
            if op == "LOAD_NAME":
                name = names[arg]
                elements.append(scope[name] if name in scope else builtin_scope[name])
            elif op == "LOAD_ATTR" and not arg & 1 and elements:
                member = names[arg >> 1]
                value = elements.pop()
                if member == "__class__" and (value is Ellipsis or value is NotImplemented):
                    elements.append(type(value))
                elif type(value) is ModuleType and any(value is module for module in passive_modules) and plain_dict(vars(value)):
                    elements.append(vars(value)[member])
                else:
                    return None
            elif op == ("BUILD_SET" if plan.shape == "set" else "BUILD_TUPLE"):
                next_op, target = instructions[op_index + 1]
                if (
                    next_op == "STORE_NAME" and names[target] == plan.binding
                    and len(elements) == arg and all(type(value) is type for value in elements)
                    and any(value is FunctionType or value is CodeType for value in elements)
                ):
                    expected = frozenset(map(id, elements)) if plan.shape == "set" else tuple(map(id, elements))
                    # Keep the original elements alive for identity comparisons.
                    return _TypeRegistrySnapshot(plan, owner, scope, frame.f_code, expected, tuple(elements))
                return None
            else:
                return None
        return None

    def matches(snapshot):
        plan, owner, scope, _, expected, _ = snapshot
        if type(owner) is not ModuleType or not plain_dict(scope):
            return False
        value = scope.get(plan.binding)
        if plan.shape == "set":
            return type(value) is set and len(value) == len(expected) and all(
                id(member) in expected for member in value
            )
        return type(value) is tuple and len(value) == len(expected) and all(
            id(member) == identity for member, identity in zip(value, expected)
        )

    def consumer(frame, plan, snapshot, tools):
        if (
            not quiet_interpreter(tools) or frame.f_globals is not snapshot.scope
            or not matches(snapshot) or not plain_dict(frame.f_locals)
            or not plain_dict(frame.f_builtins)
        ):
            return False
        instructions, index = instruction_entry(frame)
        if index is None:
            return False
        names = frame.f_code.co_names
        if plan.shape == "tuple":
            prefix = instructions[index:index + 1]
            if not prefix or prefix[0][0] != "LOAD_GLOBAL" or not prefix[0][1] & 1:
                return False
            if names[prefix[0][1] >> 1] != "isinstance" or frame.f_globals.get(
                "isinstance", frame.f_builtins.get("isinstance")
            ) is not stock_isinstance:
                return False
            index += 1
        use = instructions[index:index + 3]
        if len(use) != 3:
            return False
        (operand, arg), (load, binding), operation = use
        if load != "LOAD_GLOBAL" or binding & 1 or names[binding >> 1] != plan.binding:
            return False
        if operand == "LOAD_FAST":
            value = frame.f_locals[frame.f_code.co_varnames[arg]]
        elif operand == "LOAD_GLOBAL" and not arg & 1:
            name = names[arg >> 1]
            value = frame.f_globals[name] if name in frame.f_globals else frame.f_builtins[name]
        else:
            return False
        if plan.shape == "set":
            return operation == ("CONTAINS_OP", 0) and type(value) is type
        return operation == ("CALL", 2) and any(type(value) is cls for cls in safe_instance_types)

    get_frame = sys._getframe
    get_local, set_local = monitoring.get_local_events, monitoring.set_local_events
    return_event = monitoring.events.PY_RETURN

    def start_export(code, plan, tools):
        # A LINE event precedes MAKE_FUNCTION. Check the same module frame's
        # successful return before attesting which object was actually bound.
        if (
            not _AUDIT_HOOK_INSTALLED or _UNVERIFIED_AUDIT_CALLBACK or not quiet_interpreter(tools)
            or get_local(tools[0], code) or return_event != 4
        ):
            return None
        frame = get_frame(2)
        scope = frame.f_globals
        if (
            frame.f_code is not code or frame.f_locals is not scope or not _type_export_owner(scope)
            or plan.binding in scope or not any(line == plan.alias for _, _, line in code.co_lines())
        ):
            return None
        (target,) = (
            child for child in code.co_consts
            if type(child) is CodeType and child.co_firstlineno == plan.definition
            and type(child.co_qualname) is str and child.co_qualname == plan.binding
            and type(child.co_filename) is str and child.co_filename == code.co_filename
        )
        frame_id = id(frame)

        def finish(returned):
            set_local(tools[0], code, 0)
            if not returned:
                return None
            current = get_frame(2)
            if (
                id(current) != frame_id or current.f_globals is not scope or current.f_code is not code
                or not quiet_interpreter(tools) or not _type_export_owner(scope)
            ):
                return None
            fn = scope.get(plan.binding)
            if type(fn) is FunctionType and fn.__globals__ is scope and fn.__code__ is target:
                return scope, plan.binding, fn, target
            return None

        set_local(tools[0], code, return_event)
        return finish

    native_export_hooks = all(
        type(fn) is BuiltinFunctionType and fn.__self__ is owner and fn.__name__ == name
        for fn, owner, name in (
            (get_frame, sys, "_getframe"), (get_local, monitoring, "get_local_events"),
            (set_local, monitoring, "set_local_events"),
        )
    )
    return (declaration, matches, consumer), start_export if native_export_hooks else None


def _passive_reexport_guard() -> Any:
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None
    import _thread
    from dis import _unpack_opargs, opmap

    thread_count = _thread._count
    load_name, load_attr, store_name = (opmap[name] for name in ("LOAD_NAME", "LOAD_ATTR", "STORE_NAME"))
    extended_arg = opmap["EXTENDED_ARG"]
    return_const = opmap["RETURN_CONST"]

    def check(
        frame: Any, line: int, binding: str, receiver: str, member: str,
        owner_module: str, provider_module: str,
    ) -> tuple[FunctionType, CodeType] | None:
        if thread_count() or type(frame.f_globals) is not dict or frame.f_locals is not frame.f_globals:
            return None
        globals_dict = frame.f_globals
        # Replacing an existing value can execute a finalizer during STORE_NAME.
        if any(type(name) is not str or name == binding for name in globals_dict):
            return None
        module = globals_dict.get(receiver)
        if type(module) is not ModuleType or type(sys.modules) is not dict:
            return None
        if any(type(name) is not str for name in sys.modules):
            return None
        owner = sys.modules.get(owner_module)
        if type(owner) is not ModuleType or vars(owner) is not globals_dict or sys.modules.get(provider_module) is not module:
            return None
        namespace = vars(module)
        if any(type(name) is not str for name in namespace):
            return None
        fn = namespace.get(member)
        if type(fn) is not FunctionType or fn.__globals__ is not namespace:
            return None
        target = fn.__code__
        if target.co_qualname != member:
            return None

        # The line must only load the checked module member and store the alias.
        # Decode names directly so an unrelated constant cannot run its repr.
        code = frame.f_code
        if any(type(name) is not str for name in code.co_names):
            return None
        ranges = [(start, end) for start, end, lineno in code.co_lines() if lineno == line]
        if (
            not ranges
            or ranges[0][0] != frame.f_lasti
            or any(previous[1] != current[0] for previous, current in zip(ranges, ranges[1:]))
        ):
            return None
        start, end = ranges[0][0], ranges[-1][1]
        ops = []
        for offset, op, arg in _unpack_opargs(code.co_code):
            if offset < start:
                continue
            if offset >= end:
                break
            if op == extended_arg:
                continue
            ops.append((op, arg))
        if len(ops) == 4 and ops[3][0] == return_const and code.co_consts[ops[3][1]] is None:
            ops.pop()
        if len(ops) != 3 or [op for op, _ in ops] != [load_name, load_attr, store_name]:
            return None
        receiver_arg, member_arg, binding_arg = [arg for _, arg in ops]
        if (
            code.co_names[receiver_arg] == receiver
            and member_arg & 1 == 0
            and code.co_names[member_arg >> 1] == member
            and code.co_names[binding_arg] == binding
        ):
            return fn, target
        return None

    return check


_CHECK_PASSIVE_REEXPORT = _passive_reexport_guard()


def _dataclass_field_plans(raw: Any) -> dict[str, tuple[str, frozenset[int]]]:
    if not isinstance(raw, dict):
        return {}
    out = {}
    invalid = set()
    for key, spans in raw.items():
        if type(key) is not str or not key.startswith(_DATACLASS_FIELDS_PREFIX):
            continue
        witness = key[len(_DATACLASS_FIELDS_PREFIX):]
        scope, *lines = witness.split("\x00")
        if not scope.endswith(".__post_init__") or "::" not in scope or not lines:
            continue
        if any(not line.isascii() or not line.isdigit() or len(line) > 10 for line in lines):
            continue
        numbers = [int(line) for line in lines]
        if numbers != sorted(set(numbers)) or numbers[0] < 1 or spans != [[n, n] for n in numbers]:
            continue
        if scope in out:
            invalid.add(scope)
        out[scope] = (witness, frozenset(numbers))
    for scope in invalid:
        out.pop(scope, None)
    return out


def _boot_dataclass_field_guard() -> Any:
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None
    import _thread
    import builtins
    from dis import _unpack_opargs, opmap

    native_getattr = vars(builtins)["getattr"]
    if (
        type(native_getattr) is not BuiltinFunctionType
        or native_getattr.__self__ is not builtins
        or native_getattr.__name__ != "getattr"
    ):
        return None
    class_dict = vars(type)["__dict__"]
    class_mro = vars(type)["__mro__"]
    native_lookup = object.__getattribute__
    thread_count = _thread._count
    load_global, load_fast, load_attr, call_op, store_fast, extended_arg = (
        opmap[name] for name in ("LOAD_GLOBAL", "LOAD_FAST", "LOAD_ATTR", "CALL", "STORE_FAST", "EXTENDED_ARG")
    )

    def native_dict(value: Any) -> bool:
        return type(value) is dict and all(type(key) is str for key in value)

    def stock_namespaces(cls: type) -> list[tuple[type, Any]] | None:
        if type(cls) is not type:
            return None
        namespaces = [(base, class_dict.__get__(base)) for base in class_mro.__get__(cls)]
        if any(type(key) is not str for _, values in namespaces for key in values):
            return None
        lookup = next((d["__getattribute__"] for _, d in namespaces if "__getattribute__" in d), None)
        if lookup is not native_lookup or any("__getattr__" in d for _, d in namespaces):
            return None
        return namespaces

    def checked_names(frame: Any, line: int) -> tuple[tuple[int, int], str, str] | None:
        code = frame.f_code
        ranges = [(start, end) for start, end, ln in code.co_lines() if ln == line]
        if (
            not ranges
            or ranges[0][0] != frame.f_lasti
            or any(previous[1] != current[0] for previous, current in zip(ranges, ranges[1:]))
        ):
            return None
        start, end = ranges[0][0], ranges[-1][1]
        names, locals_names = code.co_names, code.co_varnames
        if any(type(name) is not str for name in names + locals_names):
            return None
        ops = [
            (op, arg)
            for offset, op, arg in _unpack_opargs(code.co_code)
            if start <= offset < end and op != extended_arg
        ]
        if len(ops) != 6:
            return None
        lookup, receiver, field, name, call, store = ops
        if (
            lookup[0] != load_global
            or lookup[1] & 1 != 1
            or names[lookup[1] >> 1] != "getattr"
            or receiver[0] not in (load_fast, load_global)
            or (receiver[0] == load_global and receiver[1] & 1)
            or field[0] != load_fast
            or name[0] != load_attr
            or name[1] & 1
            or names[name[1] >> 1] != "name"
            or call != (call_op, 2)
            or store[0] != store_fast
        ):
            return None
        return receiver, locals_names[field[1]], locals_names[store[1]]

    def check(frame: Any, line: int) -> bool:
        if thread_count() or not _observed_gc_callbacks_empty():
            return False
        operands = checked_names(frame, line)
        if operands is None:
            return False
        (receiver_op, receiver_arg), field_name, target_name = operands
        local, global_vars, builtins_vars = frame.f_locals, frame.f_globals, frame.f_builtins
        if not all(native_dict(values) for values in (local, global_vars, builtins_vars, sys.modules)):
            return False
        if global_vars.get("getattr", builtins_vars.get("getattr")) is not native_getattr:
            return False
        previous = local.get(target_name)
        if previous is not None and type(previous) is not int:
            return False
        if receiver_op == load_fast:
            receiver = local[frame.f_code.co_varnames[receiver_arg]]
        else:
            name = frame.f_code.co_names[receiver_arg >> 1]
            receiver = global_vars.get(name, builtins_vars.get(name))
        field = local[field_name]
        dataclasses = sys.modules.get("dataclasses")
        if type(dataclasses) is not ModuleType or not native_dict(vars(dataclasses)):
            return False
        field_type = vars(dataclasses).get("Field")
        if type(field) is not field_type:
            return False
        field_namespaces = stock_namespaces(field_type)
        if not field_namespaces:
            return False
        name_slot = field_namespaces[0][1].get("name")
        if (
            type(name_slot) is not MemberDescriptorType
            or name_slot.__objclass__ is not field_type
            or name_slot.__name__ != "name"
        ):
            return False
        name = name_slot.__get__(field, field_type)
        if type(name) is not str or not name.isidentifier() or name.startswith("__"):
            return False

        cls = type(receiver)
        namespaces = stock_namespaces(cls)
        if not namespaces or len(namespaces) != 2 or namespaces[1][0] is not object:
            return False
        attributes = namespaces[0][1]
        module_name = global_vars.get("__name__")
        owner_name = attributes.get("__module__")
        if (
            type(module_name) is not str
            or type(owner_name) is not str
            or owner_name != module_name
            or global_vars.get(cls.__name__) is not cls
        ):
            return False
        module = sys.modules.get(module_name)
        if type(module) is not ModuleType or vars(module) is not global_vars:
            return False
        declared = attributes.get("__dataclass_fields__")
        if not native_dict(declared) or type(declared.get(name)) is not field_type:
            return False
        if any(name in d and type(d[name]) is not int for _, d in namespaces):
            return False
        # Use the same instance-dictionary ownership check as inspect.getattr_static.
        slot = attributes.get("__dict__")
        if type(slot) is not GetSetDescriptorType or slot.__objclass__ is not cls or slot.__name__ != "__dict__":
            return False
        values = slot.__get__(receiver, cls)
        return native_dict(values) and type(values.get(name)) is int

    return check


_CHECK_BOOT_DATACLASS_FIELD = _boot_dataclass_field_guard()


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


class _WorkerTracer:
    """Zero-monkeypatch PEP 669 + PEP 578 + os.environ dynamic tracer for `pyrn_worker.py`."""

    def __init__(
        self,
        root: Path,
        granularity: str = "file",
        capture_symbols: bool = True,
        tainted_markers: frozenset[str] = _DEFAULT_TAINTED_MARKERS,
        tainted_fixtures: frozenset[str] = _DEFAULT_TAINTED_FIXTURES,
        extra_benign_dirs: tuple[str, ...] = (),
        raw_root: Path | None = None,
        reflect_symbol_lines: dict[str, Any] | None = None,
        boot_site_dirs: tuple[str, ...] = (),
        trusted_pytest_dir: str = "",
        metadata_root_watch: bool = False,
        workspace_config: bool = False,
    ) -> None:
        from _pytest.nodes import Node
        from pluggy import HookImpl, PluginManager

        self._item_dict = vars(Node).get("__dict__")
        dispatch = PluginManager._hookexec
        loader = PluginManager.load_setuptools_entrypoints
        self._entrypoint_loader = loader.__code__ if type(loader) is FunctionType else None
        self._entrypoint_lookup = None
        self._collection_dispatch_code = dispatch.__code__ if type(dispatch) is FunctionType else None
        self._collection_hook_impl = HookImpl
        self._trusted_pytest_dir = trusted_pytest_dir
        self._workspace_config_read = (
            _stock_workspace_config_read(trusted_pytest_dir, boot_site_dirs)
            if workspace_config else None
        )
        self._direct_param_guard = _stock_direct_param_guard(trusted_pytest_dir, boot_site_dirs)
        self._direct_param_trace: Any = None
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
        raw_root_s = os.path.abspath(str(raw_root if raw_root is not None else root))
        if not raw_root_s.endswith(os.sep):
            raw_root_s = raw_root_s + os.sep
        self.raw_root_str = raw_root_s
        self.raw_root_lower = raw_root_s.lower()
        self._extra_benign_dirs = extra_benign_dirs
        self.boot_site_dirs = boot_site_dirs
        self._benign_external_prefixes: tuple[str, ...] | None = None
        self._non_benign_venv_src_prefixes: tuple[str, ...] | None = None
        self.granularity = granularity
        self.capture_symbols = bool(capture_symbols or granularity == "symbol")
        self._check_resolved_type_eval: Any = None
        self._check_type_registry: Any = None
        self._check_type_export: Any = None
        self._check_resolved_signature: Any = None
        self._signature_evaluation_code: CodeType | None = None
        self._signature_return_proof: tuple[CodeType, Any, Any] | None = None
        self._signature_trio_guard: Any = None
        self._signature_return_armed = False
        self._pending_signature: tuple[Any, Any, str, str, int] | None = None
        self._guarded_signatures: dict[tuple[int, int], tuple[str, str]] = {}
        self._loaded_module_guard: Any = None
        self._loaded_module_lines: dict[int, tuple[int, int, int]] = {}
        self._loaded_module_lookup: tuple[Any, Any, str, str] | None = None
        self._pending_loaded_module_path: tuple[int, str, str] | None = None
        self._metadata_monitor: _MetadataLookupMonitor | None = None
        self._metadata_root_guard: Any = None
        self._stock_directory_monitor: _StockDirectoryMonitor | None = None
        self._pending_module: _RunModuleCall | None = None
        self._metadata_root_boot_watch = metadata_root_watch
        self._metadata_root_codes: dict[int, tuple[CodeType, int]] = {}
        self._metadata_root_listing: _MetadataRootListing | None = None
        self._metadata_root_use: _MetadataRootUse | None = None
        self._metadata_root_receipt: tuple | None = None
        self._metadata_inventory_receipts: dict[str, tuple] = {}
        self._metadata_lookup_codes: dict[int, tuple[CodeType, int]] = {}
        self._fork_registration_codes: dict[int, tuple[CodeType, int]] = {}
        self._endpoint_context_codes: dict[int, tuple[CodeType, int, int | None, int]] = {}
        self._endpoint_context_get_frame = getattr(sys, "_getframe", None)
        if self.capture_symbols:
            with contextlib.suppress(Exception):
                self._loaded_module_guard = _loaded_module_path_guard()
            with contextlib.suppress(Exception):
                guards = _type_registry_guard()
                if guards is not None:
                    self._check_type_registry, self._check_type_export = guards
            with contextlib.suppress(Exception):
                self._check_resolved_type_eval = _resolved_type_eval_guard()
            with contextlib.suppress(Exception):
                guard = _resolved_signature_guard()
                if guard is not None:
                    (
                        self._check_resolved_signature, self._signature_evaluation_code,
                        self._signature_return_proof, self._signature_trio_guard,
                    ) = guard
        self.tainted_markers = tainted_markers
        self.tainted_fixtures = tainted_fixtures
        self.active: _ActiveTestCapture | None = None
        self.collect_cap: _CollectionCapture | None = None
        self._unit_collect_cap: _CollectionCapture | None = None
        self.collection_reflections = 0
        self._retained_collection_cap = _CollectionCapture()
        self._boot_collect_cap = _CollectionCapture()
        self._boot_absent_assets: set[str] = set()
        self._import_captures = _ImportCaptures()
        (
            self._reflect_lines, self._getattr_ctx_specs, self._cwd_abspath_specs,
            self._interpreter_prefix_specs, self._interpreter_prefix_value,
        ) = _expand_reflect_symbol_lines(reflect_symbol_lines)
        # Only paths known before pytest boot can receive loader evidence.
        # A daemon with an older plan continues to return ordinary reads.
        self._fixture_files: set[str] = set()
        self._fixture_sources: set[str] = set()
        self._fixture_modules: set[str] = set()
        if type(reflect_symbol_lines) is dict:
            for key, spans in reflect_symbol_lines.items():
                if type(key) is str and key.startswith(_FIXTURE_IMPORT_PREFIX) and spans == []:
                    file, _, provider = key[len(_FIXTURE_IMPORT_PREFIX):].partition("\x00")
                    if file and provider:
                        self._fixture_files.add(file)
                        self._fixture_sources.add(provider)
        self._reexport_specs = _reexport_plans(reflect_symbol_lines)
        self._type_export_specs = _type_export_plans(reflect_symbol_lines)
        self._type_export_seen: dict[str, CodeType | None] = {}
        self._pending_type_exports: dict[int, tuple[_TypeExportPlan, Any]] = {}
        self._type_registry_specs = _type_registry_plans(reflect_symbol_lines)
        self._type_registry_snapshots: dict[str, _TypeRegistrySnapshot] = {}
        self._verified_reexports: dict[str, tuple[dict[str, Any], str, FunctionType, CodeType]] = {}
        self._invalid_reexports: set[str] = set()
        self._dataclass_field_specs = _dataclass_field_plans(reflect_symbol_lines)
        self._boot_field_codes: dict[str, CodeType] = {}
        self._boot_field_lines: dict[str, set[int]] = {}
        self._unverified_boot_fields: set[str] = set()
        self._getattr_ctx_failed: bool = (
            reflect_symbol_lines is not None and self._getattr_ctx_specs is None
        )
        self._line_armed_codes: dict[int, tuple[Any, str, str, frozenset[int]]] = {}
        self._getattr_ctx_armed_codes: dict[int, tuple[Any, str, str]] = {}
        self._stale_reflect_files: set[str] = set()
        self._boot_unlined_syms: set[str] = set()
        self._fixture_capture_stack: list[dict[str, set[str]]] = []
        self._cached_fixture_caps: dict[Any, dict[str, set[str]]] = {}
        self._active_item: Any = None
        self.untraced_imports_occurred: bool = False
        self.last_file_path: str | None = None
        self.file_py_accum: set[str] = set()
        self.file_sym_accum: set[str] = set()
        self.file_taint_accum: set[str] = set()
        self._needs_restart: bool = False
        self.tool_id: int | None = None
        self.repo_tool_id: int | None = None
        # Track code objects strictly by `id(code)` (while holding strong refs) because
        # structurally identical functions in different files have `code_a == code_b`!
        self._repo_code_rels: dict[int, tuple[Any, str, bool]] = {}
        self._fired_repo_codes: dict[int, Any] = {}
        self.backend = "none"
        self._filename_cache: dict[str, tuple[str | None, bool]] = {}
        self._worker_code_ids: set[int] | None = None
        self._caller_filename_cache: dict[str, str | None] = {}
        _rn = os.path.normcase(os.path.normpath(self.root_str.rstrip("\\/")))
        self._root_norm_prefix: tuple[str, str] = (
            _rn,
            _rn if _rn.endswith(os.sep) else _rn + os.sep,
        )
        self._installed = False

    @property
    def benign_external_prefixes(self) -> tuple[str, ...]:
        if self._benign_external_prefixes is None:
            self._benign_external_prefixes = _build_benign_external_prefixes(
                self.root, extra_dirs=self._extra_benign_dirs
            )
        return self._benign_external_prefixes

    @property
    def non_benign_venv_src_prefixes(self) -> tuple[str, ...]:
        if self._non_benign_venv_src_prefixes is None:
            self._non_benign_venv_src_prefixes = _build_non_benign_venv_src_prefixes(self.root)
        return self._non_benign_venv_src_prefixes

    def record_import_env(self, caller_rel: str, key: str) -> None:
        self._import_captures.record(caller_rel, "env_vars_read", key)

    def record_import_asset(self, caller_rel: str, rel: str, *, checked_loader: bool = False) -> None:
        if not checked_loader:
            self._fixture_sources.discard(rel)
        self._import_captures.record(caller_rel, "read_assets", rel)

    def record_import_dir(self, caller_rel: str, rel: str) -> None:
        self._import_captures.record(caller_rel, "listed_dirs", rel)

    def record_import_taint(self, caller_rel: str, reason: str) -> None:
        self._import_captures.record(caller_rel, "taint_reasons", reason)

    def _repo_code_path(self, code: CodeType) -> tuple[str | None, bool]:
        filename = code.co_filename
        location = self._filename_cache.get(filename)
        if location is None:
            location = _normalize_trace_repo_rel(
                filename,
                self.root_str,
                self.root_lower,
                self.real_root_str,
                self.real_root_lower,
                self.raw_root_str,
                self.raw_root_lower,
            )
            self._filename_cache[filename] = location

        # A checkout-local cache can place this worker's own source under the repo.
        # Identify its code objects by identity so a filename does not suppress other code.
        if (
            location[0] is not None
            and _WORKER_MODULE_CODE is not None
            and filename == _WORKER_MODULE_CODE.co_filename
        ):
            if self._worker_code_ids is None:
                worker_code_ids: set[int] = set()
                pending = [_WORKER_MODULE_CODE]
                while pending:
                    worker_code = pending.pop()
                    worker_code_ids.add(id(worker_code))
                    pending.extend(
                        item for item in worker_code.co_consts if isinstance(item, CodeType)
                    )
                self._worker_code_ids = worker_code_ids
            if id(code) in self._worker_code_ids:
                return None, False
        return location

    def _format_backend(self) -> str:
        if self.tool_id is None:
            audit_prefix = "audit+" if _AUDIT_HOOK_INSTALLED else ""
            return f"{audit_prefix}environ(no-sys-monitoring)"
        mode = "LOCAL" if self.repo_tool_id is not None else "DISABLE"
        audit_suffix = "+audit" if _AUDIT_HOOK_INSTALLED else ""
        sym_suffix = "+symbols" if self.capture_symbols else ""
        line_suffix = (
            "+reflect_lines" if (self.capture_symbols and self._reflect_lines is not None) else ""
        )
        gctx_suffix = (
            "+getattr_ctx"
            if (
                self.capture_symbols
                and self._reflect_lines is not None
                and self._getattr_ctx_specs is not None
                and not self._getattr_ctx_failed
                and self.repo_tool_id is not None
            )
            else ""
        )
        cwd_suffix = (
            "+cwd_abspath"
            if (
                line_suffix
                and self._cwd_abspath_specs is not None
                and self.repo_tool_id is not None
                and _CHECK_CWD_ABSPATH is not None
            )
            else ""
        )
        return (
            f"sys.monitoring.PY_START+{mode}({self.granularity}){audit_suffix}+environ"
            f"{sym_suffix}{line_suffix}{gctx_suffix}{cwd_suffix}"
        )

    def _add_cap_asset(self, cap: _ActiveTestCapture, rel: str) -> None:
        cap.read_assets.add(rel)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["assets"].add(rel)

    def _add_cap_dir(self, cap: _ActiveTestCapture, rel: str) -> None:
        cap.listed_dirs.add(rel)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["dirs"].add(rel)

    def _add_cap_env(self, cap: _ActiveTestCapture, key: str) -> None:
        cap.env_vars_read.add(key)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["env"].add(key)

    def _add_cap_taint(self, cap: _ActiveTestCapture, reason: str) -> None:
        cap.taint_reasons.add(reason)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["taint"].add(reason)

    def _emit_reflect_line_taint(self, rel: str, sym_key: str) -> None:
        self._emit_repo_code_taint(rel, f"dynamic:reflect_line:{sym_key}")

    def _emit_getattr_ctx_taint(self, rel: str, sym_key: str) -> None:
        self._emit_repo_code_taint(rel, f"dynamic:getattr_request:{sym_key}")

    def _emit_repo_code_taint(self, rel: str, tag: str) -> None:
        cap = self.active
        if cap is not None:
            cap.taint_reasons.add(tag)
            if self.granularity == "file":
                self.file_taint_accum.add(tag)
            for frame in self._fixture_capture_stack:
                frame["taint"].add(tag)
        else:
            self.record_import_taint(rel, tag)
            if self.collect_cap is not None:
                self.collect_cap.taint_reasons.add(tag)
                # Placement hint for this collection only. Never infer origin
                # from the case trace, which inherits all prior shared imports.
                if tag.startswith("dynamic:reflect_line:") and not _looks_like_test_rel(rel):
                    self.collection_reflections += 1

    def _local_events_for_code(self, cid: int, is_active: bool) -> int:
        ev = sys.monitoring.events
        mask = 0
        if cid in self._line_armed_codes:
            mask |= ev.LINE
        if cid in self._getattr_ctx_armed_codes or not is_active:
            mask |= ev.PY_START
        return mask

    def _arm_reflect_line_if_needed(
        self, code: Any, rel: str, is_active: bool, entered: bool = False
    ) -> bool:
        if self._reflect_lines is None:
            return False
        sym_key = f"{rel}::{_top_sym_from_qualname(code.co_qualname)}"
        tainted_lines = self._reflect_lines.get(sym_key)
        cwd_lines = self._cwd_abspath_specs.get(sym_key) if self._cwd_abspath_specs else None
        if cwd_lines:
            tainted_lines = (tainted_lines or frozenset()) | cwd_lines
        if _CHECK_PASSIVE_REEXPORT is not None and self.capture_symbols and self.repo_tool_id is not None:
            reexport_sites = self._reexport_specs.get(sym_key)
            if reexport_sites:
                tainted_lines = (tainted_lines or frozenset()) | frozenset(reexport_sites)
        if code.co_name == "<module>" and (export := self._type_export_specs.get(rel)):
            tainted_lines = (tainted_lines or frozenset()) | frozenset((export.alias, export.definition))
        for plan in self._type_registry_specs.get(rel, ()):
            spans = (plan.declaration,) if code.co_name == "<module>" else plan.consumers
            tainted_lines = (tainted_lines or frozenset()) | frozenset(
                lineno for start, end in spans for lineno in range(start, end + 1)
            )
        if (
            self._dataclass_field_specs and _CHECK_BOOT_DATACLASS_FIELD is not None
            and self.capture_symbols and self.repo_tool_id is not None
        ):
            fields = self._dataclass_field_specs.get(f"{rel}::{code.co_qualname}")
            if fields is not None:
                tainted_lines = (tainted_lines or frozenset()) | fields[1]
        if (
            tainted_lines and self._loaded_module_guard is not None and self.repo_tool_id is not None
            and self.tool_id is not None
        ):
            with contextlib.suppress(Exception):
                lines = _MATCH_LOADED_MODULE_PATH(code, tainted_lines)
                if lines is not None and lines[0] not in tainted_lines:
                    mon = sys.monitoring
                    mon.set_local_events(self.tool_id, code, mon.events.PY_RETURN)
                    self._loaded_module_lines[id(code)] = lines
                    tainted_lines = tainted_lines | {lines[0]}
        need_line = tainted_lines is not None and _code_overlaps_lines(code, tainted_lines)
        gctx_lines = (
            self._getattr_ctx_specs.get(sym_key) if self._getattr_ctx_specs is not None else None
        )
        need_gctx = gctx_lines is not None and _code_overlaps_lines(code, gctx_lines)
        if not need_line and not need_gctx:
            return False
        repo_tid = self.repo_tool_id
        if repo_tid is None or not hasattr(sys, "monitoring"):
            if need_line:
                self._emit_reflect_line_taint(rel, sym_key)
            if need_gctx:
                self._emit_getattr_ctx_taint(rel, sym_key)
                self._getattr_ctx_failed = True
                self.backend = self._format_backend()
            return False
        cid = id(code)
        mon = sys.monitoring
        if need_line and tainted_lines is not None:
            self._line_armed_codes[cid] = (code, rel, sym_key, tainted_lines)
        if need_gctx:
            self._getattr_ctx_armed_codes[cid] = (code, rel, sym_key)
        try:
            mon.set_local_events(repo_tid, code, self._local_events_for_code(cid, is_active))
        except Exception:
            if need_line:
                self._line_armed_codes.pop(cid, None)
                self._emit_reflect_line_taint(rel, sym_key)
            if need_gctx:
                self._getattr_ctx_armed_codes.pop(cid, None)
                self._emit_getattr_ctx_taint(rel, sym_key)
                self._getattr_ctx_failed = True
                self.backend = self._format_backend()
            return False
        if need_gctx and (entered or is_active):
            self._emit_getattr_ctx_taint(rel, sym_key)
        return True

    def _observe_passive_reexport(self, code: CodeType, line: int, reexport: tuple[str, ...]) -> None:
        witness, binding, receiver, member, owner_module, provider_file, provider_module = reexport
        self._verified_reexports.pop(witness, None)
        if witness in self._invalid_reexports:
            return
        try:
            frame = sys._getframe(2)
            verified = (
                _CHECK_PASSIVE_REEXPORT(frame, line, binding, receiver, member, owner_module, provider_module)
                if frame.f_code is code and _CHECK_PASSIVE_REEXPORT is not None
                else None
            )
            if verified is not None:
                fn, target = verified
                source, is_symlink = self._repo_code_path(target)
                if source == provider_file and not is_symlink and any(
                    rel == source and loaded.co_name == "<module>"
                    and any(const is target for const in loaded.co_consts)
                    for loaded, rel, _ in self._repo_code_rels.values()
                ):
                    self._verified_reexports[witness] = (frame.f_globals, binding, fn, target)
                    return
        except Exception:
            # An unverified binding keeps the original conservative analysis.
            pass
        self._invalid_reexports.add(witness)

    def _observe_boot_field_read(self, qualified: str, rel: str, code: CodeType, frame: Any, line: int) -> None:
        if qualified in self._unverified_boot_fields:
            return
        if (
            _CHECK_BOOT_DATACLASS_FIELD is not None
            and frame.f_code is code
            and self._boot_field_codes.get(qualified) is code
            and rel not in self._stale_reflect_files
            and _CHECK_BOOT_DATACLASS_FIELD(frame, line)
        ):
            self._boot_field_lines.setdefault(qualified, set()).add(line)
        else:
            self._unverified_boot_fields.add(qualified)

    def _observe_type_registry_line(self, code, rel, lineno) -> bool:
        plans = self._type_registry_specs.get(rel)
        if not plans or lineno is None:
            return False
        module_body = code.co_name == "<module>"
        matched = False
        for plan in plans:
            spans = (plan.declaration,) if module_body else plan.consumers
            if not any(start <= lineno <= end for start, end in spans):
                continue
            matched = True
            snapshot = self._type_registry_snapshots.get(plan.witness)
            try:
                frame = sys._getframe(2)
                if (
                    frame.f_code is code and rel not in self._stale_reflect_files
                    and self._check_type_registry is not None
                ):
                    declaration, _, consumer = self._check_type_registry
                    tools = (self.tool_id, self.repo_tool_id)
                    if module_body:
                        if snapshot is not None and (
                            snapshot.scope is not frame.f_globals or snapshot.code is not code
                        ):
                            self._type_registry_snapshots.pop(plan.witness)
                            snapshot = None
                        if snapshot is None:
                            observed = declaration(frame, plan, tools)
                            if observed is not None:
                                self._type_registry_snapshots[plan.witness] = observed
                        continue
                    if snapshot is not None and consumer(frame, plan, snapshot, tools):
                        continue
            except Exception:
                pass
            self._emit_repo_code_taint(rel, f"dynamic:type_registry:{rel}::{plan.binding}")
        return matched

    def _on_repo_line(self, code: Any, lineno: int | None) -> Any:
        entry = self._line_armed_codes.get(id(code))
        if entry is None:
            return sys.monitoring.DISABLE
        _, rel, sym_key, tainted_lines = entry
        if lineno is not None and lineno not in tainted_lines:
            return sys.monitoring.DISABLE
        export = self._type_export_specs.get(rel) if code.co_name == "<module>" else None
        export_line = export is not None and lineno in (export.alias, export.definition)
        if export_line:
            # An observed alias escapes the repository. A reload or a
            # second declaration cannot rehabilitate an earlier escape.
            finish = None
            if (
                lineno == export.definition and self._type_export_seen.get(rel) is code
                and self._check_type_export is not None and _ACTIVE_TRACER is self
                and rel not in self._stale_reflect_files and id(code) not in self._pending_type_exports
                and export.witness not in self._invalid_reexports
            ):
                with contextlib.suppress(Exception):
                    finish = self._check_type_export(code, export, (self.tool_id, self.repo_tool_id))
            if finish is not None:
                self._pending_type_exports[id(code)] = export, finish
            else:
                self._invalid_reexports.add(export.witness)
                self._verified_reexports.pop(export.witness, None)
        loaded_lines = self._loaded_module_lines.get(id(code))
        if loaded_lines is not None:
            lookup_line, path_line, return_offset = loaded_lines
            get_frame, start = self._loaded_module_guard
            if lineno == lookup_line:
                self._taint_unfinished_loaded_module_path()
                if rel not in self._stale_reflect_files and _AUDIT_HOOK_INSTALLED and not _UNVERIFIED_AUDIT_CALLBACK:
                    with contextlib.suppress(Exception):
                        frame = get_frame(1)
                        if frame.f_code is code:
                            proof = start(frame, self.tool_id, self.repo_tool_id, self._repo_code_rels)
                            if proof is not None and proof[1] not in self._stale_reflect_files:
                                self._loaded_module_lookup = (frame, *proof)
                return None
            if lineno == path_line and self._loaded_module_lookup is not None:
                frame, confirmed, source, _ = self._loaded_module_lookup
                with contextlib.suppress(Exception):
                    if (
                        rel not in self._stale_reflect_files and source not in self._stale_reflect_files
                        and get_frame(1) is frame and confirmed()
                    ):
                        self._pending_loaded_module_path = return_offset, rel, sym_key
                        return None
                self._taint_unfinished_loaded_module_path()
        if (
            (self._observe_type_registry_line(code, rel, lineno) or export_line)
            and lineno not in self._reexport_specs.get(sym_key, ())
            and lineno not in self._reflect_lines.get(sym_key, ())
            and lineno not in (self._cwd_abspath_specs or {}).get(sym_key, ())
            and lineno not in self._interpreter_prefix_specs.get(f"{rel}::{code.co_qualname}", ())
        ):
            return None
        if self._dataclass_field_specs:
            qualified = f"{rel}::{code.co_qualname}"
            fields = self._dataclass_field_specs.get(qualified)
            if fields is not None and lineno in fields[1] and lineno not in self._reflect_lines.get(sym_key, ()):
                if self.active is None:
                    try:
                        self._observe_boot_field_read(qualified, rel, code, sys._getframe(1), lineno)
                    except Exception:
                        self._unverified_boot_fields.add(qualified)
                # Cases entering this method themselves retain its original static taint.
                return None
        if code.co_name == "<module>" and lineno is not None:
            reexports = self._reexport_specs.get(sym_key, {})
            if lineno in reexports:
                reexport = reexports[lineno]
                if (
                    reexport is not None
                    and rel not in self._stale_reflect_files
                    and reexport[5] not in self._stale_reflect_files
                    and lineno not in self._reflect_lines.get(sym_key, ())
                    and lineno not in (self._cwd_abspath_specs or {}).get(sym_key, ())
                ):
                    self._observe_passive_reexport(code, lineno, reexport)
                    return None
                if reexport is not None:
                    witness = reexport[0]
                    self._verified_reexports.pop(witness, None)
                    self._invalid_reexports.add(witness)
                if (
                    lineno not in self._reflect_lines.get(sym_key, ())
                    and lineno not in (self._cwd_abspath_specs or {}).get(sym_key, ())
                ):
                    return None
        if (
            code.co_name == "<module>"
            and self._cwd_abspath_specs
            and lineno in self._cwd_abspath_specs.get(sym_key, ())
            and lineno not in self._reflect_lines.get(sym_key, ())
            and _CHECK_CWD_ABSPATH is not None
        ):
            try:
                frame = sys._getframe(1)
                if frame.f_code is code and _CHECK_CWD_ABSPATH(frame, str(self.root), lineno):
                    return None
            except Exception:
                # A failed check leaves the ordinary reflective-line taint.
                pass
        if (
            self.capture_symbols
            and self._interpreter_prefix_value is not None
            and _CHECK_INTERPRETER_PREFIX is not None
            and lineno in self._interpreter_prefix_specs.get(f"{rel}::{code.co_qualname}", ())
            and rel not in self._stale_reflect_files
        ):
            try:
                frame = sys._getframe(1)
                if frame.f_code is code and _CHECK_INTERPRETER_PREFIX(
                    frame, self._interpreter_prefix_value, lineno
                ):
                    # The result key uses the same executed qualname to find the
                    # prefix dependency, including fixture and shared import evidence.
                    if self.active is not None:
                        self._record_repo_hit(self.active, rel, code)
                    else:
                        self._record_import_code_hit(rel, code)
                    return None
            except Exception:
                pass
        if (
            self._check_resolved_type_eval is not None
            and lineno is not None
            and "_eval_type" in code.co_names
            and rel not in self._stale_reflect_files
        ):
            with contextlib.suppress(Exception):
                frame = sys._getframe(1)
                if frame.f_code is code and self._check_resolved_type_eval(
                    frame, lineno, (self.tool_id, self.repo_tool_id), tainted_lines
                ):
                    return None
        if lineno is not None and "run_module" in code.co_names and self._stock_directory_monitor is not None:
            self._taint_unfinished_module()
            with contextlib.suppress(Exception):
                frame = self._stock_directory_monitor.get_frame(1)
                if frame.f_code is code:
                    self._pending_module = _RunModuleCall(self, frame, lineno, rel, sym_key)
                    return None
        if self._check_resolved_signature is not None and lineno is not None:
            try:
                frame = sys._getframe(1)
                checked = (
                    self._check_resolved_signature(
                        frame, lineno, (self.tool_id, self.repo_tool_id), self._active_item,
                        self.active is None and self.collect_cap is not None,
                    )
                    if frame.f_code is code
                    else None
                )
                if checked is not None:
                    target, confirmed = checked
                    source, is_symlink = _normalize_trace_repo_rel(
                        target.co_filename, self.root_str, self.root_lower,
                        self.real_root_str, self.real_root_lower, self.raw_root_str, self.raw_root_lower,
                    )
                    if source is not None and not is_symlink and (
                        confirmed is None or self._watch_signature_return(frame, confirmed, rel, sym_key)
                    ):
                        # Reading annotations depends on source even when the function body never runs.
                        if self.active is not None:
                            self._add_cap_asset(self.active, source)
                        else:
                            self.record_import_asset(rel, source)
                            if self.collect_cap is not None:
                                self.collect_cap.read_assets.add(source)
                        self._guarded_signatures[(id(code), lineno)] = (rel, sym_key)
                        return None
            except Exception:
                # An unknown frame or annotation stays reflective.
                pass
        self._emit_reflect_line_taint(rel, sym_key)
        return None

    def _on_loaded_module_path_return(self, code: CodeType, offset: int, value: Any) -> None:
        lookup = self._loaded_module_lookup
        if lookup is None or lookup[0].f_code is not code:
            return
        frame, confirmed, source, parent = lookup
        pending = self._pending_loaded_module_path
        if pending is not None:
            return_offset, rel, _ = pending
            get_frame, _ = self._loaded_module_guard
            with contextlib.suppress(Exception):
                if (
                    offset == return_offset and get_frame(2) is frame and type(value) is type("") and value == parent
                    and rel not in self._stale_reflect_files and source not in self._stale_reflect_files and confirmed()
                ):
                    if self.active is not None:
                        self._add_cap_asset(self.active, source)
                    else:
                        self.record_import_asset(rel, source)
                        if self.collect_cap is not None:
                            self.collect_cap.read_assets.add(source)
                    self._pending_loaded_module_path = None
        self._taint_unfinished_loaded_module_path()

    def _taint_unfinished_loaded_module_path(self) -> None:
        pending = self._pending_loaded_module_path
        self._loaded_module_lookup = None
        self._pending_loaded_module_path = None
        if pending is not None:
            self._emit_reflect_line_taint(pending[1], pending[2])

    def _reset_loaded_module_paths(self) -> None:
        self._taint_unfinished_loaded_module_path()
        if self.tool_id is not None:
            for cid in self._loaded_module_lines:
                entry = self._repo_code_rels.get(cid)
                if entry is not None:
                    with contextlib.suppress(Exception):
                        sys.monitoring.set_local_events(self.tool_id, entry[0], 0)
        self._loaded_module_lines.clear()

    def _arm_signature_return(self) -> bool:
        if self.repo_tool_id is None or self._signature_return_proof is None:
            return False
        if not self._signature_return_armed:
            code, _, watch_return = self._signature_return_proof
            watch_return(self.repo_tool_id, code, self._on_signature_return)
            self._signature_return_armed = True
        return True

    def _watch_signature_return(self, frame: Any, confirmed: Any, rel: str, sym_key: str) -> bool:
        self._taint_unfinished_signature()
        if not self._arm_signature_return():
            return False
        self._pending_signature = (frame, confirmed, rel, sym_key, _SIGNATURE_MONITOR_EPOCH)
        return True

    def _on_signature_return(self, code: CodeType, _offset: int, result: Any) -> None:
        pending = self._pending_signature
        proof = self._signature_return_proof
        if pending is None or proof is None or proof[0] is not code:
            return
        caller, confirmed, _, _, epoch = pending
        _, get_frame, _ = proof
        try:
            frame = get_frame(1)
            if frame.f_code is not code or frame.f_back is not caller:
                return
            if epoch == _SIGNATURE_MONITOR_EPOCH and confirmed(frame, result) and epoch == _SIGNATURE_MONITOR_EPOCH:
                self._pending_signature = None
                return
        except Exception:
            pass
        self._taint_unfinished_signature()

    def _taint_unfinished_signature(self) -> None:
        pending = self._pending_signature
        if pending is not None:
            self._pending_signature = None
            self._emit_reflect_line_taint(pending[2], pending[3])

    def record_guarded_signature_evaluation(self) -> None:
        if not self._guarded_signatures:
            return
        try:
            frame = sys._getframe(2)
        except ValueError:
            return
        if frame.f_code is not self._signature_evaluation_code:
            return
        # Retain the ordinary taint if the call nevertheless reaches annotation evaluation.
        frame = frame.f_back
        while frame is not None:
            site = self._guarded_signatures.get((id(frame.f_code), frame.f_lineno))
            if site is not None:
                self._emit_reflect_line_taint(*site)
                return
            frame = frame.f_back

    def _discard_pending_type_exports(self) -> None:
        for _, finish in self._pending_type_exports.values():
            with contextlib.suppress(Exception):
                finish(False)
        self._pending_type_exports.clear()

    def update_reflect_symbol_lines(self, raw: Any) -> None:
        if raw is None:
            return
        self._reset_loaded_module_paths()
        new_map, new_gctx, new_cwd, new_prefix, prefix_value = _expand_reflect_symbol_lines(raw)
        self._discard_pending_type_exports()
        exports = _type_export_plans(raw)
        for rel, plan in self._type_export_specs.items():
            if exports.get(rel) != plan:
                self._verified_reexports.pop(plan.witness, None)
                self._invalid_reexports.add(plan.witness)
        self._type_export_specs = exports
        reexports = _reexport_plans(raw)
        if reexports != self._reexport_specs:
            self._verified_reexports.clear()
            self._invalid_reexports.clear()
        self._reexport_specs = reexports
        registries = _type_registry_plans(raw)
        if registries != self._type_registry_specs:
            self._type_registry_snapshots.clear()
        self._type_registry_specs = registries
        field_specs = _dataclass_field_plans(raw)
        if field_specs != self._dataclass_field_specs or new_map != self._reflect_lines:
            self._clear_boot_field_observations()
        self._dataclass_field_specs = field_specs
        self._interpreter_prefix_specs = new_prefix
        self._interpreter_prefix_value = prefix_value
        if new_map is None:
            self._getattr_ctx_specs = None
            self._cwd_abspath_specs = None
            self._getattr_ctx_failed = True
            self.backend = self._format_backend()
            return
        if new_gctx is None:
            self._getattr_ctx_failed = True
        if self._boot_unlined_syms:
            for sym_key in list(self._boot_unlined_syms):
                rel = sym_key.rsplit("::", 1)[0]
                if sym_key in new_map or (new_cwd is not None and sym_key in new_cwd):
                    self.record_import_taint(rel, f"dynamic:reflect_line:{sym_key}")
                if new_gctx is not None and sym_key in new_gctx:
                    self.record_import_taint(rel, f"dynamic:getattr_request:{sym_key}")
            self._boot_unlined_syms.clear()
        repo_tid = self.repo_tool_id
        mon = sys.monitoring if hasattr(sys, "monitoring") else None
        if (
            (self._line_armed_codes or self._getattr_ctx_armed_codes)
            and repo_tid is not None
            and mon is not None
        ):
            py_start = mon.events.PY_START
            prev_codes: dict[int, Any] = {
                cid: entry[0] for cid, entry in self._line_armed_codes.items()
            }
            for cid, entry in self._getattr_ctx_armed_codes.items():
                prev_codes[cid] = entry[0]
            for cid, code in list(prev_codes.items()):
                with contextlib.suppress(Exception):
                    keep_ev = 0 if cid in self._fired_repo_codes else py_start
                    mon.set_local_events(repo_tid, code, keep_ev)
        self._line_armed_codes.clear()
        self._getattr_ctx_armed_codes.clear()
        self._reflect_lines = new_map
        self._getattr_ctx_specs = new_gctx
        self._cwd_abspath_specs = new_cwd
        self._stale_reflect_files.clear()
        for cid, (code, rel, _) in list(self._repo_code_rels.items()):
            self._arm_reflect_line_if_needed(code, rel, is_active=(cid in self._fired_repo_codes))
        self.backend = self._format_backend()

    def begin_boot_capture(self) -> None:
        """Capture repo-frame PY_START symbols, os.environ reads, and audit side effects during worker boot."""
        self.install()
        self.collect_cap = self._boot_collect_cap

    def end_boot_capture(self) -> None:
        global _ACTIVE_TRACER
        self._finish_metadata_root_use()
        self._metadata_root_listing = None
        self._taint_unfinished_signature()
        self._taint_unfinished_loaded_module_path()
        self.collect_cap = None
        if not self._installed and _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None

    def install(self) -> None:
        global _ACTIVE_TRACER
        if self._installed:
            _ACTIVE_TRACER = self
            return
        self._installed = True
        _ACTIVE_TRACER = self
        # Materialize benign/non-benign prefixes once before enabling audit hook.
        _ = self.benign_external_prefixes
        _ = self.non_benign_venv_src_prefixes

        # Prefer OPTIMIZER_ID (5) and 4, 3, 2 — avoid COVERAGE_ID (1) so `--cov-sysmon`
        # can run concurrently without sys.monitoring tool ID collision!
        # Allocate a second tool ID (`repo_tool_id`) for repo-scoped local PY_START events
        # so stdlib/Flask/Django/site-packages code stays permanently disabled with zero
        # global `restart_events()` re-arming tax in `test`/`symbol` granularity.
        if hasattr(sys, "monitoring"):
            mon = sys.monitoring
            claimed: list[int] = []
            for candidate in (mon.OPTIMIZER_ID, 4, 3, 2):
                try:
                    name = "pyrn-worker-tia" if not claimed else "pyrn-worker-tia-repo"
                    mon.use_tool_id(candidate, name)
                    claimed.append(candidate)
                    if len(claimed) == 2:
                        break
                except ValueError:
                    continue
            if len(claimed) == 2:
                self.tool_id, self.repo_tool_id = claimed[0], claimed[1]
                mon.register_callback(
                    self.tool_id, mon.events.PY_START, self._on_discover_py_start
                )
                mon.register_callback(
                    self.repo_tool_id, mon.events.PY_START, self._on_repo_py_start
                )
                mon.register_callback(self.repo_tool_id, mon.events.LINE, self._on_repo_line)
            elif len(claimed) == 1:
                self.tool_id = claimed[0]
                mon.register_callback(self.tool_id, mon.events.PY_START, self._on_py_start)
            if self.tool_id is not None:
                mon.register_callback(self.tool_id, mon.events.PY_RETURN, self._on_py_return)
                if self._direct_param_guard is not None:
                    with contextlib.suppress(Exception):
                        mon.set_local_events(self.tool_id, self._direct_param_guard[0], mon.events.PY_RETURN)
                with contextlib.suppress(Exception):
                    monitor = _metadata_lookup_monitor()
                    if monitor is not None:
                        mon.register_callback(self.tool_id, monitor.call_event, self._on_metadata_lookup_call)
                        self._metadata_monitor = monitor
                        if self.repo_tool_id is not None and (self._metadata_root_boot_watch or self.capture_symbols):
                            self._metadata_root_guard = _metadata_root_guard(self)
                mon.set_events(self.tool_id, mon.events.PY_START)
        _install_audit_hook()
        self.backend = self._format_backend()
        _install_environ_read_proxy()

    def pause(self) -> None:
        global _ACTIVE_TRACER
        # Never carry an in-flight observation across units. A later unit can
        # reuse a completed non-root receipt only after rechecking the same
        # FastPath, bound cache, lookup and frozen tables. Invalidation and
        # uninstall still discard all of them.
        self._finish_metadata_root_use()
        self._metadata_root_listing = None
        self._metadata_root_receipt = None
        self._taint_unfinished_module()
        self._taint_unfinished_signature()
        self._taint_unfinished_loaded_module_path()
        self._discard_pending_type_exports()
        self.active = None
        self.collect_cap = None
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None

    def resume(
        self,
        granularity: str,
        capture_symbols: bool,
        reflect_symbol_lines: Any = None,
    ) -> None:
        global _ACTIVE_TRACER
        self.granularity = granularity
        self.capture_symbols = bool(capture_symbols or granularity == "symbol")
        if not self._installed:
            if reflect_symbol_lines is not None:
                (
                    self._reflect_lines, self._getattr_ctx_specs, self._cwd_abspath_specs,
                    self._interpreter_prefix_specs, self._interpreter_prefix_value,
                ) = _expand_reflect_symbol_lines(reflect_symbol_lines)
                self._reexport_specs = _reexport_plans(reflect_symbol_lines)
                self._type_export_specs = _type_export_plans(reflect_symbol_lines)
                self._verified_reexports.clear()
                self._invalid_reexports.clear()
                self._dataclass_field_specs = _dataclass_field_plans(reflect_symbol_lines)
                self._clear_boot_field_observations()
                if self._getattr_ctx_specs is None:
                    self._getattr_ctx_failed = True
            self.install()
        else:
            _ACTIVE_TRACER = self
            self._needs_restart = True
            if reflect_symbol_lines is not None:
                self.update_reflect_symbol_lines(reflect_symbol_lines)
            else:
                self.backend = self._format_backend()

    def begin_collect(self) -> None:
        """Start capturing import/collection-time env vars, file reads, and dir listings."""
        self._finish_metadata_root_use()
        self._metadata_root_listing = None
        self._taint_unfinished_module()
        self.active = None
        self.collect_cap = _CollectionCapture()
        self._unit_collect_cap = self.collect_cap
        self.collection_reflections = 0
        self._needs_restart = True

    def end_collect(self) -> None:
        self._finish_metadata_root_use()
        self._metadata_root_listing = None
        self._taint_unfinished_signature()
        self._taint_unfinished_loaded_module_path()
        self.collect_cap = None

    def uninstall(self) -> None:
        global _ACTIVE_TRACER
        if not self._installed:
            return
        self._reset_metadata_root()
        self._reset_loaded_module_paths()
        self._discard_pending_type_exports()
        self._installed = False
        self.active = None
        self.collect_cap = None
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None
        if hasattr(sys, "monitoring"):
            mon = sys.monitoring
            if self.repo_tool_id is not None:
                with contextlib.suppress(Exception):
                    for code, _, _ in list(self._repo_code_rels.values()):
                        with contextlib.suppress(Exception):
                            mon.set_local_events(self.repo_tool_id, code, 0)
                    if self._signature_trio_guard is not None:
                        self._signature_trio_guard[2]()
                    if self._signature_return_armed and self._signature_return_proof is not None:
                        code, _, watch_return = self._signature_return_proof
                        watch_return(self.repo_tool_id, code, None)
                    mon.set_events(self.repo_tool_id, 0)
                    mon.register_callback(self.repo_tool_id, mon.events.PY_START, None)
                    mon.register_callback(self.repo_tool_id, mon.events.LINE, None)
                    mon.free_tool_id(self.repo_tool_id)
                self.repo_tool_id = None
            if self.tool_id is not None:
                with contextlib.suppress(Exception):
                    mon.set_events(self.tool_id, 0)
                    mon.register_callback(self.tool_id, mon.events.PY_START, None)
                    if self._metadata_monitor is not None:
                        monitor = self._metadata_monitor
                        for code, previous in self._metadata_lookup_codes.values():
                            with contextlib.suppress(Exception):
                                monitor.set_local(self.tool_id, code, previous)
                        for code, previous in self._fork_registration_codes.values():
                            with contextlib.suppress(Exception):
                                monitor.set_local(self.tool_id, code, previous)
                        if self._fork_registration_codes:
                            mon.register_callback(self.tool_id, mon.events.C_RETURN, None)
                            mon.register_callback(self.tool_id, mon.events.C_RAISE, None)
                        mon.register_callback(self.tool_id, monitor.call_event, None)
                    for code, previous in self._metadata_root_codes.values():
                        with contextlib.suppress(Exception):
                            mon.set_local_events(self.tool_id, code, previous)
                    for code, previous, _, _ in self._endpoint_context_codes.values():
                        with contextlib.suppress(Exception):
                            mon.set_local_events(self.tool_id, code, previous)
                    if self._direct_param_guard is not None:
                        with contextlib.suppress(Exception):
                            mon.set_local_events(self.tool_id, self._direct_param_guard[0], 0)
                    mon.register_callback(self.tool_id, mon.events.PY_RETURN, None)
                    mon.free_tool_id(self.tool_id)
                self.tool_id = None
        self._repo_code_rels.clear()
        self._fired_repo_codes.clear()
        self._line_armed_codes.clear()
        self._getattr_ctx_armed_codes.clear()
        self._guarded_signatures.clear()
        self._signature_return_armed = False
        self._pending_signature = None
        self._metadata_monitor = None
        self._stock_directory_monitor = None
        self._metadata_root_guard = None
        self._entrypoint_lookup = None
        self._metadata_root_codes.clear()
        self._metadata_lookup_codes.clear()
        self._fork_registration_codes.clear()
        self._endpoint_context_codes.clear()
        self._verified_reexports.clear()
        self._invalid_reexports.clear()
        self._type_registry_snapshots.clear()
        self._clear_boot_field_observations()
        self._getattr_ctx_failed = False

    def _clear_boot_field_observations(self) -> None:
        self._boot_field_codes.clear()
        self._boot_field_lines.clear()
        self._unverified_boot_fields.clear()

    def on_invalidate(self, changed_paths: list[str]) -> None:
        self._guarded_signatures.clear()
        """Drop stale per-file import captures and reloaded repo code objects on daemon invalidation."""
        self._reset_metadata_root()
        self._filename_cache.clear()
        self._caller_filename_cache.clear()
        changed_rels: set[str] = set()
        for raw_p in changed_paths:
            cand = raw_p if os.path.isabs(raw_p) else str(self.root / raw_p)
            rel, _ = _normalize_trace_repo_rel(
                cand,
                self.root_str,
                self.root_lower,
                self.real_root_str,
                self.real_root_lower,
                self.raw_root_str,
                self.raw_root_lower,
            )
            if rel is not None:
                changed_rels.add(rel)
        if not changed_rels:
            return
        self._taint_unfinished_loaded_module_path()
        self._discard_pending_type_exports()
        self._verified_reexports.clear()
        self._invalid_reexports.clear()
        self._type_registry_snapshots.clear()
        self._clear_boot_field_observations()
        for rel in changed_rels:
            self._fixture_modules.discard(rel)
            self._import_captures.discard(rel)
            if self._reflect_lines is not None:
                prefix = f"{rel}::"
                for k in [k for k in self._reflect_lines if k.startswith(prefix)]:
                    self._reflect_lines.pop(k, None)
                if self._getattr_ctx_specs is not None:
                    for k in [
                        k for k in self._getattr_ctx_specs if k.rsplit("::", 1)[0] == rel
                    ]:
                        self._getattr_ctx_specs.pop(k, None)
                if self._cwd_abspath_specs is not None:
                    self._cwd_abspath_specs.pop(f"{rel}::<module>", None)
                self._stale_reflect_files.add(rel)
        for fk in [
            fk
            for fk, fcap in self._cached_fixture_caps.items()
            if fcap["py"] & changed_rels
        ]:
            self._cached_fixture_caps.pop(fk, None)
        stale_items = [
            (cid, code)
            for cid, (code, rel, _) in list(self._repo_code_rels.items())
            if rel in changed_rels
        ]
        if stale_items:
            repo_tid = self.repo_tool_id
            mon = sys.monitoring if hasattr(sys, "monitoring") else None
            for cid, code in stale_items:
                if self._loaded_module_lines.pop(cid, None) is not None and self.tool_id is not None and mon is not None:
                    with contextlib.suppress(Exception):
                        mon.set_local_events(self.tool_id, code, 0)
                self._repo_code_rels.pop(cid, None)
                self._fired_repo_codes.pop(cid, None)
                self._line_armed_codes.pop(cid, None)
                self._getattr_ctx_armed_codes.pop(cid, None)
                if repo_tid is not None and mon is not None:
                    with contextlib.suppress(Exception):
                        mon.set_local_events(repo_tid, code, 0)

    def _record_import_code_hit(
        self, rel: str, code: Any, is_symlink: bool = False
    ) -> None:
        qn = code.co_qualname
        if rel in self._fixture_sources:
            if qn == "<module>" and not is_symlink:
                self._fixture_modules.add(rel)
            else:
                self._fixture_sources.discard(rel)
        top_sym = _top_sym_from_qualname(qn)
        sym_key = f"{rel}::{top_sym}"
        if self.capture_symbols:
            qualified = f"{rel}::{qn}"
            self._import_captures.record(rel, "executed_symbols", qualified)
            if qualified in self._dataclass_field_specs:
                if self._boot_field_codes.setdefault(qualified, code) is not code:
                    self._unverified_boot_fields.add(qualified)
        if is_symlink:
            self.record_import_taint(rel, "dynamic:symlink_code")
        if self._reflect_lines is None:
            self._boot_unlined_syms.add(sym_key)
        elif rel in self._stale_reflect_files:
            self.record_import_taint(rel, f"dynamic:reflect_line:{sym_key}")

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
        if self._reflect_lines is not None and rel in self._stale_reflect_files:
            sym_key = f"{rel}::{_top_sym_from_qualname(code.co_qualname)}"
            self._emit_reflect_line_taint(rel, sym_key)

    def _rearm_fired_repo_codes(self) -> None:
        if self.tool_id is None or not hasattr(sys, "monitoring"):
            return
        mon = sys.monitoring
        if self.repo_tool_id is not None:
            if self._fired_repo_codes:
                repo_tid = self.repo_tool_id
                for cid, code in list(self._fired_repo_codes.items()):
                    mon.set_local_events(repo_tid, code, self._local_events_for_code(cid, False))
                self._fired_repo_codes.clear()
        else:
            mon.restart_events()

    def begin_fixture_setup(self, fixturedef: Any) -> Any:
        if getattr(fixturedef, "scope", "function") == "function":
            return None
        self._rearm_fired_repo_codes()
        frame: dict[str, Any] = {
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

    def _arm_fork_registration(self, code: CodeType) -> None:
        # Limit CALL instrumentation to the two known registrars. Proof comes
        # from the callable being registered, independent of its import path.
        monitor = self._metadata_monitor
        if (
            _FORK_AUDIT_VERIFIER is None or _UNVERIFIED_AUDIT_CALLBACK or _FORK_AUDIT_GUARD is not None
            or monitor is None or self.tool_id is None or id(code) in self._fork_registration_codes
        ):
            return
        previous = monitor.get_local(self.tool_id, code)
        if not self._fork_registration_codes:
            # A preceding hook can veto registration without raising to the
            # caller. In either case a pending proof ends with the native call.
            mon = sys.monitoring
            mon.register_callback(self.tool_id, mon.events.C_RETURN, _clear_fork_audit_call)
            mon.register_callback(self.tool_id, mon.events.C_RAISE, _clear_fork_audit_call)
        monitor.set_local(self.tool_id, code, previous | monitor.call_event)
        self._fork_registration_codes[id(code)] = (code, previous)

    def _arm_metadata_lookup(self, code: CodeType) -> None:
        monitor = self._metadata_monitor
        if monitor is None or self.tool_id is None or id(code) in self._metadata_lookup_codes:
            return
        # The monitoring callback is one layer above this helper.
        if not monitor.matches(monitor.get_frame(2), code):
            return
        previous = monitor.get_local(self.tool_id, code)
        monitor.set_local(self.tool_id, code, previous | monitor.call_event)
        self._metadata_lookup_codes[id(code)] = (code, previous)

    def _on_metadata_lookup_call(self, code: CodeType, offset: int, callee: Any, path: Any) -> None:
        global _PENDING_FORK_AUDIT_CALL
        scan = self._stock_directory_monitor
        if scan is not None and (code is scan.fill or code is scan.scandir):
            if offset in (40, 104, 260):
                scan.pending = None
                owner = self.collect_cap if self.active is None else (
                    self.active if self._pending_module is not None and code is scan.fill else None
                )
                if _ACTIVE_TRACER is self and owner is not None:
                    with contextlib.suppress(Exception):
                        scan.begin(scan.get_frame(1), offset, callee, path, owner, self._pending_module)
            return
        if code.co_qualname in ("_register_fork_hooks", "_add_audit_hook"):
            _PENDING_FORK_AUDIT_CALL = None
            with contextlib.suppress(Exception):
                register, get_frame, _ = _FORK_AUDIT_VERIFIER
                if id(code) in self._fork_registration_codes and callee is register:
                    _PENDING_FORK_AUDIT_CALL = (get_frame(1), offset, path)
            return
        monitor = self._metadata_monitor
        if code.co_qualname in ("FastPath.children", "FastPath.search"):
            with contextlib.suppress(Exception):
                self._on_metadata_root_call(offset, callee, path)
            return
        if monitor is None or offset != monitor.stat_offset or id(code) not in self._metadata_lookup_codes:
            return
        if _ACTIVE_TRACER is self:
            cap = self.active
            col_cap = self.collect_cap if cap is None else None
        elif _COLLECTION_ASSET_OBSERVER is self:
            cap = None
            col_cap = self._retained_collection_cap
        else:
            return
        if cap is None and col_cap is None:
            return
        # A memo hit bypasses listdir, but the stock lookup still stats its
        # directory first. Keep that directory dependent even if it is absent.
        if callee is monitor.stat and type(path) is str:
            if self._metadata_root_guard is not None and (
                (self._metadata_root_boot_watch and path == str(self.root)) or path.startswith(self.root_str)
            ):
                self._finish_metadata_root_use()
                with contextlib.suppress(Exception):
                    if self._defer_metadata_stat(monitor.get_frame(1), cap, col_cap, path):
                        return
            _record_audit_dir_path(self, cap, col_cap, path or ".")
        else:
            _record_audit_taint(self, cap, col_cap, "dynamic:unverified_metadata_lookup")

    def _finish_metadata_root_use(self, absent: bool = False) -> None:
        if self._stock_directory_monitor is not None:
            self._stock_directory_monitor.pending = None
        use = self._metadata_root_use
        self._metadata_root_use = None
        if use is not None:
            if use.caller is None and isinstance(use.cap, _CollectionCapture):
                # A registered hook can consult a memoized root lookup. Its
                # result survives the unit just like an ordinary plugin scan.
                if absent:
                    self._retained_collection_cap.metadata_root_absent = True
                else:
                    self._retained_collection_cap.listed_dirs.add(use.rel)
            elif absent and use.rel != ".":
                use.cap.metadata_inventory_dirs.add(use.rel)
                if use.caller is not None:
                    self._import_captures.record(use.caller, "metadata_inventory_dirs", use.rel)
                if use.receipt is not None and len(self._metadata_inventory_receipts) < 64:
                    self._metadata_inventory_receipts[use.path] = use.receipt
            elif absent:
                use.cap.metadata_root_absent = True
                if use.caller is not None:
                    self._import_captures.record(use.caller, "metadata_root_absent", ".")
            elif use.caller is not None:
                use.cap.listed_dirs.add(use.rel)
                self.record_import_dir(use.caller, use.rel)
            else:
                self._add_cap_dir(use.cap, use.rel)

    def _reset_metadata_root(self) -> None:
        self._taint_unfinished_module()
        self._finish_metadata_root_use()
        self._metadata_root_listing = None
        self._metadata_root_receipt = None
        self._metadata_inventory_receipts.clear()

    def _defer_metadata_stat(
        self, frame: Any, cap: _ActiveTestCapture | None, col_cap: _CollectionCapture | None, path: str
    ) -> bool:
        guard = self._metadata_root_guard
        target = cap if cap is not None else col_cap
        if guard is None or self._fixture_capture_stack or target is None:
            return False
        if path == str(self.root):
            rel = "."
            receipt = self._metadata_root_receipt
            if not self._metadata_root_boot_watch or receipt is None:
                return False
        else:
            if not self.capture_symbols or _ACTIVE_TRACER is not self:
                return False
            rel, symlink = _normalize_trace_repo_rel(
                path, self.root_str, self.root_lower, self.real_root_str, self.real_root_lower
            )
            if (
                not rel or symlink or path != self.root_str + rel.replace("/", os.sep)
                or (not path.isascii() and any(0xD800 <= ord(ch) <= 0xDFFF for ch in path))
            ):
                return False
            receipt = self._metadata_inventory_receipts.get(path)
        caller = None
        if cap is None:
            # Save import ownership now. The caller can be gone when a failed
            # or interrupted lookup is flushed at a collection boundary.
            caller = _repo_caller_rel(
                self.root_str, self.root_lower, self.real_root_str, self.real_root_lower,
                self.raw_root_str, self.raw_root_lower, self._caller_filename_cache,
            )
            if caller is None and (rel != "." or not _custom_collection_hook_active(self)):
                return False
        elif rel in cap.listed_dirs:
            return False
        parent = frame.f_back
        _, _, _, _, memo_parent, _, checkpoint, _ = guard
        if (
            not memo_parent(parent, receipt, self.tool_id, self.repo_tool_id, path)
            or frame.f_globals is not parent.f_globals or parent.f_lasti not in _METADATA_FASTPATH_MTIME_CALLERS
        ):
            return False
        unchanged = checkpoint()
        if unchanged is None:
            return False
        self._arm_metadata_root_code(parent.f_code, sys.monitoring.events.CALL)
        self._metadata_root_use = _MetadataRootUse(parent, target, caller, receipt, unchanged, path, rel)
        return True

    def _arm_metadata_root_code(self, code: CodeType, events: int) -> None:
        mon = sys.monitoring
        previous = mon.get_local_events(self.tool_id, code)
        mon.set_local_events(self.tool_id, code, previous | events)
        self._metadata_root_codes.setdefault(id(code), (code, previous))

    def _watch_metadata_root(self, code: CodeType) -> None:
        guard = self._metadata_root_guard
        if guard is None or (_ACTIVE_TRACER is not self and _COLLECTION_ASSET_OBSERVER is not self):
            return
        get_frame, _, reviewed_child, start, _, memo_search, _, _ = guard
        if code.co_qualname == "FastPath.children":
            # An overlapping or failed constructor cannot certify another object.
            self._metadata_root_listing = None
            use = self._metadata_root_use
            fresh = use if use is not None and use.receipt is None else None
            if (fresh is None and not self._metadata_root_boot_watch) or not reviewed_child(code):
                return
            path = fresh.path if fresh is not None else str(self.root)
            listing = start(get_frame(2), path, self.tool_id, self.repo_tool_id, fresh)
            if listing is not None:
                listing.inventory_use = fresh
                self._metadata_root_listing = listing
                for frame, previous in ((listing.child, listing.child_events), (listing.parent, listing.parent_events)):
                    self._metadata_root_codes.setdefault(id(frame.f_code), (frame.f_code, previous))
        elif code.co_qualname == "Lookup.search":
            use = self._metadata_root_use
            if use is None:
                return
            frame = get_frame(2)
            if frame.f_back is use.parent:
                if (
                    use.called_cache and use.unchanged()
                    and memo_search(frame, use, self.tool_id, self.repo_tool_id)
                ):
                    use.search = frame
                    self._arm_metadata_root_code(code, sys.monitoring.events.PY_RETURN)
                else:
                    self._finish_metadata_root_use()

    def _on_metadata_root_call(self, offset: int, callee: Any, argument: Any) -> None:
        guard = self._metadata_root_guard
        listing = self._metadata_root_listing
        use = self._metadata_root_use
        if guard is None or (listing is None and use is None):
            return
        get_frame, listdir, _, _, _, _, _, _ = guard
        frame = get_frame(2)
        if listing is not None and frame is listing.child and offset == _METADATA_LISTDIR:
            expected = listing.inventory_use.path if listing.inventory_use is not None else str(self.root)
            listing.saw_listdir = callee is listdir and type(argument) is str and argument == expected
        if use is not None and use.receipt is not None and frame is use.parent and offset == _METADATA_FASTPATH_MEMO_CALL:
            use.called_cache = callee is use.receipt[2] and type(argument) is float

    def _on_metadata_root_return(self, frame: Any, offset: int, value: Any) -> None:
        listing = self._metadata_root_listing
        if listing is not None and frame is listing.child:
            if not (
                listing.saw_listdir and offset == _METADATA_CHILDREN_RETURN
                and type(value) is list and len(value) <= _MAX_VERIFIED_DIRECTORY_NAMES and listing.confirmed()
            ):
                self._metadata_root_listing = None
                return
            for name in value:
                if (
                    type(name) is not str or not name or name in (".", "..")
                    or "/" in name or "\\" in name or "\0" in name
                ):
                    return
                lower = name.lower()
                if lower == "egg-info" or lower.endswith((".dist-info", ".egg-info")):
                    return
                if not name.isascii() and any(0xD800 <= ord(ch) <= 0xDFFF for ch in name):
                    return
            listing.candidate_free = True
        elif listing is not None and frame is listing.parent:
            self._metadata_root_listing = None
            if offset == _METADATA_LOOKUP_RETURN and value is None and listing.candidate_free:
                fresh = listing.inventory_use
                if fresh is None:
                    self._metadata_root_receipt = listing.finish()
                elif fresh is self._metadata_root_use and listing.audited:
                    fresh.receipt = listing.finish()
                    fresh.called_cache = fresh.receipt is not None

        use = self._metadata_root_use
        if use is not None and frame is use.search:
            _, _, _, _, _, memo_search, _, chain = self._metadata_root_guard
            self._finish_metadata_root_use(
                offset == _METADATA_SEARCH_RETURN and type(value) is chain
                and (self.active is use.cap or self.collect_cap is use.cap
                     or (_COLLECTION_ASSET_OBSERVER is self and self._retained_collection_cap is use.cap))
                and not self._fixture_capture_stack and use.unchanged()
                and memo_search(frame, use, self.tool_id, self.repo_tool_id)
                and use.unchanged()
            )

    def _arm_endpoint_context_return(self, code: CodeType) -> None:
        if self.tool_id is None or id(code) in self._endpoint_context_codes:
            return
        get_frame = self._endpoint_context_get_frame
        if type(get_frame) is not BuiltinFunctionType or get_frame.__self__ is not sys or get_frame.__name__ != "_getframe":
            return
        frame = get_frame(2)
        modules = sys.modules
        if type(modules) is not dict or any(type(key) is not str for key in modules):
            return
        routing = modules.get("fastapi.routing")
        if frame.f_code is not code or type(routing) is not ModuleType or frame.f_globals is not vars(routing):
            return
        mon = sys.monitoring
        previous = mon.get_local_events(self.tool_id, code)
        memo_return = _endpoint_context_memo_return(code)
        mon.set_local_events(self.tool_id, code, previous | mon.events.PY_RETURN)
        self._endpoint_context_codes[id(code)] = (code, previous, memo_return, id(frame.f_globals))

    def _taint_unfinished_module(self) -> None:
        call, self._pending_module = self._pending_module, None
        if call is not None:
            call.cap.listed_dirs.update(call.finder_dirs)
            self._add_cap_taint(call.cap, f"dynamic:reflect_line:{call.sym_key}")

    def _on_py_return(self, code: CodeType, offset: int, value: Any) -> None:
        if _FOLLOW_PYTHON_CHILDREN and code is _CHILD_RUN:
            cap = self.active
            if cap is not None and cap.child_launch is not None and _ACTIVE_TRACER is self:
                with contextlib.suppress(Exception):
                    cap.child_launch.finish(cap, _CHILD_FRAME(1), value)
            return
        call = self._pending_module
        if call is not None and code is call.code:
            if _ACTIVE_TRACER is self and offset == 100:
                with contextlib.suppress(Exception):
                    if call.finish(self, call.scan.get_frame(1), value):
                        self._pending_module = None
            self._taint_unfinished_module()
            return
        if self._direct_param_guard is not None and code is self._direct_param_guard[0]:
            if self._direct_param_trace is not None and _ACTIVE_TRACER is self:
                try:
                    self._direct_param_trace[0](value)
                except Exception:
                    self._direct_param_trace = None
            return
        if self._pending_type_exports and (pending := self._pending_type_exports.pop(id(code), None)):
            export, finish = pending
            returned = (
                value is None and _ACTIVE_TRACER is self and not _UNVERIFIED_AUDIT_CALLBACK
                and export.witness not in self._invalid_reexports
                and self._type_export_seen.get(export.rel) is code
            )
            with contextlib.suppress(Exception):
                observed = finish(returned)
                if observed is not None:
                    self._verified_reexports[export.witness] = observed
            return
        scan = self._stock_directory_monitor
        if scan is not None and (code is scan.fill or code is scan.scandir):
            pending, scan.pending = scan.pending, None
            if pending is not None and _ACTIVE_TRACER is self:
                with contextlib.suppress(Exception):
                    owner = self.collect_cap if self.active is None else self.active
                    scan.finish(pending, scan.get_frame(1), offset, value, owner)
            return
        if (
            (self._metadata_root_listing is not None or self._metadata_root_use is not None)
            and id(code) in self._metadata_root_codes
        ):
            with contextlib.suppress(Exception):
                frame = self._metadata_root_guard[0](1)
                self._on_metadata_root_return(frame, offset, value)
        watched = self._endpoint_context_codes.get(id(code))
        if watched is None:
            self._on_loaded_module_path_return(code, offset, value)
            return
        if _ACTIVE_TRACER is self:
            cap = self.active
            col_cap = self.collect_cap if cap is None else None
        elif _COLLECTION_ASSET_OBSERVER is self:
            cap = None
            col_cap = self._retained_collection_cap
        else:
            return
        if cap is None and col_cap is None:
            return

        memo_return, namespace_id = watched[2:]
        reasons = ("dynamic:unverified_endpoint_context",)
        try:
            frame = self._endpoint_context_get_frame(1)
            func = None
            if frame.f_code is code and id(frame.f_globals) == namespace_id and memo_return is not None:
                for name, argument in frame.f_locals.items():
                    if type(name) is str and name == "func":
                        func = argument
                        break
            if (
                type(func) is FunctionType
                and type(func.__dict__) is dict
                and all(type(key) is str for key in func.__dict__)
                and "__wrapped__" not in func.__dict__
                and type(value) is dict and all(type(key) is str for key in value)
            ):
                source, line, name = value.get("file"), value.get("line"), value.get("function")
                endpoint = func.__code__
                endpoint_name = func.__name__
                if (
                    type(source) is str and type(endpoint.co_filename) is str
                    and type(line) is int and line > 0
                    and type(name) is str and type(endpoint_name) is str
                    and os.path.isabs(source) and not source.endswith((".pyc", ".pyo"))
                ):
                    if source == endpoint.co_filename and line == endpoint.co_firstlineno and name == endpoint_name:
                        # The returned filename is still a dependency on a memo hit,
                        # but it cannot prove what the earlier source read observed.
                        recorded = _record_audit_asset_path(self, cap, col_cap, source)
                        if offset == memo_return:
                            reasons = ("dynamic:unverified_endpoint_context_memo",)
                        elif cap is not None or recorded:
                            return
                    elif (
                        offset == memo_return and name and endpoint_name
                        and endpoint.co_firstlineno > 0 and os.path.isabs(endpoint.co_filename)
                        and not endpoint.co_filename.endswith((".pyc", ".pyo"))
                    ):
                        # A reused id or a mutated memo can both cause this discrepancy.
                        # Report only the mismatch, without exposing either context.
                        reasons += ("dynamic:endpoint_context_memo_mismatch",)
        except Exception:
            pass
        for reason in reasons:
            if col_cap is not None:
                col_cap.taint_reasons.add(reason)
            _record_audit_taint(self, cap, col_cap, reason)

    def _on_discover_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        call = self._pending_module
        if call is not None and call.alarm is not None and code is call.alarm[1]:
            self._taint_unfinished_module()
            return None
        if self._pending_module is not None and code.co_name == "<module>":
            with contextlib.suppress(Exception):
                self._pending_module.enter(self._pending_module.scan.get_frame(1))
        watch_root = self._metadata_root_guard is not None and code.co_qualname in ("FastPath.children", "Lookup.search")
        if watch_root:
            with contextlib.suppress(Exception):
                self._watch_metadata_root(code)
        if code.co_qualname == "FastPath.mtime":
            with contextlib.suppress(Exception):
                self._arm_metadata_lookup(code)
        elif code.co_qualname == "_extract_endpoint_context":
            with contextlib.suppress(Exception):
                self._arm_endpoint_context_return(code)
        elif code.co_qualname in ("_register_fork_hooks", "_add_audit_hook"):
            with contextlib.suppress(Exception):
                self._arm_fork_registration(code)
        if (
            code.co_qualname == "WorkerThread._work"
            and self._signature_trio_guard is not None and self.repo_tool_id is not None
        ):
            with contextlib.suppress(Exception):
                self._signature_trio_guard[0](code, self.repo_tool_id, self._arm_signature_return)
        rel, is_symlink = self._repo_code_path(code)
        watch_export = False
        if rel is not None:
            cid = id(code)
            self._repo_code_rels[cid] = (code, rel, is_symlink)
            if code.co_name == "<module>" and (export := self._type_export_specs.get(rel)):
                watch_export = True
                if (
                    rel in self._type_export_seen or is_symlink or rel in self._stale_reflect_files
                    or _ACTIVE_TRACER is not self or not self.capture_symbols or self.untraced_imports_occurred
                ):
                    self._type_export_seen[rel] = None
                    self._verified_reexports.pop(export.witness, None)
                    self._invalid_reexports.add(export.witness)
                else:
                    self._type_export_seen[rel] = code
            cap = self.active
            if cap is not None:
                self._fired_repo_codes[cid] = code
                self._record_repo_hit(cap, rel, code, is_symlink)
                self._arm_reflect_line_if_needed(code, rel, is_active=True, entered=True)
            else:
                self._record_import_code_hit(rel, code, is_symlink)
                if not self._arm_reflect_line_if_needed(
                    code, rel, is_active=False, entered=True
                ):
                    repo_tid = self.repo_tool_id
                    if repo_tid is not None:
                        sys.monitoring.set_local_events(
                            repo_tid, code, sys.monitoring.events.PY_START
                        )
        return None if watch_root or watch_export else sys.monitoring.DISABLE

    def _on_repo_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        if self._pending_module is not None and code.co_name == "<module>":
            with contextlib.suppress(Exception):
                self._pending_module.enter(self._pending_module.scan.get_frame(1))
        cid = id(code)
        entry = self._repo_code_rels.get(cid)
        if entry is not None:
            rel, is_symlink = entry[1], entry[2]
        else:
            rel, is_symlink = self._repo_code_path(code)
            if rel is not None:
                self._repo_code_rels[cid] = (code, rel, is_symlink)
        gctx_entry = self._getattr_ctx_armed_codes.get(cid)
        cap = self.active
        if cap is None:
            if rel is not None:
                self._record_import_code_hit(rel, code, is_symlink)
            if gctx_entry is not None:
                self._emit_getattr_ctx_taint(gctx_entry[1], gctx_entry[2])
            return None
        repo_tid = self.repo_tool_id
        if repo_tid is not None:
            sys.monitoring.set_local_events(repo_tid, code, self._local_events_for_code(cid, True))
        self._fired_repo_codes[cid] = code
        if rel is not None:
            self._record_repo_hit(cap, rel, code, is_symlink)
        if gctx_entry is not None:
            self._emit_getattr_ctx_taint(gctx_entry[1], gctx_entry[2])
        return None

    def _on_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        if code.co_qualname == "FastPath.mtime":
            with contextlib.suppress(Exception):
                self._arm_metadata_lookup(code)
        elif code.co_qualname == "_extract_endpoint_context":
            with contextlib.suppress(Exception):
                self._arm_endpoint_context_return(code)
        elif code.co_qualname in ("_register_fork_hooks", "_add_audit_hook"):
            with contextlib.suppress(Exception):
                self._arm_fork_registration(code)
        rel, is_symlink = self._repo_code_path(code)
        if rel is not None:
            cap = self.active
            if cap is not None:
                self._record_repo_hit(cap, rel, code, is_symlink)
                self._arm_reflect_line_if_needed(code, rel, is_active=True)
            else:
                self._record_import_code_hit(rel, code, is_symlink)
                self._arm_reflect_line_if_needed(code, rel, is_active=False)
        return sys.monitoring.DISABLE

    def _merge_collection_capture(self, cap: _ActiveTestCapture) -> None:
        """Merge boot, per-unit collection, and prior non-test import captures into `cap`."""
        if self.tool_id is None:
            cap.taint_reasons.add("dynamic:sys_monitoring_unavailable")
        if not _AUDIT_HOOK_INSTALLED:
            cap.taint_reasons.add("dynamic:audit_hook_unavailable")
        if _UNVERIFIED_AUDIT_CALLBACK:
            cap.taint_reasons.add("dynamic:unverified_audit_callback")
        if self.untraced_imports_occurred:
            cap.taint_reasons.add("dynamic:daemon_untraced_imports")
        cap.boot_absent_assets.update(self._boot_absent_assets)
        collections = (self._boot_collect_cap, self._retained_collection_cap, self._unit_collect_cap)
        for col in collections:
            if col is None:
                continue
            cap.read_assets.update(col.read_assets)
            cap.listed_dirs.update(col.listed_dirs)
            cap.metadata_inventory_dirs.update(col.metadata_inventory_dirs)
            cap.metadata_root_absent |= col.metadata_root_absent
            cap.taint_reasons.update(col.taint_reasons)
            cap.env_vars_read.update(col.env_vars_read)

        self._import_captures.merge_into(cap, self.capture_symbols)
        if cap.metadata_inventory_dirs:
            for col in collections:
                if col is not None:
                    cap.listed_dirs.update(cap.metadata_inventory_dirs & col.unowned_dirs.keys())

    def can_reuse_assertion(self, item: Any) -> bool:
        """Decline a skip if the partial trace would already force a full rerun."""
        cap = self.active
        if (
            cap is None or self._active_item is not item or self.granularity != "test"
            or not self.capture_symbols or cap.taint_reasons or cap.nodeid in cap.executed_symbols
        ):
            return False
        # Preview end_test without folding inherited evidence into the live capture.
        # Fixture code can add test modules whose import evidence also applies.
        probe = _ActiveTestCapture(cap.nodeid, cap.file_path, cap.fixtures, cap.markers, set(), cap.start_ns)
        probe.executed_py_files.update(cap.executed_py_files)
        self._merge_cached_fixtures(probe)
        self._merge_collection_capture(probe)
        return not probe.taint_reasons and cap.nodeid not in probe.executed_symbols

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

    def begin_test(self, item: Any, *, fast_path: bool = False) -> None:
        if self._pending_module is not None:
            self._taint_unfinished_module()
        rel_file = _normalize_repo_rel(getattr(item, "path", ""), self.root_str, self.root_lower)
        if rel_file is None:
            rel_file = str(getattr(item, "path", "")).replace("\\", "/")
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

        # A file trace normally carries earlier items' executions forward.
        # Rearm these files so an actual second call is distinguishable from
        # inherited evidence. Keep every taint for the duration of the file.
        fixture_file = rel_file in self._fixture_files
        should_restart = (
            self._needs_restart
            or fixture_file
            or self.granularity in ("test", "symbol")
            or rel_file != self.last_file_path
        )
        self._needs_restart = False
        if fixture_file or rel_file != self.last_file_path:
            self.file_py_accum.clear()
            self.file_sym_accum.clear()
        if rel_file != self.last_file_path:
            self.last_file_path = rel_file
            self.file_taint_accum.clear()

        self._active_item = item
        self._direct_param_trace = None
        if (
            not fast_path and self._direct_param_guard is not None and self.tool_id is not None
            and self.capture_symbols and self.granularity in ("test", "symbol")
            and _AUDIT_HOOK_INSTALLED and not _UNVERIFIED_AUDIT_CALLBACK
            and not self.untraced_imports_occurred
        ):
            with contextlib.suppress(Exception):
                self._direct_param_trace = self._direct_param_guard[1](item)
        self.active = _ActiveTestCapture(
            nodeid=item.nodeid,
            file_path=rel_file,
            fixtures=fixtures,
            markers=markers,
            taint_reasons=taints,
            start_ns=time.perf_counter_ns(),
        )

        if should_restart:
            self._rearm_fired_repo_codes()

    def invalidate_reexport_code(self, fn: Any) -> None:
        for witness, (_, _, bound, _) in list(self._verified_reexports.items()):
            if fn is bound:
                self._verified_reexports.pop(witness)
                self._invalid_reexports.add(witness)

    def end_test(self, outcome: str) -> dict[str, Any] | None:
        self._taint_unfinished_module()
        direct, self._direct_param_trace = self._direct_param_trace, None
        self._finish_metadata_root_use()
        self._metadata_root_listing = None
        self._taint_unfinished_signature()
        self._taint_unfinished_loaded_module_path()
        cap = self.active
        self.active = None
        if cap is None:
            self._active_item = None
            return None
        # An inherited launch and this one may have the same set-valued
        # process taint. Check inherited observations separately before union.
        own_taints = None
        if cap.child_launch is not None:
            own_taints, cap.taint_reasons = cap.taint_reasons, set()
        self._merge_cached_fixtures(cap)
        self._active_item = None
        verified_fields = [
            witness
            for scope, (witness, lines) in self._dataclass_field_specs.items()
            if scope not in self._unverified_boot_fields
            and scope not in cap.executed_symbols
            and (self.granularity != "file" or scope not in self.file_sym_accum)
            and lines.issubset(self._boot_field_lines.get(scope, ()))
        ]
        fixture_imports = set()
        if cap.file_path in self._fixture_files and self.tool_id is not None:
            fixture_imports = (
                (self._fixture_sources & self._fixture_modules)
                - cap.executed_py_files - cap.read_assets
            )
        self._merge_collection_capture(cap)
        if own_taints is not None:
            if cap.taint_reasons:
                cap.child_launch = None
            cap.taint_reasons.update(own_taints)
        duration_ms = (time.perf_counter_ns() - cap.start_ns) / 1_000_000.0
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
            "outcome": outcome,
            "duration_ms": round(duration_ms, 3),
        }
        if exec_py:
            rec["executed_py_files"] = exec_py
        if exec_sym:
            rec["executed_symbols"] = exec_sym
        if direct is not None and outcome == "passed" and not _UNVERIFIED_AUDIT_CALLBACK:
            with contextlib.suppress(Exception):
                if names := direct[1]():
                    rec["verified_direct_params"] = names
        verified_reexports = []
        if self._verified_reexports:
            try:
                verified_reexports = [
                    witness for witness, (scope, name, fn, code) in self._verified_reexports.items()
                    if (
                        not witness.startswith(_TYPE_EXPORT_PREFIX)
                        or (
                            not self.untraced_imports_occurred and not _UNVERIFIED_AUDIT_CALLBACK
                            and witness[len(_TYPE_EXPORT_PREFIX):].partition("\x00")[0] + "::<module>" in exec_sym
                            and _type_export_owner(scope)
                        )
                    )
                    and all(type(key) is str for key in scope)
                    and scope.get(name) is fn
                    and fn.__code__ is code
                ]
            except Exception:
                # A failed lookup or audit hook must not stop test reporting.
                self._verified_reexports.clear()
        if verified_reexports:
            rec["verified_reexport_bindings"] = sorted(verified_reexports)
        if self._type_registry_snapshots and self._check_type_registry is not None:
            _, matches, _ = self._check_type_registry
            registries = []
            for witness, snapshot in self._type_registry_snapshots.items():
                if snapshot.plan.rel not in self._stale_reflect_files:
                    with contextlib.suppress(Exception):
                        if matches(snapshot):
                            registries.append(witness)
            if registries:
                rec["verified_type_registries"] = sorted(registries)
        if verified_fields:
            rec["verified_dataclass_field_reads"] = sorted(verified_fields)
        if fixture_imports and not taint_reasons and outcome == "passed":
            rec["verified_fixture_imports"] = sorted(fixture_imports)
        if cap.read_assets:
            rec["read_assets"] = sorted(cap.read_assets)
        if cap.boot_absent_assets:
            rec["boot_absent_assets"] = sorted(cap.boot_absent_assets)
        # Ordinary observations always dominate, including those inherited from
        # collection, shared imports and cached fixtures. Never serialize entry names.
        retained = self._retained_collection_cap
        finders = retained.finder_dirs | cap.module_finders if cap.module_finders else retained.finder_dirs
        if cap.run_module_source is not None and not taint_reasons:
            rec["verified_run_module"] = cap.run_module_source
        if (cap.child_launch is not None and cap.child_launch.proof is not None and outcome == "passed"
                and not _UNVERIFIED_AUDIT_CALLBACK):
            rec["verified_python_child"] = cap.child_launch.proof
        if cap.listed_dirs or cap.metadata_inventory_dirs or finders:
            rec["listed_dirs"] = sorted(cap.listed_dirs | cap.metadata_inventory_dirs | finders)
            if finders:
                verified_imports = finders - cap.listed_dirs - cap.metadata_inventory_dirs
                for collection in (self._boot_collect_cap, retained, self._unit_collect_cap):
                    if collection is not None:
                        verified_imports.difference_update(collection.unowned_dirs)
                if verified_imports:
                    rec["finder_dirs"] = sorted(verified_imports)
            # A reflection warning still forces this case to execute. Keep its
            # independent directory evidence for clean siblings, but only for
            # observed reflection sites. Any ordinary listing still wins.
            if (verified := cap.metadata_inventory_dirs - cap.listed_dirs - finders) and all(
                reason.startswith("dynamic:reflect_line:")
                and reason.removeprefix("dynamic:reflect_line:") in cap.executed_symbols
                for reason in taint_reasons
            ):
                rec["metadata_inventory_dirs"] = sorted(verified)
        if cap.metadata_root_absent and "." not in cap.listed_dirs:
            rec["metadata_root_absent"] = True
        if cap.env_vars_read:
            rec["env_vars_read"] = sorted(cap.env_vars_read)
        if cap.fixtures:
            rec["fixtures"] = cap.fixtures
        if cap.markers:
            rec["markers"] = cap.markers
        if taint_reasons:
            rec["taint_reasons"] = taint_reasons
        return rec


def _looks_like_test_rel(rel_path: str) -> bool:
    base = rel_path.rsplit("/", 1)[-1]
    return base.startswith("test_") or base.endswith("_test.py")


# ---------------------------------------------------------------------------
# SQLite template cloning (both `:memory:` AND file-backed fresh SQLite DBs)
# ---------------------------------------------------------------------------

_MAX_SQLITE_TEMPLATES = 8
_SQLITE_LOCK_STALE_NS = 60 * 1_000_000_000
_SQLITE_TEMPLATE_IGNORED_ENV_KEYS = _IGNORED_TRACE_ENV_KEYS | frozenset(
    {
        "PYTEST_XDIST_WORKER",
        "PYTEST_XDIST_WORKER_COUNT",
        "PYTEST_XDIST_TESTRUNUID",
        "PYTHONDONTWRITEBYTECODE",
        "FORCE_COLOR",
        "CLICOLOR_FORCE",
    }
)
_EXTERNAL_APP_SCHEMA_DIGEST_CACHE: dict[str, str] = {}


@contextlib.contextmanager
def _without_active_tracer() -> Any:
    """Temporarily suspend `_ACTIVE_TRACER` so internal template inspection leaves traces clean."""
    global _ACTIVE_TRACER
    saved = _ACTIVE_TRACER
    _ACTIVE_TRACER = None
    try:
        yield
    finally:
        _ACTIVE_TRACER = saved


def _untraced_env_get(key: str) -> str | None:
    env_getitem = _ORIG_ENVIRON_GETITEM or type(os.environ).__getitem__
    try:
        return env_getitem(os.environ, key)
    except KeyError:
        return None


def _normalize_sqlite_worker_str(raw: str, worker_tmp_prefixes: tuple[str, ...]) -> str:
    """Normalize per-worker sandbox directory segments while preserving non-worker path differences."""
    import re

    out = raw
    is_win = sys.platform == "win32"
    out_cmp = out.lower() if is_win else out
    for pref in worker_tmp_prefixes:
        pref_cmp = pref.lower() if is_win else pref
        if out_cmp == pref_cmp:
            out = "<pyrn-worker-tmp>"
            break
        sep_slash = pref_cmp + "/"
        sep_back = pref_cmp + "\\"
        if out_cmp.startswith(sep_slash):
            out = "<pyrn-worker-tmp>/" + out[len(sep_slash) :].replace("\\", "/")
            break
        if out_cmp.startswith(sep_back):
            out = "<pyrn-worker-tmp>/" + out[len(sep_back) :].replace("\\", "/")
            break
    if "w" in out and "-" in out:
        replaced = re.sub(
            r"(^|[/\\])w\d+-[0-9a-fA-F]{4,32}(?=[/\\]|$)",
            r"\1<pyrn-worker-sandbox>",
            out,
        )
        if replaced != out:
            out = replaced.replace("\\", "/")
    return out


def _collect_worker_tmp_prefixes() -> tuple[str, ...]:
    """Return active per-worker sandbox temp roots when running inside a `pyrn` worker."""
    worker_id = _untraced_env_get("PYRN_WORKER_ID") or _untraced_env_get("RUNNER_PROTO_WORKER_ID")
    if not worker_id:
        return ()
    prefixes: list[str] = []
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        raw = _untraced_env_get(env_key)
        if not raw:
            continue
        for cand in (raw, os.path.abspath(raw), os.path.realpath(raw)):
            trimmed = cand.rstrip("\\/")
            if trimmed and trimmed not in prefixes:
                prefixes.append(trimmed)
    # Match longest prefix first so nested paths never partially match a shorter alias.
    prefixes.sort(key=len, reverse=True)
    return tuple(prefixes)


def _replace_worker_id_in_leaf(path_str: str, worker_id: str) -> str:
    if not worker_id or worker_id not in path_str:
        return path_str
    import re

    norm_sep = path_str.replace("\\", "/")
    parent_part, sep, leaf = norm_sep.rpartition("/")
    new_leaf = re.sub(
        rf"(?<![0-9A-Za-z]){re.escape(worker_id)}(?![0-9A-Za-z])",
        "<pyrn-worker-id>",
        leaf,
    )
    if new_leaf == leaf:
        return path_str
    return f"{parent_part}{sep}{new_leaf}" if sep else new_leaf


def _normalize_db_target_name(
    raw_name: Any,
    worker_tmp_prefixes: tuple[str, ...],
    worker_id: str,
    *,
    is_migrate_hook: bool,
) -> Any:
    if is_migrate_hook:
        return "<sqlite-migrate-file>"
    if isinstance(raw_name, os.PathLike):
        raw_str = os.fsdecode(raw_name)
        norm = _replace_worker_id_in_leaf(
            _normalize_sqlite_worker_str(raw_str, worker_tmp_prefixes), worker_id
        )
        return Path(norm) if norm != raw_str else raw_name
    if isinstance(raw_name, str):
        norm = _replace_worker_id_in_leaf(
            _normalize_sqlite_worker_str(raw_name, worker_tmp_prefixes), worker_id
        )
        return norm
    return raw_name


def _sqlite_effective_db_identity(
    conn: Any,
    worker_tmp_prefixes: tuple[str, ...],
    *,
    test_database_name: Any = None,
    migrate_options: Any = None,
) -> dict[str, Any]:
    """Build normalized `DATABASES['default']` identity preserving non-worker DB differences."""
    is_migrate_hook = migrate_options is not None
    worker_id = (
        _untraced_env_get("PYRN_WORKER_ID") or _untraced_env_get("RUNNER_PROTO_WORKER_ID") or ""
    )
    raw_conn_name = conn.settings_dict.get("NAME")
    db_settings = dict(conn.settings_dict)
    effective_name = test_database_name if test_database_name is not None else raw_conn_name
    db_settings["NAME"] = _normalize_db_target_name(
        effective_name,
        worker_tmp_prefixes,
        worker_id,
        is_migrate_hook=is_migrate_hook,
    )
    raw_test_cfg = db_settings.get("TEST")
    if isinstance(raw_test_cfg, dict):
        test_cfg = dict(raw_test_cfg)
        if "NAME" in test_cfg and test_cfg["NAME"] is not None:
            same_as_migrate_target = is_migrate_hook and str(test_cfg["NAME"]) == str(raw_conn_name)
            test_cfg["NAME"] = _normalize_db_target_name(
                test_cfg["NAME"],
                worker_tmp_prefixes,
                worker_id,
                is_migrate_hook=same_as_migrate_target,
            )
        db_settings["TEST"] = test_cfg
    return db_settings


def _hash_schema_tree_files(
    base_dir: Path,
    *,
    allowed_suffixes: tuple[str, ...] | None = None,
) -> list[tuple[str, str]]:
    """Deterministically hash schema-relevant files under `base_dir` as `(rel_posix, blake2b_hex)`."""
    import hashlib

    if not base_dir.is_dir():
        return []
    collected: list[tuple[str, Path]] = []
    _SKIP_SCHEMA_DIRS = frozenset(
        {"__pycache__", "venv", "env", "node_modules", "site-packages", "build", "dist", "target"}
    )
    for root_dir, dirnames, filenames in os.walk(base_dir):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_SCHEMA_DIRS and not d.startswith(".")
        )
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            if allowed_suffixes is not None and not fname.lower().endswith(allowed_suffixes):
                continue
            fpath = Path(root_dir) / fname
            try:
                rel = fpath.relative_to(base_dir).as_posix()
            except ValueError:
                rel = fname
            collected.append((rel, fpath))
    collected.sort(key=lambda item: item[0])
    digests: list[tuple[str, str]] = []
    for rel, fpath in collected:
        try:
            data = fpath.read_bytes()
        except OSError:
            continue
        digests.append((rel, hashlib.blake2b(data, digest_size=20).hexdigest()))
    return digests


def _hash_single_app_schema(app_dir: Path) -> str:
    import hashlib

    h = hashlib.blake2b(digest_size=24)
    for top_py in ("apps.py", "models.py"):
        candidate = app_dir / top_py
        if candidate.is_file():
            with contextlib.suppress(OSError):
                h.update(top_py.encode("utf-8") + b"\0")
                h.update(hashlib.blake2b(candidate.read_bytes(), digest_size=20).digest())
                h.update(b"\0")
    for sub_name, suffixes in (
        ("models", (".py",)),
        ("migrations", None),
        ("fixtures", (".json", ".yaml", ".yml", ".xml", ".sql")),
    ):
        for rel, file_hex in _hash_schema_tree_files(
            app_dir / sub_name, allowed_suffixes=suffixes
        ):
            h.update(f"{sub_name}/{rel}\0{file_hex}\0".encode("utf-8"))
    return h.hexdigest()


def _is_immutable_site_packages_app(app_dir_str: str, settings_obj: Any) -> bool:
    norm = os.path.normcase(os.path.normpath(os.path.abspath(app_dir_str)))
    tokens = (f"{os.sep}site-packages{os.sep}", f"{os.sep}dist-packages{os.sep}")
    if not any(tok in (norm + os.sep) for tok in tokens):
        return False
    for local_root in (os.getcwd(), getattr(settings_obj, "BASE_DIR", None)):
        if not local_root:
            continue
        with contextlib.suppress(Exception):
            root_norm = os.path.normcase(os.path.normpath(os.path.abspath(os.fspath(local_root))))
            root_pref = root_norm if root_norm.endswith(os.sep) else root_norm + os.sep
            if norm == root_norm or norm.startswith(root_pref):
                return False
    return True


def _compute_migrations_digest(settings_obj: Any) -> str:
    """Hash installed Django apps' `models.py`, `models/*.py`, `apps.py`, `migrations/*`, and fixtures."""
    import hashlib
    import importlib.util
    from django.apps import apps

    h = hashlib.blake2b(b"pyrn.django-schema.v1\0", digest_size=32)
    if apps.ready:
        for app_cfg in sorted(apps.get_app_configs(), key=lambda a: a.label):
            auto_field = str(getattr(app_cfg, "default_auto_field", "") or "")
            h.update(f"app:{app_cfg.label}\0{app_cfg.name}\0{auto_field}\0".encode("utf-8"))
            app_path = getattr(app_cfg, "path", None)
            if isinstance(app_path, str) and app_path:
                abs_app = os.path.abspath(app_path)
                if _is_immutable_site_packages_app(abs_app, settings_obj):
                    cached = _EXTERNAL_APP_SCHEMA_DIGEST_CACHE.get(abs_app)
                    if cached is None:
                        cached = _hash_single_app_schema(Path(abs_app))
                        _EXTERNAL_APP_SCHEMA_DIGEST_CACHE[abs_app] = cached
                    app_digest = cached
                else:
                    app_digest = _hash_single_app_schema(Path(abs_app))
                h.update(f"dir:{app_digest}\0".encode("utf-8"))
            models_mod = getattr(app_cfg, "models_module", None)
            mod_file = getattr(models_mod, "__file__", None) if models_mod is not None else None
            if isinstance(mod_file, str) and mod_file and os.path.isfile(mod_file):
                if not (
                    isinstance(app_path, str)
                    and app_path
                    and _is_under_dir(os.path.abspath(mod_file), os.path.abspath(app_path))
                ):
                    with contextlib.suppress(OSError):
                        f_hex = hashlib.blake2b(Path(mod_file).read_bytes(), digest_size=20).hexdigest()
                        h.update(f"ext_models:{f_hex}\0".encode("utf-8"))

    mig_mods = getattr(settings_obj, "MIGRATION_MODULES", None)
    if isinstance(mig_mods, dict):
        for label, target_mod in sorted(mig_mods.items(), key=lambda kv: str(kv[0])):
            if isinstance(target_mod, str) and target_mod:
                with contextlib.suppress(Exception):
                    spec = importlib.util.find_spec(target_mod)
                    if spec is not None:
                        if spec.submodule_search_locations:
                            for loc in sorted(spec.submodule_search_locations):
                                for rel, f_hex in _hash_schema_tree_files(Path(loc)):
                                    h.update(f"mig_override:{label}:{rel}\0{f_hex}\0".encode("utf-8"))
                        elif spec.origin and os.path.isfile(spec.origin):
                            f_hex = hashlib.blake2b(
                                Path(spec.origin).read_bytes(), digest_size=20
                            ).hexdigest()
                            h.update(f"mig_override_file:{label}\0{f_hex}\0".encode("utf-8"))

    dsm = _untraced_env_get("DJANGO_SETTINGS_MODULE") or getattr(
        settings_obj, "SETTINGS_MODULE", None
    )
    if isinstance(dsm, str) and dsm:
        mod = sys.modules.get(dsm)
        mod_file = getattr(mod, "__file__", None) if mod is not None else None
        if isinstance(mod_file, str) and mod_file and os.path.isfile(mod_file):
            mod_path = Path(mod_file).resolve()
            cwd_resolved = Path(os.getcwd()).resolve()
            is_settings_pkg = (
                mod_path.parent != cwd_resolved
                and (mod_path.parent / "__init__.py").is_file()
                and (mod_path.name == "__init__.py" or mod_path.parent.name == "settings")
            )
            if is_settings_pkg:
                for rel, f_hex in _hash_schema_tree_files(
                    mod_path.parent, allowed_suffixes=(".py", ".toml", ".ini", ".cfg", ".json", ".yaml", ".yml")
                ):
                    h.update(f"settings_pkg:{rel}\0{f_hex}\0".encode("utf-8"))
            else:
                with contextlib.suppress(OSError):
                    f_hex = hashlib.blake2b(mod_path.read_bytes(), digest_size=20).hexdigest()
                    h.update(f"settings_file:{f_hex}\0".encode("utf-8"))

    return h.hexdigest()


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            open_proc = k32.OpenProcess
            open_proc.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
            open_proc.restype = ctypes.c_void_p
            wait_obj = k32.WaitForSingleObject
            wait_obj.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
            wait_obj.restype = ctypes.c_uint32
            close_h = k32.CloseHandle
            close_h.argtypes = [ctypes.c_void_p]
            close_h.restype = ctypes.c_int

            handle = open_proc(0x00100000, 0, int(pid))
            if not handle:
                return ctypes.get_last_error() == 5
            try:
                return bool(wait_obj(handle, 0) == 0x00000102)
            finally:
                close_h(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _is_active_sqlite_template_lock(lock_path: Path) -> bool:
    """Return True iff `lock_path` is held by a live builder process within the freshness window."""
    try:
        raw = lock_path.read_bytes()
    except OSError:
        return False
    if not raw:
        return False
    try:
        meta = json.loads(raw.decode("utf-8"))
    except Exception:
        return False
    if not isinstance(meta, dict):
        return False
    pid = meta.get("pid")
    created_ns = meta.get("created_ns")
    if type(pid) is not int or type(created_ns) is not int:
        return False
    age_ns = time.time_ns() - created_ns
    if age_ns > _SQLITE_LOCK_STALE_NS:
        return False
    return _is_pid_alive(pid)


def _try_create_atomic_lock_file(lock_path: Path) -> bool:
    payload = json.dumps({"pid": os.getpid(), "created_ns": time.time_ns()}).encode("utf-8")
    tmp_lock = lock_path.with_name(f"{lock_path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    try:
        fd = os.open(str(tmp_lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, payload)
        finally:
            os.close(fd)
        try:
            os.link(tmp_lock, lock_path)
            return True
        except FileExistsError:
            return False
        except OSError:
            # Fallback for filesystems without hardlink support (e.g. FAT/exFAT).
            try:
                fd2 = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                try:
                    os.write(fd2, payload)
                finally:
                    os.close(fd2)
                return True
            except FileExistsError:
                return False
    finally:
        with contextlib.suppress(OSError):
            tmp_lock.unlink()


def _is_nonempty_sqlite_file(path: Path) -> bool:
    """Single-`stat` existence and non-empty check immune to concurrent eviction TOCTOU."""
    import stat as stat_mod

    try:
        st = path.stat()
        return bool(stat_mod.S_ISREG(st.st_mode) and st.st_size > 0)
    except OSError:
        return False


def _acquire_sqlite_template_lock(tpl_path: Path, timeout_s: float = 30.0) -> Path | None:
    """Coordinate single-flight template construction across parallel workers."""
    lock_path = tpl_path.with_suffix(".lock")
    with contextlib.suppress(OSError):
        tpl_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _is_nonempty_sqlite_file(tpl_path):
            return None
        try:
            if _try_create_atomic_lock_file(lock_path):
                return lock_path
        except OSError:
            return None
        if not _is_active_sqlite_template_lock(lock_path):
            with contextlib.suppress(OSError):
                lock_path.unlink()
            continue
        time.sleep(0.015)
    return None


def _sqlite_template_family_prefix(template_path: str | Path) -> str:
    stem = Path(template_path).stem
    if stem.startswith("sqlite_template_v3_"):
        return "sqlite_template_v3_"
    return f"{stem}_v3_"


def _unlink_template_and_sidecars(sqlite_file: Path) -> None:
    stem_base = sqlite_file.with_suffix("")
    candidates = (
        sqlite_file,
        Path(f"{sqlite_file}-wal"),
        Path(f"{sqlite_file}-shm"),
        Path(f"{sqlite_file}-journal"),
        Path(f"{sqlite_file}.meta.json"),
        Path(f"{sqlite_file}.lock"),
        Path(f"{stem_base}.meta.json"),
        Path(f"{stem_base}.lock"),
    )
    for cand in candidates:
        with contextlib.suppress(OSError):
            cand.unlink()


def _active_local_sqlite_snapshot_norms() -> set[str]:
    """Return normalized template paths referenced by live in-process Django connections."""
    protected: set[str] = set()
    with contextlib.suppress(Exception):
        from django.db import connections

        try:
            active_conns = connections.all(initialized_only=True)
        except TypeError:
            active_conns = connections.all()
        for dj_conn in active_conns:
            snap = getattr(dj_conn, "_pyrn_sqlite_snapshot", None)
            if isinstance(snap, tuple) and snap:
                tpl_ref = snap[0]
                if isinstance(tpl_ref, (str, os.PathLike)):
                    protected.add(os.path.normcase(os.path.abspath(os.fspath(tpl_ref))))
    return protected


def _cleanup_stale_sqlite_templates(
    template_path: str | Path,
    *,
    keep_path: Path | None = None,
    max_keep: int = _MAX_SQLITE_TEMPLATES,
) -> None:
    """Bound `_v3_create_*` and `_v3_migrate_*` snapshots and sweep orphaned sidecars."""
    base = Path(template_path)
    parent = base.parent
    if not parent.is_dir():
        return
    family_prefix = _sqlite_template_family_prefix(base)
    max_keep = max(1, int(max_keep))
    protected_norms = _active_local_sqlite_snapshot_norms()
    if keep_path is not None:
        with contextlib.suppress(OSError):
            protected_norms.add(os.path.normcase(os.path.abspath(str(keep_path))))

    create_snapshots: list[tuple[int, Path, str]] = []
    migrate_snapshots: list[tuple[int, Path, str]] = []
    other_entries: list[tuple[str, Path]] = []
    try:
        with os.scandir(parent) as it:
            for entry in it:
                name = entry.name
                if not name.startswith(family_prefix):
                    continue
                entry_path = Path(entry.path)
                if name.endswith(".sqlite3") and "_v3_create_" in name:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    norm_p = os.path.normcase(os.path.abspath(str(entry_path)))
                    create_snapshots.append((st.st_mtime_ns, entry_path, norm_p))
                elif name.endswith(".sqlite3") and "_v3_migrate_" in name:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    norm_p = os.path.normcase(os.path.abspath(str(entry_path)))
                    migrate_snapshots.append((st.st_mtime_ns, entry_path, norm_p))
                else:
                    other_entries.append((name, entry_path))
    except OSError:
        return

    kept_norms: set[str] = set(protected_norms)
    for bucket in (create_snapshots, migrate_snapshots):
        bucket.sort(key=lambda item: item[0], reverse=True)
        bucket_kept: set[str] = {norm_p for _, _, norm_p in bucket if norm_p in protected_norms}
        for _, snap_path, norm_p in bucket:
            if norm_p in bucket_kept:
                kept_norms.add(norm_p)
                continue
            if len(bucket_kept) < max_keep:
                bucket_kept.add(norm_p)
                kept_norms.add(norm_p)
            else:
                _unlink_template_and_sidecars(snap_path)

    now_ns = time.time_ns()
    for name, sidecar_path in other_entries:
        owner_sqlite: Path | None = None
        if name.endswith(".sqlite3.meta.json"):
            owner_sqlite = Path(str(sidecar_path)[: -len(".meta.json")])
        elif name.endswith(".meta.json"):
            owner_sqlite = Path(str(sidecar_path)[: -len(".meta.json")] + ".sqlite3")
        elif name.endswith(".sqlite3.lock"):
            owner_sqlite = Path(str(sidecar_path)[: -len(".lock")])
        elif name.endswith(".lock"):
            owner_sqlite = Path(str(sidecar_path)[: -len(".lock")] + ".sqlite3")
        elif name.endswith((".sqlite3-wal", ".sqlite3-shm", ".sqlite3-journal")):
            for suf in ("-wal", "-shm", "-journal"):
                if name.endswith(f".sqlite3{suf}"):
                    owner_sqlite = Path(str(sidecar_path)[: -len(suf)])
                    break
        elif ".tmp." in name:
            with contextlib.suppress(OSError):
                st = sidecar_path.stat()
                if now_ns - st.st_mtime_ns > _SQLITE_LOCK_STALE_NS:
                    sidecar_path.unlink()
            continue

        if owner_sqlite is None:
            continue
        if name.endswith(".lock"):
            if not _is_active_sqlite_template_lock(sidecar_path):
                with contextlib.suppress(OSError):
                    sidecar_path.unlink()
            continue
        owner_norm = os.path.normcase(os.path.abspath(str(owner_sqlite)))
        if owner_norm in kept_norms and owner_sqlite.is_file():
            continue
        with contextlib.suppress(OSError):
            sidecar_path.unlink()


def _capture_in_memory_reset_source(raw_conn: Any) -> Any:
    """Capture an independent in-memory reset image so disk eviction never breaks resets."""
    import sqlite3

    if raw_conn is None:
        return None
    if hasattr(raw_conn, "serialize"):
        with contextlib.suppress(Exception):
            return raw_conn.serialize()
    mem_conn: Any = None
    try:
        mem_conn = sqlite3.connect(":memory:")
        raw_conn.backup(mem_conn)
        return mem_conn
    except Exception:
        if mem_conn is not None:
            with contextlib.suppress(Exception):
                mem_conn.close()
        return None


def _close_active_sqlite_snapshot(dj_conn: Any) -> None:
    snap = dj_conn.__dict__.pop("_pyrn_sqlite_snapshot", None)
    if isinstance(snap, tuple) and len(snap) >= 3:
        reset_source = snap[2]
        if reset_source is not None and not isinstance(reset_source, (bytes, bytearray)):
            with contextlib.suppress(Exception):
                reset_source.close()


def _snapshot_sqlite_connection(src_conn: Any, tpl_path: Path) -> None:
    """Atomically snapshot an open SQLite connection into `tpl_path`."""
    import sqlite3

    tpl_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_tpl = tpl_path.with_name(f"{tpl_path.name}.tmp.{os.getpid()}.{time.time_ns()}")
    dst_conn = sqlite3.connect(str(tmp_tpl))
    try:
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
    try:
        os.replace(tmp_tpl, tpl_path)
    except OSError:
        with contextlib.suppress(OSError):
            tmp_tpl.unlink()


def _remove_sqlite_sidecars(db_path: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            with contextlib.suppress(OSError):
                sidecar.unlink()


def _is_empty_sqlite_file(db_path: Path, django_conn: Any) -> bool:
    """Return True iff the file-backed SQLite database does not exist yet or has 0 tables."""
    if not db_path.exists():
        return True
    try:
        if db_path.stat().st_size == 0:
            return True
    except OSError:
        return False
    # File exists and is non-zero; verify sqlite_master is completely empty before cloning.
    try:
        if getattr(django_conn, "connection", None) is not None:
            cur = django_conn.connection.execute("SELECT count(*) FROM sqlite_master")
            row = cur.fetchone()
            return bool(row is not None and row[0] == 0)
        import sqlite3

        probe = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
        try:
            row = probe.execute("SELECT count(*) FROM sqlite_master").fetchone()
            return bool(row is not None and row[0] == 0)
        finally:
            probe.close()
    except Exception:
        return False


def _clear_contenttype_cache() -> None:
    with contextlib.suppress(Exception):
        from django.contrib.contenttypes.models import ContentType

        ContentType.objects.clear_cache()


def _sqlite_template_key(
    template_path: str,
    conn: Any,
    *,
    test_database_name: Any = None,
    migrate_options: Any = None,
) -> Path | None:
    """Qualify a snapshot for one standard SQLite alias with no database routers.

    Routers can depend on arbitrary state, so a router's class name is not a schema
    identity. Unknown setting values also disable cloning instead of using repr().
    Only the digest is persisted; settings and environment values stay in memory.
    """
    try:
        with _without_active_tracer():
            import datetime
            import decimal
            import hashlib
            import re
            import warnings
            import django
            from django.conf import settings
            from django.db import connections, router

            if (
                not template_path
                or conn.alias != "default"
                or set(settings.DATABASES) != {"default"}
                or set(connections.settings) != {"default"}
                or settings.DATABASE_ROUTERS
                or router.routers
                or conn.settings_dict.get("ENGINE") != "django.db.backends.sqlite3"
                or conn.settings_dict.get("TEST", {}).get("MIRROR")
            ):
                return None

            worker_tmp_prefixes = _collect_worker_tmp_prefixes()

            def stable_value(value: Any) -> Any:
                val_type = type(value)
                if value is None or val_type in (int, float, bool):
                    return [val_type.__name__, value]
                if val_type is str:
                    return ["str", _normalize_sqlite_worker_str(value, worker_tmp_prefixes)]
                if val_type is bytes:
                    return ["bytes", value.hex()]
                if isinstance(value, os.PathLike):
                    return [
                        "path",
                        _normalize_sqlite_worker_str(os.fsdecode(value), worker_tmp_prefixes),
                    ]
                if val_type is datetime.timedelta:
                    return [
                        "timedelta",
                        [value.days, value.seconds, value.microseconds],
                    ]
                if val_type is decimal.Decimal:
                    dec_t = value.as_tuple()
                    return [
                        "Decimal",
                        [dec_t.sign, list(dec_t.digits), dec_t.exponent],
                    ]
                if val_type is re.Pattern:
                    pat_repr = (
                        ["bytes", value.pattern.hex()]
                        if isinstance(value.pattern, bytes)
                        else [
                            "str",
                            _normalize_sqlite_worker_str(value.pattern, worker_tmp_prefixes),
                        ]
                    )
                    return ["Pattern", pat_repr, int(value.flags)]
                if val_type in (list, tuple):
                    return [val_type.__name__, [stable_value(item) for item in value]]
                if val_type in (set, frozenset):
                    encoded_items = []
                    for item in value:
                        sv = stable_value(item)
                        encoded_items.append(
                            (
                                json.dumps(
                                    sv, sort_keys=True, separators=(",", ":"), allow_nan=False
                                ),
                                sv,
                            )
                        )
                    encoded_items.sort(key=lambda pair: pair[0])
                    return [val_type.__name__, [pair[1] for pair in encoded_items]]
                if val_type is dict and all(type(key) in (str, int, bool) for key in value):
                    encoded_pairs = []
                    for key, item in value.items():
                        sk = stable_value(key)
                        sv = stable_value(item)
                        encoded_pairs.append(
                            (
                                json.dumps(
                                    sk, sort_keys=True, separators=(",", ":"), allow_nan=False
                                ),
                                [sk, sv],
                            )
                        )
                    encoded_pairs.sort(key=lambda pair: pair[0])
                    return ["dict", [pair[1] for pair in encoded_pairs]]
                if (
                    getattr(val_type, "__module__", "").startswith("pytest_django.")
                    and val_type.__name__ == "DisableMigrations"
                ):
                    return ["DisableMigrations", "pytest_django"]
                raise TypeError("setting has no stable template identity")

            db_settings = _sqlite_effective_db_identity(
                conn,
                worker_tmp_prefixes,
                test_database_name=test_database_name,
                migrate_options=migrate_options,
            )
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", (DeprecationWarning, PendingDeprecationWarning))
                settings_values = {
                    name: getattr(settings, name)
                    for name in dir(settings)
                    if name.isupper()
                }
            settings_values["DATABASES"] = {"default": db_settings}
            # Internal cache fingerprinting is not a test environment read. Use the
            # tracer's saved getter/iterator and exclude per-worker/per-test volatile env vars.
            env_getitem = _ORIG_ENVIRON_GETITEM or type(os.environ).__getitem__
            env_iter = _ORIG_ENVIRON_ITER or type(os.environ).__iter__
            environment = {
                key: env_getitem(os.environ, key)
                for key in env_iter(os.environ)
                if key not in _SQLITE_TEMPLATE_IGNORED_ENV_KEYS
            }
            schema_digest = _compute_migrations_digest(settings)
            identity = {
                "version": 3,
                "django": django.get_version(),
                "python": sys.version,
                "alias": conn.alias,
                "schema_digest": schema_digest,
                "settings": stable_value(settings_values),
                "environment": environment,
                "migrate_options": stable_value(migrate_options),
            }
            payload = json.dumps(identity, sort_keys=True, allow_nan=False).encode("utf-8")
            digest = hashlib.blake2b(payload, digest_size=32).hexdigest()
            base = Path(template_path)
            kind = "create" if migrate_options is None else "migrate"
            return base.with_name(f"{base.stem}_v3_{kind}_{digest}.sqlite3")
    except Exception:
        return None


_qualified_sqlite_template = _sqlite_template_key


def _install_sqlite_template_hook(template_path: str, stats: dict[str, Any]) -> None:
    """Clone qualified single-alias SQLite snapshots; otherwise use normal Django creation."""
    if not template_path:
        return
    import shutil
    import sqlite3

    try:
        from django.conf import settings as dj_settings
        from django.db import connections as dj_connections
        from django.db.backends.base.creation import BaseDatabaseCreation
    except Exception:
        return

    if getattr(BaseDatabaseCreation, "_pyrn_patched", False):
        return

    in_template_build = [False]
    original_create_test_db = BaseDatabaseCreation.create_test_db
    original_destroy_test_db = getattr(BaseDatabaseCreation, "destroy_test_db", None)

    def _patched_create_test_db(
        self: Any,
        verbosity: int = 1,
        autoclobber: bool = False,
        serialize: Any = None,
        keepdb: bool = False,
    ) -> str:
        t0 = time.perf_counter()

        def create_without_template() -> str:
            previous_build = in_template_build[0]
            in_template_build[0] = True
            try:
                return original_create_test_db(
                    self,
                    verbosity=verbosity,
                    autoclobber=autoclobber,
                    serialize=serialize,
                    keepdb=keepdb,
                )
            finally:
                in_template_build[0] = previous_build

        _close_active_sqlite_snapshot(self.connection)
        if self.connection.vendor != "sqlite" or keepdb:
            return create_without_template()

        test_database_name = self._get_test_db_name()
        is_mem = self.is_in_memory_db(test_database_name)
        is_plain_file = (
            not is_mem
            and bool(test_database_name)
            and not str(test_database_name).startswith("file:")
        )
        if not is_mem and not is_plain_file:
            return create_without_template()

        tpl = _qualified_sqlite_template(
            template_path, self.connection, test_database_name=test_database_name
        )
        if tpl is None:
            return create_without_template()

        def try_clone_from_template() -> str | None:
            try:
                if not _is_nonempty_sqlite_file(tpl):
                    return None
                with _without_active_tracer():
                    if is_mem:
                        # Open `tpl` before mutating `self.connection` so concurrent eviction
                        # either keeps the open inode alive (POSIX) or aborts cleanly (Windows).
                        src_conn = sqlite3.connect(f"file:{tpl.as_posix()}?mode=ro", uri=True)
                        try:
                            self._create_test_db(verbosity, autoclobber, keepdb)
                            self.connection.close()
                            dj_settings.DATABASES[self.connection.alias]["NAME"] = (
                                test_database_name
                            )
                            self.connection.settings_dict["NAME"] = test_database_name
                            self.connection.ensure_connection()
                            src_conn.backup(self.connection.connection)
                        finally:
                            src_conn.close()
                    else:
                        target_path = Path(str(test_database_name))
                        target_path.parent.mkdir(parents=True, exist_ok=True)
                        tmp_dst = target_path.with_name(
                            f"{target_path.name}.clone.{os.getpid()}.{time.time_ns()}"
                        )
                        try:
                            shutil.copyfile(tpl, tmp_dst)
                            if not _is_nonempty_sqlite_file(tmp_dst):
                                raise OSError("copied SQLite template was empty")
                            self.connection.close()
                            _remove_sqlite_sidecars(target_path)
                            os.replace(tmp_dst, target_path)
                        finally:
                            with contextlib.suppress(OSError):
                                tmp_dst.unlink()
                        dj_settings.DATABASES[self.connection.alias]["NAME"] = test_database_name
                        self.connection.settings_dict["NAME"] = test_database_name
                        self.connection.ensure_connection()

                    with contextlib.suppress(OSError):
                        os.utime(tpl, None)
                _clear_contenttype_cache()
                if serialize:
                    self.connection._test_serialized_contents = self.serialize_db_to_string()

                stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
                stats["db_template_hit"] = True
                stats["db_template_hits"] += 1
                reset_src = (
                    _capture_in_memory_reset_source(self.connection.connection) if is_mem else None
                )
                self.connection._pyrn_sqlite_snapshot = (
                    tpl,
                    self.connection.connection,
                    reset_src,
                )
                return test_database_name
            except Exception:
                # Fail safe: fall back to full original migration creation.
                return None

        cloned = try_clone_from_template()
        if cloned is not None:
            return cloned

        with _without_active_tracer():
            held_lock = _acquire_sqlite_template_lock(tpl)
        try:
            cloned = try_clone_from_template()
            if cloned is not None:
                return cloned

            result = create_without_template()

            stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
            stats["db_template_hit"] = False

            # Save snapshot atomically for subsequent workers and future runs.
            try:
                self.connection.ensure_connection()
                if tpl == _qualified_sqlite_template(template_path, self.connection):
                    reset_src = (
                        _capture_in_memory_reset_source(self.connection.connection)
                        if is_mem
                        else None
                    )
                    self.connection._pyrn_sqlite_snapshot = (
                        tpl,
                        self.connection.connection,
                        reset_src,
                    )
                    with _without_active_tracer():
                        _snapshot_sqlite_connection(self.connection.connection, tpl)
                        _cleanup_stale_sqlite_templates(template_path, keep_path=tpl)
            except Exception:
                pass

            return result
        finally:
            if held_lock is not None:
                with _without_active_tracer(), contextlib.suppress(OSError):
                    held_lock.unlink()

    if callable(original_destroy_test_db):

        def _patched_destroy_test_db(self: Any, *args: Any, **kwargs: Any) -> Any:
            try:
                return original_destroy_test_db(self, *args, **kwargs)
            finally:
                _close_active_sqlite_snapshot(self.connection)

        BaseDatabaseCreation.destroy_test_db = _patched_destroy_test_db  # type: ignore[method-assign]

    BaseDatabaseCreation.create_test_db = _patched_create_test_db  # type: ignore[method-assign]
    BaseDatabaseCreation._pyrn_patched = True  # type: ignore[attr-defined]

    # Hook 2: Fresh empty file-backed `call_command("migrate", ...)` cloning.
    try:
        from django.core.management.commands.migrate import Command as MigrateCommand
    except Exception:
        return

    if getattr(MigrateCommand, "_pyrn_patched", False):
        return

    original_migrate_handle = MigrateCommand.handle

    def _patched_migrate_handle(self: Any, *args: Any, **options: Any) -> Any:
        if in_template_build[0]:
            return original_migrate_handle(self, *args, **options)

        # Only accelerate full, silent, standard migrations with zero custom targeting/flags.
        if (
            options.get("app_label") is not None
            or options.get("migration_name") is not None
            or options.get("fake")
            or options.get("fake_initial")
            or options.get("plan")
            or options.get("check_unapplied")
            or options.get("prune")
            or int(options.get("verbosity", 1)) != 0
        ):
            return original_migrate_handle(self, *args, **options)

        alias = options.get("database") or "default"
        try:
            conn = dj_connections[alias]
        except Exception:
            return original_migrate_handle(self, *args, **options)

        if getattr(conn, "vendor", None) != "sqlite":
            return original_migrate_handle(self, *args, **options)

        db_name = str(conn.settings_dict.get("NAME") or "")
        if not db_name or db_name == ":memory:" or db_name.startswith("file:"):
            return original_migrate_handle(self, *args, **options)

        db_path = Path(db_name)
        with _without_active_tracer():
            is_empty = _is_empty_sqlite_file(db_path, conn)
        if not is_empty:
            return original_migrate_handle(self, *args, **options)

        tpl_migrate = _qualified_sqlite_template(
            template_path, conn, migrate_options=options
        )
        if tpl_migrate is None:
            return original_migrate_handle(self, *args, **options)

        t0 = time.perf_counter()

        def try_clone_migrate_template() -> bool:
            try:
                if not _is_nonempty_sqlite_file(tpl_migrate):
                    return False
                with _without_active_tracer():
                    db_path.parent.mkdir(parents=True, exist_ok=True)
                    tmp_dst = db_path.with_name(
                        f"{db_path.name}.clone.{os.getpid()}.{time.time_ns()}"
                    )
                    try:
                        shutil.copyfile(tpl_migrate, tmp_dst)
                        if not _is_nonempty_sqlite_file(tmp_dst):
                            raise OSError("copied migrate SQLite template was empty")
                        conn.close()
                        _remove_sqlite_sidecars(db_path)
                        os.replace(tmp_dst, db_path)
                    finally:
                        with contextlib.suppress(OSError):
                            tmp_dst.unlink()
                    with contextlib.suppress(OSError):
                        os.utime(tpl_migrate, None)
                _clear_contenttype_cache()
                stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
                stats["db_template_hit"] = True
                stats["db_template_hits"] += 1
                return True
            except Exception:
                # Fail safe: run original migration cleanly.
                return False

        if try_clone_migrate_template():
            return None

        with _without_active_tracer():
            held_lock = _acquire_sqlite_template_lock(tpl_migrate)
        try:
            if try_clone_migrate_template():
                return None

            in_template_build[0] = True
            try:
                res = original_migrate_handle(self, *args, **options)
            finally:
                in_template_build[0] = False

            stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0

            # Atomically snapshot the freshly migrated file-backed SQLite DB.
            try:
                if tpl_migrate != _qualified_sqlite_template(
                    template_path, conn, migrate_options=options
                ):
                    return res
                with _without_active_tracer():
                    if getattr(conn, "connection", None) is not None:
                        _snapshot_sqlite_connection(conn.connection, tpl_migrate)
                    elif db_path.is_file():
                        src_conn = sqlite3.connect(str(db_path))
                        try:
                            _snapshot_sqlite_connection(src_conn, tpl_migrate)
                        finally:
                            src_conn.close()
                    if _is_nonempty_sqlite_file(tpl_migrate):
                        _cleanup_stale_sqlite_templates(template_path, keep_path=tpl_migrate)
            except Exception:
                pass

            return res
        finally:
            if held_lock is not None:
                with _without_active_tracer(), contextlib.suppress(OSError):
                    held_lock.unlink()

    MigrateCommand.handle = _patched_migrate_handle  # type: ignore[method-assign]
    MigrateCommand._pyrn_patched = True  # type: ignore[attr-defined]


def _reset_sqlite_from_template_if_active(template_path: str) -> None:
    """Restore only the connection and schema identity that produced a qualified snapshot."""
    try:
        import sqlite3
        from django.db import connections

        conn = connections["default"]
        snapshot = getattr(conn, "_pyrn_sqlite_snapshot", None)
        if snapshot is None:
            return
        if len(snapshot) >= 3:
            tpl, live_connection, reset_source = snapshot[0], snapshot[1], snapshot[2]
        else:
            tpl, live_connection, reset_source = snapshot[0], snapshot[1], None
        if (
            conn.connection is not live_connection
            or tpl != _qualified_sqlite_template(template_path, conn)
        ):
            return
        if conn.vendor != "sqlite":
            return
        db_name = conn.settings_dict.get("NAME", "")
        if not conn.creation.is_in_memory_db(db_name):
            return
        if conn.connection is None:
            return
        with _without_active_tracer():
            if tpl.is_file():
                with contextlib.suppress(OSError):
                    os.utime(tpl, None)
            with contextlib.suppress(Exception):
                conn.connection.rollback()
            if isinstance(reset_source, (bytes, bytearray)):
                mem_src = sqlite3.connect(":memory:")
                try:
                    mem_src.deserialize(reset_source)
                    mem_src.backup(conn.connection)
                finally:
                    mem_src.close()
            elif reset_source is not None:
                reset_source.backup(conn.connection)
            elif _is_nonempty_sqlite_file(tpl):
                src_conn = sqlite3.connect(f"file:{tpl.as_posix()}?mode=ro", uri=True)
                try:
                    src_conn.backup(conn.connection)
                finally:
                    src_conn.close()
            else:
                return
        _clear_contenttype_cache()
    except Exception:
        pass


class _MonkeyPatchLeakGuard:
    """In-object PEP 442 finalizer attached directly to a dirty `MonkeyPatch`.

    Storing the guard inside `mp.__dict__` (instead of passing `ops` through
    `weakref.finalize`'s global registry) avoids rooting reference cycles when a
    patch targets the object that owns the `MonkeyPatch` (for example,
    `self.mp.setattr(self, "flag", value)`).
    """

    __slots__ = ("tracker", "ops", "_wref", "_is_finalizing", "__weakref__")

    def __init__(
        self,
        tracker: "_MonkeyPatchLeakTracker",
        ops: list[tuple[int, str, Any]],
    ) -> None:
        self.tracker: "_MonkeyPatchLeakTracker | None" = tracker
        self.ops: list[tuple[int, str, Any]] | None = ops
        self._wref: Any = None
        self._is_finalizing = sys.is_finalizing

    def disarm(self) -> bool:
        tracker = self.tracker
        wref = self._wref
        self.tracker = None
        self.ops = None
        self._wref = None
        if tracker is None:
            return False
        if wref is not None:
            tracker._live_guards.discard(wref)
        return True

    def __del__(self) -> None:
        tracker = self.tracker
        ops = self.ops
        wref = self._wref
        self.tracker = None
        self.ops = None
        self._wref = None
        if tracker is None or self._is_finalizing():
            return
        if wref is not None:
            tracker._live_guards.discard(wref)
        tracker._unundone_count = max(0, tracker._unundone_count - 1)
        if ops:
            tracker.orphaned_ops.extend(ops)


class _MonkeyPatchLeakTracker:
    """Track mutated `_pytest.monkeypatch.MonkeyPatch` instances orphaned without `.undo()`.

    Live instances (e.g. active `scope="session"` fixtures suspended at `yield`) remain strongly
    referenced and are NEVER touched. Normal `monkeypatch` fixtures call `.undo()` during test
    teardown and disarm their guard immediately with zero retained references. Only instances
    garbage-collected with pending mutations are queued and unwound deterministically in reverse
    mutation order during between-run `invalidate`.
    """

    def __init__(self) -> None:
        self.orphaned_ops: list[tuple[int, str, Any]] = []
        self._live_guards: set[Any] = set()
        self._unundone_count: int = 0
        self._next_seq: int = 0
        self._undo_intervals: dict[tuple[Any, ...], list[tuple[int, int]]] = {}
        self._installed: bool = False
        self._notset: Any = None

    @staticmethod
    def _slot_key(kind: str, payload: Any) -> tuple[Any, ...] | None:
        if kind == "sa":
            obj, name, _value = payload
            return ("sa", id(obj), name)
        if kind == "si":
            dictionary, key, _value = payload
            if dictionary is os.environ and os.name == "nt" and isinstance(key, str):
                key = key.upper()
            try:
                hash(key)
            except TypeError:
                return None
            return ("si", id(dictionary), key)
        if kind in ("sp", "cd"):
            return (kind,)
        return None

    def _record_undo_interval(self, skey: tuple[Any, ...], min_seq: int, undo_seq: int) -> None:
        # Open interval `(min_seq, undo_seq)` has no integer members unless `undo_seq > min_seq + 1`.
        if undo_seq <= min_seq + 1:
            return
        # Because the target was strongly retained throughout `[min_seq, undo_seq]`, no
        # freed-and-reallocated object can share `id(target)` at any seq in `(min_seq, undo_seq)`.
        # Merge only strictly overlapping intervals (`a < new_b` and `new_a < b`): both preserve
        # open-interval exactness and share a live seq proving continuous target lifetime.
        existing = self._undo_intervals.get(skey)
        if not existing:
            self._undo_intervals[skey] = [(min_seq, undo_seq)]
            return
        merged: list[tuple[int, int]] = []
        new_a, new_b = min_seq, undo_seq
        inserted = False
        for a, b in existing:
            if b <= new_a:
                merged.append((a, b))
            elif new_b <= a:
                if not inserted:
                    merged.append((new_a, new_b))
                    inserted = True
                merged.append((a, b))
            else:
                if a < new_a:
                    new_a = a
                if b > new_b:
                    new_b = b
        if not inserted:
            merged.append((new_a, new_b))
        self._undo_intervals[skey] = merged

    def _prune_undo_intervals(self, candidate_slots: Any = None) -> None:
        """Drop per-slot undo intervals that no longer cover any live or orphaned op."""
        if not self._undo_intervals:
            return
        if self._unundone_count == 0 and not self.orphaned_ops:
            self._undo_intervals.clear()
            return
        if candidate_slots is None:
            target_slots: set[tuple[Any, ...]] = set(self._undo_intervals.keys())
        else:
            target_slots = {s for s in candidate_slots if s in self._undo_intervals}
            if not target_slots:
                return
        active_seqs_by_slot: dict[tuple[Any, ...], list[int]] = {}
        seen_live = 0
        for wref in list(self._live_guards):
            guard = wref()
            if guard is None:
                self._live_guards.discard(wref)
                continue
            if guard.tracker is not self:
                continue
            seen_live += 1
            g_ops = guard.ops
            if not g_ops:
                continue
            for op_seq, kind, payload in g_ops:
                skey = self._slot_key(kind, payload)
                if skey is not None and skey in target_slots:
                    active_seqs_by_slot.setdefault(skey, []).append(op_seq)
        # During cyclic GC, CPython clears weakrefs before PEP 442 `__del__` queues `guard.ops`
        # into `self.orphaned_ops`. Bail out safely whenever any armed guard is mid-finalization.
        if seen_live < self._unundone_count:
            return
        for op_seq, kind, payload in self.orphaned_ops:
            skey = self._slot_key(kind, payload)
            if skey is not None and skey in target_slots:
                active_seqs_by_slot.setdefault(skey, []).append(op_seq)
        for skey in target_slots:
            ivs = self._undo_intervals.get(skey)
            if not ivs:
                self._undo_intervals.pop(skey, None)
                continue
            seqs = active_seqs_by_slot.get(skey)
            if not seqs:
                self._undo_intervals.pop(skey, None)
                continue
            seqs.sort()
            kept: list[tuple[int, int]] = []
            idx = 0
            n_seqs = len(seqs)
            for a, b in ivs:
                while idx < n_seqs and seqs[idx] <= a:
                    idx += 1
                if idx < n_seqs and seqs[idx] < b:
                    kept.append((a, b))
            if kept:
                self._undo_intervals[skey] = kept
            else:
                self._undo_intervals.pop(skey, None)

    def _record_explicit_undo(self, ops: list[tuple[int, str, Any]]) -> bool:
        if self._unundone_count == 0 and not self.orphaned_ops:
            self._undo_intervals.clear()
            return True
        # Fast path: if no other MonkeyPatch performed any mutation during this instance's
        # lifetime, no external op can fall inside `(min_op_seq, undo_seq)`.
        min_mp_seq = ops[0][0]
        if self._next_seq - min_mp_seq + 1 == len(ops):
            return False
        self._next_seq += 1
        undo_seq = self._next_seq
        min_by_slot: dict[tuple[Any, ...], int] = {}
        for op_seq, kind, payload in ops:
            skey = self._slot_key(kind, payload)
            if skey is None:
                continue
            prev = min_by_slot.get(skey)
            if prev is None or op_seq < prev:
                min_by_slot[skey] = op_seq
        for skey, min_seq in min_by_slot.items():
            self._record_undo_interval(skey, min_seq, undo_seq)
        if min_by_slot:
            self._prune_undo_intervals(min_by_slot.keys())
        return True

    def _is_superseded_by_undo(self, op_seq: int, kind: str, payload: Any) -> bool:
        if not self._undo_intervals:
            return False
        skey = self._slot_key(kind, payload)
        if skey is None:
            return False
        intervals = self._undo_intervals.get(skey)
        if not intervals:
            return False
        import bisect

        idx = bisect.bisect_left(intervals, (op_seq, op_seq))
        if idx > 0:
            min_seq, undo_seq = intervals[idx - 1]
            return min_seq < op_seq < undo_seq
        return False

    def install(self) -> None:
        if self._installed:
            return
        try:
            import _pytest.monkeypatch as _mp_mod
            from _pytest.monkeypatch import MonkeyPatch
        except Exception:
            return
        if getattr(MonkeyPatch, "_pyrn_leak_tracked", False):
            return
        notset_sentinel = getattr(_mp_mod, "NOTSET", None)
        if notset_sentinel is None:
            notset_sentinel = getattr(_mp_mod, "notset", None)
        if notset_sentinel is None:
            try:
                from _pytest.compat import NOTSET as _compat_notset
            except Exception:
                return
            notset_sentinel = _compat_notset
        self._notset = notset_sentinel
        tracker = self

        import weakref

        def _ensure_ops(mp: Any) -> list[tuple[int, str, Any]]:
            ops = mp.__dict__.get("_pyrn_mp_ops")
            if ops is None:
                ops = []
                mp.__dict__["_pyrn_mp_ops"] = ops
            if not mp.__dict__.get("_pyrn_mp_dirty"):
                mp.__dict__["_pyrn_mp_dirty"] = True
                tracker._unundone_count += 1
                guard = _MonkeyPatchLeakGuard(tracker, ops)
                wref = weakref.ref(guard, tracker._live_guards.discard)
                guard._wref = wref
                tracker._live_guards.add(wref)
                mp.__dict__["_pyrn_mp_guard"] = guard
            return ops

        def _record_op(mp: Any, kind: str, payload: Any) -> None:
            tracker._next_seq += 1
            _ensure_ops(mp).append((tracker._next_seq, kind, payload))

        def _wrap_list_mutator(orig: Any, attr_name: str, kind: str) -> Any:
            def _wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
                buf = getattr(self, attr_name)
                prev_len = len(buf)
                res = orig(self, *args, **kwargs)
                if len(buf) > prev_len:
                    for entry in buf[prev_len:]:
                        _record_op(self, kind, entry)
                return res

            _wrapped.__name__ = getattr(orig, "__name__", "_wrapped")
            return _wrapped

        for method_name, attr_name, kind in (
            ("setattr", "_setattr", "sa"),
            ("delattr", "_setattr", "sa"),
            ("setitem", "_setitem", "si"),
            ("delitem", "_setitem", "si"),
        ):
            orig_fn = getattr(MonkeyPatch, method_name, None)
            if callable(orig_fn):
                setattr(MonkeyPatch, method_name, _wrap_list_mutator(orig_fn, attr_name, kind))

        orig_syspath = getattr(MonkeyPatch, "syspath_prepend", None)
        if callable(orig_syspath):

            def _wrapped_syspath_prepend(self: Any, *args: Any, **kwargs: Any) -> Any:
                prev_path = sys.path[:]
                res = orig_syspath(self, *args, **kwargs)
                if sys.path != prev_path:
                    _record_op(self, "sp", prev_path)
                return res

            _wrapped_syspath_prepend.__name__ = getattr(
                orig_syspath, "__name__", "syspath_prepend"
            )
            MonkeyPatch.syspath_prepend = _wrapped_syspath_prepend  # type: ignore[method-assign]

        orig_chdir = getattr(MonkeyPatch, "chdir", None)
        if callable(orig_chdir):

            def _wrapped_chdir(self: Any, *args: Any, **kwargs: Any) -> Any:
                try:
                    prev_cwd: str | None = os.getcwd()
                except OSError:
                    prev_cwd = None
                res = orig_chdir(self, *args, **kwargs)
                if prev_cwd is not None:
                    _record_op(self, "cd", prev_cwd)
                return res

            _wrapped_chdir.__name__ = getattr(orig_chdir, "__name__", "chdir")
            MonkeyPatch.chdir = _wrapped_chdir  # type: ignore[method-assign]

        orig_undo = MonkeyPatch.undo

        def _wrapped_undo(self: Any) -> None:
            undo_ok = False
            try:
                orig_undo(self)
                undo_ok = True
            finally:
                guard = self.__dict__.pop("_pyrn_mp_guard", None)
                disarmed_guard = guard.disarm() if guard is not None else False
                ops = self.__dict__.pop("_pyrn_mp_ops", None)
                was_dirty = self.__dict__.pop("_pyrn_mp_dirty", False)
                if was_dirty and (guard is None or disarmed_guard):
                    tracker._unundone_count = max(0, tracker._unundone_count - 1)
                pruned_slots = False
                if undo_ok and isinstance(ops, list) and ops:
                    if guard is not None and not disarmed_guard and tracker.orphaned_ops:
                        own_seqs = {entry[0] for entry in ops}
                        tracker.orphaned_ops[:] = [
                            e for e in tracker.orphaned_ops if e[0] not in own_seqs
                        ]
                    pruned_slots = tracker._record_explicit_undo(ops)
                if not pruned_slots and tracker._undo_intervals and isinstance(ops, list) and ops:
                    touched = {
                        skey
                        for _seq, kind, payload in ops
                        if (skey := tracker._slot_key(kind, payload)) is not None
                        and skey in tracker._undo_intervals
                    }
                    if touched:
                        tracker._prune_undo_intervals(touched)
                if isinstance(ops, list):
                    ops.clear()

        _wrapped_undo.__name__ = "undo"
        MonkeyPatch.undo = _wrapped_undo  # type: ignore[method-assign]
        MonkeyPatch._pyrn_leak_tracked = True  # type: ignore[attr-defined]
        self._installed = True

    def undo_orphaned(self) -> None:
        if not self._installed:
            return
        import gc

        notset = self._notset
        for _ in range(16):
            if self._unundone_count > 0:
                gc.collect()
            if not self.orphaned_ops:
                break
            pending = sorted(self.orphaned_ops, key=lambda entry: entry[0], reverse=True)
            self.orphaned_ops.clear()
            pass_restored_min: dict[tuple[Any, ...], int] = {}
            for op_seq, kind, payload in pending:
                if self._is_superseded_by_undo(op_seq, kind, payload):
                    continue
                skey = self._slot_key(kind, payload)
                if skey is not None:
                    pass_prev = pass_restored_min.get(skey)
                    if pass_prev is not None and op_seq > pass_prev:
                        continue
                restored = False
                if kind == "sa":
                    obj, name, value = payload
                    with contextlib.suppress(Exception):
                        if value is not notset:
                            setattr(obj, name, value)
                        else:
                            delattr(obj, name)
                        restored = True
                elif kind == "si":
                    dictionary, key, value = payload
                    with contextlib.suppress(Exception):
                        if value is notset:
                            del dictionary[key]
                        else:
                            dictionary[key] = value
                        restored = True
                elif kind == "sp":
                    with contextlib.suppress(Exception):
                        sys.path[:] = payload
                        restored = True
                elif kind == "cd":
                    with contextlib.suppress(OSError):
                        if os.path.isdir(payload):
                            os.chdir(payload)
                            restored = True
                if restored and skey is not None:
                    pass_prev = pass_restored_min.get(skey)
                    if pass_prev is None or op_seq < pass_prev:
                        pass_restored_min[skey] = op_seq
            # Snapshot `pass_unwind_seq` and record intervals BEFORE dropping `pending` and
            # calling `gc.collect()` so every restored target remained strongly held across
            # `[min_seq, pass_unwind_seq]`, handling disjoint multi-pass intervals without
            # `id()` reuse aliasing even if a custom `__del__` mutates a new object.
            if pass_restored_min:
                self._next_seq += 1
                pass_unwind_seq = self._next_seq
                for skey, min_seq in pass_restored_min.items():
                    self._record_undo_interval(skey, min_seq, pass_unwind_seq)
            # Release local refs to restored payloads (including self-referential targets
            # temporarily resurrected by `_MonkeyPatchLeakGuard.__del__`) and reclaim now-finalized
            # cycles immediately.
            pending = []
            pass_restored_min.clear()
            skey = None
            payload = None
            obj = None
            key = None
            value = None
            dictionary = None
            # Prune obsolete intervals before `gc.collect()` so evicted/cyclic dict keys in
            # `skey` are unpinned and reclaimed during this pass (including on Py 3.15 GC).
            self._prune_undo_intervals()
            gc.collect()
            if not self.orphaned_ops:
                break
        self._prune_undo_intervals()


def _safe_instance_dict(obj: Any) -> dict[str, Any] | None:
    """Return `obj.__dict__` without invoking custom `__getattribute__` or `__getattr__` hooks."""
    try:
        d = object.__getattribute__(obj, "__dict__")
    except Exception:
        return None
    return d if isinstance(d, dict) else None


def _safe_raw_attr(
    obj: Any,
    otype: type[Any],
    odict: dict[str, Any] | None,
    name: str,
) -> Any:
    """Read `name` from instance `__dict__` or a C `__slots__` member without side effects."""
    import types

    if odict is not None and name in odict:
        return odict.get(name)
    for base in otype.__mro__:
        try:
            bdict = object.__getattribute__(base, "__dict__")
        except Exception:
            continue
        desc = bdict.get(name)
        if desc is None:
            continue
        if type(desc) is types.MemberDescriptorType:
            try:
                return desc.__get__(obj, otype)
            except AttributeError:
                return None
        # Subclass shadows the slot with a property or custom descriptor; never invoke it.
        return None
    return None


def _ref_belongs_to_evicted(
    val: Any,
    evict_mods: set[str],
    removed_ids: set[int],
) -> bool:
    import types

    vtype = type(val)
    is_mod = issubclass(vtype, types.ModuleType)
    vdict = None if issubclass(vtype, (str, bytes, int, float, bool)) else _safe_instance_dict(val)
    if removed_ids:
        if id(val) in removed_ids:
            return True
        if not is_mod:
            owner = _safe_raw_attr(val, vtype, vdict, "model")
            if owner is not None and id(owner) in removed_ids:
                return True
    if is_mod:
        mname = vdict.get("__name__") if vdict is not None else getattr(val, "__name__", None)
        return isinstance(mname, str) and mname in evict_mods
    tmod = getattr(vtype, "__module__", None)
    if isinstance(tmod, str) and tmod in evict_mods:
        return True
    if vdict is not None and "__module__" in vdict:
        mod = vdict.get("__module__")
        if isinstance(mod, str) and mod in evict_mods:
            return True
    if issubclass(vtype, (type, types.FunctionType, types.MethodType)):
        mod = _safe_getattr(val, "__module__")
        if isinstance(mod, str) and mod in evict_mods:
            return True
    return False


def _callable_belongs_to_evicted(
    root: Any,
    evict_mods: set[str],
    removed_ids: set[int],
) -> bool:
    """Return True if a callback, wrapper chain, partial arg, or closure belongs to an evicted module."""
    import functools
    import types

    work: list[Any] = [root]
    seen: set[int] = set()
    steps = 0
    while work and steps < 64:
        cur = work.pop()
        if cur is None:
            continue
        ctype = type(cur)
        if issubclass(ctype, (str, bytes, int, float, bool)):
            continue
        cid = id(cur)
        if cid in seen:
            continue
        seen.add(cid)
        steps += 1
        if _ref_belongs_to_evicted(cur, evict_mods, removed_ids):
            return True
        if issubclass(ctype, functools.partial):
            # Push args/keywords before `cur.func` so LIFO pops the target callable first.
            if cur.keywords:
                work.extend(cur.keywords.values())
            if cur.args:
                work.extend(cur.args)
            work.append(cur.func)
        elif issubclass(ctype, types.MethodType):
            work.append(cur.__self__)
            work.append(cur.__func__)
        elif issubclass(ctype, types.FunctionType):
            closure = cur.__closure__
            if closure:
                for cell in closure:
                    try:
                        cval = cell.cell_contents
                    except ValueError:
                        continue
                    if cval is not None:
                        work.append(cval)
            fdict = _safe_instance_dict(cur)
            if fdict is not None:
                wrapped = fdict.get("__wrapped__")
                if wrapped is not None:
                    work.append(wrapped)
                nxt = fdict.get("func")
                if nxt is not None:
                    work.append(nxt)
        else:
            cdict = _safe_instance_dict(cur)
            raw_kw = _safe_raw_attr(cur, ctype, cdict, "keywords")
            if issubclass(type(raw_kw), dict):
                work.extend(raw_kw.values())
            raw_args = _safe_raw_attr(cur, ctype, cdict, "args")
            if issubclass(type(raw_args), (tuple, list)):
                work.extend(raw_args)
            for attr in ("_mock_wraps", "_mock_side_effect", "awaitable", "__wrapped__", "func"):
                nxt = _safe_raw_attr(cur, ctype, cdict, attr)
                if nxt is not None:
                    work.append(nxt)
    return False


def _pending_op_belongs_to_evicted(
    op: Any,
    evict_mods: set[str],
    removed_model_ids: set[int],
) -> bool:
    """Return True if a Django `_pending_operations` entry belongs to an evicted module or model."""
    return _callable_belongs_to_evicted(op, evict_mods, removed_model_ids)


def _collect_live_django_signals() -> list[Any]:
    """Return all live `django.dispatch.Signal` instances (plus duck-typed signals in core modules)."""
    import gc

    signals: list[Any] = []
    seen_ids: set[int] = set()

    sig_classes: list[type[Any]] = []
    seen_cls: set[int] = set()
    for mod_name in ("django.dispatch.dispatcher", "django.dispatch"):
        dmod = sys.modules.get(mod_name)
        ddict = _safe_instance_dict(dmod) if dmod is not None else None
        scls = ddict.get("Signal") if ddict is not None else None
        if isinstance(scls, type) and id(scls) not in seen_cls:
            stack = [scls]
            while stack:
                cls = stack.pop()
                if id(cls) in seen_cls:
                    continue
                seen_cls.add(id(cls))
                sig_classes.append(cls)
                with contextlib.suppress(Exception):
                    stack.extend(cls.__subclasses__())

    if sig_classes:
        sig_cls_set = set(sig_classes)
        for obj in gc.get_referrers(*sig_classes):
            if type(obj) in sig_cls_set:
                oid = id(obj)
                if oid not in seen_ids:
                    seen_ids.add(oid)
                    signals.append(obj)

    # Fallback for duck-typed/synthetic signals on loaded built-in Django signal modules
    # (uses raw `__dict__` lookup so lazy module/proxy `__getattr__` hooks are never triggered).
    for mod_path in (
        "django.db.models.signals",
        "django.core.signals",
        "django.db.backends.signals",
        "django.contrib.auth.signals",
        "django.test.signals",
        "django.core.cache",
    ):
        smod = sys.modules.get(mod_path)
        mdict = _safe_instance_dict(smod) if smod is not None else None
        if mdict is None:
            continue
        for val in list(mdict.values()):
            vid = id(val)
            if vid in seen_ids:
                continue
            vdict = _safe_instance_dict(val)
            if (
                vdict is not None
                and isinstance(vdict.get("receivers"), list)
                and "sender_receivers_cache" in vdict
            ):
                seen_ids.add(vid)
                signals.append(val)

    return signals


def _prune_evicted_django_signal_receivers(
    evict_mods: set[str],
    removed_models: set[type[Any]],
    extra_sender_ids: set[int] | None = None,
) -> None:
    """Disconnect signal receivers owned by or targeting evicted Django test modules."""
    import weakref

    removed_ids = {id(m) for m in removed_models}
    if extra_sender_ids:
        removed_ids.update(extra_sender_ids)
    for sig in _collect_live_django_signals():
        receivers = getattr(sig, "receivers", None)
        if not isinstance(receivers, list) or not receivers:
            continue
        lock = getattr(sig, "lock", None)
        ctx = lock if lock is not None else contextlib.nullcontext()
        dropped: list[Any] = []
        with contextlib.suppress(Exception), ctx:
            kept = []
            changed = False
            for entry in receivers:
                if not isinstance(entry, tuple) or len(entry) < 2:
                    kept.append(entry)
                    continue
                lookup_key = entry[0]
                recv = entry[1]
                sender_id = (
                    lookup_key[1]
                    if isinstance(lookup_key, tuple) and len(lookup_key) >= 2
                    else None
                )
                if (isinstance(sender_id, int) and sender_id in removed_ids) or (
                    isinstance(sender_id, tuple)
                    and any(isinstance(x, int) and x in removed_ids for x in sender_id)
                ):
                    changed = True
                    dropped.append(entry)
                    continue
                sender_obj = None
                if len(entry) >= 3 and issubclass(type(entry[2]), weakref.ReferenceType):
                    sender_obj = entry[2]()
                    if sender_obj is not None and _ref_belongs_to_evicted(
                        sender_obj, evict_mods, removed_ids
                    ):
                        changed = True
                        dropped.append((entry, sender_obj))
                        continue
                target = recv() if issubclass(type(recv), weakref.ReferenceType) else recv
                if target is not None and _callable_belongs_to_evicted(
                    target, evict_mods, removed_ids
                ):
                    changed = True
                    dropped.append((entry, target, sender_obj))
                    continue
                kept.append(entry)
            if changed:
                sig.receivers[:] = kept
                cache = getattr(sig, "sender_receivers_cache", None)
                clear_fn = getattr(cache, "clear", None)
                if callable(clear_fn):
                    with contextlib.suppress(Exception):
                        dropped.extend(list(cache.values()))
                    clear_fn()
            entry = None
            recv = None
            sender_obj = None
            target = None
        # Release dropped receiver/cache refs outside `sig.lock` so a receiver `__del__`
        # calling `sig.disconnect()` cannot deadlock on a non-reentrant `threading.Lock`.
        dropped.clear()


def _prune_evicted_fixturemanager_refs(
    session: Any,
    evict_mods: set[str],
    evict_rel_paths: set[str],
) -> None:
    """Release collector and FixtureDef references to evicted test modules before GC."""
    fm = getattr(session, "_fixturemanager", None)
    if fm is None:
        return
    is_nt = os.name == "nt"
    rel_lookup = {p.lower() for p in evict_rel_paths} if is_nt else evict_rel_paths

    def _nodeid_matches_evicted(nid: Any) -> bool:
        if not isinstance(nid, str) or not nid:
            return False
        base = nid.replace("\\", "/").split("::", 1)[0]
        return (base.lower() if is_nt else base) in rel_lookup

    def _node_matches_evicted(node: Any) -> bool:
        if node is session or type(node).__name__ in ("Dir", "Package", "Directory"):
            return False
        if _nodeid_matches_evicted(_safe_getattr(node, "nodeid")):
            return True
        cur = node
        for _ in range(16):
            if cur is None:
                break
            if type(cur).__name__ == "Module":
                cached_mod = getattr(cur, "__dict__", {}).get("_obj")
                cname = getattr(cached_mod, "__name__", None) if cached_mod is not None else None
                return isinstance(cname, str) and cname in evict_mods
            cur = _safe_getattr(cur, "parent")
        return False

    node_auto = getattr(fm, "_node_autousenames", None)
    if isinstance(node_auto, dict):
        for node in [n for n in list(node_auto.keys()) if _node_matches_evicted(n)]:
            node_auto.pop(node, None)
    arg2node2defs = getattr(fm, "_arg2node2fixturedefs", None)
    if isinstance(arg2node2defs, dict):
        for node_map in list(arg2node2defs.values()):
            if not isinstance(node_map, dict):
                continue
            for node in [n for n in list(node_map.keys()) if _node_matches_evicted(n)]:
                node_map.pop(node, None)

    nodeid_auto = getattr(fm, "_nodeid_autousenames", None)
    if isinstance(nodeid_auto, dict):
        for nid in [k for k in list(nodeid_auto.keys()) if _nodeid_matches_evicted(k)]:
            nodeid_auto.pop(nid, None)
    arg2defs = getattr(fm, "_arg2fixturedefs", None)
    if isinstance(arg2defs, dict):
        for argname, fdefs in list(arg2defs.items()):
            if not isinstance(fdefs, list):
                continue
            kept = [
                fd
                for fd in fdefs
                if not (
                    _nodeid_matches_evicted(_safe_getattr(fd, "baseid"))
                    or _node_matches_evicted(_safe_getattr(fd, "node"))
                    or _safe_getattr(_safe_getattr(fd, "func"), "__module__") in evict_mods
                )
            ]
            if len(kept) != len(fdefs):
                if kept:
                    arg2defs[argname] = kept
                else:
                    arg2defs.pop(argname, None)

    holder_seen = getattr(fm, "_holderobjseen", None)
    if isinstance(holder_seen, set) and holder_seen:
        import types

        for holder in list(holder_seen):
            evict_holder = False
            if isinstance(holder, types.ModuleType):
                evict_holder = getattr(holder, "__name__", None) in evict_mods
            else:
                hmod = _safe_getattr(holder, "__module__")
                htmod = getattr(type(holder), "__module__", None)
                evict_holder = (isinstance(hmod, str) and hmod in evict_mods) or (
                    isinstance(htmod, str) and htmod in evict_mods
                )
            if evict_holder:
                with contextlib.suppress(Exception):
                    holder_seen.discard(holder)


def _django_is_configured() -> bool:
    if "django" not in sys.modules:
        return False
    conf_mod = sys.modules.get("django.conf")
    settings_obj = getattr(conf_mod, "settings", None) if conf_mod is not None else None
    return bool(settings_obj is not None and getattr(settings_obj, "configured", False))


def _evict_django_test_modules(
    executed_test_modules: set[str],
    boot_module_names: frozenset[str],
    session: Any,
    saved_session_fdefs: dict[tuple[str, str], list[Any]],
    root_str: str,
    root_lower: str,
) -> bool:
    """Evict executed in-repo Django test modules and return True if any were evicted."""
    if not executed_test_modules:
        return False
    protected_mods: set[str] = set(boot_module_names)
    pm = getattr(getattr(session, "config", None), "pluginmanager", None)
    conftest_plugins = set(getattr(pm, "_conftest_plugins", ()) or ()) if pm is not None else set()
    all_plugins = list(pm.get_plugins()) if pm is not None else []

    # Protect any module owning a live fixture on the session setup stack, saved session defs,
    # or active session-scoped FixtureDefs registered on `session._fixturemanager`.
    is_nt = os.name == "nt"
    protected_rel_paths: set[str] = set()

    def _protect_collector_module(node: Any) -> None:
        cur = node
        for _ in range(16):
            if cur is None:
                break
            if type(cur).__name__ == "Module":
                cached_mod = getattr(cur, "__dict__", {}).get("_obj")
                cname = getattr(cached_mod, "__name__", None) if cached_mod is not None else None
                if isinstance(cname, str) and cname:
                    protected_mods.add(cname)
                return
            cur = _safe_getattr(cur, "parent")

    def _protect_fdef(fd: Any, node: Any = None) -> None:
        func = _safe_getattr(fd, "func")
        seen_funcs: set[int] = set()
        for _ in range(16):
            if func is None or id(func) in seen_funcs:
                break
            seen_funcs.add(id(func))
            fmod = _safe_getattr(func, "__module__")
            if isinstance(fmod, str) and fmod:
                protected_mods.add(fmod)
            func = _safe_getattr(func, "__wrapped__")
        baseid = _safe_getattr(fd, "baseid")
        if isinstance(baseid, str) and baseid:
            base_rel = baseid.replace("\\", "/").split("::", 1)[0]
            if base_rel:
                protected_rel_paths.add(base_rel.lower() if is_nt else base_rel)
        fnode = node if node is not None else _safe_getattr(fd, "node")
        if fnode is not None:
            _protect_collector_module(fnode)

    def _fdef_is_active(fd: Any) -> bool:
        return _safe_getattr(fd, "cached_result") is not None or bool(
            _safe_getattr(fd, "_finalizers")
        )

    stack = getattr(getattr(session, "_setupstate", None), "stack", None)
    if isinstance(stack, dict):
        for node, stack_val in list(stack.items()):
            nmod = _safe_getattr(node, "module")
            if nmod is not None and isinstance(getattr(nmod, "__name__", None), str):
                protected_mods.add(nmod.__name__)
            fins = stack_val[0] if isinstance(stack_val, tuple) and stack_val else ()
            for fin in fins or ():
                cur_fn: Any = fin
                for _ in range(8):
                    nxt_fn = _safe_getattr(cur_fn, "func")
                    if nxt_fn is None or nxt_fn is cur_fn:
                        break
                    cur_fn = nxt_fn
                owner = _safe_getattr(cur_fn, "__self__")
                if (
                    owner is not None
                    and _safe_getattr(owner, "scope") is not None
                    and _safe_getattr(owner, "func") is not None
                ):
                    _protect_fdef(owner)

    for fdefs in saved_session_fdefs.values():
        for fd in fdefs:
            _protect_fdef(fd)

    fm = getattr(session, "_fixturemanager", None)
    if fm is not None:
        arg2node2defs = getattr(fm, "_arg2node2fixturedefs", None)
        if isinstance(arg2node2defs, dict):
            for node_map in list(arg2node2defs.values()):
                if not isinstance(node_map, dict):
                    continue
                for node, fdefs in list(node_map.items()):
                    for fd in fdefs or ():
                        if _safe_getattr(fd, "scope") == "session" and _fdef_is_active(fd):
                            _protect_fdef(fd, node)
        arg2defs = getattr(fm, "_arg2fixturedefs", None)
        if isinstance(arg2defs, dict):
            for fdefs in list(arg2defs.values()):
                for fd in fdefs or ():
                    if _safe_getattr(fd, "scope") == "session" and _fdef_is_active(fd):
                        _protect_fdef(fd)

    cand_mods: dict[str, Any] = {}
    cand_rels: dict[str, str] = {}
    real_root_str: str | None = None
    real_root_lower: str = ""
    for mn in executed_test_modules:
        if mn in protected_mods:
            continue
        mobj = sys.modules.get(mn)
        if mobj is None or mobj in conftest_plugins:
            continue
        mfile = getattr(mobj, "__file__", None)
        if not isinstance(mfile, str) or not mfile:
            continue
        if os.path.basename(mfile).lower() == "conftest.py":
            continue
        rel = _normalize_repo_rel(mfile, root_str, root_lower)
        if rel is None:
            if real_root_str is None:
                rr = os.path.realpath(root_str)
                if not rr.endswith(os.sep):
                    rr = rr + os.sep
                real_root_str = rr
                real_root_lower = rr.lower()
            rel = _normalize_repo_rel(os.path.realpath(mfile), real_root_str, real_root_lower)
        if rel is None:
            continue
        if (rel.lower() if is_nt else rel) in protected_rel_paths:
            continue
        cand_mods[mn] = mobj
        cand_rels[mn] = rel

    if not cand_mods:
        return False

    cand_ids = {id(m) for m in cand_mods.values()}
    cand_names = set(cand_mods.keys())
    referenced_by_plugin: set[str] = set()
    for plug in all_plugins:
        if id(plug) in cand_ids:
            pname = getattr(plug, "__name__", None)
            if isinstance(pname, str):
                referenced_by_plugin.add(pname)
            continue
        pmod = getattr(type(plug), "__module__", None)
        if pmod in cand_names:
            referenced_by_plugin.add(pmod)
        pdict = getattr(plug, "__dict__", None)
        if isinstance(pdict, dict) and plug in conftest_plugins:
            for val in pdict.values():
                if id(val) in cand_ids:
                    vname = getattr(val, "__name__", None)
                    if isinstance(vname, str):
                        referenced_by_plugin.add(vname)
                else:
                    vm = _safe_getattr(val, "__module__")
                    if vm in cand_names:
                        referenced_by_plugin.add(vm)
                    else:
                        vtm = getattr(type(val), "__module__", None)
                        if vtm in cand_names:
                            referenced_by_plugin.add(vtm)

    evict_mods = cand_names - referenced_by_plugin
    if not evict_mods:
        return False

    removed_models: set[type[Any]] = set()
    apps_mod = sys.modules.get("django.apps")
    apps_reg = getattr(apps_mod, "apps", None) if apps_mod is not None else None
    if apps_reg is not None and getattr(apps_reg, "ready", False):
        with contextlib.suppress(Exception):
            for _app_label, model_dict in list(apps_reg.all_models.items()):
                for mname, mcls in list(model_dict.items()):
                    if getattr(mcls, "__module__", None) in evict_mods:
                        removed_models.add(mcls)
                        model_dict.pop(mname, None)
            if removed_models:
                for _app_label, model_dict in list(apps_reg.all_models.items()):
                    for mname, mcls in list(model_dict.items()):
                        ac = getattr(getattr(mcls, "_meta", None), "auto_created", None)
                        if ac in removed_models:
                            removed_models.add(mcls)
                            model_dict.pop(mname, None)
                admin_mod = sys.modules.get("django.contrib.admin")
                admin_site = getattr(admin_mod, "site", None) if admin_mod is not None else None
                admin_reg = getattr(admin_site, "_registry", None)
                if isinstance(admin_reg, dict):
                    for mcls in removed_models:
                        admin_reg.pop(mcls, None)
            pending_ops = getattr(apps_reg, "_pending_operations", None)
            if isinstance(pending_ops, dict) and pending_ops:
                removed_model_ids = {id(m) for m in removed_models}
                for key, ops in list(pending_ops.items()):
                    kept_ops = [
                        op
                        for op in ops
                        if not _pending_op_belongs_to_evicted(op, evict_mods, removed_model_ids)
                    ]
                    if kept_ops:
                        pending_ops[key] = kept_ops
                    else:
                        pending_ops.pop(key, None)
            if removed_models:
                apps_reg.clear_cache()

    import types

    evict_sender_ids: set[int] = set()
    for mn in evict_mods:
        mobj = cand_mods.get(mn)
        if mobj is None:
            continue
        evict_sender_ids.add(id(mobj))
        mdict = _safe_instance_dict(mobj)
        if mdict is not None:
            for val in list(mdict.values()):
                vtype = type(val)
                if (
                    issubclass(vtype, (type, types.FunctionType))
                    and _safe_getattr(val, "__module__") in evict_mods
                ) or getattr(vtype, "__module__", None) in evict_mods:
                    evict_sender_ids.add(id(val))
    _prune_evicted_django_signal_receivers(evict_mods, removed_models, evict_sender_ids)

    import importlib

    for mn in evict_mods:
        mobj = sys.modules.pop(mn, None)
        if mobj is not None:
            _IMPORT_TOKENS_CACHE.pop(id(mobj), None)
        if "." in mn:
            parent_name, child_attr = mn.rsplit(".", 1)
            parent_mod = sys.modules.get(parent_name)
            if parent_mod is not None and (
                mobj is None or getattr(parent_mod, child_attr, None) is mobj
            ):
                with contextlib.suppress(AttributeError):
                    delattr(parent_mod, child_attr)
    importlib.invalidate_caches()
    coll_cache = getattr(session, "_collection_cache", None)
    if isinstance(coll_cache, dict):
        coll_cache.clear()
    evict_rel_paths = {cand_rels[mn] for mn in evict_mods}
    _prune_evicted_fixturemanager_refs(session, evict_mods, evict_rel_paths)
    return True


def _clear_django_in_memory_state() -> None:
    """Clear initialized local Django caches and thread-local URL/i18n/mail/template state."""
    # Clear initialized in-memory `LocMemCache` backends only (never Redis/Memcached/DB/file).
    cache_mod = sys.modules.get("django.core.cache")
    locmem_mod = sys.modules.get("django.core.cache.backends.locmem")
    locmem_cls = getattr(locmem_mod, "LocMemCache", None) if locmem_mod is not None else None
    caches_obj = getattr(cache_mod, "caches", None) if cache_mod is not None else None
    if caches_obj is not None and isinstance(locmem_cls, type):
        initialized = None
        try:
            initialized = caches_obj.all(initialized_only=True)
        except TypeError:
            raw_caches = getattr(getattr(caches_obj, "_caches", None), "caches", None)
            if isinstance(raw_caches, dict):
                initialized = list(raw_caches.values())
        except Exception:
            initialized = None
        for cache_backend in initialized or ():
            if isinstance(cache_backend, locmem_cls):
                with contextlib.suppress(Exception):
                    cache_backend.clear()

    # Clear URL resolver caches and reset thread-local urlconf / script prefix.
    urls_mod = sys.modules.get("django.urls")
    if urls_mod is not None:
        with contextlib.suppress(Exception):
            urls_mod.clear_url_caches()
        with contextlib.suppress(Exception):
            urls_mod.set_urlconf(None)
        with contextlib.suppress(Exception):
            force_script_name = None
            conf_mod = sys.modules.get("django.conf")
            settings_obj = getattr(conf_mod, "settings", None) if conf_mod is not None else None
            if settings_obj is not None and getattr(settings_obj, "configured", True):
                with contextlib.suppress(Exception):
                    force_script_name = getattr(settings_obj, "FORCE_SCRIPT_NAME", None)
            urls_mod.set_script_prefix(
                "/" if force_script_name is None else force_script_name
            )

    # Clear ContentType and Site in-memory caches (covers multi-DB repos without SQLite template reset).
    ct_mod = sys.modules.get("django.contrib.contenttypes.models")
    if ct_mod is not None:
        with contextlib.suppress(Exception):
            ct_mod.ContentType.objects.clear_cache()
    sites_mod = sys.modules.get("django.contrib.sites.models")
    if sites_mod is not None:
        with contextlib.suppress(Exception):
            sites_mod.Site.objects.clear_cache()

    # Clear mail outbox, active translation, and cached template loaders.
    mail_mod = sys.modules.get("django.core.mail")
    if mail_mod is not None:
        outbox = getattr(mail_mod, "outbox", None)
        if isinstance(outbox, list):
            outbox.clear()
    trans_mod = sys.modules.get("django.utils.translation")
    if trans_mod is not None:
        with contextlib.suppress(Exception):
            trans_mod.deactivate()
    tpl_mod = sys.modules.get("django.template")
    engines_obj = getattr(tpl_mod, "engines", None) if tpl_mod is not None else None
    raw_engines = getattr(engines_obj, "_engines", None)
    if isinstance(raw_engines, dict):
        for eng_wrapper in list(raw_engines.values()):
            inner_eng = getattr(eng_wrapper, "engine", None)
            for loader in getattr(inner_eng, "template_loaders", ()) or ():
                reset_fn = getattr(loader, "reset", None)
                if callable(reset_fn):
                    with contextlib.suppress(Exception):
                        reset_fn()


def _reset_django_runtime_state(
    executed_test_modules: set[str],
    boot_module_names: frozenset[str],
    session: Any,
    saved_session_fdefs: dict[tuple[str, str], list[Any]],
    root_str: str,
    root_lower: str,
    mp_tracker: _MonkeyPatchLeakTracker | None = None,
) -> bool:
    """Reset in-process Django caches and evict executed test modules between daemon runs.

    Only clears local in-memory `LocMemCache` backends (never external Redis/Memcached/file/DB
    caches) and skips any test module referenced by a retained `conftest.py`, registered plugin,
    or live session fixture. When `mp_tracker` is supplied, orphaned `MonkeyPatch` leaks are
    unwound once immediately after test-module eviction (releasing `setUpClass` / module-global
    `MonkeyPatch` references while preserving strict global LIFO order) and before clearing Django
    caches and globals.
    """
    if not _django_is_configured():
        return False

    with _without_active_tracer():
        evicted = _evict_django_test_modules(
            executed_test_modules,
            boot_module_names,
            session,
            saved_session_fdefs,
            root_str,
            root_lower,
        )
        if mp_tracker is not None:
            mp_tracker.undo_orphaned()
        _clear_django_in_memory_state()
        return evicted


# ---------------------------------------------------------------------------
# Pytest session helpers, Hybrid Direct Fast-Path, and Sharding
# ---------------------------------------------------------------------------

_PYTEST_COLLECTION_HOOK_NAMES = (
    "pytest_addhooks",
    "pytest_addoption",
    "pytest_cmdline_parse",
    "pytest_cmdline_main",
    "pytest_load_initial_conftests",
    "pytest_configure",
    "pytest_sessionstart",
    "pytest_plugin_registered",
    "pytest_collection",
    "pytest_collect_directory",
    "pytest_collect_file",
    "pytest_pycollect_makemodule",
    "pytest_pycollect_makeitem",
    "pytest_itemcollected",
    "pytest_generate_tests",
    "pytest_make_parametrize_id",
    "pytest_markeval_namespace",
    "pytest_collection_modifyitems",
    "pytest_collection_finish",
    "pytest_ignore_collect",
    "pytest_deselected",
    "pytest_collectstart",
    "pytest_make_collect_report",
    "pytest_collectreport",
)


def _is_under_dir(path_str: str, dir_str: str) -> bool:
    if not dir_str:
        return False
    prefix = dir_str if dir_str.endswith(os.sep) else dir_str + os.sep
    if sys.platform == "win32":
        return path_str.lower().startswith(prefix.lower())
    return path_str.startswith(prefix)


def _custom_collection_hook_active(tracer: _WorkerTracer) -> bool:
    """Find a registered non-stock collection hook on a Pluggy dispatch stack."""
    dispatch_code = tracer._collection_dispatch_code
    if dispatch_code is None:
        return False
    # Compare identities because code equality can ignore the source filename.
    active_codes: set[int] = set()
    frame = sys._getframe(2)
    for _ in range(64):
        if frame is None:
            break
        code = frame.f_code
        if code is dispatch_code:
            locals_ = frame.f_locals
            name = locals_.get("hook_name")
            methods = locals_.get("methods")
            if (
                type(name) is str
                and name in _PYTEST_COLLECTION_HOOK_NAMES
                and type(methods) in (list, tuple)
            ):
                for impl in methods:
                    if type(impl) is not tracer._collection_hook_impl:
                        continue
                    fn = impl.function
                    if type(fn) is MethodType:
                        fn = fn.__func__
                    if type(fn) is not FunctionType or id(fn.__code__) not in active_codes:
                        continue
                    module = fn.__module__
                    if type(module) is str and module.startswith("_pytest."):
                        source = os.path.realpath(fn.__code__.co_filename)
                        if _is_under_dir(source, tracer._trusted_pytest_dir) and any(
                            _is_under_dir(source, directory) for directory in tracer.boot_site_dirs
                        ):
                            continue
                    return True
        active_codes.add(id(code))
        frame = frame.f_back
    return False


def _has_unverified_collection_hooks(
    py_config: Any,
    worker_plugin: Any,
    pure_collection_hooks: frozenset[str],
    root_str: str,
    root_lower: str,
    trusted_pytest_dir: str,
    trusted_site_dirs: tuple[str, ...],
) -> bool:
    """Return True if any non-core/non-allowlisted plugin hooks pytest collection."""
    import inspect

    hook_relay = getattr(py_config.pluginmanager, "hook", None)
    if hook_relay is None:
        return True
    for hname in _PYTEST_COLLECTION_HOOK_NAMES:
        hook = getattr(hook_relay, hname, None)
        if hook is None:
            continue
        get_hookimpls = getattr(hook, "get_hookimpls", None)
        if not callable(get_hookimpls):
            return True
        for impl in get_hookimpls():
            if impl.plugin is worker_plugin:
                continue
            fn = impl.function
            if hasattr(fn, "__wrapped__"):
                return True
            mod = getattr(fn, "__module__", "") or ""
            try:
                src = inspect.getsourcefile(fn) or inspect.getfile(fn)
            except Exception:
                return True
            if not src:
                return True
            real_src = os.path.realpath(src)
            in_trusted_site = any(_is_under_dir(real_src, sd) for sd in trusted_site_dirs)
            if mod.startswith("_pytest.") and in_trusted_site and _is_under_dir(real_src, trusted_pytest_dir):
                continue
            if mod == "pytest_django.plugin" and in_trusted_site:
                continue
            rel = _normalize_repo_rel(src, root_str, root_lower)
            real_rel = _normalize_repo_rel(real_src, root_str, root_lower)
            if (
                rel is not None
                and real_rel is not None
                and rel in pure_collection_hooks
                and real_rel in pure_collection_hooks
            ):
                continue
            return True
    return False


_PYTEST_RUNTEST_HOOK_NAMES = (
    "pytest_runtest_protocol",
    "pytest_runtest_logstart",
    "pytest_runtest_logfinish",
    "pytest_runtest_setup",
    "pytest_runtest_call",
    "pytest_runtest_teardown",
    "pytest_runtest_makereport",
    "pytest_runtest_logreport",
    "pytest_pyfunc_call",
    "pytest_exception_interact",
)

_NON_FASTPATH_PYTEST_MODS = frozenset(
    {
        "_pytest.junitxml",
        "_pytest.debugging",
        "_pytest.setuponly",
        "_pytest.stepwise",
        # These plugins collect background failures at pytest's phase boundaries.
        # Calling the test directly skips that collection and can turn -W error
        # into a false pass or attribute the warning to the next test. Keep their
        # complete hook protocol, including wrappers used by older pytest versions.
        "_pytest.threadexception",
        "_pytest.unraisableexception",
    }
)


def _has_custom_runtest_hooks(
    item: Any,
    worker_plugin: Any,
    cache: dict[tuple[str, int], bool],
    input_plugin: Any = None,
) -> bool:
    """Return True if any non-builtin plugin or conftest implements a pytest_runtest_* hook."""
    config = getattr(item, "config", None)
    pm = getattr(config, "pluginmanager", None) if config is not None else None
    plugins_len = len(pm.get_plugins()) if pm is not None else -1
    item_path = getattr(item, "path", None)
    dir_key = str(Path(str(item_path)).parent) if item_path else ""
    cache_key = (dir_key, plugins_len)
    cached = cache.get(cache_key)
    if cached is not None:
        return cached

    hook_relay = getattr(item, "ihook", None)
    if hook_relay is None and pm is not None:
        hook_relay = getattr(pm, "hook", None)
    if hook_relay is None:
        cache[cache_key] = True
        return True

    for hname in _PYTEST_RUNTEST_HOOK_NAMES:
        hook = getattr(hook_relay, hname, None)
        if hook is None:
            continue
        get_hookimpls = getattr(hook, "get_hookimpls", None)
        if not callable(get_hookimpls):
            cache[cache_key] = True
            return True
        for impl in get_hookimpls():
            if impl.plugin is worker_plugin:
                continue
            if hname == "pytest_runtest_call" and impl.plugin is worker_plugin.no_cover_plugin:
                # _check_fast_path rejects both marked items and requests for no_cover.
                continue
            if input_plugin is not None and hname == "pytest_pyfunc_call" and impl.plugin is input_plugin:
                continue
            mod = getattr(impl.function, "__module__", "") or ""
            if not mod.startswith("_pytest.") or mod in _NON_FASTPATH_PYTEST_MODS:
                cache[cache_key] = True
                return True

    cache[cache_key] = False
    return False


def _catch_warnings_context(
    py_config: Any,
    ihook: Any,
    when: str,
    item: Any = None,
) -> contextlib.AbstractContextManager[Any]:
    """Wrap execution in pytest's configured warning filter context (with safe version fallback)."""
    pm = getattr(py_config, "pluginmanager", None)
    if pm is not None and not pm.hasplugin("warnings"):
        return contextlib.nullcontext()
    try:
        from _pytest.warnings import catch_warnings_for_item

        return catch_warnings_for_item(
            config=py_config,
            ihook=ihook,
            when=when,  # type: ignore[arg-type]
            item=item,
        )
    except Exception:
        import warnings

        return warnings.catch_warnings()


@contextlib.contextmanager
def _assertion_compare_context(item: Any) -> Any:
    """Bind `_pytest.assertion.util._reprcompare` so fast-path assertions show full pytest diffs."""
    try:
        from _pytest.assertion import truncate, util
    except Exception:
        yield
        return

    ihook = item.ihook
    config = item.config
    materialize = getattr(truncate, "materialize_with_truncation", None)
    truncate_old = getattr(truncate, "truncate_if_required", None)

    def callbinrepr(op: str, left: object, right: object) -> str | None:
        hook_result = ihook.pytest_assertrepr_compare(
            config=config, op=op, left=left, right=right
        )
        for new_expl in hook_result:
            if new_expl:
                if materialize is not None:
                    new_expl = materialize(new_expl, config)
                elif truncate_old is not None:
                    new_expl = truncate_old(new_expl, item)
                if new_expl:
                    new_expl = [line.replace("\n", "\\n") for line in new_expl]
                    res = "\n~".join(new_expl)
                    if config.getvalue("assertmode") == "rewrite":
                        res = res.replace("%", "%%")
                    return res
        return None

    saved_reprcompare = getattr(util, "_reprcompare", None)
    saved_assertion_pass = getattr(util, "_assertion_pass", None)
    has_config_attr = hasattr(util, "_config")
    saved_config = getattr(util, "_config", None) if has_config_attr else None

    util._reprcompare = callbinrepr
    if has_config_attr:
        util._config = config
    if hasattr(ihook, "pytest_assertion_pass") and ihook.pytest_assertion_pass.get_hookimpls():

        def call_assertion_pass_hook(lineno: int, orig: str, expl: str) -> None:
            ihook.pytest_assertion_pass(item=item, lineno=lineno, orig=orig, expl=expl)

        util._assertion_pass = call_assertion_pass_hook

    try:
        yield
    finally:
        util._reprcompare = saved_reprcompare
        util._assertion_pass = saved_assertion_pass
        if has_config_attr:
            util._config = saved_config


_RecordedWarning = namedtuple(
    "_RecordedWarning", "when nodeid category message filename lineno"
)
_MAX_WARNING_GROUPS = 256


def _warning_text(value: object, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class _WorkerPlugin:
    """Lightweight pytest plugin to track deselected items, collected modules, reports, and errors."""

    def __init__(self, root_str: str, root_lower: str, module_cls: type[Any]) -> None:
        self.no_cover_plugin: Any = None
        self._root_str = root_str
        self._root_lower = root_lower
        self._module_cls = module_cls
        self.deselected_count: int = 0
        self.deselected_by_file: dict[str, int] = {}
        self.deselected_nodeids: list[str] = []
        self.collection_errors: list[str] = []
        self.collected_modules: set[str] = set()
        self.any_non_module_collect_skipped: bool = False
        self._collectors_by_nodeid: dict[str, list[Any]] = {}
        self._reflection_start: tuple[Any, int] | None = None
        self._owned_reflections: int | None = 0
        self._reflection_paths: set[str] = set()
        self._capturing_reports: bool = False
        self._item_reports: list[Any] = []
        self._allowed_collect_files: set[str] | None = None
        self._allowed_collect_dirs: set[str] | None = None
        self._allowed_collect_subtrees: tuple[tuple[str, str], ...] = ()
        # Historic config warnings can arrive before the first reset_unit().
        # Keep them until the first unit completes, including a collection error.
        self._pending_warnings: dict[_RecordedWarning, int] = {}
        self._dropped_warnings = 0

    def pytest_warning_recorded(self, warning_message: Any, when: str, nodeid: str) -> None:
        """Observe warnings after pytest applied command, config and item filters."""
        try:
            filename = str(warning_message.filename)
            if os.path.isabs(filename):
                rel = _normalize_repo_rel(filename, self._root_str, self._root_lower)
                filename = rel or filename.replace("\\", "/").split("/site-packages/")[-1]
                if os.path.isabs(filename):
                    filename = os.path.basename(filename)
            record = _RecordedWarning(
                when if when in ("config", "collect", "runtest") else "config",
                _warning_text(nodeid or "", 1024),
                _warning_text(warning_message.category.__name__, 128),
                _warning_text(warning_message.message, 2048),
                _warning_text(filename, 1024),
                min(max(int(warning_message.lineno), 0), 2**31 - 1),
            )
            count = self._pending_warnings.get(record, 0)
            if count or len(self._pending_warnings) < _MAX_WARNING_GROUPS:
                self._pending_warnings[record] = count + 1
                return
        except BaseException as exc:
            # A custom warning's presentation must not turn a pass into a failure.
            if isinstance(exc, KeyboardInterrupt):
                raise
        self._dropped_warnings += 1

    def flush_warnings(self, chan: _JsonChannel, config: Any, *, session_end: bool = False) -> None:
        if not self._pending_warnings and not self._dropped_warnings:
            return
        if config.pluginmanager.hasplugin("warnings"):
            chan.send({
                "event": "warnings",
                "warnings": [
                    dict(record._asdict(), count=count,
                         when="sessionfinish" if session_end and record.when == "config" else record.when)
                    for record, count in self._pending_warnings.items()
                ],
                "dropped": self._dropped_warnings,
                "suppressed": bool(getattr(config.option, "disable_warnings", False)),
            })
        self._pending_warnings.clear()
        self._dropped_warnings = 0

    @contextlib.contextmanager
    def startup_warnings(self, config: Any) -> Any:
        """pytest applies filters but writes some startup warnings directly to stderr.

        Observe those while the worker owns stderr. Leave filters, custom handlers
        and nested recording contexts (including pytest.warns) in control.
        """
        import warnings

        original = warnings.showwarning
        if not config.pluginmanager.hasplugin("warnings") or original is not getattr(
            warnings, "_showwarning_orig", original
        ):
            yield
            return

        def show(message: Any, category: Any, filename: str, lineno: int,
                 file: Any = None, line: str | None = None) -> None:
            if file is not None:
                original(message, category, filename, lineno, file, line)
                return
            record = warnings.WarningMessage(message, category, filename, lineno, file, line)
            self.pytest_warning_recorded(record, "config", "")

        warnings.showwarning = show
        try:
            yield
        finally:
            if warnings.showwarning is show:
                warnings.showwarning = original

    def reset_unit(self) -> None:
        self.deselected_count = 0
        self.deselected_by_file = {}
        self.deselected_nodeids = []
        self.collection_errors = []
        self.collected_modules = set()
        self.any_non_module_collect_skipped = False
        self._collectors_by_nodeid = {}
        self._reflection_start = None
        self._owned_reflections = 0
        self._reflection_paths = set()
        self._allowed_collect_files = None
        self._allowed_collect_dirs = None
        self._allowed_collect_subtrees = ()

    def set_collect_targets(self, paths: list[str], project_root: Path) -> None:
        """Constrain directory scans during perform_collect to explicit file/dir targets and ancestors.

        Supports both `.py` and custom `pytest_collect_file` non-`.py` targets as well as
        directory subtrees (e.g. when a `conftest.py` defines `pytest_collect_file`).
        """
        if not paths:
            self._allowed_collect_files = None
            self._allowed_collect_dirs = None
            self._allowed_collect_subtrees = ()
            return
        allowed_files: set[str] = set()
        allowed_dirs: set[str] = set()
        allowed_subtrees: set[tuple[str, str]] = set()
        for raw in paths:
            file_part = raw.split("::", 1)[0]
            if not file_part:
                self._allowed_collect_files = None
                self._allowed_collect_dirs = None
                self._allowed_collect_subtrees = ()
                return
            p = Path(file_part)
            if not p.is_absolute():
                p = project_root / p
            if p.is_file():
                for variant in (os.path.abspath(str(p)), os.path.realpath(str(p))):
                    norm_f = os.path.normcase(os.path.normpath(variant))
                    allowed_files.add(norm_f)
                    cur = os.path.dirname(norm_f)
                    while cur and cur not in allowed_dirs:
                        allowed_dirs.add(cur)
                        parent = os.path.dirname(cur)
                        if parent == cur:
                            break
                        cur = parent
            elif p.is_dir():
                for variant in (os.path.abspath(str(p)), os.path.realpath(str(p))):
                    norm_d = os.path.normcase(os.path.normpath(variant))
                    d_prefix = norm_d if norm_d.endswith(os.sep) else norm_d + os.sep
                    allowed_subtrees.add((norm_d, d_prefix))
                    cur = norm_d
                    while cur and cur not in allowed_dirs:
                        allowed_dirs.add(cur)
                        parent = os.path.dirname(cur)
                        if parent == cur:
                            break
                        cur = parent
            else:
                # Nonexistent path or glob/expression -> let pytest traverse & report normally.
                self._allowed_collect_files = None
                self._allowed_collect_dirs = None
                self._allowed_collect_subtrees = ()
                return
        self._allowed_collect_files = allowed_files
        self._allowed_collect_dirs = allowed_dirs
        self._allowed_collect_subtrees = tuple(sorted(allowed_subtrees))

    def clear_collect_targets(self) -> None:
        self._allowed_collect_files = None
        self._allowed_collect_dirs = None
        self._allowed_collect_subtrees = ()

    def pytest_ignore_collect(self, collection_path: Path, config: Any) -> bool | None:
        del config
        allowed_files = self._allowed_collect_files
        allowed_dirs = self._allowed_collect_dirs
        if allowed_files is None or allowed_dirs is None:
            return None
        norm = os.path.normcase(os.path.normpath(str(collection_path)))
        if norm in allowed_files or norm in allowed_dirs:
            return None
        subtrees = self._allowed_collect_subtrees
        if subtrees:
            for d_norm, d_prefix in subtrees:
                if norm == d_norm or norm.startswith(d_prefix):
                    return None
        # Only fall back to realpath when collection_path is outside the resolved root
        # (e.g. an unresolved symlink like /var -> /private/var or a Windows 8.3 short path),
        # preserving O(1) zero-syscall checks for normal in-root sibling files.
        root_prefix = os.path.normcase(self._root_str)
        if not norm.startswith(root_prefix):
            with contextlib.suppress(OSError):
                norm_real = os.path.normcase(os.path.normpath(os.path.realpath(str(collection_path))))
                if norm_real in allowed_files or norm_real in allowed_dirs:
                    return None
                if subtrees:
                    for d_norm, d_prefix in subtrees:
                        if norm_real == d_norm or norm_real.startswith(d_prefix):
                            return None
        return True

    def begin_item_reports(self) -> None:
        self._item_reports = []
        self._capturing_reports = True

    def finish_item_reports(self) -> list[Any]:
        self._capturing_reports = False
        reports = self._item_reports
        self._item_reports = []
        return reports

    def pytest_runtest_logreport(self, report: Any) -> None:
        if self._capturing_reports:
            self._item_reports.append(report)

    def pytest_deselected(self, items: list[Any]) -> None:
        self.deselected_count += len(items)
        for it in items:
            nid = getattr(it, "nodeid", None)
            if isinstance(nid, str):
                self.deselected_nodeids.append(nid)
            rel = _normalize_repo_rel(getattr(it, "path", None), self._root_str, self._root_lower)
            if rel is not None:
                self.deselected_by_file[rel] = self.deselected_by_file.get(rel, 0) + 1

    def pytest_collectstart(self, collector: Any) -> None:
        nid = getattr(collector, "nodeid", None)
        if isinstance(nid, str):
            self._collectors_by_nodeid.setdefault(nid, []).append(collector)
            tracer = _ACTIVE_TRACER
            if type(collector) is self._module_cls and tracer is not None:
                # Only count disjoint stock Module collection intervals. An
                # event outside one must leave the batch recommendation intact.
                if self._reflection_start is not None:
                    self._owned_reflections = None
                self._reflection_start = (collector, tracer.collection_reflections)

    def pytest_collectreport(self, report: Any) -> None:
        if report.failed:
            self.collection_errors.append(str(report.longrepr))
            return
        nid = getattr(report, "nodeid", None)
        stack = self._collectors_by_nodeid.get(nid) if isinstance(nid, str) else None
        collector = stack.pop() if stack else None
        is_plain_mod = collector is not None and type(collector) is self._module_cls
        if is_plain_mod:
            start, self._reflection_start = self._reflection_start, None
        if getattr(report, "skipped", False):
            if not is_plain_mod:
                self.any_non_module_collect_skipped = True
            return
        if is_plain_mod:
            rel = _normalize_repo_rel(getattr(collector, "path", None), self._root_str, self._root_lower)
            if rel is not None:
                self.collected_modules.add(rel)
                tracer = _ACTIVE_TRACER
                if start is not None and start[0] is collector and tracer is not None:
                    events = tracer.collection_reflections - start[1]
                    if events > 0 and self._owned_reflections is not None:
                        self._owned_reflections += events
                        self._reflection_paths.add(rel)

    def reflection_owners(self, total: int) -> list[str]:
        if self._reflection_start is not None or self._owned_reflections != total or self.collection_errors:
            return []
        return sorted(self._reflection_paths)


def _filter_ignored_collect_paths(
    paths: list[str],
    raw_init_paths: list[Any],
    session: Any,
    py_config: Any,
    project_root: Path,
) -> list[str]:
    """Filter non-explicit unit paths via pytest's own `pytest_ignore_collect` hook chain.

    Because `pyrn` passes discovered file paths explicitly to `session.perform_collect`, pytest
    marks them as `isinitpath(...) == True` and skips `Dir.collect`'s `pytest_ignore_collect`
    check (bypassing dynamic `conftest.py` `collect_ignore` / `collect_ignore_glob`, custom
    `pytest_ignore_collect` hooks, and `--ignore` / `--ignore-glob` options). Evaluating the
    same hook chain from `project_root` down to each non-initpath target preserves pytest's
    exact semantics while keeping explicit user CLI targets exempt.
    """
    root_abs = Path(os.path.abspath(str(project_root)))
    root_norm = os.path.normcase(os.path.normpath(str(root_abs)))

    init_exact: set[str] = set()
    init_with_parents: set[str] = set()

    def _record_init(p: Path) -> None:
        norm = os.path.normcase(os.path.normpath(os.path.abspath(str(p))))
        init_exact.add(norm)
        cur = norm
        while cur and cur not in init_with_parents:
            init_with_parents.add(cur)
            parent = os.path.dirname(cur)
            if parent == cur:
                break
            cur = parent

    if raw_init_paths:
        for raw_entry in raw_init_paths:
            entry = str(raw_entry).split("::", 1)[0]
            if not entry:
                continue
            ep = Path(entry)
            _record_init(ep if ep.is_absolute() else (root_abs / ep))
    else:
        testpaths = py_config.getini("testpaths") or ()
        matched_any = False
        for raw_pat in testpaths:
            pat = str(raw_pat)
            if not pat:
                continue
            pp = Path(pat)
            if pp.is_absolute():
                if pp.exists():
                    _record_init(pp)
                    matched_any = True
                continue
            try:
                for matched in root_abs.glob(pat):
                    _record_init(matched)
                    matched_any = True
            except (OSError, ValueError, NotImplementedError):
                cand_tp = root_abs / pp
                if cand_tp.exists():
                    _record_init(cand_tp)
                    matched_any = True
        if not matched_any:
            _record_init(root_abs)

    pm = py_config.pluginmanager
    load_conftests = getattr(pm, "_loadconftestmodules", None)
    importmode = py_config.getoption("importmode")
    conf_rootpath = py_config.rootpath
    try:
        consider_ns_pkgs = bool(py_config.getini("consider_namespace_packages"))
    except ValueError:
        consider_ns_pkgs = False

    def _hookproxy_for_parent(parent_dir: Path) -> Any:
        if load_conftests is not None:
            try:
                load_conftests(
                    parent_dir,
                    importmode,
                    conf_rootpath,
                    consider_namespace_packages=consider_ns_pkgs,
                )
            except TypeError:
                load_conftests(parent_dir, importmode, conf_rootpath)
        return session.gethookproxy(parent_dir)

    dir_ignored_cache: dict[str, bool] = {}
    kept: list[str] = []

    for raw_p in paths:
        file_part = str(raw_p).split("::", 1)[0]
        if not file_part:
            kept.append(raw_p)
            continue
        p_obj = Path(file_part)
        abs_p = Path(
            os.path.abspath(str(p_obj if p_obj.is_absolute() else (root_abs / p_obj)))
        )
        if not abs_p.exists():
            kept.append(raw_p)
            continue

        chain: list[Path] = [abs_p]
        if os.path.normcase(os.path.normpath(str(abs_p))) != root_norm:
            for parent in abs_p.parents:
                p_norm = os.path.normcase(os.path.normpath(str(parent)))
                if p_norm == root_norm:
                    chain.insert(0, parent)
                    break
                if not pm._is_in_confcutdir(parent):
                    break
                chain.insert(0, parent)

        ignored = False
        last_is_file = abs_p.is_file()
        for idx in range(1, len(chain)):
            cand = chain[idx]
            cand_norm = os.path.normcase(os.path.normpath(str(cand)))
            if idx == len(chain) - 1 and last_is_file:
                if cand_norm in init_exact:
                    break
                ihook = _hookproxy_for_parent(cand.parent)
                if ihook.pytest_ignore_collect(collection_path=cand, config=py_config):
                    ignored = True
                    break
            else:
                if cand_norm in init_with_parents:
                    continue
                cached = dir_ignored_cache.get(cand_norm)
                if cached is None:
                    ihook = _hookproxy_for_parent(cand.parent)
                    cached = bool(
                        ihook.pytest_ignore_collect(collection_path=cand, config=py_config)
                    )
                    dir_ignored_cache[cand_norm] = cached
                if cached:
                    ignored = True
                    break
        if not ignored:
            kept.append(raw_p)

    return kept


def _logfire_completion_disabled(
    impl: Any, config: Any, trusted_getoption: tuple[Any, Any, Any] | None
) -> bool:
    """Verify Logfire's early return for an explicit --no-logfire."""
    from argparse import Namespace
    from dis import get_instructions
    from inspect import getattr_static
    from itertools import islice

    from _pytest.config import Config
    from _pytest.config.argparsing import Parser

    fn = impl.function
    plugin = sys.modules.get("logfire._internal.integrations.pytest")
    if (
        type(plugin) is not ModuleType
        or impl.plugin is not plugin
        or type(fn) is not FunctionType
        or type(config) is not Config
    ):
        return False
    bindings = vars(plugin)
    if any(type(key) is not str for key in bindings):
        return False
    enabled = bindings.get("_is_enabled")
    options = getattr_static(config, "option", None)
    getoption = getattr_static(config, "getoption", None)
    if (
        bindings.get("pytest_sessionfinish") is not fn
        or type(enabled) is not FunctionType
        or fn.__globals__ is not bindings
        or enabled.__globals__ is not bindings
        or trusted_getoption is None
        or trusted_getoption[1] is None
        or Config.__getattribute__ is not object.__getattribute__
        or getoption is not trusted_getoption[0]
        or getattr_static(Config, "getoption", None) is not getoption
        or getoption.__code__ is not trusted_getoption[1]
        or "getattr" in getoption.__globals__
        or getoption.__builtins__.get("getattr") is not trusted_getoption[2]
        or type(options) is not Namespace
        or Namespace.__getattribute__ is not object.__getattribute__
        or any(type(key) is not str for key in vars(options))
        or vars(options).get("no_logfire") is not True
    ):
        return False

    # Pytest 9.1 moved the spelling-to-destination mapping to Parser.
    parser = getattr_static(config, "_parser", None)
    if type(parser) is not Parser or Parser.__getattribute__ is not object.__getattribute__:
        return False
    lookup_names = trusted_getoption[1].co_names
    if "_arg2dest" in lookup_names and "_opt2dest" not in lookup_names:
        dest = getattr_static(config, "_arg2dest", None)
    elif "_arg2dest" not in lookup_names and "_opt2dest" in lookup_names:
        dest_owner = parser if "_parser" in lookup_names else config
        dest = getattr_static(dest_owner, "_opt2dest", None)
    else:
        return False
    if type(dest) is not dict or any(type(key) is not str for key in dest):
        return False
    name = dest.get("--no-logfire")
    if type(name) is not str or name != "no_logfire":
        return False

    # Check the live early-return branches. Installed hooks with the same name
    # may have different behavior, and test code can replace either function.
    def disabled_guard(config):
        if config.getoption("--no-logfire", default=False):
            return False
        return True

    def finish_guard(session, exitstatus):
        if not _is_enabled(session.config):  # noqa: F821
            return
        return exitstatus

    for actual, expected in ((enabled, disabled_guard), (fn, finish_guard)):
        code = actual.__code__
        if code.co_argcount != expected.__code__.co_argcount or code.co_kwonlyargcount:
            return False
        if any(type(name) is not str for name in code.co_names + code.co_varnames):
            return False
        # dis formats constants. Restrict the inspected code to normal scalar
        # constants and keyword-name tuples before asking it to disassemble.
        if any(
            type(value) not in (str, int, float, bool, type(None))
            and not (type(value) is tuple and all(type(name) is str for name in value))
            for value in code.co_consts
        ):
            return False
        prefix = []
        for instruction in get_instructions(expected):
            prefix.append((instruction.opname, type(instruction.argval), instruction.argval))
            if instruction.opname.startswith("RETURN_"):
                break
        if prefix != [
            (instruction.opname, type(instruction.argval), instruction.argval)
            for instruction in islice(get_instructions(actual), len(prefix))
        ]:
            return False
    return True


def _inline_snapshot_completion_guard() -> Any:
    """Recognize inline-snapshot 0.37.0's explicitly disabled reporting path."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None

    import _thread
    from abc import ABCMeta
    from argparse import Namespace
    from hashlib import sha256
    from inspect import getattr_static
    from io import TextIOWrapper
    from marshal import dumps
    from _queue import SimpleQueue
    from tempfile import TemporaryDirectory
    from threading import Thread
    from types import MemberDescriptorType

    from _pytest.capture import CaptureManager, FDCapture, MultiCapture, SysCapture
    from _pytest.config import Config, ExitCode, PytestPluginManager
    from _pytest.config.argparsing import Parser

    thread_count, thread_identity, current_frames = _thread._count, _thread.get_ident, sys._current_frames
    sleep = time.sleep
    if not all(
        type(fn) is BuiltinFunctionType and fn.__self__ is owner and fn.__name__ == name
        for fn, owner, name in (
            (thread_count, _thread, "_count"), (thread_identity, _thread, "get_ident"),
            (current_frames, sys, "_current_frames"), (sleep, time, "sleep"),
        )
    ):
        return None

    # CPython 3.12 code from inline-snapshot 0.37.0, Rich 14.3.2, pytest 9.1.1,
    # and pluggy 1.6.0. These checks include live code replacements.
    code_digests = {
        "snapshot_finish": "5f89b9bb03cca362c87fc9fe6f3655de669b9dee71f5fd87144d870506b2ff67",
        "snapshot_unconfigure": "f0b827b1b4096a3bdafeac24637617e7b6acab1d4ef7452a0c7fbeebfe54ed2c",
        "snapshot_report": "9e41a5b3b5a2e04c469111b6a50431e484dadcaf05a06d17eec8b74e3a57abb1",
        "snapshot_report_rewritten": "b82b25bd3fe7de635396baaf4ae648f97bb45c4c6cd5a49da65105cfea57565e",
        "snapshot_call_once": "6e0b53fecdb384e3dd4b6f53729e29fb126a8eea435c2ca045ff62c66295a4d1",
        "snapshot_state": "e73956730c941e1146bab89a63efcf07647e0350b7185d8d27db872f06908821",
        "snapshot_leave": "19022a550c818a6139efc58e541401a4edd8a70416227eaf9e47af6f98a3d483",
        "rich_console": "e0f6e24a7b886a7b798a234bc2236eb27a0d4004a75c9f61e0b526d7708b9a7e",
        "fd_suspend": "d72d4b6e9ac2ba5760d0c283b59de0b2a7a36f51091479e820837fcc610a6032",
        "fd_resume": "11eff39828da4a8f2d522c486dff83679f03307fe230691a6a9dc6a0e6ca2966",
        "fd_assert_state": "0362a8a3e809cd7dc4784567aef10b6434a3f76b9d0f1696b86636e12952c0c7",
        "sys_suspend": "7301acba2647e0f8f1456f45f9f0c5dc7f9a96e31aa98f98fb3f18f1666241b5",
        "sys_resume": "4bef70a27d467b5b6c365d075afdba272cedbeb53f92b6f212db91ec1ae4a0b5",
        "sys_assert_state": "61d8de629b176fb4022bb4904ace8f21e6ff44ad7f97874fb5ef41c2990f8708",
        "getoption": "48848a1f81757f7e5bdf4a6178a23efe691986876f1bf9866522c73feb5c1ec4",
        "get_plugin": "d0a239e18722d97af0e884f06ac1262bcb85c19204602af429eb25302991a791",
        "getplugin": "46780d04ede8d85585c29de0d223e48d40cf050c51ac456dbfa656a538b41022",
        # Wait loops and exit paths from CPython 3.12.15 and Trio 0.32.0.
        "thread_pool_worker": "3f072ce748e3ec43bea8138872b03e17c31f24dac3d567b02de6a7dfead03c12",
        "trio_thread_worker": _TRIO_WORKER_CODE_DIGEST,
        "thread_run": "84fa1c2fec561534e9ad53b11e3f652997f200af5d0086d19b75e47206403dc7",
        "thread_bootstrap": "943239ea3b5fd8f9e402a28201608a8f84b563d096e083e607604ad57b8694e1",
        "thread_bootstrap_inner": "c8b9216fd7781cd840702c779a01110219f0205de49e8bef7cff72072365479f",
        "thread_delete": "32a69099d456e081aaa3fba1be49e1d396500cd489f579005df0d475398f0ae0",
        "temporary_directory_cleanup": "f01da8e53bc95c153b3fe0508e75c8ba85b4037a74622e09e80870d99cd918b9",
    }
    cache: dict[int, tuple[CodeType, str]] = {}

    def normalized(code: CodeType) -> CodeType:
        return code.replace(co_filename="", co_consts=tuple(
            normalized(value) if type(value) is CodeType else value for value in code.co_consts
        ))

    def matches(fn: Any, expected: str, bindings: dict[str, Any] | None = None) -> bool:
        if type(fn) is not FunctionType or (bindings is not None and fn.__globals__ is not bindings):
            return False
        code = fn.__code__
        key = id(code)
        if key not in cache:
            cache[key] = (code, sha256(dumps(normalized(code), 2)).hexdigest())
        return cache[key][1] == code_digests[expected]

    def namespace(module_name: str) -> dict[str, Any]:
        module = sys.modules.get(module_name)
        if type(module) is not ModuleType:
            return {}
        data = vars(module)
        return data if all(type(key) is str for key in data) else {}

    def stock_instance(value: Any, cls: Any) -> bool:
        return type(cls) in (type, ABCMeta) and type(value) is cls and cls.__getattribute__ is object.__getattribute__

    def frame_matches(frame: Any, fn: Any, code_name: str) -> bool:
        return frame is not None and matches(fn, code_name) and frame.f_code is fn.__code__

    def slot(owner: type, instance: Any, name: str) -> Any:
        member = getattr_static(owner, name)
        if type(member) is not MemberDescriptorType or member.__objclass__ is not owner:
            raise ValueError("unexpected slot descriptor")
        return member.__get__(instance, owner)

    def thread_parked(frame: Any) -> bool:
        thread_run = frame.f_back
        if (
            not frame_matches(thread_run, getattr_static(Thread, "run"), "thread_run")
            or thread_run.f_lasti != 100
            or not stock_instance(thread_run.f_locals.get("self"), Thread)
            or Thread.__delattr__ is not object.__delattr__
        ):
            return False
        bootstrap = thread_run.f_back
        if (
            not frame_matches(bootstrap, getattr_static(Thread, "_bootstrap_inner"), "thread_bootstrap_inner")
            or not frame_matches(bootstrap.f_back, getattr_static(Thread, "_bootstrap"), "thread_bootstrap")
            or not matches(getattr_static(Thread, "_delete"), "thread_delete")
        ):
            return False

        thread_pool = namespace("concurrent.futures.thread")
        if frame_matches(frame, thread_pool.get("_worker"), "thread_pool_worker") and frame.f_lasti == 490:
            queue = frame.f_locals.get("work_queue")
            return type(queue) is SimpleQueue and queue.empty()

        trio_cache = namespace("trio._core._thread_cache")
        worker = frame.f_locals.get("self")
        worker_type = trio_cache.get("WorkerThread")
        if (
            not stock_instance(worker, worker_type)
            or not frame_matches(frame, getattr_static(worker_type, "_work"), "trio_thread_worker")
            or frame.f_lasti != _TRIO_LOCK_WAIT_OFFSET or worker_type.__hash__ is not object.__hash__
            or worker_type.__eq__ is not object.__eq__
            or getattr_static(worker_type, "__del__", None) is not None
        ):
            return False
        lock = slot(worker_type, worker, "_worker_lock")
        cache_owner = slot(worker_type, worker, "_thread_cache")
        cache_type = trio_cache.get("ThreadCache")
        if not stock_instance(cache_owner, cache_type):
            return False
        idle = slot(cache_type, cache_owner, "_idle_workers")
        return (
            type(lock) is _thread.LockType and lock.locked()
            and slot(worker_type, worker, "_job") is None
            and type(idle) is dict and all(type(thread) is worker_type and item is None
                                          for thread, item in idle.items())
            and any(thread is worker for thread in idle)
        )

    def other_threads_idle() -> bool:
        count = thread_count()
        if count == 0:
            return True
        frames = current_frames()
        frames.pop(thread_identity(), None)
        return len(frames) == count and all(thread_parked(frame) for frame in frames.values())

    def anyio_handoff_pending() -> bool:
        # A scheduling hint only. Do not inspect the queue or any frame locals,
        # or keep a reference to the thread's frames while it exits.
        if not thread_count() or _UNVERIFIED_AUDIT_CALLBACK or type(sys.modules) is not dict:
            return False
        if any(type(key) is not str for key in sys.modules):
            return False

        def method(module: str, owner: str, name: str) -> CodeType | None:
            cls = namespace(module).get(owner)
            fn = vars(cls).get(name) if type(cls) is type else None
            return fn.__code__ if type(fn) is FunctionType else None

        run = method("anyio._backends._asyncio", "WorkerThread", "run")
        if run is None:
            return False
        get = method("queue", "Queue", "get")
        wait = method("threading", "Condition", "wait")
        notify = method("asyncio.base_events", "BaseEventLoop", "call_soon_threadsafe")
        wake = method("asyncio.selector_events", "BaseSelectorEventLoop", "_write_to_self")
        frames = current_frames()
        frames.pop(thread_identity(), None)
        for top in frames.values():
            caller = top.f_back
            if caller is None or caller.f_back is None or caller.f_back.f_code is not run:
                continue
            if (top.f_code is wait and caller.f_code is get) or (
                top.f_code is wake and caller.f_code is notify
            ):
                return True
        return False

    def yield_for_shutdown() -> None:
        # Loop teardown can race with the last result notification or with
        # consuming the stop signal. A live worker still fails other_threads_idle.
        if anyio_handoff_pending():
            sleep(0.001)

    def stock_input_capture(config: Any) -> bool:
        manager = getattr_static(config, "pluginmanager")
        if (
            not stock_instance(manager, PytestPluginManager)
            or not matches(getattr_static(manager, "get_plugin"), "get_plugin")
            or not matches(getattr_static(manager, "getplugin"), "getplugin")
        ):
            return False
        plugins = getattr_static(manager, "_name2plugin")
        if type(plugins) is not dict or any(type(key) is not str for key in plugins):
            return False
        capture = plugins.get("capturemanager")
        if capture is None:
            return True
        if not stock_instance(capture, CaptureManager):
            return False
        captures = getattr_static(capture, "_global_capturing")
        if captures is None:
            return True
        if not stock_instance(captures, MultiCapture):
            return False
        input_capture = getattr_static(captures, "in_")
        if input_capture is None:
            return True
        if stock_instance(input_capture, FDCapture):
            if not (
                matches(getattr_static(input_capture, "suspend"), "fd_suspend")
                and matches(getattr_static(input_capture, "resume"), "fd_resume")
                and matches(getattr_static(input_capture, "_assert_state"), "fd_assert_state")
            ):
                return False
            input_capture = getattr_static(input_capture, "syscapture")
        return (
            stock_instance(input_capture, SysCapture)
            and matches(getattr_static(input_capture, "suspend"), "sys_suspend")
            and matches(getattr_static(input_capture, "resume"), "sys_resume")
            and matches(getattr_static(input_capture, "_assert_state"), "sys_assert_state")
        )

    def check(impl: Any, config: Any, trusted_getoption: tuple[Any, Any, Any]) -> bool:
        if (
            not other_threads_idle() or type(sys.stdout) not in (TextIOWrapper, _DevNullStream)
            or not stock_instance(config, Config)
        ):
            return False
        option = getattr_static(config, "option")
        getoption = getattr_static(config, "getoption")
        profile = getattr_static(option, "inline_snapshot", None)
        color = getattr_static(option, "color", None)
        parser = getattr_static(config, "_parser")
        if (
            not stock_instance(option, Namespace)
            or type(profile) is not str or profile != "disable"
            or type(color) is not str or color not in ("yes", "no", "auto")
            or not stock_instance(parser, Parser)
            or getoption is not trusted_getoption[0]
            or getoption.__code__ is not trusted_getoption[1]
            or not matches(getoption, "getoption")
            or "getattr" in getoption.__globals__
            or getoption.__builtins__.get("getattr") is not trusted_getoption[2]
        ):
            return False
        destinations = getattr_static(parser, "_opt2dest")
        if type(destinations) is not dict or any(type(key) is not str for key in destinations):
            return False
        color_dest = destinations.get("color", "color")
        if type(color_dest) is not str or color_dest != "color":
            return False

        hooks = namespace("inline_snapshot.pytest_plugin")
        reports = namespace("inline_snapshot._core._snapshot_session")
        states = namespace("inline_snapshot._core._global_state")
        console = namespace("rich.console").get("Console")
        plugin, finish = impl.plugin, impl.function
        if (
            not stock_instance(plugin, hooks.get("InlineSnapshotPlugin"))
            or type(finish) is not MethodType or finish.__self__ is not plugin
            or finish.__func__ is not getattr_static(plugin, "pytest_sessionfinish")
            or not matches(finish.__func__, "snapshot_finish", hooks)
            or not matches(getattr_static(plugin, "pytest_unconfigure"), "snapshot_unconfigure", hooks)
            or any(type(getattr_static(plugin, name)) is not bool for name in (
                "test_failed", "test_selection", "trim_explicitly_requested",
            ))
            or type(hooks.get("pytest")) is not ModuleType
            or vars(hooks["pytest"]).get("ExitCode") is not ExitCode
            or hooks.get("leave_snapshot_context") is not states.get("leave_snapshot_context")
            or not matches(states.get("leave_snapshot_context"), "snapshot_leave", states)
            or type(console) is not type or hooks.get("Console") is not console
            or not matches(getattr_static(console, "__init__"), "rich_console")
        ):
            return False

        snapshot = getattr_static(plugin, "session")
        report = getattr_static(snapshot, "show_report", None)
        if (
            not stock_instance(snapshot, reports.get("SnapshotSession"))
            or getattr_static(snapshot, "configured") is not True
            or not (
                matches(report, "snapshot_report", reports)
                or matches(report, "snapshot_report_rewritten", reports)
            )
            or not matches(reports.get("call_once"), "snapshot_call_once", reports)
            or reports.get("state") is not states.get("state")
            or not matches(states.get("state"), "snapshot_state", states)
        ):
            return False
        state = states.get("_current")
        if not stock_instance(state, states.get("State")):
            return False
        flags = getattr_static(state, "flags")
        previous_states = states.get("_latest_global_states")
        temporary = getattr_static(state, "tmp_dir")
        return (
            getattr_static(state, "active") is False
            and getattr_static(state, "disable_reason") is None
            and type(flags) is set and all(type(flag) is str for flag in flags) and flags == {"disable"}
            and type(previous_states) is list and bool(previous_states)
            and stock_instance(previous_states[-1], states.get("State"))
            and stock_instance(temporary, TemporaryDirectory)
            and "cleanup" not in vars(temporary)
            and matches(getattr_static(temporary, "cleanup"), "temporary_directory_cleanup")
            and stock_input_capture(config)
        )

    return check, yield_for_shutdown


def _stock_workspace_config_read(trusted_pytest_dir: str, trusted_site_dirs: tuple[str, ...]) -> Any:
    """Pin the direct pathlib read made by pytest's startup configuration loader."""
    if not any(_is_under_dir(trusted_pytest_dir, directory) for directory in trusted_site_dirs):
        return None
    try:
        from _pytest.config import findpaths

        expected = os.path.normcase(os.path.join(trusted_pytest_dir, "config", "findpaths.py"))

        def stock(name: str) -> CodeType:
            fn = vars(findpaths)[name]
            if (
                type(fn) is not FunctionType or fn.__globals__ is not vars(findpaths)
                or fn.__qualname__ != name
                or os.path.normcase(os.path.realpath(fn.__code__.co_filename)) != expected
            ):
                raise ValueError(name)
            return fn.__code__

        locate = stock("locate_config")
        determine = stock("determine_setup")
        loaders = (
            (stock("_parse_toml_file"), stock("_load_pyproject_toml"))
            if "_load_pyproject_toml" in vars(findpaths)
            else (stock("load_config_dict_from_file"),)
        )
        get_frame = sys._getframe
        if type(get_frame) is not BuiltinFunctionType or get_frame.__self__ is not sys:
            return None
        path_open = Path.open.__code__
        readers = tuple(
            fn.__code__ for cls in Path.__mro__
            if type(fn := vars(cls).get("read_text")) is FunctionType
            and fn.__module__.split(".")[0] == "pathlib"
        )
    except Exception:
        return None

    def check() -> bool:
        try:
            frame = get_frame(2)  # check -> audit hook -> open
            if frame.f_code is not path_open:
                return False
            frame = frame.f_back
            if frame is None or not any(frame.f_code is code for code in readers):
                return False
            while frame is not None and any(frame.f_code is code for code in readers):
                frame = frame.f_back
            for code in loaders:
                if frame is None or frame.f_code is not code:
                    return False
                frame = frame.f_back
            if frame is not None and frame.f_code is locate:
                frame = frame.f_back
            return frame is not None and frame.f_code is determine
        except Exception:
            return False

    return check


def _stock_direct_param_guard(trusted_pytest_dir: str, trusted_site_dirs: tuple[str, ...]) -> Any:
    """Pin pytest's direct-param implementation before loading project plugins."""
    if not any(_is_under_dir(trusted_pytest_dir, directory) for directory in trusted_site_dirs):
        return None
    try:
        from inspect import getattr_static as attr

        from _pytest import fixtures, python
        from _pytest.fixtures import FuncFixtureInfo, SubRequest, TopRequest
        from _pytest.python import DirectParamFixtureDef, Function
        from _pytest.scope import Scope

        # pytest 9.2 deprecated the CallSpec2 alias. Avoid triggering its
        # module-level deprecation warning before project filters are installed.
        call_spec_type = vars(python).get("CallSpec") or vars(python).get("CallSpec2")

        def stock(module: Any, name: str, source: str) -> Any:
            fn = vars(module)[name]
            expected = os.path.normcase(os.path.join(trusted_pytest_dir, source))
            if (
                type(module) is not ModuleType or type(fn) is not FunctionType
                or fn.__globals__ is not vars(module) or fn.__qualname__ != name
                or os.path.normcase(os.path.realpath(fn.__code__.co_filename)) != expected
            ):
                raise ValueError(name)
            return fn

        direct = stock(python, "get_direct_param_fixture_func", "python.py")
        code = direct.__code__
        call = stock(fixtures, "call_fixture_func", "fixtures.py").__code__
        setup = stock(fixtures, "pytest_fixture_setup", "fixtures.py").__code__
        definitions = FuncFixtureInfo.name2fixturedefs
        arguments = FuncFixtureInfo.argnames
        scope = Scope.Function
        get_frame = sys._getframe
        if (
            type(get_frame) is not BuiltinFunctionType or get_frame.__self__ is not sys
            or get_frame.__name__ != "_getframe" or code.co_varnames != ("request",)
            or code.co_names != ("param",) or type(definitions) is not MemberDescriptorType
            or type(arguments) is not MemberDescriptorType
        ):
            return None
    except Exception:
        return None

    def begin(item: Any) -> Any:
        if type(item) is not Function or type(spec := attr(item, "callspec", None)) is not call_spec_type:
            return None
        info = attr(item, "_fixtureinfo")
        if type(info) is not FuncFixtureInfo:
            return None
        defs = definitions.__get__(info)
        args = arguments.__get__(info)
        params, scopes = attr(spec, "params"), attr(spec, "_arg2scope")
        if (
            type(args) is not tuple or any(type(key) is not str for key in args)
            or any(type(d) is not dict or any(type(key) is not str for key in d) for d in (defs, params, scopes))
        ):
            return None

        def valid(name: str, fixture: Any) -> bool:
            choices = defs.get(name)
            return (
                sys.modules.get("_pytest.python") is python
                and vars(python).get("get_direct_param_fixture_func") is direct
                and direct.__code__ is code and attr(item, "callspec") is spec
                and attr(item, "_fixtureinfo") is info and definitions.__get__(info) is defs
                and attr(spec, "params") is params and attr(spec, "_arg2scope") is scopes
                and name in params and scopes.get(name) is scope
                and type(choices) is list and len(choices) == 1 and choices[0] is fixture
                and type(fixture) is DirectParamFixtureDef and attr(fixture, "func") is direct
                and attr(fixture, "_scope") is scope and attr(fixture, "params") is None
                and type(arg := attr(fixture, "argname")) is str and arg == name
                and type(deps := attr(fixture, "argnames")) is tuple and len(deps) == 1
                and type(deps[0]) is str and deps[0] == "request"
            )

        candidates = {
            name: choices[0] for name in args
            if type(choices := defs.get(name)) is list and len(choices) == 1 and valid(name, choices[0])
        }
        if not candidates:
            return None
        observed: dict[str, Any] = {}

        def returned(value: Any) -> None:
            # A callspec alone also describes indirect fixtures. Require the real
            # fixture call on this item's setup stack, never a cache or fast-path hit.
            frame = get_frame(2)
            caller = frame.f_back
            owner = caller.f_back
            request = frame.f_locals["request"]
            name = attr(request, "fixturename")
            if type(name) is not str or name not in candidates:
                return
            fixture = candidates[name]
            if (
                frame.f_code is code and frame.f_globals is vars(python)
                and caller.f_code is call and caller.f_locals.get("fixturefunc") is direct
                and caller.f_locals.get("request") is request and owner.f_code is setup
                and owner.f_locals.get("fixturedef") is fixture and owner.f_locals.get("request") is request
                and type(request) is SubRequest and attr(request, "_pyfuncitem") is item
                and attr(request, "_fixturedef") is fixture and attr(request, "_scope_field") is scope
                and attr(request, "_arg2fixturedefs") is defs and type(parent := attr(item, "_request")) is TopRequest
                and attr(request, "_parent_request") is parent and valid(name, fixture)
                and value is attr(request, "param") and value is params[name] and name not in observed
            ):
                observed[name] = value
            else:
                candidates.pop(name)

        def finish() -> list[str]:
            return sorted(name for name in observed if name in candidates and valid(name, candidates[name]))

        return returned, finish, observed

    return code, begin


def _stock_tmp_path_teardown_guard() -> Any:
    """Recognize pytest's own tmp_path_factory cleanup without running it."""
    if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
        return None

    from argparse import Namespace
    from functools import partial
    from hashlib import sha256
    from inspect import getattr_static
    from marshal import dumps
    from types import MemberDescriptorType

    from _pytest import setuponly, tmpdir
    from _pytest.config import Config, PytestPluginManager
    from _pytest.fixtures import FixtureDef, FixtureRequest, SubRequest
    from _pytest.main import Session
    from _pytest.nodes import Node
    from _pytest.python import Function

    try:
        from pluggy import HookCaller, HookImpl, HookRelay, PluginManager
    except ImportError:
        return None

    def digest(code: Any) -> str:
        # Omit source locations. Include the exception table and the operand
        # dictionaries so identical instructions with different operands fail closed.
        shape = (
            code.co_code, code.co_consts, code.co_names, code.co_varnames,
            code.co_freevars, code.co_cellvars, code.co_flags,
            code.co_argcount, code.co_posonlyargcount, code.co_kwonlyargcount,
            code.co_exceptiontable,
        )
        return sha256(dumps(shape, 2)).hexdigest()

    try:
        finish = FixtureDef.finish
        post = setuponly.pytest_fixture_post_finalizer
        # pytest 9.1.1: finish returns immediately on cleared fixtures. Its
        # stock execute callback dispatches the post-finalizer hook, and the
        # built-in hook only displays teardown with setup-show enabled.
        if (
            digest(finish.__code__) != "ceaa9306dfd1e1001e17eb9d8088c04f273a1815418b988a2be5308c87d73be9"
            or digest(post.__code__) != "7c02637e74ba4ed7377a0703fa1839c940014ef7c722796e28368d492d0957d6"
        ):
            return None
        post_callback = next(
            code for code in FixtureDef.execute.__code__.co_consts
            if type(code) is CodeType
            and digest(code) == "d6c0c46b07f5aa755e2e237d04c71625e75e46579a28b1a89ee70b4b814cc83f"
        )
        factory = tmpdir.tmp_path_factory._fixture_function
        tmp_path = tmpdir.tmp_path._fixture_function
        finish_code, post_code = finish.__code__, post.__code__
        node_config = Node.config
        node_session = Node.session
        node_path = Node.path
        if any(type(slot) is not MemberDescriptorType for slot in (node_config, node_session, node_path)):
            return None
        path_type = type(Path())
        gethookproxy = Session.gethookproxy
        conftestmodules = PytestPluginManager._getconftestmodules
        dispatch_hook = PluginManager._hookexec
        # Pluggy moved its default dispatcher between internal modules.
        multicall = PluginManager.__init__.__globals__.get("_multicall")
        if type(multicall) is not FunctionType:
            return None
        multicall_code = multicall.__code__
        get_hookimpls = HookCaller.get_hookimpls
        getters = (
            (SubRequest, "node", SubRequest.node),
            (SubRequest, "config", FixtureRequest.config),
            (Session, "ihook", Node.ihook),
            (Session, "gethookproxy", gethookproxy),
            (PytestPluginManager, "_getconftestmodules", conftestmodules),
            (PytestPluginManager, "_hookexec", dispatch_hook),
            (HookCaller, "__call__", HookCaller.__call__),
            (HookCaller, "get_hookimpls", get_hookimpls),
        )
        getter_codes = tuple(
            (method.fget if type(method) is property else method).__code__
            for _, _, method in getters
        )
        trace_setup = _WorkerTracer.end_fixture_setup
        drop_trace = next(
            code for code in trace_setup.__code__.co_consts
            if type(code) is CodeType and code.co_name == "_drop_cached"
        )
    except (AttributeError, StopIteration, TypeError, ValueError):
        return None

    def fixture_finish_args(callback: Any, fixture_func: Any) -> tuple[Any, Any] | None:
        if type(callback) is not partial or callback.args or type(callback.func) is not MethodType:
            return None
        method = callback.func
        fixturedef = method.__self__
        if (
            method.__func__ is not finish
            or type(fixturedef) is not FixtureDef
            or getattr_static(fixturedef, "func", None) is not fixture_func
            or type(callback.keywords) is not dict
            or len(callback.keywords) != 1
        ):
            return None
        (name, request), = callback.keywords.items()
        if (
            type(name) is not str
            or name != "request"
            or type(request) is not SubRequest
            or getattr_static(request, "_fixturedef", None) is not fixturedef
        ):
            return None
        return fixturedef, request

    def is_trace_cleanup(callback: Any, tracer: Any, fixturedef: Any) -> bool:
        if (
            type(callback) is not FunctionType
            or callback.__code__ is not drop_trace
            or callback.__globals__ is not trace_setup.__globals__
            or type(tracer) is not _WorkerTracer
            or _WorkerTracer.__getattribute__ is not object.__getattribute__
            or getattr_static(tracer, "active", False) is not None
        ):
            return False
        closure = callback.__closure__
        defaults = callback.__defaults__
        if (
            closure is None
            or closure[0].cell_contents is not tracer
            or defaults is None
            or len(defaults) != 3
        ):
            return False
        fixture_id, key, frame = defaults
        cache = getattr_static(tracer, "_cached_fixture_caps", None)
        # The worker's cleanup only drops its own captured fixture data when
        # no test is active. Keep dict lookup and disposal free of callbacks.
        return (
            type(fixture_id) is int
            and fixture_id == id(fixturedef)
            and type(key) is tuple
            and all(type(part) is str for part in key)
            and type(cache) is dict
            and all(
                type(entry) is int or (type(entry) is tuple and all(type(part) is str for part in entry))
                for entry in cache
            )
            and type(frame) is dict
            and all(
                type(name) is str
                and type(values) is set
                and all(type(value) is str for value in values)
                for name, values in frame.items()
            )
        )

    def check(session: Any, config: Any, tracer: Any, callback: Any) -> bool:
        try:
            args = fixture_finish_args(callback, factory)
            if args is None or finish.__code__ is not finish_code or post.__code__ is not post_code:
                return False
            fixturedef, request = args
            if type(config) is not Config or Config.__getattribute__ is not object.__getattribute__:
                return False
            pluginmanager = getattr_static(config, "pluginmanager", None)
            hook_relay = getattr_static(config, "hook", None)
            option = getattr_static(config, "option", None)
            item = getattr_static(request, "_pyfuncitem", None)
            if (
                type(session) is not Session
                or type(pluginmanager) is not PytestPluginManager
                or type(hook_relay) is not HookRelay
                or getattr_static(pluginmanager, "hook", None) is not hook_relay
                or type(option) is not Namespace
                or Namespace.__getattribute__ is not object.__getattribute__
                or getattr_static(option, "setupshow", None) is not False
                or getattr_static(request, "_node", None) is not session
                or type(item) is not Function
                or getattr_static(item, "config", None) is not node_config
                or node_config.__get__(item) is not config
                or getattr_static(session, "config", None) is not node_config
                or node_config.__get__(session) is not config
                or getattr_static(session, "session", None) is not node_session
                or node_session.__get__(session) is not session
                or getattr_static(session, "path", None) is not node_path
                or type(node_path.__get__(session)) is not path_type
                or FixtureDef.__getattribute__ is not object.__getattribute__
                or FixtureDef.__setattr__ is not object.__setattr__
                or Function.__getattribute__ is not object.__getattribute__
                or HookCaller.__getattribute__ is not object.__getattribute__
                or HookImpl.__getattribute__ is not object.__getattribute__
                or HookRelay.__getattribute__ is not object.__getattribute__
                or SubRequest.__getattribute__ is not object.__getattribute__
                or Session.__getattribute__ is not object.__getattribute__
                or PytestPluginManager.__getattribute__ is not object.__getattribute__
            ):
                return False
            for (owner, name, method), code in zip(getters, getter_codes):
                if (
                    getattr_static(owner, name, None) is not method
                    or (method.fget if type(method) is property else method).__code__ is not code
                ):
                    return False
            if (
                getattr_static(session, "gethookproxy", None) is not gethookproxy
                or getattr_static(pluginmanager, "_getconftestmodules", None) is not conftestmodules
                or getattr_static(pluginmanager, "_hookexec", None) is not dispatch_hook
                or getattr_static(pluginmanager, "_inner_hookexec", None) is not multicall
                or multicall.__code__ is not multicall_code
            ):
                return False
            post_hook = getattr_static(hook_relay, "pytest_fixture_post_finalizer", None)
            if type(post_hook) is not HookCaller:
                return False
            dispatch = post_hook._hookexec
            if (
                type(dispatch) is not MethodType
                or dispatch.__self__ is not pluginmanager
                or dispatch.__func__ is not dispatch_hook
                or any(
                    type(impl) is not HookImpl or impl.function is not post or impl.plugin is not setuponly
                    for impl in get_hookimpls(post_hook)
                )
            ):
                return False

            value = getattr_static(fixturedef, "cached_result", None)
            current_factory = getattr_static(config, "_tmp_path_factory", None)
            # The config retains the factory when FixtureDef.finish clears its cache.
            if (
                type(current_factory) is not tmpdir.TempPathFactory
                or type(value) is not tuple
                or len(value) != 3
                or value[0] is not current_factory
                or value[1] is not None
                or value[2] is not None
            ):
                return False
            callbacks = getattr_static(fixturedef, "_finalizers", None)
            if type(callbacks) is not list or not callbacks:
                return False
            post_call = callbacks[0]
            if type(post_call) is not FunctionType or post_call.__code__ is not post_callback:
                return False
            closure = post_call.__closure__
            if closure is None or closure[0].cell_contents is not request or closure[1].cell_contents is not fixturedef:
                return False
            for child in callbacks[1:]:
                if is_trace_cleanup(child, tracer, fixturedef):
                    continue
                child_args = fixture_finish_args(child, tmp_path)
                if child_args is None:
                    return False
                child_fixture = child_args[0]
                if getattr_static(child_fixture, "cached_result", False) is not None:
                    return False
            return True
        except (AttributeError, IndexError, TypeError, ValueError):
            return False

    return check


def _stock_logging_registration_snapshot(
    trusted_pytest_dir: str, trusted_site_dirs: tuple[str, ...]
) -> Any:
    """Capture the stock registration callbacks before pytest loads project plugins."""
    if not any(_is_under_dir(trusted_pytest_dir, directory) for directory in trusted_site_dirs):
        return None

    try:
        from _pytest import legacypath
        from _pytest.config import PytestPluginManager
        from _pytest.fixtures import FixtureFunctionDefinition, FixtureManager
        from _pytest.logging import LoggingPlugin
        from _pytest.terminal import TerminalReporter
        from pluggy import HookCaller, HookImpl, HookRelay, PluginManager

        def stock(owner: Any, name: str, relative_source: str) -> tuple[Any, CodeType]:
            fn = getattr(owner, name)
            expected = os.path.normcase(os.path.join(trusted_pytest_dir, relative_source))
            if (
                type(fn) is not FunctionType
                or os.path.normcase(os.path.realpath(fn.__code__.co_filename)) != expected
            ):
                raise ValueError(f"unexpected pytest implementation of {name}")
            return fn, fn.__code__

        fixture_observer = stock(FixtureManager, "pytest_plugin_registered", "fixtures.py")
        parse_factories = stock(FixtureManager, "parsefactories", "fixtures.py")
        terminal_observer = stock(TerminalReporter, "pytest_plugin_registered", "terminal.py")
        legacy_observer = stock(legacypath, "pytest_plugin_registered", "legacypath.py")
        logging_methods = {
            name: stock(LoggingPlugin, name, "logging.py")
            for name in vars(LoggingPlugin)
            if name.startswith("pytest_")
        }
        class_members = dict(vars(LoggingPlugin))
        if any(type(value) is FixtureFunctionDefinition for value in class_members.values()):
            return None
        dispatcher = PluginManager.__init__.__globals__.get("_multicall")
        if type(dispatcher) is not FunctionType:
            return None
        dispatcher_code = dispatcher.__code__
        methods = {
            (owner, name): (fn, fn.__code__)
            for owner, names in (
                (PytestPluginManager, ("register", "parse_hookimpl_opts")),
                (PluginManager, ("register", "unregister", "get_hookcallers", "_hookexec")),
                (HookCaller, ("call_historic", "get_hookimpls")),
            )
            for name in names
            for fn in (getattr(owner, name),)
        }
    except (ImportError, AttributeError, TypeError, ValueError):
        return None

    def same_method(method: Any, definition: tuple[Any, CodeType], owner: Any) -> bool:
        fn, code = definition
        return (
            type(method) is MethodType
            and method.__self__ is owner
            and method.__func__ is fn
            and fn.__code__ is code
        )

    def snapshot(
        config: Any,
        session: Any,
        plugin: Any,
        fixture_parser: tuple[Any, FunctionType, CodeType] | None,
    ) -> tuple[Any, ...] | None:
        manager = config.pluginmanager
        relay = manager.hook
        if (
            type(plugin) is not LoggingPlugin
            or type(manager) is not PytestPluginManager
            or type(relay) is not HookRelay
            or vars(LoggingPlugin).keys() != class_members.keys()
            or any(vars(LoggingPlugin)[name] is not value for name, value in class_members.items())
            or manager._inner_hookexec is not dispatcher
            or dispatcher.__code__ is not dispatcher_code
            or any(
                getattr(owner, name) is not fn or fn.__code__ is not code
                for (owner, name), (fn, code) in methods.items()
            )
        ):
            return None

        registered = relay.pytest_plugin_registered
        if type(registered) is not HookCaller or not same_method(
            registered._hookexec, methods[(PluginManager, "_hookexec")], manager
        ):
            return None
        # The stock fixture parser finds no fixture definitions on LoggingPlugin.
        # The terminal and legacy-path observers have no work for this event.
        for impl in registered.get_hookimpls():
            if type(impl) is not HookImpl:
                return None
            fn, observer = impl.function, impl.plugin
            if type(observer) is FixtureManager and observer is session._fixturemanager:
                parser = observer.parsefactories
                if not same_method(parser, parse_factories, observer):
                    if fixture_parser is None:
                        return None
                    original, wrapper, code = fixture_parser
                    if parser is not wrapper or wrapper.__code__ is not code:
                        return None
                    # The worker's pytest 9.2+ wrapper delegates session-owned
                    # registrations directly to pytest's original parser.
                    captured = dict(zip(
                        code.co_freevars,
                        (cell.cell_contents for cell in wrapper.__closure__ or ()),
                    ))
                    if (
                        captured.get("orig_parsefactories") is not original
                        or captured.get("session") is not session
                        or type(captured.get("saved_session_fdefs")) is not dict
                        or not same_method(original, parse_factories, observer)
                    ):
                        return None
                if not same_method(fn, fixture_observer, observer) or observer.session is not session:
                    return None
            elif type(observer) is TerminalReporter and observer.config is config:
                if not (
                    same_method(fn, terminal_observer, observer)
                    and config.option.traceconfig is False
                ):
                    return None
            elif observer is legacypath:
                if fn is not legacy_observer[0] or fn.__code__ is not legacy_observer[1]:
                    return None
                if manager.get_plugin("pytester") is plugin:
                    return None
            else:
                return None

        order = []
        for hook in manager.get_hookcallers(plugin) or ():
            method = logging_methods.get(hook.name)
            if type(hook) is not HookCaller or method is None:
                return None
            hooks = []
            for impl in hook.get_hookimpls():
                if type(impl) is not HookImpl:
                    return None
                fn = impl.function
                if impl.plugin is plugin:
                    if not same_method(fn, method, plugin):
                        return None
                    # Pluggy recreates the bound method and HookImpl on restore.
                    fn = method[0]
                hooks.append((
                    id(impl.plugin), id(fn), getattr(fn, "__code__", None),
                    impl.plugin_name, impl.argnames, impl.kwargnames,
                    impl.wrapper, impl.hookwrapper, impl.tryfirst, impl.trylast,
                ))
            order.append((hook, tuple(hooks)))
        return tuple(order)

    def safe_snapshot(
        config: Any,
        session: Any,
        plugin: Any,
        fixture_parser: tuple[Any, FunctionType, CodeType] | None = None,
    ) -> tuple[Any, ...] | None:
        try:
            return snapshot(config, session, plugin, fixture_parser)
        except (AttributeError, TypeError, ValueError):
            # Missing or changed pytest internals leave the registration unverified.
            return None

    return safe_snapshot


def _is_benign_session_completion_hook(
    hook_name: str,
    impl: Any,
    py_config: Any,
    trusted_pytest_dir: str | None,
    trusted_site_dirs: tuple[str, ...],
    root_str: str | None,
    root_lower: str | None,
    logfire_is_inactive: Any = None,
    inline_snapshot_is_inactive: Any = None,
) -> bool:
    """Return True only when a completion hook is a verified built-in, display-only, or inactive plugin no-op."""
    import inspect

    fn = impl.function
    module = getattr(fn, "__module__", "") or ""
    if hasattr(fn, "__wrapped__"):
        return False
    if module.startswith("_pytest."):
        if trusted_pytest_dir is None:
            return True
        try:
            src = inspect.getsourcefile(fn) or inspect.getfile(fn)
        except Exception:
            return False
        return bool(src) and _is_under_dir(os.path.realpath(src), trusted_pytest_dir)

    if not trusted_site_dirs:
        return False
    try:
        src = inspect.getsourcefile(fn) or inspect.getfile(fn)
    except Exception:
        return False
    if not src:
        return False
    real_src = os.path.realpath(src)
    if not any(_is_under_dir(real_src, sd) for sd in trusted_site_dirs):
        return False
    if root_str is not None and root_lower is not None:
        if _normalize_repo_rel(real_src, root_str, root_lower) is not None:
            return False

    fn_name = getattr(fn, "__name__", "")
    try:
        if (hook_name, module, fn_name) == (
            "pytest_sessionfinish",
            "inline_snapshot.pytest_plugin",
            "pytest_sessionfinish",
        ):
            return inline_snapshot_is_inactive is not None and inline_snapshot_is_inactive(impl)

        if (hook_name, module, fn_name) == (
            "pytest_sessionfinish",
            "logfire._internal.integrations.pytest",
            "pytest_sessionfinish",
        ):
            return logfire_is_inactive is not None and logfire_is_inactive(impl)

        # pytest-pretty: only records `end_time = perf_counter_ns()` for terminal formatting.
        if (hook_name, module, fn_name) == (
            "pytest_sessionfinish",
            "pytest_pretty",
            "pytest_sessionfinish",
        ):
            return True

        # pytest-examples: prints module-global `summary` only when examples were updated.
        if (hook_name, module, fn_name) == (
            "pytest_terminal_summary",
            "pytest_examples",
            "pytest_terminal_summary",
        ):
            mod_obj = sys.modules.get("pytest_examples")
            return mod_obj is not None and not getattr(mod_obj, "summary", True)

        # pytest-codspeed: writes `.codspeed/results_*.json` only when `is_codspeed_enabled` is True.
        if (hook_name, module, fn_name) == (
            "pytest_sessionfinish",
            "pytest_codspeed.plugin",
            "pytest_sessionfinish",
        ):
            cs_mod = sys.modules.get("pytest_codspeed.plugin")
            get_plugin = getattr(cs_mod, "get_plugin", None)
            if not callable(get_plugin):
                return False
            plugin = get_plugin(py_config)
            return plugin is not None and getattr(plugin, "is_codspeed_enabled", True) is False

        # pytest-run-parallel: returns immediately unless configured worker threads > 1.
        if (hook_name, module, fn_name) == (
            "pytest_terminal_summary",
            "pytest_run_parallel.plugin",
            "pytest_terminal_summary",
        ):
            rp_mod = sys.modules.get("pytest_run_parallel.plugin")
            get_nw = getattr(rp_mod, "get_configured_num_workers", None)
            if not callable(get_nw):
                return False
            nw = get_nw(py_config)
            return isinstance(nw, int) and not isinstance(nw, bool) and nw <= 1

        # pytest-benchmark: `finish()` and `display()` are strict no-ops when zero benchmarks
        # ran, no grouped stats or regressions exist, and either benchmarking is disabled or no
        # save/autosave/json output option is active.
        if module == "pytest_benchmark.plugin" and (
            (hook_name, fn_name)
            in (
                ("pytest_sessionfinish", "pytest_sessionfinish"),
                ("pytest_terminal_summary", "pytest_terminal_summary"),
            )
        ):
            bs = getattr(py_config, "_benchmarksession", None)
            if bs is None:
                return False
            bs_type = type(bs)
            if (
                bs_type.__name__ != "BenchmarkSession"
                or getattr(bs_type, "__module__", "") != "pytest_benchmark.session"
            ):
                return False
            benchmarks = getattr(bs, "benchmarks", None)
            if not isinstance(benchmarks, list) or len(benchmarks) != 0:
                return False
            if getattr(bs, "groups", None) or getattr(bs, "performance_regressions", None):
                return False
            disabled = getattr(bs, "disabled", False) is True
            has_save_output = bool(
                getattr(bs, "save", False)
                or getattr(bs, "autosave", False)
                or getattr(bs, "json", False)
            )
            return disabled or not has_save_output
    except Exception:
        return False

    return False


def _requires_session_finalization(
    py_config: Any,
    trusted_pytest_dir: str | None = None,
    trusted_site_dirs: tuple[str, ...] = (),
    root_str: str | None = None,
    root_lower: str | None = None,
    logfire_is_inactive: Any = None,
    inline_snapshot_is_inactive: Any = None,
) -> bool:
    """Project/plugin completion hooks must finish before a run can be accepted."""
    # TerminalReporter dispatches terminal_summary from its built-in sessionfinish
    # implementation, so custom summary validation must finalize too.
    for hook_name, hook in (
        ("pytest_sessionfinish", py_config.hook.pytest_sessionfinish),
        ("pytest_terminal_summary", py_config.hook.pytest_terminal_summary),
    ):
        for impl in hook.get_hookimpls():
            if not _is_benign_session_completion_hook(
                hook_name,
                impl,
                py_config,
                trusted_pytest_dir,
                trusted_site_dirs,
                root_str,
                root_lower,
                logfire_is_inactive,
                inline_snapshot_is_inactive,
            ):
                return True
    return False


def _make_keepalive_item(session: Any) -> Any:
    """Create a Session-child sentinel item so teardown_exact preserves session fixtures."""
    import pytest

    class _KeepAliveItem(pytest.Item):
        def runtest(self) -> None:
            pass

    return _KeepAliveItem.from_parent(session, name="__pyrn_session_keepalive__")


def _module_source_safe_for_fast_path(mod_path: Path, cache: dict[Path, bool]) -> bool:
    cached = cache.get(mod_path)
    if cached is not None:
        return cached
    try:
        src = mod_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        cache[mod_path] = False
        return False
    safe = not any(tok in src for tok in _UNSAFE_FAST_PATH_MODULE_TOKENS)
    cache[mod_path] = safe
    return safe


def _make_assertion_guard() -> Any:
    """Build once before project startup, only for runs requesting item checks.

    The caller guards the entire read against re-entry and other threads. Reading
    a function's code and defaults itself raises CPython audit events.
    """
    try:
        if sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 12):
            return None
        modules = sys.modules
        if vars(modules["pytest"])["__version__"] != "9.1.1" or _UNVERIFIED_AUDIT_CALLBACK:
            return None
        # Use only already loaded dependencies. Never import a project module,
        # execute the templates, or disassemble and format arbitrary constants.
        rewrite = vars(modules["_pytest.assertion.rewrite"])["rewrite_asserts"]
        native_hash = modules.get("_sha2") or modules["_hashlib"]
        sha256 = vars(native_hash)["sha256" if "_sha2" in modules else "openssl_sha256"]
        bindings = vars(modules["builtins"])
        if (
            type(sha256) is not BuiltinFunctionType or sha256.__self__ is not native_hash
            or type(isinstance) is not BuiltinFunctionType or isinstance.__self__ is not modules["builtins"]
            or isinstance.__name__ != "isinstance" or str is not type("")
        ):
            return None
        source = (
            b"def check_call():\n    assert guard_target()\n"
            b"def check_type():\n    assert isinstance(guard_target.guard_attr, str)\n"
            b"def compare():\n    return left == right\n"
        )
        path = "<pyrn item templates>"
        tree = compile(source, path, "exec", vars(modules["ast"])["PyCF_ONLY_AST"], dont_inherit=True)
        rewrite(tree, source, path)
        compiled = compile(tree, path, "exec", dont_inherit=True)
        call, check_type, compare = (c for c in compiled.co_consts if type(c) is CodeType)
    except Exception:
        return None

    native_type, text, mapping, sequence = type, type(""), type({}), type(())
    binary = native_type(b"")
    native_all, length, native_repr = all, len, repr
    function, module, predicate = FunctionType, ModuleType, isinstance
    module_dict = vars(module)["__dict__"].__get__
    descriptors = frozenset(vars(module)) | frozenset(vars(object))
    reject, error = ValueError, Exception

    def plain(d):
        # A non-string key with a colliding hash could run equality on lookup.
        if native_type(d) is not mapping or length(d) > 4096 or not native_all(
            native_type(k) is text for k in d
        ):
            raise reject
        return d

    def string(value):
        if native_type(value) is not text or length(value) > 4096:
            raise reject
        return value

    def body(fn):
        if (
            native_type(fn) is not function or fn.__builtins__ is not bindings
            or fn.__closure__ is not None or fn.__defaults__ is not None
            or fn.__kwdefaults__ is not None or plain(fn.__dict__)
        ):
            raise reject
        code = fn.__code__
        if (
            native_type(code.co_names) is not sequence or native_type(code.co_consts) is not sequence
            or native_type(code.co_code) is not binary or native_type(code.co_linetable) is not binary
            or native_type(code.co_exceptiontable) is not binary
            or code.co_argcount or code.co_kwonlyargcount or code.co_posonlyargcount
            or code.co_freevars or code.co_cellvars or code.co_exceptiontable
            or code.co_flags not in (call.co_flags, call.co_flags | 0x1000000)  # future annotations
            or length(code.co_code) > 1024 or length(code.co_linetable) > 4096
            or length(code.co_names) > 32 or length(code.co_varnames) > 8
            or length(code.co_consts) > 32
        ):
            raise reject
        for name in (*code.co_names, *code.co_varnames):
            string(name)
        for value in code.co_consts:
            if native_type(value) is sequence:
                if length(value) > 8:
                    raise reject
                for name in value:
                    string(name)
            elif value is not None:
                string(value)
        scope = plain(fn.__globals__)
        if (
            string(fn.__module__) != string(scope["__name__"])
            or string(fn.__qualname__) != string(code.co_qualname)
            or string(fn.__name__) != string(code.co_name)
        ):
            raise reject
        identity = (
            fn.__module__, fn.__name__, fn.__qualname__, string(code.co_filename),
            code.co_firstlineno, code.co_linetable, code.co_flags, code.co_code,
            code.co_names, code.co_consts,
        )
        return code, scope, identity

    def matches(code, template):
        return (
            code.co_code == template.co_code and code.co_stacksize == template.co_stacksize
            and code.co_varnames == template.co_varnames and code.co_nlocals == template.co_nlocals
        )

    def guard(fn):
        try:
            if not _AUDIT_HOOK_INSTALLED or _UNVERIFIED_AUDIT_CALLBACK:
                return None
            code, scope, identity = body(fn)
            names = code.co_names
            target = names[0]
            if matches(code, call) and names[1:] == call.co_names[1:]:
                helper, values, other = body(scope[target])
                if (
                    not matches(helper, compare) or length(helper.co_names) != 2
                    or length(helper.co_consts) != 1 or native_type(helper.co_consts[0]) is sequence
                ):
                    return None
                left, right = helper.co_names
                inputs = (other, string(values[left]), string(values[right]))
                if inputs[1] != inputs[2]:
                    return None
                template, field = call, ""
            elif matches(code, check_type) and names[2:] == check_type.co_names[2:]:
                owner, field = scope[target], names[1]
                if (
                    native_type(owner) is not module or field in descriptors
                    or "str" in scope or "isinstance" in scope
                    or plain(bindings)["isinstance"] is not predicate or bindings["str"] is not text
                ):
                    return None
                values = plain(module_dict(owner))
                inputs = (string(values["__name__"]), string(values[field]))
                template = check_type
            else:
                return None
            constants = sequence(
                c.replace("guard_attr", field).replace("guard_target", target)
                if native_type(c) is text else c for c in template.co_consts
            )
            if code.co_consts != constants or _UNVERIFIED_AUDIT_CALLBACK:
                return None
            payload = native_repr((identity, inputs)).encode("utf-8")
            return sha256(b"pyrn.assertion-input.v1\0" + payload).hexdigest()
        except error:
            return None

    return guard


def _item_input_plugin(pytest: Any, tracer: Any, root: str) -> Any:
    """Reuse only the call of a verified, argument-free assertion.

    Run collection, setup, finalizers and the reporting hooks for real. Inspect
    the effective function *after* setup and only in the stock pyfunc dispatch.
    A cache miss simply lets pluggy continue to pytest's implementation.
    """
    try:
        guard = _make_assertion_guard()
        if guard is None:
            return None
        import _thread
        import functools
        import inspect
        from inspect import getattr_static
        from _pytest.fixtures import FuncFixtureInfo
        from _pytest.python import Function, pytest_pyfunc_call

        if os.path.realpath(pytest_pyfunc_call.__code__.co_filename) != os.path.join(root, "python.py"):
            return None
        checkpoint = _native_reentry_guard()
        if checkpoint is None:
            return None
        stock_code = pytest_pyfunc_call.__code__
        # Setup may change the async checks without changing the test code.
        dispatch = pytest_pyfunc_call.__globals__
        is_async = dispatch["is_async_function"]
        compat = is_async.__globals__
        checks = (
            (dispatch, "is_async_function"),
            (compat, "iscoroutinefunction"),
            (vars(functools), "_unwrap_partial"),
            *((vars(inspect), key) for key in (
                "iscoroutinefunction", "isasyncgenfunction", "_has_code_flag", "_has_coroutine_mark",
                "ismethod", "isfunction",
            )),
        )
        pinned = tuple((scope, key, scope[key], scope[key].__code__) for scope, key in checks)
        builtins = vars(sys.modules["builtins"])
        native_hasattr, native_getattr = hasattr, getattr
        run = Function.runtest
        run_code = run.__code__
        obj = getattr_static(Function, "obj")
        getter = obj.fget
        getter_code = getter.__code__
        monitoring = sys.monitoring
        get_tool = monitoring.get_tool
        thread_count, get_trace, get_profile = _thread._count, sys.gettrace, sys.getprofile
        if any(type(fn) is not BuiltinFunctionType for fn in (get_tool, thread_count, get_trace, get_profile)):
            return None
    except Exception:
        return None

    def quiet(epoch):
        return (
            not _UNVERIFIED_AUDIT_CALLBACK and _AUDIT_HOOK_INSTALLED
            and thread_count() == 0 and get_trace() is None and get_profile() is None
            and epoch == _SIGNATURE_MONITOR_EPOCH and sys.monitoring is monitoring
            and get_tool(tracer.tool_id) == "pyrn-worker-tia"
            and get_tool(tracer.repo_tool_id) == "pyrn-worker-tia-repo"
            and all(
                get_tool(i) is None for i in range(6) if i not in (tracer.tool_id, tracer.repo_tool_id)
            )
        )

    class ItemInputs:
        epoch: int | None = None
        item: Any = None
        expected: str | None = None
        observed: str | None = None
        reused: bool = False

        def start(self, item, expected):
            self.item, self.expected = item, expected
            self.observed, self.reused = None, False
            self.called = False

        @pytest.hookimpl(tryfirst=True)
        def pytest_pyfunc_call(self, pyfuncitem):
            if pyfuncitem is not self.item or self.expected is None:
                return None
            if self.called:
                self.observed, self.reused = None, False
                return None
            self.called = True
            try:
                if type(pyfuncitem) is not Function or not quiet(self.epoch):
                    return None
                if self.expected != "capture" and not tracer.can_reuse_assertion(pyfuncitem):
                    return None
                # Never displace another plugin's call or short-circuit its wrapper.
                hook = pyfuncitem.ihook.pytest_pyfunc_call
                hooks = hook.get_hookimpls()
                if (
                    len(hooks) != 2 or hooks[0].function is not pytest_pyfunc_call
                    or hook.spec.opts.get("firstresult") is not True
                    or hooks[0].argnames != ("pyfuncitem",) or hooks[0].wrapper or hooks[0].hookwrapper
                    or hooks[1].plugin is not self or pytest_pyfunc_call.__code__ is not stock_code
                    or "runtest" in vars(pyfuncitem) or getattr_static(Function, "runtest") is not run
                    or run.__code__ is not run_code or getattr_static(Function, "obj") is not obj
                    or getter.__code__ is not getter_code
                    or type(pyfuncitem._fixtureinfo) is not FuncFixtureInfo
                    or type(pyfuncitem._fixtureinfo.argnames) is not tuple or pyfuncitem._fixtureinfo.argnames
                    or type(pyfuncitem.funcargs) is not dict or "callspec" in vars(pyfuncitem)
                    or pyfuncitem.cls is not None or any(pyfuncitem.iter_markers())
                    or compat["inspect"] is not inspect or inspect.functools is not functools
                    or any(scope[key] is not fn or fn.__code__ is not code for scope, key, fn, code in pinned)
                    or "hasattr" in dispatch or builtins["hasattr"] is not native_hasattr
                    or "getattr" in compat or "getattr" in vars(inspect) or builtins["getattr"] is not native_getattr
                ):
                    return None
                unchanged = checkpoint()
                if unchanged is None:
                    return None
                target = vars(pyfuncitem).get("_obj")
                if type(target) is not FunctionType or pyfuncitem.obj is not target:
                    return None
                digest = guard(target)
                if digest is None or not quiet(self.epoch) or not unchanged():
                    return None
                self.observed = digest
                if (digest == self.expected and not is_async(target) and guard(target) == digest
                        and quiet(self.epoch) and unchanged()):
                    self.reused = True
                    return True
            except Exception:
                pass
            return None

    return ItemInputs()


def _check_fast_path(
    item: Any,
    module_safe_cache: dict[Path, bool],
    pure_autouse_guards: frozenset[str],
    worker_plugin: Any,
    runtest_hook_cache: dict[tuple[str, int], bool],
    input_plugin: Any = None,
) -> tuple[bool, list[Any]]:
    """Return (eligible, zero_arg_cleanup_funcs) with strict conservative parity checks."""
    if type(item).__name__ != "Function":
        return False, []

    if _has_custom_runtest_hooks(item, worker_plugin, runtest_hook_cache, input_plugin):
        return False, []

    import inspect

    cls = getattr(item, "cls", None)
    if cls is not None:
        ut_mod = sys.modules.get("unittest")
        if ut_mod is not None and issubclass(cls, ut_mod.TestCase):
            return False, []
        for hook_name in (
            "setup_method",
            "teardown_method",
            "setup_class",
            "teardown_class",
            "setup",
            "teardown",
        ):
            if hasattr(cls, hook_name):
                return False, []
        raw_desc = inspect.getattr_static(cls, item.originalname, None)
        if not (
            isinstance(raw_desc, (staticmethod, classmethod))
            or inspect.isfunction(raw_desc)
        ):
            return False, []

    mod = getattr(item, "module", None)
    if mod is not None:
        for hook_name in (
            "setup_module",
            "teardown_module",
            "setup_function",
            "teardown_function",
        ):
            if hasattr(mod, hook_name):
                return False, []

    item_path = Path(str(getattr(item, "path", "")))
    if not _module_source_safe_for_fast_path(item_path, module_safe_cache):
        return False, []

    for marker in item.iter_markers():
        if marker.name != "parametrize":
            return False, []
    if "no_cover" in getattr(item, "fixturenames", ()):
        return False, []

    callspec = getattr(item, "callspec", None)
    param_names = set(callspec.params.keys()) if callspec is not None else set()

    fixtureinfo = getattr(item, "_fixtureinfo", None)
    if fixtureinfo is None:
        return False, []
    argnames = set(getattr(fixtureinfo, "argnames", ()) or ())
    if not argnames.issubset(param_names):
        return False, []

    func_obj = getattr(item, "obj", None)
    if func_obj is None or inspect.iscoroutinefunction(func_obj):
        return False, []

    # Inspect ALL fixtures (requested args, indirect parametrize targets, and autouse).
    # CRITICAL: check name2defs BEFORE skipping param_names so `@pytest.mark.parametrize(..., indirect=True)`
    # is NEVER misclassified as a direct parameter!
    name2defs = getattr(fixtureinfo, "name2fixturedefs", {}) or {}
    cleanup_funcs: list[Any] = []
    seen_fnames: set[str] = set()
    for fname in tuple(getattr(item, "fixturenames", ())) + tuple(param_names):
        if fname in seen_fnames:
            continue
        seen_fnames.add(fname)
        if fname == "request":
            continue

        defs = name2defs.get(fname)
        if defs:
            fdef = defs[-1]
            fn = getattr(fdef, "func", None)
            if fn is None:
                return False, []
            # Direct (non-indirect) parametrize value provider -> safe!
            if getattr(fn, "__name__", "") == "get_direct_param_fixture_func":
                continue
            # If this fixture name is also in param_names, it is an INDIRECT parametrized fixture!
            if fname in param_names:
                return False, []
            # Built-in pytest-django / _pytest no-op autouse guards (verified by owning module).
            fn_mod = getattr(fn, "__module__", "") or ""
            if fname in _ELIDABLE_BUILTIN_AUTOUSE and (
                fn_mod.startswith("pytest_django.") or fn_mod.startswith("_pytest.")
            ):
                continue
            # Opt-in project `.pyrn.toml` `pure_autouse_guards` (strictly autouse, not explicitly requested).
            if fname in pure_autouse_guards and fname not in argnames:
                continue
            # Class-defined fixtures (which bind `self`/`cls` on the test instance) MUST run via full pytest.
            fdef_node = getattr(fdef, "node", None)
            fdef_baseid = str(getattr(fdef, "baseid", "") or "")
            if (
                inspect.ismethod(fn)
                or type(fdef_node).__name__ == "Class"
                or "::" in fdef_baseid
                or (cls is not None and inspect.getattr_static(cls, fname, None) is not None)
            ):
                return False, []
            # Zero-argument, non-generator, function-scoped autouse cleanup functions.
            try:
                sig_params = inspect.signature(fn).parameters
            except (TypeError, ValueError):
                return False, []
            if (
                fname not in argnames
                and not getattr(fdef, "argnames", ())
                and len(sig_params) == 0
                and not inspect.isgeneratorfunction(fn)
                and not inspect.iscoroutinefunction(fn)
                and getattr(fdef, "scope", "function") == "function"
            ):
                cleanup_funcs.append(fn)
                continue
            return False, []
        else:
            if fname in param_names:
                continue
            return False, []

    return True, cleanup_funcs


def _run_direct_fast_path(
    item: Any,
    nextitem: Any,
    cleanup_funcs: list[Any],
    session: Any,
) -> dict[str, Any]:
    """Execute a provably pure test directly with pytest warning, assertion, scope, and env parity."""
    import inspect
    import pytest
    import traceback
    import warnings

    prev_current_test = os.environ.get("PYTEST_CURRENT_TEST")
    t_setup0 = time.perf_counter()
    try:
        with _catch_warnings_context(item.config, item.ihook, "runtest", item):
            os.environ["PYTEST_CURRENT_TEST"] = f"{item.nodeid} (setup)"
            try:
                # Only tear down scopes NOT shared with `item` (preserving enclosing
                # Package / Module / Class fixtures across zero-fixture tests!).
                if len(session._setupstate.stack) > 1:
                    session._setupstate.teardown_exact(item)
                for fn in cleanup_funcs:
                    fn()
                cls = getattr(item, "cls", None)
                if cls is not None:
                    raw_desc = inspect.getattr_static(cls, item.originalname, None)
                    if isinstance(raw_desc, staticmethod):
                        callable_obj = raw_desc.__get__(None, cls)
                    elif isinstance(raw_desc, classmethod):
                        callable_obj = raw_desc.__get__(None, cls)
                    else:
                        instance = cls()
                        if raw_desc is not None and hasattr(raw_desc, "__get__"):
                            callable_obj = raw_desc.__get__(instance, cls)
                        else:
                            callable_obj = getattr(instance, item.originalname)
                else:
                    callable_obj = item.obj
            except pytest.skip.Exception as exc:
                setup_ms = (time.perf_counter() - t_setup0) * 1000.0
                return {
                    "outcome": "skipped",
                    "setup_ms": round(setup_ms, 3),
                    "call_ms": 0.0,
                    "teardown_ms": 0.0,
                    "fast_path": True,
                    "longrepr": str(exc) if str(exc) else None,
                }
            except pytest.xfail.Exception as exc:
                setup_ms = (time.perf_counter() - t_setup0) * 1000.0
                return {
                    "outcome": "xfailed",
                    "setup_ms": round(setup_ms, 3),
                    "call_ms": 0.0,
                    "teardown_ms": 0.0,
                    "fast_path": True,
                    "longrepr": str(exc) if str(exc) else None,
                }
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, pytest.exit.Exception)):
                    raise
                setup_ms = (time.perf_counter() - t_setup0) * 1000.0
                return {
                    "outcome": "error",
                    "setup_ms": round(setup_ms, 3),
                    "call_ms": 0.0,
                    "teardown_ms": 0.0,
                    "fast_path": True,
                    "longrepr": traceback.format_exc().rstrip(),
                }

            callspec = getattr(item, "callspec", None)
            kwargs = dict(callspec.params) if callspec is not None else {}
            setup_ms = (time.perf_counter() - t_setup0) * 1000.0

            buf_out = io.StringIO()
            buf_err = io.StringIO()
            outcome = "passed"
            longrepr: str | None = None

            os.environ["PYTEST_CURRENT_TEST"] = f"{item.nodeid} (call)"
            t_call0 = time.perf_counter()
            try:
                with (
                    _assertion_compare_context(item),
                    contextlib.redirect_stdout(buf_out),
                    contextlib.redirect_stderr(buf_err),
                ):
                    res = callable_obj(**kwargs)
                    if res is not None:
                        warn_cls = getattr(pytest, "PytestReturnNotNoneWarning", UserWarning)
                        warnings.warn(
                            warn_cls(
                                f"Test functions should return None, but {item.nodeid} returned {type(res)}.\n"
                                "Did you mean to use `assert` instead of `return`?\n"
                                "See https://docs.pytest.org/en/stable/how-to/assert.html#return-not-none for more information."
                            ),
                            stacklevel=1,
                        )
            except pytest.skip.Exception as exc:
                outcome = "skipped"
                longrepr = str(exc) if str(exc) else None
            except pytest.xfail.Exception as exc:
                outcome = "xfailed"
                longrepr = str(exc) if str(exc) else None
            except BaseException as exc:
                if isinstance(exc, (KeyboardInterrupt, pytest.exit.Exception)):
                    raise
                outcome = "failed"
                tb = traceback.format_exc()
                out_s = buf_out.getvalue()
                err_s = buf_err.getvalue()
                parts = [tb.rstrip()]
                if out_s:
                    parts.append(f"--- Captured stdout ---\n{out_s.rstrip()}")
                if err_s:
                    parts.append(f"--- Captured stderr ---\n{err_s.rstrip()}")
                longrepr = "\n".join(parts)
            call_ms = (time.perf_counter() - t_call0) * 1000.0

            # Tear down any Module/Class/Package scopes that `nextitem` will exit
            # during this item's teardown phase (exact pytest parity + error attribution).
            teardown_ms = 0.0
            if len(session._setupstate.stack) > 1:
                os.environ["PYTEST_CURRENT_TEST"] = f"{item.nodeid} (teardown)"
                t_td0 = time.perf_counter()
                try:
                    session._setupstate.teardown_exact(nextitem)
                except BaseException as exc:
                    if isinstance(exc, (KeyboardInterrupt, pytest.exit.Exception)):
                        raise
                    if outcome in ("passed", "skipped", "xfailed", "xpassed"):
                        outcome = "error"
                    td_txt = traceback.format_exc().rstrip()
                    longrepr = f"{longrepr}\n--- teardown ---\n{td_txt}" if longrepr else td_txt
                teardown_ms = (time.perf_counter() - t_td0) * 1000.0

            return {
                "outcome": outcome,
                "setup_ms": round(setup_ms, 3),
                "call_ms": round(call_ms, 3),
                "teardown_ms": round(teardown_ms, 3),
                "fast_path": True,
                "longrepr": longrepr,
            }
    finally:
        if prev_current_test is None:
            os.environ.pop("PYTEST_CURRENT_TEST", None)
        else:
            os.environ["PYTEST_CURRENT_TEST"] = prev_current_test


def _format_report_sections(reports: list[Any]) -> str:
    """Format deduplicated non-empty pytest captured sections (stdout/stderr/log)."""
    parts: list[str] = []
    seen: set[tuple[str, str]] = set()
    for rep in reports:
        if rep is None:
            continue
        for header, content in getattr(rep, "sections", None) or ():
            text = str(content).rstrip()
            if not text:
                continue
            key = (str(header), text)
            if key in seen:
                continue
            seen.add(key)
            parts.append(f"--- {header} ---\n{text}")
    return "\n".join(parts)


def _is_subtest_report(rep: Any) -> bool:
    return type(rep).__name__ == "SubtestReport" or hasattr(rep, "context")


def _format_subtest_failure(sr: Any) -> str:
    desc_fn = getattr(sr, "_sub_test_description", None)
    if callable(desc_fn):
        desc = str(desc_fn())
    else:
        ctx = getattr(sr, "context", None)
        bits: list[str] = []
        if ctx is not None:
            msg = getattr(ctx, "msg", None)
            if msg is not None:
                bits.append(f"[{msg}]")
            kwargs = getattr(ctx, "kwargs", None) or getattr(ctx, "params", None) or {}
            if kwargs:
                bits.append("(" + ", ".join(f"{k}={v}" for k, v in kwargs.items()) + ")")
        desc = " ".join(bits) or "(<subtest>)"
    sr_txt = getattr(sr, "longreprtext", None) or (
        str(sr.longrepr) if getattr(sr, "longrepr", None) else ""
    )
    if sr_txt:
        return f"--- SUBFAILED {desc} ---\n{sr_txt.rstrip()}"
    return f"--- SUBFAILED {desc} ---"


def _format_skip_or_xfail_reason(rep: Any, *, is_xfail: bool) -> str | None:
    """Extract clean human/JUnit skip or xfail message without leaking raw 3-tuple reprs."""
    if is_xfail:
        wasxfail = getattr(rep, "wasxfail", None)
        if isinstance(wasxfail, str):
            reason = wasxfail.strip()
            if reason.startswith("reason: "):
                reason = reason[len("reason: ") :].strip()
            if reason:
                return reason
    raw = getattr(rep, "longrepr", None)
    if isinstance(raw, tuple) and len(raw) >= 3:
        msg = str(raw[2]).strip()
        if msg.startswith("Skipped: "):
            trimmed = msg[len("Skipped: ") :].strip()
            return trimmed or msg
        return msg or None
    if is_xfail:
        return None
    return str(raw).strip() if raw else None


def _is_rerun_report(rep: Any) -> bool:
    return getattr(rep, "outcome", None) == "rerun"


def _attempt_has_genuine_failure(attempt: list[Any]) -> bool:
    return any(getattr(rep, "failed", False) and not _is_rerun_report(rep) for rep in attempt)


def _run_full_pytest_item(
    item: Any,
    nextitem: Any,
    worker_plugin: _WorkerPlugin,
) -> dict[str, Any]:
    """Execute one item through pytest's full `pytest_runtest_protocol` hook chain."""
    worker_plugin.begin_item_reports()
    try:
        item.ihook.pytest_runtest_protocol(item=item, nextitem=nextitem)
    finally:
        reports = worker_plugin.finish_item_reports()

    # Group logged reports by attempt so rerun plugins (e.g. pytest-rerunfailures, which emit
    # `outcome == "rerun"` for intermediate attempts) retain the final attempt's outcome, while
    # preserving any earlier genuine non-rerun `outcome == "failed"` report.
    attempts: list[list[Any]] = []
    for rep in reports:
        if not _is_subtest_report(rep) and getattr(rep, "when", None) == "setup":
            attempts.append([rep])
        elif attempts:
            attempts[-1].append(rep)
        else:
            attempts.append([rep])

    if not attempts:
        final_reports: list[Any] = []
    else:
        final_reports = attempts[-1]
        if len(attempts) > 1 and not _attempt_has_genuine_failure(final_reports):
            for earlier in reversed(attempts[:-1]):
                if _attempt_has_genuine_failure(earlier):
                    final_reports = earlier
                    break

    setup_r: Any = None
    call_r: Any = None
    teardown_r: Any = None
    subtest_reports: list[Any] = []
    for rep in final_reports:
        if _is_subtest_report(rep):
            subtest_reports.append(rep)
            continue
        when = getattr(rep, "when", None)
        if when == "setup":
            setup_r = rep
        elif when == "call":
            call_r = rep
        elif when == "teardown":
            teardown_r = rep

    setup_ms = (setup_r.duration * 1000.0) if setup_r else 0.0
    call_ms = (call_r.duration * 1000.0) if call_r else 0.0
    teardown_ms = (teardown_r.duration * 1000.0) if teardown_r else 0.0

    outcome = "passed"
    longrepr: str | None = None

    if setup_r and setup_r.skipped:
        if hasattr(setup_r, "wasxfail"):
            outcome = "xfailed"
            longrepr = _format_skip_or_xfail_reason(setup_r, is_xfail=True)
        else:
            outcome = "skipped"
            longrepr = _format_skip_or_xfail_reason(setup_r, is_xfail=False)
    elif setup_r and setup_r.failed:
        outcome = "error"
        longrepr = str(setup_r.longreprtext)
    elif call_r is not None:
        if call_r.failed:
            outcome = "failed"
            longrepr = str(call_r.longreprtext)
        elif call_r.skipped:
            if hasattr(call_r, "wasxfail"):
                outcome = "xfailed"
                longrepr = _format_skip_or_xfail_reason(call_r, is_xfail=True)
            else:
                outcome = "skipped"
                longrepr = _format_skip_or_xfail_reason(call_r, is_xfail=False)
        elif call_r.passed:
            if hasattr(call_r, "wasxfail"):
                outcome = "xpassed"
            else:
                outcome = "passed"

    failed_subtests = [sr for sr in subtest_reports if getattr(sr, "failed", False)]
    if failed_subtests:
        if outcome in ("passed", "xpassed"):
            outcome = "failed"
        sub_text = "\n".join(_format_subtest_failure(sr) for sr in failed_subtests)
        longrepr = f"{longrepr}\n{sub_text}" if longrepr else sub_text

    if teardown_r and teardown_r.failed:
        if outcome in ("passed", "skipped", "xfailed", "xpassed"):
            outcome = "error"
        td_txt = str(teardown_r.longreprtext)
        longrepr = f"{longrepr}\n--- teardown ---\n{td_txt}" if longrepr else td_txt

    if outcome in ("failed", "error"):
        sections_text = _format_report_sections([setup_r, call_r, *failed_subtests, teardown_r])
        if sections_text:
            longrepr = f"{longrepr}\n{sections_text}" if longrepr else sections_text

    return {
        "outcome": outcome,
        "setup_ms": round(setup_ms, 3),
        "call_ms": round(call_ms, 3),
        "teardown_ms": round(teardown_ms, 3),
        "fast_path": False,
        "longrepr": longrepr,
    }


def _class_group_safe_to_split(grp: list[Any]) -> bool:
    """Return True iff splitting a test class group across shards cannot break class-scoped state."""
    if not grp:
        return True
    cls = getattr(grp[0], "cls", None)
    if cls is None:
        return True
    # Guard against custom class-level setup/teardown hooks (ignoring unittest.TestCase's no-op base).
    ut_mod = sys.modules.get("unittest")
    ut_base = getattr(ut_mod, "TestCase", None) if ut_mod is not None else None
    for base in getattr(cls, "__mro__", (cls,)):
        if base is object or (ut_base is not None and base is ut_base):
            continue
        bdict = getattr(base, "__dict__", ())
        for hook_name in ("setUpClass", "tearDownClass", "setup_class", "teardown_class"):
            if hook_name in bdict:
                return False
    # Guard against any class-scoped fixture used by items in this class.
    for it in grp:
        fi = getattr(it, "_fixtureinfo", None)
        name2defs = getattr(fi, "name2fixturedefs", None) if fi is not None else None
        if not name2defs:
            continue
        for defs in name2defs.values():
            if defs and getattr(defs[-1], "scope", None) == "class":
                return False
    return True


def _select_shard(
    items: list[Any], shard_index: int, shard_total: int, shard_positions: list[int] | None = None
) -> list[Any]:
    """Deterministic sharding that preserves stateful classes while splitting oversized stateless classes."""
    if shard_total <= 1 or not items:
        return items

    # The supervisor assigns positions once for all peers. Never switch
    # strategies based on worker-specific item types or parameter IDs.
    if (
        shard_positions
        and len(shard_positions) == len(items)
        and all(getattr(it, "cls", None) is None for it in items)
    ):
        return [it for idx, it in enumerate(items) if shard_positions[idx] == shard_index]

    groups: list[list[Any]] = []
    cur_key: Any = object()
    for it in items:
        key = (getattr(it, "module", None), getattr(it, "cls", None))
        if key != cur_key:
            groups.append([it])
            cur_key = key
        else:
            groups[-1].append(it)

    if len(groups) < shard_total:
        if all(getattr(it, "cls", None) is None for it in items):
            return [it for idx, it in enumerate(items) if idx % shard_total == shard_index]
        n = len(items)
        start = (n * shard_index) // shard_total
        end = (n * (shard_index + 1)) // shard_total
        return items[start:end]

    # Split oversized stateless groups (e.g. a 60-method `TestHuge` mixed with small classes)
    # into balanced contiguous chunks <= ceil(len(items) / shard_total) before LPT bin-packing
    # so one giant class never strands an entire shard on a single worker.
    ideal = max((len(items) + shard_total - 1) // shard_total, 1)
    pack_groups: list[list[Any]] = []
    for grp in groups:
        if len(grp) > ideal and _class_group_safe_to_split(grp):
            chunks = (len(grp) + ideal - 1) // ideal
            gn = len(grp)
            for ci in range(chunks):
                s = (gn * ci) // chunks
                e = (gn * (ci + 1)) // chunks
                if s < e:
                    pack_groups.append(grp[s:e])
        else:
            pack_groups.append(grp)

    loads = [0] * shard_total
    indexed_groups = sorted(enumerate(pack_groups), key=lambda kv: (-len(kv[1]), kv[0]))
    bucket_group_order: list[list[tuple[int, list[Any]]]] = [[] for _ in range(shard_total)]
    for orig_idx, grp in indexed_groups:
        target = min(range(shard_total), key=lambda b: (loads[b], b))
        bucket_group_order[target].append((orig_idx, grp))
        loads[target] += len(grp)

    selected: list[Any] = []
    for _, grp in sorted(bucket_group_order[shard_index], key=lambda kv: kv[0]):
        selected.extend(grp)
    return selected


def _normalize_collector_dir_key(node: Any) -> str | None:
    node_path = getattr(node, "path", None)
    if node_path is None:
        return None
    p = Path(str(node_path))
    if p.name == "__init__.py":
        p = p.parent
    try:
        resolved = os.path.realpath(str(p))
    except OSError:
        resolved = os.path.abspath(str(p))
    return os.path.normcase(os.path.normpath(resolved))


def _fixture_params_equal(a: Any, b: Any) -> bool:
    if a is b:
        return True
    try:
        return bool(a == b)
    except Exception:
        return False


def _is_session_lifetime_fdef(node: Any, fdef: Any) -> bool:
    """Return True when pytest attaches `fdef` to Session (surviving across units).

    In pytest, `scope="session"` fixtures always attach to `Session`, and
    `scope="package"` fixtures defined on non-`Package` collector nodes (for
    example a `conftest.py` directory without `__init__.py`) fall back to
    `Session` in `get_scope_package`.
    """
    scope = getattr(fdef, "scope", None)
    if scope == "session":
        return True
    if scope != "package":
        return False
    try:
        from _pytest.python import Package as _PytestPackage

        return not isinstance(node, _PytestPackage)
    except Exception:
        return type(node).__name__ != "Package"


def _same_fixture_func(old_func: Any, new_func: Any) -> bool:
    if old_func is new_func:
        return True
    old_fn = getattr(old_func, "__func__", None)
    new_fn = getattr(new_func, "__func__", None)
    if old_fn is not None and old_fn is new_fn:
        old_self = getattr(old_func, "__self__", None)
        new_self = getattr(new_func, "__self__", None)
        return old_self is new_self or (
            old_self is not None and new_self is not None and type(old_self) is type(new_self)
        )
    return False


def _fdef_owner_nodeid(fd: Any) -> str | None:
    bid = _safe_getattr(fd, "baseid")
    if isinstance(bid, str):
        return bid
    nid = _safe_getattr(_safe_getattr(fd, "node"), "nodeid")
    return nid if isinstance(nid, str) else None


def _merge_saved_session_fdefs(
    saved_session_fdefs: dict[tuple[str, str], list[Any]],
    dir_key: str,
    argname: str,
    node_nid: str | None,
    new_defs: list[Any],
    *,
    replace_inactive_same_node: bool,
) -> None:
    key = (dir_key, argname)
    bucket = saved_session_fdefs.get(key, [])
    if replace_inactive_same_node and node_nid is not None:
        kept = [
            existing
            for existing in bucket
            if _fdef_owner_nodeid(existing) != node_nid
            or _safe_getattr(existing, "cached_result") is not None
            or bool(_safe_getattr(existing, "_finalizers"))
        ]
    else:
        kept = list(bucket)
    seen_ids = {id(existing) for existing in kept}
    for fd in new_defs:
        if id(fd) not in seen_ids:
            kept.append(fd)
            seen_ids.add(id(fd))
    saved_session_fdefs[key] = kept


def _install_session_fixture_preserver(
    session: Any,
    saved_session_fdefs: dict[tuple[str, str], list[Any]],
) -> tuple[Any, FunctionType, CodeType] | None:
    """Wrap FixtureManager.parsefactories so session-lifetime FixtureDefs preserve active instances across units.

    Preserves active `scope="session"` (and non-Package `scope="package"` Session-fallback)
    `FixtureDef` instances and their currently cached parameter instance across units while
    leaving pytest's own `FixtureDef.execute` / `FixtureDef.finish` untouched so switching
    parameters finalizes the previous parameter instance before setting up the next.
    """
    fm = getattr(session, "_fixturemanager", None)
    if fm is None:
        return
    if not hasattr(fm, "_arg2node2fixturedefs"):
        arg2defs = getattr(fm, "_arg2fixturedefs", None)
        if not isinstance(arg2defs, dict):
            return
        if hasattr(fm, "_holderobjseen"):
            # pytest 8.x / 9.0.x skips re-parsing cached modules via `_holderobjseen`, but a fresh
            # `Class` instance per warm run misses `_holderobjseen` and appends a duplicate
            # `scope="session"` bound-method `FixtureDef`. Drop duplicates shadowing an active one.
            orig_pf_legacy = fm.parsefactories

            def _reusing_parsefactories_legacy(*args: Any, **kwargs: Any) -> Any:
                prev_lens = {
                    k: len(v) for k, v in arg2defs.items() if isinstance(v, list)
                }
                res = orig_pf_legacy(*args, **kwargs)
                for k, faclist in arg2defs.items():
                    if not isinstance(faclist, list):
                        continue
                    prev_len = prev_lens.get(k, 0)
                    if len(faclist) <= prev_len or prev_len == 0:
                        continue
                    prior = faclist[:prev_len]
                    kept_new = []
                    for new_fd in faclist[prev_len:]:
                        dup = False
                        if getattr(new_fd, "scope", None) == "session":
                            new_bid = _safe_getattr(new_fd, "baseid")
                            new_fn = _safe_getattr(new_fd, "func")
                            new_params = _safe_getattr(new_fd, "params")
                            for old_fd in prior:
                                if (
                                    getattr(old_fd, "scope", None) == "session"
                                    and _safe_getattr(old_fd, "baseid") == new_bid
                                    and _same_fixture_func(_safe_getattr(old_fd, "func"), new_fn)
                                    and _fixture_params_equal(
                                        _safe_getattr(old_fd, "params"), new_params
                                    )
                                    and (
                                        getattr(old_fd, "cached_result", None) is not None
                                        or bool(getattr(old_fd, "_finalizers", None))
                                    )
                                ):
                                    dup = True
                                    break
                        if not dup:
                            kept_new.append(new_fd)
                    if len(kept_new) != len(faclist) - prev_len:
                        faclist[prev_len:] = kept_new
                return res

            fm.parsefactories = _reusing_parsefactories_legacy
            return
        # Pytest 9.1 registers fresh FixtureDefs on each collector. Keep definitions whose
        # cached instance survived the previous unit's teardown to Session.
        orig_register = getattr(fm, "_register_fixture", None)
        if not callable(orig_register):
            return
        from _pytest.nodes import Directory

        def _reusing_register_fixture(*args: Any, **kwargs: Any) -> Any:
            name = kwargs.get("name")
            func = kwargs.get("func")
            scope = kwargs.get("scope", "function")
            params = kwargs.get("params")
            node = kwargs.get("node")
            if not isinstance(name, str) or node is None or node is session:
                return orig_register(*args, **kwargs)
            if not isinstance(node, Directory) and scope != "session":
                return orig_register(*args, **kwargs)
            faclist = arg2defs.get(name)
            if not isinstance(faclist, list) or not faclist:
                return orig_register(*args, **kwargs)
            new_dir = _normalize_collector_dir_key(node)
            new_nid = _safe_getattr(node, "nodeid")
            prior = [
                fdef for fdef in faclist
                if (
                    getattr(fdef, "cached_result", None) is not None
                    or getattr(fdef, "_finalizers", None)
                )
                and _same_fixture_func(getattr(fdef, "func", None), func)
                and _fixture_params_equal(getattr(fdef, "params", None), params)
                and new_dir is not None
                and _normalize_collector_dir_key(_safe_getattr(fdef, "node")) == new_dir
                and _fdef_owner_nodeid(fdef) == new_nid
            ]
            result = orig_register(*args, **kwargs)
            if not prior:
                return result
            # Let pytest evaluate a callable scope and register autouse on the new collector.
            for fresh in reversed(faclist):
                if _safe_getattr(fresh, "node") is not node or fresh in prior:
                    continue
                for active in prior:
                    if (
                        active.scope == fresh.scope
                        and active.argnames == fresh.argnames
                        and _same_fixture_func(active.func, fresh.func)
                    ):
                        active.node = node
                        active.baseid = fresh.baseid
                        faclist[:] = [
                            active if fdef is fresh else fdef for fdef in faclist if fdef is not active
                        ]
                        return result
                break
            return result

        fm._register_fixture = _reusing_register_fixture
        return

    orig_parsefactories = fm.parsefactories

    def _reusing_parsefactories(*args: Any, **kwargs: Any) -> Any:
        res = orig_parsefactories(*args, **kwargs)
        if not saved_session_fdefs:
            return res
        node = kwargs.get("node")
        if node is None and len(args) == 1:
            node = args[0]
        if node is None or node is session:
            return res
        dir_key = _normalize_collector_dir_key(node)
        if dir_key is None:
            return res
        arg2node2defs = getattr(fm, "_arg2node2fixturedefs", None)
        if not isinstance(arg2node2defs, dict):
            return res
        for argname, node_map in arg2node2defs.items():
            if not isinstance(node_map, dict) or node not in node_map:
                continue
            saved_list = saved_session_fdefs.get((dir_key, argname))
            if not saved_list:
                continue
            current_list = node_map[node]
            new_nodeid = _safe_getattr(node, "nodeid")
            updated = False
            for idx, new_fdef in enumerate(current_list):
                if not _is_session_lifetime_fdef(node, new_fdef):
                    continue
                new_scope = getattr(new_fdef, "scope", None)
                new_func = getattr(new_fdef, "func", None)
                new_params = getattr(new_fdef, "params", None)
                for old_fdef in saved_list:
                    old_nodeid = _fdef_owner_nodeid(old_fdef)
                    if (
                        getattr(old_fdef, "scope", None) == new_scope
                        and _same_fixture_func(getattr(old_fdef, "func", None), new_func)
                        and old_nodeid == new_nodeid
                        and _fixture_params_equal(
                            getattr(old_fdef, "params", None), new_params
                        )
                    ):
                        old_fdef.node = node
                        if isinstance(new_nodeid, str):
                            old_fdef.baseid = new_nodeid
                        current_list[idx] = old_fdef
                        updated = True
                        break
            if updated:
                node_map[node] = current_list
        return res

    fm.parsefactories = _reusing_parsefactories
    return orig_parsefactories, _reusing_parsefactories, _reusing_parsefactories.__code__


def _prepare_fixturemanager_for_unit(
    session: Any,
    py_config: Any,
    saved_session_fdefs: dict[tuple[str, str], list[Any]],
) -> None:
    """Rebind pytest 9.2+ node-scoped FixtureManager conftest.py fixtures on fresh Directory collectors.

    Preserves `scope="session"` `FixtureDef` instances (and their `cached_result` / finalizers)
    from subdirectory `conftest.py` modules across WorkUnits while keeping non-session fixtures
    and sibling directory fixture scoping strictly isolated.
    """
    fm = getattr(session, "_fixturemanager", None)
    if fm is None:
        return

    node_auto = getattr(fm, "_node_autousenames", None)
    if isinstance(node_auto, dict):
        for node in [n for n in list(node_auto.keys()) if n is not session]:
            node_auto.pop(node, None)

    arg2node2defs = getattr(fm, "_arg2node2fixturedefs", None)
    if isinstance(arg2node2defs, dict):
        for argname, node_map in arg2node2defs.items():
            if not isinstance(node_map, dict):
                continue
            for node in [n for n in list(node_map.keys()) if n is not session]:
                fdefs = node_map.pop(node, None)
                if not fdefs:
                    continue
                node_nid = _safe_getattr(node, "nodeid")
                node_nid_str = node_nid if isinstance(node_nid, str) else None
                if type(node).__name__ in ("Dir", "Package", "Directory"):
                    session_defs = [
                        fd for fd in fdefs if _is_session_lifetime_fdef(node, fd)
                    ]
                    if session_defs:
                        dir_key = _normalize_collector_dir_key(node)
                        if dir_key is not None:
                            _merge_saved_session_fdefs(
                                saved_session_fdefs,
                                dir_key,
                                argname,
                                node_nid_str,
                                session_defs,
                                replace_inactive_same_node=True,
                            )
                else:
                    active_session_defs = [
                        fd
                        for fd in fdefs
                        if getattr(fd, "scope", None) == "session"
                        and (
                            getattr(fd, "cached_result", None) is not None
                            or bool(getattr(fd, "_finalizers", None))
                        )
                    ]
                    if active_session_defs:
                        dir_key = _normalize_collector_dir_key(node)
                        if dir_key is not None:
                            _merge_saved_session_fdefs(
                                saved_session_fdefs,
                                dir_key,
                                argname,
                                node_nid_str,
                                active_session_defs,
                                replace_inactive_same_node=False,
                            )

    pending = getattr(fm, "_pending_conftests", None)
    pm = py_config.pluginmanager
    conftest_plugins = getattr(pm, "_conftest_plugins", None)
    if isinstance(pending, dict) and conftest_plugins:
        # Use pytest's registered path so symlinked conftests match the collector path.
        # Pytest 9.1 binds the root conftest to the directory. Pytest 9.2 binds it to
        # Session, where its fixture definitions are already retained across units.
        legacy_defs = getattr(fm, "_arg2fixturedefs", None)
        rebind_root = isinstance(legacy_defs, dict) and not isinstance(arg2node2defs, dict)
        raw_rootpath = Path(os.path.abspath(str(py_config.rootpath)))
        resolved_rootpath = Path(str(py_config.rootpath)).resolve()
        for cf_mod in conftest_plugins:
            reg_name = pm.get_name(cf_mod) if hasattr(pm, "get_name") else None
            cf_file = getattr(cf_mod, "__file__", None)
            placed = False
            if isinstance(reg_name, str) and reg_name and os.path.isabs(reg_name):
                cf_dir_raw = Path(os.path.abspath(reg_name)).parent
                if rebind_root or cf_dir_raw != raw_rootpath:
                    try:
                        cf_dir_raw.relative_to(raw_rootpath)
                        pending[cf_dir_raw] = cf_mod
                        placed = True
                    except ValueError:
                        pass
            if not placed and cf_file:
                try:
                    cf_dir_abs = Path(os.path.abspath(str(cf_file))).parent
                except OSError:
                    cf_dir_abs = None
                if cf_dir_abs is not None and (rebind_root or cf_dir_abs != raw_rootpath):
                    try:
                        cf_dir_abs.relative_to(raw_rootpath)
                        pending[cf_dir_abs] = cf_mod
                        placed = True
                    except ValueError:
                        pass
                if not placed:
                    try:
                        cf_dir_res = Path(str(cf_file)).resolve().parent
                    except OSError:
                        continue
                    if rebind_root or cf_dir_res != resolved_rootpath:
                        try:
                            cf_dir_res.relative_to(resolved_rootpath)
                            pending[cf_dir_res] = cf_mod
                        except ValueError:
                            pass
        if rebind_root and (raw_rootpath in pending or resolved_rootpath in pending):
            # Fresh collectors register the root definitions again. Drop inactive
            # definitions on old root collectors to keep repeated collections bounded.
            for definitions in legacy_defs.values():
                if isinstance(definitions, list):
                    definitions[:] = [
                        fd for fd in definitions
                        if fd.node is session
                        or getattr(fd.node, "path", None) not in (raw_rootpath, resolved_rootpath)
                        or fd.cached_result is not None
                        or fd._finalizers
                    ]


_IMPORT_TOKENS_CACHE: dict[int, frozenset[str]] = {}
_CONFTEST_IMPORTS_CACHE: dict[int, tuple[frozenset[str], frozenset[str]] | None] = {}


def _safe_getattr(obj: Any, attr: str) -> Any:
    try:
        return getattr(obj, attr, None)
    except Exception:
        return None


def _extract_import_line_tokens(mod: Any, mod_file: str) -> frozenset[str]:
    """Return cached identifier tokens appearing on `import` statements of a repo module."""
    mid = id(mod)
    cached = _IMPORT_TOKENS_CACHE.get(mid)
    if cached is not None:
        return cached
    tokens: set[str] = set()
    try:
        import re

        src = Path(mod_file).read_text(encoding="utf-8", errors="ignore")
        for line in src.splitlines():
            if "import" in line:
                tokens.update(re.findall(r"[A-Za-z_][A-Za-z0-9_]*", line))
    except OSError:
        pass
    frozen = frozenset(tokens)
    _IMPORT_TOKENS_CACHE[mid] = frozen
    return frozen


def _extract_conftest_imports(
    mod: Any, mod_file: str
) -> tuple[frozenset[str], frozenset[str]] | None:
    """Return cached `(imported_modules, imported_stems)` parsed from a conftest AST, or None."""
    mid = id(mod)
    if mid in _CONFTEST_IMPORTS_CACHE:
        return _CONFTEST_IMPORTS_CACHE[mid]
    try:
        import ast

        src = Path(mod_file).read_text(encoding="utf-8", errors="ignore")
        tree = ast.parse(src, filename=mod_file)
    except (OSError, SyntaxError, ValueError):
        _CONFTEST_IMPORTS_CACHE[mid] = None
        return None

    modules: set[str] = set()
    stems: set[str] = set()

    def _add_dotted(dotted: str) -> None:
        parts = [p for p in dotted.split(".") if p]
        for i in range(1, len(parts) + 1):
            modules.add(".".join(parts[:i]))
        if parts:
            stems.add(parts[0])
            stems.add(parts[-1])

    raw_pkg = _safe_getattr(mod, "__package__")
    pkg_parts = (
        [p for p in raw_pkg.split(".") if p] if isinstance(raw_pkg, str) and raw_pkg else []
    )

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name:
                    _add_dotted(alias.name)
        elif isinstance(node, ast.ImportFrom):
            base_pkg = ""
            if node.level > 0 and pkg_parts:
                keep = len(pkg_parts) - (node.level - 1)
                if keep > 0:
                    base_pkg = ".".join(pkg_parts[:keep])
            mod_part = node.module or ""
            if mod_part:
                _add_dotted(mod_part)
                if base_pkg:
                    _add_dotted(f"{base_pkg}.{mod_part}")
                for alias in node.names:
                    if alias.name and alias.name != "*":
                        _add_dotted(f"{mod_part}.{alias.name}")
                        if base_pkg:
                            _add_dotted(f"{base_pkg}.{mod_part}.{alias.name}")
                        stems.add(alias.name)
            else:
                if base_pkg:
                    _add_dotted(base_pkg)
                for alias in node.names:
                    if alias.name and alias.name != "*":
                        if base_pkg:
                            _add_dotted(f"{base_pkg}.{alias.name}")
                        stems.add(alias.name)

    res = (frozenset(modules), frozenset(stems))
    _CONFTEST_IMPORTS_CACHE[mid] = res
    return res


def _obj_references_deleted(
    val: Any,
    deleted_ids: set[int],
    to_delete: set[str],
    depth: int = 0,
) -> bool:
    """Return True if a runtime object (or wrapped fixture/closure/container) references `to_delete`."""
    if val is None or type(val) in (bool, int, float, str, bytes):
        return False
    if id(val) in deleted_ids:
        return True
    if getattr(type(val), "__module__", None) in to_delete:
        return True
    if _safe_getattr(val, "__module__") in to_delete:
        return True
    if depth >= 2:
        return False
    for attr in ("_fixture_function", "__wrapped__", "__func__", "func"):
        inner = _safe_getattr(val, attr)
        if inner is not None and inner is not val:
            if _obj_references_deleted(inner, deleted_ids, to_delete, depth + 1):
                return True
    closure = _safe_getattr(val, "__closure__")
    if isinstance(closure, tuple):
        for cell in closure:
            with contextlib.suppress(ValueError):
                if _obj_references_deleted(cell.cell_contents, deleted_ids, to_delete, depth + 1):
                    return True
    defaults = _safe_getattr(val, "__defaults__")
    if isinstance(defaults, tuple):
        for dv in defaults:
            if _obj_references_deleted(dv, deleted_ids, to_delete, depth + 1):
                return True
    kwdefaults = _safe_getattr(val, "__kwdefaults__")
    if type(kwdefaults) is dict:
        for dv in kwdefaults.values():
            if _obj_references_deleted(dv, deleted_ids, to_delete, depth + 1):
                return True
    if depth == 0:
        if type(val) in (tuple, list, set, frozenset):
            for elem in val:
                if _obj_references_deleted(elem, deleted_ids, to_delete, depth + 1):
                    return True
        elif type(val) is dict:
            for k, v in val.items():
                if _obj_references_deleted(
                    k, deleted_ids, to_delete, depth + 1
                ) or _obj_references_deleted(v, deleted_ids, to_delete, depth + 1):
                    return True
    return False


def _conftest_or_plugin_affected(
    session: Any,
    repo_mods: dict[str, tuple[Any, str]],
    direct_deleted: set[str],
    to_delete: set[str],
    normalized_targets: set[str],
) -> bool:
    """Return True if any retained conftest or registered repo plugin depends on invalidated modules."""
    pm = getattr(getattr(session, "config", None), "pluginmanager", None)
    conftest_mods: dict[int, Any] = {}
    if pm is not None:
        for cf_mod in getattr(pm, "_conftest_plugins", None) or ():
            conftest_mods[id(cf_mod)] = cf_mod
    for _, (cand_mod, cand_file) in repo_mods.items():
        if os.path.basename(cand_file).lower() == "conftest.py":
            conftest_mods[id(cand_mod)] = cand_mod

    deleted_ids = {
        id(mod_obj)
        for m in to_delete
        if (mod_obj := (repo_mods[m][0] if m in repo_mods else sys.modules.get(m))) is not None
    }
    deleted_prefixes = tuple(f"{m}." for m in to_delete)
    deleted_stems = {m.rsplit(".", 1)[-1] for m in to_delete}

    if pm is not None and to_delete:
        for plugin in pm.get_plugins():
            if id(plugin) in conftest_mods:
                continue
            if (
                id(plugin) in deleted_ids
                or _safe_getattr(plugin, "__name__") in to_delete
                or getattr(type(plugin), "__module__", None) in to_delete
            ):
                return True

    for cf_mod in conftest_mods.values():
        cf_name = _safe_getattr(cf_mod, "__name__")
        cf_file = _safe_getattr(cf_mod, "__file__")
        if isinstance(cf_name, str) and cf_name in direct_deleted:
            return True
        if isinstance(cf_file, str) and cf_file:
            norm_cf = os.path.normcase(os.path.normpath(os.path.abspath(cf_file)))
            if norm_cf in normalized_targets:
                return True
            with contextlib.suppress(OSError):
                if (
                    os.path.normcase(os.path.normpath(os.path.realpath(cf_file)))
                    in normalized_targets
                ):
                    return True

        if not to_delete:
            continue

        if isinstance(cf_name, str) and cf_name and cf_name.startswith(deleted_prefixes):
            return True

        raw_plugins = _safe_getattr(cf_mod, "pytest_plugins")
        if isinstance(raw_plugins, str):
            if raw_plugins in to_delete or raw_plugins.startswith(deleted_prefixes):
                return True
        elif isinstance(raw_plugins, (list, tuple)):
            for p_name in raw_plugins:
                if isinstance(p_name, str) and (
                    p_name in to_delete or p_name.startswith(deleted_prefixes)
                ):
                    return True

        mod_dict = _safe_getattr(cf_mod, "__dict__")
        if isinstance(mod_dict, dict):
            for k, val in mod_dict.items():
                if k == "__builtins__" or val is mod_dict or val is cf_mod:
                    continue
                if _obj_references_deleted(val, deleted_ids, to_delete):
                    return True

        if isinstance(cf_file, str) and cf_file:
            ast_imports = _extract_conftest_imports(cf_mod, cf_file)
            if ast_imports is not None:
                imported_mods, _ = ast_imports
                if imported_mods & to_delete:
                    return True
            elif deleted_stems & _extract_import_line_tokens(cf_mod, cf_file):
                return True

    return False


def _unlink_cached_pyc_files(pyc_source_paths: set[str]) -> None:
    """Remove cached CPython and pytest assertion-rewritten `.pyc` files for changed `.py` paths."""
    import importlib.util

    pyc_dir_entries: dict[Path, list[str]] = {}
    for src_str in pyc_source_paths:
        if not src_str.lower().endswith(".py"):
            continue
        with contextlib.suppress(Exception):
            pyc_path = Path(importlib.util.cache_from_source(src_str))
            with contextlib.suppress(OSError):
                pyc_path.unlink()
            pyc_dir = pyc_path.parent
            if pyc_dir.is_dir():
                entries = pyc_dir_entries.get(pyc_dir)
                if entries is None:
                    try:
                        entries = os.listdir(pyc_dir)
                    except OSError:
                        entries = []
                    pyc_dir_entries[pyc_dir] = entries
                rw_prefix = f"{pyc_path.stem}-pytest-"
                for entry in entries:
                    if entry.startswith(rw_prefix) and entry.endswith(".pyc"):
                        with contextlib.suppress(OSError):
                            (pyc_dir / entry).unlink()


def _invalidate_changed_modules(changed_paths: list[str], project_root: Path, session: Any) -> bool:
    """Purge modified/deleted repo modules, transitive importers, and stale parent package attrs.

    Returns True when a retained registered `conftest.py` (or repo plugin) is modified or depends
    on evicted modules, signalling that the worker must recycle instead of continuing with stale
    conftest object/class references.
    """
    if not changed_paths:
        return False
    import importlib

    root_abs = os.path.normcase(os.path.normpath(os.path.abspath(str(project_root))))
    root_real = os.path.normcase(os.path.normpath(os.path.realpath(str(project_root))))
    root_prefixes = {
        root_abs if root_abs.endswith(os.sep) else root_abs + os.sep,
        root_real if root_real.endswith(os.sep) else root_real + os.sep,
    }
    sys_skip_prefixes = tuple(
        {
            os.path.normcase(os.path.normpath(p)).rstrip(os.sep) + os.sep
            for p in (sys.prefix, sys.base_prefix, sys.exec_prefix, sys.base_exec_prefix)
            if p
        }
    )

    normalized_targets: set[str] = set()
    pyc_source_paths: set[str] = set()
    for p in changed_paths:
        full = Path(p) if os.path.isabs(p) else (project_root / p)
        abs_p = os.path.abspath(str(full))
        pyc_source_paths.add(abs_p)
        normalized_targets.add(os.path.normcase(os.path.normpath(abs_p)))
        with contextlib.suppress(OSError):
            real_p = os.path.realpath(str(full))
            pyc_source_paths.add(real_p)
            normalized_targets.add(os.path.normcase(os.path.normpath(real_p)))

    # Single O(N) scan filtering to in-repo modules without calling Path.resolve() on stdlib/site-packages.
    repo_mods: dict[str, tuple[Any, str]] = {}
    direct_deleted: set[str] = set()
    for mod_name, mod in list(sys.modules.items()):
        mod_file = getattr(mod, "__file__", None)
        if not isinstance(mod_file, str) or not mod_file:
            continue
        norm_f = os.path.normcase(os.path.normpath(mod_file))
        in_repo = any(norm_f.startswith(rp) for rp in root_prefixes)
        if not in_repo:
            if any(norm_f.startswith(sp) for sp in sys_skip_prefixes):
                continue
            try:
                norm_real = os.path.normcase(os.path.normpath(os.path.realpath(mod_file)))
            except OSError:
                continue
            if not any(norm_real.startswith(rp) for rp in root_prefixes):
                continue
            norm_f = norm_real
        if f"{os.sep}.venv{os.sep}" in norm_f:
            continue
        repo_mods[mod_name] = (mod, mod_file)
        if norm_f in normalized_targets:
            direct_deleted.add(mod_name)
        else:
            with contextlib.suppress(OSError):
                if os.path.normcase(os.path.normpath(os.path.realpath(mod_file))) in normalized_targets:
                    direct_deleted.add(mod_name)

    for mod_name in direct_deleted:
        entry = repo_mods.get(mod_name)
        if entry is not None and entry[1]:
            pyc_source_paths.add(entry[1])

    # Expand package deletions (both direct and transitive) to child submodules and find
    # transitive in-repo importers until fixed point so no retained child is orphaned from
    # a reloaded parent package.
    to_delete: set[str] = set(direct_deleted)
    expanded_prefixes: set[str] = set()

    def _expand_package_descendants() -> None:
        for mod_name in list(to_delete):
            prefix = f"{mod_name}."
            if prefix in expanded_prefixes:
                continue
            expanded_prefixes.add(prefix)
            for cand_name in list(sys.modules):
                if cand_name in to_delete or not cand_name.startswith(prefix):
                    continue
                cand_mod = sys.modules.get(cand_name)
                cand_file = getattr(cand_mod, "__file__", None)
                if isinstance(cand_file, str) and os.path.basename(cand_file).lower() == "conftest.py":
                    continue
                to_delete.add(cand_name)

    _expand_package_descendants()

    changed = True
    while changed and to_delete:
        changed = False
        deleted_ids = {
            id(mod_obj)
            for m in to_delete
            if (mod_obj := (repo_mods[m][0] if m in repo_mods else sys.modules.get(m))) is not None
        }
        deleted_stems = {m.rsplit(".", 1)[-1] for m in to_delete}
        for cand_name, (cand_mod, cand_file) in repo_mods.items():
            if cand_name in to_delete:
                continue
            # Preserve unchanged conftest plugins registered with pytest's pluginmanager.
            if os.path.basename(cand_file).lower() == "conftest.py":
                continue
            mod_dict = getattr(cand_mod, "__dict__", None)
            referenced = False
            if isinstance(mod_dict, dict):
                for val in mod_dict.values():
                    if (
                        id(val) in deleted_ids
                        or _safe_getattr(val, "__module__") in to_delete
                        or getattr(type(val), "__module__", None) in to_delete
                    ):
                        referenced = True
                        break
            if not referenced:
                imp_tokens = _extract_import_line_tokens(cand_mod, cand_file)
                if deleted_stems & imp_tokens:
                    referenced = True
            if referenced:
                to_delete.add(cand_name)
                changed = True
        if changed:
            _expand_package_descendants()

    # If any retained conftest.py or registered repo plugin was directly changed or depends on
    # an evicted module (including package descendants), request a clean worker restart instead
    # of leaving stale class/object references bound inside conftest fixtures/hooks.
    if _conftest_or_plugin_affected(
        session, repo_mods, direct_deleted, to_delete, normalized_targets
    ):
        _unlink_cached_pyc_files(pyc_source_paths)
        importlib.invalidate_caches()
        return True

    for mod_name in to_delete:
        mod_obj = sys.modules.pop(mod_name, None)
        if mod_obj is not None:
            _IMPORT_TOKENS_CACHE.pop(id(mod_obj), None)
        if "." in mod_name:
            parent_name, child_attr = mod_name.rsplit(".", 1)
            parent_mod = sys.modules.get(parent_name)
            if parent_mod is not None and (
                mod_obj is None or getattr(parent_mod, child_attr, None) is mod_obj
            ):
                with contextlib.suppress(AttributeError):
                    delattr(parent_mod, child_attr)

    # Remove cached CPython and pytest assertion-rewritten `.pyc` files for changed
    # `.py` paths so same-second, same-size edits never reload stale bytecode even when
    # a worker is invalidated directly without external PYTHONPYCACHEPREFIX pruning.
    _unlink_cached_pyc_files(pyc_source_paths)

    importlib.invalidate_caches()
    if hasattr(session, "_collection_cache"):
        session._collection_cache.clear()
    return False


def _normalize_cov_list(raw: Any) -> list[str]:
    if not raw:
        return []
    return [s.strip() for s in raw if isinstance(s, str) and s.strip()]


def _checkpoint_coverage_fast(cov: Any) -> None:
    """Flush live coverage lines/arcs to disk without walking unexecuted source trees.

    Full `cov.save()` runs `_post_save_work()`, which walks the entire `source=` tree
    to touch 0%-covered files (~25 ms/call on 150+-file repos, compounding across 16
    parallel workers). Intermediate crash-durability checkpoints only need executed
    data flushed (~1.3 ms); final worker shutdown still runs `cov.stop(); cov.save()`.
    """
    collector = getattr(cov, "_collector", None)
    data = getattr(cov, "_data", None)
    if collector is not None and data is not None and hasattr(collector, "flush_data"):
        collector.flush_data()
        data.write()
        return
    cov.save()


def _create_coverage_controller(
    cov_data_file: str | None,
    cov_source: list[str] | None = None,
    cov_include: list[str] | None = None,
    cov_omit: list[str] | None = None,
    cov_config: str | None = None,
    cov_branch: bool = False,
) -> Any:
    """Instantiate a CPython 3.12 sys.monitoring coverage controller when `--cov-sysmon` is enabled.

    Raises on missing `coverage` package or malformed `--cov-config` instead of silently returning None.
    """
    if not cov_data_file:
        return None
    import coverage

    Path(cov_data_file).parent.mkdir(parents=True, exist_ok=True)
    sources = _normalize_cov_list(cov_source)
    includes = _normalize_cov_list(cov_include)
    omits = _normalize_cov_list(cov_omit)
    kwargs: dict[str, Any] = {
        "data_file": cov_data_file,
        "data_suffix": False,
        "config_file": cov_config if cov_config else True,
    }
    if cov_branch:
        kwargs["branch"] = True
    if sources:
        # Clear `source_pkgs` too so per-invocation `--cov-source` overrides pyproject `source_pkgs`.
        kwargs["source"] = sources
        kwargs["source_pkgs"] = []
    elif includes:
        # Clear config `source`/`source_pkgs` so coverage.py honors CLI `--cov-include`.
        kwargs["source"] = []
        kwargs["source_pkgs"] = []
        kwargs["include"] = includes
    if omits:
        kwargs["omit"] = omits
    return coverage.Coverage(**kwargs)


_CONFLICTING_ADDOPTS_WITH_ARG = frozenset(
    {
        "--basetemp",
        "-n",
        "--numprocesses",
        "--maxprocesses",
        "--max-worker-restart",
        "--maxschedchunk",
        "--testrunuid",
        "--dist",
        "--tx",
        "--px",
        "--rsyncdir",
        "--rsyncignore",
        "--cov-report",
        "--cov-config",
        "--cov-fail-under",
        "--cov-context",
        "--cov-precision",
        "--lfnf",
        "--last-failed-no-failures",
        "--junitxml",
        "--junit-xml",
        "--junit-prefix",
        "--junitprefix",
    }
)
_CONFLICTING_ADDOPTS_OPTIONAL_ARG = frozenset({"--cov", "--cache-show"})
_CONFLICTING_ADDOPTS_BOOL = frozenset(
    {
        "-f",
        "--looponfail",
        "-d",
        "--boxed",
        "--forked",
        "--loadscope-reorder",
        "--no-loadscope-reorder",
        "--worksteal",
        "--cov-reset",
        "--no-cov-on-fail",
        "--no-cov",
        "--cov-append",
        "--cov-branch",
        "--lf",
        "--last-failed",
        "--ff",
        "--failed-first",
        "--nf",
        "--new-first",
        "--cache-clear",
    }
)
_DISABLED_WORKER_PLUGINS = frozenset(
    {"xdist", "xdist.looponfail", "cov", "pytest_cov", "cacheprovider"}
)
_KNOWN_BOOL_SHORT_FLAGS = frozenset({"v", "q", "x", "s", "l"})
_KEPT_VALUE_FLAGS = frozenset(
    {
        "-c",
        "--config-file",
        "-k",
        "-m",
        "-o",
        "--override-ini",
        "-p",
        "-r",
        "-W",
        "--pythonwarnings",
        "--tb",
        "--capture",
        "--maxfail",
        "--deselect",
        "--ignore",
        "--ignore-glob",
        "--rootdir",
        "--confcutdir",
        "--durations",
        "--durations-min",
    }
)
_ADDOPTS_CONFLICT_HINTS = (
    "--basetemp",
    "-n",
    "-f",
    "-d",
    "--numprocesses",
    "--maxprocesses",
    "--max-worker-restart",
    "--maxschedchunk",
    "--testrunuid",
    "--dist",
    "--tx",
    "--px",
    "--rsync",
    "--cov",
    "--no-cov",
    "--lfnf",
    "--last-failed",
    "--junit",
    "--looponfail",
    "--boxed",
    "--forked",
    "--loadscope",
    "--no-loadscope",
    "--worksteal",
    "--lf",
    "--ff",
    "--nf",
    "--failed-first",
    "--new-first",
    "--cache-",
    "-p",
)
_PYTEST_CONFIG_FILENAMES = (
    "pytest.ini",
    ".pytest.ini",
    "pytest.toml",
    ".pytest.toml",
    "pyproject.toml",
    "tox.ini",
    "setup.cfg",
)


def _strip_short_flag_cluster(
    tok: str, next_tok: str | None
) -> tuple[str | None, bool, bool] | None:
    if not tok.startswith("-") or tok.startswith("--") or len(tok) < 2:
        return None
    body = tok[1:]
    kept_prefix: list[str] = []
    modified = False
    for idx, ch in enumerate(body):
        rest = body[idx + 1 :]
        if ch in _KNOWN_BOOL_SHORT_FLAGS:
            kept_prefix.append(ch)
        elif ch in ("f", "d"):
            modified = True
        elif ch == "n":
            consume_next = (not rest) and (next_tok is not None)
            rebuilt = ("-" + "".join(kept_prefix)) if kept_prefix else None
            return (rebuilt, consume_next, False)
        elif ch == "p":
            if rest:
                if rest in _DISABLED_WORKER_PLUGINS:
                    rebuilt = ("-" + "".join(kept_prefix)) if kept_prefix else None
                    return (rebuilt, False, False)
                return ("-" + "".join(kept_prefix) + "p" + rest, False, False) if modified else None
            if next_tok is not None and next_tok in _DISABLED_WORKER_PLUGINS:
                rebuilt = ("-" + "".join(kept_prefix)) if kept_prefix else None
                return (rebuilt, True, False)
            return ("-" + "".join(kept_prefix) + "p", False, True) if modified else None
        else:
            trailing_value = (not rest) and (ch in ("c", "k", "m", "o", "r", "W"))
            return ("-" + "".join(kept_prefix) + body[idx:], False, trailing_value) if modified else None
    if modified:
        rebuilt = ("-" + "".join(kept_prefix)) if kept_prefix else None
        return (rebuilt, False, False)
    return None


def _strip_conflicting_addopts(tokens: list[str]) -> list[str]:
    """Strip only addopts flags that conflict with pyrn's worker plugins, sandbox basetemp, or shared output files."""
    kept: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        if tok == "--":
            kept.extend(tokens[i:])
            break
        flag = tok.split("=", 1)[0]
        has_eq = "=" in tok

        if tok in _CONFLICTING_ADDOPTS_BOOL:
            i += 1
            continue
        if flag in _CONFLICTING_ADDOPTS_WITH_ARG:
            if has_eq:
                i += 1
            elif i + 1 < n:
                i += 2
            else:
                i += 1
            continue
        if flag in _CONFLICTING_ADDOPTS_OPTIONAL_ARG:
            if has_eq:
                i += 1
            elif i + 1 < n and not tokens[i + 1].startswith("-"):
                i += 2
            else:
                i += 1
            continue
        short_res = _strip_short_flag_cluster(tok, tokens[i + 1] if i + 1 < n else None)
        if short_res is not None:
            rebuilt, consume_next, trailing_value = short_res
            if rebuilt is not None:
                kept.append(rebuilt)
                if trailing_value and i + 1 < n:
                    kept.append(tokens[i + 1])
                    i += 2
                    continue
            i += 2 if consume_next else 1
            continue
        if not has_eq and tok in _KEPT_VALUE_FLAGS:
            kept.append(tok)
            if i + 1 < n:
                kept.append(tokens[i + 1])
                i += 2
            else:
                i += 1
            continue
        kept.append(tok)
        i += 1
    return kept


def _extract_ini_overrides_and_inifile(
    config_file: str | None, extra_pytest_args: list[str]
) -> tuple[str | None, list[str]]:
    inifile = config_file
    overrides: list[str] = []
    i = 0
    n = len(extra_pytest_args)
    while i < n:
        tok = extra_pytest_args[i]
        if tok in ("-o", "--override-ini") and i + 1 < n:
            overrides.append(extra_pytest_args[i + 1])
            i += 2
        elif tok.startswith("--override-ini="):
            overrides.append(tok.split("=", 1)[1])
            i += 1
        elif tok.startswith("-o") and len(tok) > 2 and not tok.startswith("--"):
            overrides.append(tok[2:])
            i += 1
        elif tok == "-c" and i + 1 < n:
            inifile = extra_pytest_args[i + 1]
            i += 2
        elif tok.startswith("-c") and len(tok) > 2 and not tok.startswith("--"):
            inifile = tok[2:]
            i += 1
        else:
            i += 1
    return inifile, overrides


def _may_have_conflicting_addopts(
    project_root: Path,
    inifile: str | None,
    overrides: list[str],
    seed_args: list[str],
) -> bool:
    """Fast pre-check before importing `determine_setup`: True iff active config/overrides may contain conflicting `addopts`."""
    for ov in overrides:
        if "addopts" in ov.lower():
            return True

    cand_files: list[Path] = []
    if inifile:
        p = Path(inifile)
        if not p.is_absolute():
            p = project_root / p
        cand_files.append(p)
    else:
        seen_dirs: set[str] = set()
        start_dirs: list[Path] = []
        for raw_sd in seed_args:
            sd = Path(raw_sd)
            start_dirs.append(sd if sd.is_dir() else sd.parent)
        start_dirs.append(project_root)
        for base in start_dirs:
            cur = base
            while True:
                key = os.path.normcase(str(cur))
                if key in seen_dirs:
                    break
                seen_dirs.add(key)
                for fname in _PYTEST_CONFIG_FILENAMES:
                    fp = cur / fname
                    if fp.is_file():
                        cand_files.append(fp)
                parent = cur.parent
                if parent == cur:
                    break
                cur = parent

    for cfg_p in cand_files:
        try:
            text = cfg_p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return True
        if "addopts" in text.lower() and any(h in text for h in _ADDOPTS_CONFLICT_HINTS):
            return True
    return False


def _compute_sanitized_addopts_override(
    project_root: Path,
    config_file: str | None,
    extra_pytest_args: list[str],
    seed_args: list[str],
    configured_plugins: list[str],
) -> str | None:
    """Inspect active pytest config `addopts`; return sanitized `-o addopts=...` value ONLY if conflicts exist."""
    inifile, overrides = _extract_ini_overrides_and_inifile(config_file, extra_pytest_args)
    if not _may_have_conflicting_addopts(project_root, inifile, overrides, seed_args):
        return None
    try:
        import shlex
        from _pytest.config.findpaths import determine_setup
    except Exception:
        return None
    try:
        kwargs: dict[str, Any] = {
            "inifile": inifile,
            "args": seed_args,
            "rootdir_cmd_arg": str(project_root),
            "invocation_dir": project_root,
            "override_ini": overrides,
        }
        try:
            _, _, inicfg, *_ = determine_setup(**kwargs)
        except TypeError:
            kwargs.pop("override_ini", None)
            _, _, inicfg, *_ = determine_setup(**kwargs)
    except Exception:
        return None

    raw_val = inicfg.get("addopts") if isinstance(inicfg, dict) else None
    if raw_val is None:
        return None
    if hasattr(raw_val, "value"):
        raw_val = raw_val.value
    if isinstance(raw_val, str):
        try:
            tokens = shlex.split(raw_val)
        except ValueError:
            return None
    elif isinstance(raw_val, (list, tuple)):
        tokens = [str(x) for x in raw_val]
    else:
        return None
    if not tokens:
        return None
    # Remember explicit plugin requests even when the worker strips them from addopts.
    configured_plugins.extend(_extract_p_plugin_args(tokens))
    kept = _strip_conflicting_addopts(tokens)
    if kept == tokens:
        return None
    return shlex.join(kept)


_XDIST_GROUP_MARKER_LINE = (
    "xdist_group(name): group tests to run on the same worker "
    "(registered by pyrn when xdist is disabled)"
)


def _extract_p_plugin_args(tokens: list[str] | tuple[str, ...]) -> list[str]:
    """Extract plugin specs passed via `-p <name>` / `-p<name>` (including short-flag clusters)."""
    out: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = str(tokens[i])
        if tok == "--":
            break
        if tok == "-p":
            if i + 1 < n:
                out.append(str(tokens[i + 1]).strip())
                i += 2
                continue
            break
        if tok.startswith("-") and not tok.startswith("--") and len(tok) >= 2:
            body = tok[1:]
            for idx, ch in enumerate(body):
                if ch == "p":
                    rest = body[idx + 1 :]
                    if rest:
                        out.append(rest.strip())
                    elif i + 1 < n:
                        out.append(str(tokens[i + 1]).strip())
                        i += 1
                    break
                if ch in ("c", "k", "m", "o", "r", "W", "n"):
                    if idx + 1 == len(body) and i + 1 < n:
                        i += 1
                    break
        elif tok in _KEPT_VALUE_FLAGS and i + 1 < n:
            i += 2
            continue
        i += 1
    return out


def _pytest_plugin_installed(module: str, distribution: str, names: tuple[str, ...]) -> bool:
    """Check for a pytest11 entry point without importing a suppressed plugin."""
    import importlib.metadata
    import importlib.util

    try:
        spec = importlib.util.find_spec(module)
    except (ImportError, ValueError, AttributeError):
        return False
    if spec is None:
        return False
    try:
        dist = importlib.metadata.distribution(distribution)
    except importlib.metadata.PackageNotFoundError:
        try:
            return any(
                ep.name in names
                for ep in importlib.metadata.entry_points(group="pytest11")
            )
        except Exception:
            return False
    except Exception:
        return False
    return any(ep.group == "pytest11" and ep.name in names for ep in dist.entry_points)


def _restore_suppressed_markers(
    py_config: Any,
    extra_pytest_args: list[str],
    orig_env_addopts: str | None,
    configured_plugins: list[str],
) -> bool:
    """Restore markers of plugins PyRN suppressed. Return whether to provide no_cover."""
    pm = py_config.pluginmanager
    existing_markers = {
        line.split(":", 1)[0].split("(", 1)[0].strip()
        for line in py_config.getini("markers") or ()
        if isinstance(line, str)
    }
    user_plugin_args = configured_plugins + _extract_p_plugin_args(extra_pytest_args)
    ini_addopts = py_config.getini("addopts")
    if isinstance(ini_addopts, (list, tuple)):
        user_plugin_args.extend(_extract_p_plugin_args(ini_addopts))
    if orig_env_addopts:
        import shlex

        with contextlib.suppress(ValueError):
            user_plugin_args.extend(_extract_p_plugin_args(shlex.split(orig_env_addopts)))
    user_plugin_args.extend(
        part.strip()
        for part in os.environ.get("PYTEST_PLUGINS", "").split(",")
        if part.strip()
    )

    autoload_disabled = bool(os.environ.get("PYTEST_DISABLE_PLUGIN_AUTOLOAD")) or bool(
        getattr(py_config.option, "disable_plugin_autoload", False)
    )

    def suppressed(name: str, *aliases: str) -> bool:
        names = (name, *aliases)
        return (
            pm.is_blocked(name)
            and not any(pm.hasplugin(n) or "no:" + n in user_plugin_args for n in names)
            and (not autoload_disabled or any(n in user_plugin_args for n in names))
        )

    if (
        "xdist_group" not in existing_markers
        and suppressed("xdist", "xdist.plugin")
        and _pytest_plugin_installed("xdist", "pytest-xdist", ("xdist",))
    ):
        py_config.addinivalue_line("markers", _XDIST_GROUP_MARKER_LINE)
    if not (
        suppressed("cov", "pytest_cov", "pytest_cov.plugin")
        and _pytest_plugin_installed("pytest_cov", "pytest-cov", ("pytest_cov", "cov"))
    ):
        return False
    if "no_cover" not in existing_markers:
        py_config.addinivalue_line("markers", "no_cover: disable coverage for this test.")
    return True


def _independent_conftests(session: Any, initial_plugins: set[int], root: str,
                            root_lower: str) -> list[str] | None:
    """Report only already loaded conftests, without collecting or importing anything.

    A fixture registered on another worker or later during collection is also
    checked at setup. Unknown plugin and fixture managers do not opt in.
    """
    try:
        pm = session.config.pluginmanager
        for plugin in pm.get_plugins():
            if id(plugin) in initial_plugins:
                continue
            if type(plugin) is ModuleType:
                module = vars(plugin).get("__name__")
            elif type(plugin) is type:
                # pytest 8 registers its legacy tmpdir plugin as a class.
                module = vars(plugin).get("__module__")
            else:
                module = type(plugin).__module__
            if type(module) is not str or not module.startswith("_pytest."):
                return None
        manager = session._fixturemanager
        if hasattr(manager, "_get_all_fixture_defs"):
            definitions = manager._get_all_fixture_defs()
        else:
            definitions = (fd for entries in manager._arg2fixturedefs.values() for fd in entries)
        for fixture in definitions:
            if fixture.scope != "package":
                continue
            # pytest's get_scope_package falls back to Session for global
            # plugins. A package declaration alone cannot tell us the owner.
            if getattr(fixture, "node", None) is session:
                continue
            # Before pytest exposed the collector, a plugin fixture had
            # no location and an empty baseid. Rule out a root Package
            # whose nodeid could match that empty string.
            if (not hasattr(fixture, "node") and fixture.baseid == ""
                    and not fixture.has_location
                    and not (session.config.rootpath / "__init__.py").exists()):
                continue
            return None
        # Recent pytest versions defer parsing a conftest until its directory
        # is collected. Inspect only concrete marker objects. Never evaluate
        # user descriptors or a scope callback a second time.
        if getattr(manager, "_pending_conftests", None):
            from _pytest.fixtures import FixtureFunctionDefinition

            for holder in manager._pending_conftests.values():
                if type(holder) is not ModuleType:
                    return None
                namespace = vars(holder)
                if "__dir__" in namespace or "__getattr__" in namespace:
                    return None
                for value in namespace.values():
                    if type(value) is FixtureFunctionDefinition:
                        scope = value._fixture_function_marker.scope
                        if type(scope) is not str or scope == "package":
                            return None
        paths = set()
        for plugin in pm._conftest_plugins:
            path = _normalize_repo_rel(vars(plugin).get("__file__"), root, root_lower)
            if not path:
                return None
            paths.add(path)
        result = sorted(paths)
        # The handshake also has a bounded allowance for absent boot assets.
        if len(json.dumps(result, ensure_ascii=True)) <= 8192:
            return result
    except Exception:
        pass
    return None


def main() -> int:
    global _COLLECTION_ASSET_OBSERVER

    t_boot0 = time.perf_counter()
    if len(sys.argv) < 2:
        sys.stderr.write("usage: pyrn_worker.py <config_json>\n")
        return 2

    cfg = json.loads(sys.argv[1])
    host: str = cfg["host"]
    port: int = int(cfg["port"])
    auth_token: str = cfg["auth_token"]
    worker_id: str = cfg["worker_id"]
    lane: str = cfg["lane"]
    project_root = Path(cfg["project_root"]).resolve()
    raw_config_file: str | None = cfg.get("config_file")
    config_file: str | None = None
    if raw_config_file:
        try:
            p_cfg = Path(raw_config_file)
            config_file = str(p_cfg.resolve()) if p_cfg.exists() else raw_config_file
        except OSError:
            config_file = raw_config_file
    raw_trusted_config_root: str | None = cfg.get("trusted_config_root")
    trusted_config_root: Path | None = None
    if raw_trusted_config_root:
        try:
            p_tcr = Path(raw_trusted_config_root)
            if p_tcr.is_dir():
                trusted_config_root = p_tcr.resolve()
        except OSError:
            trusted_config_root = None
    raw_conftest_seed_dir: str | None = cfg.get("conftest_seed_dir")
    conftest_seed_dir: str | None = None
    if raw_conftest_seed_dir:
        try:
            p_seed = Path(raw_conftest_seed_dir)
            conftest_seed_dir = str(p_seed.resolve()) if p_seed.exists() else raw_conftest_seed_dir
        except OSError:
            conftest_seed_dir = raw_conftest_seed_dir
    extra_conftest_seeds: list[str] = []
    for raw_extra_seed in cfg.get("extra_conftest_seeds") or ():
        if not isinstance(raw_extra_seed, str) or not raw_extra_seed:
            continue
        try:
            p_extra = Path(raw_extra_seed)
            resolved_extra = str(p_extra.resolve()) if p_extra.exists() else raw_extra_seed
        except OSError:
            resolved_extra = raw_extra_seed
        if resolved_extra not in extra_conftest_seeds:
            extra_conftest_seeds.append(resolved_extra)
    initial_markers: str | None = cfg.get("markers")
    sqlite_template_path: str = cfg.get("sqlite_template_path") or ""
    extra_pytest_args: list[str] = list(cfg.get("extra_pytest_args") or [])
    pure_autouse_guards: frozenset[str] = frozenset(cfg.get("pure_autouse_guards") or ())
    pure_collection_hooks: frozenset[str] = frozenset(cfg.get("pure_collection_hooks") or ())
    pure_static_collection_files: frozenset[str] = frozenset(
        cfg.get("pure_static_collection_files") or ()
    )
    raw_tainted_markers = cfg.get("tainted_markers")
    tainted_markers: frozenset[str] = (
        frozenset(m.strip() for m in raw_tainted_markers if isinstance(m, str) and m.strip())
        if raw_tainted_markers is not None
        else _DEFAULT_TAINTED_MARKERS
    )
    raw_tainted_fixtures = cfg.get("tainted_fixtures")
    tainted_fixtures: frozenset[str] = (
        frozenset(f.strip() for f in raw_tainted_fixtures if isinstance(f, str) and f.strip())
        if raw_tainted_fixtures is not None
        else _DEFAULT_TAINTED_FIXTURES
    )
    boot_cov_data_file: str | None = cfg.get("cov_data_file")
    boot_cov_source: list[str] = _normalize_cov_list(cfg.get("cov_source"))
    boot_cov_include: list[str] = _normalize_cov_list(cfg.get("cov_include"))
    boot_cov_omit: list[str] = _normalize_cov_list(cfg.get("cov_omit"))
    boot_cov_config: str | None = cfg.get("cov_config")
    boot_cov_branch: bool = bool(cfg.get("cov_branch", False))
    boot_cov_opts = (
        tuple(boot_cov_source),
        tuple(boot_cov_include),
        tuple(boot_cov_omit),
        boot_cov_config,
        boot_cov_branch,
    )
    cov_data_file: str | None = boot_cov_data_file
    cov_opts = boot_cov_opts

    os.chdir(project_root)
    if str(project_root) not in sys.path:
        sys.path.insert(0, str(project_root))

    db_stats: dict[str, Any] = {
        "db_setup_ms": 0.0,
        "db_template_hit": False,
        "db_template_hits": 0,
    }
    if sqlite_template_path:
        _install_sqlite_template_hook(sqlite_template_path, db_stats)

    import types

    capture_boot_trace = bool(cfg.get("capture_boot_trace", True))
    raw_root = Path(os.path.abspath(cfg["project_root"]))
    early_assets = _EarlyPytestAssets(project_root, raw_root) if capture_boot_trace else None
    with _capture_early_pytest_assets(early_assets):
        import _pytest
        import pytest
        from _pytest.config import Config, _prepareconfig
        from _pytest.main import Session

    # Start coverage AFTER importing pytest internals (avoiding tracing ~150 pytest/pluggy
    # modules during worker boot) and BEFORE `_prepareconfig`/conftest/Django/user code so
    # all project imports, class/function definitions, and module constants are measured.
    cov_ctrl: Any = None
    cov_running = False
    finalize_cov_on_shutdown = False
    if cov_data_file:
        try:
            cov_ctrl = _create_coverage_controller(
                cov_data_file,
                cov_source=boot_cov_source,
                cov_include=boot_cov_include,
                cov_omit=boot_cov_omit,
                cov_config=boot_cov_config,
                cov_branch=boot_cov_branch,
            )
            if cov_ctrl is not None:
                cov_ctrl.start()
                cov_running = True
        except Exception as exc:
            sys.stderr.write(f"coverage initialization failed: {type(exc).__name__}: {exc}\n")
            sys.stderr.flush()
            return 2

    _trusted_dirs_cache: list[tuple[str, tuple[str, ...]]] = []

    def _get_trusted_dirs() -> tuple[str, tuple[str, ...]]:
        if not _trusted_dirs_cache:
            import site
            import sysconfig

            t_pytest = os.path.realpath(os.path.dirname(_pytest.__file__))
            _sc_paths = sysconfig.get_paths()
            _site_candidates: list[str] = [
                p for k in ("purelib", "platlib") for p in (_sc_paths.get(k),) if p
            ]
            if hasattr(site, "getsitepackages"):
                with contextlib.suppress(Exception):
                    _site_candidates.extend(site.getsitepackages())
            if hasattr(site, "getusersitepackages"):
                with contextlib.suppress(Exception):
                    _usp = site.getusersitepackages()
                    if isinstance(_usp, str):
                        _site_candidates.append(_usp)
            t_site = tuple(sorted({os.path.realpath(p) for p in _site_candidates if p}))
            _trusted_dirs_cache.append((t_pytest, t_site))
        return _trusted_dirs_cache[0]

    root_s = str(project_root)
    if not root_s.endswith(os.sep):
        root_s = root_s + os.sep
    root_str = root_s
    root_lower = root_s.lower()
    trusted_getoption = (Config.getoption, getattr(Config.getoption, "__code__", None), getattr)
    session_teardown = Session.teardown
    session_teardown_code = getattr(session_teardown, "__code__", None)
    stock_tmp_path_teardown = _stock_tmp_path_teardown_guard()
    stock_logging_snapshot = _stock_logging_registration_snapshot(*_get_trusted_dirs())
    worker_plugin = _WorkerPlugin(root_str, root_lower, pytest.Module)
    extra_benign: list[str] = []
    if sqlite_template_path:
        extra_benign.append(os.path.dirname(os.path.abspath(sqlite_template_path)))
    boot_reflect_lines = cfg.get("reflect_symbol_lines")
    boot_reflect_lines_loaded = isinstance(boot_reflect_lines, dict)
    if boot_reflect_lines is None:
        rl_file = cfg.get("reflect_symbol_lines_file")
        if isinstance(rl_file, str) and rl_file:
            try:
                with open(rl_file, "r", encoding="utf-8") as _rl_fh:
                    _loaded_rl = json.load(_rl_fh)
                if isinstance(_loaded_rl, dict):
                    boot_reflect_lines = _loaded_rl
                    boot_reflect_lines_loaded = True
                else:
                    print(
                        "pyrn_worker: ignoring non-dict reflect_symbol_lines_file",
                        file=sys.stderr,
                    )
            except Exception as _rl_exc:
                boot_reflect_lines = None
                boot_reflect_lines_loaded = False
                print(
                    f"pyrn_worker: failed to read reflect_symbol_lines_file: {type(_rl_exc).__name__}",
                    file=sys.stderr,
                )
    check_items = (
        capture_boot_trace and boot_reflect_lines_loaded
        and boot_reflect_lines.pop("\0item-inputs:v1", None) == []
    )
    tracer = _WorkerTracer(
        root=project_root,
        tainted_markers=tainted_markers,
        tainted_fixtures=tainted_fixtures,
        extra_benign_dirs=tuple(extra_benign),
        raw_root=raw_root,
        reflect_symbol_lines=boot_reflect_lines,
        boot_site_dirs=_get_trusted_dirs()[1],
        trusted_pytest_dir=_get_trusted_dirs()[0],
        metadata_root_watch=cfg.get("metadata_root_watch") is True,
        workspace_config=(
            capture_boot_trace and boot_reflect_lines_loaded
            and boot_reflect_lines.pop("\0workspace-config:v1", None) == []
        ),
    )
    early_boot_requires_restart = early_assets is not None and early_assets.merge_into(tracer)

    class _FixtureTracePlugin:
        check_package_scope: frozenset[str] | None = None

        @pytest.hookimpl(hookwrapper=True)
        def pytest_fixture_setup(self, fixturedef: Any, request: Any) -> Any:
            # Parametrization can promote a function fixture to package scope.
            # Outside a package pytest falls back to Session ownership.
            if (
                self.check_package_scope is not None
                and request.scope == "package"
                and isinstance(request.node, pytest.Package)
                and _normalize_repo_rel(
                    request.node.path, root_str, root_lower, allow_root=True
                ) not in self.check_package_scope
            ):
                pytest.fail(
                    f"Unexpected package fixture {fixturedef.argname!r} for {request.node.nodeid!r}. "
                    "Discovery scheduled independent units. Stopping before duplicate setup.",
                    pytrace=False,
                )
            active_tr = _ACTIVE_TRACER
            token = (
                active_tr.begin_fixture_setup(fixturedef) if active_tr is not None else None
            )
            try:
                yield
            finally:
                if active_tr is not None and token is not None:
                    active_tr.end_fixture_setup(fixturedef, token)

    fixture_trace_plugin = _FixtureTracePlugin()

    class _NoCoverHook:
        @pytest.hookimpl(hookwrapper=True)
        def pytest_runtest_call(self, item: Any) -> Any:
            # Pytest-cov leaves fixture setup and teardown covered. The daemon can
            # change controllers between units, so consult the current one here.
            if not cov_running or not (
                item.get_closest_marker("no_cover") or "no_cover" in getattr(item, "fixturenames", ())
            ):
                yield
                return
            cov_ctrl.stop()
            try:
                yield
            finally:
                cov_ctrl.start()

    class _NoCoverPlugin(_NoCoverHook):
        @pytest.fixture
        def no_cover(self) -> None:
            """Request the same call-phase exclusion as pytest.mark.no_cover."""

    input_plugin = _item_input_plugin(pytest, tracer, _get_trusted_dirs()[0]) if check_items else None

    pytest_args: list[str] = [
        "-p",
        "no:cacheprovider",
        "-p",
        "no:xdist",
        "-p",
        "no:xdist.looponfail",
        "-p",
        "no:cov",
        "--rootdir",
        str(project_root),
        "--confcutdir",
        str(project_root),
    ]
    worker_tmp = os.environ.get("TMPDIR") or os.environ.get("TEMP")
    if worker_tmp:
        pytest_args.extend(["--basetemp", str(Path(worker_tmp) / "t")])
    if config_file:
        pytest_args.extend(["-c", str(config_file)])
    if initial_markers:
        pytest_args.extend(["-m", initial_markers])
    pytest_args.extend(extra_pytest_args)

    seed_args: list[str] = []
    if conftest_seed_dir and Path(conftest_seed_dir).exists():
        seed_args.append(str(conftest_seed_dir))
    for extra_seed in extra_conftest_seeds:
        if extra_seed not in seed_args and Path(extra_seed).exists():
            seed_args.append(extra_seed)

    configured_plugins: list[str] = []
    if "sanitized_addopts" in cfg:
        sanitized_addopts: str | None = cfg.get("sanitized_addopts")
    else:
        sanitized_addopts = _compute_sanitized_addopts_override(
            project_root, config_file, extra_pytest_args, seed_args, configured_plugins
        )
    if sanitized_addopts is not None:
        pytest_args.extend(["-o", f"addopts={sanitized_addopts}"])

    if seed_args:
        pytest_args.extend(seed_args)

    # Suppress `PYTEST_ADDOPTS` during pytest config boot when Rust already forwarded its sanitized
    # tokens into `extra_pytest_args` (preventing repeatable options like `action="append"`, `-v`,
    # `-W`, `-o`, or `-p` from being parsed twice), then restore the env var in `finally:` for any
    # test that inspects `os.environ["PYTEST_ADDOPTS"]`. Standalone worker invocations without
    # `env_addopts_forwarded` fall back to sanitizing `PYTEST_ADDOPTS` directly.
    orig_env_addopts = os.environ.get("PYTEST_ADDOPTS")
    restored_env_addopts = False
    if orig_env_addopts is not None:
        if cfg.get("env_addopts_forwarded"):
            os.environ.pop("PYTEST_ADDOPTS", None)
            restored_env_addopts = True
        elif orig_env_addopts:
            import shlex

            with contextlib.suppress(ValueError):
                env_tokens = shlex.split(orig_env_addopts)
                kept_env_tokens = _strip_conflicting_addopts(env_tokens)
                if kept_env_tokens != env_tokens:
                    os.environ["PYTEST_ADDOPTS"] = shlex.join(kept_env_tokens)
                    restored_env_addopts = True

    devnull_out = _DevNullStream()
    if capture_boot_trace:
        tracer.begin_boot_capture()
        if input_plugin is not None:
            input_plugin.epoch = _SIGNATURE_MONITOR_EPOCH
    else:
        # Fail closed if a traced unit is ever sent to a worker booted without boot capture.
        tracer.untraced_imports_occurred = True
    try:
        with contextlib.redirect_stdout(devnull_out):
            boot_plugins: list[Any] = [worker_plugin, fixture_trace_plugin]
            if input_plugin is not None:
                boot_plugins.append(input_plugin)
            try:
                py_config = _prepareconfig(pytest_args, plugins=boot_plugins)
            except Exception as exc:
                # Pytest can wrap an import-time warning in PluginImportFailure.
                # Keep the cause visible even in a bounded worker stderr tail.
                if isinstance(exc.__cause__, Warning):
                    cause = exc.__cause__
                    raise RuntimeError(f"{type(cause).__name__}: {cause}") from exc
                raise
            if _restore_suppressed_markers(
                py_config, extra_pytest_args, orig_env_addopts, configured_plugins
            ):
                worker_plugin.no_cover_plugin = _NoCoverPlugin()
            elif any(
                getattr(py_config.pluginmanager.getplugin(name), "__name__", None) == "pytest_cov.plugin"
                for name in ("pytest_cov", "pytest_cov.plugin", "cov")
            ):
                # An explicit pytest-cov plugin provides the fixture and marker,
                # but only PyRN controls the worker's coverage.py instance.
                worker_plugin.no_cover_plugin = _NoCoverHook()
            if worker_plugin.no_cover_plugin is not None:
                py_config.pluginmanager.register(worker_plugin.no_cover_plugin, "pyrn-no-cover")
            initial_plugins = {id(plugin) for plugin in py_config.pluginmanager.get_plugins()}
            with worker_plugin.startup_warnings(py_config):
                py_config._do_configure()
                session = Session.from_config(py_config)
                py_config.hook.pytest_sessionstart(session=session)
            for seed_path in seed_args:
                if Path(seed_path).exists():
                    with contextlib.suppress(Exception):
                        py_config.pluginmanager._getconftestmodules(Path(seed_path))
    finally:
        if capture_boot_trace:
            tracer.end_boot_capture()
        if restored_env_addopts:
            os.environ["PYTEST_ADDOPTS"] = orig_env_addopts  # type: ignore[assignment]

    def _stock_session_finalizers_only() -> bool:
        # A session callback can change a plugin's reporting state during shutdown.
        finalizers, _ = session._setupstate.stack.get(session, ([], None))
        return not finalizers or (
            type(finalizers[0]) is MethodType
            and finalizers[0].__self__ is session
            and finalizers[0].__func__ is session_teardown
            and session_teardown_code is not None
            and session_teardown.__code__ is session_teardown_code
            and (
                len(finalizers) == 1
                or (
                    len(finalizers) == 2
                    and stock_tmp_path_teardown is not None
                    and stock_tmp_path_teardown(session, py_config, tracer, finalizers[1])
                )
            )
        )

    def _logfire_is_inactive(impl: Any) -> bool:
        return _logfire_completion_disabled(
            impl, py_config, trusted_getoption
        ) and _stock_session_finalizers_only()

    inline_snapshot_guard = None
    inline_snapshot_guard_initialized = False

    def _record_session_finalization_requirement() -> None:
        nonlocal finalize_cov_on_shutdown, inline_snapshot_guard, inline_snapshot_guard_initialized
        finalize_without_results = False

        def inline_snapshot_is_inactive(impl: Any) -> bool:
            nonlocal finalize_without_results, inline_snapshot_guard, inline_snapshot_guard_initialized
            if not inline_snapshot_guard_initialized:
                inline_snapshot_guard = _inline_snapshot_completion_guard()
                inline_snapshot_guard_initialized = True
            if (
                inline_snapshot_guard is None
                or not inline_snapshot_guard[0](impl, py_config, trusted_getoption)
                or not _stock_session_finalizers_only()
            ):
                return False
            # The plugin still owns input capture and temporary-directory cleanup.
            finalize_without_results = True
            return True

        # Never keep hook, plugin, or thread evidence across this handoff.
        if inline_snapshot_guard is not None:
            with contextlib.suppress(Exception):
                inline_snapshot_guard[1]()
        trusted_pytest_dir, trusted_site_dirs = _get_trusted_dirs()
        needs_results = _requires_session_finalization(
            py_config, trusted_pytest_dir, trusted_site_dirs, root_str, root_lower,
            _logfire_is_inactive, inline_snapshot_is_inactive,
        )
        if needs_results or finalize_without_results:
            if active_cov is not None and not continuous_cold_cov:
                finalize_cov_on_shutdown = True
            event = "session_finalization_required" if needs_results else "session_finalization_requested"
            chan.send({"event": event})

    # Preserve marker/keyword expressions loaded from project addopts or extra_pytest_args
    # when per-unit commands omit explicit CLI `-m`/`-k`.
    default_markexpr: str = (
        "" if initial_markers else str(getattr(py_config.option, "markexpr", "") or "")
    )
    default_keyword: str = str(getattr(py_config.option, "keyword", "") or "")

    plugin_manager = py_config.pluginmanager
    baseline_plugins: set[int] = {id(p) for p in plugin_manager.get_plugins()}
    saw_dynamic_plugin_register = False
    orig_pm_register = plugin_manager.register
    orig_pm_unregister = plugin_manager.unregister
    stock_logging = (
        plugin_manager.get_plugin("logging-plugin")
        if stock_logging_snapshot is not None
        and not {"register", "unregister", "parse_hookimpl_opts", "get_hookcallers"}.intersection(
            vars(plugin_manager)
        )
        else None
    )
    logging_restore: tuple[_ActiveTestCapture, tuple[Any, ...], dict[str, Any]] | None = None
    restored_stock_logging = False

    def _tracked_pm_unregister(plugin: Any = None, name: str | None = None) -> Any:
        nonlocal logging_restore, saw_dynamic_plugin_register
        if logging_restore is not None:
            saw_dynamic_plugin_register = True
        elif (
            stock_logging is not None
            and stock_logging_snapshot is not None
            and plugin_manager.get_plugin("logging-plugin") is stock_logging
            and (
                (name == "logging-plugin" and (plugin is None or plugin is stock_logging))
                or (name is None and plugin is stock_logging)
            )
        ):
            capture = tracer.active
            before = (
                stock_logging_snapshot(py_config, session, stock_logging, fixture_parser)
                if capture else None
            )
            if capture is None or not before:
                saw_dynamic_plugin_register = True
            else:
                tracer._add_cap_taint(capture, "dynamic:pytest_logging_registration")
                logging_restore = (capture, before, vars(stock_logging).copy())
        return orig_pm_unregister(plugin=plugin, name=name)

    def _tracked_pm_register(plugin: Any, name: str | None = None) -> Any:
        nonlocal logging_restore, restored_stock_logging, saw_dynamic_plugin_register
        if (
            logging_restore is not None
            and plugin is stock_logging
            and name == "logging-plugin"
            and tracer.active is logging_restore[0]
            and stock_logging_snapshot(py_config, session, stock_logging, fixture_parser) == ()
        ):
            _, before, instance_state = logging_restore
            registered_name = orig_pm_register(plugin, name=name)
            if (
                registered_name == name
                and stock_logging_snapshot(py_config, session, stock_logging, fixture_parser) == before
                and vars(stock_logging).keys() == instance_state.keys()
                and all(vars(stock_logging)[key] is value for key, value in instance_state.items())
            ):
                logging_restore = None
                restored_stock_logging = True
                return registered_name
            saw_dynamic_plugin_register = True
            return registered_name

        conftest_mods = getattr(plugin_manager, "_conftest_plugins", None) or ()
        pfile = getattr(plugin, "__file__", None)
        is_repo_conftest = bool(
            isinstance(plugin, types.ModuleType)
            and plugin in conftest_mods
            and isinstance(pfile, str)
            and Path(pfile).name == "conftest.py"
            and _normalize_repo_rel(pfile, root_str, root_lower) is not None
            and _normalize_repo_rel(os.path.realpath(pfile), root_str, root_lower) is not None
        )
        # A later observer can replay the historic logging registration.
        if not is_repo_conftest or restored_stock_logging or logging_restore is not None:
            saw_dynamic_plugin_register = True
        return orig_pm_register(plugin, name=name)

    plugin_manager.register = _tracked_pm_register  # type: ignore[method-assign]
    if stock_logging is not None:
        plugin_manager.unregister = _tracked_pm_unregister  # type: ignore[method-assign]

    def _has_dynamic_plugin_registered() -> bool:
        if saw_dynamic_plugin_register or logging_restore is not None:
            return True
        conftest_ids = {
            id(c)
            for c in (getattr(py_config.pluginmanager, "_conftest_plugins", None) or ())
        }
        return any(
            id(p) not in baseline_plugins and id(p) not in conftest_ids
            for p in py_config.pluginmanager.get_plugins()
        )

    worker_received_unit = False
    worker_executed_any_test = False
    worker_had_failures = False
    worker_had_collect_errors = False
    session_exited: int | None = None
    worker_prior_non_static_files = False
    keepalive_sentinel = _make_keepalive_item(session)
    module_safe_cache: dict[Path, bool] = {}
    runtest_hook_cache: dict[tuple[str, int], bool] = {}
    saved_session_fdefs: dict[tuple[str, str], list[Any]] = {}
    fixture_parser = _install_session_fixture_preserver(session, saved_session_fdefs)
    cached_collection_hooks_key: Any = None
    cached_has_unverified_hooks: bool = True
    cov_save_count = 0
    cov_save_budget_ms = 0.0
    last_cov_save_t = time.perf_counter()
    boot_module_names: frozenset[str] = frozenset(sys.modules.keys())
    executed_test_modules: set[str] = set()
    mp_tracker = _MonkeyPatchLeakTracker()
    mp_tracker.install()

    boot_ms = round((time.perf_counter() - t_boot0) * 1000.0, 3)

    chan = _JsonChannel(host, port)
    hello: dict[str, Any] = {
        "event": "hello",
        "independent_conftests": _independent_conftests(session, initial_plugins, root_str, root_lower),
        "auth_token": auth_token,
        "worker_id": worker_id,
        "pid": os.getpid(),
        "lane": lane,
        "boot_ms": boot_ms,
        "reflect_lines_loaded": boot_reflect_lines_loaded,
        "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK if _AUDIT_HOOK_INSTALLED else None,
    }
    # Leave room for the rest of Hello under the supervisor's 64 KiB limit.
    # Omitting the field tells the daemon to recycle this worker before reuse.
    # Retained early data reads have no per-request version proof in the daemon.
    retained = tracer._retained_collection_cap
    if capture_boot_trace and not early_boot_requires_restart and not (retained.listed_dirs or retained.taint_reasons):
        absent_assets = sorted(tracer._boot_absent_assets)
        if len(json.dumps(absent_assets, separators=(",", ":"), ensure_ascii=True)) <= 48 * 1024:
            hello["boot_absent_assets"] = absent_assets
    chan.send(hello)

    def send_completion(payload: dict[str, Any]) -> None:
        worker_plugin.flush_warnings(chan, py_config)
        chan.send(payload)

    exit_code = 0
    recycle_reason: str | None = None
    try:
        while True:
            msg = chan.recv()
            if msg is None:
                break
            cmd = msg.get("cmd")
            if cmd == "ping":
                chan.send({
                    "event": "pong",
                    "worker_id": worker_id,
                    "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK if _AUDIT_HOOK_INSTALLED else None,
                })
                continue
            if cmd == "shutdown":
                break
            if cmd == "invalidate":
                # Plugin objects survive the normal reset between daemon requests.
                if retained.read_assets or retained.listed_dirs or retained.taint_reasons:
                    recycle_reason = "worker restart required: a collection hook read checkout data"
                    break
                inv_paths = msg.get("changed_paths") or []
                if inv_paths:
                    worker_prior_non_static_files = True
                    if _invalidate_changed_modules(inv_paths, project_root, session):
                        recycle_reason = (
                            "worker restart required: retained conftest depends on invalidated modules"
                        )
                        break
                    tracer.on_invalidate(inv_paths)
                    module_safe_cache.clear()
                    runtest_hook_cache.clear()
                    cached_collection_hooks_key = None
                    if any(Path(p).name == "conftest.py" for p in inv_paths):
                        saved_session_fdefs.clear()
                if _django_is_configured():
                    _reset_django_runtime_state(
                        executed_test_modules,
                        boot_module_names,
                        session,
                        saved_session_fdefs,
                        root_str,
                        root_lower,
                        mp_tracker=mp_tracker,
                    )
                else:
                    mp_tracker.undo_orphaned()
                executed_test_modules.clear()
                session_exited = None
                session.testsfailed = 0
                if hasattr(session, "_shouldstop"):
                    session._shouldstop = False
                else:
                    session.shouldstop = False
                if hasattr(session, "_shouldfail"):
                    session._shouldfail = False
                else:
                    session.shouldfail = False
                worker_had_failures = False
                worker_had_collect_errors = False
                finalize_cov_on_shutdown = False
                chan.send({
                    "event": "invalidated",
                    "worker_id": worker_id,
                    "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                })
                continue
            if cmd != "run_unit":
                chan.send({"event": "worker_error", "message": f"unknown cmd: {cmd}"})
                continue

            worker_received_unit = True
            allowed_roots = msg.get("check_package_scope")
            fixture_trace_plugin.check_package_scope = (
                frozenset(allowed_roots) if allowed_roots is not None else None
            )
            unit_id: str = msg["unit_id"]
            paths: list[str] = msg["paths"]
            markers: str | None = msg.get("markers")
            keyword: str | None = msg.get("keyword")
            shard_index: int = int(msg.get("shard_index", 0))
            shard_total: int = int(msg.get("shard_total", 1))
            explicit_nodeids: list[str] | None = msg.get("explicit_nodeids")
            exclude_nodeids: list[str] | None = msg.get("exclude_nodeids")
            fast_path_enabled: bool = bool(msg.get("fast_path", True))
            changed_paths: list[str] = msg.get("changed_paths") or []
            trace_enabled: bool = bool(msg.get("trace", False))
            trace_granularity: str = str(msg.get("trace_granularity") or "file")
            trace_symbols: bool = bool(msg.get("trace_symbols", True))
            unit_reflect_lines: Any = msg.get("reflect_symbol_lines")
            unit_cov_file: str | None = msg.get("cov_data_file")
            unit_cov_source: list[str] = _normalize_cov_list(msg.get("cov_source"))
            unit_cov_include: list[str] = _normalize_cov_list(msg.get("cov_include"))
            unit_cov_omit: list[str] = _normalize_cov_list(msg.get("cov_omit"))
            unit_cov_config: str | None = msg.get("cov_config")
            unit_cov_branch: bool = bool(msg.get("cov_branch", False))
            raw_maxfail = msg.get("maxfail")
            unit_maxfail: int | None = int(raw_maxfail) if raw_maxfail is not None and int(raw_maxfail) > 0 else None
            collect_only: bool = bool(msg.get("collect_only", False))
            def _norm_speculative_rel(raw: Any) -> str:
                s = str(raw).replace("\\", "/")
                while s.startswith("./"):
                    s = s[2:]
                return s

            speculative_custom_set: set[str] = {
                _norm_speculative_rel(p)
                for p in (msg.get("speculative_custom_paths") or ())
            }
            raw_explicit_init_paths = msg.get("explicit_init_paths")
            explicit_init_paths_list: list[Any] | None = (
                list(raw_explicit_init_paths)
                if isinstance(raw_explicit_init_paths, list)
                else None
            )

            # Always restore working directory to project root before collecting/executing a unit.
            with contextlib.suppress(OSError):
                os.chdir(project_root)

            if (
                session_exited is not None
                or getattr(session, "shouldstop", False)
                or getattr(session, "shouldfail", False)
            ):
                chan.send(
                    {
                        "event": "unit_collected",
                        "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                        "unit_id": unit_id,
                        "nodeids": [],
                        "deselected": 0,
                        "collect_ms": 0.0,
                    }
                )
                send_completion(
                    {
                        "event": "unit_done",
                        "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                        "unit_id": unit_id,
                        "db_setup_ms": 0.0,
                        "db_template_hit": False,
                        "db_template_hits": 0,
                    }
                )
                continue

            if changed_paths:
                if _invalidate_changed_modules(changed_paths, project_root, session):
                    recycle_reason = (
                        "worker restart required: retained conftest depends on invalidated modules"
                    )
                    break
                tracer.on_invalidate(changed_paths)
                module_safe_cache.clear()
                runtest_hook_cache.clear()
                cached_collection_hooks_key = None
                if any(Path(p).name == "conftest.py" for p in changed_paths):
                    saved_session_fdefs.clear()

            py_config.option.markexpr = markers if markers is not None else default_markexpr
            py_config.option.keyword = keyword if keyword is not None else default_keyword

            # Ensure coverage is active BEFORE collection so module-import lines are captured,
            # and always stop leftover coverage when a daemon unit runs without `--cov`.
            effective_cov_file = unit_cov_file or boot_cov_data_file
            if unit_cov_file is not None:
                effective_cov_source = unit_cov_source
                effective_cov_include = unit_cov_include
                effective_cov_omit = unit_cov_omit
                effective_cov_config = unit_cov_config
                effective_cov_branch = unit_cov_branch
            else:
                effective_cov_source = boot_cov_source
                effective_cov_include = boot_cov_include
                effective_cov_omit = boot_cov_omit
                effective_cov_config = boot_cov_config
                effective_cov_branch = boot_cov_branch
            effective_cov_opts = (
                tuple(effective_cov_source),
                tuple(effective_cov_include),
                tuple(effective_cov_omit),
                effective_cov_config,
                effective_cov_branch,
            )
            if not effective_cov_file:
                if cov_ctrl is not None and cov_running:
                    with contextlib.suppress(Exception):
                        cov_ctrl.stop()
                        cov_ctrl.save()
                    cov_running = False
                finalize_cov_on_shutdown = False
                active_cov = None
            else:
                active_cov = cov_ctrl
                if (
                    active_cov is None
                    or effective_cov_file != cov_data_file
                    or effective_cov_opts != cov_opts
                ):
                    if cov_ctrl is not None and cov_running:
                        with contextlib.suppress(Exception):
                            cov_ctrl.stop()
                            cov_ctrl.save()
                        cov_running = False
                    try:
                        active_cov = _create_coverage_controller(
                            effective_cov_file,
                            cov_source=effective_cov_source,
                            cov_include=effective_cov_include,
                            cov_omit=effective_cov_omit,
                            cov_config=effective_cov_config,
                            cov_branch=effective_cov_branch,
                        )
                    except Exception as exc:
                        cov_ctrl = None
                        cov_data_file = None
                        cov_running = False
                        send_completion(
                            {
                                "event": "worker_error",
                                "message": f"coverage initialization failed: {type(exc).__name__}: {exc}",
                            }
                        )
                        continue
                    cov_ctrl = active_cov
                    cov_data_file = effective_cov_file
                    cov_opts = effective_cov_opts
                    cov_save_count = 0
                    cov_save_budget_ms = 0.0
                    finalize_cov_on_shutdown = False
            continuous_cold_cov = bool(
                boot_cov_data_file
                and effective_cov_file == boot_cov_data_file
                and effective_cov_opts == boot_cov_opts
                and active_cov is cov_ctrl
            )
            if active_cov is not None and not cov_running:
                try:
                    active_cov.start()
                    cov_running = True
                except Exception as exc:
                    cov_running = False
                    send_completion(
                        {
                            "event": "worker_error",
                            "message": f"coverage start failed: {type(exc).__name__}: {exc}",
                        }
                    )
                    continue

            worker_plugin.reset_unit()
            _prepare_fixturemanager_for_unit(session, py_config, saved_session_fdefs)
            db_before_ms = float(db_stats["db_setup_ms"])
            hits_before = int(db_stats["db_template_hits"])

            if trace_enabled:
                tracer.resume(
                    granularity=trace_granularity,
                    capture_symbols=trace_symbols,
                    reflect_symbol_lines=unit_reflect_lines,
                )
                tracer.begin_collect()
            else:
                tracer.pause()
                tracer.untraced_imports_occurred = True
                # Cold workers use the same trace flag for boot and every unit.
                # A daemon can observe collection reads without enabling test tracing.
                if capture_boot_trace:
                    _COLLECTION_ASSET_OBSERVER = tracer

            t_col0 = time.perf_counter()
            collect_error: str | None = None
            collected: list[Any] = []
            items: list[Any] = []

            def _extract_not_found_target_norm(err_msg: Any) -> str | None:
                if not isinstance(err_msg, str):
                    return None
                first_line = err_msg.splitlines()[0] if err_msg else ""
                if first_line.startswith("found no collectors for "):
                    cand_str = first_line[len("found no collectors for ") :].strip()
                elif first_line.startswith("not found: "):
                    cand_str = first_line[len("not found: ") :].strip()
                else:
                    return None
                cand_abs = Path(cand_str) if os.path.isabs(cand_str) else (project_root / cand_str)
                return os.path.normcase(os.path.normpath(str(cand_abs)))

            def _is_recoverable_speculative_candidate(raw_p: str, cand_norm: str) -> bool:
                try:
                    if not speculative_custom_set:
                        return False
                    norm_rel = raw_p.replace("\\", "/")
                    while norm_rel.startswith("./"):
                        norm_rel = norm_rel[2:]
                    if norm_rel not in speculative_custom_set:
                        return False
                    if "::" in raw_p or raw_p.lower().endswith(".py"):
                        return False
                    abs_p = Path(raw_p) if os.path.isabs(raw_p) else (project_root / raw_p)
                    if os.path.normcase(os.path.normpath(str(abs_p))) != cand_norm:
                        return False
                    pm = py_config.pluginmanager
                    active_conftests = set(pm._getconftestmodules(abs_p))
                    all_conftests = set(getattr(pm, "_conftest_plugins", ()))
                    remove_mods = all_conftests.difference(active_conftests)
                    hook_caller = pm.subset_hook_caller(
                        "pytest_collect_file", remove_plugins=remove_mods
                    )
                    return any(
                        getattr(h, "plugin_name", "") not in ("python", "doctest")
                        for h in hook_caller.get_hookimpls()
                    )
                except Exception:
                    return False

            current_paths: list[str] = list(paths)
            try:
                if explicit_init_paths_list is not None and current_paths:
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        _catch_warnings_context(py_config, py_config.hook, "collect", None),
                    ):
                        current_paths = _filter_ignored_collect_paths(
                            current_paths,
                            explicit_init_paths_list,
                            session,
                            py_config,
                            project_root,
                        )
                worker_plugin.set_collect_targets(current_paths, project_root)
                while current_paths:
                    try:
                        with (
                            contextlib.redirect_stdout(io.StringIO()),
                            _catch_warnings_context(py_config, py_config.hook, "collect", None),
                        ):
                            collected = list(
                                session.perform_collect(args=current_paths, genitems=True)
                            )
                        items = collected
                        break
                    except pytest.UsageError as exc:
                        # Only recover when Rust directory discovery marked the failing non-`.py`
                        # path as a speculative custom-collector candidate (`speculative_custom_paths`)
                        # and its custom `pytest_collect_file` hook returned `None` at runtime.
                        # Explicit file targets keep pytest's `UsageError` collection failure.
                        err_tuple = exc.args
                        matched_uncollected: set[str] = set()
                        all_recoverable = bool(err_tuple)
                        for err_msg in err_tuple:
                            cand_norm = _extract_not_found_target_norm(err_msg)
                            if cand_norm is None:
                                all_recoverable = False
                                break
                            matched_any = False
                            for raw_p in current_paths:
                                if _is_recoverable_speculative_candidate(raw_p, cand_norm):
                                    matched_uncollected.add(raw_p)
                                    matched_any = True
                            if not matched_any:
                                all_recoverable = False
                                break
                        if all_recoverable and matched_uncollected:
                            worker_plugin.reset_unit()
                            current_paths = [
                                p for p in current_paths if p not in matched_uncollected
                            ]
                            worker_plugin.set_collect_targets(current_paths, project_root)
                            _prepare_fixturemanager_for_unit(
                                session, py_config, saved_session_fdefs
                            )
                            if not current_paths:
                                collected = []
                                items = []
                                break
                            continue
                        import traceback

                        collect_error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
                        break
            except BaseException as exc:
                if isinstance(exc, KeyboardInterrupt):
                    raise
                import traceback

                if isinstance(exc, pytest.exit.Exception):
                    exit_rc = getattr(exc, "returncode", None)
                    session_exited = (
                        int(exit_rc)
                        if exit_rc is not None
                        else int(pytest.ExitCode.INTERRUPTED)
                    )
                collect_error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
            finally:
                worker_plugin.clear_collect_targets()
                if trace_enabled:
                    tracer.end_collect()
                elif capture_boot_trace:
                    _COLLECTION_ASSET_OBSERVER = None
            collect_ms = round((time.perf_counter() - t_col0) * 1000.0, 3)

            _record_session_finalization_requirement()

            if collect_error or worker_plugin.collection_errors:
                tracer.pause()
                if active_cov is not None and cov_running:
                    with contextlib.suppress(Exception):
                        if not continuous_cold_cov:
                            active_cov.stop()
                            active_cov.save()
                            cov_running = False
                        else:
                            _checkpoint_coverage_fast(active_cov)
                worker_had_collect_errors = True
                worker_prior_non_static_files = True
                if worker_plugin.collection_errors and collect_error:
                    err_text = "\n".join(worker_plugin.collection_errors) + "\n" + collect_error
                else:
                    err_text = collect_error or "\n".join(worker_plugin.collection_errors)
                err_payload: dict[str, Any] = {
                    "event": "unit_collect_error",
                    "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                    "unit_id": unit_id,
                    "collect_ms": collect_ms,
                    "error": err_text,
                }
                if _has_dynamic_plugin_registered():
                    err_payload["dynamic_plugin_registered"] = True
                send_completion(err_payload)
                continue

            # Evaluate empty-collection eligibility on raw `collected` BEFORE exclude/explicit/shard filtering.
            norm_unit_paths: list[str] = []
            all_unit_paths_valid = bool(paths)
            for raw_p in paths:
                cand = raw_p if os.path.isabs(raw_p) else str(project_root / raw_p)
                rel_p = _normalize_repo_rel(cand, root_str, root_lower)
                if rel_p is None:
                    all_unit_paths_valid = False
                else:
                    norm_unit_paths.append(rel_p)
            norm_unit_set = set(norm_unit_paths)

            raw_item_files: set[str] = set()
            all_items_in_unit = True
            for it in collected:
                rel_it = _normalize_repo_rel(getattr(it, "path", None), root_str, root_lower)
                if rel_it is None or rel_it not in norm_unit_set:
                    all_items_in_unit = False
                else:
                    raw_item_files.add(rel_it)

            dynamic_plugin_registered = _has_dynamic_plugin_registered()
            raw_hashseed = os.environ.get("PYTHONHASHSEED", "").strip()
            hashseed_ok = bool(raw_hashseed) and raw_hashseed.isdigit()
            inipath = getattr(py_config, "inipath", None)
            if inipath is None:
                inipath_ok = True
            else:
                try:
                    real_ini = os.path.realpath(os.fspath(inipath))
                    real_root = os.path.realpath(str(project_root))
                    ini_parent = os.path.dirname(real_ini)
                    same_root = (
                        ini_parent.lower() == real_root.lower()
                        if sys.platform == "win32"
                        else ini_parent == real_root
                    )
                    in_project_root = (
                        same_root
                        and _normalize_repo_rel(inipath, root_str, root_lower) is not None
                        and _normalize_repo_rel(real_ini, root_str, root_lower) is not None
                    )
                    in_trusted_snapshot = False
                    if not in_project_root and trusted_config_root is not None:
                        real_trusted = os.path.realpath(str(trusted_config_root))
                        trusted_str = os.path.normpath(real_trusted)
                        trusted_lower = trusted_str.lower()
                        same_trusted = (
                            ini_parent.lower() == real_trusted.lower()
                            if sys.platform == "win32"
                            else ini_parent == real_trusted
                        )
                        in_trusted_snapshot = (
                            same_trusted
                            and _normalize_repo_rel(inipath, trusted_str, trusted_lower)
                            is not None
                            and _normalize_repo_rel(real_ini, trusted_str, trusted_lower)
                            is not None
                        )
                    inipath_ok = in_project_root or in_trusted_snapshot
                except Exception:
                    inipath_ok = False
            all_unit_pure_static = (
                all_unit_paths_valid
                and bool(norm_unit_paths)
                and all(p in pure_static_collection_files for p in norm_unit_paths)
            )
            if all_unit_pure_static:
                plugins_snapshot = (
                    tuple(id(p) for p in py_config.pluginmanager.get_plugins()),
                    saw_dynamic_plugin_register,
                )
                if plugins_snapshot == cached_collection_hooks_key:
                    has_unverified_hooks = cached_has_unverified_hooks
                else:
                    trusted_pytest_dir, trusted_site_dirs = _get_trusted_dirs()
                    has_unverified_hooks = _has_unverified_collection_hooks(
                        py_config,
                        worker_plugin,
                        pure_collection_hooks,
                        root_str,
                        root_lower,
                        trusted_pytest_dir,
                        trusted_site_dirs,
                    )
                    cached_collection_hooks_key = plugins_snapshot
                    cached_has_unverified_hooks = has_unverified_hooks
            else:
                has_unverified_hooks = True
            clean_worker_now = (
                not worker_executed_any_test
                and not worker_prior_non_static_files
                and all_unit_pure_static
            )

            empty_files: list[dict[str, Any]] = []
            if (
                explicit_nodeids is None
                and _AUDIT_HOOK_INSTALLED
                and not _UNVERIFIED_AUDIT_CALLBACK
                and shard_index == 0
                and hashseed_ok
                and inipath_ok
                and not has_unverified_hooks
                and not dynamic_plugin_registered
                and not worker_plugin.any_non_module_collect_skipped
                and all_unit_paths_valid
                and all_items_in_unit
                and not any(
                    capture is not None
                    and (
                        capture.listed_dirs
                        or capture.metadata_inventory_dirs
                        or capture.finder_dirs
                        or capture.metadata_root_absent
                        or _UNVERIFIED_DIRECTORY_PATH_TAINT in capture.taint_reasons
                    )
                    for capture in (tracer._boot_collect_cap, retained, tracer._unit_collect_cap)
                )
            ):
                seen_empty: set[str] = set()
                for norm_p in norm_unit_paths:
                    if (
                        norm_p not in seen_empty
                        and norm_p not in raw_item_files
                        and norm_p in worker_plugin.collected_modules
                    ):
                        seen_empty.add(norm_p)
                        empty_files.append(
                            {
                                "file_path": norm_p,
                                "deselected": int(worker_plugin.deselected_by_file.get(norm_p, 0)),
                                "clean_unexecuted_worker": clean_worker_now,
                            }
                        )

            zero_test_files: list[str] = []
            if (
                shard_index == 0
                and not worker_plugin.any_non_module_collect_skipped
                and all_unit_paths_valid
                and all_items_in_unit
            ):
                seen_zero: set[str] = set()
                for norm_p in norm_unit_paths:
                    if (
                        norm_p not in seen_zero
                        and norm_p not in raw_item_files
                        and norm_p in worker_plugin.collected_modules
                        and int(worker_plugin.deselected_by_file.get(norm_p, 0)) == 0
                    ):
                        seen_zero.add(norm_p)
                        zero_test_files.append(norm_p)

            if not all_unit_pure_static:
                worker_prior_non_static_files = True

            if exclude_nodeids:
                excluded = set(exclude_nodeids)

                def _is_excluded(nid: str) -> bool:
                    if nid in excluded:
                        return True
                    bracket = nid.find("[")
                    return bracket != -1 and nid[:bracket] in excluded

                items = [it for it in items if not _is_excluded(it.nodeid)]

            if explicit_nodeids is not None:
                wanted = set(explicit_nodeids)
                wanted_prefixes = tuple(f"{w}::" for w in wanted)

                def _matches_wanted(nid: str) -> bool:
                    if nid in wanted:
                        return True
                    bracket = nid.find("[")
                    if bracket != -1 and nid[:bracket] in wanted:
                        return True
                    return nid.startswith(wanted_prefixes)

                items = [it for it in items if _matches_wanted(it.nodeid)]
                reported_deselected = (
                    sum(
                        1
                        for nid in worker_plugin.deselected_nodeids
                        if _matches_wanted(nid) and not (exclude_nodeids and _is_excluded(nid))
                    )
                    if shard_index == 0
                    else 0
                )
            else:
                if shard_total > 1:
                    items = _select_shard(items, shard_index, shard_total, msg.get("shard_positions"))
                reported_deselected = worker_plugin.deselected_count if shard_index == 0 else 0

            unit_collected_payload: dict[str, Any] = {
                "event": "unit_collected",
                "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                "unit_id": unit_id,
                "nodeids": [it.nodeid for it in items],
                "deselected": reported_deselected,
                "collect_ms": collect_ms,
            }
            if empty_files:
                unit_collected_payload["empty_files"] = empty_files
            if zero_test_files:
                unit_collected_payload["zero_test_files"] = zero_test_files
            if dynamic_plugin_registered:
                unit_collected_payload["dynamic_plugin_registered"] = True
            chan.send(unit_collected_payload)

            if collect_only:
                tracer.pause()
                if active_cov is not None and cov_running and not continuous_cold_cov:
                    with contextlib.suppress(Exception):
                        active_cov.stop()
                        active_cov.save()
                    cov_running = False
                for _it in collected:
                    _imod = getattr(_it, "module", None)
                    _iname = getattr(_imod, "__name__", None) if _imod is not None else None
                    if isinstance(_iname, str) and _iname:
                        executed_test_modules.add(_iname)
                it = None
                _it = None
                _imod = None
                items.clear()
                collected.clear()
                session.items = []
                worker_plugin._collectors_by_nodeid.clear()
                done_co_payload: dict[str, Any] = {
                    "event": "unit_done",
                    "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                    "unit_id": unit_id,
                    "db_setup_ms": 0.0,
                    "db_template_hit": False,
                    "db_template_hits": 0,
                }
                if _has_dynamic_plugin_registered():
                    done_co_payload["dynamic_plugin_registered"] = True
                send_completion(done_co_payload)
                continue

            total_items = len(items)
            item_checks = msg.get("item_checks") if input_plugin is not None else None
            if (type(item_checks) is not dict or not trace_enabled or not trace_symbols
                    or trace_granularity != "test" or dynamic_plugin_registered
                    or active_cov is not None or shard_total != 1 or explicit_nodeids is not None):
                item_checks = {}
            unit_failures = 0
            unit_teardown_error: str | None = None
            capture_disabled = getattr(py_config.option, "capture", None) == "no"
            try:
                for idx, item in enumerate(items):
                    worker_executed_any_test = True
                    chan.send(
                        {
                            "event": "test_start",
                            "unit_id": unit_id,
                            "nodeid": item.nodeid,
                        }
                    )

                    permit = item_checks.get(item.nodeid) if item_checks else None
                    if permit is not None and _has_dynamic_plugin_registered():
                        permit = None
                    if input_plugin is not None:
                        input_plugin.start(item if permit is not None else None, permit)
                    eligible, cleanup_funcs = (
                        _check_fast_path(
                            item,
                            module_safe_cache,
                            pure_autouse_guards,
                            worker_plugin,
                            runtest_hook_cache,
                            input_plugin,
                        )
                        if (fast_path_enabled and not capture_disabled and permit is None)
                        else (False, [])
                    )

                    if trace_enabled:
                        tracer.begin_test(item, fast_path=eligible)

                    aborted_by_exit = False
                    prev_testsfailed = getattr(session, "testsfailed", 0)
                    nextitem = items[idx + 1] if idx + 1 < total_items else keepalive_sentinel
                    try:
                        if eligible:
                            res = _run_direct_fast_path(
                                item, nextitem, cleanup_funcs, session
                            )
                        else:
                            res = _run_full_pytest_item(item, nextitem, worker_plugin)
                    except pytest.exit.Exception as exc:
                        exit_rc = getattr(exc, "returncode", None)
                        session_exited = (
                            int(exit_rc)
                            if exit_rc is not None
                            else int(pytest.ExitCode.INTERRUPTED)
                        )
                        exit_msg = getattr(exc, "msg", None) or str(exc)
                        res = {
                            "outcome": "passed" if session_exited == 0 else "error",
                            "setup_ms": 0.0,
                            "call_ms": 0.0,
                            "teardown_ms": 0.0,
                            "fast_path": eligible,
                            "longrepr": f"Exit: {exit_msg}" if exit_msg else "Exit",
                        }
                        aborted_by_exit = True

                    trace_rec = tracer.end_test(res["outcome"]) if trace_enabled else None
                    if (permit is not None and input_plugin.observed is not None
                            and res["outcome"] == "passed" and not aborted_by_exit):
                        if trace_rec is not None:
                            trace_rec["verified_item_inputs"] = input_plugin.observed
                        if input_plugin.reused:
                            # The supervisor verifies this partial trace, then discards
                            # it. Never overwrite a real execution with fixture data.
                            res["outcome"] = "cached"
                            if trace_rec is not None:
                                trace_rec["outcome"] = "cached"

                    payload: dict[str, Any] = {
                        "event": "test_result",
                        "unit_id": unit_id,
                        "nodeid": item.nodeid,
                        "outcome": res["outcome"],
                        "setup_ms": res["setup_ms"],
                        "call_ms": res["call_ms"],
                        "teardown_ms": res["teardown_ms"],
                        "fast_path": res["fast_path"],
                        "longrepr": res["longrepr"],
                    }
                    if trace_rec is not None:
                        payload["trace"] = trace_rec
                    chan.send(payload)

                    # Incrementally checkpoint coverage data so a later hard crash
                    # (`os._exit(1)`) or `--test-timeout` preserves completed tests' coverage
                    # while keeping cumulative checkpoint cost bounded on large suites.
                    if active_cov is not None and cov_running:
                        now_t = time.perf_counter()
                        is_file_boundary = (
                            idx + 1 < total_items
                            and getattr(item, "path", None)
                            != getattr(items[idx + 1], "path", None)
                        )
                        if (
                            cov_save_count < 8
                            or (is_file_boundary and cov_save_budget_ms < 25.0)
                            or (now_t - last_cov_save_t) >= 0.25
                        ):
                            t_sv0 = time.perf_counter()
                            with contextlib.suppress(Exception):
                                _checkpoint_coverage_fast(active_cov)
                            t_sv1 = time.perf_counter()
                            if cov_save_count > 0:
                                cov_save_budget_ms += (t_sv1 - t_sv0) * 1000.0
                            cov_save_count += 1
                            last_cov_save_t = t_sv1

                    if res["outcome"] in ("failed", "error"):
                        unit_failures += 1
                        worker_had_failures = True
                        # Full pytest protocol already increments session.testsfailed inside
                        # Session.pytest_runtest_logreport; only bump it when pytest did not
                        # (e.g. direct fast-path) so --maxfail counts each failure exactly once.
                        if getattr(session, "testsfailed", 0) == prev_testsfailed:
                            session.testsfailed = prev_testsfailed + 1
                            cfg_maxfail = getattr(py_config.option, "maxfail", 0) or 0
                            if cfg_maxfail and session.testsfailed >= cfg_maxfail:
                                session.shouldfail = (
                                    f"stopping after {session.testsfailed} failures"
                                )
                        if unit_maxfail is not None and unit_failures >= unit_maxfail:
                            break
                    if (
                        aborted_by_exit
                        or getattr(session, "shouldstop", False)
                        or getattr(session, "shouldfail", False)
                    ):
                        break
            finally:
                tracer.pause()
                with contextlib.suppress(OSError):
                    os.chdir(project_root)
                # Tear down module/class/function fixtures while coverage is still active so
                # fixture-teardown paths are measured, while keeping session fixtures warm.
                try:
                    session._setupstate.teardown_exact(keepalive_sentinel)
                except BaseException as exc:
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    import traceback

                    worker_had_failures = True
                    unit_teardown_error = (
                        f"unit teardown error: {traceback.format_exc().rstrip()}"
                    )
                # Keep cold-run worker coverage running continuously through worker shutdown,
                # flushing a durable checkpoint after every unit's fixture teardown so a later
                # worker crash preserves both test and module/package teardown coverage.
                if active_cov is not None and cov_running:
                    if not continuous_cold_cov:
                        with contextlib.suppress(Exception):
                            active_cov.stop()
                            active_cov.save()
                        cov_running = False
                    else:
                        with contextlib.suppress(Exception):
                            _checkpoint_coverage_fast(active_cov)
                        last_cov_save_t = time.perf_counter()
                for _it in collected:
                    _imod = getattr(_it, "module", None)
                    _iname = getattr(_imod, "__name__", None) if _imod is not None else None
                    if isinstance(_iname, str) and _iname:
                        executed_test_modules.add(_iname)
                it = None
                item = None
                nextitem = None
                _it = None
                _imod = None
                cleanup_funcs = []
                items.clear()
                collected.clear()
                session.items = []
                worker_plugin._collectors_by_nodeid.clear()

            if sqlite_template_path:
                _reset_sqlite_from_template_if_active(sqlite_template_path)

            if unit_teardown_error is not None:
                chan.send(
                    {
                        "event": "test_result",
                        "unit_id": unit_id,
                        "nodeid": f"<unit teardown:{unit_id}>",
                        "outcome": "error",
                        "setup_ms": 0.0,
                        "call_ms": 0.0,
                        "teardown_ms": 0.0,
                        "fast_path": False,
                        "longrepr": unit_teardown_error,
                    }
                )

            db_delta_ms = round(max(0.0, float(db_stats["db_setup_ms"]) - db_before_ms), 3)
            hits_delta = max(0, int(db_stats["db_template_hits"]) - hits_before)
            dynamic_before_completion = inline_snapshot_guard is not None and _has_dynamic_plugin_registered()
            _record_session_finalization_requirement()
            # A finishing thread can register a callback or plugin during the
            # handoff. Report the resulting state, including earlier registrations.
            done_payload: dict[str, Any] = {
                "event": "unit_done",
                "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
                "unit_id": unit_id,
                "db_setup_ms": db_delta_ms,
                "db_template_hit": hits_delta > 0,
                "db_template_hits": hits_delta,
            }
            if trace_enabled:
                done_payload["trace_backend"] = tracer.backend
                if tracer.collection_reflections:
                    done_payload["collected_shared_reflection"] = True
                    owners = worker_plugin.reflection_owners(tracer.collection_reflections)
                    if owners:
                        done_payload["collection_reflection_paths"] = owners
            if dynamic_before_completion or _has_dynamic_plugin_registered():
                done_payload["dynamic_plugin_registered"] = True
            send_completion(done_payload)
    finally:
        tracer.uninstall()
        teardown_errors: list[str] = []
        # Keep cold-run coverage active across final session fixture teardown,
        # pytest_sessionfinish, and pytest_unconfigure. Warm daemon workers only resume
        # coverage during shutdown when session finalization was required for the active
        # run; standard warm runs keep session fixtures alive and never attribute deferred
        # shutdown teardown retroactively to an already-completed run.
        if cov_ctrl is not None and not cov_running and finalize_cov_on_shutdown:
            with contextlib.suppress(Exception):
                cov_ctrl.start()
                cov_running = True
        try:
            try:
                # This teardown normally runs inside pytest's sessionfinish wrapper.
                with _catch_warnings_context(py_config, py_config.hook, "config"):
                    session._setupstate.teardown_exact(None)
            except BaseException as exc:
                if isinstance(exc, KeyboardInterrupt):
                    raise
                import traceback

                teardown_errors.append(
                    f"session teardown error: {traceback.format_exc().rstrip()}"
                )

            if session_exited is not None:
                session_exitstatus = session_exited
            elif worker_had_collect_errors:
                session_exitstatus = int(pytest.ExitCode.TESTS_FAILED)
            elif worker_had_failures or teardown_errors:
                session_exitstatus = int(pytest.ExitCode.TESTS_FAILED)
            elif not worker_executed_any_test:
                session_exitstatus = int(pytest.ExitCode.NO_TESTS_COLLECTED)
            else:
                session_exitstatus = int(pytest.ExitCode.OK)

            # TerminalReporter.pytest_sessionfinish asserts `_keyboardinterrupt_memo is not None`
            # whenever `exitstatus == ExitCode.INTERRUPTED`. Never pass INTERRUPTED unless pytest
            # actually recorded a keyboard-interrupt exception memo.
            if session_exitstatus == int(pytest.ExitCode.INTERRUPTED):
                tr = py_config.pluginmanager.get_plugin("terminalreporter")
                if tr is not None and getattr(tr, "_keyboardinterrupt_memo", None) is None:
                    session_exitstatus = int(pytest.ExitCode.TESTS_FAILED)

            session.exitstatus = session_exitstatus
            if worker_received_unit:
                try:
                    py_config.hook.pytest_sessionfinish(
                        session=session, exitstatus=session_exitstatus
                    )
                except BaseException as exc:
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    import traceback

                    teardown_errors.append(
                        f"pytest_sessionfinish error: {traceback.format_exc().rstrip()}"
                    )
                try:
                    final_status = int(session.exitstatus)
                    # Existing test/collection failures have already been reported. Only
                    # a new nonzero completion status needs a synthetic shutdown error.
                    if final_status != 0 and final_status != session_exitstatus:
                        teardown_errors.append(
                            f"pytest_sessionfinish changed exit status from {session_exitstatus} to {final_status}"
                        )
                except (TypeError, ValueError) as exc:
                    teardown_errors.append(f"invalid pytest_sessionfinish exit status: {exc}")
            with contextlib.suppress(Exception):
                py_config._ensure_unconfigure()
        finally:
            if cov_ctrl is not None and cov_running:
                with contextlib.suppress(OSError):
                    os.chdir(project_root)
                with contextlib.suppress(Exception):
                    cov_ctrl.stop()
                    cov_ctrl.save()
                cov_running = False
        if worker_received_unit:
            with contextlib.suppress(OSError):
                worker_plugin.flush_warnings(chan, py_config, session_end=True)
        if teardown_errors:
            exit_code = 1
            for err_msg in teardown_errors:
                with contextlib.suppress(Exception):
                    chan.send({"event": "worker_error", "message": err_msg})
        if recycle_reason is not None:
            with contextlib.suppress(Exception):
                chan.send({"event": "worker_error", "message": recycle_reason})
        with contextlib.suppress(OSError):
            chan.send({
                "event": "session_closed",
                "unverified_audit_callback": _UNVERIFIED_AUDIT_CALLBACK,
            })
        chan.close()

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
