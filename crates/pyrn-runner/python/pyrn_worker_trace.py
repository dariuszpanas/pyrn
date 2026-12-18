"""Optional project input tracking for PyRN cache and trace requests.

Observe calls, file opens, directory reads, and environment accesses. The
supervisor combines these with the static graph. No interpreter bytecode is
examined. Native or remote effects outside those observations need no_cache.
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import time
import weakref
from pathlib import Path
from types import BuiltinFunctionType, CodeType, FunctionType, ModuleType, MethodType, GetSetDescriptorType

# Keep the real builtin and its stack depth even while a test patches sys.
_getframe = getattr(sys, "_getframe", None)
if type(_getframe) is not BuiltinFunctionType:
    _getframe = None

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
    {"os.listdir", "os.scandir", "glob.glob/2", "pathlib.Path.glob", "pathlib.Path.rglob"}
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
_BENIGN_EXTERNAL_EXTENSIONS = (
    ".pyc",
    ".pyo",
    ".pyd",
    ".so",
    ".dll",
    ".dylib",
    ".pth",
)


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


_WORKER_GLOBALS = {id(globals())}
_WORKER_MODULE_CODES = (_getframe().f_code,) if _getframe is not None else ()
_CALLER_CACHE_MISS: Any = object()


_EXTERNAL_IMPORT = "<external import>"


def _repo_caller_rel(
    root_str: str,
    root_lower: str,
    real_root_str: str = "",
    real_root_lower: str = "",
    raw_root_str: str = "",
    raw_root_lower: str = "",
    caller_cache: dict[str, str | None] | None = None,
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
        # The observer may be embedded under a checkout-local cache directory.
        if id(frame.f_globals) in _WORKER_GLOBALS:
            # Reading the caller's source to check a literal child launch
            # belongs to that test alone. The child helper doesn't retain it.
            if via_dependency and frame.f_code is _literal_child_parent.__code__:
                return None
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
                cached = (
                    caller_cache.get(fname, _CALLER_CACHE_MISS)
                    if caller_cache is not None
                    else _CALLER_CACHE_MISS
                )
                if cached is _CALLER_CACHE_MISS:
                    cached, _ = _normalize_trace_repo_rel(
                        fname,
                        root_str,
                        root_lower,
                        rr_str,
                        rr_lower,
                        raw_root_str,
                        raw_root_lower,
                    )
                    if (
                        caller_cache is not None
                        and os.path.isabs(fname)
                        and len(caller_cache) < 16384
                    ):
                        caller_cache[fname] = cached
                if cached != "":
                    if helper_callers is not None and external_helper:
                        helper_callers.append((frame, external_helper))
                    if cached is not None:
                        if via_dependency and not (external_body or external_helper):
                            # A dependency can cache a callback supplied by the
                            # checkout. Let the call observer inspect its caller.
                            if helper_callers is not None:
                                helper_callers.append((frame, None))
                            return None
                        # Subsequent imports can reuse this module via sys.modules
                        # without repeating the observed read. Keep the input in
                        # the shared module capture, even for a test-file importer.
                        return _EXTERNAL_IMPORT if external_body else cached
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


_CHILD_LAUNCHER = "d1b0c43e06d4a92e52f2f9997d64b56bf47ed6a0991350ba2b434dedcf467f4d"
_CHILD_EVENTS = frozenset((
    "subprocess.Popen", "_winapi.CreateProcess", "_posixsubprocess.fork_exec", "os.posix_spawn",
))
_CHILD_LAUNCH_TAINTS = frozenset(f"dynamic:{ev}" for ev in _CHILD_EVENTS)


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
        tracer.watch_child_return()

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
        "seen_entries",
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
        self.seen_entries: dict[int, weakref.ReferenceType[CodeType]] = {}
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
_AUDIT_HOOK_PROBE: object | None = None
_AUDIT_HOOK_PROBE_EVENT = "pyrn.worker.audit_probe"
_OBSERVED_EVENTS = _AUDIT_EVENTS | {
    _AUDIT_HOOK_PROBE_EVENT, "sys.addaudithook", "os.putenv", "os.unsetenv", "import", "exec",
}
_ENVIRON_HOOK_INSTALLED = False
_ORIG_ENVIRON_GETITEM: Any = None
_ORIG_ENVIRON_ITER: Any = None
_ORIG_ENVIRON_COPY: Any = None
_ENV_SET_CODE = getattr(type(os.environ).__setitem__, "__code__", None)
_ENV_DELETE_CODE = getattr(type(os.environ).__delitem__, "__code__", None)
_UNSAFE_ENV_WRITE = False
_BOOT_ENV: tuple[Any, Any, dict[Any, Any], dict[Any, Any]] | None = None
_ENV_WRITES: set[str | bytes] = set()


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
        if caller_rel is None and tracer._calls.plugin_input():
            caller_rel = _EXTERNAL_IMPORT
            col_cap = tracer._retained_collection_cap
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
            if caller_rel is None and tracer._calls.plugin_input():
                caller_rel = _EXTERNAL_IMPORT
                col_cap = tracer._retained_collection_cap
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
        elif _custom_collection_hook_active(tracer) or tracer._calls.plugin_input():
            # A plugin can build a registry before registering any hooks.
            # Keep it for all later units and require a fresh daemon worker.
            retained = tracer._retained_collection_cap
            if rel is not None:
                retained.listed_dirs.add(rel)
            if taint is not None:
                retained.taint_reasons.add(taint)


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
    if observer is not None and _getframe is not None:
        _install_audit_hook()
        _EARLY_PYTEST_ASSET_OBSERVER = observer
    try:
        yield
    finally:
        _EARLY_PYTEST_ASSET_OBSERVER = None


def _fixture_source_loader() -> Any:
    """Recognize the actual CPython source-loader stack, never just a .py suffix."""
    try:
        from importlib.machinery import SourceFileLoader

        codes = (
            SourceFileLoader.get_data.__code__,
            SourceFileLoader.get_code.__code__,
            SourceFileLoader.exec_module.__code__,
        )
        get_frame = _getframe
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
    global _AUDIT_HOOK_INSTALLED, _UNVERIFIED_AUDIT_CALLBACK
    global _UNSAFE_ENV_WRITE
    # Monitoring callbacks themselves generate many audit events for
    # builtins.id, sys._getframe and object.__getattr__.
    if event not in _OBSERVED_EVENTS:
        return
    if (
        event == _AUDIT_HOOK_PROBE_EVENT and _AUDIT_HOOK_PROBE is not None
        and len(args) == 1 and args[0] is _AUDIT_HOOK_PROBE
    ):
        _AUDIT_HOOK_INSTALLED = True
        return
    if event == "sys.addaudithook":
        _UNVERIFIED_AUDIT_CALLBACK = True
        return
    if event in ("os.putenv", "os.unsetenv"):
        # Direct native writes affect subprocesses without updating os.environ.
        # Ordinary mapping writes are checked after fixture and monkeypatch cleanup.
        expected = _ENV_SET_CODE if event == "os.putenv" else _ENV_DELETE_CODE
        try:
            if _getframe(1).f_code is not expected:
                _UNSAFE_ENV_WRITE = True
            elif _BOOT_ENV is not None and args[0] not in (
                "PYTEST_CURRENT_TEST", b"PYTEST_CURRENT_TEST"
            ):
                _ENV_WRITES.add(args[0])
        except Exception:
            _UNSAFE_ENV_WRITE = True
        return
    if event in ("import", "exec") and _BOOT_ENV is not None:
        # Undoing a temporary patch cannot undo module-level settings captured
        # by an import. Check only keys written since the last import and use
        # the backing dict so this check adds no reads to the test trace.
        environ, environb, current, baseline = _BOOT_ENV
        if os.environ is not environ or getattr(os, "environb", None) is not environb:
            # Replacing the mapping bypasses os.putenv entirely.
            _UNSAFE_ENV_WRITE = True
        if _ENV_WRITES:
            pending = tuple(_ENV_WRITES)
            _ENV_WRITES.difference_update(pending)
            if any(current.get(key) != baseline.get(key) for key in pending):
                _UNSAFE_ENV_WRITE = True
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
                        # A library can memoize source text or line numbers.
                        # Propagate reads via third-party helpers. Direct
                        # source readers keep their own byte dependency. Loader
                        # reads belong to the importing fixture, and pytest's
                        # failure renderer also opens sources after a failure.
                        if rel.endswith((".py", ".pyi")) and _repo_caller_rel(
                            tracer.root_str, tracer.root_lower,
                            tracer.real_root_str, tracer.real_root_lower,
                            tracer.raw_root_str, tracer.raw_root_lower,
                            tracer._caller_filename_cache,
                            via_dependency=True,
                        ) is not None:
                            tracer._retained_collection_cap.read_assets.add(rel)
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
                    if caller_rel is None and tracer._calls.plugin_input():
                        caller_rel = _EXTERNAL_IMPORT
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
    elif event == "glob.glob/2":
        path_arg = args[0] if args else None
        root_dir = args[2] if len(args) > 2 else None
        dir_fd = args[3] if len(args) > 3 else None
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
                    frame = _getframe(1)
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
        frame = _getframe(2)
    except ValueError:
        return False
    depth = 0
    while frame is not None and depth < 8:
        # A saved os.environ.copy() re-enters our iterator. Its caller already
        # classified the outer copy, including unittest.mock's snapshot.
        if id(frame.f_globals) in _WORKER_GLOBALS:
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
            if caller_rel is None and tracer._calls.plugin_input():
                caller_rel = _EXTERNAL_IMPORT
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

_FIXTURE_IMPORT_PREFIX = "\x00fixture-import:"
_SKIP_CALL_MONITORING_KEY = "\x00skip-call-monitoring:v1"
_SKIP_MONITORING_KEY = "\x00skip-monitoring:v1"
_SUSPEND_TAINTED_TAIL_KEY = "\x00suspend-tainted-tail:v1"

def _looks_like_test_rel(rel_path: str) -> bool:
    base = rel_path.rsplit("/", 1)[-1]
    return base.startswith("test_") or base.endswith("_test.py")



def _temporary_env_value(key):
    # A helper can memoize a patched value even after monkeypatch restores
    # the mapping. Stable reads are covered by the daemon's environment key.
    if _BOOT_ENV is None:
        return False
    environ, environb, current, baseline = _BOOT_ENV
    if os.environ is not environ or getattr(os, "environb", None) is not environb:
        return True
    raw = key if os.name == "nt" else os.fsencode(key)
    return current.get(raw) != baseline.get(raw)


class _WorkerTracer:
    """Record runtime inputs without assumptions about the interpreter's instruction layout."""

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
        self._collection_dispatch_code = dispatch.__code__ if type(dispatch) is FunctionType else None
        self._collection_hook_impl = HookImpl
        self._trusted_pytest_dir = trusted_pytest_dir
        self._workspace_config_read = (
            _stock_workspace_config_read(trusted_pytest_dir, boot_site_dirs)
            if workspace_config else None
        )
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
        self.tainted_markers = tainted_markers | {"no_cache"}
        self.tainted_fixtures = tainted_fixtures
        self.active: _ActiveTestCapture | None = None
        self.collect_cap: _CollectionCapture | None = None
        self._unit_collect_cap: _CollectionCapture | None = None
        self.collection_reflections = 0
        self._retained_collection_cap = _CollectionCapture()
        self._boot_collect_cap = _CollectionCapture()
        self._boot_absent_assets: set[str] = set()
        self._import_captures = _ImportCaptures()
        # Only paths known before pytest boot can receive loader evidence.
        # A daemon with an older plan continues to return ordinary reads.
        self._fixture_files: set[str] = set()
        self._fixture_sources: set[str] = set()
        self._fixture_modules: set[str] = set()
        self._reflective = self._reflective_symbols(reflect_symbol_lines)
        self._skip_call_monitoring = self._has_plan_directive(
            reflect_symbol_lines, _SKIP_CALL_MONITORING_KEY
        )
        self._skip_monitoring = self._has_plan_directive(
            reflect_symbol_lines, _SKIP_MONITORING_KEY
        )
        self._suspend_tainted_tail = self._has_plan_directive(
            reflect_symbol_lines, _SUSPEND_TAINTED_TAIL_KEY
        )
        if type(reflect_symbol_lines) is dict:
            for key, spans in reflect_symbol_lines.items():
                if type(key) is str and key.startswith(_FIXTURE_IMPORT_PREFIX) and spans == []:
                    file, _, provider = key[len(_FIXTURE_IMPORT_PREFIX):].partition("\x00")
                    if file and provider:
                        self._fixture_files.add(file)
                        self._fixture_sources.add(provider)
        self._fixture_capture_stack: list[dict[str, set[str]]] = []
        self._cached_fixture_caps: dict[Any, dict[str, set[str]]] = {}
        self._call_skipped_fixture_frames: set[int] = set()
        self._fixture_setup_before_fdefs: dict[int, set[int]] = {}
        self._active_item: Any = None
        self.untraced_imports_occurred: bool = False
        self._dynamic_plugin_registered: bool = False
        self._session_finalization_required: bool = False
        self.last_file_path: str | None = None
        self.file_py_accum: set[str] = set()
        self.file_sym_accum: set[str] = set()
        self.file_taint_accum: set[str] = set()
        self.tool_id: int | None = None
        self._calls = _DependencyCalls(self, _WORKER_GLOBALS, _temporary_env_value)
        self._recent_code = None
        self.backend = "none"
        self._filename_cache: dict[str, tuple[str | None, bool]] = {}
        self._worker_code_ids: set[int] | None = None
        self._worker_code_count = 0
        self._caller_filename_cache: dict[str, str | None] = {}
        _rn = os.path.normcase(os.path.normpath(self.root_str.rstrip("\\/")))
        self._root_norm_prefix: tuple[str, str] = (
            _rn,
            _rn if _rn.endswith(os.sep) else _rn + os.sep,
        )
        self._installed = False
        self._monitoring_setup_done = False
        self._full_suspend_depth: int = 0
        self._call_suspend_depth: int = 0
        self._item_suspended: bool = False
        self._item_was_suspended: bool = False
        self._allow_item_taint_suspend: bool = False
        self._unit_suspended_monitoring: bool = False
        self._paused: bool = False
        self._monitoring_mode: str = "off"
        self._repo_only_disabled_any: bool = False
        self._taint_events: int = 0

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
        if caller_rel != _EXTERNAL_IMPORT and self._calls.remember("env_vars_read", key):
            caller_rel = _EXTERNAL_IMPORT
        self._import_captures.record(caller_rel, "env_vars_read", key)

    def record_import_asset(self, caller_rel: str, rel: str, *, checked_loader: bool = False) -> None:
        if not checked_loader:
            self._fixture_sources.discard(rel)
            if caller_rel != _EXTERNAL_IMPORT and self._calls.remember("read_assets", rel):
                caller_rel = _EXTERNAL_IMPORT
        self._import_captures.record(caller_rel, "read_assets", rel)

    def record_import_dir(self, caller_rel: str, rel: str) -> None:
        if caller_rel != _EXTERNAL_IMPORT and self._calls.remember("listed_dirs", rel):
            caller_rel = _EXTERNAL_IMPORT
        self._import_captures.record(caller_rel, "listed_dirs", rel)

    def record_import_taint(self, caller_rel: str, reason: str) -> None:
        self._taint_events += 1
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
            and any(filename == module.co_filename for module in _WORKER_MODULE_CODES)
        ):
            if self._worker_code_ids is None or self._worker_code_count != len(_WORKER_MODULE_CODES):
                self._worker_code_count = len(_WORKER_MODULE_CODES)
                worker_code_ids: set[int] = set()
                pending = list(_WORKER_MODULE_CODES)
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

    def _is_shared_input(self, field: str, value: str) -> bool:
        capture = self._import_captures._modules.get(_EXTERNAL_IMPORT)
        return capture is not None and value in getattr(capture, field)

    def _dependency_owner(self, callers):
        return _repo_caller_rel(
            self.root_str, self.root_lower, self.real_root_str, self.real_root_lower,
            self.raw_root_str, self.raw_root_lower, self._caller_filename_cache,
            via_dependency=True, helper_callers=callers,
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
        self._taint_events += 1
        cap.taint_reasons.add(reason)
        if reason in (
            "dynamic:external_file_read", "dynamic:symlink_read", "dynamic:environ_iter"
        ) and self._calls.remember("taint_reasons", reason, replay):
            self.record_import_taint(_EXTERNAL_IMPORT, reason)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["taint"].add(reason)
        if (
            self._allow_item_taint_suspend
            and not self._item_suspended
            and cap is self.active
            and cap.child_launch is None
        ):
            self._suspend_active_item()

    def _desired_monitoring_mode(self) -> str:
        if (
            self.tool_id is None
            or not self._installed
            or self._paused
            or self._skip_monitoring
            or self._full_suspend_depth > 0
        ):
            return "off"
        if (
            self._skip_call_monitoring
            or self._call_suspend_depth > 0
            or self._item_suspended
        ):
            return "repo_only"
        return "full"

    def _sync_monitoring_mode(self) -> None:
        desired = self._desired_monitoring_mode()
        prev = self._monitoring_mode
        if desired == prev:
            return
        if self.tool_id is None:
            self._monitoring_mode = "off"
            return
        monitor = sys.monitoring
        slot = self.tool_id
        if desired == "off":
            monitor.set_events(slot, 0)
            monitor.register_callback(slot, monitor.events.PY_START, None)
            monitor.register_callback(slot, monitor.events.CALL, None)
            monitor.register_callback(slot, monitor.events.PY_RETURN, None)
            monitor.register_callback(slot, monitor.events.PY_RESUME, None)
        elif desired == "repo_only":
            monitor.register_callback(slot, monitor.events.CALL, None)
            monitor.register_callback(slot, monitor.events.PY_RETURN, None)
            monitor.register_callback(slot, monitor.events.PY_RESUME, None)
            monitor.register_callback(slot, monitor.events.PY_START, self._on_start_repo_only)
            monitor.set_events(slot, monitor.events.PY_START)
        else:
            self._recent_code = None
            self._calls.last_return = None
            monitor.register_callback(slot, monitor.events.PY_START, self._on_start)
            monitor.register_callback(slot, monitor.events.CALL, self._calls.on_call)
            monitor.register_callback(slot, monitor.events.PY_RETURN, self._on_py_return)
            monitor.register_callback(slot, monitor.events.PY_RESUME, self._calls.replay_body)
            monitor.set_events(slot, monitor.events.PY_START)
            if self._repo_only_disabled_any:
                # Clear DISABLE bits recorded on non-project code during repo_only so
                # dependency CALL observation works cleanly afterward.
                self._repo_only_disabled_any = False
                monitor.restart_events()
        self._monitoring_mode = desired

    def suspend_monitoring(self) -> None:
        self._full_suspend_depth += 1
        self._sync_monitoring_mode()

    def resume_monitoring(self) -> None:
        if self._full_suspend_depth > 0:
            self._full_suspend_depth -= 1
        self._sync_monitoring_mode()

    def suspend_call_monitoring(self) -> None:
        if self._fixture_capture_stack and self._monitoring_mode == "full":
            for frame in self._fixture_capture_stack:
                self._call_skipped_fixture_frames.add(id(frame))
        self._call_suspend_depth += 1
        if self.active is not None:
            self._item_was_suspended = True
        self._sync_monitoring_mode()

    def resume_call_monitoring(self) -> None:
        if self._call_suspend_depth > 0:
            self._call_suspend_depth -= 1
        self._sync_monitoring_mode()

    def is_session_cache_blocked(self) -> bool:
        """Return True when session-level vetoes already prevent CAS certification."""
        return bool(
            _UNVERIFIED_AUDIT_CALLBACK
            or not _AUDIT_HOOK_INSTALLED
            or self.untraced_imports_occurred
            or self._dynamic_plugin_registered
            or self._session_finalization_required
        )

    def has_tainted_capture(self) -> bool:
        """Return True when the active test or collection capture is already tainted."""
        cap = self.active
        if cap is not None:
            if cap.taint_reasons and (
                cap.child_launch is None
                or not cap.taint_reasons.issubset(_CHILD_LAUNCH_TAINTS)
            ):
                return True
            if self.granularity == "file" and self.file_taint_accum:
                return True
            for col in (
                self._boot_collect_cap,
                self._retained_collection_cap,
                self._unit_collect_cap,
            ):
                if col is not None and col.taint_reasons:
                    return True
            return False
        if self.collect_cap is not None:
            if self.collect_cap.taint_reasons:
                return True
            for col in (self._boot_collect_cap, self._retained_collection_cap):
                if col is not None and col.taint_reasons:
                    return True
        return False

    def has_cacheable_migration_capture(self) -> bool:
        """Return True when active full monitoring must remain intact during migrations."""
        return (
            self._monitoring_mode == "full"
            and (self.active is not None or self.collect_cap is not None)
            and not self.is_session_cache_blocked()
            and not self.has_tainted_capture()
        )

    def _suspend_active_item(self) -> None:
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                self._call_skipped_fixture_frames.add(id(frame))
        self._item_suspended = True
        self._item_was_suspended = True
        self._unit_suspended_monitoring = True
        self._sync_monitoring_mode()

    def begin_boot_capture(self) -> None:
        self.install()
        self.collect_cap = None if self._skip_monitoring else self._boot_collect_cap

    def end_boot_capture(self) -> None:
        self.collect_cap = None

    def begin_collect(self) -> None:
        self.active = None
        self._calls.reset_pending()
        self._unit_collect_cap = _CollectionCapture()
        self.collect_cap = None if self._skip_monitoring else self._unit_collect_cap
        self.collection_reflections = 0
        self._unit_suspended_monitoring = False

    def end_collect(self) -> None:
        self.collect_cap = None

    def _setup_monitoring_hooks(self) -> None:
        self._monitoring_setup_done = True
        # Compute path prefixes before enabling hooks that use them.
        _ = self.benign_external_prefixes, self.non_benign_venv_src_prefixes
        _install_environ_read_proxy()
        monitor = sys.monitoring
        for slot in (5, 4, 3, 2):
            try:
                monitor.use_tool_id(slot, "pyrn-worker-tia")
            except ValueError:
                continue
            self.tool_id = slot
            self._sync_monitoring_mode()
            break

    def install(self) -> None:
        global _ACTIVE_TRACER
        _ACTIVE_TRACER = self
        if self._installed:
            self._paused = False
            self._item_suspended = False
            if not self._skip_monitoring and not self._monitoring_setup_done:
                self._setup_monitoring_hooks()
            self._sync_monitoring_mode()
            return
        self._installed = True
        self._paused = False
        self._item_suspended = False
        if _getframe is None:
            self._set_backend()
            return
        _install_audit_hook()
        if not self._skip_monitoring:
            self._setup_monitoring_hooks()
        self._set_backend()

    def _set_backend(self) -> None:
        if self._skip_monitoring or self._skip_call_monitoring:
            mode = "no-call-monitoring"
        else:
            mode = "sys.monitoring.PY_START" if self.tool_id is not None else "no-sys-monitoring"
        self.backend = f"{mode}({self.granularity})+audit+environ"
        if self.capture_symbols and not (self._skip_monitoring or self._skip_call_monitoring):
            self.backend += "+symbols"

    def _observe_metadata_lookup(self, frame):
        # importlib.metadata memoizes directory scans across tests. Account for
        # each explicit search path even when no second listdir event occurs.
        # Do not invoke a custom context's descriptors or iterate a generator.
        cap = self.active
        collection = self.collect_cap if cap is None else None
        if (cap is None and collection is None) or frame.f_globals.get("__name__") != "importlib.metadata":
            return
        context = frame.f_locals.get("context")
        if context is None:
            return
        metadata = sys.modules.get("importlib.metadata")
        if metadata is None or type(context) is not metadata.DistributionFinder.Context:
            _record_audit_taint(self, cap, collection, "dynamic:metadata_search_path")
            return
        # Default plugin discovery is part of the runtime fingerprint. Only
        # explicit searches should introduce directory inputs at collection.
        if collection is not None and "path" not in vars(context):
            return
        directories = vars(context).get("path", sys.path)
        if type(directories) not in (tuple, list):
            _record_audit_taint(self, cap, collection, "dynamic:metadata_search_path")
            return
        for directory in directories:
            if type(directory) is str:
                _record_audit_dir_path(self, cap, collection, directory or ".")
            else:
                _record_audit_taint(self, cap, collection, "dynamic:metadata_search_path")

    def _on_start(self, code: CodeType, offset: int):
        if _ACTIVE_TRACER is not self:
            return None
        cap = self.active
        if cap is not None and code.co_name != "find_distributions":
            if self._recent_code is code:
                return None
            ref = cap.seen_entries.get(id(code))
            if ref is not None and ref() is code:
                self._calls.last_return = None
                self._recent_code = code
                return None
        if code.co_name == "find_distributions":
            self._observe_metadata_lookup(_getframe(1))
            # This call needs observing again for the next consumer.
            if self._repo_code_path(code)[0] is None:
                return None
        rel, symlink = self._repo_code_path(code)
        if self._calls.observe_start(code, _getframe(1), rel is None):
            return None
        if rel is None:
            # Exclude non-project code once. Project calls stay enabled so
            # every test and every fixture records its own dependencies.
            return sys.monitoring.DISABLE
        if cap is not None:
            entries = cap.seen_entries
            self._recent_code = code
            self._record_repo_hit(cap, rel, code, symlink)
            # Only project entries whose dispatch has already been decided
            # can reuse a set-valued file/symbol observation. Keep CALL,
            # returns and input hooks running, including after rebinding.
            # Use identity and a weak reference for generated code.
            key = id(code)
            if key in self._calls.armed or key in self._calls.deferred:
                entries[key] = weakref.ref(code)
        elif self.collect_cap is not None:
            self._record_import_code_hit(rel, code, symlink)
        return None

    def _on_start_repo_only(self, code: CodeType, offset: int):
        if _ACTIVE_TRACER is not self:
            return None
        cap = self.active
        if cap is not None and code.co_name != "find_distributions":
            if self._recent_code is code:
                return None
            ref = cap.seen_entries.get(id(code))
            if ref is not None and ref() is code:
                self._recent_code = code
                return None
        if code.co_name == "find_distributions":
            self._observe_metadata_lookup(_getframe(1))
            if self._repo_code_path(code)[0] is None:
                return None
        rel, symlink = self._repo_code_path(code)
        if rel is None:
            self._repo_only_disabled_any = True
            return sys.monitoring.DISABLE
        if cap is not None:
            self._recent_code = code
            self._record_repo_hit(cap, rel, code, symlink)
            key = id(code)
            if (
                self._skip_call_monitoring
                or self._item_suspended
                or key in self._calls.armed
                or key in self._calls.deferred
            ):
                cap.seen_entries[key] = weakref.ref(code)
        elif self.collect_cap is not None:
            self._record_import_code_hit(rel, code, symlink)
        return None

    def watch_child_return(self) -> None:
        if self.tool_id is not None:
            monitor = sys.monitoring
            monitor.set_local_events(self.tool_id, _CHILD_RUN, monitor.events.PY_RETURN)

    def _on_py_return(self, code: CodeType, offset: int, value: Any) -> None:
        if _FOLLOW_PYTHON_CHILDREN and code is _CHILD_RUN:
            cap = self.active
            if cap is not None and cap.child_launch is not None and _ACTIVE_TRACER is self:
                with contextlib.suppress(Exception):
                    cap.child_launch.finish(cap, _getframe(1), value)
            return
        self._calls.replay_body(code, offset)

    def pause(self) -> None:
        global _ACTIVE_TRACER
        self._paused = True
        self._item_suspended = False
        self._allow_item_taint_suspend = False
        if self._unit_suspended_monitoring:
            self.untraced_imports_occurred = True
        self._sync_monitoring_mode()
        self.active = None
        self.collect_cap = None
        self._active_item = None
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None

    @staticmethod
    def _reflective_symbols(plan):
        if type(plan) is not dict:
            return set()
        return {name for name in plan if type(name) is str and not name.startswith("\0")}

    @staticmethod
    def _has_plan_directive(plan, key: str) -> bool:
        return type(plan) is dict and key in plan

    def resume(self, granularity: str, capture_symbols: bool, reflect_symbol_lines=None) -> None:
        self.granularity = granularity
        self.capture_symbols = capture_symbols or granularity == "symbol"
        if reflect_symbol_lines is not None:
            self._reflective = self._reflective_symbols(reflect_symbol_lines)
            self._skip_call_monitoring = self._has_plan_directive(
                reflect_symbol_lines, _SKIP_CALL_MONITORING_KEY
            )
            self._skip_monitoring = self._has_plan_directive(
                reflect_symbol_lines, _SKIP_MONITORING_KEY
            )
            self._suspend_tainted_tail = self._has_plan_directive(
                reflect_symbol_lines, _SUSPEND_TAINTED_TAIL_KEY
            )
        self.install()
        self._set_backend()

    def uninstall(self) -> None:
        self.pause()
        if self.tool_id is not None:
            monitor = sys.monitoring
            slot, self.tool_id = self.tool_id, None
            monitor.set_events(slot, 0)
            monitor.register_callback(slot, monitor.events.PY_START, None)
            self._calls.close(slot)
            if _FOLLOW_PYTHON_CHILDREN:
                monitor.set_local_events(slot, _CHILD_RUN, 0)
            monitor.free_tool_id(slot)
        self._installed = False
        self._monitoring_setup_done = False
        self._monitoring_mode = "off"
        self._repo_only_disabled_any = False
        self._full_suspend_depth = 0
        self._call_suspend_depth = 0
        self._item_suspended = False
        self._item_was_suspended = False
        self._allow_item_taint_suspend = False

    def on_invalidate(self, changed_paths: list[str]) -> None:
        """Drop stale per-file import captures and reloaded repo code objects on daemon invalidation."""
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
        for rel in changed_rels:
            self._fixture_modules.discard(rel)
            self._import_captures.discard(rel)
        for fk in [
            fk
            for fk, fcap in self._cached_fixture_caps.items()
            if fcap["py"] & changed_rels
        ]:
            removed = self._cached_fixture_caps.pop(fk, None)
            if removed is not None:
                self._call_skipped_fixture_frames.discard(id(removed))

    def _record_import_code_hit(self, rel, code, is_symlink=False):
        qn = code.co_qualname
        if rel in self._fixture_sources:
            if qn == "<module>" and not is_symlink:
                self._fixture_modules.add(rel)
            else:
                self._fixture_sources.discard(rel)
        if self.capture_symbols:
            symbol = f"{rel}::{qn}"
            self._import_captures.record(rel, "executed_symbols", symbol)
            if symbol in self._reflective:
                self.collection_reflections += 1
                self.record_import_taint(rel, "dynamic:reflect_symbol:" + symbol)
        if is_symlink:
            self.record_import_taint(rel, "dynamic:symlink_code")

    def _record_repo_hit(
        self, cap: _ActiveTestCapture, rel: str, code: Any, is_symlink: bool = False
    ) -> None:
        cap.executed_py_files.add(rel)
        if self.granularity == "file":
            self.file_py_accum.add(rel)
        if is_symlink:
            self._taint_events += 1
            cap.taint_reasons.add("dynamic:symlink_code")
            if self.granularity == "file":
                self.file_taint_accum.add("dynamic:symlink_code")
        sym: str | None = None
        if self.capture_symbols:
            sym = f"{rel}::{code.co_qualname}"
            cap.executed_symbols.add(sym)
            if sym in self._reflective:
                self._add_cap_taint(cap, "dynamic:reflect_symbol:" + sym)
            if self.granularity == "file":
                self.file_sym_accum.add(sym)
        if self._fixture_capture_stack:
            for frame in self._fixture_capture_stack:
                frame["py"].add(rel)
                if is_symlink:
                    frame["taint"].add("dynamic:symlink_code")
                if sym is not None:
                    frame["sym"].add(sym)

    def _lookup_cached_fixture_cap(self, fdef: Any) -> dict[str, set[str]] | None:
        fcap = self._cached_fixture_caps.get(id(fdef))
        if fcap is None and getattr(fdef, "cached_result", None) is not None:
            fkey = (
                str(getattr(fdef, "argname", "")),
                str(getattr(fdef, "baseid", "")),
                str(getattr(fdef, "scope", "")),
            )
            fcap = self._cached_fixture_caps.get(fkey)
        return fcap

    def _merge_cached_fixture_into_frame(
        self, target_frame: dict[str, set[str]], fdef: Any
    ) -> None:
        if getattr(fdef, "scope", "function") == "function":
            return
        fcap = self._lookup_cached_fixture_cap(fdef)
        if fcap is None or fcap is target_frame:
            return
        for k, vals in fcap.items():
            target_frame[k].update(vals)
        if id(fcap) in self._call_skipped_fixture_frames:
            self._call_skipped_fixture_frames.add(id(target_frame))

    def _apply_cached_fixture_cap(
        self, cap: _ActiveTestCapture, fcap: dict[str, set[str]]
    ) -> bool:
        call_skipped = id(fcap) in self._call_skipped_fixture_frames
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
        if call_skipped and cap is self.active:
            self._item_was_suspended = True
        return call_skipped

    def record_resolved_fixture(self, fixturedef: Any) -> None:
        """Propagate a resolved cached fixture into enclosing fixture frames and active capture."""
        if not self._cached_fixture_caps:
            return
        if getattr(fixturedef, "scope", "function") == "function":
            return
        fcap = self._lookup_cached_fixture_cap(fixturedef)
        if fcap is None:
            return
        fcap_skipped = id(fcap) in self._call_skipped_fixture_frames
        if self._fixture_capture_stack:
            for outer in self._fixture_capture_stack:
                if outer is fcap:
                    continue
                for k, vals in fcap.items():
                    outer[k].update(vals)
                if fcap_skipped:
                    self._call_skipped_fixture_frames.add(id(outer))
        cap = self.active
        if cap is not None:
            self._apply_cached_fixture_cap(cap, fcap)

    def _merge_request_fixture_deps_into_frame(
        self,
        frame: dict[str, set[str]],
        fixturedef: Any,
        req: Any,
        *,
        before_fdef_ids: set[int] | None = None,
    ) -> None:
        if req is None or not self._cached_fixture_caps:
            return
        active_fdefs = getattr(req, "_fixture_defs", None)
        arg2fdefs = getattr(req, "_arg2fixturedefs", None)
        for argname in getattr(fixturedef, "argnames", ()):
            dep_fdef = active_fdefs.get(argname) if isinstance(active_fdefs, dict) else None
            if dep_fdef is not None:
                self._merge_cached_fixture_into_frame(frame, dep_fdef)
            elif hasattr(arg2fdefs, "get"):
                for cand in arg2fdefs.get(argname) or ():
                    self._merge_cached_fixture_into_frame(frame, cand)
        if before_fdef_ids is not None and isinstance(active_fdefs, dict):
            for dep_fdef in active_fdefs.values():
                if id(dep_fdef) not in before_fdef_ids:
                    self._merge_cached_fixture_into_frame(frame, dep_fdef)

    def begin_fixture_setup(self, fixturedef: Any, request: Any = None) -> Any:
        if getattr(fixturedef, "scope", "function") == "function":
            return None
        frame: dict[str, Any] = {
            "py": set(),
            "sym": set(),
            "taint": set(),
            "assets": set(),
            "dirs": set(),
            "env": set(),
        }
        req = request if request is not None else getattr(self._active_item, "_request", None)
        active_fdefs = getattr(req, "_fixture_defs", None) if req is not None else None
        self._fixture_setup_before_fdefs[id(frame)] = (
            {id(v) for v in active_fdefs.values()} if isinstance(active_fdefs, dict) else set()
        )
        self._merge_request_fixture_deps_into_frame(frame, fixturedef, req)
        self._recent_code = None
        if self.active is not None:
            self.active.seen_entries = {}
        self._fixture_capture_stack.append(frame)
        return frame

    def end_fixture_setup(self, fixturedef: Any, token: Any, request: Any = None) -> None:
        if token is None:
            return
        frame = token
        if self._fixture_capture_stack and self._fixture_capture_stack[-1] is frame:
            self._fixture_capture_stack.pop()
        elif frame in self._fixture_capture_stack:
            self._fixture_capture_stack.remove(frame)
        before_fdef_ids = self._fixture_setup_before_fdefs.pop(id(frame), None)
        req = request if request is not None else getattr(self._active_item, "_request", None)
        self._merge_request_fixture_deps_into_frame(
            frame, fixturedef, req, before_fdef_ids=before_fdef_ids
        )
        frame_call_skipped = id(frame) in self._call_skipped_fixture_frames
        for outer in self._fixture_capture_stack:
            for k, vals in frame.items():
                outer[k].update(vals)
            if frame_call_skipped:
                self._call_skipped_fixture_frames.add(id(outer))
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
                self._call_skipped_fixture_frames.discard(id(_frame))

            with contextlib.suppress(Exception):
                addfin(_drop_cached)

    def merge_active_fixture_defs(self, item: Any) -> None:
        """Merge cached non-function fixtures resolved on `item` before teardown clears `_fixture_defs`."""
        cap = self.active
        if cap is None or item is not self._active_item or not self._cached_fixture_caps:
            return
        self._merge_cached_fixtures(cap)

    def _merge_cached_fixtures(self, cap: _ActiveTestCapture) -> bool:
        item = self._active_item
        if item is None or not self._cached_fixture_caps:
            return False
        seen_frames: set[int] = set()
        merged_call_skipped = False
        fdefs_to_check: list[Any] = []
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
            active_fdefs = getattr(req, "_fixture_defs", None)
            if isinstance(active_fdefs, dict):
                fdefs_to_check.extend(active_fdefs.values())
        for mapping in maps:
            for fname in fnames:
                fdefs = mapping.get(fname)
                if fdefs:
                    fdefs_to_check.extend(fdefs)
        for fdef in fdefs_to_check:
            if getattr(fdef, "scope", "function") == "function":
                continue
            fcap = self._lookup_cached_fixture_cap(fdef)
            if fcap is None or id(fcap) in seen_frames:
                continue
            seen_frames.add(id(fcap))
            if self._apply_cached_fixture_cap(cap, fcap):
                merged_call_skipped = True
        return merged_call_skipped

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

    def begin_test(self, item: Any, *, allow_taint_suspend: bool = False) -> None:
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
        if fixture_file or rel_file != self.last_file_path:
            self.file_py_accum.clear()
            self.file_sym_accum.clear()
        if rel_file != self.last_file_path:
            self.last_file_path = rel_file
            self.file_taint_accum.clear()

        self._recent_code = None
        self._active_item = item
        self._calls.reset_pending()
        self._allow_item_taint_suspend = allow_taint_suspend
        self._item_suspended = False
        self._item_was_suspended = False
        self.active = _ActiveTestCapture(
            nodeid=item.nodeid,
            file_path=rel_file,
            fixtures=fixtures,
            markers=markers,
            taint_reasons=taints,
            start_ns=time.perf_counter_ns(),
        )
        if allow_taint_suspend and taints:
            self._suspend_active_item()
        else:
            self._sync_monitoring_mode()

    def end_test(self, outcome: str) -> dict[str, Any] | None:
        self._recent_code = None
        was_suspended = self._item_was_suspended
        self._item_suspended = False
        self._item_was_suspended = False
        self._allow_item_taint_suspend = False
        cap = self.active
        self.active = None
        if cap is None:
            self._active_item = None
            self._sync_monitoring_mode()
            return None
        # An inherited launch and this one may have the same set-valued
        # process taint. Check inherited observations separately before union.
        own_taints = None
        if cap.child_launch is not None:
            own_taints, cap.taint_reasons = cap.taint_reasons, set()
        was_suspended |= self._merge_cached_fixtures(cap)
        self._active_item = None
        fixture_imports = set()
        if cap.file_path in self._fixture_files and self.tool_id is not None:
            fixture_imports = (
                (self._fixture_sources & self._fixture_modules)
                - cap.executed_py_files - cap.read_assets
            )
        self._merge_collection_capture(cap)
        self._sync_monitoring_mode()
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
        if fixture_imports and not taint_reasons and outcome == "passed":
            rec["verified_fixture_imports"] = sorted(fixture_imports)
        if cap.read_assets:
            rec["read_assets"] = sorted(cap.read_assets)
        if cap.boot_absent_assets:
            rec["boot_absent_assets"] = sorted(cap.boot_absent_assets)
        # Ordinary observations always dominate, including those inherited from
        # collection, shared imports and cached fixtures. Never serialize entry names.
        if (cap.child_launch is not None and cap.child_launch.proof is not None and outcome == "passed"
                and not _UNVERIFIED_AUDIT_CALLBACK):
            rec["verified_python_child"] = cap.child_launch.proof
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
        if was_suspended or self._skip_call_monitoring or self._skip_monitoring:
            rec["call_monitoring_skipped"] = True
        return rec
