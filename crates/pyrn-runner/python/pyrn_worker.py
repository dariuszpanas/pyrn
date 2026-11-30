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

import _random
import builtins
import collections
import contextlib
import datetime
import functools
import hashlib
import importlib
import inspect
import io
import json
import os
import shutil
import socket
import sqlite3
import stat as _stat_mod
import sys
import threading
import time
import traceback
import types
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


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
_AUDIT_EVENTS = frozenset(
    {
        "open",
        "os.listdir",
        "os.scandir",
        "subprocess.Popen",
        "socket.connect",
        "os.system",
        "os.posix_spawn",
        "os.exec",
        "sqlite3.connect",
        "ctypes.dlopen",
        "ctypes.dlsym",
    }
)

# Ephemeral per-worker isolation env vars MUST be excluded from `env_vars_read` so two workers
# with distinct sandbox temp dirs/port ranges produce identical CAS cache keys.
_IGNORED_TRACE_ENV_KEYS = frozenset(
    {
        "TMP",
        "TEMP",
        "TMPDIR",
        "PYTEST_CURRENT_TEST",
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
        self._wfile = self._sock.makefile("w", encoding="utf-8", newline="\n")

    def send(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        self._wfile.write(line + "\n")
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

def _normalize_repo_rel(path_like: object, root_str: str, root_lower: str) -> str | None:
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
    if sys.platform == "win32":
        if not abs_path.lower().startswith(root_lower):
            return None
    else:
        if not abs_path.startswith(root_str):
            return None
    rel = abs_path[len(root_str) :].lstrip("\\/").replace("\\", "/")
    if not rel or rel.startswith(".venv/") or "/.venv/" in rel or rel.startswith(".git/"):
        return None
    return rel


@dataclass
class _ActiveTestCapture:
    nodeid: str
    file_path: str
    executed_py_files: set[str] = field(default_factory=set)
    executed_symbols: set[str] = field(default_factory=set)
    read_assets: set[str] = field(default_factory=set)
    listed_dirs: set[str] = field(default_factory=set)
    env_vars_read: dict[str, str | None] = field(default_factory=dict)
    taint_reasons: set[str] = field(default_factory=set)
    fixtures: list[str] = field(default_factory=list)
    markers: list[str] = field(default_factory=list)
    start_ns: int = 0


@dataclass
class _CollectCapture:
    env_vars_read: set[str] = field(default_factory=set)
    read_assets: set[str] = field(default_factory=set)
    opened_py_files: set[str] = field(default_factory=set)
    tainted: bool = False

    def merge_from(self, other: _CollectCapture) -> None:
        if other.env_vars_read:
            self.env_vars_read.update(other.env_vars_read)
        if other.read_assets:
            self.read_assets.update(other.read_assets)
        if other.opened_py_files:
            self.opened_py_files.update(other.opened_py_files)
        if other.tainted:
            self.tainted = True


_ACTIVE_TRACER: _WorkerTracer | None = None
_AUDIT_HOOK_INSTALLED = False
_ENVIRON_HOOK_INSTALLED = False
_IMPORT_HOOK_INSTALLED = False
_FS_STAT_HOOK_INSTALLED = False
_TIME_HOOK_INSTALLED = False
_ORIG_ENVIRON_GETITEM: Any = None
_ORIG_ENVIRON_ITER: Any = None
_ORIG_BUILTIN_IMPORT: Any = None
_ORIG_IMPORTLIB_IMPORT_MODULE: Any = None
_ORIG_OS_STAT: Any = os.stat
_ORIG_OS_LSTAT: Any = os.lstat
_ORIG_OS_PATH_REALPATH: Any = os.path.realpath
_ORIG_PERF_COUNTER: Any = time.perf_counter
_ORIG_PERF_COUNTER_NS: Any = time.perf_counter_ns
_ORIG_TIME_NS: Any = time.time_ns
_RAW_INITIAL_HASH_SEED = os.environ.get("PYTHONHASHSEED")
_WORKER_HAS_STABLE_HASH_SEED = (
    isinstance(_RAW_INITIAL_HASH_SEED, str)
    and _RAW_INITIAL_HASH_SEED.isascii()
    and _RAW_INITIAL_HASH_SEED.isdigit()
    and 0 <= int(_RAW_INITIAL_HASH_SEED) <= 4294967295
)
_FS_PROBE_STATE = threading.local()
_OS_CAPABILITY_SETS = (
    "supports_follow_symlinks",
    "supports_dir_fd",
    "supports_fd",
    "supports_effective_ids",
)
_CORE_HARNESS_SITE_PKGS = frozenset(
    {
        "_pytest",
        "pytest",
        "pluggy",
        "iniconfig",
        "packaging",
        "colorama",
        "execnet",
        "coverage",
        "py",
        "_virtualenv",
    }
)
_OS_OPEN_WRITE_FLAGS: int = (
    getattr(os, "O_WRONLY", 0)
    | getattr(os, "O_RDWR", 0)
    | getattr(os, "O_CREAT", 0)
    | getattr(os, "O_APPEND", 0)
    | getattr(os, "O_TRUNC", 0)
)


def _taint_collection(
    tracer: _WorkerTracer,
    col: _CollectCapture,
    start_depth: int = 2,
    extra_module: str | None = None,
) -> None:
    col.tainted = True
    if extra_module:
        tracer.module_collect_deps.setdefault(extra_module, _CollectCapture()).tainted = True
    for sm in _collect_user_stack_modules(tracer, start_depth=start_depth):
        tracer.module_collect_deps.setdefault(sm, _CollectCapture()).tainted = True


def _is_django_setup_bootstrap_call(tracer: _WorkerTracer, start_depth: int = 2) -> bool:
    """Return True iff the innermost bootstrap framework caller is Django app/admin loading."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return False
    seen = 0
    while frame is not None and seen < 128:
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname or fname.startswith("<"):
            continue
        seen += 1
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm.startswith(tracer.stdlib_prefixes) and f"{os.sep}django{os.sep}" in norm:
            return True
        if norm.endswith(f"{os.sep}conftest.py"):
            return False
    return False


def _collect_user_stack_modules_until_django(
    tracer: _WorkerTracer, start_depth: int = 2
) -> list[str]:
    """Return user modules on the stack strictly below Django framework frames."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return []
    seen: set[str] = set()
    out: list[str] = []
    hops = 0
    while frame is not None and hops < 128:
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname or fname.startswith("<"):
            continue
        hops += 1
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM or norm == _OS_FILE_NORM or norm == _COLLECTIONS_ABC_FILE_NORM:
            continue
        if norm.startswith(tracer.stdlib_prefixes):
            if f"{os.sep}django{os.sep}" in norm:
                break
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _audit_hook(event: str, args: tuple[Any, ...]) -> None:
    tracer = _ACTIVE_TRACER
    if tracer is None or event not in _AUDIT_EVENTS:
        return
    cap = tracer.active
    if cap is None:
        col = tracer.file_collect_cap if tracer.file_collect_cap is not None else tracer.collect_cap
        if col is None:
            return
        if event == "open":
            path_arg = args[0] if args else None
            mode = args[1] if len(args) > 1 and isinstance(args[1], str) else "r"
            flags = args[2] if len(args) > 2 and isinstance(args[2], int) else 0
            is_write = (
                "w" in mode
                or "x" in mode
                or "a" in mode
                or "+" in mode
                or bool(flags & _OS_OPEN_WRITE_FLAGS)
            )
            if isinstance(path_arg, int):
                if _innermost_user_fs_caller(tracer, start_depth=1) is not None:
                    _taint_collection(tracer, col, start_depth=1)
                return
            if is_write:
                if _innermost_user_fs_caller(tracer, start_depth=1) is not None:
                    _taint_collection(tracer, col, start_depth=1)
                return
            rel = _normalize_repo_rel(path_arg, tracer.root_str, tracer.root_lower)
            if rel is not None:
                if not rel.endswith((".pyc", ".pyo")):
                    stack_mods = _collect_user_stack_modules(tracer, start_depth=1)
                    if tracer.in_bootstrap:
                        inner = _innermost_user_fs_caller(tracer, start_depth=1)
                        if inner is None:
                            return
                        if rel.endswith(".py") and _is_django_setup_bootstrap_call(
                            tracer, start_depth=2
                        ):
                            for sm in _collect_user_stack_modules_until_django(
                                tracer, start_depth=2
                            ):
                                tracer.module_collect_deps.setdefault(
                                    sm, _CollectCapture()
                                ).opened_py_files.add(rel)
                            return
                    if rel.endswith(".py"):
                        col.opened_py_files.add(rel)
                        for sm in stack_mods:
                            tracer.module_collect_deps.setdefault(
                                sm, _CollectCapture()
                            ).opened_py_files.add(rel)
                    else:
                        col.read_assets.add(rel)
                        for sm in stack_mods:
                            tracer.module_collect_deps.setdefault(
                                sm, _CollectCapture()
                            ).read_assets.add(rel)
            elif isinstance(path_arg, (str, bytes, os.PathLike)):
                caller = _innermost_user_fs_caller(tracer, start_depth=1)
                bs_callers = (
                    _bootstrap_site_callers(tracer, start_depth=1, unwrap_fs=True)
                    if caller is None and tracer.in_bootstrap
                    else []
                )
                if caller is not None or bs_callers:
                    try:
                        raw_p = os.fspath(path_arg)
                        if isinstance(raw_p, bytes):
                            raw_p = raw_p.decode("utf-8", errors="ignore")
                    except TypeError:
                        raw_p = ""
                    if raw_p and not raw_p.startswith("<"):
                        abs_p = os.path.abspath(raw_p)
                        norm_p = abs_p.lower() if sys.platform == "win32" else abs_p
                        is_pythonpath_py = norm_p.endswith((".py", ".pth")) and norm_p.startswith(
                            tracer.pythonpath_prefixes
                        )
                        if not norm_p.startswith(tracer.stdlib_prefixes) and not is_pythonpath_py:
                            if caller is not None:
                                _taint_collection(tracer, col, start_depth=1)
                            else:
                                tracer.bootstrap_site_other_taints.update(bs_callers)
        elif event in ("os.listdir", "os.scandir"):
            if _innermost_user_fs_caller(tracer, start_depth=1) is not None:
                _taint_collection(tracer, col, start_depth=1)
            elif tracer.in_bootstrap:
                tracer.bootstrap_site_other_taints.update(
                    _bootstrap_site_callers(tracer, start_depth=1, unwrap_fs=True)
                )
        elif event == "sqlite3.connect":
            db_arg = args[0] if args else None
            if (
                isinstance(db_arg, (str, bytes, os.PathLike))
                and str(os.fspath(db_arg)) != ":memory:"
            ):
                if _innermost_user_fs_caller(tracer, start_depth=1) is not None:
                    _taint_collection(tracer, col, start_depth=1)
                elif tracer.in_bootstrap:
                    tracer.bootstrap_site_other_taints.update(
                        _bootstrap_site_callers(tracer, start_depth=1, unwrap_fs=True)
                    )
        elif event in ("ctypes.dlopen", "ctypes.dlsym"):
            if _innermost_user_caller(tracer, start_depth=1) is not None:
                _taint_collection(tracer, col, start_depth=1)
            elif tracer.in_bootstrap:
                tracer.bootstrap_site_other_taints.update(
                    _bootstrap_site_callers(tracer, start_depth=1)
                )
        elif event in ("subprocess.Popen", "socket.connect", "os.system", "os.posix_spawn", "os.exec"):
            _taint_collection(tracer, col, start_depth=1)
        return

    if event == "open":
        path_arg = args[0] if args else None
        mode = args[1] if len(args) > 1 and isinstance(args[1], str) else "r"
        if "w" not in mode and "x" not in mode and "a" not in mode:
            rel = _normalize_repo_rel(path_arg, tracer.root_str, tracer.root_lower)
            if rel is not None and not rel.endswith(".pyc"):
                cap.read_assets.add(rel)
    elif event in ("os.listdir", "os.scandir"):
        path_arg = args[0] if args else "."
        rel = _normalize_repo_rel(path_arg, tracer.root_str, tracer.root_lower)
        if rel is not None:
            cap.listed_dirs.add(rel)
    elif event == "subprocess.Popen":
        cap.taint_reasons.add("dynamic:subprocess.Popen")
        argv = args[1] if len(args) > 1 else ()
        if isinstance(argv, (list, tuple)):
            for part in argv:
                rel = _normalize_repo_rel(part, tracer.root_str, tracer.root_lower)
                if rel is not None:
                    cap.read_assets.add(rel)
    elif event == "socket.connect":
        cap.taint_reasons.add("dynamic:socket.connect")
    elif event in ("os.system", "os.posix_spawn", "os.exec"):
        cap.taint_reasons.add(f"dynamic:{event}")


def _build_pythonpath_prefixes(root: Path) -> tuple[str, ...]:
    """Return normalized directory prefixes from `PYTHONPATH`."""
    raw = os.environ.get("PYTHONPATH", "")
    if not raw:
        return ()
    prefixes: set[str] = set()
    for entry in raw.split(os.pathsep):
        if not entry:
            continue
        p = os.path.abspath(entry if os.path.isabs(entry) else str(root / entry))
        if not p.endswith(os.sep):
            p += os.sep
        prefixes.add(p.lower() if sys.platform == "win32" else p)
    return tuple(sorted(prefixes))


def _build_site_packages_prefixes(root_str: str, root_lower: str) -> tuple[str, ...]:
    """Return normalized directory prefixes for `site-packages` / `dist-packages`."""
    import site

    candidates: list[str] = []
    with contextlib.suppress(Exception):
        candidates.extend(site.getsitepackages())
    with contextlib.suppress(Exception):
        user_site = site.getusersitepackages()
        if user_site:
            candidates.append(user_site)
    for sp in sys.path:
        if not sp:
            continue
        base = os.path.basename(sp.rstrip("\\/")).lower()
        if base in ("site-packages", "dist-packages"):
            candidates.append(sp)

    prefixes: set[str] = set()
    repo_check = root_lower if sys.platform == "win32" else root_str
    for raw in candidates:
        if not raw:
            continue
        p = os.path.abspath(raw)
        if not p.endswith(os.sep):
            p += os.sep
        norm = p.lower() if sys.platform == "win32" else p
        if repo_check.startswith(norm):
            continue
        prefixes.add(norm)
    # Longest prefixes first so nested site-packages match deterministically.
    return tuple(sorted(prefixes, key=len, reverse=True))


def _site_package_top_name_and_prefix(
    norm: str, site_prefixes: tuple[str, ...]
) -> tuple[str, str] | None:
    """Return `(top_name, scope_prefix)` for a file inside `site-packages`, or `None`."""
    for sp in site_prefixes:
        if norm.startswith(sp):
            rel = norm[len(sp) :]
            if not rel:
                return None
            if os.sep in rel:
                pkg = rel.split(os.sep, 1)[0]
                return pkg, sp + pkg + os.sep
            stem = os.path.splitext(rel)[0]
            return stem, norm
    return None


def _is_core_harness_site_path(norm: str, site_prefixes: tuple[str, ...]) -> bool:
    info = _site_package_top_name_and_prefix(norm, site_prefixes)
    return info is not None and info[0] in _CORE_HARNESS_SITE_PKGS


def _matches_plugin_prefixes(norm: str, prefixes: tuple[str, ...]) -> bool:
    for pref in prefixes:
        if pref.endswith(os.sep):
            if norm.startswith(pref):
                return True
        elif norm == pref:
            return True
    return False


def _build_stdlib_and_site_prefixes(root_str: str, root_lower: str) -> tuple[str, ...]:
    """Return normalized directory prefixes for stdlib and site-packages (excluding repo root)."""
    import site

    candidates: list[str] = [
        sys.prefix,
        sys.base_prefix,
        sys.exec_prefix,
        sys.base_exec_prefix,
        os.path.dirname(os.__file__),
    ]
    with contextlib.suppress(Exception):
        candidates.extend(site.getsitepackages())
    with contextlib.suppress(Exception):
        user_site = site.getusersitepackages()
        if user_site:
            candidates.append(user_site)

    prefixes: set[str] = set()
    for raw in candidates:
        if not raw:
            continue
        p = os.path.abspath(raw)
        if not p.endswith(os.sep):
            p += os.sep
        norm = p.lower() if sys.platform == "win32" else p
        repo_check = root_lower if sys.platform == "win32" else root_str
        # Never classify the repo root itself (or an ancestor containing it) as stdlib/site!
        if repo_check.startswith(norm):
            continue
        prefixes.add(norm)
    return tuple(sorted(prefixes))


_WORKER_FILE_NORM = (
    os.path.abspath(__file__).lower() if sys.platform == "win32" else os.path.abspath(__file__)
)
_OS_FILE_NORM = (
    os.path.abspath(os.__file__).lower()
    if sys.platform == "win32"
    else os.path.abspath(os.__file__)
)
try:
    import _collections_abc as _cab_mod

    _COLLECTIONS_ABC_FILE_NORM: str | None = (
        (
            os.path.abspath(_cab_mod.__file__).lower()
            if sys.platform == "win32"
            else os.path.abspath(_cab_mod.__file__)
        )
        if getattr(_cab_mod, "__file__", None)
        else None
    )
except Exception:
    _COLLECTIONS_ABC_FILE_NORM = None
_STDLIB_DIR_NORM = (
    os.path.abspath(os.path.dirname(os.__file__)).lower()
    if sys.platform == "win32"
    else os.path.abspath(os.path.dirname(os.__file__))
)
_STDLIB_FS_WRAPPER_NAMES = frozenset(
    {
        "os.py",
        "pathlib.py",
        "glob.py",
        "io.py",
        "codecs.py",
        "ntpath.py",
        "posixpath.py",
        "genericpath.py",
        "shutil.py",
        "tempfile.py",
        "linecache.py",
        "tokenize.py",
        "pkgutil.py",
    }
)


def _is_stdlib_fs_wrapper(norm: str) -> bool:
    prefix = _STDLIB_DIR_NORM + os.sep
    if not norm.startswith(prefix):
        return False
    rel = norm[len(prefix) :]
    if rel in _STDLIB_FS_WRAPPER_NAMES:
        return True
    return (
        rel.startswith(f"pathlib{os.sep}")
        or rel.startswith(f"json{os.sep}")
        or rel.startswith(f"tomllib{os.sep}")
    )


_FROZEN_STDLIB_FS_WRAPPERS = frozenset(
    {
        "<frozen os>",
        "<frozen posixpath>",
        "<frozen ntpath>",
        "<frozen genericpath>",
    }
)


def _direct_caller_is_stdlib_fs(start_depth: int = 2) -> bool:
    """Return True iff the direct frame at `start_depth` is worker or stdlib FS wrapper code."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return False
    if frame is None:
        return False
    fname = frame.f_code.co_filename
    if not fname:
        return False
    if fname in _FROZEN_STDLIB_FS_WRAPPERS:
        return True
    if fname.startswith("<"):
        return False
    norm = os.path.abspath(fname)
    if sys.platform == "win32":
        norm = norm.lower()
    return norm == _WORKER_FILE_NORM or _is_stdlib_fs_wrapper(norm)


def _bootstrap_site_callers(
    tracer: _WorkerTracer, start_depth: int = 2, unwrap_fs: bool = False
) -> list[str]:
    """During bootstrap, return non-core `site-packages` frames on the stack for deferred plugin check."""
    if not tracer.in_bootstrap:
        return []
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for _ in range(12):
        if frame is None:
            break
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname:
            continue
        if fname.startswith("<frozen importlib"):
            break
        if fname.startswith("<"):
            continue
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM or norm == _OS_FILE_NORM or norm == _COLLECTIONS_ABC_FILE_NORM:
            continue
        if unwrap_fs and _is_stdlib_fs_wrapper(norm):
            continue
        if norm.startswith(tracer.site_packages_prefixes):
            if _is_core_harness_site_path(norm, tracer.site_packages_prefixes):
                break
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
            continue
        break
    return out


def _innermost_user_fs_caller(tracer: _WorkerTracer, start_depth: int = 2) -> str | None:
    """Return innermost user or monitored third-party plugin caller for FS events."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return None
    plugin_prefixes = tracer.third_party_plugin_collect_prefixes
    saw_non_plugin_site = False
    for _ in range(14):
        if frame is None:
            return None
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname:
            continue
        if fname.startswith("<frozen importlib"):
            return None
        if fname.startswith("<"):
            continue
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM or _is_stdlib_fs_wrapper(norm):
            continue
        if norm.startswith(tracer.site_packages_prefixes):
            if _is_core_harness_site_path(norm, tracer.site_packages_prefixes):
                return None
            if plugin_prefixes and _matches_plugin_prefixes(norm, plugin_prefixes):
                return norm
            if plugin_prefixes:
                saw_non_plugin_site = True
                continue
            return None
        if norm.startswith(tracer.stdlib_prefixes):
            return None
        if saw_non_plugin_site:
            return None
        return norm
    return None


def _collect_user_stack_modules(tracer: _WorkerTracer, start_depth: int = 2) -> list[str]:
    """Return normalized absolute filenames of all user modules currently on the call stack."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return []
    seen: set[str] = set()
    out: list[str] = []
    for _ in range(32):
        if frame is None:
            break
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname or fname.startswith("<"):
            continue
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM or norm == _OS_FILE_NORM or norm == _COLLECTIONS_ABC_FILE_NORM:
            continue
        if norm.startswith(tracer.stdlib_prefixes):
            continue
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def _innermost_user_caller(tracer: _WorkerTracer, start_depth: int = 2) -> str | None:
    """Return normalized path of innermost user or monitored third-party pytest plugin caller."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return None
    plugin_prefixes = tracer.third_party_plugin_env_prefixes
    saw_non_plugin_site = False
    for _ in range(12):
        if frame is None:
            return None
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname:
            continue
        if fname.startswith("<frozen importlib"):
            return None
        if fname.startswith("<"):
            continue
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM or norm == _OS_FILE_NORM or norm == _COLLECTIONS_ABC_FILE_NORM:
            continue
        if norm.startswith(tracer.site_packages_prefixes):
            if _is_core_harness_site_path(norm, tracer.site_packages_prefixes):
                return None
            if plugin_prefixes and _matches_plugin_prefixes(norm, plugin_prefixes):
                return norm
            if plugin_prefixes:
                saw_non_plugin_site = True
                continue
            return None
        if norm.startswith(tracer.stdlib_prefixes):
            return None
        if saw_non_plugin_site:
            return None
        return norm
    return None


def _is_collection_user_env_caller(tracer: _WorkerTracer) -> bool:
    """Return True if the `os.environ` read originates in user code or a third-party plugin."""
    return _innermost_user_caller(tracer, start_depth=3) is not None


def _record_collection_env_var(
    tracer: _WorkerTracer,
    col: _CollectCapture,
    norm_key: str,
    observed_val: str | None = None,
    has_observed: bool = False,
) -> None:
    if not _is_collection_user_env_caller(tracer):
        if tracer.in_bootstrap:
            for bs_caller in _bootstrap_site_callers(tracer, start_depth=3):
                tracer.bootstrap_site_env_reads.append((bs_caller, norm_key))
        return
    col.env_vars_read.add(norm_key)
    for sm in _collect_user_stack_modules(tracer, start_depth=3):
        tracer.module_collect_deps.setdefault(sm, _CollectCapture()).env_vars_read.add(norm_key)
    if (
        has_observed
        and not tracer.in_bootstrap
        and tracer.post_bootstrap_env is not None
        and tracer.post_bootstrap_env.get(norm_key) != observed_val
    ):
        _taint_collection(tracer, col, start_depth=3)


def _is_module_object(obj: Any) -> bool:
    """Check ModuleType via C-level `type()` without invoking proxy `__class__` descriptors (e.g. Django LazySettings)."""
    obj_type = type(obj)
    return obj_type is types.ModuleType or issubclass(obj_type, types.ModuleType)


def _propagate_imported_module(tracer: _WorkerTracer, mod: Any, col: _CollectCapture) -> None:
    if not _is_module_object(mod):
        return
    mod_dict = object.__getattribute__(mod, "__dict__")
    mod_file = mod_dict.get("__file__") if isinstance(mod_dict, dict) else None
    if not isinstance(mod_file, str) or not mod_file:
        return
    norm_abs = os.path.abspath(mod_file)
    norm_key = norm_abs.lower() if sys.platform == "win32" else norm_abs
    if norm_key.startswith(tracer.stdlib_prefixes):
        return
    rel = _normalize_repo_rel(mod_file, tracer.root_str, tracer.root_lower)
    dep_cap = tracer.module_collect_deps.get(norm_key)
    if rel is None and dep_cap is None:
        return
    stack_mods = _collect_user_stack_modules(tracer, start_depth=3)
    if tracer.in_bootstrap:
        inner = _innermost_user_caller(tracer, start_depth=3)
        if inner is None and dep_cap is None:
            return
        in_django_setup = _is_django_setup_bootstrap_call(tracer, start_depth=3)
        if rel is not None and rel.endswith(".py") and inner is not None:
            if not in_django_setup:
                col.opened_py_files.add(rel)
                for sm in stack_mods:
                    tracer.module_collect_deps.setdefault(
                        sm, _CollectCapture()
                    ).opened_py_files.add(rel)
            else:
                for sm in _collect_user_stack_modules_until_django(tracer, start_depth=3):
                    tracer.module_collect_deps.setdefault(
                        sm, _CollectCapture()
                    ).opened_py_files.add(rel)
        if dep_cap is not None:
            if not in_django_setup:
                col.merge_from(dep_cap)
                for sm in stack_mods:
                    if sm != norm_key:
                        tracer.module_collect_deps.setdefault(
                            sm, _CollectCapture()
                        ).merge_from(dep_cap)
            else:
                col.env_vars_read.update(dep_cap.env_vars_read)
                col.read_assets.update(dep_cap.read_assets)
                if dep_cap.tainted:
                    col.tainted = True
                for sm in _collect_user_stack_modules_until_django(tracer, start_depth=3):
                    if sm != norm_key:
                        tracer.module_collect_deps.setdefault(
                            sm, _CollectCapture()
                        ).merge_from(dep_cap)
        return
    if rel is not None and rel.endswith(".py"):
        col.opened_py_files.add(rel)
        for sm in stack_mods:
            tracer.module_collect_deps.setdefault(sm, _CollectCapture()).opened_py_files.add(rel)
    if dep_cap is not None:
        col.merge_from(dep_cap)
        for sm in stack_mods:
            if sm != norm_key:
                tracer.module_collect_deps.setdefault(sm, _CollectCapture()).merge_from(dep_cap)


def _install_import_collect_proxy() -> None:
    """Propagate cached import-time collection deps and taint failed user imports."""
    global _IMPORT_HOOK_INSTALLED, _ORIG_BUILTIN_IMPORT, _ORIG_IMPORTLIB_IMPORT_MODULE
    if _IMPORT_HOOK_INSTALLED:
        return
    orig_import = builtins.__import__
    orig_import_module = importlib.import_module
    _ORIG_BUILTIN_IMPORT = orig_import
    _ORIG_IMPORTLIB_IMPORT_MODULE = orig_import_module

    def _record_failed_import() -> None:
        tracer = _ACTIVE_TRACER
        if tracer is None or tracer.active is not None:
            return
        col = tracer.file_collect_cap if tracer.file_collect_cap is not None else tracer.collect_cap
        if col is None:
            return
        if _innermost_user_caller(tracer, start_depth=3) is not None:
            _taint_collection(tracer, col, start_depth=3)

    def _traced_import(
        name: str,
        globals: Any = None,
        locals: Any = None,
        fromlist: Any = (),
        level: int = 0,
    ) -> Any:
        try:
            mod = orig_import(name, globals, locals, fromlist, level)
        except ImportError:
            _record_failed_import()
            raise
        tracer = _ACTIVE_TRACER
        if tracer is None or tracer.active is not None:
            return mod
        col = tracer.file_collect_cap if tracer.file_collect_cap is not None else tracer.collect_cap
        if col is None:
            return mod
        _propagate_imported_module(tracer, mod, col)
        if level == 0 and name:
            target = sys.modules.get(name)
            if target is not None and target is not mod:
                _propagate_imported_module(tracer, target, col)
        if fromlist and _is_module_object(mod):
            mod_dict = object.__getattribute__(mod, "__dict__")
            mod_name = mod_dict.get("__name__", "") if isinstance(mod_dict, dict) else ""
            for attr in fromlist:
                if isinstance(attr, str) and attr != "*":
                    sub = mod_dict.get(attr) if isinstance(mod_dict, dict) else None
                    if sub is None and isinstance(mod_name, str) and mod_name:
                        sub = sys.modules.get(f"{mod_name}.{attr}")
                    if _is_module_object(sub):
                        _propagate_imported_module(tracer, sub, col)
        return mod

    def _traced_import_module(name: str, package: str | None = None) -> Any:
        try:
            mod = orig_import_module(name, package)
        except ImportError:
            _record_failed_import()
            raise
        tracer = _ACTIVE_TRACER
        if tracer is None or tracer.active is not None:
            return mod
        col = tracer.file_collect_cap if tracer.file_collect_cap is not None else tracer.collect_cap
        if col is None:
            return mod
        _propagate_imported_module(tracer, mod, col)
        return mod

    builtins.__import__ = _traced_import  # type: ignore[assignment]
    importlib.import_module = _traced_import_module  # type: ignore[assignment]
    _IMPORT_HOOK_INSTALLED = True


def _record_fs_stat_probe(
    tracer: _WorkerTracer,
    col: _CollectCapture,
    path_arg: Any,
    dir_fd: Any = None,
    metadata_taint: bool = False,
    check_realpath: bool = False,
) -> None:
    """Record or taint user/plugin filesystem probes during collection.

    Metadata-exposing calls (`os.stat`, `os.lstat`, `os.fstat`, `os.access`, `getmtime`,
    `Path.stat`, etc.) always taint because timestamps, permissions, and inodes can change
    without changing content hashes. Existence/size/resolve checks record existing regular
    non-symlink repository files and taint absent, symlink, directory, or external paths.
    """
    if (
        getattr(_FS_PROBE_STATE, "existence_depth", 0) > 0
        and _direct_caller_is_stdlib_fs(start_depth=3)
    ):
        return
    caller = _innermost_user_fs_caller(tracer, start_depth=3)
    if caller is None:
        if tracer.in_bootstrap:
            bs_callers = _bootstrap_site_callers(tracer, start_depth=3, unwrap_fs=True)
            if bs_callers:
                if metadata_taint or dir_fd is not None or isinstance(path_arg, int):
                    tracer.bootstrap_site_other_taints.update(bs_callers)
                elif isinstance(path_arg, (str, bytes, os.PathLike)):
                    try:
                        raw_bs = os.fspath(path_arg)
                        if isinstance(raw_bs, bytes):
                            raw_bs = raw_bs.decode("utf-8", errors="ignore")
                    except TypeError:
                        raw_bs = ""
                    if raw_bs and not raw_bs.startswith("<"):
                        abs_bs = os.path.abspath(raw_bs)
                        norm_bs = abs_bs.lower() if sys.platform == "win32" else abs_bs
                        if not norm_bs.startswith(tracer.stdlib_prefixes):
                            tracer.bootstrap_site_other_taints.update(bs_callers)
        return
    if metadata_taint:
        _taint_collection(tracer, col, start_depth=3)
        return
    if dir_fd is not None or isinstance(path_arg, int):
        _taint_collection(tracer, col, start_depth=3)
        return
    if not isinstance(path_arg, (str, bytes, os.PathLike)):
        return
    try:
        raw_p = os.fspath(path_arg)
        if isinstance(raw_p, bytes):
            raw_p = raw_p.decode("utf-8", errors="ignore")
    except TypeError:
        return
    if not raw_p or raw_p.startswith("<"):
        return

    abs_p = os.path.abspath(raw_p)
    norm_p = abs_p.lower() if sys.platform == "win32" else abs_p
    if norm_p.startswith(tracer.stdlib_prefixes):
        return

    rel = _normalize_repo_rel(raw_p, tracer.root_str, tracer.root_lower)
    is_existing_reg = False
    is_symlink = False
    try:
        lst = _ORIG_OS_LSTAT(raw_p)
        is_symlink = _stat_mod.S_ISLNK(lst.st_mode)
        if not is_symlink:
            st = _ORIG_OS_STAT(raw_p)
            is_existing_reg = _stat_mod.S_ISREG(st.st_mode)
    except OSError:
        is_existing_reg = False

    if check_realpath and rel is not None and is_existing_reg and not is_symlink:
        depth = getattr(_FS_PROBE_STATE, "existence_depth", 0)
        _FS_PROBE_STATE.existence_depth = depth + 1
        try:
            real_p = _ORIG_OS_PATH_REALPATH(raw_p)
            real_rel = _normalize_repo_rel(real_p, tracer.root_str, tracer.root_lower)
            if real_rel != rel:
                is_symlink = True
        except OSError:
            is_existing_reg = False
        finally:
            _FS_PROBE_STATE.existence_depth = depth

    stack_mods = _collect_user_stack_modules(tracer, start_depth=3)
    if rel is not None and is_existing_reg and not is_symlink:
        if rel.endswith(".py"):
            col.opened_py_files.add(rel)
            for sm in stack_mods:
                tracer.module_collect_deps.setdefault(sm, _CollectCapture()).opened_py_files.add(
                    rel
                )
        else:
            col.read_assets.add(rel)
            for sm in stack_mods:
                tracer.module_collect_deps.setdefault(sm, _CollectCapture()).read_assets.add(rel)
        return

    # Absent path (e.g. `Path('flag.txt').exists()` == False), symlink, directory probe, or path
    # outside the repository cannot be safely represented by an existing file hash -> taint!
    _taint_collection(tracer, col, start_depth=3)


def _install_fs_stat_collect_proxy() -> None:
    """Wrap filesystem existence/metadata APIs so collection-time probes cannot be silently cached."""
    global _FS_STAT_HOOK_INSTALLED, _ORIG_OS_STAT, _ORIG_OS_LSTAT, _ORIG_OS_PATH_REALPATH
    if _FS_STAT_HOOK_INSTALLED:
        return
    _ORIG_OS_STAT = os.stat
    _ORIG_OS_LSTAT = os.lstat
    _ORIG_OS_PATH_REALPATH = os.path.realpath

    def _wrap_path_fn(
        orig_fn: Any,
        two_paths: bool = False,
        metadata_taint: bool = False,
        check_realpath: bool = False,
    ) -> Any:
        @functools.wraps(orig_fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            tracer = _ACTIVE_TRACER
            if tracer is not None and tracer.active is None:
                col = (
                    tracer.file_collect_cap
                    if tracer.file_collect_cap is not None
                    else tracer.collect_cap
                )
                if col is not None:
                    dir_fd = kwargs.get("dir_fd")
                    first = (
                        args[0]
                        if args
                        else kwargs.get("path", kwargs.get("f1", kwargs.get("filename", kwargs.get("fd"))))
                    )
                    if first is not None:
                        _record_fs_stat_probe(
                            tracer,
                            col,
                            first,
                            dir_fd=dir_fd,
                            metadata_taint=metadata_taint,
                            check_realpath=check_realpath,
                        )
                    if two_paths:
                        second = args[1] if len(args) > 1 else kwargs.get("f2")
                        if second is not None:
                            _record_fs_stat_probe(
                                tracer,
                                col,
                                second,
                                dir_fd=dir_fd,
                                metadata_taint=metadata_taint,
                                check_realpath=check_realpath,
                            )
            if not metadata_taint:
                depth = getattr(_FS_PROBE_STATE, "existence_depth", 0)
                _FS_PROBE_STATE.existence_depth = depth + 1
                try:
                    return orig_fn(*args, **kwargs)
                finally:
                    _FS_PROBE_STATE.existence_depth = depth
            return orig_fn(*args, **kwargs)

        return _wrapped

    for attr in ("stat", "lstat", "fstat", "access", "readlink", "statvfs", "fstatvfs"):
        orig_os_fn = getattr(os, attr, None)
        if callable(orig_os_fn):
            wrapped_os_fn = _wrap_path_fn(orig_os_fn, metadata_taint=True)
            setattr(os, attr, wrapped_os_fn)
            for cap_name in _OS_CAPABILITY_SETS:
                cap_set = getattr(os, cap_name, None)
                if isinstance(cap_set, set) and orig_os_fn in cap_set:
                    cap_set.add(wrapped_os_fn)

    for attr in ("exists", "isfile", "isdir", "islink", "lexists", "getsize"):
        orig_path_fn = getattr(os.path, attr, None)
        if callable(orig_path_fn):
            setattr(os.path, attr, _wrap_path_fn(orig_path_fn, metadata_taint=False))

    orig_realpath = getattr(os.path, "realpath", None)
    if callable(orig_realpath):
        setattr(
            os.path,
            "realpath",
            _wrap_path_fn(orig_realpath, metadata_taint=False, check_realpath=True),
        )

    for attr in ("getmtime", "getctime", "getatime"):
        orig_path_fn = getattr(os.path, attr, None)
        if callable(orig_path_fn):
            setattr(os.path, attr, _wrap_path_fn(orig_path_fn, metadata_taint=True))

    orig_samefile = getattr(os.path, "samefile", None)
    if callable(orig_samefile):
        setattr(
            os.path,
            "samefile",
            _wrap_path_fn(orig_samefile, two_paths=True, metadata_taint=True),
        )

    def _wrap_path_method(
        orig_method: Any,
        second_path: bool = False,
        metadata_taint: bool = False,
        check_realpath: bool = False,
    ) -> Any:
        @functools.wraps(orig_method)
        def _wrapped(self: Any, *args: Any, **kwargs: Any) -> Any:
            tracer = _ACTIVE_TRACER
            if tracer is not None and tracer.active is None:
                col = (
                    tracer.file_collect_cap
                    if tracer.file_collect_cap is not None
                    else tracer.collect_cap
                )
                if col is not None:
                    _record_fs_stat_probe(
                        tracer,
                        col,
                        self,
                        metadata_taint=metadata_taint,
                        check_realpath=check_realpath,
                    )
                    if second_path:
                        other = args[0] if args else kwargs.get("other_path")
                        if other is not None:
                            _record_fs_stat_probe(
                                tracer,
                                col,
                                other,
                                metadata_taint=metadata_taint,
                                check_realpath=check_realpath,
                            )
            if not metadata_taint:
                depth = getattr(_FS_PROBE_STATE, "existence_depth", 0)
                _FS_PROBE_STATE.existence_depth = depth + 1
                try:
                    return orig_method(self, *args, **kwargs)
                finally:
                    _FS_PROBE_STATE.existence_depth = depth
            return orig_method(self, *args, **kwargs)

        return _wrapped

    for attr in ("exists", "is_file", "is_dir", "is_symlink"):
        orig_m = getattr(Path, attr, None)
        if callable(orig_m):
            setattr(Path, attr, _wrap_path_method(orig_m, metadata_taint=False))

    orig_resolve = getattr(Path, "resolve", None)
    if callable(orig_resolve):
        setattr(
            Path,
            "resolve",
            _wrap_path_method(orig_resolve, metadata_taint=False, check_realpath=True),
        )

    for attr in (
        "stat",
        "lstat",
        "readlink",
        "owner",
        "group",
        "is_mount",
        "is_fifo",
        "is_socket",
        "is_char_device",
        "is_block_device",
        "is_junction",
    ):
        orig_m = getattr(Path, attr, None)
        if callable(orig_m):
            setattr(Path, attr, _wrap_path_method(orig_m, metadata_taint=True))

    orig_path_samefile = getattr(Path, "samefile", None)
    if callable(orig_path_samefile):
        setattr(
            Path,
            "samefile",
            _wrap_path_method(orig_path_samefile, second_path=True, metadata_taint=True),
        )

    _FS_STAT_HOOK_INSTALLED = True


_IMPURE_TIME_NAMES = frozenset(
    {
        "time",
        "time_ns",
        "monotonic",
        "monotonic_ns",
        "perf_counter",
        "perf_counter_ns",
        "process_time",
        "process_time_ns",
        "thread_time",
        "thread_time_ns",
        "clock_gettime",
        "clock_gettime_ns",
        "localtime",
        "gmtime",
        "ctime",
        "strftime",
    }
)
_IMPURE_DT_NAMES = frozenset({"now", "utcnow", "today"})
_IMPURE_OS_CALL_NAMES = frozenset(
    {
        "stat",
        "lstat",
        "fstat",
        "access",
        "readlink",
        "statvfs",
        "fstatvfs",
        "scandir",
        "listdir",
        "open",
        "_path_exists",
        "_path_isfile",
        "_path_isdir",
        "_path_islink",
        "urandom",
        "getcwd",
        "getcwdb",
        "getpid",
        "getppid",
        "getuid",
        "geteuid",
        "getgid",
        "getegid",
        "getgroups",
        "getlogin",
        "cpu_count",
        "times",
        "uname",
    }
)
_IMPURE_PROBE_NAMES = frozenset(
    {"find_spec", "find_loader", "get_loader", "iter_modules", "walk_packages"}
)
_IMPURE_WHOLE_MODS = frozenset({"secrets", "ctypes", "dbm", "shelve", "mmap", "importlib.metadata"})
_STDLIB_LOGGING_PREFIX = (
    os.path.abspath(os.path.join(os.path.dirname(os.__file__), "logging")).lower()
    if sys.platform == "win32"
    else os.path.abspath(os.path.join(os.path.dirname(os.__file__), "logging"))
)


_INSPECTABLE_CALLABLE_TYPES = (
    types.FunctionType,
    types.BuiltinFunctionType,
    types.BuiltinMethodType,
    types.MethodType,
    types.MethodWrapperType,
    types.WrapperDescriptorType,
    types.ClassMethodDescriptorType,
    types.MethodDescriptorType,
    type,
)


def _is_impure_collect_callable(obj: Any) -> bool:
    """Return True if `obj` is a nondeterministic, clock, entropy, or untracked-state callable.

    Uses C-level `type()` checks exclusively so lazy proxies (e.g. Django `LazySettings`)
    are never evaluated prematurely via `__class__` or `__getattr__`.
    """
    while type(obj) is functools.partial or (
        type(obj) is types.MethodWrapperType and getattr(obj, "__name__", None) == "__call__"
    ):
        obj = obj.func if type(obj) is functools.partial else obj.__self__
    obj_type = type(obj)
    if obj_type not in _INSPECTABLE_CALLABLE_TYPES and not issubclass(obj_type, type):
        return False
    mod = getattr(obj, "__module__", None)
    name = getattr(obj, "__name__", None)
    if mod in _IMPURE_WHOLE_MODS:
        return True
    if mod == "time" and name in _IMPURE_TIME_NAMES:
        return True
    self_obj = getattr(obj, "__self__", None)
    if self_obj is not None:
        self_type = type(self_obj)
        if issubclass(self_type, type):
            if name in _IMPURE_DT_NAMES and issubclass(self_obj, datetime.date):
                return True
            if name in ("cwd", "home") and issubclass(self_obj, Path):
                return True
        if issubclass(self_type, _random.Random) and name != "seed":
            return True
    if mod in ("random", "_random") and name not in ("seed", "Random"):
        return True
    if mod == "django.utils.timezone" and name in ("now", "localdate", "localtime"):
        return True
    if mod in ("os", "posix", "nt") and name in _IMPURE_OS_CALL_NAMES:
        return True
    if mod == "uuid" and name in ("uuid1", "uuid4"):
        return True
    if mod in ("socket", "_socket") and name in ("gethostname", "getfqdn"):
        return True
    if mod == "platform" and name in ("node", "uname"):
        return True
    if mod == "getpass" and name == "getuser":
        return True
    if mod == "locale" and name in ("getlocale", "getdefaultlocale", "getpreferredencoding"):
        return True
    if mod in ("importlib.util", "importlib.machinery", "pkgutil") and name in _IMPURE_PROBE_NAMES:
        return True
    if mod == "_pytest.outcomes" and name == "importorskip":
        return True
    return False


def _innermost_user_clock_caller(tracer: _WorkerTracer, start_depth: int = 2) -> str | None:
    """Return user or monitored third-party plugin caller for `time.*` calls."""
    try:
        frame: Any = sys._getframe(start_depth)
    except (ValueError, AttributeError):
        return None
    plugin_prefixes = tracer.third_party_plugin_collect_prefixes
    saw_non_plugin_site = False
    for _ in range(16):
        if frame is None:
            return None
        fname = frame.f_code.co_filename
        frame = frame.f_back
        if not fname:
            continue
        if fname.startswith("<frozen"):
            return None
        if fname.startswith("<"):
            if fname == "<string>" and not saw_non_plugin_site:
                return fname
            continue
        norm = os.path.abspath(fname)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM:
            continue
        if norm.startswith(_STDLIB_LOGGING_PREFIX):
            return None
        if norm.startswith(tracer.site_packages_prefixes):
            if _is_core_harness_site_path(norm, tracer.site_packages_prefixes):
                return None
            if plugin_prefixes and _matches_plugin_prefixes(norm, plugin_prefixes):
                return norm
            saw_non_plugin_site = True
            continue
        if norm.startswith(tracer.stdlib_prefixes):
            continue
        if saw_non_plugin_site:
            return None
        return norm
    return None


def _install_time_collect_proxy() -> None:
    """Wrap `time.*` clock APIs so even stdlib-indirect clock reads taint collection."""
    global _TIME_HOOK_INSTALLED
    if _TIME_HOOK_INSTALLED:
        return

    def _wrap_time_fn(orig_fn: Any) -> Any:
        @functools.wraps(orig_fn)
        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            tracer = _ACTIVE_TRACER
            if tracer is not None and tracer.active is None:
                col = (
                    tracer.file_collect_cap
                    if tracer.file_collect_cap is not None
                    else tracer.collect_cap
                )
                if col is not None:
                    if _innermost_user_clock_caller(tracer, start_depth=2) is not None:
                        _taint_collection(tracer, col, start_depth=2)
                    elif tracer.in_bootstrap:
                        tracer.bootstrap_site_other_taints.update(
                            _bootstrap_site_callers(tracer, start_depth=2)
                        )
            return orig_fn(*args, **kwargs)

        return _wrapped

    for attr in sorted(_IMPURE_TIME_NAMES):
        orig_fn = getattr(time, attr, None)
        if callable(orig_fn):
            setattr(time, attr, _wrap_time_fn(orig_fn))

    _TIME_HOOK_INSTALLED = True


def _install_environ_read_proxy() -> None:
    """Wrap `os._Environ` read/iteration/mutation hooks in place without replacing `os.environ`.

    Preserves `id(os.environ)`, `isinstance`, `monkeypatch.setenv`, and `mock.patch.dict`
    while transparently capturing `os.environ[k]`, `os.environ.get(k)`, `os.getenv(k)`,
    `k in os.environ`, `os.environb`, user iteration/len/repr, and post-bootstrap mutations.
    """
    global _ENVIRON_HOOK_INSTALLED, _ORIG_ENVIRON_GETITEM, _ORIG_ENVIRON_ITER
    if _ENVIRON_HOOK_INSTALLED:
        return
    environ_cls = type(os.environ)
    orig = environ_cls.__getitem__
    orig_iter = environ_cls.__iter__
    orig_len = environ_cls.__len__
    orig_repr = environ_cls.__repr__
    orig_setitem = environ_cls.__setitem__
    orig_delitem = environ_cls.__delitem__
    _ORIG_ENVIRON_GETITEM = orig
    _ORIG_ENVIRON_ITER = orig_iter
    environb_obj = getattr(os, "environb", None)

    def _traced_getitem(self: Any, key: Any) -> Any:
        tracer = _ACTIVE_TRACER
        if tracer is None or (self is not os.environ and self is not environb_obj):
            return orig(self, key)
        cap = tracer.active
        col = (
            (tracer.file_collect_cap if tracer.file_collect_cap is not None else tracer.collect_cap)
            if cap is None
            else None
        )
        if cap is None and col is None:
            return orig(self, key)

        if isinstance(key, str):
            norm_key: str | None = key.upper() if sys.platform == "win32" else key
        elif isinstance(key, bytes):
            decoded = key.decode("utf-8", errors="surrogateescape")
            norm_key = decoded.upper() if sys.platform == "win32" else decoded
        else:
            norm_key = None

        try:
            val = orig(self, key)
        except KeyError:
            if norm_key is not None and norm_key not in _IGNORED_TRACE_ENV_KEYS:
                if cap is not None:
                    cap.env_vars_read.setdefault(norm_key, None)
                elif col is not None:
                    _record_collection_env_var(
                        tracer, col, norm_key, observed_val=None, has_observed=True
                    )
            raise
        if norm_key is not None and norm_key not in _IGNORED_TRACE_ENV_KEYS:
            val_str = (
                val
                if isinstance(val, str)
                else val.decode("utf-8", errors="surrogateescape")
                if isinstance(val, bytes)
                else str(val)
            )
            if cap is not None:
                cap.env_vars_read[norm_key] = val_str
            elif col is not None:
                _record_collection_env_var(
                    tracer, col, norm_key, observed_val=val_str, has_observed=True
                )
        return val

    def _taint_if_user_collect(self: Any, require_post_bootstrap: bool = False) -> None:
        tracer = _ACTIVE_TRACER
        if (
            tracer is not None
            and tracer.active is None
            and (self is os.environ or self is environb_obj)
            and (not require_post_bootstrap or not tracer.in_bootstrap)
        ):
            col = (
                tracer.file_collect_cap
                if tracer.file_collect_cap is not None
                else tracer.collect_cap
            )
            if col is not None:
                if _innermost_user_caller(tracer, start_depth=3) is not None:
                    _taint_collection(tracer, col, start_depth=3)
                elif tracer.in_bootstrap and not require_post_bootstrap:
                    tracer.bootstrap_site_env_taints.update(
                        _bootstrap_site_callers(tracer, start_depth=3)
                    )

    def _traced_iter(self: Any) -> Any:
        _taint_if_user_collect(self)
        return orig_iter(self)

    def _traced_len(self: Any) -> int:
        _taint_if_user_collect(self)
        return orig_len(self)

    def _traced_repr(self: Any) -> str:
        _taint_if_user_collect(self)
        return orig_repr(self)

    def _traced_setitem(self: Any, key: Any, value: Any) -> Any:
        _taint_if_user_collect(self, require_post_bootstrap=True)
        return orig_setitem(self, key, value)

    def _traced_delitem(self: Any, key: Any) -> Any:
        _taint_if_user_collect(self, require_post_bootstrap=True)
        return orig_delitem(self, key)

    environ_cls.__getitem__ = _traced_getitem  # type: ignore[method-assign]
    environ_cls.__iter__ = _traced_iter  # type: ignore[method-assign]
    environ_cls.__len__ = _traced_len  # type: ignore[method-assign]
    environ_cls.__repr__ = _traced_repr  # type: ignore[method-assign]
    environ_cls.__setitem__ = _traced_setitem  # type: ignore[method-assign]
    environ_cls.__delitem__ = _traced_delitem  # type: ignore[method-assign]
    _ENVIRON_HOOK_INSTALLED = True


class _WorkerTracer:
    """PEP 669 + PEP 578 + collection/environ dynamic tracer for `pyrn_worker.py`."""

    def __init__(
        self,
        root: Path,
        granularity: str = "file",
        capture_symbols: bool = False,
        tainted_markers: frozenset[str] = _DEFAULT_TAINTED_MARKERS,
        tainted_fixtures: frozenset[str] = _DEFAULT_TAINTED_FIXTURES,
    ) -> None:
        self.root = root.resolve()
        root_s = str(self.root)
        if not root_s.endswith(os.sep):
            root_s = root_s + os.sep
        self.root_str = root_s
        self.root_lower = root_s.lower()
        self.stdlib_prefixes = _build_stdlib_and_site_prefixes(self.root_str, self.root_lower)
        self.site_packages_prefixes = _build_site_packages_prefixes(self.root_str, self.root_lower)
        self.pythonpath_prefixes = _build_pythonpath_prefixes(self.root)
        self.third_party_plugin_env_prefixes: tuple[str, ...] = ()
        self.third_party_plugin_collect_prefixes: tuple[str, ...] = ()
        self.third_party_plugin_boot_strict_prefixes: tuple[str, ...] = ()
        self.bootstrap_site_env_reads: list[tuple[str, str]] = []
        self.bootstrap_site_env_taints: set[str] = set()
        self.bootstrap_site_other_taints: set[str] = set()
        self.dynamic_plugin_registered: bool = False
        self.granularity = granularity
        self.capture_symbols = capture_symbols
        self.tainted_markers = tainted_markers
        self.tainted_fixtures = tainted_fixtures
        self.active: _ActiveTestCapture | None = None
        self.collect_cap: _CollectCapture | None = None
        self.file_collect_cap: _CollectCapture | None = None
        self.in_bootstrap: bool = False
        self.post_bootstrap_env: dict[str, str] | None = None
        self.module_collect_deps: dict[str, _CollectCapture] = {}
        self.last_file_path: str | None = None
        self.file_py_accum: set[str] = set()
        self.file_sym_accum: set[str] = set()
        self.tool_id: int | None = None
        self.backend = "none"
        self._filename_cache: dict[str, str | None] = {}
        self._user_code_cache: dict[str, bool] = {}
        self._collect_call_codes: set[Any] = set()
        self._restart_needed: bool = False
        self._profile_active: bool = False
        self._prev_profile: Any = None
        self._installed = False

    def _rel_cached(self, filename: str) -> str | None:
        cached = self._filename_cache.get(filename, False)
        if cached is not False:
            return cached  # type: ignore[return-value]
        rel = _normalize_repo_rel(filename, self.root_str, self.root_lower)
        self._filename_cache[filename] = rel
        return rel

    def register_plugins_from_pluginmanager(
        self, pm: Any, bootstrap_cap: _CollectCapture
    ) -> None:
        """Discover installed non-core third-party pytest plugins and flush bootstrap records."""
        env_prefixes: set[str] = set()
        collect_prefixes: set[str] = set()
        boot_strict_prefixes: set[str] = set()
        for plugin in pm.get_plugins():
            mod_file: Any = None
            if _is_module_object(plugin):
                p_dict = object.__getattribute__(plugin, "__dict__")
                mod_file = p_dict.get("__file__") if isinstance(p_dict, dict) else None
            else:
                mod = sys.modules.get(type(plugin).__module__)
                if _is_module_object(mod):
                    m_dict = object.__getattribute__(mod, "__dict__")
                    mod_file = m_dict.get("__file__") if isinstance(m_dict, dict) else None
            if not isinstance(mod_file, str) or not mod_file:
                continue
            abs_p = os.path.abspath(mod_file)
            norm = abs_p.lower() if sys.platform == "win32" else abs_p
            info = _site_package_top_name_and_prefix(norm, self.site_packages_prefixes)
            if info is None:
                continue
            pkg_name, scope_prefix = info
            if pkg_name in _CORE_HARNESS_SITE_PKGS:
                continue
            env_prefixes.add(scope_prefix)
            collect_prefixes.add(scope_prefix)
            if pkg_name != "pytest_django":
                boot_strict_prefixes.add(scope_prefix)

        self.third_party_plugin_env_prefixes = tuple(sorted(env_prefixes))
        self.third_party_plugin_collect_prefixes = tuple(sorted(collect_prefixes))
        self.third_party_plugin_boot_strict_prefixes = tuple(sorted(boot_strict_prefixes))
        self._user_code_cache.clear()

        if self.third_party_plugin_env_prefixes:
            for caller_norm, env_key in self.bootstrap_site_env_reads:
                if _matches_plugin_prefixes(caller_norm, self.third_party_plugin_env_prefixes):
                    bootstrap_cap.env_vars_read.add(env_key)
            for caller_norm in self.bootstrap_site_env_taints:
                if _matches_plugin_prefixes(caller_norm, self.third_party_plugin_env_prefixes):
                    bootstrap_cap.tainted = True
        if self.third_party_plugin_boot_strict_prefixes:
            for caller_norm in self.bootstrap_site_other_taints:
                if _matches_plugin_prefixes(
                    caller_norm, self.third_party_plugin_boot_strict_prefixes
                ):
                    bootstrap_cap.tainted = True
        self.bootstrap_site_env_reads.clear()
        self.bootstrap_site_env_taints.clear()
        self.bootstrap_site_other_taints.clear()

    def _is_user_code_file(self, filename: str) -> bool:
        cached = self._user_code_cache.get(filename)
        if cached is not None:
            return cached
        if not filename:
            self._user_code_cache[filename] = False
            return False
        if filename.startswith("<"):
            res = filename == "<string>"
            self._user_code_cache[filename] = res
            return res
        norm = os.path.abspath(filename)
        if sys.platform == "win32":
            norm = norm.lower()
        if norm == _WORKER_FILE_NORM:
            res = False
        elif not norm.startswith(self.stdlib_prefixes):
            res = True
        elif self.third_party_plugin_collect_prefixes and _matches_plugin_prefixes(
            norm, self.third_party_plugin_collect_prefixes
        ):
            res = True
        else:
            res = False
        self._user_code_cache[filename] = res
        return res

    def snapshot_post_bootstrap_env(self) -> None:
        """Capture effective post-bootstrap env values without triggering read hooks."""
        snap: dict[str, str] = {}
        orig_iter = _ORIG_ENVIRON_ITER or type(os.environ).__iter__
        orig_get = _ORIG_ENVIRON_GETITEM or type(os.environ).__getitem__
        for k in orig_iter(os.environ):
            norm_k = k.upper() if sys.platform == "win32" else k
            if norm_k in _IGNORED_TRACE_ENV_KEYS:
                continue
            with contextlib.suppress(KeyError):
                snap[norm_k] = orig_get(os.environ, k)
        self.post_bootstrap_env = snap

    def _ensure_monitoring(self) -> None:
        if self.tool_id is not None or not hasattr(sys, "monitoring"):
            return
        mon = sys.monitoring
        for candidate in (mon.OPTIMIZER_ID, 4, 3, 2):
            try:
                mon.use_tool_id(candidate, "pyrn-worker-tia")
                self.tool_id = candidate
                break
            except ValueError:
                continue
        if self.tool_id is not None:
            self.backend = f"sys.monitoring.PY_START+DISABLE({self.granularity})+audit+environ"
            mon.register_callback(self.tool_id, mon.events.PY_START, self._on_py_start)
            mon.register_callback(self.tool_id, mon.events.CALL, self._on_collect_call)
            mon.set_events(self.tool_id, mon.events.PY_START)

    def _clear_collect_call_monitoring(self) -> None:
        if self._collect_call_codes and self.tool_id is not None and hasattr(sys, "monitoring"):
            mon = sys.monitoring
            for code in self._collect_call_codes:
                with contextlib.suppress(Exception):
                    mon.set_local_events(self.tool_id, code, 0)
            self._collect_call_codes.clear()
        if self._profile_active:
            sys.setprofile(self._prev_profile)
            self._prev_profile = None
            self._profile_active = False

    def _on_collect_call(
        self, code: Any, instruction_offset: int, callable_obj: Any, arg0: Any
    ) -> None:
        del instruction_offset, arg0
        if self.active is not None:
            return
        col = self.file_collect_cap if self.file_collect_cap is not None else self.collect_cap
        if col is None:
            return
        if _is_impure_collect_callable(callable_obj):
            fname = code.co_filename
            extra: str | None = None
            if fname and not fname.startswith("<"):
                abs_p = os.path.abspath(fname)
                extra = abs_p.lower() if sys.platform == "win32" else abs_p
            _taint_collection(self, col, start_depth=1, extra_module=extra)

    def _on_profile_collect(self, frame: Any, event: str, arg: Any) -> None:
        if self.active is not None:
            return
        col = self.file_collect_cap if self.file_collect_cap is not None else self.collect_cap
        if col is None:
            return
        if event == "c_call":
            if self._is_user_code_file(frame.f_code.co_filename) and _is_impure_collect_callable(
                arg
            ):
                fname = frame.f_code.co_filename
                extra: str | None = None
                if fname and not fname.startswith("<"):
                    abs_p = os.path.abspath(fname)
                    extra = abs_p.lower() if sys.platform == "win32" else abs_p
                _taint_collection(self, col, start_depth=1, extra_module=extra)
        elif event == "call":
            caller = frame.f_back
            if caller is None or not self._is_user_code_file(caller.f_code.co_filename):
                return
            callee_mod = frame.f_globals.get("__name__")
            callee_name = frame.f_code.co_name
            if (
                callee_mod in _IMPURE_WHOLE_MODS
                or (callee_mod in ("random", "_random") and callee_name not in ("seed", "Random"))
                or (callee_mod == "uuid" and callee_name in ("uuid1", "uuid4"))
                or (callee_mod == "getpass" and callee_name == "getuser")
                or (callee_mod == "platform" and callee_name in ("node", "uname"))
                or (
                    callee_mod == "locale"
                    and callee_name in ("getlocale", "getdefaultlocale", "getpreferredencoding")
                )
                or (
                    callee_mod == "django.utils.timezone"
                    and callee_name in ("now", "localdate", "localtime")
                )
                or (
                    callee_mod in ("importlib.util", "importlib.machinery", "pkgutil")
                    and callee_name in _IMPURE_PROBE_NAMES
                )
                or (callee_mod == "_pytest.outcomes" and callee_name == "importorskip")
            ):
                fname = caller.f_code.co_filename
                extra_py: str | None = None
                if fname and not fname.startswith("<"):
                    abs_p = os.path.abspath(fname)
                    extra_py = abs_p.lower() if sys.platform == "win32" else abs_p
                _taint_collection(self, col, start_depth=1, extra_module=extra_py)

    def install_collect_hooks(self) -> None:
        """Install lightweight audit, environ, import, FS, time, and call hooks for collection tracing."""
        global _ACTIVE_TRACER, _AUDIT_HOOK_INSTALLED
        _ACTIVE_TRACER = self
        self._ensure_monitoring()
        if not _AUDIT_HOOK_INSTALLED:
            sys.addaudithook(_audit_hook)
            _AUDIT_HOOK_INSTALLED = True
        _install_environ_read_proxy()
        _install_import_collect_proxy()
        _install_fs_stat_collect_proxy()
        _install_time_collect_proxy()

    def install(self) -> None:
        global _ACTIVE_TRACER, _AUDIT_HOOK_INSTALLED
        if self._installed:
            _ACTIVE_TRACER = self
            return
        self._installed = True
        _ACTIVE_TRACER = self
        self._ensure_monitoring()

        if not _AUDIT_HOOK_INSTALLED:
            sys.addaudithook(_audit_hook)
            _AUDIT_HOOK_INSTALLED = True

        _install_environ_read_proxy()
        _install_import_collect_proxy()
        _install_fs_stat_collect_proxy()
        _install_time_collect_proxy()

    def pause(self) -> None:
        global _ACTIVE_TRACER
        self._clear_collect_call_monitoring()
        self.active = None
        self.collect_cap = None
        self.file_collect_cap = None
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None

    def begin_collect(self) -> None:
        global _ACTIVE_TRACER
        _ACTIVE_TRACER = self
        self.active = None
        self.file_collect_cap = None
        self.collect_cap = _CollectCapture()
        self._ensure_monitoring()
        if self.tool_id is not None and hasattr(sys, "monitoring"):
            mon = sys.monitoring
            mon.set_events(self.tool_id, mon.events.PY_START)
            mon.restart_events()
        else:
            self._prev_profile = sys.getprofile()
            sys.setprofile(self._on_profile_collect)
            self._profile_active = True

    def end_collect(self) -> _CollectCapture | None:
        self._clear_collect_call_monitoring()
        self._restart_needed = True
        cap = self.collect_cap
        self.collect_cap = None
        self.file_collect_cap = None
        return cap

    def resume(self, granularity: str, capture_symbols: bool) -> None:
        global _ACTIVE_TRACER
        self.granularity = granularity
        self.capture_symbols = capture_symbols
        if not self._installed:
            self.install()
        else:
            _ACTIVE_TRACER = self

    def uninstall(self) -> None:
        global _ACTIVE_TRACER
        self._clear_collect_call_monitoring()
        self._installed = False
        self.active = None
        self.collect_cap = None
        self.file_collect_cap = None
        if _ACTIVE_TRACER is self:
            _ACTIVE_TRACER = None
        if self.tool_id is not None and hasattr(sys, "monitoring"):
            mon = sys.monitoring
            with contextlib.suppress(Exception):
                mon.set_events(self.tool_id, 0)
                mon.register_callback(self.tool_id, mon.events.PY_START, None)
                mon.register_callback(self.tool_id, mon.events.CALL, None)
                mon.free_tool_id(self.tool_id)
            self.tool_id = None

    def _on_py_start(self, code: Any, instruction_offset: int) -> Any:
        del instruction_offset
        cap = self.active
        if cap is None:
            if (
                (self.file_collect_cap is not None or self.collect_cap is not None)
                and self.tool_id is not None
                and self._is_user_code_file(code.co_filename)
            ):
                self._collect_call_codes.add(code)
                sys.monitoring.set_local_events(self.tool_id, code, sys.monitoring.events.CALL)
            return sys.monitoring.DISABLE
        rel = self._rel_cached(code.co_filename)
        if rel is not None:
            cap.executed_py_files.add(rel)
            if self.granularity == "file":
                self.file_py_accum.add(rel)
            if self.capture_symbols:
                sym = f"{rel}::{code.co_qualname}"
                cap.executed_symbols.add(sym)
                if self.granularity == "file":
                    self.file_sym_accum.add(sym)
        return sys.monitoring.DISABLE

    def begin_test(self, item: Any) -> None:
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
        if self.dynamic_plugin_registered:
            taints.add("dynamic:plugin_registered")

        should_restart = (
            self._restart_needed or self.granularity == "test" or rel_file != self.last_file_path
        )
        self._restart_needed = False
        if rel_file != self.last_file_path:
            self.last_file_path = rel_file
            self.file_py_accum.clear()
            self.file_sym_accum.clear()

        self.active = _ActiveTestCapture(
            nodeid=item.nodeid,
            file_path=rel_file,
            fixtures=fixtures,
            markers=markers,
            taint_reasons=taints,
            start_ns=_ORIG_PERF_COUNTER_NS(),
        )

        if should_restart and self.tool_id is not None and hasattr(sys, "monitoring"):
            sys.monitoring.restart_events()

    def end_test(self, outcome: str) -> dict[str, Any] | None:
        cap = self.active
        self.active = None
        if cap is None:
            return None
        duration_ms = (_ORIG_PERF_COUNTER_NS() - cap.start_ns) / 1_000_000.0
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
        return {
            "nodeid": cap.nodeid,
            "file_path": cap.file_path,
            "outcome": outcome,
            "duration_ms": round(duration_ms, 3),
            "executed_py_files": exec_py,
            "executed_symbols": exec_sym,
            "read_assets": sorted(cap.read_assets),
            "listed_dirs": sorted(cap.listed_dirs),
            "env_vars_read": cap.env_vars_read,
            "fixtures": cap.fixtures,
            "markers": cap.markers,
            "taint_reasons": sorted(cap.taint_reasons),
        }


# ---------------------------------------------------------------------------
# SQLite template cloning (both `:memory:` AND file-backed fresh SQLite DBs)
# ---------------------------------------------------------------------------

def _snapshot_sqlite_connection(src_conn: sqlite3.Connection, tpl_path: Path) -> None:
    """Atomically snapshot an open SQLite connection into `tpl_path`."""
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


def _install_sqlite_template_hook(template_path: str, stats: dict[str, Any]) -> None:
    """Patch Django's SQLite creation & full-migrate paths for BLAKE3-keyed template cloning.

    Supports:
    1. `:memory:` SQLite via `BaseDatabaseCreation.create_test_db` (`sqlite3.backup()`).
    2. File-backed SQLite test DBs via `BaseDatabaseCreation.create_test_db` (`shutil.copyfile`).
    3. Repeated fresh file-backed `call_command("migrate", database=..., verbosity=0)` calls
       (e.g. per-test owned SQLite fixtures like `test_doctor.py`'s `owned_database`), strictly
       gated to full, non-partial, non-fake, verbosity=0 migrations on empty file-backed DBs
       and keyed by both Rust's BLAKE3 `migrations_hash` AND runtime `(INSTALLED_APPS,
       MIGRATION_MODULES, run_syncdb)` fingerprint.
    """
    if not template_path:
        return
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

    def _patched_create_test_db(
        self: Any,
        verbosity: int = 1,
        autoclobber: bool = False,
        serialize: Any = None,
        keepdb: bool = False,
    ) -> str:
        t0 = time.perf_counter()
        if self.connection.vendor != "sqlite":
            return original_create_test_db(
                self,
                verbosity=verbosity,
                autoclobber=autoclobber,
                serialize=serialize,
                keepdb=keepdb,
            )

        test_database_name = self._get_test_db_name()
        is_mem = self.is_in_memory_db(test_database_name)
        is_plain_file = (
            not is_mem
            and bool(test_database_name)
            and not str(test_database_name).startswith("file:")
        )
        if not is_mem and not is_plain_file:
            return original_create_test_db(
                self,
                verbosity=verbosity,
                autoclobber=autoclobber,
                serialize=serialize,
                keepdb=keepdb,
            )

        tpl = Path(template_path)
        if tpl.is_file() and tpl.stat().st_size > 0 and not keepdb:
            try:
                if is_mem:
                    self._create_test_db(verbosity, autoclobber, keepdb)
                    self.connection.close()
                    dj_settings.DATABASES[self.connection.alias]["NAME"] = test_database_name
                    self.connection.settings_dict["NAME"] = test_database_name
                    self.connection.ensure_connection()

                    src_conn = sqlite3.connect(f"file:{tpl.as_posix()}?mode=ro", uri=True)
                    try:
                        src_conn.backup(self.connection.connection)
                    finally:
                        src_conn.close()
                else:
                    target_path = Path(str(test_database_name))
                    self.connection.close()
                    target_path.parent.mkdir(parents=True, exist_ok=True)
                    _remove_sqlite_sidecars(target_path)
                    shutil.copyfile(tpl, target_path)
                    dj_settings.DATABASES[self.connection.alias]["NAME"] = test_database_name
                    self.connection.settings_dict["NAME"] = test_database_name
                    self.connection.ensure_connection()

                _clear_contenttype_cache()
                if serialize:
                    self.connection._test_serialized_contents = self.serialize_db_to_string()

                stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
                stats["db_template_hit"] = True
                stats["db_template_hits"] += 1
                return test_database_name
            except Exception:
                # Fail safe: fall back to full original migration creation.
                pass

        in_template_build[0] = True
        try:
            result = original_create_test_db(
                self,
                verbosity=verbosity,
                autoclobber=autoclobber,
                serialize=serialize,
                keepdb=keepdb,
            )
        finally:
            in_template_build[0] = False

        stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
        stats["db_template_hit"] = False

        # Save snapshot atomically for subsequent workers and future runs.
        try:
            self.connection.ensure_connection()
            _snapshot_sqlite_connection(self.connection.connection, tpl)
        except Exception:
            pass

        return result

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
    base_tpl = Path(template_path)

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
        if not _is_empty_sqlite_file(db_path, conn):
            return original_migrate_handle(self, *args, **options)

        # Key strictly by Rust's migrations_hash (in base_tpl.stem) + runtime Django settings.
        try:
            installed = tuple(str(a) for a in getattr(dj_settings, "INSTALLED_APPS", ()))
            mig_mods = getattr(dj_settings, "MIGRATION_MODULES", None) or {}
            mig_mods_sig = tuple(sorted((str(k), str(v)) for k, v in mig_mods.items()))
            run_syncdb = bool(options.get("run_syncdb", False))
            sig_bytes = repr((installed, mig_mods_sig, run_syncdb)).encode("utf-8")
            settings_sig = hashlib.blake2b(sig_bytes, digest_size=8).hexdigest()
        except Exception:
            return original_migrate_handle(self, *args, **options)

        tpl_migrate = base_tpl.with_name(f"{base_tpl.stem}_file_{settings_sig}.sqlite3")

        t0 = time.perf_counter()
        if tpl_migrate.is_file() and tpl_migrate.stat().st_size > 0:
            try:
                conn.close()
                db_path.parent.mkdir(parents=True, exist_ok=True)
                _remove_sqlite_sidecars(db_path)
                shutil.copyfile(tpl_migrate, db_path)
                _clear_contenttype_cache()
                stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
                stats["db_template_hit"] = True
                stats["db_template_hits"] += 1
                return None
            except Exception:
                # Fail safe: run original migration cleanly.
                pass

        in_template_build[0] = True
        try:
            res = original_migrate_handle(self, *args, **options)
        finally:
            in_template_build[0] = False

        stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0

        # Atomically snapshot the freshly migrated file-backed SQLite DB.
        try:
            if getattr(conn, "connection", None) is not None:
                _snapshot_sqlite_connection(conn.connection, tpl_migrate)
            elif db_path.is_file():
                src_conn = sqlite3.connect(str(db_path))
                try:
                    _snapshot_sqlite_connection(src_conn, tpl_migrate)
                finally:
                    src_conn.close()
        except Exception:
            pass

        return res

    MigrateCommand.handle = _patched_migrate_handle  # type: ignore[method-assign]
    MigrateCommand._pyrn_patched = True  # type: ignore[attr-defined]


def _reset_sqlite_from_template_if_active(template_path: str) -> None:
    """Restore an already-open Django :memory: SQLite test DB from the pristine template (~2-3ms)."""
    tpl = Path(template_path)
    if not tpl.is_file() or tpl.stat().st_size == 0:
        return
    try:
        from django.db import connections

        conn = connections["default"]
        if conn.vendor != "sqlite":
            return
        db_name = conn.settings_dict.get("NAME", "")
        if not conn.creation.is_in_memory_db(db_name):
            return
        if conn.connection is None:
            return
        with contextlib.suppress(Exception):
            conn.connection.rollback()
        src_conn = sqlite3.connect(f"file:{tpl.as_posix()}?mode=ro", uri=True)
        try:
            src_conn.backup(conn.connection)
        finally:
            src_conn.close()
        _clear_contenttype_cache()
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Pytest session helpers, Hybrid Direct Fast-Path, and Sharding
# ---------------------------------------------------------------------------

class _WorkerPlugin:
    """Lightweight pytest plugin to track deselected items, skips, and per-file collection caps."""

    def __init__(self, tracer: _WorkerTracer) -> None:
        self._tracer = tracer
        self.pluginmanager: Any = None
        self.deselected_count: int = 0
        self.deselected_by_file: dict[str, int] = {}
        self.collection_errors: list[str] = []
        self.skipped_files: set[str] = set()
        self.file_collect_caps: dict[str, _CollectCapture] = {}
        self._active_file_stack: list[tuple[str, _CollectCapture, Any]] = []
        self._known_plugin_ids: set[int] = set()
        self.dynamic_plugin_registered: bool = False

    def bind_pluginmanager(self, pm: Any) -> None:
        self.pluginmanager = pm
        self._known_plugin_ids = {id(p) for p in pm.get_plugins()}

    def reset_unit(self) -> None:
        self.deselected_count = 0
        self.deselected_by_file = {}
        self.collection_errors = []
        self.skipped_files = set()
        self.file_collect_caps = {}
        self._active_file_stack = []

    def check_dynamic_plugins(self) -> bool:
        """Detect any non-conftest plugin registered after worker bootstrap."""
        if self.pluginmanager is None:
            return self.dynamic_plugin_registered
        conftest_plugins = getattr(self.pluginmanager, "_conftest_plugins", ()) or ()
        conftest_ids = {id(c) for c in conftest_plugins}
        for p in self.pluginmanager.get_plugins():
            pid = id(p)
            if pid in self._known_plugin_ids:
                continue
            self._known_plugin_ids.add(pid)
            if pid in conftest_ids:
                continue
            self.dynamic_plugin_registered = True
            self._tracer.dynamic_plugin_registered = True
        return self.dynamic_plugin_registered

    def pytest_deselected(self, items: list[Any]) -> None:
        self.deselected_count += len(items)
        for it in items:
            rel = _normalize_repo_rel(
                getattr(it, "path", None),
                self._tracer.root_str,
                self._tracer.root_lower,
            )
            if rel is None:
                nid = getattr(it, "nodeid", "")
                if nid:
                    rel = nid.split("::", 1)[0].replace("\\", "/")
            if rel:
                self.deselected_by_file[rel] = self.deselected_by_file.get(rel, 0) + 1

    def pytest_collectstart(self, collector: Any) -> None:
        cpath = getattr(collector, "path", None)
        if cpath is not None and type(collector).__name__ == "Module":
            rel = _normalize_repo_rel(cpath, self._tracer.root_str, self._tracer.root_lower)
            if rel:
                cap = self.file_collect_caps.setdefault(rel, _CollectCapture())
                self._active_file_stack.append((rel, cap, collector))
                if self._tracer.collect_cap is not None:
                    self._tracer.file_collect_cap = cap

    def pytest_collectreport(self, report: Any) -> None:
        if report.failed:
            self.collection_errors.append(str(report.longrepr))
        elif getattr(report, "skipped", False):
            nid = getattr(report, "nodeid", "")
            if nid:
                self.skipped_files.add(nid.split("::", 1)[0].replace("\\", "/"))
            if self._active_file_stack:
                self.skipped_files.add(self._active_file_stack[-1][0])
        if self._active_file_stack:
            nid = getattr(report, "nodeid", "").replace("\\", "/")
            top_rel, top_cap, top_collector = self._active_file_stack[-1]
            if nid == top_rel:
                mod_obj = getattr(top_collector, "_obj", None)
                has_mod_hook = False
                if _is_module_object(mod_obj):
                    m_dict = object.__getattribute__(mod_obj, "__dict__")
                    if isinstance(m_dict, dict):
                        has_mod_hook = any(h in m_dict for h in _PYTEST_COLLECTION_HOOK_NAMES)
                if self.check_dynamic_plugins() or has_mod_hook:
                    top_cap.tainted = True
                    if self._tracer.collect_cap is not None:
                        self._tracer.collect_cap.tainted = True
                    abs_p = os.path.abspath(str(self._tracer.root / top_rel))
                    mod_key = abs_p.lower() if sys.platform == "win32" else abs_p
                    self._tracer.module_collect_deps.setdefault(
                        mod_key, _CollectCapture()
                    ).tainted = True
                self._active_file_stack.pop()
                self._tracer.file_collect_cap = (
                    self._active_file_stack[-1][1] if self._active_file_stack else None
                )


_SESSION_BOOKKEEPING_KEYS = frozenset(
    {
        "items",
        "testscollected",
        "testsfailed",
        "shouldstop",
        "shouldfail",
        "exitstatus",
        "_collection_cache",
        "_bestrelpathcache",
        "_initialpaths",
        "_initialpaths_with_parents",
        "_initial_parts",
        "_notfound",
        "_fixturemanager",
        "_setupstate",
        "_norecursepatterns",
        "_shouldstop",
        "_shouldfail",
        "config",
        "parent",
        "session",
        "own_markers",
        "stash",
        "name",
        "path",
        "_nodeid",
        "_store",
        "ihook",
        "keywords",
        "trace",
        "startpath",
    }
)


_PYTEST_COLLECTION_HOOK_NAMES = (
    "pytest_collection",
    "pytest_collection_modifyitems",
    "pytest_collection_finish",
    "pytest_generate_tests",
    "pytest_collect_directory",
    "pytest_collect_file",
    "pytest_pycollect_makemodule",
    "pytest_pycollect_makeitem",
    "pytest_itemcollected",
    "pytest_make_collect_report",
    "pytest_ignore_collect",
    "pytest_collectstart",
    "pytest_collectreport",
    "pytest_deselected",
)
_TRUSTED_CORE_COLLECTION_PKGS = frozenset({"_pytest", "pytest", "pluggy", "pytest_django"})


def _resolve_hookimpl_module_and_file(impl: Any) -> tuple[str, str | None]:
    """Return `(module_name, module_file)` for a pluggy HookImpl."""
    fn = getattr(impl, "function", None)
    fn_mod_name = getattr(fn, "__module__", "") or ""
    mod = sys.modules.get(fn_mod_name) if fn_mod_name else None
    if not _is_module_object(mod):
        plugin = getattr(impl, "plugin", None)
        if _is_module_object(plugin):
            mod = plugin
        elif plugin is not None:
            mod = sys.modules.get(type(plugin).__module__)
    if _is_module_object(mod):
        m_dict = object.__getattribute__(mod, "__dict__")
        if isinstance(m_dict, dict):
            m_name = m_dict.get("__name__", fn_mod_name)
            m_file = m_dict.get("__file__")
            return (
                str(m_name) if m_name else fn_mod_name,
                m_file if isinstance(m_file, str) and m_file else None,
            )
    return fn_mod_name, None


def _is_trusted_core_collection_impl(impl: Any, tracer: _WorkerTracer, worker_plugin: Any) -> bool:
    """Return True iff `impl` belongs to `_WorkerPlugin` or verified core pytest/pytest-django."""
    if getattr(impl, "plugin", None) is worker_plugin:
        return True
    _, mod_file = _resolve_hookimpl_module_and_file(impl)
    if not mod_file:
        return False
    abs_p = os.path.abspath(mod_file)
    norm = abs_p.lower() if sys.platform == "win32" else abs_p
    info = _site_package_top_name_and_prefix(norm, tracer.site_packages_prefixes)
    return info is not None and info[0] in _TRUSTED_CORE_COLLECTION_PKGS


def _has_unverified_collection_hooks(
    py_config: Any,
    tracer: _WorkerTracer,
    worker_plugin: Any,
    pure_collection_hooks: frozenset[str],
) -> bool:
    """Return True iff any non-core collection/item-generation hook is not explicitly allowlisted."""
    pm = py_config.pluginmanager
    for hook_name in _PYTEST_COLLECTION_HOOK_NAMES:
        hook = getattr(pm.hook, hook_name, None)
        if hook is None:
            continue
        for impl in hook.get_hookimpls():
            if _is_trusted_core_collection_impl(impl, tracer, worker_plugin):
                continue
            mod_name, mod_file = _resolve_hookimpl_module_and_file(impl)
            mod_rel = (
                _normalize_repo_rel(mod_file, tracer.root_str, tracer.root_lower)
                if mod_file
                else None
            )
            if mod_name in pure_collection_hooks or (
                mod_rel is not None and mod_rel in pure_collection_hooks
            ):
                continue
            return True
    return False


def _discover_collection_hook_targets(
    py_config: Any, tracer: _WorkerTracer, worker_plugin: Any
) -> tuple[list[Any], list[Any]]:
    """Return `(targets, hook_fns)` for non-core plugins implementing collection hooks."""
    targets: list[Any] = []
    hook_fns: list[Any] = []
    seen_ids: set[int] = set()
    seen_fn_ids: set[int] = set()
    pm = py_config.pluginmanager
    for hook_name in _PYTEST_COLLECTION_HOOK_NAMES:
        hook = getattr(pm.hook, hook_name, None)
        if hook is None:
            continue
        for impl in hook.get_hookimpls():
            plugin = getattr(impl, "plugin", None)
            if plugin is None or _is_trusted_core_collection_impl(impl, tracer, worker_plugin):
                continue
            fn = getattr(impl, "function", None)
            if fn is not None and id(fn) not in seen_fn_ids:
                seen_fn_ids.add(id(fn))
                hook_fns.append(fn)
            if id(plugin) not in seen_ids:
                seen_ids.add(id(plugin))
                targets.append(plugin)
            if not _is_module_object(plugin):
                def_mod = sys.modules.get(type(plugin).__module__)
                if _is_module_object(def_mod) and id(def_mod) not in seen_ids:
                    seen_ids.add(id(def_mod))
                    targets.append(def_mod)
    frontier = [t for t in targets if _is_module_object(t)]
    for _ in range(2):
        next_frontier: list[Any] = []
        for mod in frontier:
            mod_dict = object.__getattribute__(mod, "__dict__")
            if not isinstance(mod_dict, dict):
                continue
            for val in list(mod_dict.values()):
                if not _is_module_object(val) or id(val) in seen_ids:
                    continue
                v_dict = object.__getattribute__(val, "__dict__")
                vf = v_dict.get("__file__") if isinstance(v_dict, dict) else None
                if isinstance(vf, str) and vf and tracer._is_user_code_file(vf):
                    seen_ids.add(id(val))
                    targets.append(val)
                    next_frontier.append(val)
        frontier = next_frontier
    return targets, hook_fns


_NON_USER_STATE_MOD_PREFIXES = (
    "builtins",
    "django.",
    "_pytest.",
    "pluggy.",
    "pytest_django.",
    "importlib",
    "typing",
    "abc",
    "collections",
    "functools",
    "itertools",
    "pathlib",
    "re",
    "os",
    "sys",
    "logging",
    "warnings",
    "inspect",
    "dataclasses",
    "enum",
    "types",
    "datetime",
    "json",
    "pytest",
)
_INITIAL_BUILTINS_KEYS = frozenset(builtins.__dict__.keys())
_INITIAL_SYS_KEYS = frozenset(sys.__dict__.keys())


def _is_user_state_module(mod_name: str) -> bool:
    if not mod_name or mod_name.startswith("_"):
        return False
    return not mod_name.startswith(_NON_USER_STATE_MOD_PREFIXES)


def _digest_state_value(val: Any, depth: int, budget: list[int], seen: set[int]) -> bytes:
    """Compute a safe, proxy-proof structural digest using C-level `type()` checks only."""
    if budget[0] <= 0:
        return b"B"
    budget[0] -= 1
    vt = type(val)
    if val is None:
        return b"N"
    if vt is bool:
        return b"T" if val else b"F"
    if vt is int:
        return f"I:{val}".encode("ascii")
    if vt is float:
        return f"D:{val!r}".encode("ascii")
    if vt is str:
        return hashlib.blake2b(b"S:" + val.encode("utf-8", errors="surrogatepass"), digest_size=12).digest()
    if vt is bytes:
        return hashlib.blake2b(b"Y:" + val, digest_size=12).digest()
    if vt is bytearray:
        return hashlib.blake2b(b"BA:" + bytes(val), digest_size=12).digest()
    if depth <= 0:
        return f"L:{vt.__qualname__}:{id(val)}".encode("utf-8", errors="ignore")

    vid = id(val)
    if vid in seen:
        return b"C"

    if vt is list or vt is tuple or vt is collections.deque or (issubclass(vt, list) and _is_user_state_module(getattr(vt, "__module__", "") or "")):
        seen.add(vid)
        h = hashlib.blake2b(digest_size=12)
        h.update(f"SEQ:{vt.__name__}:{len(val)}".encode("ascii", errors="ignore"))
        seq_items = list.__iter__(val) if issubclass(vt, list) else iter(val)
        for idx, elem in enumerate(seq_items):
            if idx >= 128:
                break
            h.update(b",")
            h.update(_digest_state_value(elem, depth - 1, budget, seen))
        seen.discard(vid)
        return h.digest()
    if vt is set or vt is frozenset or (issubclass(vt, (set, frozenset)) and _is_user_state_module(getattr(vt, "__module__", "") or "")):
        seen.add(vid)
        h = hashlib.blake2b(digest_size=12)
        h.update(f"SET:{vt.__name__}:{len(val)}".encode("ascii", errors="ignore"))
        it = set.__iter__(val) if issubclass(vt, set) else frozenset.__iter__(val)
        sample = []
        for idx, elem in enumerate(it):
            if idx >= 128:
                break
            sample.append(_digest_state_value(elem, depth - 1, budget, seen))
        for part in sorted(sample):
            h.update(b",")
            h.update(part)
        seen.discard(vid)
        return h.digest()
    if vt is dict or issubclass(vt, dict):
        seen.add(vid)
        h = hashlib.blake2b(digest_size=12)
        h.update(f"DICT:{vt.__name__}:{dict.__len__(val)}".encode("ascii", errors="ignore"))
        pairs = []
        for idx, (k, v) in enumerate(dict.items(val)):
            if idx >= 128:
                break
            pairs.append(
                (
                    _digest_state_value(k, depth - 1, budget, seen),
                    _digest_state_value(v, depth - 1, budget, seen),
                )
            )
        for kd, vd in sorted(pairs):
            h.update(b";")
            h.update(kd)
            h.update(b"=")
            h.update(vd)
        seen.discard(vid)
        return h.digest()

    if vt is types.FunctionType:
        fmod = getattr(val, "__module__", "") or ""
        if _is_user_state_module(fmod):
            seen.add(vid)
            h = hashlib.blake2b(digest_size=12)
            h.update(f"FN:{vid}:".encode("ascii"))
            if val.__defaults__ is not None:
                h.update(b"DEF=")
                h.update(_digest_state_value(val.__defaults__, depth - 1, budget, seen))
            if val.__kwdefaults__ is not None:
                h.update(b"KWDEF=")
                h.update(_digest_state_value(val.__kwdefaults__, depth - 1, budget, seen))
            if val.__closure__:
                h.update(b"CL=")
                for cell in val.__closure__:
                    try:
                        cval = cell.cell_contents
                    except ValueError:
                        h.update(b"E;")
                    else:
                        h.update(_digest_state_value(cval, depth - 1, budget, seen))
                        h.update(b";")
            fdict = getattr(val, "__dict__", None)
            if type(fdict) is dict and fdict:
                h.update(b"FD=")
                h.update(_digest_state_value(fdict, depth - 1, budget, seen))
            seen.discard(vid)
            return h.digest()
    elif vt is types.MethodType:
        seen.add(vid)
        h = hashlib.blake2b(digest_size=12)
        h.update(b"METH:")
        h.update(_digest_state_value(val.__func__, depth - 1, budget, seen))
        h.update(b":")
        h.update(_digest_state_value(val.__self__, depth - 1, budget, seen))
        seen.discard(vid)
        return h.digest()
    elif vt is functools.partial:
        seen.add(vid)
        h = hashlib.blake2b(digest_size=12)
        h.update(b"PART:")
        h.update(_digest_state_value(val.func, depth - 1, budget, seen))
        h.update(_digest_state_value(val.args, depth - 1, budget, seen))
        h.update(_digest_state_value(val.keywords, depth - 1, budget, seen))
        seen.discard(vid)
        return h.digest()
    elif vt.__name__ == "_lru_cache_wrapper":
        seen.add(vid)
        h = hashlib.blake2b(digest_size=12)
        h.update(f"LRU:{vid}:".encode("ascii"))
        with contextlib.suppress(Exception):
            ci = val.cache_info()
            h.update(f"{ci.currsize}:{ci.hits}:{ci.misses}:".encode("ascii"))
        wrapped = getattr(val, "__wrapped__", None)
        if wrapped is not None:
            h.update(_digest_state_value(wrapped, depth - 1, budget, seen))
        seen.discard(vid)
        return h.digest()
    elif issubclass(vt, type):
        cmod = getattr(val, "__module__", "") or ""
        if _is_user_state_module(cmod):
            seen.add(vid)
            h = hashlib.blake2b(digest_size=12)
            h.update(f"CLS:{val.__qualname__}:{vid}:".encode("utf-8", errors="ignore"))
            cls_dict = type.__getattribute__(val, "__dict__")
            for k in sorted(k for k in cls_dict.keys() if isinstance(k, str) and not k.startswith("__")):
                h.update(k.encode("utf-8", errors="ignore"))
                h.update(b"=")
                h.update(_digest_state_value(cls_dict[k], depth - 1, budget, seen))
                h.update(b";")
            seen.discard(vid)
            return h.digest()
    elif (
        vt not in _INSPECTABLE_CALLABLE_TYPES
        and not issubclass(vt, types.ModuleType)
    ):
        vmod = getattr(vt, "__module__", "") or ""
        if _is_user_state_module(vmod):
            seen.add(vid)
            h = hashlib.blake2b(digest_size=12)
            h.update(b"OBJ:")
            h.update(vt.__qualname__.encode("utf-8", errors="ignore"))
            try:
                inst_dict = object.__getattribute__(val, "__dict__")
            except AttributeError:
                inst_dict = None
            if type(inst_dict) is dict:
                h.update(_digest_state_value(inst_dict, depth - 1, budget, seen))
            for cls in vt.__mro__:
                if cls is object:
                    continue
                slots = type.__getattribute__(cls, "__dict__").get("__slots__")
                if not slots:
                    continue
                slot_names = (slots,) if isinstance(slots, str) else slots
                for sname in slot_names:
                    if not isinstance(sname, str) or sname in ("__dict__", "__weakref__"):
                        continue
                    desc = type.__getattribute__(cls, "__dict__").get(sname)
                    if desc is not None and type(desc) is types.MemberDescriptorType:
                        try:
                            sval = desc.__get__(val, vt)
                        except AttributeError:
                            h.update(f"SLOT:{sname}=UNSET;".encode("utf-8", errors="ignore"))
                        else:
                            h.update(f"SLOT:{sname}=".encode("utf-8", errors="ignore"))
                            h.update(_digest_state_value(sval, depth - 1, budget, seen))
                            h.update(b";")
            seen.discard(vid)
            return h.digest()

    return f"O:{vt.__qualname__}:{vid}".encode("utf-8", errors="ignore")


def _snapshot_collection_hook_state(
    targets_and_fns: tuple[list[Any], list[Any]], py_config: Any, session: Any
) -> bytes:
    """Compute a structural state digest across non-core collection hooks, defaults, closures, stash, and session."""
    targets, hook_fns = targets_and_fns
    h = hashlib.blake2b(digest_size=16)
    budget = [4096]
    seen: set[int] = set()
    for t in targets:
        h.update(b"\0T:")
        try:
            t_dict = object.__getattribute__(t, "__dict__")
        except AttributeError:
            t_dict = None
        if type(t_dict) is dict:
            for k in sorted(k for k in t_dict.keys() if isinstance(k, str) and not k.startswith("__")):
                h.update(k.encode("utf-8", errors="ignore"))
                h.update(b"=")
                h.update(_digest_state_value(t_dict[k], 4, budget, seen))
                h.update(b"\n")
    for fn in hook_fns:
        h.update(b"\0HFN:")
        h.update(_digest_state_value(fn, 4, budget, seen))
        # Always inspect defaults/kwdefaults/closure/dict directly on registered hook functions
        # even if their defining module name starts with an underscore or special prefix.
        defaults = getattr(fn, "__defaults__", None)
        if defaults is not None:
            h.update(b"|DEF=")
            h.update(_digest_state_value(defaults, 4, budget, seen))
        kwdefaults = getattr(fn, "__kwdefaults__", None)
        if kwdefaults is not None:
            h.update(b"|KWDEF=")
            h.update(_digest_state_value(kwdefaults, 4, budget, seen))
        closure = getattr(fn, "__closure__", None)
        if closure:
            h.update(b"|CL=")
            for cell in closure:
                try:
                    cval = cell.cell_contents
                except ValueError:
                    h.update(b"EMPTY;")
                else:
                    h.update(_digest_state_value(cval, 4, budget, seen))
                    h.update(b";")
        fdict = getattr(fn, "__dict__", None)
        if type(fdict) is dict and fdict:
            h.update(b"|FD=")
            h.update(_digest_state_value(fdict, 4, budget, seen))
    # Also detect any user-added attributes on `builtins` or `sys`.
    extra_builtins = sorted(k for k in builtins.__dict__.keys() if k not in _INITIAL_BUILTINS_KEYS)
    if extra_builtins:
        h.update(b"\0BI:")
        for k in extra_builtins:
            h.update(k.encode("utf-8", errors="ignore"))
            h.update(b"=")
            h.update(_digest_state_value(builtins.__dict__[k], 3, budget, seen))
            h.update(b";")
    extra_sys = sorted(k for k in sys.__dict__.keys() if k not in _INITIAL_SYS_KEYS)
    if extra_sys:
        h.update(b"\0SYS:")
        for k in extra_sys:
            h.update(k.encode("utf-8", errors="ignore"))
            h.update(b"=")
            h.update(_digest_state_value(sys.__dict__[k], 3, budget, seen))
            h.update(b";")
    stash = getattr(py_config, "stash", None)
    if stash is not None:
        try:
            storage = object.__getattribute__(stash, "_storage")
        except AttributeError:
            storage = None
        if type(storage) is dict:
            h.update(b"\0STASH:")
            h.update(_digest_state_value(storage, 3, budget, seen))
    try:
        sess_dict = object.__getattribute__(session, "__dict__")
    except AttributeError:
        sess_dict = None
    if type(sess_dict) is dict:
        h.update(b"\0SESS:")
        for k in sorted(
            k
            for k in sess_dict.keys()
            if isinstance(k, str) and k not in _SESSION_BOOKKEEPING_KEYS
        ):
            h.update(k.encode("utf-8", errors="ignore"))
            h.update(b"=")
            h.update(_digest_state_value(sess_dict[k], 3, budget, seen))
            h.update(b"\n")
    return h.digest()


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


def _check_fast_path(
    item: Any,
    module_safe_cache: dict[Path, bool],
    pure_autouse_guards: frozenset[str],
) -> tuple[bool, list[Any]]:
    """Return (eligible, zero_arg_cleanup_funcs) with strict conservative parity checks."""
    if type(item).__name__ != "Function":
        return False, []

    cls = getattr(item, "cls", None)
    if cls is not None:
        if issubclass(cls, unittest.TestCase):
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
            # Zero-argument, non-generator, function-scoped autouse cleanup functions.
            if (
                fname not in argnames
                and not getattr(fdef, "argnames", ())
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
    cleanup_funcs: list[Any],
    session: Any,
    keepalive_sentinel: Any,
) -> dict[str, Any]:
    """Execute a provably pure test directly without pytest per-item hook/fixture overhead."""
    import pytest

    if len(session._setupstate.stack) > 1:
        session._setupstate.teardown_exact(keepalive_sentinel)

    t_setup0 = time.perf_counter()
    try:
        for fn in cleanup_funcs:
            fn()
        cls = getattr(item, "cls", None)
        if cls is not None:
            instance = cls()
            raw_func = getattr(item, "_obj", None) or getattr(cls, item.originalname)
            callable_obj = raw_func.__get__(instance, cls)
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
        if isinstance(exc, KeyboardInterrupt):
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

    t_call0 = time.perf_counter()
    try:
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            callable_obj(**kwargs)
    except pytest.skip.Exception as exc:
        outcome = "skipped"
        longrepr = str(exc) if str(exc) else None
    except pytest.xfail.Exception as exc:
        outcome = "xfailed"
        longrepr = str(exc) if str(exc) else None
    except BaseException as exc:
        if isinstance(exc, KeyboardInterrupt):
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

    return {
        "outcome": outcome,
        "setup_ms": round(setup_ms, 3),
        "call_ms": round(call_ms, 3),
        "teardown_ms": 0.0,
        "fast_path": True,
        "longrepr": longrepr,
    }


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


def _run_full_pytest_item(item: Any, nextitem: Any) -> dict[str, Any]:
    """Execute one item through pytest's exact native runtestprotocol."""
    from _pytest.runner import runtestprotocol

    reports = runtestprotocol(item, log=True, nextitem=nextitem)
    rep_map = {r.when: r for r in reports}
    setup_r = rep_map.get("setup")
    call_r = rep_map.get("call")
    teardown_r = rep_map.get("teardown")

    setup_ms = (setup_r.duration * 1000.0) if setup_r else 0.0
    call_ms = (call_r.duration * 1000.0) if call_r else 0.0
    teardown_ms = (teardown_r.duration * 1000.0) if teardown_r else 0.0

    outcome = "passed"
    longrepr: str | None = None

    if setup_r and setup_r.skipped:
        if hasattr(setup_r, "wasxfail"):
            outcome = "xfailed"
        else:
            outcome = "skipped"
        longrepr = str(setup_r.longrepr) if setup_r.longrepr else None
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
            else:
                outcome = "skipped"
            longrepr = str(call_r.longrepr) if call_r.longrepr else None
        elif call_r.passed:
            if hasattr(call_r, "wasxfail"):
                outcome = "xpassed"
            else:
                outcome = "passed"

    if teardown_r and teardown_r.failed:
        if outcome == "passed":
            outcome = "error"
        td_txt = str(teardown_r.longreprtext)
        longrepr = f"{longrepr}\n--- teardown ---\n{td_txt}" if longrepr else td_txt

    if outcome in ("failed", "error"):
        sections_text = _format_report_sections([setup_r, call_r, teardown_r])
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


def _select_shard(items: list[Any], shard_index: int, shard_total: int) -> list[Any]:
    """Deterministic class-preserving sharding with 100% disjoint full coverage."""
    if shard_total <= 1 or not items:
        return items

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

    loads = [0] * shard_total
    indexed_groups = sorted(enumerate(groups), key=lambda kv: (-len(kv[1]), kv[0]))
    bucket_group_order: list[list[tuple[int, list[Any]]]] = [[] for _ in range(shard_total)]
    for orig_idx, grp in indexed_groups:
        target = min(range(shard_total), key=lambda b: (loads[b], b))
        bucket_group_order[target].append((orig_idx, grp))
        loads[target] += len(grp)

    selected: list[Any] = []
    for _, grp in sorted(bucket_group_order[shard_index], key=lambda kv: kv[0]):
        selected.extend(grp)
    return selected


def _prepare_fixturemanager_for_unit(session: Any, py_config: Any) -> None:
    """Rebind pytest 9.2+ node-scoped FixtureManager conftest.py fixtures on fresh Directory collectors."""
    fm = getattr(session, "_fixturemanager", None)
    if fm is None:
        return

    node_auto = getattr(fm, "_node_autousenames", None)
    if isinstance(node_auto, dict):
        for node in [n for n in list(node_auto.keys()) if n is not session]:
            node_auto.pop(node, None)

    arg2node2defs = getattr(fm, "_arg2node2fixturedefs", None)
    if isinstance(arg2node2defs, dict):
        for node_map in arg2node2defs.values():
            if isinstance(node_map, dict):
                for node in [n for n in list(node_map.keys()) if n is not session]:
                    node_map.pop(node, None)

    pending = getattr(fm, "_pending_conftests", None)
    conftest_plugins = getattr(py_config.pluginmanager, "_conftest_plugins", None)
    if isinstance(pending, dict) and conftest_plugins:
        rootpath = Path(str(py_config.rootpath)).resolve()
        for cf_mod in conftest_plugins:
            cf_file = getattr(cf_mod, "__file__", None)
            if not cf_file:
                continue
            try:
                cf_dir = Path(str(cf_file)).resolve().parent
            except OSError:
                continue
            if cf_dir != rootpath:
                try:
                    cf_dir.relative_to(rootpath)
                    pending[cf_dir] = cf_mod
                except ValueError:
                    pass


def _invalidate_changed_modules(
    changed_paths: list[str],
    project_root: Path,
    session: Any,
    module_collect_deps: dict[str, _CollectCapture] | None = None,
) -> None:
    """Purge modified or deleted test modules from sys.modules and pytest caches."""
    if not changed_paths:
        return
    normalized_targets = {
        str((project_root / p).resolve()).lower() if not os.path.isabs(p) else str(Path(p).resolve()).lower()
        for p in changed_paths
    }
    to_delete: list[str] = []
    for mod_name, mod in list(sys.modules.items()):
        mod_file = getattr(mod, "__file__", None)
        if not mod_file:
            continue
        try:
            resolved = str(Path(mod_file).resolve()).lower()
        except OSError:
            continue
        if resolved in normalized_targets:
            to_delete.append(mod_name)
    for mod_name in to_delete:
        sys.modules.pop(mod_name, None)

    if module_collect_deps:
        for key in list(module_collect_deps.keys()):
            try:
                resolved = str(Path(key).resolve()).lower()
            except OSError:
                resolved = key.lower()
            if resolved in normalized_targets:
                module_collect_deps.pop(key, None)

    if hasattr(session, "_collection_cache"):
        session._collection_cache.clear()


def _normalize_cov_list(raw: Any) -> list[str]:
    if not raw:
        return []
    return [s.strip() for s in raw if isinstance(s, str) and s.strip()]


def _create_coverage_controller(
    cov_data_file: str | None,
    cov_source: list[str] | None = None,
    cov_include: list[str] | None = None,
    cov_omit: list[str] | None = None,
    cov_config: str | None = None,
    cov_branch: bool = False,
) -> Any:
    """Instantiate a CPython 3.12 sys.monitoring coverage controller when `--cov-sysmon` is enabled."""
    if not cov_data_file:
        return None
    try:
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
    except Exception:
        return None


def main() -> int:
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
    config_file: str | None = cfg.get("config_file")
    conftest_seed_dir: str | None = cfg.get("conftest_seed_dir")
    initial_markers: str | None = cfg.get("markers")
    sqlite_template_path: str = cfg.get("sqlite_template_path") or ""
    extra_pytest_args: list[str] = list(cfg.get("extra_pytest_args") or [])
    pure_autouse_guards: frozenset[str] = frozenset(cfg.get("pure_autouse_guards") or ())
    pure_collection_hooks: frozenset[str] = frozenset(
        str(entry).strip().replace("\\", "/")
        for entry in (cfg.get("pure_collection_hooks") or ())
        if isinstance(entry, str) and entry.strip()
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

    # Start coverage BEFORE importing pytest/Django/conftest or collecting test modules
    # so top-level imports, class/function definitions, and module constants are measured
    # with exact pytest-cov parity under CPython 3.12+ sys.monitoring.
    cov_ctrl = _create_coverage_controller(
        cov_data_file,
        cov_source=boot_cov_source,
        cov_include=boot_cov_include,
        cov_omit=boot_cov_omit,
        cov_config=boot_cov_config,
        cov_branch=boot_cov_branch,
    )
    cov_running = False
    if cov_ctrl is not None:
        with contextlib.suppress(Exception):
            cov_ctrl.start()
            cov_running = True

    db_stats: dict[str, Any] = {
        "db_setup_ms": 0.0,
        "db_template_hit": False,
        "db_template_hits": 0,
    }
    if sqlite_template_path:
        _install_sqlite_template_hook(sqlite_template_path, db_stats)

    import pytest
    from _pytest.config import _prepareconfig
    from _pytest.main import Session

    tracer = _WorkerTracer(
        root=project_root,
        tainted_markers=tainted_markers,
        tainted_fixtures=tainted_fixtures,
    )
    worker_plugin = _WorkerPlugin(tracer)

    pytest_args: list[str] = [
        "-p",
        "no:cacheprovider",
        "-p",
        "no:xdist",
        "-p",
        "no:cov",
        "--rootdir",
        str(project_root),
        "--confcutdir",
        str(project_root),
        "-o",
        "addopts=",
    ]
    worker_tmp = os.environ.get("TMPDIR") or os.environ.get("TEMP")
    if worker_tmp:
        pytest_args.extend(["--basetemp", str(Path(worker_tmp) / "t")])
    if config_file:
        pytest_args.extend(["-c", str(config_file)])
    if initial_markers:
        pytest_args.extend(["-m", initial_markers])
    pytest_args.extend(extra_pytest_args)

    if conftest_seed_dir and Path(conftest_seed_dir).exists():
        pytest_args.append(str(conftest_seed_dir))

    devnull_out = io.StringIO()
    tracer.install_collect_hooks()
    tracer.in_bootstrap = True
    tracer.begin_collect()
    try:
        with contextlib.redirect_stdout(devnull_out):
            py_config = _prepareconfig(pytest_args, plugins=[worker_plugin])
            py_config._do_configure()
            session = Session.from_config(py_config)
            py_config.hook.pytest_sessionstart(session=session)
            if conftest_seed_dir and Path(conftest_seed_dir).exists():
                with contextlib.suppress(Exception):
                    py_config.pluginmanager._getconftestmodules(Path(conftest_seed_dir))
    finally:
        tracer.in_bootstrap = False
        bootstrap_cap = tracer.end_collect() or _CollectCapture()
        tracer.pause()

    worker_plugin.bind_pluginmanager(py_config.pluginmanager)
    tracer.register_plugins_from_pluginmanager(py_config.pluginmanager, bootstrap_cap)
    tracer.snapshot_post_bootstrap_env()

    # Record every registered in-repo pytest plugin/conftest module (including defining modules of
    # plugin instances) into `bootstrap_cap` so dynamic plugins are still verified.
    for plugin in py_config.pluginmanager.get_plugins():
        p_mod = plugin if _is_module_object(plugin) else sys.modules.get(type(plugin).__module__)
        if not _is_module_object(p_mod):
            continue
        p_dict = object.__getattribute__(p_mod, "__dict__")
        p_file = p_dict.get("__file__") if isinstance(p_dict, dict) else None
        if not isinstance(p_file, str) or not p_file:
            continue
        p_rel = _normalize_repo_rel(p_file, tracer.root_str, tracer.root_lower)
        if p_rel is not None and p_rel.endswith(".py"):
            bootstrap_cap.opened_py_files.add(p_rel)
        p_abs = os.path.abspath(p_file)
        p_key = p_abs.lower() if sys.platform == "win32" else p_abs
        p_dep = tracer.module_collect_deps.get(p_key)
        if p_dep is not None:
            bootstrap_cap.merge_from(p_dep)

    collection_hook_targets = _discover_collection_hook_targets(py_config, tracer, worker_plugin)
    known_conftest_count = len(getattr(py_config.pluginmanager, "_conftest_plugins", ()) or ())
    worker_has_unverified_collection_hooks = _has_unverified_collection_hooks(
        py_config, tracer, worker_plugin, pure_collection_hooks
    )
    worker_collection_state_mutated = False

    keepalive_sentinel = _make_keepalive_item(session)
    module_safe_cache: dict[Path, bool] = {}
    worker_had_untraced_collection = False

    boot_ms = round((_ORIG_PERF_COUNTER() - t_boot0) * 1000.0, 3)

    chan = _JsonChannel(host, port)
    chan.send(
        {
            "event": "hello",
            "auth_token": auth_token,
            "worker_id": worker_id,
            "pid": os.getpid(),
            "lane": lane,
            "boot_ms": boot_ms,
        }
    )

    try:
        while True:
            msg = chan.recv()
            if msg is None:
                break
            cmd = msg.get("cmd")
            if cmd == "ping":
                chan.send({"event": "pong", "worker_id": worker_id})
                continue
            if cmd == "shutdown":
                break
            if cmd == "invalidate":
                _invalidate_changed_modules(
                    msg.get("changed_paths") or [],
                    project_root,
                    session,
                    tracer.module_collect_deps,
                )
                module_safe_cache.clear()
                chan.send({"event": "invalidated", "worker_id": worker_id})
                continue
            if cmd != "run_unit":
                chan.send({"event": "worker_error", "message": f"unknown cmd: {cmd}"})
                continue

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
            trace_symbols: bool = bool(msg.get("trace_symbols", False))
            unit_cov_file: str | None = msg.get("cov_data_file")
            unit_cov_source: list[str] = _normalize_cov_list(msg.get("cov_source"))
            unit_cov_include: list[str] = _normalize_cov_list(msg.get("cov_include"))
            unit_cov_omit: list[str] = _normalize_cov_list(msg.get("cov_omit"))
            unit_cov_config: str | None = msg.get("cov_config")
            unit_cov_branch: bool = bool(msg.get("cov_branch", False))
            raw_maxfail = msg.get("maxfail")
            unit_maxfail: int | None = int(raw_maxfail) if raw_maxfail is not None and int(raw_maxfail) > 0 else None
            collect_only: bool = bool(msg.get("collect_only", False))

            if changed_paths:
                _invalidate_changed_modules(
                    changed_paths, project_root, session, tracer.module_collect_deps
                )
                module_safe_cache.clear()

            py_config.option.markexpr = markers or ""
            py_config.option.keyword = keyword or ""

            # Ensure coverage is active BEFORE collection so module-import lines are captured.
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
            active_cov = cov_ctrl if effective_cov_file else None
            if effective_cov_file and (
                active_cov is None
                or effective_cov_file != cov_data_file
                or effective_cov_opts != cov_opts
            ):
                if cov_ctrl is not None and cov_running:
                    with contextlib.suppress(Exception):
                        cov_ctrl.stop()
                        cov_ctrl.save()
                    cov_running = False
                active_cov = _create_coverage_controller(
                    effective_cov_file,
                    cov_source=effective_cov_source,
                    cov_include=effective_cov_include,
                    cov_omit=effective_cov_omit,
                    cov_config=effective_cov_config,
                    cov_branch=effective_cov_branch,
                )
                cov_ctrl = active_cov
                cov_data_file = effective_cov_file
                cov_opts = effective_cov_opts
            continuous_cold_cov = bool(
                boot_cov_data_file
                and effective_cov_file == boot_cov_data_file
                and effective_cov_opts == boot_cov_opts
                and active_cov is cov_ctrl
            )
            if active_cov is not None and not cov_running:
                with contextlib.suppress(Exception):
                    active_cov.start()
                    cov_running = True

            worker_plugin.reset_unit()
            db_before_ms = float(db_stats["db_setup_ms"])
            hits_before = int(db_stats["db_template_hits"])

            if not trace_enabled:
                worker_had_untraced_collection = True
                tracer.pause()

            t_col0 = _ORIG_PERF_COUNTER()
            collect_error: str | None = None
            items: list[Any] = []
            norm_unit_paths = [p.replace("\\", "/") for p in paths]
            per_file_collect_caps: dict[str, _CollectCapture] = {}
            per_file_all_in_self: dict[str, bool] = {}
            per_file_has_items: set[str] = set()

            for raw_p, norm_p in zip(paths, norm_unit_paths):
                _prepare_fixturemanager_for_unit(session, py_config)
                prev_hook_targets = collection_hook_targets
                hook_state_before = (
                    _snapshot_collection_hook_state(prev_hook_targets, py_config, session)
                    if (
                        trace_enabled
                        and not worker_has_unverified_collection_hooks
                        and not worker_collection_state_mutated
                    )
                    else None
                )
                if trace_enabled:
                    tracer.resume(granularity=trace_granularity, capture_symbols=trace_symbols)
                    tracer.begin_collect()
                sub_items: list[Any] = []
                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        sub_items = list(session.perform_collect(args=[raw_p], genitems=True))
                except BaseException as exc:
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    collect_error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}"
                finally:
                    file_collect_cap = tracer.end_collect() if trace_enabled else None
                worker_plugin.check_dynamic_plugins()
                if hook_state_before is not None and not worker_collection_state_mutated:
                    hook_state_after = _snapshot_collection_hook_state(
                        prev_hook_targets, py_config, session
                    )
                    if hook_state_after != hook_state_before:
                        worker_collection_state_mutated = True
                cur_conftest_count = len(
                    getattr(py_config.pluginmanager, "_conftest_plugins", ()) or ()
                )
                if cur_conftest_count != known_conftest_count:
                    known_conftest_count = cur_conftest_count
                    collection_hook_targets = _discover_collection_hook_targets(
                        py_config, tracer, worker_plugin
                    )
                    if not worker_has_unverified_collection_hooks and _has_unverified_collection_hooks(
                        py_config, tracer, worker_plugin, pure_collection_hooks
                    ):
                        worker_has_unverified_collection_hooks = True
                if file_collect_cap is not None:
                    per_file_collect_caps[norm_p] = file_collect_cap
                if collect_error or worker_plugin.collection_errors:
                    break
                all_in_self = True
                for it in sub_items:
                    rel = _normalize_repo_rel(
                        getattr(it, "path", None), tracer.root_str, tracer.root_lower
                    )
                    if rel is None:
                        rel = it.nodeid.split("::", 1)[0].replace("\\", "/")
                    if rel != norm_p:
                        all_in_self = False
                    per_file_has_items.add(rel)
                per_file_all_in_self[norm_p] = all_in_self
                items.extend(sub_items)

            session.items = items
            collect_ms = round((_ORIG_PERF_COUNTER() - t_col0) * 1000.0, 3)

            if collect_error or worker_plugin.collection_errors:
                tracer.pause()
                err_text = collect_error or "\n".join(worker_plugin.collection_errors)
                chan.send(
                    {
                        "event": "unit_collect_error",
                        "unit_id": unit_id,
                        "collect_ms": collect_ms,
                        "error": err_text,
                    }
                )
                continue

            empty_files_payload: list[dict[str, Any]] = []
            if (
                trace_enabled
                and _WORKER_HAS_STABLE_HASH_SEED
                and not worker_had_untraced_collection
                and not worker_plugin.dynamic_plugin_registered
                and not worker_has_unverified_collection_hooks
                and not worker_collection_state_mutated
                and not bootstrap_cap.tainted
                and explicit_nodeids is None
                and shard_index == 0
            ):
                for norm_p in norm_unit_paths:
                    if (
                        norm_p in per_file_has_items
                        or norm_p in worker_plugin.skipped_files
                        or not per_file_all_in_self.get(norm_p, False)
                    ):
                        continue
                    p_col_cap = per_file_collect_caps.get(norm_p)
                    if p_col_cap is not None and p_col_cap.tainted:
                        continue
                    fcap = worker_plugin.file_collect_caps.get(norm_p)
                    abs_norm_p = os.path.abspath(str(project_root / norm_p))
                    mod_dep_key = abs_norm_p.lower() if sys.platform == "win32" else abs_norm_p
                    cached_mod_dep = tracer.module_collect_deps.get(mod_dep_key)
                    if (fcap is not None and fcap.tainted) or (
                        cached_mod_dep is not None and cached_mod_dep.tainted
                    ):
                        continue
                    entry: dict[str, Any] = {
                        "file_path": norm_p,
                        "deselected": worker_plugin.deselected_by_file.get(norm_p, 0),
                    }
                    merged_envs = (
                        bootstrap_cap.env_vars_read
                        | (p_col_cap.env_vars_read if p_col_cap is not None else set())
                        | (fcap.env_vars_read if fcap is not None else set())
                        | (cached_mod_dep.env_vars_read if cached_mod_dep is not None else set())
                    )
                    merged_assets = (
                        bootstrap_cap.read_assets
                        | (p_col_cap.read_assets if p_col_cap is not None else set())
                        | (fcap.read_assets if fcap is not None else set())
                        | (cached_mod_dep.read_assets if cached_mod_dep is not None else set())
                    )
                    merged_py = (
                        bootstrap_cap.opened_py_files
                        | (p_col_cap.opened_py_files if p_col_cap is not None else set())
                        | (fcap.opened_py_files if fcap is not None else set())
                        | (
                            cached_mod_dep.opened_py_files
                            if cached_mod_dep is not None
                            else set()
                        )
                    )
                    if merged_envs:
                        entry["collection_env_vars"] = sorted(merged_envs)
                    if merged_assets:
                        entry["collection_read_assets"] = sorted(merged_assets)
                    if merged_py:
                        entry["collection_py_files"] = sorted(merged_py)
                    empty_files_payload.append(entry)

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
            elif shard_total > 1:
                items = _select_shard(items, shard_index, shard_total)

            reported_deselected = (
                worker_plugin.deselected_count
                if shard_index == 0 and explicit_nodeids is None
                else 0
            )

            unit_collected_msg: dict[str, Any] = {
                "event": "unit_collected",
                "unit_id": unit_id,
                "nodeids": [it.nodeid for it in items],
                "deselected": reported_deselected,
                "collect_ms": collect_ms,
            }
            if empty_files_payload:
                unit_collected_msg["empty_files"] = empty_files_payload
            if worker_plugin.dynamic_plugin_registered:
                unit_collected_msg["dynamic_plugin_registered"] = True
            chan.send(unit_collected_msg)

            if collect_only:
                tracer.pause()
                if active_cov is not None and cov_running and not continuous_cold_cov:
                    with contextlib.suppress(Exception):
                        active_cov.stop()
                        active_cov.save()
                    cov_running = False
                chan.send(
                    {
                        "event": "unit_done",
                        "unit_id": unit_id,
                        "db_setup_ms": 0.0,
                        "db_template_hit": False,
                        "db_template_hits": 0,
                    }
                )
                continue

            if trace_enabled:
                tracer.resume(granularity=trace_granularity, capture_symbols=trace_symbols)
            else:
                tracer.pause()

            total_items = len(items)
            unit_failures = 0
            capture_disabled = getattr(py_config.option, "capture", None) == "no"
            try:
                for idx, item in enumerate(items):
                    chan.send(
                        {
                            "event": "test_start",
                            "unit_id": unit_id,
                            "nodeid": item.nodeid,
                        }
                    )

                    eligible, cleanup_funcs = (
                        _check_fast_path(item, module_safe_cache, pure_autouse_guards)
                        if (fast_path_enabled and not capture_disabled)
                        else (False, [])
                    )

                    if trace_enabled:
                        tracer.begin_test(item)

                    if eligible:
                        res = _run_direct_fast_path(
                            item, cleanup_funcs, session, keepalive_sentinel
                        )
                    else:
                        nextitem = (
                            items[idx + 1] if idx + 1 < total_items else keepalive_sentinel
                        )
                        res = _run_full_pytest_item(item, nextitem)

                    trace_rec = tracer.end_test(res["outcome"]) if trace_enabled else None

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

                    if res["outcome"] in ("failed", "error"):
                        unit_failures += 1
                        if unit_maxfail is not None and unit_failures >= unit_maxfail:
                            break
            finally:
                tracer.pause()
                # Tear down module/class/function fixtures while coverage is still active so
                # fixture-teardown paths are measured, while keeping session fixtures warm.
                with contextlib.suppress(Exception):
                    session._setupstate.teardown_exact(keepalive_sentinel)
                # Keep cold-run worker coverage running continuously until worker shutdown so
                # we avoid hundreds of redundant SQLite shard saves and sys.monitoring resets.
                if active_cov is not None and cov_running and not continuous_cold_cov:
                    with contextlib.suppress(Exception):
                        active_cov.stop()
                        active_cov.save()
                    cov_running = False

            if sqlite_template_path:
                _reset_sqlite_from_template_if_active(sqlite_template_path)

            db_delta_ms = round(max(0.0, float(db_stats["db_setup_ms"]) - db_before_ms), 3)
            hits_delta = max(0, int(db_stats["db_template_hits"]) - hits_before)
            chan.send(
                {
                    "event": "unit_done",
                    "unit_id": unit_id,
                    "db_setup_ms": db_delta_ms,
                    "db_template_hit": hits_delta > 0,
                    "db_template_hits": hits_delta,
                }
            )
    finally:
        tracer.uninstall()
        if cov_ctrl is not None and cov_running:
            with contextlib.suppress(Exception):
                cov_ctrl.stop()
                cov_ctrl.save()
        with contextlib.suppress(Exception):
            session._setupstate.teardown_exact(None)
        with contextlib.suppress(Exception):
            py_config.hook.pytest_sessionfinish(session=session, exitstatus=0)
        with contextlib.suppress(Exception):
            py_config._ensure_unconfigure()
        chan.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
