#!/usr/bin/env python3
"""Persistent isolated pytest worker controlled by Rust `pyrn-runner` over loopback TCP NDJSON.

Key capabilities:
- Single persistent `pytest.Config` + `pytest.Session` per worker process (amortizes interpreter
  boot, `conftest.py` loading, `django.setup()`, and session fixtures across work units and
  warm daemon runs).
- Incremental per-unit collection via `session.perform_collect(args=...)` on pytest 8.4+
  (markers, fixtures, hooks, parametrization, `unittest.TestCase`, assertion rewriting).
- Session fixture keep-alive across units via `SetupState.teardown_exact(keepalive_sentinel)`.
- BLAKE3-keyed SQLite template snapshot cloning for BOTH:
    1. In-memory `:memory:` Django test DBs (`BaseDatabaseCreation.create_test_db` via
       `sqlite3.Connection.backup()`, with session-owned DBs left to pytest-django).
    2. File-backed fresh SQLite DBs (`BaseDatabaseCreation.create_test_db` AND fresh empty
       `django.core.management.commands.migrate.Command.handle` calls such as per-test
       owned SQLite fixtures), with strict BLAKE3 `migrations_hash` + runtime settings keying
       and automatic fail-safe fallback.
- Full pytest runtest protocol for every executed item.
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
import io
import json
import os
import socket
import sys
import time
import warnings
from pathlib import Path
from select import select as _socket_ready
from socket import MSG_PEEK as _peek
from types import ModuleType
from typing import Any, Iterator

_BUNDLED_MODULES = None
_WORKER_MODULES = {}
_WORKER_GLOBALS = {id(globals())}
_WORKER_MODULE_CODES = [sys._getframe().f_code] if hasattr(sys, "_getframe") else []


def _load_worker_module(name: str) -> ModuleType:
    if name not in _WORKER_MODULES:
        filename = f"pyrn_worker_{name}.py"
        if _BUNDLED_MODULES is None:
            # Direct source imports in the worker test suite.
            source = Path(__file__).with_name(filename).read_text(encoding="utf-8")
        else:
            source = _BUNDLED_MODULES[name]
        module = ModuleType(f"_pyrn_worker_{name}")
        _WORKER_GLOBALS.add(id(vars(module)))
        module.__file__ = str(Path(__file__).with_name(filename))
        code = compile(source, module.__file__, "exec")
        _WORKER_MODULE_CODES.append(code)
        exec(code, vars(module))
        _WORKER_MODULES[name] = module
    return _WORKER_MODULES[name]


_DEFAULT_TAINTED_MARKERS: frozenset[str] = frozenset()
_DEFAULT_TAINTED_FIXTURES: frozenset[str] = frozenset({"live_server"})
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


def _nodeid_owners(nid: str) -> Iterator[str]:
    """Yield selectors for the enclosing file, parametrized function and classes."""
    # A literal path can contain brackets, and a parameter ID can contain '::'.
    owner, _, case = nid.partition("::")
    yield owner
    case, bracket, _ = case.partition("[")
    if not bracket:
        case = case.rpartition("::")[0]
    while case:
        yield f"{owner}::{case}"
        case = case.rpartition("::")[0]


def _matches_nodeid(nid: str, selectors: set[str]) -> bool:
    return nid in selectors or not selectors.isdisjoint(_nodeid_owners(nid))


class _JsonChannel:
    """Line-delimited JSON channel over a dedicated loopback TCP socket."""

    _SEED_VETO = b'{"cmd":"stop_seed_trace"}\n'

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

    def seed_veto_pending(self) -> bool:
        # No blocking round trip. Peek only; ordinary command processing
        # retains ownership of partial frames, inventory replies and shutdown.
        try:
            return bool(_socket_ready([self._sock], [], [], 0)[0]) and (
                self._sock.recv(len(self._SEED_VETO), _peek) == self._SEED_VETO
            )
        except (OSError, ValueError):
            return False

    def close(self) -> None:
        for handle in (self._wfile, self._rfile, self._sock):
            try:
                handle.close()
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Dynamic PEP 669 + PEP 578 + transparent os.environ read-proxy tracer
# ---------------------------------------------------------------------------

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



# Cold untraced workers never compile the optional observer or install its
# process-wide hooks. A daemon captures boot inputs before importing pytest.
_TRACE = ModuleType("_idle_trace")
_TRACE._ACTIVE_TRACER = None
_TRACE._ORIG_ENVIRON_GETITEM = None
_TRACE._ORIG_ENVIRON_ITER = None
_TRACE._AUDIT_HOOK_INSTALLED = False
_TRACE._UNVERIFIED_AUDIT_CALLBACK = False
_TRACE._UNSAFE_ENV_WRITE = False


# Only the pytest lifecycle and option parser are needed on every run.
_state = _load_worker_module("state")
_options = _load_worker_module("options")
_options._WORKER_FILES = [__file__] + [
    str(Path(__file__).with_name(f"pyrn_worker_{name}.py"))
    for name in (_BUNDLED_MODULES or ())
]
_session = _load_worker_module("pytest")
_session._state = _state
_session._normalize_repo_rel = _normalize_repo_rel
_session._TRACE = _TRACE


def _trace_support() -> ModuleType:
    global _TRACE
    if "trace" not in _WORKER_MODULES:
        trace = _load_worker_module("trace")
        trace._IGNORED_TRACE_ENV_KEYS = _IGNORED_TRACE_ENV_KEYS
        trace._normalize_repo_rel = _normalize_repo_rel
        trace._is_under_dir = _session._is_under_dir
        trace._custom_collection_hook_active = _session._custom_collection_hook_active
        trace._stock_workspace_config_read = _session._stock_workspace_config_read
        trace._DependencyCalls = _load_worker_module("calls")._DependencyCalls
        trace._WORKER_GLOBALS = _WORKER_GLOBALS
        trace._WORKER_MODULE_CODES = _WORKER_MODULE_CODES
        _session._TRACE = trace
        _TRACE = trace
    return _TRACE


# ---------------------------------------------------------------------------
# Optional Django support
# ---------------------------------------------------------------------------

_DJANGO_SUPPORT: ModuleType | None = None


@contextlib.contextmanager
def _without_active_tracer() -> Any:
    """Temporarily suspend `_TRACE._ACTIVE_TRACER` and `sys.monitoring` callbacks."""
    saved = _TRACE._ACTIVE_TRACER
    _TRACE._ACTIVE_TRACER = None
    suspend = getattr(saved, "suspend_monitoring", None)
    resume = getattr(saved, "resume_monitoring", None)
    if callable(suspend):
        suspend()
    try:
        yield
    finally:
        if saved is None or getattr(saved, "_installed", True):
            _TRACE._ACTIVE_TRACER = saved
        if callable(resume):
            resume()


@contextlib.contextmanager
def _without_call_monitoring() -> Any:
    """Suspend per-call `sys.monitoring` callbacks while preserving audit, env, and repo-code tracking."""
    active = _TRACE._ACTIVE_TRACER
    suspend = getattr(active, "suspend_call_monitoring", None)
    resume = getattr(active, "resume_call_monitoring", None)
    if callable(suspend):
        suspend()
    try:
        yield
    finally:
        if callable(resume):
            resume()


@contextlib.contextmanager
def _without_migration_call_monitoring() -> Any:
    """Suspend `CALL` monitoring during Django migrations unless a cacheable capture needs full tracking.

    Yields a mutable ``[allow_template_snapshot]`` flag. When full ``CALL`` monitoring stays
    active to observe third-party metadata probes (``os.path.exists`` / ``os.stat``), the flag
    flips to ``False`` if any taint is recorded during the migration so a subsequent run cannot
    bypass that taint through a cached SQLite template clone. When an active tracer suspends
    ``CALL`` monitoring during a migration, those metadata probes are not observed, so template
    snapshot publication is suppressed (``[False]``). Untraced runs and ``StopSeedTrace`` runs
    where ``_ACTIVE_TRACER is None`` continue to publish and clone SQLite templates (``[True]``).
    """
    active = _TRACE._ACTIVE_TRACER
    needs_full = getattr(active, "has_cacheable_migration_capture", None)
    if callable(needs_full) and needs_full():
        before = getattr(active, "_taint_events", 0)
        state = [True]
        try:
            yield state
        finally:
            if getattr(active, "_taint_events", 0) > before:
                state[0] = False
        return
    suspend = getattr(active, "suspend_call_monitoring", None)
    resume = getattr(active, "resume_call_monitoring", None)
    if callable(suspend):
        suspend()
    state = [active is None]
    try:
        yield state
    finally:
        if callable(resume):
            resume()


def _untraced_env_get(key: str) -> str | None:
    env_getitem = _TRACE._ORIG_ENVIRON_GETITEM or type(os.environ).__getitem__
    try:
        return env_getitem(os.environ, key)
    except KeyError:
        return None


def _untraced_environment(exclude: frozenset[str]) -> dict[str, str]:
    # Internal template fingerprinting must not register ambient test dependencies.
    env_getitem = _TRACE._ORIG_ENVIRON_GETITEM or type(os.environ).__getitem__
    env_iter = _TRACE._ORIG_ENVIRON_ITER or type(os.environ).__iter__
    environment = {
        key: env_getitem(os.environ, key)
        for key in env_iter(os.environ)
        if key not in _IGNORED_TRACE_ENV_KEYS and key not in exclude
    }
    # The generated port range differs for every worker. An explicit address
    # is a real setting and can affect Django configuration and migrations.
    key = "DJANGO_LIVE_TEST_SERVER_ADDRESS"
    address = _untraced_env_get(key)
    if address is not None and key not in exclude:
        start = _untraced_env_get("PYRN_PORT_START")
        end = _untraced_env_get("PYRN_PORT_END")
        if address != f"127.0.0.1:{start}-{end}":
            environment[key] = address
    return environment


def _django_support() -> ModuleType:
    global _DJANGO_SUPPORT
    if _DJANGO_SUPPORT is None:
        module = _load_worker_module("django")
        module.worker = module.WorkerServices(
            without_active_tracer=_without_active_tracer,
            without_migration_call_monitoring=_without_migration_call_monitoring,
            env_get=_untraced_env_get,
            environment=_untraced_environment,
            is_under_dir=_session._is_under_dir,
            safe_getattr=_state._safe_getattr,
            normalize_repo_rel=_normalize_repo_rel,
            import_tokens=_state._IMPORT_TOKENS_CACHE,
        )
        _DJANGO_SUPPORT = module
    return _DJANGO_SUPPORT


def _django_is_configured() -> bool:
    if "django" not in sys.modules:
        return False
    conf_mod = sys.modules.get("django.conf")
    settings_obj = getattr(conf_mod, "settings", None) if conf_mod is not None else None
    return bool(settings_obj is not None and getattr(settings_obj, "configured", False))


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
    invocation_dir = project_root
    if cfg.get("invocation_dir"):
        relative = Path(cfg["invocation_dir"])
        if relative.anchor or ".." in relative.parts:
            raise ValueError("invocation directory must be inside the project root")
        invocation_dir = project_root / relative
        resolved = invocation_dir.resolve(strict=True)
        if not resolved.is_relative_to(project_root) and not (
            os.name == "nt" and cfg.get("invocation_alias")
        ):
            raise ValueError("invocation directory must be inside the project root")
        if os.name != "nt":
            invocation_dir = resolved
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
    boot_cov_source: list[str] = _options._normalize_cov_list(cfg.get("cov_source"))
    boot_cov_include: list[str] = _options._normalize_cov_list(cfg.get("cov_include"))
    boot_cov_omit: list[str] = _options._normalize_cov_list(cfg.get("cov_omit"))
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
    if str(project_root) not in sys.path and not _options._importlib_mode(extra_pytest_args):
        sys.path.insert(0, str(project_root))

    db_stats: dict[str, Any] = {
        "db_setup_ms": 0.0,
        "db_template_hit": False,
        "db_template_hits": 0,
    }
    django_flush_state: dict[str, Any] = {
        "flushed": False,
        "session_setup_depth": 0,
    }
    django_flush_hooks_installed = False

    def _ensure_django_flush_hooks() -> None:
        nonlocal django_flush_hooks_installed
        if django_flush_hooks_installed or "django" not in sys.modules:
            return
        django_flush_hooks_installed = True
        with _without_active_tracer():
            _django_support()._install_django_flush_hooks(django_flush_state)

    sqlite_support = _django_support() if sqlite_template_path else None
    if sqlite_support is not None:
        sqlite_support._install_sqlite_template_hook(sqlite_template_path, db_stats)
        _ensure_django_flush_hooks()

    import types

    capture_boot_trace = bool(cfg.get("capture_boot_trace", True))
    raw_root = Path(os.path.abspath(cfg["project_root"]))
    if capture_boot_trace:
        _trace_support()
    else:
        os.environ.pop("PYRN_FOLLOW_PYTHON_CHILDREN", None)
    early_assets = _TRACE._EarlyPytestAssets(project_root, raw_root) if capture_boot_trace else None
    with (_TRACE._capture_early_pytest_assets(early_assets) if capture_boot_trace else contextlib.nullcontext()):
        import _pytest
        import pytest
        from _pytest.config import _prepareconfig
        from _pytest.main import Session

    # Start coverage AFTER importing pytest internals (avoiding tracing ~150 pytest/pluggy
    # modules during worker boot) and BEFORE `_prepareconfig`/conftest/Django/user code so
    # all project imports, class/function definitions, and module constants are measured.
    cov_ctrl: Any = None
    cov_running = False
    finalize_cov_on_shutdown = False
    if cov_data_file:
        try:
            # Match coverage reporting and pytest-cov's lookup of config,
            # source directories and relative omit patterns from the caller.
            with contextlib.chdir(invocation_dir):
                cov_ctrl = _options._create_coverage_controller(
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

    class _CollectionPlugin(_session._WorkerPlugin):
        literal_selectors: set[str] | None = None
        directory_inventory = False

        @pytest.hookimpl(wrapper=True, trylast=True)
        def pytest_collection_finish(self, session: Any) -> Any:
            if self.collection_wrappers:
                with self.collection_imports(session):
                    return (yield)
            return (yield)

        @pytest.hookimpl(wrapper=True, tryfirst=True, specname="pytest_ignore_collect")
        def pytest_inventory_ignore_collect(self, collection_path: Path, config: Any) -> Any:
            ignored = yield
            # A project hook may return False before our normal first-result
            # hook runs. It cannot opt an unassigned sibling into this unit.
            if ignored is False and self.directory_inventory:
                return self.pytest_ignore_collect(collection_path, config) or False
            return ignored

        @pytest.hookimpl(wrapper=True, tryfirst=True)
        def pytest_collection_modifyitems(self, items: list[Any]) -> Any:
            # A literal directory scan cannot encode node selectors in pytest's
            # arguments. Restrict the list before ordinary collection hooks.
            if self.literal_selectors is not None:
                items[:] = [it for it in items if _matches_nodeid(it.nodeid, self.literal_selectors)]
                # Match before -k/-m deselection. A bare file may legitimately
                # collect no items (e.g. a module-level skip). An absent explicit
                # item, however, must stop the run before a sibling can execute.
                missing = {s for s in self.literal_selectors if "::" in s}
                for item in items:
                    missing.discard(item.nodeid)
                    missing.difference_update(_nodeid_owners(item.nodeid))
                if missing and not self.collection_errors:
                    raise pytest.UsageError(*(f"not found: {s}" for s in sorted(missing)))
            return (yield)

    worker_plugin = _CollectionPlugin(root_str, root_lower, pytest.Module)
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
    def make_tracer():
        return _trace_support()._WorkerTracer(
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

    tracer = make_tracer() if capture_boot_trace else None
    early_boot_requires_restart = early_assets is not None and early_assets.merge_into(tracer)

    # Collect each file from the project root as pytest does before fixture
    # setup. Only a live session fixture can carry a directory across units.
    getcwd = os.getcwd
    session_cwds: dict[int, str] = {}
    session_patches: dict[int, list[Any]] = {}
    monkeypatch_type = pytest.MonkeyPatch

    class _FixtureTracePlugin:
        check_package_scope: frozenset[str] | None = None
        late_package_setup = False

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
                # An opaque hook can install a fixture during collection. At
                # this point replaying the package could repeat completed tests.
                # Let pytest own this setup and teardown, and report the risk
                # separately from the test outcome, even under -W error.
                self.late_package_setup = True
                worker_plugin.pytest_warning_recorded(
                    warnings.WarningMessage(
                        f"PyRN discovered package fixture {fixturedef.argname!r} after scheduling. "
                        "Setup may repeat in separate units. Declare its package scope in "
                        "conftest.py before collection to keep consumers together.",
                        pytest.PytestWarning, str(request.node.path), 0,
                    ),
                    "runtest", request.node.nodeid,
                )
            active_tr = _TRACE._ACTIVE_TRACER
            token = (
                active_tr.begin_fixture_setup(fixturedef, request=request)
                if active_tr is not None
                else None
            )
            is_session_scope = request.scope == "session"
            if is_session_scope:
                django_flush_state["session_setup_depth"] += 1
            sqlite_token = (
                sqlite_support._SQLITE_SESSION_SETUP.set(True)
                if sqlite_support is not None and is_session_scope
                else None
            )
            before_cwd = None
            if is_session_scope:
                with contextlib.suppress(OSError):
                    before_cwd = getcwd()
            try:
                outcome = yield
                if capture_boot_trace and is_session_scope and outcome.excinfo is None:
                    patches = _state._fixture_patches(outcome.get_result(), monkeypatch_type)
                    if patches:
                        patch_key = id(fixturedef)
                        session_patches[patch_key] = patches
                        request.addfinalizer(lambda: session_patches.pop(patch_key, None))
                if before_cwd is not None and outcome.excinfo is None:
                    with contextlib.suppress(OSError):
                        after_cwd = getcwd()
                        if after_cwd != before_cwd:
                            # A parametrized fixture can finish before the session.
                            key = id(fixturedef)
                            session_cwds[key] = after_cwd
                            request.addfinalizer(lambda: session_cwds.pop(key, None))
            finally:
                if is_session_scope:
                    django_flush_state["session_setup_depth"] = max(
                        0, django_flush_state["session_setup_depth"] - 1
                    )
                if sqlite_token is not None:
                    sqlite_support._SQLITE_SESSION_SETUP.reset(sqlite_token)
                if active_tr is not None and token is not None:
                    active_tr.end_fixture_setup(fixturedef, token, request=request)

        @pytest.hookimpl(tryfirst=True)
        def pytest_runtest_teardown(self, item: Any) -> None:
            active_tr = _TRACE._ACTIVE_TRACER
            merge_active = getattr(active_tr, "merge_active_fixture_defs", None)
            if callable(merge_active):
                merge_active(item)

    fixture_trace_plugin = _FixtureTracePlugin()

    def _observe_runtime_fixture_request(argname: str) -> None:
        if argname in _session._UNAMBIGUOUS_TRANSACTIONAL_DJANGO_FIXTURES or (
            argname == "live_server" and _session._django_runtime_active()
        ):
            django_flush_state["flushed"] = True

    try:
        import _pytest.fixtures as _pytest_fixtures

        _orig_get_active_fixturedef = getattr(
            _pytest_fixtures.FixtureRequest, "_get_active_fixturedef", None
        )
        if callable(_orig_get_active_fixturedef) and not getattr(
            _orig_get_active_fixturedef, "_pyrn_tracked", False
        ):

            def _tracked_get_active_fixturedef(self: Any, argname: str) -> Any:
                _observe_runtime_fixture_request(argname)
                fdef = _orig_get_active_fixturedef(self, argname)
                active_tr = _TRACE._ACTIVE_TRACER
                if active_tr is not None and active_tr._cached_fixture_caps:
                    active_tr.record_resolved_fixture(fdef)
                return fdef

            _tracked_get_active_fixturedef._pyrn_tracked = True  # type: ignore[attr-defined]
            _pytest_fixtures.FixtureRequest._get_active_fixturedef = _tracked_get_active_fixturedef  # type: ignore[method-assign]

        _orig_getfixturevalue = getattr(_pytest_fixtures.FixtureRequest, "getfixturevalue", None)
        if callable(_orig_getfixturevalue) and not getattr(
            _orig_getfixturevalue, "_pyrn_tracked", False
        ):

            def _tracked_getfixturevalue(self: Any, argname: str) -> Any:
                _observe_runtime_fixture_request(argname)
                return _orig_getfixturevalue(self, argname)

            _tracked_getfixturevalue._pyrn_tracked = True  # type: ignore[attr-defined]
            _pytest_fixtures.FixtureRequest.getfixturevalue = _tracked_getfixturevalue  # type: ignore[method-assign]
    except Exception:
        pass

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

    @pytest.fixture
    def no_cover() -> None:
        """Request the same call-phase exclusion as pytest.mark.no_cover."""

    testrun_uid: str | None = None
    uid_requested = False
    cache_used = False

    @pytest.fixture(scope="session", name="worker_id")
    def worker_id_fixture() -> str:
        return os.environ.get("PYTEST_XDIST_WORKER", "master")

    @pytest.fixture(scope="session", name="testrun_uid")
    def run_uid_fixture() -> str:
        nonlocal uid_requested
        uid_requested = True
        if tracer is not None:
            tracer._session_finalization_required = True
        if not testrun_uid:  # Standalone worker using the legacy protocol.
            import uuid
            return uuid.uuid4().hex
        return testrun_uid

    def _configure_cache(config: Any) -> None:
        # Keep pytest's own Cache and cache fixture, but not LFPlugin/NFPlugin.
        # Those would rewrite shared nodeids/lastfailed from partial collections.
        pm = config.pluginmanager
        provider = pm.getplugin("cacheprovider")
        if getattr(provider, "__name__", None) != "_pytest.cacheprovider":
            return

        if config.getoption("cacheclear"):
            raise pytest.UsageError(
                "--cache-clear cannot run safely on PyRN workers. "
                "Clear the pytest cache once with pytest before starting the run."
            )
        for option, flag in (
            ("cacheshow", "--cache-show"),
            ("lf", "--lf"),
            ("failedfirst", "--ff"),
            ("newfirst", "--nf"),
        ):
            if config.getoption(option, default=False):
                raise pytest.UsageError(
                    f"{flag} is not supported in worker passthrough arguments. "
                    "Use PyRN's own selection flags or run pytest directly."
                )

        class _WorkerCache(provider.Cache):
            # pytestconfig.cache and request.config.cache bypass the fixture.
            # Their contents are mutable, independent of PyRN's result cache.
            def _observe_use(self) -> None:
                nonlocal cache_used
                cache_used = True
                if tracer is not None:
                    tracer._session_finalization_required = True
                active = _TRACE._ACTIVE_TRACER
                if active is not None:
                    _TRACE._record_audit_taint(
                        active, active.active, active.collect_cap, "dynamic:pytest_cache"
                    )

            def get(self, key: str, default: Any) -> Any:
                self._observe_use()
                return super().get(key, default)

            def set(self, key: str, value: object) -> None:
                self._observe_use()
                super().set(key, value)

            def mkdir(self, name: str) -> Path:
                self._observe_use()
                return super().mkdir(name)

        pm.unregister(provider)
        config.cache = _WorkerCache.for_config(config, _ispytest=True)
        fixture_plugin = types.ModuleType("_pyrn_cacheprovider")
        fixture_plugin.cache = provider.cache
        pm.register(fixture_plugin, "cacheprovider")

    pytest_args: list[str] = [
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
        sanitized_addopts = _options._compute_sanitized_addopts_override(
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
                kept_env_tokens = _options._strip_conflicting_addopts(env_tokens)
                if kept_env_tokens != env_tokens:
                    os.environ["PYTEST_ADDOPTS"] = shlex.join(kept_env_tokens)
                    restored_env_addopts = True

    # Give pytest, initial conftests and test modules the caller's directory.
    os.chdir(invocation_dir)
    devnull_out = _DevNullStream()
    if capture_boot_trace:
        tracer.begin_boot_capture()
    try:
        with contextlib.redirect_stdout(devnull_out):
            boot_plugins: list[Any] = [worker_plugin, fixture_trace_plugin]
            try:
                py_config = _prepareconfig(pytest_args, plugins=boot_plugins)
            except Exception as exc:
                # Pytest can wrap an import-time warning in PluginImportFailure.
                # Keep the cause visible even in a bounded worker stderr tail.
                if isinstance(exc.__cause__, Warning):
                    cause = exc.__cause__
                    raise RuntimeError(f"{type(cause).__name__}: {cause}") from exc
                raise
            _configure_cache(py_config)
            restore_xdist, restore_no_cover = _options._restore_suppressed_markers(
                py_config, extra_pytest_args, orig_env_addopts, configured_plugins
            )
            if restore_xdist:
                identities = types.ModuleType("_pyrn_xdist_identity")
                identities.worker_id = worker_id_fixture
                identities.testrun_uid = run_uid_fixture
                py_config.pluginmanager.register(identities, "pyrn-xdist-identity")
                if tracer is not None:
                    tracer.tainted_fixtures |= {"worker_id", "testrun_uid"}
            if tracer is not None and getattr(py_config, "cache", None) is not None:
                tracer.tainted_fixtures |= {"cache"}
            if restore_no_cover:
                cover_plugin = types.ModuleType("_pyrn_no_cover")
                cover_plugin.no_cover = no_cover
                cover_plugin.pytest_runtest_call = _NoCoverHook().pytest_runtest_call
                worker_plugin.no_cover_plugin = cover_plugin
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
    finally:
        if capture_boot_trace:
            tracer.end_boot_capture()
        if restored_env_addopts:
            os.environ["PYTEST_ADDOPTS"] = orig_env_addopts  # type: ignore[assignment]
    _ensure_django_flush_hooks()

    def _record_session_finalization_requirement() -> None:
        nonlocal finalize_cov_on_shutdown
        trusted_pytest_dir, trusted_site_dirs = _get_trusted_dirs()
        required = bool(
            uid_requested
            or cache_used
            or py_config.getoption("stepwise", default=False)
            or _session._requires_session_finalization(
                py_config, trusted_pytest_dir, trusted_site_dirs, root_str, root_lower,
            )
        )
        if tracer is not None:
            tracer._session_finalization_required = required
        if required:
            # An apparently disabled plugin can still change session results
            # during fixture teardown. Finish the session before accepting them.
            if active_cov is not None and not continuous_cold_cov:
                finalize_cov_on_shutdown = True
            chan.send({"event": "session_finalization_required"})

    if tracer is not None:
        _boot_trusted_pytest, _boot_trusted_site = _get_trusted_dirs()
        tracer._session_finalization_required = bool(
            py_config.getoption("stepwise", default=False)
            or _session._requires_session_finalization(
                py_config, _boot_trusted_pytest, _boot_trusted_site, root_str, root_lower,
            )
        )

    # Preserve marker/keyword expressions loaded from project addopts or extra_pytest_args
    # when per-unit commands omit explicit CLI `-m`/`-k`.
    default_markexpr: str = (
        "" if initial_markers else str(getattr(py_config.option, "markexpr", "") or "")
    )
    default_keyword: str = str(getattr(py_config.option, "keyword", "") or "")

    plugin_manager = py_config.pluginmanager
    # Conftest modules survive requests. Include both the startup seed and
    # conftests registered later during incremental collection.
    conftest_state = {
        plugin: _state._conftest_state(plugin, project_root)
        for plugin in getattr(plugin_manager, "_conftest_plugins", ())
    } if capture_boot_trace else {}
    baseline_plugins: set[int] = {id(p) for p in plugin_manager.get_plugins()}
    saw_dynamic_plugin_register = False
    trace_for_seed_only = False
    boot_enumerated_env = (
        tracer is not None and tracer.tool_id is not None and _TRACE._AUDIT_HOOK_INSTALLED
        and "dynamic:environ_iter" in tracer._boot_collect_cap.taint_reasons
    )
    trace_enabled = False
    orig_pm_register = plugin_manager.register
    orig_pm_unregister = plugin_manager.unregister

    def _stop_seed_trace() -> None:
        nonlocal trace_enabled
        trace_enabled = False
        tracer.untraced_imports_occurred = True
        tracer.uninstall()

    def _plugin_changed() -> None:
        nonlocal saw_dynamic_plugin_register
        saw_dynamic_plugin_register = True
        if tracer is not None:
            tracer._dynamic_plugin_registered = True
        if (trace_for_seed_only and trace_enabled and tracer is not None
                and _TRACE._ACTIVE_TRACER is tracer):
            # A restored plugin cannot undo the veto. Tell the supervisor
            # before dropping any evidence, even if the current item crashes.
            chan.send({"event": "dynamic_plugin_registered"})
            _stop_seed_trace()

    def _tracked_pm_unregister(plugin: Any = None, name: str | None = None) -> Any:
        removed = orig_pm_unregister(plugin=plugin, name=name)
        if removed is not None and id(removed) in baseline_plugins:
            _plugin_changed()
        return removed

    def _tracked_pm_register(plugin: Any, name: str | None = None) -> Any:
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
        if not is_repo_conftest:
            _plugin_changed()
        result = orig_pm_register(plugin, name=name)
        if is_repo_conftest and capture_boot_trace and plugin not in conftest_state:
            conftest_state[plugin] = _state._conftest_state(plugin, project_root)
        return result

    plugin_manager.register = _tracked_pm_register  # type: ignore[method-assign]
    plugin_manager.unregister = _tracked_pm_unregister  # type: ignore[method-assign]

    def _has_dynamic_plugin_registered() -> bool:
        if saw_dynamic_plugin_register:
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
    keepalive_sentinel = _session._make_keepalive_item(session)
    saved_session_fdefs: dict[tuple[str, str], list[Any]] = {}
    _session._install_session_fixture_preserver(session, saved_session_fdefs)
    cached_collection_hooks_key: Any = None
    cached_has_unverified_hooks: bool = True
    cov_save_count = 0
    cov_save_budget_ms = 0.0
    last_cov_save_t = time.perf_counter()
    boot_module_names: frozenset[str] = frozenset(sys.modules.keys())
    executed_test_modules: set[str] = set()
    mp_tracker = _state._MonkeyPatchLeakTracker()
    mp_tracker.install()

    # Baseline after pytest startup, including conftest defaults. Read CPython's
    # backing dict directly so this internal comparison adds no trace dependencies.
    boot_environ = os.environ
    boot_environb = getattr(os, "environb", None)
    env_data = getattr(boot_environ, "_data", None)
    boot_env = env_data.copy() if type(env_data) is dict else None
    _TRACE._UNSAFE_ENV_WRITE = False
    if capture_boot_trace and boot_env is not None:
        _TRACE._BOOT_ENV = (boot_environ, boot_environb, env_data, boot_env)

    # Pytest restores sys.stdout/stderr between phases, but reuses the same
    # global capture files. Check those too, excluding short-lived capsys files.
    capture_manager = py_config.pluginmanager.getplugin("capturemanager")
    global_capture = getattr(capture_manager, "_global_capturing", None)
    output_streams = [
        stream
        for stream in (
            sys.__stdout__, sys.__stderr__, sys.stdout, sys.stderr,
            getattr(getattr(global_capture, "out", None), "tmpfile", None),
            getattr(getattr(global_capture, "err", None), "tmpfile", None),
        )
        if isinstance(stream, io.IOBase) and not stream.closed
    ]

    def output_closed() -> bool:
        try:
            return any(stream.closed for stream in output_streams)
        except (OSError, ValueError):
            # A detached buffer can no longer report its closed state.
            return True

    pytest_bindings = (vars(session).copy(), vars(py_config).copy()) if capture_boot_trace else None
    boot_ms = round((time.perf_counter() - t_boot0) * 1000.0, 3)

    chan = _JsonChannel(host, port)
    hello: dict[str, Any] = {
        "event": "hello",
        "independent_conftests": _session._independent_conftests(session, initial_plugins, root_str, root_lower),
        "auth_token": auth_token,
        "worker_id": worker_id,
        "pid": os.getpid(),
        "lane": lane,
        "boot_ms": boot_ms,
        "reflect_lines_loaded": boot_reflect_lines_loaded,
        "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK if _TRACE._AUDIT_HOOK_INSTALLED else None,
    }
    # Leave room for the rest of Hello under the supervisor's 64 KiB limit.
    # Omitting the field tells the daemon to recycle this worker before reuse.
    # Retained early data reads have no per-request version proof in the daemon.
    retained = tracer._retained_collection_cap if tracer is not None else None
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
            if cmd == "stop_seed_trace":
                # The previous unit either peeked at this command or finished
                # first. Never apply a late veto to a subsequent unit.
                continue
            if cmd == "ping":
                chan.send({
                    "event": "pong",
                    "worker_id": worker_id,
                    "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK if _TRACE._AUDIT_HOOK_INSTALLED else None,
                })
                continue
            if cmd == "shutdown":
                break
            if cmd == "invalidate":
                if output_closed():
                    recycle_reason = "worker restart required: output stream closed"
                    break
                if session_cwds:
                    recycle_reason = "worker restart required: session fixture changed directory"
                    break
                # Native wrappers can hold a cached value after its observed
                # inputs change, even when checkout modules are invalidated.
                if tracer is not None and tracer._calls.requires_restart:
                    recycle_reason = "worker restart required: a dependency can retain observed inputs"
                    break
                # Plugin objects survive the normal reset between daemon requests.
                if retained.read_assets or retained.listed_dirs or retained.taint_reasons:
                    recycle_reason = "worker restart required: a collection hook read checkout data"
                    break
                inv_paths = msg.get("changed_paths") or []
                if inv_paths:
                    worker_prior_non_static_files = True
                    if _state._invalidate_changed_modules(inv_paths, project_root, session):
                        recycle_reason = (
                            "worker restart required: retained conftest depends on invalidated modules"
                        )
                        break
                    if tracer is not None:
                        tracer.on_invalidate(inv_paths)
                    cached_collection_hooks_key = None
                    if any(Path(p).name == "conftest.py" for p in inv_paths):
                        saved_session_fdefs.clear()
                if _django_is_configured():
                    _django_support()._reset_django_runtime_state(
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
                # Rebuild a dirty session instead of rewriting the environment
                # underneath live fixtures or keeping imports derived from a leak.
                if (
                    _TRACE._UNSAFE_ENV_WRITE
                    or os.environ is not boot_environ
                    or getattr(os, "environb", None) is not boot_environb
                    or getattr(boot_environ, "_data", None) is not env_data
                    or boot_env is None
                    or env_data != boot_env
                ):
                    recycle_reason = "worker restart required: process environment changed"
                    break
                if pytest_bindings is not None and _state._pytest_bindings_changed(session, pytest_bindings):
                    recycle_reason = "worker restart required: retained pytest attributes changed"
                    break
                if any(
                    not _state._matches_conftest_state(plugin, baseline, project_root, session_patches)
                    for plugin, baseline in conftest_state.items()
                ):
                    recycle_reason = "worker restart required: retained conftest state changed"
                    break
                executed_test_modules.clear()
                session_exited = None
                session.items = []
                session.testsfailed = 0
                # Session's public setters deliberately reject clearing a stop.
                session._shouldstop = False
                session._shouldfail = False
                worker_had_failures = False
                worker_had_collect_errors = False
                finalize_cov_on_shutdown = False
                if tracer is not None:
                    tracer._session_finalization_required = bool(
                        uid_requested
                        or cache_used
                        or py_config.getoption("stepwise", default=False)
                    )
                chan.send({
                    "event": "invalidated",
                    "worker_id": worker_id,
                    "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                })
                continue
            if cmd != "run_unit":
                chan.send({"event": "worker_error", "message": f"unknown cmd: {cmd}"})
                continue

            worker_received_unit = True
            testrun_uid = msg.get("testrun_uid")
            allowed_roots = msg.get("check_package_scope")
            fixture_trace_plugin.check_package_scope = (
                frozenset(allowed_roots) if allowed_roots is not None else None
            )
            fixture_trace_plugin.late_package_setup = False
            unit_id: str = msg["unit_id"]
            paths: list[str] = msg["paths"]
            markers: str | None = msg.get("markers")
            keyword: str | None = msg.get("keyword")
            shard_index: int = int(msg.get("shard_index", 0))
            shard_total: int = int(msg.get("shard_total", 1))
            full_inventory = bool(msg.get("full_inventory"))
            collection_nodeids: dict[str, list[str]] = msg.get("collection_nodeids") or {}
            worker_plugin.collection_wrappers = msg.get("collection_wrappers") or {}
            explicit_nodeids: list[str] | None = msg.get("explicit_nodeids")
            exclude_nodeids: list[str] | None = msg.get("exclude_nodeids")
            changed_paths: list[str] = msg.get("changed_paths") or []
            trace_enabled = bool(msg.get("trace", False))
            trace_for_seed_only = msg.get("trace_for_seed_only") is True
            poll_seed_veto = (
                trace_for_seed_only and msg.get("poll_seed_veto") is True
                and not msg.get("inventory_splits")
            )
            trace_granularity: str = str(msg.get("trace_granularity") or "file")
            trace_symbols: bool = bool(msg.get("trace_symbols", True))
            unit_reflect_lines: Any = msg.get("reflect_symbol_lines")
            unit_cov_file: str | None = msg.get("cov_data_file")
            unit_cov_source: list[str] = _options._normalize_cov_list(msg.get("cov_source"))
            unit_cov_include: list[str] = _options._normalize_cov_list(msg.get("cov_include"))
            unit_cov_omit: list[str] = _options._normalize_cov_list(msg.get("cov_omit"))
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

            # Keep collection independent of prior tests. A missing directory
            # must fail rather than silently executing in some other location.
            os.chdir(invocation_dir)

            if (
                session_exited is not None
                or getattr(session, "shouldstop", False)
                or getattr(session, "shouldfail", False)
            ):
                chan.send(
                    {
                        "event": "unit_collected",
                        "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                        "unit_id": unit_id,
                        "nodeids": [],
                        "deselected": 0,
                        "collect_ms": 0.0,
                    }
                )
                send_completion(
                    {
                        "event": "unit_done",
                        "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                        "unit_id": unit_id,
                        "db_setup_ms": 0.0,
                        "db_template_hit": False,
                        "db_template_hits": 0,
                    }
                )
                continue

            if changed_paths:
                if _state._invalidate_changed_modules(changed_paths, project_root, session):
                    recycle_reason = (
                        "worker restart required: retained conftest depends on invalidated modules"
                    )
                    break
                if tracer is not None:
                    tracer.on_invalidate(changed_paths)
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
                        active_cov = _options._create_coverage_controller(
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
            _session._prepare_fixturemanager_for_unit(session, py_config, saved_session_fdefs)
            db_before_ms = float(db_stats["db_setup_ms"])
            hits_before = int(db_stats["db_template_hits"])

            # A startup enumeration is inherited by every test here. No
            # individual test on this worker can produce a reusable result.
            # Keep an explicit opaque record for each item so later impact
            # selection still checks it, including on a clean Git diff.
            omit_seed_observations = (
                trace_enabled and trace_for_seed_only and boot_enumerated_env and not collect_only
            )
            if omit_seed_observations:
                trace_enabled = False

            if trace_enabled:
                if tracer is None:
                    # A late tracing request can observe this unit, but no
                    # result can attest to imports from its unobserved boot.
                    tracer = make_tracer()
                    tracer.untraced_imports_occurred = True
                    retained = tracer._retained_collection_cap
                tracer.resume(
                    granularity=trace_granularity,
                    capture_symbols=trace_symbols,
                    reflect_symbol_lines=unit_reflect_lines,
                )
                tracer.begin_collect()
            elif tracer is not None:
                if trace_for_seed_only:
                    # Another worker vetoed storage. Pausing alone still
                    # dispatches every previously armed monitoring callback.
                    tracer.uninstall()
                else:
                    tracer.pause()
                tracer.untraced_imports_occurred = True
                # Cold workers use the same trace flag for boot and every unit.
                # A daemon can observe collection reads without enabling test tracing.
                if capture_boot_trace and not trace_for_seed_only:
                    _TRACE._COLLECTION_ASSET_OBSERVER = tracer

            t_col0 = time.perf_counter()
            # Even an empty selection (no perform_collect call) replaces the
            # previous inventory, e.g. when retrying a subset on this worker.
            session.items = []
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
                    # Let pytest scope the hook to this path. pytest 8.4 wraps
                    # the caller to translate legacy path arguments.
                    from inspect import unwrap

                    hook_caller = unwrap(session.gethookproxy(abs_p).pytest_collect_file)
                    return any(
                        getattr(h, "plugin_name", "") not in ("python", "doctest")
                        for h in hook_caller.get_hookimpls()
                    )
                except Exception:
                    return False

            current_paths: list[str] = list(paths)
            try:
                directory_args = None
                if full_inventory and not collection_nodeids and current_paths:
                    directory_args = worker_plugin.inventory_directories(
                        current_paths, explicit_init_paths_list or [], py_config,
                        project_root, invocation_dir, speculative_custom_set,
                    )
                worker_plugin.directory_inventory = directory_args is not None
                if directory_args is None and explicit_init_paths_list is not None and current_paths:
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        _session._catch_warnings_context(py_config, py_config.hook, "collect", None),
                    ):
                        current_paths = _session._filter_ignored_collect_paths(
                            current_paths,
                            explicit_init_paths_list,
                            session,
                            py_config,
                            project_root,
                        )
                if directory_args is None:
                    worker_plugin.set_collect_targets(current_paths, project_root)
                while current_paths:
                    try:
                        with (
                            contextlib.redirect_stdout(io.StringIO()),
                            _session._catch_warnings_context(py_config, py_config.hook, "collect", None),
                        ):
                            # The scheduler always sends project-relative paths.
                            # Pytest resolves relative arguments from invocation_params.dir.
                            collect_args = current_paths
                            worker_plugin.literal_selectors = None
                            if invocation_dir != project_root:
                                collect_args = [str(project_root / p) for p in current_paths]
                            if directory_args is not None:
                                collect_args = directory_args
                            elif any("[" in p for p in collect_args) or any(
                                p.endswith(".py") and p in speculative_custom_set for p in current_paths
                            ):
                                # Passing a speculative source file explicitly
                                # would force pytest's built-in Python collector
                                # to import it even when no custom hook accepts it.
                                # pytest reserves '[' for parametrized selectors.
                                # Start at a literal ancestor. The ignore hook
                                # above still restricts traversal to this unit.
                                collect_args = [os.path.relpath(project_root, invocation_dir)]
                                if collection_nodeids:
                                    worker_plugin.literal_selectors = {
                                        target
                                        for rel in current_paths
                                        for target in collection_nodeids.get(rel, (rel,))
                                    }
                            elif collection_nodeids:
                                # Let pytest select the requested items before collection
                                # hooks run. Execution filters (including individual
                                # retries) must not shrink the original hook inventory.
                                # Rewrite only the file part of a parametrized selector.
                                collect_args = [
                                    path + target[len(rel):]
                                    for rel, path in zip(current_paths, collect_args, strict=True)
                                    for target in collection_nodeids.get(rel, (rel,))
                                ]
                            collected = list(
                                session.perform_collect(args=collect_args, genitems=True)
                            )
                        items = collected
                        break
                    except pytest.UsageError as exc:
                        # Only recover when Rust directory discovery marked the failing non-`.py`
                        # path as a speculative custom-collector candidate (`speculative_custom_paths`)
                        # and its custom `pytest_collect_file` hook returned `None` at runtime.
                        # Explicit file targets keep pytest's `UsageError` collection failure.
                        err_tuple = exc.args
                        if collection_nodeids and worker_plugin.collection_skips:
                            # A skipped module has no collector for an explicit
                            # item. Preserve the usage error without inventing a
                            # second failed case in JUnit for the same module.
                            skipped = {
                                _extract_not_found_target_norm(f"not found: {target}"): target
                                for path in worker_plugin.collection_skips
                                for target in collection_nodeids.get(path, ())
                            }
                            remaining = []
                            for message in err_tuple:
                                target = skipped.get(_extract_not_found_target_norm(message))
                                if target is None:
                                    remaining.append(message)
                                else:
                                    worker_plugin.collection_errors.append(f"ERROR: not found: {target}")
                            if not remaining:
                                break
                            if len(remaining) < len(err_tuple):
                                collect_error = f"UsageError: {pytest.UsageError(*remaining)}"
                                break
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
                        if directory_args is None and all_recoverable and matched_uncollected:
                            worker_plugin.reset_unit()
                            current_paths = [
                                p for p in current_paths if p not in matched_uncollected
                            ]
                            worker_plugin.set_collect_targets(current_paths, project_root)
                            _session._prepare_fixturemanager_for_unit(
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
                worker_plugin.literal_selectors = None
                worker_plugin.directory_inventory = False
                worker_plugin.clear_collect_targets()
                if trace_enabled:
                    tracer.end_collect()
                elif capture_boot_trace:
                    _TRACE._COLLECTION_ASSET_OBSERVER = None
            collect_ms = round((time.perf_counter() - t_col0) * 1000.0, 3)

            _record_session_finalization_requirement()

            if collect_error or worker_plugin.collection_errors:
                if tracer is not None:
                    tracer.pause()
                if active_cov is not None and cov_running:
                    with contextlib.suppress(Exception):
                        if not continuous_cold_cov:
                            active_cov.stop()
                            active_cov.save()
                            cov_running = False
                        else:
                            _options._checkpoint_coverage_fast(active_cov)
                worker_had_collect_errors = True
                worker_prior_non_static_files = True
                # One pytest CollectReport per failed collector, even when
                # several modules share a worker or a full hook inventory.
                errors = list(worker_plugin.collection_errors)
                if collect_error:
                    errors.append(f"{','.join(paths)}: {collect_error}")
                err_payload: dict[str, Any] = {
                    "event": "unit_collect_error",
                    "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                    "unit_id": unit_id,
                    "collect_ms": collect_ms,
                    "error": errors[0],
                    "additional_errors": errors[1:],
                }
                if worker_plugin.collection_skips and shard_index == 0:
                    err_payload["collection_skips"] = worker_plugin.collection_skips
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
            if dynamic_plugin_registered and tracer is not None:
                tracer._dynamic_plugin_registered = True
            if dynamic_plugin_registered and trace_for_seed_only and trace_enabled:
                _plugin_changed()
            if trace_for_seed_only and trace_enabled and _TRACE._UNVERIFIED_AUDIT_CALLBACK:
                _stop_seed_trace()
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
                    has_unverified_hooks = _session._has_unverified_collection_hooks(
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
                and not omit_seed_observations
                and _TRACE._AUDIT_HOOK_INSTALLED
                and not _TRACE._UNVERIFIED_AUDIT_CALLBACK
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
                        or _TRACE._UNVERIFIED_DIRECTORY_PATH_TAINT in capture.taint_reasons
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
                items = [it for it in items if _matches_nodeid(it.nodeid, wanted)]
                reported_deselected = (
                    sum(
                        1
                        for nid in worker_plugin.deselected_nodeids
                        if _matches_nodeid(nid, wanted) and not (exclude_nodeids and _is_excluded(nid))
                    )
                    if shard_index == 0
                    else 0
                )
            else:
                reported_deselected = worker_plugin.deselected_count if shard_index == 0 else 0

            inventory = None
            inventory_splits = msg.get("inventory_splits")
            if inventory_splits is not None:
                # Index the finished session once. Only the execution list is
                # partitioned; hooks and tests retain the complete session.items.
                inventory = _session._Inventory(
                    items, paths, msg["shard_positions"], inventory_splits, root_str, root_lower,
                )
                if fixture_trace_plugin.check_package_scope is not None:
                    fixture_trace_plugin.check_package_scope |= inventory.package_roots
                items = inventory.pull(
                    chan,
                    unit_id,
                    first=True,
                    flushed_django_db=django_flush_state["flushed"],
                )
            elif shard_total > 1 and explicit_nodeids is None:
                items = _session._select_shard(items, shard_index, shard_total, msg.get("shard_positions"))

            if (
                not collect_only
                and django_flush_state["flushed"]
                and items
                and _session._items_need_unflushed_django_db(items)
            ):
                if tracer is not None:
                    tracer.pause()
                if active_cov is not None and cov_running:
                    with contextlib.suppress(Exception):
                        if not continuous_cold_cov:
                            active_cov.stop()
                            active_cov.save()
                            cov_running = False
                        else:
                            _options._checkpoint_coverage_fast(active_cov)
                worker_plugin._pending_warnings.clear()
                worker_plugin._dropped_warnings = 0
                reject_payload: dict[str, Any] = {
                    "event": "unit_needs_clean_django_worker",
                    "unit_id": unit_id,
                    "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                }
                if inventory is not None:
                    reject_payload["rejected_jobs"] = inventory.last_pulled_jobs
                chan.send(reject_payload)
                items.clear()
                collected.clear()
                if not full_inventory:
                    session.items = []
                worker_plugin._collectors_by_nodeid.clear()
                if inventory is not None:
                    send_completion(
                        {
                            "event": "unit_done",
                            "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                            "unit_id": unit_id,
                            "db_setup_ms": 0.0,
                            "db_template_hit": False,
                            "db_template_hits": 0,
                            "flushed_django_db": True,
                        }
                    )
                continue

            unit_collected_payload: dict[str, Any] = {
                "event": "unit_collected",
                "inventory_digest": inventory.digest if inventory is not None else None,
                "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                "unit_id": unit_id,
                "nodeids": [it.nodeid for it in items],
                "deselected": reported_deselected,
                "collect_ms": collect_ms,
            }
            if worker_plugin.collection_skips and shard_index == 0:
                unit_collected_payload["collection_skips"] = worker_plugin.collection_skips
            if empty_files:
                unit_collected_payload["empty_files"] = empty_files
            if zero_test_files:
                unit_collected_payload["zero_test_files"] = zero_test_files
            if dynamic_plugin_registered:
                unit_collected_payload["dynamic_plugin_registered"] = True
            chan.send(unit_collected_payload)

            if collect_only:
                if tracer is not None:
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
                if not full_inventory:
                    session.items = []
                worker_plugin._collectors_by_nodeid.clear()
                done_co_payload: dict[str, Any] = {
                    "event": "unit_done",
                    "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                    "unit_id": unit_id,
                    "db_setup_ms": 0.0,
                    "db_template_hit": False,
                    "db_template_hits": 0,
                }
                if _has_dynamic_plugin_registered():
                    done_co_payload["dynamic_plugin_registered"] = True
                send_completion(done_co_payload)
                continue

            if session_cwds:
                try:
                    os.chdir(next(reversed(session_cwds.values())))
                except OSError as exc:
                    send_completion({
                        "event": "worker_error",
                        "message": f"cannot restore session fixture working directory: {exc}",
                    })
                    continue
            total_items = len(items)
            unit_failures = 0
            interrupted = None
            unit_teardown_error: str | None = None
            closed_output = False
            last_maybe_cacheable_idx = -1
            can_suspend_tainted_tail = (
                trace_enabled
                and inventory is None
                and tracer is not None
                and (trace_for_seed_only or tracer._suspend_tainted_tail)
            )
            if can_suspend_tainted_tail:
                t_markers = tracer.tainted_markers
                t_fixtures = tracer.tainted_fixtures
                for j in range(total_items - 1, -1, -1):
                    cand = items[j]
                    if not (
                        any(m.name in t_markers for m in cand.iter_markers())
                        or any(f in t_fixtures for f in getattr(cand, "fixturenames", ()))
                    ):
                        last_maybe_cacheable_idx = j
                        break
            _ensure_django_flush_hooks()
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

                    if trace_enabled and (
                        (trace_for_seed_only and _TRACE._UNVERIFIED_AUDIT_CALLBACK)
                        or (poll_seed_veto and chan.seed_veto_pending())
                    ):
                        _stop_seed_trace()
                    observe_item = (
                        trace_enabled
                        and not closed_output
                        and not (tracer is not None and tracer._skip_monitoring)
                    )
                    if observe_item:
                        allow_taint_suspend = (
                            can_suspend_tainted_tail and idx >= last_maybe_cacheable_idx
                        )
                        tracer.begin_test(item, allow_taint_suspend=allow_taint_suspend)

                    aborted_by_exit = False
                    prev_testsfailed = getattr(session, "testsfailed", 0)
                    nextitem = items[idx + 1] if idx + 1 < total_items else keepalive_sentinel
                    try:
                        if closed_output:
                            # Splitting this unit could repeat a shared fixture. Account for
                            # each collected item without running it under broken capture.
                            res = {
                                "outcome": "error",
                                "setup_ms": 0.0,
                                "call_ms": 0.0,
                                "teardown_ms": 0.0,
                                "fast_path": False,
                                "longrepr": "Not run because a previous test closed a worker stdout or stderr stream",
                            }
                        else:
                            res = _session._run_full_pytest_item(item, nextitem, worker_plugin)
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
                            "fast_path": False,
                            "longrepr": f"Exit: {exit_msg}" if exit_msg else "Exit",
                        }
                        aborted_by_exit = True
                    if not closed_output and _session._item_uses_transactional_django_db(item):
                        django_flush_state["flushed"] = True

                    # A skip or expected failure can mask a broken output stream
                    # just as a passing test can when capture is disabled.
                    closed_output = closed_output or output_closed()
                    if closed_output and res["outcome"] not in ("failed", "error"):
                        res["outcome"] = "error"
                        res["longrepr"] = "Test closed a worker stdout or stderr stream"
                    # pytest checks both flags after the runtest protocol. A
                    # plugin can stop after a passing item, even at the end
                    # of an assignment. Do not publish a pass for that item.
                    if not aborted_by_exit and res["outcome"] not in ("failed", "error"):
                        if session.shouldfail:
                            res["outcome"] = "failed"
                            res["longrepr"] = f"pytest session failed: {session.shouldfail}"
                        elif session.shouldstop:
                            interrupted = f"pytest session interrupted: {session.shouldstop}"
                            worker_had_failures = True
                    # A fixture may have disabled cache-only tracing mid-item.
                    observe_item = observe_item and trace_enabled
                    if observe_item and fixture_trace_plugin.late_package_setup:
                        # Subsequent items may reuse this fixture without a new setup hook.
                        _TRACE._record_audit_taint(
                            tracer, tracer.active, tracer.collect_cap, "dynamic:late_package_scope"
                        )
                    trace_rec = tracer.end_test(res["outcome"]) if observe_item else None
                    if omit_seed_observations:
                        boot = tracer._boot_collect_cap
                        trace_rec = {
                            "nodeid": item.nodeid,
                            "file_path": _normalize_repo_rel(item.path, root_str, root_lower)
                            or str(item.path).replace("\\", "/"),
                            "outcome": res["outcome"],
                            "duration_ms": res["setup_ms"] + res["call_ms"] + res["teardown_ms"],
                            "taint_reasons": sorted(boot.taint_reasons | {"dynamic:seed_trace_omitted"}),
                            "call_monitoring_skipped": True,
                        }
                    if interrupted is not None:
                        trace_rec = None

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
                                _options._checkpoint_coverage_fast(active_cov)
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
                        # (e.g. pytest.exit) so --maxfail counts each failure exactly once.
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
                    if inventory is not None and not inventory.final and idx + 1 == total_items:
                        # The last item already tore down this job's fixtures.
                        # Append to the execution list consumed by enumerate,
                        # without repeating collection or resetting the session.
                        more = inventory.pull(
                            chan,
                            unit_id,
                            first=False,
                            flushed_django_db=django_flush_state["flushed"],
                        )
                        if (
                            django_flush_state["flushed"]
                            and more
                            and _session._items_need_unflushed_django_db(more)
                        ):
                            chan.send(
                                {
                                    "event": "unit_needs_clean_django_worker",
                                    "unit_id": unit_id,
                                    "rejected_jobs": inventory.last_pulled_jobs,
                                    "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                                }
                            )
                            inventory.final = True
                            break
                        chan.send({
                            "event": "unit_collected",
                            "unit_id": unit_id,
                            "inventory_digest": inventory.digest,
                            "nodeids": [it.nodeid for it in more],
                            "deselected": 0,
                            "collect_ms": 0.0,
                            "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                        })
                        items.extend(more)
                        total_items = len(items)
                        del more
            finally:
                inventory = None
                if tracer is not None:
                    tracer.pause()
                with contextlib.suppress(OSError):
                    os.chdir(next(reversed(session_cwds.values()), invocation_dir))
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
                            _options._checkpoint_coverage_fast(active_cov)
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
                # The execution lists above are copies. Keep pytest's original
                # inventory, including other workers' items, for session-scoped
                # finalizers and pytest_sessionfinish until the next request.
                if not full_inventory:
                    session.items = []
                worker_plugin._collectors_by_nodeid.clear()

            if sqlite_support is not None:
                sqlite_support._reset_sqlite_from_template_if_active(sqlite_template_path)

            if not closed_output and output_closed():
                closed_output = True
                worker_had_failures = True
                unit_teardown_error = (
                    unit_teardown_error or "Unit teardown closed a worker stdout or stderr stream"
                )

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
            _record_session_finalization_requirement()
            if interrupted is not None:
                send_completion({"event": "worker_error", "message": interrupted})
                continue
            done_payload: dict[str, Any] = {
                "event": "unit_done",
                "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
                "unit_id": unit_id,
                "db_setup_ms": db_delta_ms,
                "db_template_hit": hits_delta > 0,
                "db_template_hits": hits_delta,
                "output_closed": closed_output,
            }
            if trace_enabled and not tracer._skip_monitoring:
                done_payload["trace_backend"] = tracer.backend
                if tracer.collection_reflections:
                    done_payload["collected_shared_reflection"] = True
                    owners = worker_plugin.reflection_owners(tracer.collection_reflections)
                    if owners:
                        done_payload["collection_reflection_paths"] = owners
            if tracer is not None and tracer._unit_suspended_monitoring:
                done_payload["untraced_monitoring_suspended"] = True
            if _has_dynamic_plugin_registered():
                done_payload["dynamic_plugin_registered"] = True
            if django_flush_state["flushed"]:
                done_payload["flushed_django_db"] = True
            send_completion(done_payload)
    finally:
        if tracer is not None:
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
                if session_cwds:
                    with contextlib.suppress(OSError):
                        os.chdir(next(reversed(session_cwds.values())))
                with _session._catch_warnings_context(py_config, py_config.hook, "config"):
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
                    os.chdir(invocation_dir)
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
        for stream in (sys.stdout, sys.stderr, sys.__stdout__, sys.__stderr__):
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.flush()
        with contextlib.suppress(OSError):
            chan.send({
                "event": "session_closed",
                "unverified_audit_callback": _TRACE._UNVERIFIED_AUDIT_CALLBACK,
            })
        chan.close()

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
