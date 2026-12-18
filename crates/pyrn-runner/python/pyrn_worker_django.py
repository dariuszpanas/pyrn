"""Lazy SQLite template and Django daemon support for the PyRN pytest worker."""

from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from contextvars import ContextVar
from pathlib import Path
from typing import Any, Callable, NamedTuple


class WorkerServices(NamedTuple):
    """Worker-owned trace and import state shared with this module."""

    without_active_tracer: Callable[[], Any]
    without_migration_call_monitoring: Callable[[], Any]
    env_get: Callable[[str], str | None]
    environment: Callable[[frozenset[str]], dict[str, str]]
    is_under_dir: Callable[[str, str], bool]
    safe_getattr: Callable[[Any, str], Any]
    normalize_repo_rel: Callable[[object, str, str], str | None]
    import_tokens: dict[int, frozenset[str]]


worker: WorkerServices


# ---------------------------------------------------------------------------
# SQLite template cloning (both `:memory:` AND file-backed fresh SQLite DBs)
# ---------------------------------------------------------------------------

_MAX_SQLITE_TEMPLATES = 8
_SQLITE_LOCK_STALE_NS = 60 * 1_000_000_000
_SQLITE_TEMPLATE_IGNORED_ENV_KEYS = frozenset(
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
    worker_id = worker.env_get("PYRN_WORKER_ID") or worker.env_get("RUNNER_PROTO_WORKER_ID")
    if not worker_id:
        return ()
    prefixes: list[str] = []
    for env_key in ("TMPDIR", "TEMP", "TMP"):
        raw = worker.env_get(env_key)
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
        worker.env_get("PYRN_WORKER_ID") or worker.env_get("RUNNER_PROTO_WORKER_ID") or ""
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
                    and worker.is_under_dir(os.path.abspath(mod_file), os.path.abspath(app_path))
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

    dsm = worker.env_get("DJANGO_SETTINGS_MODULE") or getattr(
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
        with worker.without_active_tracer():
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
            environment = worker.environment(_SQLITE_TEMPLATE_IGNORED_ENV_KEYS)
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
_SQLITE_SESSION_SETUP = ContextVar("pyrn_sqlite_session_setup", default=False)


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

        def create_without_template(allow_snapshot: list[bool] | None = None) -> str:
            previous_build = in_template_build[0]
            in_template_build[0] = True
            mig_state = [True]
            try:
                with worker.without_migration_call_monitoring() as mig_state:
                    return original_create_test_db(
                        self,
                        verbosity=verbosity,
                        autoclobber=autoclobber,
                        serialize=serialize,
                        keepdb=keepdb,
                    )
            finally:
                if allow_snapshot is not None:
                    allow_snapshot[0] = mig_state[0]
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

        def remember_snapshot() -> None:
            # Retain the template path for eviction protection. A session fixture
            # (e.g. django_db_setup) can seed the live DB *after* creation. Only
            # pytest-django should roll back or flush that DB between tests.
            reset_target = (
                self.connection.connection if is_mem and not _SQLITE_SESSION_SETUP.get() else None
            )
            reset_src = (
                _capture_in_memory_reset_source(reset_target) if reset_target is not None else None
            )
            self.connection._pyrn_sqlite_snapshot = (tpl, reset_target, reset_src)

        def try_clone_from_template() -> str | None:
            try:
                if not _is_nonempty_sqlite_file(tpl):
                    return None
                with worker.without_active_tracer():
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
                remember_snapshot()
                return test_database_name
            except Exception:
                # Fail safe: fall back to full original migration creation.
                return None

        cloned = try_clone_from_template()
        if cloned is not None:
            return cloned

        with worker.without_active_tracer():
            held_lock = _acquire_sqlite_template_lock(tpl)
        try:
            cloned = try_clone_from_template()
            if cloned is not None:
                return cloned

            allow_snapshot = [True]
            result = create_without_template(allow_snapshot)

            stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0
            stats["db_template_hit"] = False

            # Save snapshot atomically for subsequent workers and future runs, unless
            # a migration recorded a dynamic taint that template cloning would hide.
            if allow_snapshot[0]:
                try:
                    self.connection.ensure_connection()
                    if tpl == _qualified_sqlite_template(template_path, self.connection):
                        remember_snapshot()
                        with worker.without_active_tracer():
                            _snapshot_sqlite_connection(self.connection.connection, tpl)
                            _cleanup_stale_sqlite_templates(template_path, keep_path=tpl)
                except Exception:
                    pass

            return result
        finally:
            if held_lock is not None:
                with worker.without_active_tracer(), contextlib.suppress(OSError):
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
        with worker.without_active_tracer():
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
                with worker.without_active_tracer():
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

        with worker.without_active_tracer():
            held_lock = _acquire_sqlite_template_lock(tpl_migrate)
        try:
            if try_clone_migrate_template():
                return None

            in_template_build[0] = True
            mig_state = [True]
            try:
                with worker.without_migration_call_monitoring() as mig_state:
                    res = original_migrate_handle(self, *args, **options)
            finally:
                in_template_build[0] = False
            allow_migrate_snapshot = mig_state[0]

            stats["db_setup_ms"] += (time.perf_counter() - t0) * 1000.0

            # Atomically snapshot the freshly migrated file-backed SQLite DB unless
            # the migration recorded a dynamic taint that cloning would hide.
            if allow_migrate_snapshot:
                try:
                    if tpl_migrate != _qualified_sqlite_template(
                        template_path, conn, migrate_options=options
                    ):
                        return res
                    with worker.without_active_tracer():
                        if getattr(conn, "connection", None) is not None:
                            _snapshot_sqlite_connection(conn.connection, tpl_migrate)
                        elif db_path.is_file():
                            src_conn = sqlite3.connect(str(db_path))
                            try:
                                _snapshot_sqlite_connection(src_conn, tpl_migrate)
                            finally:
                                src_conn.close()
                        if _is_nonempty_sqlite_file(tpl_migrate):
                            _cleanup_stale_sqlite_templates(
                                template_path, keep_path=tpl_migrate
                            )
                except Exception:
                    pass

            return res
        finally:
            if held_lock is not None:
                with worker.without_active_tracer(), contextlib.suppress(OSError):
                    held_lock.unlink()

    MigrateCommand.handle = _patched_migrate_handle  # type: ignore[method-assign]
    MigrateCommand._pyrn_patched = True  # type: ignore[attr-defined]


def _install_django_flush_hooks(flush_state: dict[str, Any]) -> None:
    """Track runtime Django DB flushes (`flush` management command and `TransactionTestCase`)."""
    with contextlib.suppress(Exception):
        from django.core import management

        orig_call_command = getattr(management, "call_command", None)
        if callable(orig_call_command) and not getattr(
            orig_call_command, "_pyrn_flush_tracked", False
        ):

            def _tracked_call_command(command_name: Any, *args: Any, **options: Any) -> Any:
                is_flush = command_name == "flush" or (
                    getattr(type(command_name), "__module__", "")
                    == "django.core.management.commands.flush"
                )
                if is_flush and flush_state.get("session_setup_depth", 0) <= 0:
                    flush_state["flushed"] = True
                return orig_call_command(command_name, *args, **options)

            _tracked_call_command._pyrn_flush_tracked = True  # type: ignore[attr-defined]
            management.call_command = _tracked_call_command  # type: ignore[assignment]

    with contextlib.suppress(Exception):
        from django.core.management.commands.flush import Command as FlushCommand

        if not getattr(FlushCommand, "_pyrn_flush_tracked", False):
            orig_flush_handle = FlushCommand.handle

            def _tracked_flush_handle(self: Any, *args: Any, **options: Any) -> Any:
                if flush_state.get("session_setup_depth", 0) <= 0:
                    flush_state["flushed"] = True
                return orig_flush_handle(self, *args, **options)

            FlushCommand.handle = _tracked_flush_handle  # type: ignore[method-assign]
            FlushCommand._pyrn_flush_tracked = True  # type: ignore[attr-defined]

    with contextlib.suppress(Exception):
        from django.test.testcases import TransactionTestCase

        if not getattr(TransactionTestCase, "_pyrn_flush_tracked", False):
            orig_fixture_teardown = TransactionTestCase._fixture_teardown

            def _tracked_fixture_teardown(self: Any) -> Any:
                # `TestCase` overrides `_fixture_teardown` and rolls back atomics without
                # invoking `super()._fixture_teardown()` unless the DB lacks transactions,
                # so reaching `TransactionTestCase._fixture_teardown` always signals a flush.
                flush_state["flushed"] = True
                return orig_fixture_teardown(self)

            TransactionTestCase._fixture_teardown = _tracked_fixture_teardown  # type: ignore[method-assign]
            TransactionTestCase._pyrn_flush_tracked = True  # type: ignore[attr-defined]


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
            live_connection is None
            or conn.connection is not live_connection
            or tpl != _qualified_sqlite_template(template_path, conn)
        ):
            return
        if conn.vendor != "sqlite":
            return
        db_name = conn.settings_dict.get("NAME", "")
        if not conn.creation.is_in_memory_db(db_name):
            return
        with worker.without_active_tracer():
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


# ---------------------------------------------------------------------------
# Django daemon cleanup
# ---------------------------------------------------------------------------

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
        mod = worker.safe_getattr(val, "__module__")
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
        if _nodeid_matches_evicted(worker.safe_getattr(node, "nodeid")):
            return True
        cur = node
        for _ in range(16):
            if cur is None:
                break
            if type(cur).__name__ == "Module":
                cached_mod = getattr(cur, "__dict__", {}).get("_obj")
                cname = getattr(cached_mod, "__name__", None) if cached_mod is not None else None
                return isinstance(cname, str) and cname in evict_mods
            cur = worker.safe_getattr(cur, "parent")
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
                    _nodeid_matches_evicted(worker.safe_getattr(fd, "baseid"))
                    or _node_matches_evicted(worker.safe_getattr(fd, "node"))
                    or worker.safe_getattr(worker.safe_getattr(fd, "func"), "__module__") in evict_mods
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
                hmod = worker.safe_getattr(holder, "__module__")
                htmod = getattr(type(holder), "__module__", None)
                evict_holder = (isinstance(hmod, str) and hmod in evict_mods) or (
                    isinstance(htmod, str) and htmod in evict_mods
                )
            if evict_holder:
                with contextlib.suppress(Exception):
                    holder_seen.discard(holder)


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
            cur = worker.safe_getattr(cur, "parent")

    def _protect_fdef(fd: Any, node: Any = None) -> None:
        func = worker.safe_getattr(fd, "func")
        seen_funcs: set[int] = set()
        for _ in range(16):
            if func is None or id(func) in seen_funcs:
                break
            seen_funcs.add(id(func))
            fmod = worker.safe_getattr(func, "__module__")
            if isinstance(fmod, str) and fmod:
                protected_mods.add(fmod)
            func = worker.safe_getattr(func, "__wrapped__")
        baseid = worker.safe_getattr(fd, "baseid")
        if isinstance(baseid, str) and baseid:
            base_rel = baseid.replace("\\", "/").split("::", 1)[0]
            if base_rel:
                protected_rel_paths.add(base_rel.lower() if is_nt else base_rel)
        fnode = node if node is not None else worker.safe_getattr(fd, "node")
        if fnode is not None:
            _protect_collector_module(fnode)

    def _fdef_is_active(fd: Any) -> bool:
        return worker.safe_getattr(fd, "cached_result") is not None or bool(
            worker.safe_getattr(fd, "_finalizers")
        )

    stack = getattr(getattr(session, "_setupstate", None), "stack", None)
    if isinstance(stack, dict):
        for node, stack_val in list(stack.items()):
            nmod = worker.safe_getattr(node, "module")
            if nmod is not None and isinstance(getattr(nmod, "__name__", None), str):
                protected_mods.add(nmod.__name__)
            fins = stack_val[0] if isinstance(stack_val, tuple) and stack_val else ()
            for fin in fins or ():
                cur_fn: Any = fin
                for _ in range(8):
                    nxt_fn = worker.safe_getattr(cur_fn, "func")
                    if nxt_fn is None or nxt_fn is cur_fn:
                        break
                    cur_fn = nxt_fn
                owner = worker.safe_getattr(cur_fn, "__self__")
                if (
                    owner is not None
                    and worker.safe_getattr(owner, "scope") is not None
                    and worker.safe_getattr(owner, "func") is not None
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
                        if worker.safe_getattr(fd, "scope") == "session" and _fdef_is_active(fd):
                            _protect_fdef(fd, node)
        arg2defs = getattr(fm, "_arg2fixturedefs", None)
        if isinstance(arg2defs, dict):
            for fdefs in list(arg2defs.values()):
                for fd in fdefs or ():
                    if worker.safe_getattr(fd, "scope") == "session" and _fdef_is_active(fd):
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
        rel = worker.normalize_repo_rel(mfile, root_str, root_lower)
        if rel is None:
            if real_root_str is None:
                rr = os.path.realpath(root_str)
                if not rr.endswith(os.sep):
                    rr = rr + os.sep
                real_root_str = rr
                real_root_lower = rr.lower()
            rel = worker.normalize_repo_rel(os.path.realpath(mfile), real_root_str, real_root_lower)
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
                    vm = worker.safe_getattr(val, "__module__")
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
                    and worker.safe_getattr(val, "__module__") in evict_mods
                ) or getattr(vtype, "__module__", None) in evict_mods:
                    evict_sender_ids.add(id(val))
    _prune_evicted_django_signal_receivers(evict_mods, removed_models, evict_sender_ids)

    import importlib

    for mn in evict_mods:
        mobj = sys.modules.pop(mn, None)
        if mobj is not None:
            worker.import_tokens.pop(id(mobj), None)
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
    mp_tracker: Any = None,
) -> bool:
    """Reset in-process Django caches and evict executed test modules between daemon runs.

    Only clears local in-memory `LocMemCache` backends (never external Redis/Memcached/file/DB
    caches) and skips any test module referenced by a retained `conftest.py`, registered plugin,
    or live session fixture. When `mp_tracker` is supplied, orphaned `MonkeyPatch` leaks are
    unwound once immediately after test-module eviction (releasing `setUpClass` / module-global
    `MonkeyPatch` references while preserving strict global LIFO order) and before clearing Django
    caches and globals.
    """
    with worker.without_active_tracer():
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
