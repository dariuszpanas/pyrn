"""Restore monkeypatch state and invalidate retained imports across worker requests."""

from __future__ import annotations

import _thread
import contextlib
import os
import sys
from abc import ABCMeta
from collections import defaultdict, deque
from enum import EnumType
from pathlib import Path
from re import Pattern
from types import (
    BuiltinFunctionType,
    FunctionType,
    GenericAlias,
    GetSetDescriptorType,
    MemberDescriptorType,
    MethodDescriptorType,
    MethodType,
    ModuleType,
    SimpleNamespace,
    UnionType,
    WrapperDescriptorType,
)
from typing import Any
from weakref import ref as _weakref


_MISSING = object()
_Restores = list[tuple[dict[str, Any], str, Any, Any]]
_ConftestState = tuple[dict[str, Any], _Restores]


_Patch = tuple[dict[str, Any], str, Any, Any]


def _pytest_bindings_changed(
    session: Any,
    before: tuple[dict[str, Any], dict[str, Any]],
) -> bool:
    """Detect attributes that would survive into the next daemon request."""
    # Session.perform_collect replaces its own per-collection fields. PyRN
    # also resets failure/stop state. Compare the other bindings by identity
    # without invoking equality on config or plugin-owned objects.
    reset = {
        "items", "testscollected", "testsfailed", "_shouldstop", "_shouldfail",
        "_initialpaths", "_initialpaths_with_parents", "_initial_parts",
        "_notfound", "_collection_cache",
    }
    for owner, baseline in zip((session, session.config), before, strict=True):
        current = vars(owner)
        if current.keys() != baseline.keys() or any(
            current.get(name, _MISSING) is not value
            for name, value in baseline.items()
            if owner is not session or name not in reset
        ):
            return True
    return False


def _fixture_patches(result: Any, monkeypatch_type: type) -> list[_Patch]:
    """Remember scalar module replacements owned by a live session fixture."""
    if type(result) is not monkeypatch_type:
        return []
    patches: list[_Patch] = []
    try:
        for mod, name, old in vars(result)["_setattr"]:
            if type(mod) is not ModuleType or type(name) is not str:
                continue
            ns = vars(mod)
            new = ns.get(name, _MISSING)
            if all(any(type(v) is t for t in (str, bytes, int, bool, float, type(None)))
                   for v in (old, new)):
                patches.append((ns, name, old, new))
    except Exception:
        return []
    return patches


def _conftest_state(
    plugin: Any, project_root: Path | None = None,
    patches: dict[int, list[_Patch]] | None = None,
) -> _ConftestState | None:
    """Check retained conftest bindings without copying or calling user objects.

    Follow data owned by the conftest and its checkout imports, including
    functions and their captured arguments. Decline reuse for unknown data
    instead of trusting the identity of a mutable object.
    """
    if type(plugin) is not ModuleType:
        return None
    namespace = vars(plugin)
    owner = namespace.get("__name__")
    if type(owner) is not str:
        return None

    def loaded_type(module: str, name: str) -> Any:
        # Avoid importing optional libraries or invoking a module's __getattr__.
        mod = sys.modules.get(module)
        return vars(mod).get(name) if type(mod) is ModuleType else None

    root = os.path.normcase(os.path.abspath(project_root)).rstrip(os.sep) + os.sep if project_root else ""
    prefix = os.path.normcase(os.path.abspath(sys.prefix)).rstrip(os.sep) + os.sep

    def local_namespace(ns: dict[str, Any]) -> bool:
        if ns is namespace:
            return True
        path = ns.get("__file__")
        if not root or type(path) is not str:
            return False
        path = os.path.normcase(os.path.abspath(path))
        return path.startswith(root) and not (
            prefix != root and prefix.startswith(root) and path.startswith(prefix)
        )

    def declared_here(cls: type) -> bool:
        module = vars(cls).get("__module__")
        if type(module) is not str:
            return False
        mod = sys.modules.get(module)
        return module == owner or type(mod) is ModuleType and local_namespace(vars(mod))

    visited_namespaces: set[int] = set()

    def module_data(ns: dict[str, Any], depth: int) -> dict[str, Any]:
        if id(ns) in visited_namespaces:
            return {}
        visited_namespaces.add(id(ns))
        # Compare the original binding without undoing a live session fixture.
        # A later write by a test must still cause a restart.
        original = {}
        for changes in (patches or {}).values():
            for storage, name, old, expected in changes:
                if storage is ns:
                    if ns.get(name, _MISSING) is not expected or name in original:
                        raise ValueError("session patch changed or overlapped")
                    original[name] = old
        return {
            k: binding(original.get(k, v), depth) for k, v in ns.items()
            if type(k) is str and k not in {"__builtins__", "__loader__", "__spec__"}
        }

    seen: set[int] = set()
    remaining = 4096
    buffer_budget = 65536
    path_type = type(Path())
    fixture_definition = loaded_type("_pytest.fixtures", "FixtureFunctionDefinition")
    fixture_marker = loaded_type("_pytest.fixtures", "FixtureFunctionMarker")
    parameter_set = loaded_type("_pytest.mark.structures", "ParameterSet")
    mark = loaded_type("_pytest.mark.structures", "Mark")
    mark_decorator = loaded_type("_pytest.mark.structures", "MarkDecorator")
    enum_property = loaded_type("enum", "property")
    future_feature = loaded_type("__future__", "_Feature")
    lru_wrapper = loaded_type("_functools", "_lru_cache_wrapper")
    decimal = loaded_type("decimal", "Decimal")
    timezone = loaded_type("datetime", "timezone")
    uuid = loaded_type("uuid", "UUID")
    logger = loaded_type("logging", "Logger")
    root_logger = loaded_type("logging", "RootLogger")
    log_manager = loaded_type("logging", "Manager")
    log_placeholder = loaded_type("logging", "PlaceHolder")
    null_handler = loaded_type("logging", "NullHandler")
    cookie_jar = loaded_type("http.cookiejar", "CookieJar")
    cookie_policy = loaded_type("http.cookiejar", "DefaultCookiePolicy")
    restores: _Restores = []
    weak_ref = loaded_type("weakref", "ReferenceType")
    weak_keys = loaded_type("weakref", "WeakKeyDictionary")
    condition = loaded_type("threading", "Condition")
    immutable_dict = loaded_type("sqlalchemy.util", "immutabledict")
    immutable_base = loaded_type("sqlalchemy.util._immutabledict_cy", "ImmutableDictBase")
    quoted_name = loaded_type("sqlalchemy.sql.elements", "quoted_name")
    client = loaded_type("starlette.testclient", "TestClient")
    starlette = loaded_type("starlette.applications", "Starlette")
    fastapi = loaded_type("fastapi.applications", "FastAPI")
    app_types = (
        client, starlette, fastapi, loaded_type("sqlalchemy.engine.base", "Engine"),
        loaded_type("sqlalchemy.sql.schema", "MetaData"), loaded_type("sqlalchemy.sql.schema", "Table"),
    )
    in_app = False

    def binding(value: Any, depth: int = 0) -> Any:
        nonlocal remaining, buffer_budget, in_app
        remaining -= 1
        if remaining < 0 or depth > (32 if in_app else 16):
            raise OverflowError("conftest state exceeds snapshot budget")
        key = id(value)
        if key in seen:
            return key
        seen.add(key)

        cls = type(value)
        if (
            cls is str or cls is bytes or cls is int or cls is float
            or cls is Pattern or cls is decimal or cls is timezone
        ):
            # Hold the immutable object so its identity cannot be reused.
            return key, value
        if cls is uuid:
            return key, binding(value.int, depth + 1), binding(value.is_safe, depth + 1)
        if cls is bytearray:
            buffer_budget -= len(value)
            if buffer_budget < 0:
                raise OverflowError("conftest buffer exceeds snapshot budget")
            return key, bytes(value)
        if cls is list or cls is tuple or cls is set or cls is frozenset or cls is parameter_set:
            return key, tuple(binding(item, depth + 1) for item in value)
        if cls is dict:
            return key, tuple(
                (binding(k, depth + 1), binding(v, depth + 1)) for k, v in value.items()
            )
        if cls is ModuleType:
            ns = vars(value)
            if local_namespace(ns):
                return key, module_data(ns, depth + 1)
            # An imported namespace package may expose local submodules even
            # though its own __file__ is None.
            if root and ns.get("__file__") is None and "__path__" in ns:
                return key, module_data(ns, depth + 1)
            return key
        if cls is FunctionType:
            # functools.wraps copies __module__ from the wrapped function.
            if not local_namespace(value.__globals__):
                return key
            # Reading deferred annotations can execute arbitrary user code.
            if getattr(value, "__annotate__", None) is not None:
                raise TypeError("deferred conftest annotations")
            fields = [
                value.__defaults__, value.__kwdefaults__, vars(value), value.__annotations__,
                value.__doc__, value.__name__, value.__qualname__, value.__module__,
            ]
            for cell in value.__closure__ or ():
                with contextlib.suppress(ValueError):
                    fields.append(cell.cell_contents)
            # A from-import or a registered endpoint can retain the defining
            # checkout namespace without retaining a module binding. Follow
            # that namespace once, including mutable state outside closures.
            globals_state = module_data(value.__globals__, depth + 1)
            return key, id(value.__code__), tuple(binding(v, depth + 1) for v in fields), globals_state
        if cls is staticmethod or cls is classmethod:
            return key, binding(value.__func__, depth + 1), binding(vars(value), depth + 1)
        if cls is lru_wrapper:
            # No user attribute lookup. Counts cannot prove the identity of a
            # cached value, so only an untouched, empty cache qualifies.
            info = vars(cls).get("cache_info")
            if type(info) is not MethodDescriptorType or info.__objclass__ is not cls:
                raise TypeError("opaque function cache")
            hits, misses, _, size = info(value)
            if hits or misses or size:
                raise TypeError("populated function cache")
            return key, binding(vars(value), depth + 1)
        if cls is property:
            return key, tuple(binding(v, depth + 1) for v in (value.fget, value.fset, value.fdel))
        if (
            cls is fixture_definition or cls is fixture_marker or cls is SimpleNamespace
            or cls is mark or cls is mark_decorator or cls is enum_property
        ):
            return key, binding(vars(value), depth + 1)
        if cls is type or cls is ABCMeta or cls is type(Any) or cls is EnumType:
            # An imported enum can also own mutable nonmembers and value
            # aliases. Walking _member_map_ alone misses both kinds of state.
            if cls is not EnumType and not declared_here(value):
                return key
            return key, tuple((id(k), binding(v, depth + 1)) for k, v in vars(value).items())
        if (
            value is None or value is Ellipsis or cls is bool or cls is object
            or cls is complex or cls is range or cls is path_type
            or cls is GenericAlias or cls is UnionType
            or cls is future_feature
            or cls is MemberDescriptorType or cls is GetSetDescriptorType
            or cls is WrapperDescriptorType or cls is MethodDescriptorType
        ):
            return key
        if cls is BuiltinFunctionType:
            return key, binding(value.__self__, depth + 1)
        if cls is log_manager or cls is log_placeholder or cls is null_handler:
            # getChild() resolves through the shared registry. Follow its
            # logger and placeholder links, including libraries' inert null
            # handlers. A handler with a live stream still requires a reset.
            if cls is log_manager:
                registry = vars(value).get("loggerDict")
                if type(registry) is dict and len(registry) <= remaining and all(
                    type(k) is str for k in registry
                ):
                    restores.append((registry, "loggerDict", frozenset(registry), value))
            return key, binding(vars(value), depth + 1)
        if cls is logger or cls is root_logger:
            # Logging memoizes level checks in _cache.
            manager = vars(value).get("manager", vars(logger).get("manager"))
            if type(manager) is not log_manager:
                raise TypeError("opaque logger manager")
            settings = []
            for k, v in vars(value).items():
                if type(k) is str and k in {"_cache", "manager"}:
                    field = id(v)
                elif type(k) is str and k == "handlers" and type(v) is list and not v:
                    # CPython 3.15 replaces the list as pytest removes its capture handler.
                    field = ()
                else:
                    field = binding(v, depth + 1)
                settings.append((binding(k, depth + 1), field))
            return key, binding(manager, depth + 1), tuple(settings)
        # Only follow framework internals below an actual client, app or
        # engine. Keep the same depth, object and byte limits across cycles.
        if not in_app and any(cls is typ for typ in app_types):
            in_app = True
            try:
                return key, fields_of(value, cls, depth)
            finally:
                in_app = False
        if in_app:
            if cls is MethodType:
                return key, binding(value.__func__, depth + 1), binding(value.__self__, depth + 1)
            if cls is deque:
                return key, tuple(binding(v, depth + 1) for v in value)
            if cls is weak_ref:
                return key, binding(value(), depth + 1)
            if cls is _thread._local:
                return key, binding(vars(value), depth + 1)
            if cls is _thread.LockType:
                return key, value.locked()
            if cls is _thread.RLock:
                return key, value._recursion_count()
        return key, fields_of(value, cls, depth)

    def fields_of(value: Any, cls: type, depth: int) -> Any:
        # Inspect instance storage through the actual descriptors, never a
        # client's properties, equality, iterators or serialization hooks.
        if type(cls) is not type and type(cls) is not EnumType and type(cls) is not ABCMeta:
            raise TypeError("opaque conftest class")
        fields = []
        inspected_dict = False
        for base in cls.__mro__:
            if base is object:
                break
            if type(cls) is EnumType and (base is int or base is str):
                continue
            if in_app and base is str and cls is quoted_name:
                # Keep the spelling as well as quoted_name's mutable slots.
                fields.append(str.__str__(value))
                continue
            if in_app and base is defaultdict and cls is defaultdict:
                fields.append(binding(value.default_factory, depth + 1))
                continue
            if in_app and base is tuple:
                fields.append(tuple(binding(v, depth + 1) for v in tuple.__iter__(value)))
                continue
            if in_app and base is dict:
                fields.append(tuple(
                    (binding(k, depth + 1), binding(v, depth + 1)) for k, v in dict.items(value)
                ))
                continue
            if type(base) is not EnumType and not declared_here(base):
                module = vars(base).get("__module__")
                if not in_app or not (
                    base is weak_keys or base is immutable_dict or base is condition
                    # SQLAlchemy 2.1 uses a native base with only dict storage.
                    or base is immutable_base and base.__base__ is dict
                    and base.__basicsize__ == dict.__basicsize__
                    or type(module) is str and (
                        module in {"http.cookiejar", "typing", "collections.abc"}
                        or module.partition(".")[0] in {
                            "starlette", "fastapi", "httpx", "httpx2", "sqlalchemy"
                        }
                    )
                ):
                    raise TypeError("opaque conftest base")
            descriptor = vars(base).get("__dict__")
            # CPython 3.15 shares a single object-owned __dict__ descriptor.
            if (
                type(descriptor) is GetSetDescriptorType
                and descriptor.__name__ == "__dict__"
                and (descriptor.__objclass__ is base or descriptor.__objclass__ is object)
            ):
                storage = descriptor.__get__(value, cls)
                if in_app and type(storage) is dict and len(storage) <= remaining and all(
                    type(k) is str for k in storage
                ):
                    if cls is cookie_jar or cls is cookie_policy:
                        clock = storage.get("_now", _MISSING)
                        if clock is _MISSING or type(clock) is int:
                            restores.append((storage, "_now", clock, int))
                    elif cls is client:
                        state = storage.get("_state")
                        for lib in ("httpx._client", "httpx2._client"):
                            enum = loaded_type(lib, "ClientState")
                            if type(enum) is EnumType and type(state) is enum and (
                                state is vars(enum).get("UNOPENED")
                            ):
                                restores.append((storage, "_state", state, vars(enum)["OPENED"]))
                    elif cls is fastapi or cls is starlette:
                        stack = loaded_type("starlette.middleware.errors", "ServerErrorMiddleware")
                        if type(stack) is type and storage.get("middleware_stack", _MISSING) is None:
                            restores.append((storage, "middleware_stack", None, stack))
                fields.append(binding(storage, depth + 1))
                inspected_dict = True
            for slot in vars(base).values():
                if type(slot) is MemberDescriptorType and slot.__objclass__ is base:
                    with contextlib.suppress(AttributeError):
                        fields.append((id(slot), binding(slot.__get__(value, cls), depth + 1)))
        if cls.__dictoffset__ and not inspected_dict:
            raise TypeError("instance data hidden by a custom descriptor")
        return tuple(fields)

    try:
        return module_data(namespace, 0), restores
    except Exception:
        # Concurrent changes or unusual modules cannot establish a clean state.
        return None


def _pristine_loggers(
    registry: dict[str, Any], names: frozenset[str], manager: Any,
) -> list[str]:
    """Identify new top-level loggers without configuration changes."""
    logging = sys.modules.get("logging")
    if type(logging) is not ModuleType or vars(manager).get("loggerDict") is not registry:
        raise TypeError("changed logger registry")
    logger = vars(logging).get("Logger")
    added = []
    for name, obj in registry.items():
        if name in names:
            continue
        if "." in name or type(obj) is not logger:
            raise TypeError("new logger hierarchy")
        data = vars(obj)
        if not (
            len(data) == 9 and all(type(k) is str for k in data)
            and type(data["name"]) is str and data["name"] == name
            and data["manager"] is manager and data["parent"] is vars(manager).get("root")
            and type(data["level"]) is int and data["level"] == 0
            and data["propagate"] is True and data["disabled"] is False
            and type(data["handlers"]) is list and not data["handlers"]
            and type(data["filters"]) is list and not data["filters"]
            and type(data["_cache"]) is dict
        ):
            raise TypeError("new logger configuration")
        added.append(name)
    return added


def _matches_conftest_state(
    plugin: Any, baseline: _ConftestState | None, project_root: Path | None = None,
    patches: dict[int, list[_Patch]] | None = None,
) -> bool:
    if baseline is None:
        return False
    # Undo only verified lazy transitions on exact framework objects. The full
    # boot snapshot still has to match afterwards, including all aliases,
    # cookies, headers, routes, registered handlers and pool state.
    try:
        for storage, field, original, expected in baseline[1]:
            if len(storage) > 4096 or not all(type(k) is str for k in storage):
                return False
            if field == "loggerDict":
                logging = sys.modules.get("logging")
                lock = vars(logging).get("_lock") if type(logging) is ModuleType else None
                if type(lock) is not _thread.RLock or not lock.acquire(False):
                    return False
                try:
                    for name in _pristine_loggers(storage, original, expected):
                        # A dependency may retain even an unconfigured logger.
                        # Drop only the manager's reference under its lock. If
                        # another owner survives, restore the *same* instance
                        # for teardown and retire the worker.
                        reference = _weakref(storage[name])
                        del storage[name]
                        if (retained := reference()) is not None:
                            storage[name] = retained
                            return False
                finally:
                    lock.release()
                continue
            value = storage.get(field, _MISSING)
            if value is original:
                continue
            if not (value is expected if field == "_state" else type(value) is expected):
                return False
            if original is _MISSING:
                del storage[field]
            else:
                storage[field] = original
        current = _conftest_state(plugin, project_root, patches)
        return current is not None and current[0] == baseline[0]
    except Exception:
        return False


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
        import _pytest.monkeypatch as _mp_mod

        MonkeyPatch = _mp_mod.MonkeyPatch
        if getattr(MonkeyPatch, "_pyrn_leak_tracked", False):
            return
        # pytest 8.4 uses its own lowercase sentinel, newer pytest shares NOTSET.
        self._notset = _mp_mod.NOTSET if hasattr(_mp_mod, "NOTSET") else _mp_mod.notset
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
    session._collection_cache.clear()
    return False
