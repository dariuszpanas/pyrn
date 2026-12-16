"""Call observations shared by the embedded worker and standalone trace plugin."""

import _thread
import bisect
import heapq
import itertools
import json
import os
import stat
import sys
import weakref
from functools import lru_cache, partial
from inspect import (
    CO_ASYNC_GENERATOR, CO_COROUTINE, CO_GENERATOR, CO_OPTIMIZED, CO_VARARGS, CO_VARKEYWORDS,
)
from operator import methodcaller
from pathlib import Path
from types import (
    BuiltinFunctionType, FunctionType, GetSetDescriptorType, MethodDescriptorType,
    MethodType, ModuleType,
)

# Capture once. The tracer skips monitoring if frame access is unavailable.
_getframe = getattr(sys, "_getframe", None)
_thread_count = getattr(_thread, "_count", None)
_PATH_TYPE = type(Path())
_STAT = os.stat
_WORKER_TMP = os.getenv("TMPDIR") if os.getenv("PYRN_WORKER_ID") else None
# Pytest resolves its base directory. On macOS the system temporary root
# commonly starts with /var, which resolves to /private/var.
_BASE_TEMP = Path(os.path.realpath(_WORKER_TMP)) / "t" if _WORKER_TMP else None

# Optional CPython digest implementations. Keep strong references to
# exact native operations, so rebinding a public hashlib name immediately
# returns to normal dispatch even in the middle of a loop.
try:
    import _hashlib
except ImportError:
    _HASH_TYPE = None
    _HASH_BUILDERS = {}
else:
    _HASH_TYPE = getattr(_hashlib, "HASH", None)
    _HASH_BUILDERS = {
        id(fn): fn for name, fn in vars(_hashlib).items()
        if name.startswith("openssl_") and type(fn) is BuiltinFunctionType
        and fn.__module__ == "_hashlib" and fn.__name__ == name
    }

# os.stat and related metadata probes have no Python audit event. Match the
# real functions by identity, including C implementations of os.path on Windows.
# Keep strong references so replacing an attribute cannot recycle a watched id.
_METADATA_MEMBERS = tuple(
    (owner, name, getattr(owner, name))
    for owner, names in (
        (os, ("stat", "lstat", "fstat", "access", "readlink", "statvfs", "fstatvfs")),
        (os.path, (
            "exists", "lexists", "isfile", "isdir", "islink", "ismount", "isjunction",
            "getsize", "getmtime", "getatime", "getctime", "samefile",
        )),
        (Path, (
            "exists", "is_file", "is_dir", "is_symlink", "is_mount", "is_junction",
            "is_socket", "is_fifo", "is_block_device", "is_char_device", "stat",
            "lstat", "readlink", "samefile", "owner", "group",
        )),
    )
    for name in names
    if hasattr(owner, name)
)
_METADATA_PROBES = tuple(probe for _, _, probe in _METADATA_MEMBERS)
_METADATA_CALL_IDS = frozenset(map(id, _METADATA_PROBES))
_METADATA_CODE_IDS = frozenset(
    id(probe.__code__) for probe in _METADATA_PROBES if type(probe) is FunctionType
)
_EXISTS = os.path.exists
_EXISTS_CODES = tuple(
    probe.__code__ for probe in (_EXISTS, Path.exists) if type(probe) is FunctionType
)

_NATIVE_PROBES = frozenset(
    id(probe) for probe in _METADATA_PROBES if type(probe) is BuiltinFunctionType
)
_NATIVE_OS_NAMES = frozenset(
    name for owner, name, probe in _METADATA_MEMBERS
    if owner is os and id(probe) in _NATIVE_PROBES
)
_NATIVE_PATH_NAMES = frozenset(
    name for owner, name, probe in _METADATA_MEMBERS
    if owner is os.path and id(probe) in _NATIVE_PROBES
)
_NATIVE_CALLABLES = frozenset(
    probe for probe in _METADATA_PROBES if type(probe) is BuiltinFunctionType
)
_NATIVE_WINDOWS_PATHS = frozenset(
    probe for probe in _NATIVE_CALLABLES
    if probe.__module__ == "nt" and probe.__name__.startswith("_path_")
)
_LIMIT = 4096
_LRU_TYPE = type(lru_cache(len))
_HIDDEN_CALLBACK = object()
# These also accept key= without necessarily exposing the callback to
# sys.monitoring. Keep the real targets alive so aliases and partials match
# by identity, even after the caller rebinds a module attribute.
_STDLIB_KEY_TARGETS = (
    itertools.groupby, bisect.bisect_left, bisect.bisect_right,
    bisect.insort_left, bisect.insort_right, heapq.nlargest, heapq.nsmallest, heapq.merge,
)
_STDLIB_KEY_IDS = frozenset(map(id, _STDLIB_KEY_TARGETS))
_KEY_CONSUMERS = frozenset(("sorted", "sort", "min", "max", "bisect", "insort")) | frozenset(
    fn.__name__ for fn in _STDLIB_KEY_TARGETS
)
_JSON_WRITERS = tuple(fn.__code__ for fn in (json.dump, json.dumps) if type(fn) is FunctionType)
_JSON_DEFAULTS = {
    id(code): code.co_varnames.index("default") for code in _JSON_WRITERS
    if "default" in code.co_varnames[:code.co_argcount + code.co_kwonlyargcount]
}
_SUSPENDS = CO_GENERATOR | CO_COROUTINE | CO_ASYNC_GENERATOR
_CPYTHON = sys.implementation.name == "cpython"


_SIMPLE_BUILTINS = {
    fn.__name__: fn for fn in (
        abs, all, any, bool, enumerate, float, int, len, list, max, min, range,
        reversed, round, sorted, sum, tuple, zip,
    )
}
_LOOP_NAMES = frozenset(("range", "enumerate", "zip", "reversed", "append"))


def _scalar(value):
    kind = type(value)
    return (value is None or kind is bool or kind is int or kind is float
            or kind is str or kind is bytes)


def _simple_body(code):
    # Exclude nested code objects and suspended bodies. A resumed frame
    # could see different targets without passing PY_START again.
    return (code.co_flags & CO_OPTIMIZED
            and not code.co_flags & _SUSPENDS
            and not code.co_freevars and not code.co_cellvars
            and len(code.co_consts) <= 32 and all(map(_scalar, code.co_consts)))


def _entry_arguments(code, frame):
    # Only at PY_START, before any user statement in an optimized function.
    # In CPython 3.12 f_locals is a snapshot that otherwise holds strong
    # references even after "del". Release only the parameters we copied.
    # 3.13+ exposes a live proxy that must never be modified.
    flags = code.co_flags
    count = (code.co_argcount + code.co_kwonlyargcount
             + bool(flags & CO_VARARGS) + bool(flags & CO_VARKEYWORDS))
    if not count:
        return ()
    names = code.co_varnames[:count]
    local = frame.f_locals
    values = tuple(local.get(name) for name in names)
    if (sys.version_info < (3, 13) and sys.implementation.name == "cpython"
            and type(local) is dict and frame.f_trace is None):
        for name in names:
            local.pop(name, None)
    return values


def _callback_argument(code, frame):
    values = _entry_arguments(code, frame)
    if any(map(_probe, values)):
        return True
    if code.co_flags & CO_VARKEYWORDS:
        kwargs = values[-1]
        if type(kwargs) is dict and any(map(_probe, kwargs.values())):
            return True
        values = values[:-1]
    if code.co_flags & CO_VARARGS:
        args = values[-1]
        return type(args) is tuple and any(map(_probe, args))
    return False


def _forwards_key(code):
    # Keyword callbacks passed to native functions have no CALL of their
    # own. Keep entry observation for explicit keywords only. Merely
    # accepting **kwargs is common in e.g. model constructors.
    return (code.co_flags & CO_OPTIMIZED
            and any(type(c) is tuple and "key" in c for c in code.co_consts))


def _simple_dependency(code, frame):
    # Pure helpers often spend most of their time looping over scalars.
    # Check the entire set of available inputs at each entry. A first safe
    # CALL never establishes the target of any subsequent call at that site.
    names = code.co_names
    if (len(names) > 24 or _LOOP_NAMES.isdisjoint(names) or type(frame.f_builtins) is not dict
            or type(frame.f_globals) is not dict
            or not _simple_body(code) or not all(map(_scalar, _entry_arguments(code, frame)))):
        return False
    for name in names:
        value = dict.get(frame.f_globals, name, dict.get(frame.f_builtins, name))
        if name in ("append", "digest", "hexdigest") and value is None:
            # The only containers and digest objects in scope are
            # constructed by this body.
            continue
        if name in _SIMPLE_BUILTINS and value is _SIMPLE_BUILTINS[name]:
            continue
        if id(value) in _HASH_BUILDERS:
            # Only here are all inputs proven scalar. An ordinary hash
            # constructor can invoke a hidden usedforsecurity.__bool__.
            continue
        if (type(value) is not FunctionType
                or value.__defaults__ is not None or value.__kwdefaults__ is not None
                or value.__code__.co_names or not _simple_body(value.__code__)):
            return False
    return True


def _native_probe_reference(frame):
    # A native callback passed by keyword to another native operation has
    # neither a Python entry nor an observable CALL of its own. Check the
    # enclosing dependency's names against actual globals without resolving
    # attributes or executing descriptors. Keep very large bodies conservative.
    names = frame.f_code.co_names
    if len(names) > 512:
        return True
    path_probe = not _NATIVE_PATH_NAMES.isdisjoint(names)
    os_probe = not _NATIVE_OS_NAMES.isdisjoint(names) or (path_probe and "path" in names)
    namespace = frame.f_globals
    # A function-local import records the qualified module and member in
    # co_names even when its binding never appears in the module globals.
    if (path_probe and "os.path" in names) or (
        os_probe and "os" in names and not dict.__contains__(namespace, "os")
    ):
        return True
    for name in names:
        binding = dict.get(namespace, name)
        if ((type(binding) is BuiltinFunctionType and binding in _NATIVE_CALLABLES)
                or (path_probe and binding is os.path)
                or (os_probe and binding is os)):
            return True
    return False


def _probe(value):
    # Only unwrap exact built-in types, never attributes of application objects.
    if type(value) is partial:
        value = value.func
    if type(value) is MethodType:
        value = value.__func__
    kind = type(value)
    return (kind is BuiltinFunctionType or kind is FunctionType) and id(value) in _METADATA_CALL_IDS


def _call_target(target):
    if type(target) is partial:
        target = target.func
    if type(target) is MethodType:
        target = target.__func__
    return target.__code__ if type(target) is FunctionType else target


def _factory_site(frame):
    return (id(frame.f_code), frame.f_lasti if _CPYTHON else None)


def _stdlib_frame(frame):
    name = frame.f_globals.get("__name__")
    return type(name) is str and name.partition(".")[0] in sys.stdlib_module_names


def _test_output(tracer, path):
    # Only a regular file directly under this test's private tmp_path.
    # Other temporary directories can be stable inputs across invocations.
    if (_BASE_TEMP is None or type(path) is not _PATH_TYPE or tracer.active is None
            or "tmp_path" not in tracer.active.fixtures or tracer._active_item is None
            or type(tracer._item_dict) is not GetSetDescriptorType):
        return False
    try:
        state = tracer._item_dict.__get__(tracer._active_item)
        args = dict.get(state, "funcargs")
        directory = dict.get(args, "tmp_path") if type(args) is dict else None
        if (type(directory) is not _PATH_TYPE or directory.parent != _BASE_TEMP
                or path.parent != directory or path.resolve(strict=True) != path):
            return False
        # A staged hard link still depends on its external source existing.
        info = _STAT(path, follow_symlinks=False)
        return stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    except (OSError, RuntimeError, TypeError, ValueError):
        return False


def _opaque_dispatch(frame):
    # An unpacked key or a builtin constructor can invoke a cached Python
    # callback without an observable Python call. Only inspect deferred
    # callers on an actual read, never per iteration of a scalar loop.
    names = frame.f_code.co_names
    builtins = frame.f_builtins
    return (not _KEY_CONSUMERS.isdisjoint(names) or type(builtins) is not dict
            or any(type(dict.get(builtins, name)) is type for name in names))


def _project_needs_calls(code, frame):
    # Only a hint for early arming. If an unexpected helper reads an input,
    # remember() below keeps the input shared and turns on further observations.
    # A native consumer may be the first call to a wrapped project helper.
    # Its key may be a parameter or unpacked mapping, absent from globals.
    if (len(code.co_names) > 512 or _forwards_key(code)
            or code.co_flags & CO_VARKEYWORDS and not _KEY_CONSUMERS.isdisjoint(code.co_names)):
        return True
    namespace = frame.f_globals
    for name in code.co_names:
        binding = dict.get(namespace, name)
        if type(binding) is FunctionType and binding.__globals__ is namespace:
            continue
        if type(binding) is ModuleType or callable(binding):
            return True
    return False


def _plain_property(frame):
    # An exact builtin property invokes its Python getter on every access.
    # Use builtin type descriptors even for classes with custom metaclasses.
    code = frame.f_code
    if code.co_argcount == 1 and "." in code.co_qualname:
        receiver = frame.f_locals.get(code.co_varnames[0])
        for cls in type.__dict__["__mro__"].__get__(type(receiver)):
            descriptor = type.__dict__["__dict__"].__get__(cls).get(code.co_name)
            if descriptor is not None:
                return (type(descriptor) is property and type(descriptor.fget) is FunctionType
                        and descriptor.fget.__code__ is code)
    return False


def _descriptor_read(frame, getters):
    # A cached attribute can be served without entering any callable, even
    # when the initializing Python getter is visible. Check native property
    # getters without resolving descriptors or calling application objects.
    code = frame.f_code
    if code.co_name in {"__get__", "__getattr__", "__getattribute__"}:
        return True
    if id(code) in getters and _plain_property(frame):
        return False
    if code.co_argcount and "." in code.co_qualname:
        receiver = frame.f_locals.get(code.co_varnames[0])
        for cls in type.__dict__["__mro__"].__get__(type(receiver)):
            namespace = type.__dict__["__dict__"].__get__(cls)
            descriptor = namespace.get(code.co_name)
            if descriptor is None:
                continue
            if issubclass(type(descriptor), property):
                return True
            # Also recognize a separate getter, e.g. mode = property(get_mode).
            if len(namespace) > 512:
                return True
            for member in namespace.values():
                if (issubclass(type(member), property)
                        and property.fget.__get__(member) is descriptor):
                    return True
    return False


class _DependencyCalls:
    """Carry inputs through repeated calls, including native memoizing wrappers.

    A cache hit need not enter the wrapped Python function. Capture the callable
    at each local call site and associate reads with the callers that delegated
    to the helper. A weak identity check prevents both pinning user objects
    and attributing earlier observations to a recycled identity.
    """

    def __init__(self, tracer, excluded_globals, temporary_env=None):
        self.tracer = tracer
        self.temporary_env = temporary_env
        self.excluded_globals = excluded_globals
        self.armed = weakref.WeakValueDictionary()
        self.dependencies = weakref.WeakValueDictionary()
        self.getters = weakref.WeakValueDictionary()
        self.forwarders = weakref.WeakValueDictionary()
        self.deferred = weakref.WeakValueDictionary()
        self.pending = {}
        self.pending_names = set()
        self.factories = {}
        self.overflow = False
        self.retained = {}
        self.needs_dispatch = False
        self.last_return = None
        self.wrapper_inputs = set()
        self.hidden_inputs = set()
        self.size = 0
        self.requires_restart = False

    def observe_start(self, code, frame, dependency) -> bool:
        """True if this entry must stay observable on subsequent calls."""
        self.last_return = None
        if id(code) in _JSON_DEFAULTS:
            # The accelerated encoder invokes default without a CALL. Read
            # only at function entry and avoid attributing every cached
            # wrapper in the worker to ordinary JSON serialization.
            if self.tracer.active is not None or self.tracer.collect_cap is not None:
                callback = _entry_arguments(code, frame)[_JSON_DEFAULTS[id(code)]]
                if _probe(callback):
                    self._metadata()
                if self.retained and callback is not None:
                    self._replay(callback)
            return True
        if id(code) in self.forwarders:
            if _callback_argument(code, frame):
                self._metadata()
            if id(code) in self.getters:
                self._replay(code)
            return True
        if id(code) in self.getters:
            if id(code) in self.retained:
                self._replay(code)
            elif self.tracer.active is not None and hasattr(self.tracer, "_recent_code"):
                # The worker can skip consecutive entries until a real
                # read, another caller or a new test/fixture capture.
                self.tracer._recent_code = code
            return True
        if id(code) in _METADATA_CODE_IDS:
            # Native code can invoke a Python callback passed as a keyword or
            # a non-leading argument. Its entry still has the Python caller.
            parent = frame.f_back
            if parent is not None and id(parent.f_code) in self.armed:
                path = _entry_arguments(code, frame)[0] if code in _EXISTS_CODES else None
                self._metadata(path)
            return True
        if (id(code) in self.armed or id(code) in self.deferred
                or id(frame.f_globals) in self.excluded_globals):
            return False
        name = frame.f_globals.get("__name__")
        if type(name) is str:
            package = name.partition(".")[0]
            if package in sys.stdlib_module_names or package in {
                "_pytest", "pytest", "iniconfig", "pluggy",
            }:
                return False
        if not dependency and not self.needs_dispatch and not _project_needs_calls(code, frame):
            self.deferred[id(code)] = code
            return False
        if dependency:
            self.dependencies[id(code)] = code
            # A concurrent Python thread can replace a scalar loop's
            # global helper with a warmed native wrapper after PY_START.
            # Keep CALL armed in that case, even if the thread finishes
            # before the next iteration or the invoking test returns.
            if (_thread_count is not None and _thread_count() == 0
                    and _simple_dependency(code, frame)):
                # Stay observable: rebinding even one helper, or receiving a
                # callback instead of a scalar, must arm this same invocation.
                return True
        mon = sys.monitoring
        mon.set_local_events(self.tracer.tool_id, code, mon.events.CALL)
        self.armed[id(code)] = code
        if dependency and _forwards_key(code):
            self.forwarders[id(code)] = code
            if _callback_argument(code, frame):
                self._metadata()
        if dependency and _plain_property(frame):
            # Keep the entry observable: a cached getter can raise an
            # exception instead of returning, so PY_RETURN is insufficient.
            self.getters[id(code)] = code
            return True
        return id(code) in self.forwarders

    def close(self, slot):
        mon = sys.monitoring
        for code in self.armed.values():
            mon.set_local_events(slot, code, 0)
        self.armed.clear()
        self.dependencies.clear()
        self.getters.clear()
        self.forwarders.clear()
        self.deferred.clear()
        self.reset_pending()
        mon.register_callback(slot, mon.events.CALL, None)
        mon.register_callback(slot, mon.events.PY_RETURN, None)
        mon.register_callback(slot, mon.events.PY_RESUME, None)

    def reset_pending(self):
        self.last_return = None
        self.pending.clear()
        self.pending_names.clear()
        self.factories.clear()
        self.overflow = False

    def remember(self, field, value, replay=None):
        self.last_return = None
        # A hot constructor can replay the same input thousands of times.
        # Once the import capture already supplies it to every consumer,
        # rewalking the stack cannot add evidence for another wrapper.
        # Keep checking temporary environment values and arming deferred
        # callers. The caller still records each test and fixture observation.
        if (self.retained and not self.deferred
                and (self.requires_restart or field == "env_vars_read")
                and self.tracer._is_shared_input(field, value)):
            if (not self.requires_restart and self.temporary_env is not None
                    and self.temporary_env(value)):
                self.requires_restart = True
            return False
        # Inputs delivered by one synchronous wrapper dispatch all have
        # the same caller. Never carry this stack across a second call,
        # a generator resume, a test boundary or another thread.
        if replay is None:
            context = self._input_context()
        else:
            if not replay:
                replay.append(self._input_context())
            context = replay[0]
        if context is None:
            return False
        owner, callers, bodies = context
        return self._remember_input(owner, callers, bodies, field, value)

    def _input_context(self):
        callers = []
        bodies = []
        owner = self.tracer._dependency_owner(callers)
        if callers:
            # A project helper may cache an input from its own body or from
            # another helper. Keep ordinary test entry points out of this set.
            reader = frame = callers[-1][0]
            if callers[-1][1] is None:
                callers.pop()
            helper = None
            while frame is not None:
                if _descriptor_read(frame, self.getters):
                    callers.append((frame, None))
                    break
                key = id(frame.f_code)
                if key not in self.armed and key not in self.deferred:
                    # A stdlib dispatcher (e.g. heapq) can stand between
                    # the callback body and its monitored native call site.
                    if _stdlib_frame(frame):
                        frame = frame.f_back
                        continue
                    break
                parent = frame.f_back
                # A callback used by e.g. json.dumps(default=...) may prime
                # a dict or closure even with no monitored direct caller.
                if (key in self.getters or frame.f_code.co_flags & _SUSPENDS or parent is not None and (
                        id(parent.f_code) in self.armed or id(parent.f_code) in self.deferred
                        or _stdlib_frame(parent))):
                    bodies.append(frame.f_code)
                if helper is not None or (frame is not reader and (
                    (key in self.deferred and _opaque_dispatch(frame))
                    or (self.factories and _factory_site(frame) in self.factories)
                    or (self.pending and (frame.f_code.co_qualname, id(frame)) in self.pending)
                )):
                    callers.append((frame, helper))
                    if helper is not None and key not in self.dependencies:
                        break
                if key in self.dependencies:
                    helper = frame
                frame = frame.f_back
            if not callers and not bodies:
                return None
        elif owner is None:
            return None
        return owner, callers, bodies

    def _remember_input(self, owner, callers, bodies, field, value):
        if field != "env_vars_read" or (
            self.temporary_env is not None and self.temporary_env(value)
        ):
            self.requires_restart = True
        if owner == "<external import>" or self.overflow:
            return True
        # A local helper's return/resume is independently observable. Don't
        # turn on CALL in unrelated project loops solely for those reads.
        if callers:
            self.needs_dispatch = True
        if callers and self.deferred:
            if any(id(frame.f_code) in self.deferred for frame, _ in callers):
                # Dispatch changed after the initial namespace check. The
                # wrapper cannot be identified retrospectively.
                return True
            # An already suspended caller may invoke the same native wrapper
            # on resume without a new function entry.
            mon = sys.monitoring
            for key, code in self.deferred.items():
                mon.set_local_events(self.tracer.tool_id, code, mon.events.CALL)
                self.armed[key] = code
            self.deferred.clear()
        for code in bodies:
            if not self._retain_body(code, field, value):
                return True
        for frame, helper in callers:
            if helper is not None and id(helper.f_code) in self.dependencies and (
                id(helper.f_code) not in self.armed
            ):
                # A dependency thought to be self-contained reached a real
                # input. We cannot reconstruct any skipped native dispatch.
                return True
            if _descriptor_read(frame, self.getters) or (
                helper is not None and _descriptor_read(helper, self.getters)
            ):
                # No future CALL is guaranteed. Share this input as we do
                # when an imported module can retain it.
                return True
            if id(frame.f_code) not in self.armed:
                continue
            # The invoked Python body is available from the stack on an
            # actual read. Native wrappers can bypass that body on a hit.
            if helper is not None and id(helper.f_code) in self.armed and not self._retain_body(
                helper.f_code, field, value
            ):
                return True
            if self.factories:
                # CPython suspends the caller at the monitored CALL while
                # native dispatch runs a constructor or a magic method. A
                # later read at another call in this body belongs elsewhere.
                ref = self.factories.get(_factory_site(frame), False)
                if ref is not False:
                    target = ref() if ref is not None else None
                    if target is None or not self._retain(target, field, value):
                        return True
            if self.pending:
                ref = self.pending.get((frame.f_code.co_qualname, id(frame)), False)
                if ref is not False:
                    if ref is _HIDDEN_CALLBACK:
                        # The first miss itself may have gone through a
                        # hidden wrapper. Later direct hits must inherit it.
                        if len(self.hidden_inputs) >= _LIMIT:
                            return True
                        self.hidden_inputs.add((field, value))
                        continue
                    target = ref() if ref is not None else None
                    if target is None or not self._retain(target, field, value):
                        return True
        return False

    def _retain_body(self, code, field, value):
        # A callback invoked from C can hit a Python dict/closure cache
        # without an observable CALL. A suspended generator can keep a
        # value across yields without ever entering its body again.
        entry = self.retained.get(id(code))
        if not self._retain(code, field, value):
            return False
        if entry is None or entry[0]() is not code:
            self.deferred.pop(id(code), None)
            self.armed[id(code)] = code
            mon = sys.monitoring
            event = mon.events.PY_RESUME if code.co_flags & _SUSPENDS else mon.events.PY_RETURN
            mon.set_local_events(self.tracer.tool_id, code, mon.events.CALL | event)
        return True

    def replay_body(self, code, offset, value=None):
        # sorted() can invoke a Python key for every element. Replaying an
        # unchanged body again adds nothing until a call, read or new capture
        # changes its context. Keep resumes observable even in a tight loop.
        key = id(code)
        if key == self.last_return:
            return
        if self.tracer.active is not None or self.tracer.collect_cap is not None:
            self._replay(code)
            if not code.co_flags & _SUSPENDS:
                self.last_return = key

    def _retain(self, target, field, value):
        if self.size >= _LIMIT:
            return False
        target = _call_target(target)
        if getattr(self.tracer, "_recent_code", None) is target:
            self.tracer._recent_code = None
        if type(target) is _LRU_TYPE:
            self.wrapper_inputs.add((field, value))
        key = id(target)
        entry = self.retained.get(key)
        if entry is None or entry[0]() is not target:
            try:
                entry = self.retained[key] = (weakref.ref(target), set())
            except TypeError:
                # An exact partial may hold a non-weak-referenceable target.
                return False
        inputs = entry[1]
        before = len(inputs)
        inputs.add((field, value))
        self.size += len(inputs) - before
        return True

    @staticmethod
    def terminal_progress_read():
        # Only the stock progress hook, reached directly through Pluggy. An
        # application or plugin calling shutil.get_terminal_size() still
        # observes both dimensions, even while pytest is printing a report.
        if _getframe is None:
            return False
        frame = _getframe(2)
        for module, name in (
            ("shutil", "get_terminal_size"),
            ("_pytest._io.terminalwriter", "get_terminal_width"),
            ("_pytest._io.terminalwriter", "fullwidth"),
        ):
            source = sys.modules.get(module)
            if (frame is None or type(source) is not ModuleType
                    or frame.f_globals is not vars(source) or frame.f_code.co_name != name):
                return False
            frame = frame.f_back
        terminal = sys.modules.get("_pytest.terminal")
        if type(terminal) is not ModuleType:
            return False
        # Normal output pads the preceding file, verbose output pads each
        # result. Skip reasons also read fullwidth directly in logreport.
        while frame is not None and frame.f_globals is vars(terminal):
            name = frame.f_code.co_name
            frame = frame.f_back
            if name in ("pytest_runtest_logstart", "pytest_runtest_logreport"):
                break
            if name not in ("_write_progress_information_filling_space", "write_fspath_result"):
                return False
        else:
            return False
        if frame is None or frame.f_code.co_name != "_multicall":
            return False
        name = frame.f_globals.get("__name__")
        return type(name) is str and name in ("pluggy._callers", "pluggy._execution")

    def plugin_input(self):
        # An installed plugin may have no checkout caller. Distinguish the
        # actual hook above Pluggy's dispatch from pytest's own startup work,
        # and module-level reads while loading a named or pytest11 plugin.
        if _getframe is None:
            return False
        frame = _getframe(2)
        external = importing = False
        while frame is not None:
            name = frame.f_globals.get("__name__")
            module = name if type(name) is str else ""
            code = frame.f_code.co_name
            # A plugin importing another module is not itself reading the
            # loader's source or directory. Once that module's body runs,
            # its own reads must still be attributed to the importing plugin.
            if (not importing and code in ("_find_spec", "_load_unlocked")
                    and module in ("importlib._bootstrap", "_frozen_importlib")):
                return False
            if code == "_multicall" and module in ("pluggy._callers", "pluggy._execution"):
                return external
            if ((code == "import_plugin" and module == "_pytest.config")
                    or (code == "load_setuptools_entrypoints" and module == "pluggy._manager")):
                return importing
            package = module.partition(".")[0]
            external = (id(frame.f_globals) not in self.excluded_globals
                        and package not in {"pytest", "_pytest", "pluggy"}
                        and package not in sys.stdlib_module_names)
            if external and code == "<module>":
                importing = True
            frame = frame.f_back
        return False

    def _apply_inputs(self, inputs):
        # Retention may grow during replay. Snapshot the values, and keep
        # per-input validation, fixture capture and import attribution.
        if inputs:
            replay = [] if len(inputs) > 1 else None
            for field, value in tuple(inputs):
                self._apply(field, value, replay)

    def _apply(self, field, value, replay=None):
        tracer = self.tracer
        if tracer.active is not None:
            if field == "env_vars_read":
                tracer._add_cap_env(tracer.active, value, replay)
            elif field == "listed_dirs":
                tracer._add_cap_dir(tracer.active, value, replay)
            elif field == "read_assets":
                tracer._add_cap_asset(tracer.active, value, replay)
            else:
                tracer._add_cap_taint(tracer.active, value, replay)
        elif tracer.collect_cap is not None:
            getattr(tracer.collect_cap, field).add(value)
            # A value initialized during collection can escape via sys.modules.
            if field == "env_vars_read":
                tracer.record_import_env("<external import>", value)
            elif field == "listed_dirs":
                tracer.record_import_dir("<external import>", value)
            elif field == "read_assets":
                tracer.record_import_asset("<external import>", value)
            else:
                tracer.record_import_taint("<external import>", value)

    def _metadata(self, path=None, *, native_project=False, opaque_import=False):
        if self.tracer.active is None and self.tracer.collect_cap is None:
            return
        if native_project or self.tracer._dependency_owner(None) is not None:
            if path is not None and _test_output(self.tracer, path):
                return
            self.requires_restart = True
            self._apply("taint_reasons", "dynamic:external_file_read")
            if opaque_import:
                # A possible callback in a dependency initializer is not
                # proof that a file opened. Preserve the runtime-input veto
                # while distinguishing this case in exported traces.
                self._apply("taint_reasons", "dynamic:opaque_native_import_callback")

    def on_call(self, code, offset, function, first_arg):
        self.last_return = None
        tracer = self.tracer
        if tracer.active is None and tracer.collect_cap is None:
            return
        kind = type(function)
        # Keep isinstance/issubclass on the normal native path. The hidden
        # class argument can dispatch __instancecheck__ or __subclasscheck__
        # even when the first argument is an ordinary string.
        if ((kind is BuiltinFunctionType and function is len and not callable(first_arg))
                or (kind is MethodDescriptorType and type(first_arg) is _HASH_TYPE
                    and function.__name__ in ("digest", "hexdigest"))):
            if self.pending and code.co_qualname in self.pending_names:
                self.pending.pop((code.co_qualname, id(_getframe(1))), None)
            return
        if kind is MethodType:
            function = function.__func__
            kind = type(function)
        ordinary = kind is FunctionType
        metadata = False
        factory = False
        hidden = id(function) in _STDLIB_KEY_IDS
        if kind is BuiltinFunctionType:
            module = function.__module__
            ordinary = type(module) is str and module.partition(".")[0] in sys.stdlib_module_names
            # min(items, **options) has neither an explicit keyword tuple
            # nor necessarily a **kwargs parameter in its caller.
            hidden = (hidden or function is sorted or function is min or function is max
                      or function.__name__ == "sort")
            if function in _NATIVE_CALLABLES or (
                function is not __build_class__ and function is not len
                and id(code) in self.dependencies and (
                    # An unpacked keyword mapping can forward a hidden key
                    # callback. Check the actual consumer without inspecting
                    # locals in a running frame or retaining its contents.
                    (code.co_flags & CO_VARKEYWORDS and hidden)
                    or _native_probe_reference(_getframe(1))
                )
            ):
                metadata = True
        elif kind is MethodDescriptorType:
            owner = function.__objclass__
            ordinary = owner is list or owner is dict or owner is str or owner is set
            factory = not ordinary
            hidden = function is list.sort
            if hidden and id(code) in self.dependencies:
                metadata = code.co_flags & CO_VARKEYWORDS or _native_probe_reference(_getframe(1))
        elif kind is type or issubclass(kind, type):
            factory = True
        elif kind is partial:
            metadata = _probe(function)
            target = function.func
            hidden = (id(target) in _STDLIB_KEY_IDS
                      or target is sorted or target is min or target is max or target is list.sort
                      or type(target) is methodcaller
                      or type(target) is BuiltinFunctionType and target.__name__ == "sort")
        elif kind is methodcaller:
            hidden = True

        if factory and not self.overflow:
            # Constructors and native method descriptors can be called in
            # tight loops. Keep one candidate per site without fetching a
            # frame on each iteration. Retain body-wide attribution on other
            # interpreters and share inputs if a site has multiple targets.
            site = (id(code), offset if _CPYTHON else None)
            if site in self.factories:
                ref = self.factories[site]
                if ref is not None and ref() is not function:
                    self.factories[site] = None
            elif len(self.factories) >= _LIMIT:
                self.overflow = True
            else:
                try:
                    self.factories[site] = weakref.ref(function)
                except TypeError:
                    self.factories[site] = None
        if (ordinary or factory) and not hidden:
            # Do not fetch a frame for ordinary calls unless this body
            # previously invoked an opaque wrapper in the same capture.
            if self.pending and code.co_qualname in self.pending_names:
                self.pending.pop((code.co_qualname, id(_getframe(1))), None)
        elif not self.overflow:
            # A native wrapper can return a previous value without entering
            # Python. Only these calls need to record the delegating frame.
            frame_id = (code.co_qualname, id(_getframe(1)))
            if len(self.pending) >= _LIMIT or len(self.pending_names) >= _LIMIT:
                self.overflow = True
            else:
                self.pending_names.add(code.co_qualname)
                try:
                    self.pending[frame_id] = _HIDDEN_CALLBACK if hidden else weakref.ref(function)
                except TypeError:
                    self.pending[frame_id] = None

        if metadata or (callable(first_arg) and _probe(first_arg)):
            # Windows exposes os.path.exists et al. directly through nt.
            # Project calls through those aliases bypass static os.path
            # recognition and have no Python frame or audit event.
            self._metadata(
                first_arg if function is _EXISTS else None,
                native_project=(kind is BuiltinFunctionType
                                and function in _NATIVE_WINDOWS_PATHS
                                and id(code) not in self.dependencies),
                opaque_import=(metadata and code.co_name == "<module>"
                               and (kind is MethodDescriptorType
                                    or (kind is BuiltinFunctionType
                                        and function not in _NATIVE_CALLABLES))),
            )
        if self.retained:
            if hidden:
                # Native keyword callbacks and methodcaller can hit an LRU
                # wrapper with neither CALL nor a Python frame. Only these
                # dispatches need the union of possible wrapper inputs.
                self._apply_inputs(self.wrapper_inputs | self.hidden_inputs)
            if not ordinary or kind is FunctionType:
                self._replay(function)
            if callable(first_arg):
                self._replay(first_arg)

    def _replay(self, target):
        target = _call_target(target)
        entry = self.retained.get(id(target))
        if type(target) is _LRU_TYPE:
            # An iterator such as groupby can call its key for the first
            # time *after* its constructor returns. A later native hit
            # skips that body entirely. The public __wrapped__ attribute
            # can only add observations, never replace wrapper evidence.
            inputs = self.hidden_inputs
            body = _call_target(getattr(target, "__wrapped__", None))
            saved = self.retained.get(id(body))
            if saved is not None and saved[0]() is body:
                inputs = inputs | saved[1]
            if entry is not None and entry[0]() is target:
                inputs = inputs | entry[1]
            self._apply_inputs(inputs)
        elif entry is not None and entry[0]() is target:
            self._apply_inputs(entry[1])
