"""Pytest session, warning collection, fixture lifetime and item execution."""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections import namedtuple
from pathlib import Path
from types import BuiltinFunctionType, CodeType, FunctionType, GetSetDescriptorType, MethodType, ModuleType
from typing import Any

_getframe = getattr(sys, "_getframe", None)

# The launcher supplies these shared services before pytest starts.
_state: Any = None
_TRACE: Any = None
_normalize_repo_rel: Any = None
_WorkerTracer = _JsonChannel = Any


# ---------------------------------------------------------------------------
# Pytest session helpers and sharding
# ---------------------------------------------------------------------------

_DYNAMIC_PACKAGE_HOOKS = frozenset({
    "pytest_addhooks",
    "pytest_load_initial_conftests",
    "pytest_plugin_registered",
    "pytest_collection",
    "pytest_collect_directory",
    "pytest_collect_file",
    "pytest_pycollect_makemodule",
    "pytest_pycollect_makeitem",
    "pytest_collectstart",
    "pytest_make_collect_report",
    "pytest_itemcollected",
    "pytest_generate_tests",
    "pytest_collection_modifyitems",
    "pytest_collection_finish",
})


def _independent_conftests(session: Any, initial_plugins: set[int], root: str,
                            root_lower: str) -> list[str] | None:
    """Report only already loaded conftests, without collecting or importing anything.

    A fixture registered on another worker or later during collection is also
    checked at setup. Unknown plugin and fixture managers do not opt in.
    """
    try:
        pm = session.config.pluginmanager
        manager = session._fixturemanager
        if pm.get_plugin("funcmanage") is not manager:
            return None
        conftest_plugins = tuple(pm._conftest_plugins)
        conftest_ids = {id(plugin) for plugin in conftest_plugins}
        conftest_names = {
            name
            for plugin in conftest_plugins
            if type(name := vars(plugin).get("__name__")) is str
        }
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
            if type(module) is not str or not module:
                return None
            if module.startswith("_pytest."):
                continue
            # Conftest-originated or conftest-named registrations during
            # configure/sessionstart can bind fixtures to a Package collector
            # or install repo-local dynamic plugins; keep them grouped.
            if id(plugin) in conftest_ids or module in conftest_names:
                return None
            defining_mod = sys.modules.get(module)
            if defining_mod is not None and id(defining_mod) in conftest_ids:
                return None
            plugin_name = pm.get_name(plugin)
            if type(plugin_name) is not str or plugin_name.lower().endswith("conftest.py"):
                return None
            if type(plugin) is ModuleType:
                ns = vars(plugin)
                if "__dir__" in ns or "__getattr__" in ns:
                    return None
            # Allow ordinary third-party helper plugins registered during
            # pytest_configure/pytest_sessionstart, but veto any plugin that
            # registers collection, parametrization, or plugin-loading hooks
            # capable of creating or promoting package-scoped lifetimes later.
            hookcallers = pm.get_hookcallers(plugin)
            if hookcallers is None:
                return None
            for hc in hookcallers:
                if hc.name not in _DYNAMIC_PACKAGE_HOOKS:
                    continue
                for impl in hc.get_hookimpls():
                    if impl.plugin is not plugin:
                        continue
                    fn = impl.function
                    if type(fn) is MethodType:
                        fn = fn.__func__
                    if (
                        type(fn) is not FunctionType
                        or hasattr(fn, "__wrapped__")
                        or type(fn.__module__) is not str
                        or not fn.__module__.startswith("_pytest.")
                    ):
                        return None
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
        for plugin in conftest_plugins:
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
    if dispatch_code is None or _getframe is None:
        return False
    # Compare identities because code equality can ignore the source filename.
    active_codes: set[int] = set()
    frame = _getframe(2)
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


def _catch_warnings_context(
    py_config: Any,
    ihook: Any,
    when: str,
    item: Any = None,
) -> contextlib.AbstractContextManager[Any]:
    """Use pytest's warning filters and recording hooks unless explicitly disabled."""
    if not py_config.pluginmanager.hasplugin("warnings"):
        return contextlib.nullcontext()
    from _pytest.warnings import catch_warnings_for_item

    return catch_warnings_for_item(
        config=py_config,
        ihook=ihook,
        when=when,  # type: ignore[arg-type]
        item=item,
    )


_RecordedWarning = namedtuple(
    "_RecordedWarning", "when nodeid category message filename lineno"
)
_MAX_WARNING_GROUPS = 256


def _warning_text(value: object, limit: int) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _wraps_import(value: Any, wrapper: type, field: str, original: Any) -> bool:
    """Check an ordinary wrapper without invoking user attribute or equality hooks."""
    if type(value) is not wrapper or type(vars(wrapper).get("__dict__")) is not GetSetDescriptorType:
        return False
    fields = object.__getattribute__(value, "__dict__")
    return type(fields) is dict and len(fields) == 1 and fields.get(field) is original


class _WorkerPlugin:
    """Lightweight pytest plugin to track deselected items, collected modules, reports, and errors."""

    def pytest_configure(self, config):
        config.addinivalue_line("markers", "no_cache: always execute this test without result reuse")

    def __init__(self, root_str: str, root_lower: str, module_cls: type[Any]) -> None:
        self.no_cover_plugin: Any = None
        self.collection_wrappers: dict[str, list[list[str]]] = {}
        self._wrapped_imports: dict[tuple[FunctionType, str], tuple[Any, Any]] = {}
        self._root_str = root_str
        self._root_lower = root_lower
        self._module_cls = module_cls
        self.deselected_count: int = 0
        self.deselected_by_file: dict[str, int] = {}
        self.deselected_nodeids: list[str] = []
        self.collection_errors: list[str] = []
        self.collection_skips: dict[str, str] = {}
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

    def _collection_impl(self, fn: FunctionType, entries: Any) -> FunctionType:
        """Give one verified substitution loop a worker-local set of replacements.

        The hook may patch its own imports as well as a shared helper. Reuse
        the exact object already in that helper for each newly collected
        module. Keep the hook's globals private so other hooks, fixtures and
        module readers still see the real conftest and ordinary setattr.
        """
        namespace = fn.__globals__
        if "setattr" in namespace:
            return fn
        scope = namespace.copy()
        targets = {}
        for name, class_name, field in entries:
            wrapper = namespace.get(class_name)
            if type(wrapper) is not type or name not in namespace:
                continue
            key = (fn, name)
            original = namespace[name]
            previous = self._wrapped_imports.get(key)
            if previous is not None:
                original, bound = previous
                # The original association was verified when the hook made
                # the assignment. Later state on that same object belongs to
                # the tests. Inspect only the binding and the wrapper type.
                if ((namespace[name] is not bound and namespace[name] is not original)
                        or type(bound) is not wrapper):
                    continue
                scope[name] = original
            targets[name] = (key, wrapper, field, original, previous)
        if not targets:
            return fn

        def assign(module: Any, name: str, value: Any) -> None:
            target = targets.get(name)
            if target is not None:
                key, wrapper, field, original, previous = target
                if _wraps_import(value, wrapper, field, original):
                    if previous is not None:
                        value = previous[1]
                    setattr(module, name, value)
                    self._wrapped_imports[key] = (original, value)
                    return
            setattr(module, name, value)

        scope["setattr"] = assign
        return FunctionType(fn.__code__, scope, fn.__name__, fn.__defaults__, fn.__closure__)

    @contextlib.contextmanager
    def collection_imports(self, session: Any) -> Any:
        pending = []
        try:
            for impl in session.config.hook.pytest_collection_finish.get_hookimpls():
                fn = impl.function
                if type(fn) is not FunctionType or type(impl.plugin) is not ModuleType:
                    continue
                namespace = vars(impl.plugin)
                if fn.__globals__ is not namespace or namespace.get("pytest_collection_finish") is not fn:
                    continue
                source = _normalize_repo_rel(fn.__code__.co_filename, self._root_str, self._root_lower)
                if entries := self.collection_wrappers.get(source):
                    adapted = self._collection_impl(fn, entries)
                    pending.append((impl, fn, adapted))
                    impl.function = adapted
            yield
        finally:
            for impl, fn, adapted in pending:
                if impl.function is adapted:
                    impl.function = fn

    def reset_unit(self) -> None:
        self.deselected_count = 0
        self.deselected_by_file = {}
        self.deselected_nodeids = []
        self.collection_errors = []
        self.collection_skips = {}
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

    def inventory_directories(
        self, paths: list[str], init: list[str], config: Any, root: Path,
        invocation_dir: Path, speculative: set[str],
    ) -> list[str] | None:
        """Use pytest's directory collector only for an equivalent directory request.

        Rust already selected the files. Constrain traversal to their lexical
        ancestors, leaving pytest to apply its own ignore hooks exactly once.
        Explicit files, testpath globs, overlapping roots and custom Python
        patterns that require explicit file collection retain the file path.
        """
        from _pytest.python import path_matches_patterns

        roots: dict[Path, str] = {}
        for raw in init or config.getini("testpaths") or (".",):
            directory = root / raw
            if (
                not directory.is_relative_to(root) or ".." in directory.parts
                or not directory.is_dir()
                or any(directory.is_relative_to(d) or d.is_relative_to(directory) for d in roots)
            ):
                return None
            arg = os.path.relpath(directory, invocation_dir)
            if "[" in arg:
                return None
            roots[directory] = arg

        patterns = config.getini("python_files")
        selected_roots: set[Path] = set()
        files: set[str] = set()
        parents: set[str] = set()
        for path in paths:
            file = root / path
            owner = next((d for d in roots if file.is_relative_to(d)), None)
            if (
                owner is None or not file.is_file()
                or (file.suffix == ".py" and path not in speculative
                    and not path_matches_patterns(file, patterns))
            ):
                return None
            selected_roots.add(owner)
            norm = os.path.normcase(str(file))
            files.add(norm)
            parent = os.path.dirname(norm)
            while parent and parent not in parents:
                parents.add(parent)
                parent = os.path.dirname(parent)
        self._allowed_collect_files = files
        self._allowed_collect_dirs = parents
        self._allowed_collect_subtrees = ()
        # Passing a root to pytest imports its own conftest even when all
        # descendants are ignored. Do not enter a root outside this plan.
        return [arg for directory, arg in roots.items() if directory in selected_roots]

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
            tracer = _TRACE._ACTIVE_TRACER
            if type(collector) is self._module_cls and tracer is not None:
                # Only count disjoint stock Module collection intervals. An
                # event outside one must leave the batch recommendation intact.
                if self._reflection_start is not None:
                    self._owned_reflections = None
                self._reflection_start = (collector, tracer.collection_reflections)

    def pytest_collectreport(self, report: Any) -> None:
        if report.failed:
            nid = getattr(report, "nodeid", None)
            path = nid.partition("::")[0] if isinstance(nid, str) else ""
            self.collection_errors.append(f"{path}: {report.longrepr}" if path else str(report.longrepr))
            return
        nid = getattr(report, "nodeid", None)
        stack = self._collectors_by_nodeid.get(nid) if isinstance(nid, str) else None
        collector = stack.pop() if stack else None
        is_plain_mod = collector is not None and type(collector) is self._module_cls
        if is_plain_mod:
            start, self._reflection_start = self._reflection_start, None
        if getattr(report, "skipped", False):
            if isinstance(nid, str) and nid:
                self.collection_skips[nid] = _format_skip_or_xfail_reason(
                    report, is_xfail=False
                ) or "Skipped during collection"
            if not is_plain_mod:
                self.any_non_module_collect_skipped = True
            return
        if is_plain_mod:
            rel = _normalize_repo_rel(getattr(collector, "path", None), self._root_str, self._root_lower)
            if rel is not None:
                self.collected_modules.add(rel)
                tracer = _TRACE._ACTIVE_TRACER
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
            if pp == Path("."):
                _record_init(root_abs)
                matched_any = True
                continue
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
    importmode = py_config.getoption("importmode")
    consider_ns_pkgs = py_config.getini("consider_namespace_packages")

    def _hookproxy_for_parent(parent_dir: Path) -> Any:
        pm._loadconftestmodules(
            parent_dir,
            importmode,
            py_config.rootpath,
            consider_namespace_packages=consider_ns_pkgs,
        )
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
        get_frame = _getframe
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


def _is_benign_session_completion_hook(
    hook_name: str,
    impl: Any,
    py_config: Any,
    trusted_pytest_dir: str | None,
    trusted_site_dirs: tuple[str, ...],
    root_str: str | None,
    root_lower: str | None,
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
        # Parametrization may override scope without changing FixtureDef.
        scopes = getattr(getattr(it, "callspec", None), "_arg2scope", {})
        if any(getattr(scope, "value", scope) == "class" for scope in scopes.values()):
            return False
        fi = getattr(it, "_fixtureinfo", None)
        name2defs = getattr(fi, "name2fixturedefs", None) if fi is not None else None
        if not name2defs:
            continue
        for defs in name2defs.values():
            if defs and getattr(defs[-1], "scope", None) == "class":
                return False
    return True


_UNAMBIGUOUS_TRANSACTIONAL_DJANGO_FIXTURES = frozenset({
    "transactional_db",
    "django_db_reset_sequences",
})
_UNAMBIGUOUS_ORDINARY_DJANGO_DB_FIXTURES = frozenset({
    "django_db_serialized_rollback",
    "django_db_setup",
    "admin_client",
    "admin_user",
    "django_user_model",
    "django_username_field",
})
_PYTEST_DJANGO_INTERNAL_BLOCKER_CONSUMERS = frozenset({
    "_django_setup_unittest",
    "_django_db_helper",
})
_SAFE_REQUEST_ATTRS = frozenset({
    "param",
    "param_index",
    "fixturename",
    "scope",
    "cls",
    "module",
    "function",
    "fspath",
    "path",
    "keywords",
    "config",
    "node",
})
_SINGLE_LOAD_REQUEST_OPS = frozenset({
    "LOAD_FAST",
    "LOAD_FAST_BORROW",
    "LOAD_FAST_CHECK",
})
_PAIR_LOAD_REQUEST_OPS = frozenset({
    "LOAD_FAST_LOAD_FAST",
    "LOAD_FAST_BORROW_LOAD_FAST_BORROW",
    "STORE_FAST_LOAD_FAST",
})
_OPAQUE_REQUEST_NAMES = frozenset({
    "getfixturevalue",
    "_get_active_fixturedef",
    "eval",
    "exec",
    "_getframe",
})
_INTERNAL_DYNAMIC_REQUEST_PREFIXES = (
    "_pytest.",
    "pytest_django.",
    "pyrn_worker",
)
_FUNC_DYNAMIC_REQUEST_CACHE: dict[CodeType, bool] = {}


def _func_is_internal_fixture(func: Any) -> bool:
    mod = getattr(func, "__module__", None)
    if not isinstance(mod, str) or not mod:
        return False
    return mod in ("_pytest", "pytest_django") or mod.startswith(
        _INTERNAL_DYNAMIC_REQUEST_PREFIXES
    )


def _code_may_call_getfixturevalue(code: CodeType) -> bool:
    """Deterministically check whether `code` may call `request.getfixturevalue(...)`.

    Returns `False` only when `request` is provably limited to direct reads of
    benign metadata attributes (`_SAFE_REQUEST_ATTRS`), so benign fixtures like
    `request.param` or `request.node` do not trigger false recycles while any
    direct, aliased, helper-delegated, wrapper-forwarded, or closure-captured
    use of `request` conservatively returns `True`.
    """
    cached = _FUNC_DYNAMIC_REQUEST_CACHE.get(code)
    if cached is not None:
        return cached

    def _compute(root_code: CodeType) -> bool:
        import dis

        stack: list[CodeType] = [root_code]
        while stack:
            cur = stack.pop()
            if _OPAQUE_REQUEST_NAMES.intersection(cur.co_names):
                return True
            for const in cur.co_consts:
                if type(const) is CodeType:
                    stack.append(const)

        if "request" in root_code.co_cellvars or "request" in root_code.co_freevars:
            return True

        if "request" not in root_code.co_varnames:
            return True

        instrs = list(dis.get_instructions(root_code))
        n = len(instrs)
        for idx, ins in enumerate(instrs):
            argval = ins.argval
            if ins.opname == "LOAD_GLOBAL" and argval == "locals":
                return True
            touches_request = argval == "request" or (
                isinstance(argval, tuple) and "request" in argval
            )
            if not touches_request:
                continue
            next_ins = instrs[idx + 1] if idx + 1 < n else None
            safe_next_attr = (
                next_ins is not None
                and not next_ins.is_jump_target
                and next_ins.opname == "LOAD_ATTR"
                and next_ins.argval in _SAFE_REQUEST_ATTRS
            )
            if (
                ins.opname in _SINGLE_LOAD_REQUEST_OPS
                and argval == "request"
                and safe_next_attr
            ):
                continue
            if (
                ins.opname in _PAIR_LOAD_REQUEST_OPS
                and isinstance(argval, tuple)
                and len(argval) == 2
                and argval[0] != "request"
                and argval[1] == "request"
                and safe_next_attr
            ):
                continue
            return True
        return False

    result = _compute(code)
    if len(_FUNC_DYNAMIC_REQUEST_CACHE) >= 4096:
        _FUNC_DYNAMIC_REQUEST_CACHE.clear()
    _FUNC_DYNAMIC_REQUEST_CACHE[code] = result
    return result


def _func_may_call_getfixturevalue(func: Any) -> bool:
    """Walk every `__wrapped__` layer and fail closed on uninspectable callables."""
    if func is None:
        return False
    seen: set[int] = set()
    cur: Any = func
    for _ in range(32):
        if cur is None or id(cur) in seen:
            return True
        seen.add(id(cur))
        code = getattr(cur, "__code__", None)
        if type(code) is not CodeType:
            return True
        if _code_may_call_getfixturevalue(code):
            return True
        next_wrapped = getattr(cur, "__wrapped__", None)
        if next_wrapped is None:
            return False
        cur = next_wrapped
    return True


def _item_may_dynamically_request_django_db(item: Any) -> bool:
    """Return True if `item` or an active non-internal fixture may dynamically request fixtures."""
    fi = getattr(item, "_fixtureinfo", None)
    if fi is None:
        return False
    item_argnames = getattr(fi, "argnames", ()) or ()
    if "request" in item_argnames:
        obj = getattr(item, "obj", None)
        if obj is None or _func_may_call_getfixturevalue(obj):
            return True
    n2fd = getattr(fi, "name2fixturedefs", None)
    if not isinstance(n2fd, dict):
        return False
    fnames = getattr(item, "fixturenames", ()) or ()
    seen_fdefs: set[int] = set()
    for fname in fnames:
        fdefs = n2fd.get(fname)
        if not fdefs:
            continue
        for fd in reversed(fdefs):
            fd_id = id(fd)
            fd_args = getattr(fd, "argnames", ()) or ()
            if fd_id not in seen_fdefs:
                seen_fdefs.add(fd_id)
                if "request" in fd_args:
                    func = getattr(fd, "func", None)
                    if func is None or (
                        not _func_is_internal_fixture(func)
                        and _func_may_call_getfixturevalue(func)
                    ):
                        return True
            if fname not in fd_args:
                break
    return False


def _django_runtime_active() -> bool:
    if "pytest_django" in sys.modules:
        return True
    conf_mod = sys.modules.get("django.conf")
    settings_obj = getattr(conf_mod, "settings", None) if conf_mod is not None else None
    return bool(settings_obj is not None and getattr(settings_obj, "configured", False))


def _django_testcase_classes() -> tuple[type[Any] | None, type[Any] | None, type[Any] | None]:
    mod = sys.modules.get("django.test.testcases") or sys.modules.get("django.test")
    if mod is None:
        return (None, None, None)
    tc = getattr(mod, "TestCase", None)
    tx = getattr(mod, "TransactionTestCase", None)
    stc = getattr(mod, "SimpleTestCase", None)
    return (
        tc if isinstance(tc, type) else None,
        tx if isinstance(tx, type) else None,
        stc if isinstance(stc, type) else None,
    )


def _django_db_marker_is_transactional(marker: Any) -> bool:
    """Match pytest-django's exact `django_db` marker signature.

    `(transaction=False, reset_sequences=False, databases=None,
      serialized_rollback=False, available_apps=None)`.
    `serialized_rollback=True` alone is NOT transactional.
    """
    args = getattr(marker, "args", ()) or ()
    kwargs = getattr(marker, "kwargs", None) or {}
    if (len(args) >= 1 and bool(args[0])) or (len(args) >= 2 and bool(args[1])):
        return True
    return bool(kwargs.get("transaction")) or bool(kwargs.get("reset_sequences"))


def _item_explicitly_uses_django_db_blocker(item: Any) -> bool:
    """Return True if `item` or any non-internal fixture explicitly requests `django_db_blocker`."""
    fi = getattr(item, "_fixtureinfo", None)
    if fi is None:
        return False
    if "django_db_blocker" in getattr(fi, "argnames", ()):
        return True
    for marker in item.iter_markers("usefixtures"):
        if "django_db_blocker" in (getattr(marker, "args", ()) or ()):
            return True
    n2fd = getattr(fi, "name2fixturedefs", None)
    if isinstance(n2fd, dict):
        for fname, fdefs in n2fd.items():
            if fname in _PYTEST_DJANGO_INTERNAL_BLOCKER_CONSUMERS:
                continue
            for fd in fdefs or ():
                if "django_db_blocker" in getattr(fd, "argnames", ()):
                    return True
    return False


def _item_uses_transactional_django_db(item: Any) -> bool:
    """Return True iff `item` uses transactional Django DB semantics (exact pytest-django rules)."""
    cls = getattr(item, "cls", None)
    if isinstance(cls, type):
        tc_cls, tx_cls, _ = _django_testcase_classes()
        if tx_cls is not None and issubclass(cls, tx_cls):
            # In Django `TestCase` subclasses `TransactionTestCase` and uses transaction rollback,
            # NOT table flush; pytest-django ignores `@pytest.mark.django_db(...)` on Django
            # unittest subclasses.
            return not (tc_cls is not None and issubclass(cls, tc_cls))

    marker = item.get_closest_marker("django_db")
    if marker is not None and _django_db_marker_is_transactional(marker):
        return True

    fnames = getattr(item, "fixturenames", ())
    if fnames:
        if (
            "transactional_db" in fnames
            or "django_db_reset_sequences" in fnames
        ):
            return True
        if "live_server" in fnames and (marker is not None or _django_runtime_active()):
            return True
    return False


def _item_needs_unflushed_django_db(item: Any, *, allow_ambiguous_db: bool = True) -> bool:
    """Return True iff `item` is non-transactional and relies on an unflushed Django DB."""
    if _item_uses_transactional_django_db(item):
        return False

    cls = getattr(item, "cls", None)
    if isinstance(cls, type):
        tc_cls, tx_cls, stc_cls = _django_testcase_classes()
        if tc_cls is not None and issubclass(cls, tc_cls):
            return True
        if (
            stc_cls is not None
            and issubclass(cls, stc_cls)
            and not (tx_cls is not None and issubclass(cls, tx_cls))
            and bool(getattr(cls, "databases", None))
        ):
            return True

    if item.get_closest_marker("django_db") is not None:
        return True

    fnames = getattr(item, "fixturenames", ())
    if fnames:
        if allow_ambiguous_db and "db" in fnames:
            return True
        for fx in _UNAMBIGUOUS_ORDINARY_DJANGO_DB_FIXTURES:
            if fx in fnames:
                return True
        if "django_db_blocker" in fnames and _item_explicitly_uses_django_db_blocker(item):
            return True
    if allow_ambiguous_db and _item_may_dynamically_request_django_db(item):
        return True
    return False


def _items_need_unflushed_django_db(items: list[Any], *, allow_ambiguous_db: bool = True) -> bool:
    return any(
        _item_needs_unflushed_django_db(item, allow_ambiguous_db=allow_ambiguous_db)
        for item in items
    )


class _Inventory:
    """Index one pytest session by fixture/marker component and optional subshard."""

    def __init__(
        self, items: list[Any], paths: list[str], positions: list[int], splits: list[int],
        root: str, root_lower: str,
    ) -> None:
        import hashlib
        from _pytest.fixtures import get_scope_package

        if not paths or len(paths) != len(positions) or len(paths) != len(splits):
            raise ValueError("invalid inventory dimensions")
        owners = {path: i for i, path in enumerate(paths)}
        # Stock pytest items already have absolute pathlib paths. Use one
        # lookup per item, including every parameter of the same function.
        root_path = Path(root)
        by_path = {root_path / path: i for path, i in owners.items()}
        parents = list(range(len(paths)))

        def leader(owner: int) -> int:
            while parents[owner] != owner:
                parents[owner] = parents[parents[owner]]
                owner = parents[owner]
            return owner

        def join(a: int, b: int) -> None:
            a, b = leader(a), leader(b)
            parents[max(a, b)] = min(a, b)

        # Positions are static file components, never preassigned worker
        # buckets. A new edge must not pull unrelated files into this group.
        for index, other in enumerate(positions):
            join(index, other)
        first: dict[str, int] = {}
        packages: dict[str, int] = {}
        unsplittable: set[int] = set()
        proposed = []
        for item in items:
            path = getattr(item, "path", None)
            owner = by_path.get(path) if type(path) is type(root_path) else None
            if owner is None:
                # Assign a synthetic item to exactly one file.
                rel = _normalize_repo_rel(path, root, root_lower)
                owner = owners.get(rel, owners.get(item.nodeid.partition("::")[0], 0))
                unsplittable.add(owner)
            proposed.append(owner)
            for mark in item.iter_markers("xdist_group"):
                group = mark.args[0] if mark.args else mark.kwargs.get("name", "default")
                join(owner, first.setdefault(str(group), owner))
                unsplittable.add(owner)

            # Hooks and indirect parametrization can promote fixture scope
            # after static discovery. Ask pytest for the actual package owner.
            fixtures = getattr(getattr(item, "_fixtureinfo", None), "name2fixturedefs", None)
            if fixtures is None:
                unsplittable.add(owner)
                continue
            scopes = getattr(getattr(item, "callspec", None), "_arg2scope", {})
            for name, definitions in fixtures.items():
                # An override may request the same-named parent fixture.
                for fixture in definitions:
                    scope = scopes.get(name, fixture.scope)
                    scope = getattr(scope, "value", scope)
                    if scope == "module" or (scope == "class" and getattr(item, "cls", None) is not None):
                        unsplittable.add(owner)
                    elif scope == "package":
                        unsplittable.add(owner)
                        package = get_scope_package(item, fixture)
                        if package is not None and package is not item.session:
                            path = _normalize_repo_rel(package.path, root, root_lower, allow_root=True)
                            if path is not None:
                                join(owner, packages.setdefault(path, owner))

        # Include siblings which may request the fixture dynamically, even if
        # only one member exposed it in its static fixture closure.
        self.package_roots = frozenset(packages)
        if packages:
            for index, path in enumerate(paths):
                while path:
                    path = path.rpartition("/")[0]
                    if (owner := packages.get(path or ".")) is not None:
                        join(index, owner)

        self.item_count = len(items)
        self.file_groups = [leader(i) for i in range(len(paths))]
        self.file_counts = [0] * len(paths)
        members: dict[int, list[Any]] = {}
        for owner, item in zip(proposed, items, strict=True):
            members.setdefault(self.file_groups[owner], []).append(item)
        for index, owner in enumerate(self.file_groups):
            if owner != index:
                unsplittable.add(owner)
        self._order = {id(item): i for i, item in enumerate(items)}
        self._jobs: dict[tuple[int, int], list[Any]] = {}
        for owner, group in members.items():
            count = min(splits[owner], len(group))
            chunks = (
                _split_items(group, count)
                if count > 1 and owner not in unsplittable else [group]
            )
            for chunk in chunks:
                if chunk:
                    self._jobs[owner, self.file_counts[owner]] = chunk
                    self.file_counts[owner] += 1

        allow_ambiguous_db = _django_runtime_active() or any(
            _item_uses_transactional_django_db(it)
            or it.get_closest_marker("django_db") is not None
            for it in items
        )
        self.clean_django_jobs: list[list[int]] = [
            [owner, split]
            for (owner, split), chunk in sorted(self._jobs.items())
            if _items_need_unflushed_django_db(chunk, allow_ambiguous_db=allow_ambiguous_db)
        ]

        # Workers must agree on the actual item multiset and clean-DB classification
        # for *each* possible assignment before any of those jobs can be executed.
        assignments = [
            (key, sorted(it.nodeid for it in chunk))
            for key, chunk in sorted(self._jobs.items())
        ]
        self.digest = hashlib.sha256(
            json.dumps(
                [self.file_groups, assignments, self.clean_django_jobs],
                separators=(",", ":"),
            ).encode()
        ).hexdigest()
        self.final = False
        self.last_pulled_jobs: list[list[int]] = []

    def pull(
        self,
        chan: _JsonChannel,
        unit_id: str,
        *,
        first: bool,
        flushed_django_db: bool = False,
    ) -> list[Any]:
        payload: dict[str, Any] = {
            "event": "inventory_next",
            "unit_id": unit_id,
            "flushed_django_db": bool(flushed_django_db),
        }
        if first:
            payload.update(
                event="inventory_ready",
                inventory_digest=self.digest,
                item_count=self.item_count,
                file_groups=self.file_groups,
                file_counts=self.file_counts,
                clean_django_jobs=self.clean_django_jobs,
            )
        chan.send(payload)
        request = chan.recv()
        if not request or request.get("cmd") != "assign_inventory" or request.get("unit_id") != unit_id:
            raise RuntimeError("expected assignment for the current inventory")
        self.final = request["final"]
        jobs = request["jobs"]
        if not jobs and not self.final:
            raise RuntimeError("non-final inventory assignment must include work")
        self.last_pulled_jobs = [[int(owner), int(split)] for owner, split in jobs]
        selected = []
        for owner, split in jobs:
            # Pop rather than look up so duplicate work cannot execute twice.
            selected.extend(self._jobs.pop((owner, split)))
        if len(jobs) > 1:
            selected.sort(key=lambda it: self._order[id(it)])
        return selected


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

    return _split_items(items, shard_total)[shard_index]


def _split_items(items: list[Any], shard_total: int) -> list[list[Any]]:
    """Build every candidate subset once while preserving class-scoped state."""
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
            return [items[i::shard_total] for i in range(shard_total)]
        # A decorator can attach class hooks after Rust source discovery.
        # Preserve even a lone class when it owns a shared lifetime.
        if all(_class_group_safe_to_split(grp) for grp in groups):
            n = len(items)
            return [items[n * i // shard_total:n * (i + 1) // shard_total] for i in range(shard_total)]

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

    return [
        [item for _, group in sorted(bucket, key=lambda kv: kv[0]) for item in group]
        for bucket in bucket_group_order
    ]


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
    # After teardown to Session, a still-cached instance is stronger evidence
    # than its declared scope. Indirect parametrization can override that scope
    # on the request without changing the FixtureDef itself.
    if getattr(fdef, "cached_result", None) is not None:
        return True
    scope = getattr(fdef, "scope", None)
    if scope == "session":
        return True
    if scope != "package":
        return False
    from pytest import Package

    return not isinstance(node, Package)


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
    bid = _state._safe_getattr(fd, "baseid")
    if isinstance(bid, str):
        return bid
    nid = _state._safe_getattr(_state._safe_getattr(fd, "node"), "nodeid")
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
            or _state._safe_getattr(existing, "cached_result") is not None
            or bool(_state._safe_getattr(existing, "_finalizers"))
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
) -> None:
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
                            new_bid = _state._safe_getattr(new_fd, "baseid")
                            new_fn = _state._safe_getattr(new_fd, "func")
                            new_params = _state._safe_getattr(new_fd, "params")
                            for old_fd in prior:
                                if (
                                    getattr(old_fd, "scope", None) == "session"
                                    and _state._safe_getattr(old_fd, "baseid") == new_bid
                                    and _same_fixture_func(_state._safe_getattr(old_fd, "func"), new_fn)
                                    and _fixture_params_equal(
                                        _state._safe_getattr(old_fd, "params"), new_params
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
            new_nid = _state._safe_getattr(node, "nodeid")
            prior = [
                fdef for fdef in faclist
                if (
                    getattr(fdef, "cached_result", None) is not None
                    or getattr(fdef, "_finalizers", None)
                )
                and _same_fixture_func(getattr(fdef, "func", None), func)
                and _fixture_params_equal(getattr(fdef, "params", None), params)
                and new_dir is not None
                and _normalize_collector_dir_key(_state._safe_getattr(fdef, "node")) == new_dir
                and _fdef_owner_nodeid(fdef) == new_nid
            ]
            result = orig_register(*args, **kwargs)
            if not prior:
                return result
            # Let pytest evaluate a callable scope and register autouse on the new collector.
            for fresh in reversed(faclist):
                if _state._safe_getattr(fresh, "node") is not node or fresh in prior:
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
            new_nodeid = _state._safe_getattr(node, "nodeid")
            updated = False
            for idx, new_fdef in enumerate(current_list):
                new_scope = getattr(new_fdef, "scope", None)
                new_func = getattr(new_fdef, "func", None)
                new_params = getattr(new_fdef, "params", None)
                for old_fdef in saved_list:
                    if not _is_session_lifetime_fdef(node, old_fdef):
                        continue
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
                node_nid = _state._safe_getattr(node, "nodeid")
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
