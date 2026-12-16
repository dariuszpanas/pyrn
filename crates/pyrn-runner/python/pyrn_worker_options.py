"""Worker option normalization, plugin configuration and coverage setup."""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path
from typing import Any

_WORKER_FILES: list[str] = []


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
    controller = coverage.Coverage(**kwargs)
    # coverage.py searches from COVERAGE_ID upwards. Don't release another
    # tool's slot, or let a failed sysmon start leave a partial collector.
    # Choose the fallback on this controller only. Explicit unrelated core
    # settings (including unsupported ones) must still reach coverage.py.
    monitor = sys.monitoring
    if all(
        monitor.get_tool(slot) is not None
        for slot in range(monitor.COVERAGE_ID, monitor.OPTIMIZER_ID + 1)
    ):
        if hasattr(controller.config, "core"):
            if controller.get_option("run:core") in (None, "sysmon"):
                controller.set_option("run:core", "ctrace")
        elif os.environ.get("COVERAGE_CORE") in (None, "sysmon"):
            # Older coverage.py has no run:core option.
            controller.set_option("run:timid", True)
    # Bare --cov traces every Python file. Bundled helpers have synthetic
    # filenames, so coverage cannot read them when generating a report.
    # Keep configured omissions and exclude only this worker's own files.
    if _WORKER_FILES:
        configured = controller.get_option("run:omit") or []
        controller.set_option("run:omit", [*configured, *_WORKER_FILES])
    return controller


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


def _importlib_mode(args: list[str]) -> bool:
    mode = None
    tokens = iter(args)
    for token in tokens:
        if token == "--":
            break
        if token == "--import-mode":
            mode = next(tokens, None)
        elif token.startswith("--import-mode="):
            mode = token.partition("=")[2]
    return mode == "importlib"


def _restore_suppressed_markers(
    py_config: Any,
    extra_pytest_args: list[str],
    orig_env_addopts: str | None,
    configured_plugins: list[str],
) -> tuple[bool, bool]:
    """Restore suppressed plugin markers and report which fixtures to provide."""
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

    xdist = suppressed("xdist", "xdist.plugin") and _pytest_plugin_installed(
        "xdist", "pytest-xdist", ("xdist",)
    )
    if xdist and "xdist_group" not in existing_markers:
        py_config.addinivalue_line("markers", _XDIST_GROUP_MARKER_LINE)
    if not (
        suppressed("cov", "pytest_cov", "pytest_cov.plugin")
        and _pytest_plugin_installed("pytest_cov", "pytest-cov", ("pytest_cov", "cov"))
    ):
        return xdist, False
    if "no_cover" not in existing_markers:
        py_config.addinivalue_line("markers", "no_cover: disable coverage for this test.")
    return xdist, True
