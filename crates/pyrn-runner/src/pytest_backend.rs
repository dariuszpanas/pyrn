//! Native `python -m pytest` execution backend for `--backend=auto|pyrn|pytest`.
//!
//! Provides two execution paths without starting PyRN worker pools:
//! - **Interactive / inspection passthrough** (`--pdb`, `--markers`, `--fixtures`, `-- --trace`):
//!   spawns `python -m pytest` directly with inherited TTY stdio, caller CWD, resolved interpreter,
//!   and process-tree cleanup (`pyrn-win32` Job Objects on Windows).
//! - **Structured native execution** (explicit `--backend=pytest` or `Auto` tiny cold runs of
//!   `<= 2` discovered test files): runs `pytest.main(...)` in-process via a minimal self-contained
//!   plugin to capture normalized outcomes, timings, warnings, collection skips/errors, and optional
//!   `coverage.py` (`COVERAGE_CORE=sysmon`) data under PyRN's unified `RunReport` contract.

use crate::discovery::{
    EffectiveDiscoveryEnv, ResolvedTargets, configured_pytest_args, configured_run_targets,
    resolve_effective_discovery_for_project_and_config_root, shlex_quote_ini_token,
    split_shell_tokens, strip_conflicting_short_cluster, to_rel_posix,
};
use crate::env_fp::{INVOCATION_DIR_KEY, env_get, resolve_python_exe_for_project};
use crate::isolation::{
    CacheLayout, clean_canonical_path, generate_auth_token,
    merge_and_report_coverage_shards_with_env, resolve_cov_config, validate_cov_fail_under,
    validate_cov_filters, validate_cov_report_specs,
};
use crate::progress::LiveProgress;
use crate::protocol::{
    ExecVerdict, LastFailedNoFailures, ResourceLane, RunReport, ScheduleDiagnostics, StreamEvent,
    TestOutcome, TestRecord, WarningRecord, WorkerStats,
};
use crate::resources::ResourceBudget;
use crate::scheduler::LastFailedStore;
use crate::supervisor::{
    ColdInterruptWatcher, ENV_REMOVE_SENTINEL, RunConfig, apply_coverage_reports, compute_verdict,
    emit_stream, empty_report, kill_process_tree,
};
use anyhow::{Context, Result, bail};
use pyrn_core::config::{BackendMode, PyrnConfig};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::Notify;
use walkdir::WalkDir;

/// Maximum number of discovered test files automatically routed to native `pytest` in `Auto` mode.
pub const AUTO_TINY_MAX_TEST_FILES: usize = 2;

const NATIVE_REPORT_PATH_ENV: &str = "_PYRN_NATIVE_PYTEST_REPORT_PATH";
const NATIVE_CFG_JSON_ENV: &str = "_PYRN_NATIVE_PYTEST_CFG";
const MAX_LIVE_EVENT_LINE_BYTES: usize = 64 * 1024;
const MAX_LIVE_AUTH_ATTEMPTS: usize = 8;
const MAX_CAPTURED_PIPE_BYTES: usize = 1024 * 1024;

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn read_bounded_line(
    reader: &mut BufReader<tokio::net::TcpStream>,
    buf: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<bool> {
    buf.clear();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', buf).await?;
    if n == 0 {
        return Ok(false);
    }
    if buf.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "live event line exceeded maximum allowed size",
        ));
    }
    Ok(true)
}

async fn read_bounded_pipe<R: tokio::io::AsyncRead + Unpin>(
    mut pipe: R,
    max_bytes: usize,
) -> String {
    let mut retained: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if n >= max_bytes {
                    retained.clear();
                    retained.extend_from_slice(&chunk[n - max_bytes..n]);
                } else {
                    let overflow = retained.len().saturating_add(n).saturating_sub(max_bytes);
                    if overflow > 0 {
                        retained.drain(..overflow);
                    }
                    retained.extend_from_slice(&chunk[..n]);
                }
            }
        }
    }
    String::from_utf8_lossy(&retained).into_owned()
}

/// Minimal embedded Python runner that drives `pytest.main(argv, plugins=[...])` directly in a
/// single process without starting PyRN's worker pool, TCP IPC, or sandbox layers.
const NATIVE_PYTEST_RUNNER_PY: &str = r#"from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import time
import types
from pathlib import Path
from typing import Any


def _strip_runner_from_sys_path() -> None:
    runner_dir = os.path.normcase(os.path.dirname(os.path.abspath(__file__)))
    safe_path = bool(os.environ.get("PYTHONSAFEPATH")) or bool(getattr(sys.flags, "safe_path", False))
    kept: list[str] = []
    for entry in sys.path:
        try:
            if entry and os.path.normcase(os.path.abspath(entry)) == runner_dir:
                continue
        except OSError:
            pass
        kept.append(entry)
    sys.path[:] = kept
    if not safe_path:
        cwd = os.getcwd()
        if "" not in sys.path and cwd not in sys.path:
            sys.path.insert(0, cwd)


def _norm_repo_rel(path_str: str, root_str: str, root_lower: str) -> str:
    if not path_str:
        return ""
    try:
        abs_p = os.path.abspath(path_str)
        candidates = [abs_p]
        real_p = os.path.realpath(path_str)
        if real_p != abs_p:
            candidates.append(real_p)
    except OSError:
        return path_str.replace("\\", "/")
    for cand in candidates:
        if sys.platform == "win32":
            if cand.lower().startswith(root_lower):
                return cand[len(root_str) :].replace("\\", "/")
        elif cand.startswith(root_str):
            return cand[len(root_str) :].replace("\\", "/")
    return path_str.replace("\\", "/")


def _extract_skip_reason(longrepr: Any) -> str:
    if isinstance(longrepr, tuple) and len(longrepr) >= 3:
        msg = str(longrepr[2]).strip()
        if msg.startswith("Skipped:"):
            msg = msg[len("Skipped:") :].strip()
        return msg or "skipped"
    text = str(longrepr or "").strip()
    if text.startswith("Skipped:"):
        text = text[len("Skipped:") :].strip()
    return text or "skipped"


def _report_longrepr_text(report: Any) -> str:
    text = getattr(report, "longreprtext", None)
    if isinstance(text, str) and text:
        return text.rstrip()
    lr = getattr(report, "longrepr", None)
    return "" if lr is None else str(lr).rstrip()


def _format_report_sections(reports: list[Any]) -> str:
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


def _format_report_failure(report: Any) -> str:
    text = _report_longrepr_text(report)
    sections = _format_report_sections([report])
    if text and sections:
        return f"{text}\n{sections}"
    return text or sections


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
    sr_txt = _report_longrepr_text(sr)
    if sr_txt:
        return f"--- SUBFAILED {desc} ---\n{sr_txt}"
    return f"--- SUBFAILED {desc} ---"


def _is_rerun_report(rep: Any) -> bool:
    return getattr(rep, "outcome", None) == "rerun"


def _attempt_has_genuine_failure(attempt: list[Any]) -> bool:
    return any(getattr(rep, "failed", False) and not _is_rerun_report(rep) for rep in attempt)


def _aggregate_item_reports(nodeid: str, reports: list[Any]) -> dict[str, Any] | None:
    if not reports:
        return None
    # Group logged reports by attempt so rerun plugins (e.g. pytest-rerunfailures emitting
    # `outcome == "rerun"` for intermediate attempts) keep the final attempt while preserving
    # any earlier genuine non-rerun failure.
    attempts: list[list[Any]] = []
    for rep in reports:
        if not _is_subtest_report(rep) and getattr(rep, "when", None) == "setup":
            attempts.append([rep])
        elif attempts:
            attempts[-1].append(rep)
        else:
            attempts.append([rep])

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
    other_failed_reports: list[Any] = []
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
        elif getattr(rep, "failed", False):
            other_failed_reports.append(rep)

    setup_ms = float(getattr(setup_r, "duration", 0.0) or 0.0) * 1000.0 if setup_r else 0.0
    call_ms = float(getattr(call_r, "duration", 0.0) or 0.0) * 1000.0 if call_r else 0.0
    teardown_ms = float(getattr(teardown_r, "duration", 0.0) or 0.0) * 1000.0 if teardown_r else 0.0

    outcome: str | None = None
    longrepr: str | None = None

    if setup_r and setup_r.skipped:
        if hasattr(setup_r, "wasxfail"):
            outcome = "xfailed"
            longrepr = _format_xfail_reason(setup_r)
        else:
            outcome = "skipped"
            longrepr = _extract_skip_reason(getattr(setup_r, "longrepr", None))
    elif setup_r and setup_r.failed:
        outcome = "error"
        longrepr = _report_longrepr_text(setup_r)
    elif call_r is not None:
        if call_r.failed:
            outcome = "failed"
            longrepr = _report_longrepr_text(call_r)
        elif call_r.skipped:
            if hasattr(call_r, "wasxfail"):
                outcome = "xfailed"
                longrepr = _format_xfail_reason(call_r)
            else:
                outcome = "skipped"
                longrepr = _extract_skip_reason(getattr(call_r, "longrepr", None))
        elif call_r.passed:
            outcome = "xpassed" if hasattr(call_r, "wasxfail") else "passed"

    failed_subtests = [sr for sr in subtest_reports if getattr(sr, "failed", False)]
    if failed_subtests:
        if outcome in (None, "passed", "xpassed"):
            outcome = "failed"
        sub_text = "\n".join(_format_subtest_failure(sr) for sr in failed_subtests)
        longrepr = f"{longrepr}\n{sub_text}" if longrepr else sub_text

    if other_failed_reports:
        if outcome in (None, "passed", "skipped", "xfailed", "xpassed"):
            outcome = (
                "crashed"
                if any(getattr(r, "when", None) == "???" for r in other_failed_reports)
                else "failed"
            )
        extra_txt = "\n".join(
            t for t in (_report_longrepr_text(r) for r in other_failed_reports) if t
        )
        if extra_txt:
            longrepr = f"{longrepr}\n{extra_txt}" if longrepr else extra_txt

    if teardown_r and teardown_r.failed:
        if outcome in (None, "passed", "skipped", "xfailed", "xpassed"):
            outcome = "error"
        td_txt = _report_longrepr_text(teardown_r)
        if td_txt:
            longrepr = f"{longrepr}\n--- teardown ---\n{td_txt}" if longrepr else td_txt

    if outcome is None:
        return None

    if outcome in ("failed", "error", "crashed"):
        sections_text = _format_report_sections(
            [setup_r, call_r, *failed_subtests, *other_failed_reports, teardown_r]
        )
        if sections_text:
            longrepr = f"{longrepr}\n{sections_text}" if longrepr else sections_text

    return {
        "nodeid": nodeid,
        "outcome": outcome,
        "setup_ms": setup_ms,
        "call_ms": call_ms,
        "teardown_ms": teardown_ms,
        "longrepr": longrepr,
    }


def _format_xfail_reason(report: Any) -> str:
    reason = str(getattr(report, "wasxfail", "") or "").strip()
    if reason:
        if reason.startswith("reason:"):
            return reason
        return f"XFAIL: {reason}"
    text = _format_report_failure(report)
    return text or "xfail"


def _start_coverage(cfg: dict[str, Any], runner_file: str) -> Any:
    cov_data_file = cfg.get("cov_data_file")
    if not cov_data_file:
        return None
    import coverage

    cov_path = Path(cov_data_file)
    cov_path.parent.mkdir(parents=True, exist_ok=True)
    if cfg.get("cov_clear_existing"):
        with contextlib.suppress(OSError):
            cov_path.unlink()
    cov_source = [s.strip() for s in cfg.get("cov_source") or () if isinstance(s, str) and s.strip()]
    cov_include = [s.strip() for s in cfg.get("cov_include") or () if isinstance(s, str) and s.strip()]
    cov_omit = [s.strip() for s in cfg.get("cov_omit") or () if isinstance(s, str) and s.strip()]
    cov_config = cfg.get("cov_config")
    cov_branch = bool(cfg.get("cov_branch", False))
    kwargs: dict[str, Any] = {
        "data_file": cov_data_file,
        "data_suffix": False,
        "config_file": cov_config if cov_config else True,
    }
    if cov_branch:
        kwargs["branch"] = True
    if cov_source:
        kwargs["source"] = cov_source
        kwargs["source_pkgs"] = []
    elif cov_include:
        kwargs["source"] = []
        kwargs["source_pkgs"] = []
        kwargs["include"] = cov_include
    if cov_omit:
        kwargs["omit"] = cov_omit
    controller = coverage.Coverage(**kwargs)
    monitor = getattr(sys, "monitoring", None)
    if monitor is not None and all(
        monitor.get_tool(slot) is not None
        for slot in range(monitor.COVERAGE_ID, monitor.OPTIMIZER_ID + 1)
    ):
        if hasattr(controller.config, "core"):
            if controller.get_option("run:core") in (None, "sysmon"):
                controller.set_option("run:core", "ctrace")
        elif os.environ.get("COVERAGE_CORE") in (None, "sysmon"):
            controller.set_option("run:timid", True)
    configured_omit = list(controller.get_option("run:omit") or [])
    for omit_entry in (runner_file, os.path.realpath(runner_file)):
        if omit_entry and omit_entry not in configured_omit:
            configured_omit.append(omit_entry)
    controller.set_option("run:omit", configured_omit)
    controller.start()
    return controller


class _LiveStream:
    def __init__(self, port: int, token: str) -> None:
        self._sock: Any = None
        self._fp: Any = None
        if port > 0 and token:
            try:
                import socket

                sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                self._sock = sock
                self._fp = sock.makefile("w", encoding="utf-8", buffering=1)
                self.send({"type": "auth", "token": token})
            except Exception:
                self.close()

    def send(self, payload: dict[str, Any]) -> None:
        if self._fp is None:
            return
        try:
            self._fp.write(json.dumps(payload, ensure_ascii=True) + "\n")
            self._fp.flush()
        except Exception:
            self.close()

    def close(self) -> None:
        fp, self._fp = self._fp, None
        sock, self._sock = self._sock, None
        if fp is not None:
            with contextlib.suppress(Exception):
                fp.close()
        if sock is not None:
            with contextlib.suppress(Exception):
                sock.close()


_XDIST_WORKER_PLUGIN_SRC = r'''from __future__ import annotations
import atexit, contextlib, json, os, sys, types
from pathlib import Path
from typing import Any
import pytest

_STATE: dict[str, Any] = {}

def _save_cov() -> None:
    cov = _STATE.pop("cov", None)
    if cov is not None:
        with contextlib.suppress(Exception):
            cov.stop()
            cov.save()

def _extract_skip_reason(longrepr: Any) -> str:
    if isinstance(longrepr, tuple) and len(longrepr) >= 3:
        msg = str(longrepr[2]).strip()
        if msg.startswith("Skipped:"):
            msg = msg[len("Skipped:") :].strip()
        return msg or "skipped"
    text = str(longrepr or "").strip()
    if text.startswith("Skipped:"):
        text = text[len("Skipped:") :].strip()
    return text or "skipped"

def _flush_worker_meta(config: Any) -> None:
    skips = _STATE.get("collection_skips") or {}
    deselected_ids = _STATE.get("deselected_nodeids") or set()
    deselected_unnamed = int(_STATE.get("deselected_unnamed", 0) or 0)
    if not skips and not deselected_ids and not deselected_unnamed:
        return
    meta = {
        "collection_skips": dict(skips),
        "deselected_nodeids": sorted(deselected_ids),
        "deselected_unnamed": deselected_unnamed,
    }
    wo = getattr(config, "workeroutput", None)
    if isinstance(wo, dict):
        wo["_pyrn_worker_meta"] = meta
    meta_dir = _STATE.get("meta_dir")
    if not meta_dir:
        return
    wid = _STATE.get("workerid", "gw")
    Path(meta_dir).mkdir(parents=True, exist_ok=True)
    final_p = os.path.join(meta_dir, f"meta.{wid}.{os.getpid()}.json")
    tmp_p = f"{final_p}.tmp"
    with contextlib.suppress(OSError):
        with open(tmp_p, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)
        os.replace(tmp_p, final_p)
def _discard_cov() -> None:
    cov = _STATE.pop("cov", None)
    if cov is not None:
        with contextlib.suppress(Exception):
            cov.stop()

def _ensure_cov_started(workerid: str, cov_cfg: dict[str, Any]) -> None:
    if _STATE.get("cov") is not None:
        return
    shard_dir = cov_cfg.get("cov_shard_dir")
    if not shard_dir:
        return
    import coverage
    wid = "".join(c if (c.isalnum() or c in "-_") else "_" for c in str(workerid or "gw"))
    Path(shard_dir).mkdir(parents=True, exist_ok=True)
    kwargs: dict[str, Any] = {
        "data_file": os.path.join(shard_dir, f".coverage.{wid}.{os.getpid()}"),
        "data_suffix": False,
        "config_file": cov_cfg.get("cov_config") or True,
    }
    if cov_cfg.get("cov_branch"):
        kwargs["branch"] = True
    src = [s.strip() for s in cov_cfg.get("cov_source") or () if isinstance(s, str) and s.strip()]
    inc = [s.strip() for s in cov_cfg.get("cov_include") or () if isinstance(s, str) and s.strip()]
    omit = [s.strip() for s in cov_cfg.get("cov_omit") or () if isinstance(s, str) and s.strip()]
    if src:
        kwargs.update(source=src, source_pkgs=[])
    elif inc:
        kwargs.update(source=[], source_pkgs=[], include=inc)
    if omit:
        kwargs["omit"] = omit
    cov = coverage.Coverage(**kwargs)
    mon = getattr(sys, "monitoring", None)
    if mon is not None and all(mon.get_tool(s) is not None for s in range(mon.COVERAGE_ID, mon.OPTIMIZER_ID + 1)):
        if hasattr(cov.config, "core") and cov.get_option("run:core") in (None, "sysmon"):
            cov.set_option("run:core", "ctrace")
        elif os.environ.get("COVERAGE_CORE") in (None, "sysmon"):
            cov.set_option("run:timid", True)
    omits = list(cov.get_option("run:omit") or [])
    for p in (__file__, os.path.realpath(__file__)):
        if p and p not in omits:
            omits.append(p)
    cov.set_option("run:omit", omits)
    cov.start()
    _STATE["cov"] = cov
    atexit.register(_save_cov)

def _norm_repo_rel(path_str: str, root_str: str, root_lower: str) -> str:
    if not path_str:
        return ""
    try:
        abs_p = os.path.abspath(path_str)
        cands = [abs_p]
        real_p = os.path.realpath(path_str)
        if real_p != abs_p:
            cands.append(real_p)
    except OSError:
        return path_str.replace("\\", "/")
    for cand in cands:
        if sys.platform == "win32":
            if cand.lower().startswith(root_lower):
                return cand[len(root_str) :].replace("\\", "/")
        elif cand.startswith(root_str):
            return cand[len(root_str) :].replace("\\", "/")
    return path_str.replace("\\", "/")

def _norm_nodeid(nodeid: str) -> str:
    if not nodeid:
        return ""
    root_str = _STATE.get("root_str", "")
    root_lower = _STATE.get("root_lower", "")
    pytest_root = _STATE.get("pytest_rootpath")
    path_part, sep, suffix = nodeid.partition("::")
    if not path_part or path_part == ".":
        return nodeid.replace("\\", "/")
    root_trimmed = root_str.rstrip("\\/")
    if pytest_root is not None and not os.path.isabs(path_part):
        cand_pt = os.path.abspath(os.path.join(pytest_root, path_part))
        cand_root = os.path.abspath(os.path.join(root_trimmed, path_part))
        full_p = cand_root if (cand_pt != cand_root and not os.path.exists(cand_pt) and os.path.exists(cand_root)) else cand_pt
        try:
            real_full = os.path.realpath(full_p)
        except OSError:
            real_full = full_p
        rel = "." if os.path.normcase(real_full) == os.path.normcase(root_trimmed) else _norm_repo_rel(full_p, root_str, root_lower)
    elif os.path.isabs(path_part):
        rel = _norm_repo_rel(path_part, root_str, root_lower)
    else:
        rel = path_part.replace("\\", "/")
    return f"{rel}{sep}{suffix}" if sep else rel

@pytest.hookimpl(tryfirst=True)
def pytest_load_initial_conftests(early_config: Any, parser: Any, args: Any) -> None:
    workerid = os.environ.get("PYTEST_XDIST_WORKER", "")
    raw_cfg = os.environ.get("_PYRN_NATIVE_XDIST_WORKER_CFG", "")
    if not workerid or not raw_cfg:
        return
    cov_cfg = (json.loads(raw_cfg) or {}).get("cov") or {}
    if cov_cfg.get("cov_shard_dir"):
        _ensure_cov_started(workerid, cov_cfg)

def pytest_configure(config: Any) -> None:
    workerinput = getattr(config, "workerinput", None)
    if workerinput is None:
        _discard_cov()
        return
    config.addinivalue_line("markers", "no_cache: always execute this test without result reuse")
    raw_cfg = os.environ.get("_PYRN_NATIVE_XDIST_WORKER_CFG", "")
    if not raw_cfg:
        return
    cfg = json.loads(raw_cfg)
    _STATE["root_str"] = str(cfg.get("root_str") or "")
    _STATE["root_lower"] = str(cfg.get("root_lower") or "")
    _STATE["workerid"] = "".join(
        c if (c.isalnum() or c in "-_") else "_" for c in str(workerinput.get("workerid", "gw"))
    )
    _STATE["meta_dir"] = str(cfg.get("meta_dir") or "")
    _STATE["collection_skips"] = {}
    _STATE["deselected_nodeids"] = set()
    _STATE["deselected_unnamed"] = 0
    rp = getattr(config, "rootpath", None)
    if rp is not None:
        try:
            _STATE["pytest_rootpath"] = os.path.realpath(str(rp))
        except OSError:
            with contextlib.suppress(OSError):
                _STATE["pytest_rootpath"] = os.path.abspath(str(rp))
    lf = cfg.get("lf") or {}
    lf_mode = str(lf.get("mode") or "")
    lf_raw = lf.get("by_file") or {}
    lf_by_file = {
        str(k).replace("\\", "/"): {str(v).replace("\\", "/") for v in vals}
        for k, vals in lf_raw.items()
        if isinstance(vals, list) and vals
    }
    if lf_mode in ("filter", "first") and lf_by_file:
        _STATE["lf_mode"] = lf_mode
        _STATE["lf_no_failures"] = str(lf.get("no_failures") or "all")
        _STATE["lf_by_file"] = lf_by_file
    cov_cfg = cfg.get("cov") or {}
    if not cov_cfg.get("cov_shard_dir"):
        return
    _ensure_cov_started(str(workerinput.get("workerid", "gw")), cov_cfg)
    if not any(
        getattr(config.pluginmanager.getplugin(n), "__name__", None) == "pytest_cov.plugin"
        for n in ("pytest_cov", "pytest_cov.plugin", "cov")
    ):
        config.addinivalue_line("markers", "no_cover: disable coverage for this test.")
        @pytest.fixture
        def no_cover() -> None: pass
        mod = types.ModuleType("_pyrn_xdist_no_cover")
        mod.no_cover = no_cover
        config.pluginmanager.register(mod, "pyrn-xdist-no-cover")

@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: Any, items: list[Any]) -> None:
    lf_mode = _STATE.get("lf_mode")
    lf_by_file = _STATE.get("lf_by_file")
    if lf_mode not in ("filter", "first") or not lf_by_file:
        return
    def _matches(nodeid: str) -> bool:
        norm = _norm_nodeid(nodeid).replace("\\", "/")
        rel_file = norm.split("::", 1)[0]
        entries = lf_by_file.get(rel_file)
        return bool(entries) and (norm in entries or rel_file in entries)
    matched = [item for item in items if _matches(item.nodeid)]
    if lf_mode == "filter":
        if matched:
            deselected = [item for item in items if not _matches(item.nodeid)]
            if deselected:
                config.hook.pytest_deselected(items=deselected)
            items[:] = matched
        elif _STATE.get("lf_no_failures") == "none" and items:
            config.hook.pytest_deselected(items=list(items))
            items[:] = []
    elif lf_mode == "first" and matched:
        others = [item for item in items if not _matches(item.nodeid)]
        items[:] = matched + others

@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_call(item: Any) -> Any:
    cov = _STATE.get("cov")
    if cov is None or not (item.get_closest_marker("no_cover") or "no_cover" in getattr(item, "fixturenames", ())):
        yield
        return
    cov.stop()
    try:
        yield
    finally:
        cov.start()

def pytest_deselected(items: list[Any]) -> None:
    if "deselected_nodeids" not in _STATE:
        return
    for item in items or ():
        nid = _norm_nodeid(str(getattr(item, "nodeid", "") or ""))
        if nid:
            _STATE["deselected_nodeids"].add(nid)
        else:
            _STATE["deselected_unnamed"] = int(_STATE.get("deselected_unnamed", 0) or 0) + 1

def pytest_collectreport(report: Any) -> None:
    if not getattr(report, "skipped", False) or "collection_skips" not in _STATE:
        return
    nodeid = _norm_nodeid(str(getattr(report, "nodeid", "") or ""))
    if nodeid:
        _STATE["collection_skips"][nodeid] = _extract_skip_reason(getattr(report, "longrepr", None))

def pytest_collection_finish(session: Any) -> None:
    _flush_worker_meta(session.config)

@pytest.hookimpl(trylast=True)
def pytest_sessionfinish(session: Any, exitstatus: Any) -> None:
    _flush_worker_meta(session.config)
    _save_cov()
'''


class _PyrnNativePlugin:
    MAX_WARNING_GROUPS = 200

    def __init__(
        self,
        root_str: str,
        root_lower: str,
        silence_terminal: bool,
        live_stream: _LiveStream | None = None,
        cov: Any = None,
        cov_cfg: dict[str, Any] | None = None,
        lf_cfg: dict[str, Any] | None = None,
        runner_file: str = "",
    ) -> None:
        self.root_str = root_str
        self.root_lower = root_lower
        self.pytest_rootpath: str | None = None
        self.silence_terminal = silence_terminal
        self.live_stream = live_stream
        self.cov = cov
        self.cov_cfg = cov_cfg
        self.lf_cfg = lf_cfg
        self.runner_file = runner_file
        self.is_xdist_worker = False
        self.is_xdist_controller = False
        self.xdist_cov_active = False
        self._xdist_meta_dir: str = ""
        self._saved_env: dict[str, str | None] = {}
        self._patched_sys_paths: list[tuple[list[str], str]] = []
        self.collect_start = time.perf_counter()
        self.collect_ms = 0.0
        self.collection_finished = False
        self.collected_nodeids: list[str] = []
        self.deselected = 0
        self._xdist_deselected_nodeids: set[str] = set()
        self._xdist_deselected_unnamed = 0
        self.collection_errors: list[str] = []
        self._seen_collection_errors: set[str] = set()
        self.collection_skips: dict[str, str] = {}
        self.completed_records: list[dict[str, Any]] = []
        self.active_reports: dict[tuple[str, str], list[Any]] = {}
        self._last_crashed_worker_id: str = ""
        self._crashed_worker_ids: set[str] = set()
        self.warning_groups: dict[tuple[str, str, str, str, str, int], int] = {}
        self.warnings_dropped = 0
        self.warnings_suppressed = False

    def _activate_xdist_worker(self) -> None:
        base_dir = os.path.dirname(self.runner_file) if self.runner_file else ""
        if not base_dir and self.cov_cfg and self.cov_cfg.get("cov_shard_dir"):
            base_dir = os.path.dirname(str(self.cov_cfg["cov_shard_dir"]))
        if not base_dir:
            return
        plugin_dir = os.path.join(base_dir, "xdist-plugin")
        Path(plugin_dir).mkdir(parents=True, exist_ok=True)
        plugin_file = os.path.join(plugin_dir, "_pyrn_xdist_worker.py")
        with open(plugin_file, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_XDIST_WORKER_PLUGIN_SRC)
        use_cov = bool(self.cov is not None and self.cov_cfg and self.cov_cfg.get("cov_shard_dir"))
        if use_cov:
            Path(str(self.cov_cfg["cov_shard_dir"])).mkdir(parents=True, exist_ok=True)
        self._xdist_meta_dir = os.path.join(base_dir, "xdist-meta")
        worker_cfg: dict[str, Any] = {
            "root_str": self.root_str,
            "root_lower": self.root_lower,
            "meta_dir": self._xdist_meta_dir,
            "lf": self.lf_cfg,
            "cov": self.cov_cfg if use_cov else None,
        }
        self._saved_env = {
            "PYTHONPATH": os.environ.get("PYTHONPATH"),
            "PYTEST_PLUGINS": os.environ.get("PYTEST_PLUGINS"),
            "_PYRN_NATIVE_XDIST_WORKER_CFG": os.environ.get("_PYRN_NATIVE_XDIST_WORKER_CFG"),
        }
        prev_pp = os.environ.get("PYTHONPATH")
        os.environ["PYTHONPATH"] = f"{prev_pp}{os.pathsep}{plugin_dir}" if prev_pp else plugin_dir
        prev_plugs = os.environ.get("PYTEST_PLUGINS", "").strip()
        plugs = [p.strip() for p in prev_plugs.split(",") if p.strip()]
        if "_pyrn_xdist_worker" not in plugs:
            plugs.append("_pyrn_xdist_worker")
        os.environ["PYTEST_PLUGINS"] = ",".join(plugs)
        os.environ["_PYRN_NATIVE_XDIST_WORKER_CFG"] = json.dumps(worker_cfg)
        for mod_name in ("xdist.plugin", "xdist.workermanage"):
            mod = sys.modules.get(mod_name)
            frozen = getattr(mod, "_sys_path", None)
            if isinstance(frozen, list) and plugin_dir not in frozen:
                frozen.append(plugin_dir)
                self._patched_sys_paths.append((frozen, plugin_dir))
        if use_cov and self.cov is not None:
            with contextlib.suppress(Exception):
                self.cov.stop()
            self.xdist_cov_active = True

    def cleanup_xdist_worker(self) -> None:
        for frozen, entry in self._patched_sys_paths:
            with contextlib.suppress(ValueError):
                frozen.remove(entry)
        self._patched_sys_paths.clear()
        for key, prev in self._saved_env.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        self._saved_env.clear()

    def _norm_nodeid(self, nodeid: str) -> str:
        if not nodeid:
            return ""
        path_part, sep, suffix = nodeid.partition("::")
        if not path_part or path_part == ".":
            return nodeid.replace("\\", "/")
        root_trimmed = self.root_str.rstrip("\\/")
        if self.pytest_rootpath is not None and not os.path.isabs(path_part):
            cand_pytest = os.path.abspath(os.path.join(self.pytest_rootpath, path_part))
            cand_root = os.path.abspath(os.path.join(root_trimmed, path_part))
            if (
                cand_pytest != cand_root
                and not os.path.exists(cand_pytest)
                and os.path.exists(cand_root)
            ):
                full_path = cand_root
            else:
                full_path = cand_pytest
            try:
                real_full = os.path.realpath(full_path)
            except OSError:
                real_full = full_path
            if os.path.normcase(real_full) == os.path.normcase(root_trimmed):
                rel = "."
            else:
                rel = _norm_repo_rel(full_path, self.root_str, self.root_lower)
        elif os.path.isabs(path_part):
            rel = _norm_repo_rel(path_part, self.root_str, self.root_lower)
        else:
            rel = path_part.replace("\\", "/")
        return f"{rel}{sep}{suffix}" if sep else rel

    def pytest_configure(self, config: Any) -> None:
        self.is_xdist_worker = hasattr(config, "workerinput")
        if self.is_xdist_worker:
            config.addinivalue_line(
                "markers", "no_cache: always execute this test without result reuse"
            )
            return
        rp = getattr(config, "rootpath", None)
        if rp is not None:
            try:
                self.pytest_rootpath = os.path.realpath(str(rp))
            except OSError:
                with contextlib.suppress(OSError):
                    self.pytest_rootpath = os.path.abspath(str(rp))
        config.addinivalue_line(
            "markers", "no_cache: always execute this test without result reuse"
        )
        self.is_xdist_controller = (
            not bool(getattr(config.option, "collectonly", False))
            and getattr(config.option, "dist", "no") != "no"
            and bool(getattr(config.option, "tx", None))
        )
        if self.is_xdist_controller:
            self._activate_xdist_worker()
        if self.cov is not None:
            has_pytest_cov = any(
                getattr(config.pluginmanager.getplugin(name), "__name__", None) == "pytest_cov.plugin"
                for name in ("pytest_cov", "pytest_cov.plugin", "cov")
            )
            if not has_pytest_cov:
                config.addinivalue_line("markers", "no_cover: disable coverage for this test.")
                import pytest

                @pytest.fixture
                def no_cover() -> None:
                    """Request the same call-phase exclusion as pytest.mark.no_cover."""

                cover_mod = types.ModuleType("_pyrn_native_no_cover")
                cover_mod.no_cover = no_cover
                config.pluginmanager.register(cover_mod, "pyrn-native-no-cover")
        self.warnings_suppressed = bool(getattr(config.option, "disable_warnings", False))
        if self.silence_terminal:
            tr = config.pluginmanager.get_plugin("terminalreporter")
            if tr is not None and hasattr(tr, "_tw"):
                tr._tw._file = io.StringIO()

    def pytest_sessionstart(self, session: Any) -> None:
        if self.is_xdist_worker:
            return
        self.collect_start = time.perf_counter()

    def _record_collected(self, raw_nodeids: list[str]) -> None:
        self.collection_finished = True
        self.collect_ms = max(0.0, (time.perf_counter() - self.collect_start) * 1000.0)
        self.collected_nodeids = [self._norm_nodeid(nid) for nid in raw_nodeids]
        if self.live_stream is not None:
            files = {nid.split("::", 1)[0] for nid in self.collected_nodeids if nid}
            self.live_stream.send(
                {
                    "type": "collected",
                    "count": len(self.collected_nodeids),
                    "files": len(files),
                }
            )

    def pytest_collection_finish(self, session: Any) -> None:
        if self.is_xdist_worker:
            return
        self._record_collected(
            [str(item.nodeid) for item in getattr(session, "items", ()) or ()]
        )

    def _on_xdist_collection_finished(self, ids: Any) -> None:
        if self.is_xdist_worker or self.collection_finished:
            return
        self._record_collected([str(nid) for nid in (ids or ())])

    def pytest_deselected(self, items: list[Any]) -> None:
        if self.is_xdist_worker:
            return
        self.deselected += len(items)

    def _record_collection_error(self, entry: str, emit_live: bool = True) -> None:
        if entry in self._seen_collection_errors:
            return
        self._seen_collection_errors.add(entry)
        self.collection_errors.append(entry)
        if emit_live and self.live_stream is not None:
            self.live_stream.send({"type": "collect_error"})

    def pytest_collectreport(self, report: Any) -> None:
        if self.is_xdist_worker:
            return
        if report.failed:
            text = _format_report_failure(report)
            if text:
                nid = self._norm_nodeid(str(getattr(report, "nodeid", "") or ""))
                path = nid.partition("::")[0]
                entry = f"{path}: {text}" if (path and path != ".") else text
                self._record_collection_error(entry, emit_live=True)
            elif self.live_stream is not None:
                self.live_stream.send({"type": "collect_error"})
        elif report.skipped:
            nodeid = self._norm_nodeid(str(getattr(report, "nodeid", "") or ""))
            if nodeid:
                self.collection_skips[nodeid] = _extract_skip_reason(getattr(report, "longrepr", None))

    def _finalize_reports(self, nodeid: str, reports: list[Any]) -> None:
        rec = _aggregate_item_reports(nodeid, reports)
        if rec is None:
            return
        self.completed_records.append(rec)
        if self.live_stream is None:
            return
        duration_ms = max(
            0.0,
            float(rec["setup_ms"]) + float(rec["call_ms"]) + float(rec["teardown_ms"]),
        )
        ev: dict[str, Any] = {
            "type": "test_finished",
            "nodeid": rec["nodeid"],
            "outcome": rec["outcome"],
            "duration_ms": duration_ms,
        }
        if rec["longrepr"]:
            lr = str(rec["longrepr"])
            if len(lr) > 4096:
                lr = lr[:4096] + "\n... (truncated)"
            ev["longrepr"] = lr
        self.live_stream.send(ev)

    def pytest_runtest_logstart(self, nodeid: str, location: Any) -> None:
        if self.is_xdist_worker:
            return
        norm_nid = self._norm_nodeid(nodeid)
        stale = self.active_reports.pop(("", norm_nid), None)
        if stale:
            self._finalize_reports(norm_nid, stale)
        if self.live_stream is not None:
            self.live_stream.send({"type": "test_started", "nodeid": norm_nid})

    def effective_deselected(self) -> int:
        xdist_deselected = len(self._xdist_deselected_nodeids) + self._xdist_deselected_unnamed
        return max(self.deselected, xdist_deselected)

    def _merge_worker_meta(self, meta: Any) -> None:
        if not isinstance(meta, dict):
            return
        skips = meta.get("collection_skips")
        if isinstance(skips, dict):
            for raw_nid, reason in skips.items():
                nid = self._norm_nodeid(str(raw_nid or ""))
                if nid:
                    self.collection_skips.setdefault(nid, str(reason or "skipped"))
        deselected_ids = meta.get("deselected_nodeids")
        if isinstance(deselected_ids, list):
            for raw_nid in deselected_ids:
                nid = self._norm_nodeid(str(raw_nid or ""))
                if nid:
                    self._xdist_deselected_nodeids.add(nid)
        unnamed = meta.get("deselected_unnamed")
        if isinstance(unnamed, int) and unnamed > self._xdist_deselected_unnamed:
            self._xdist_deselected_unnamed = unnamed

    def _load_xdist_worker_meta(self) -> None:
        if not self._xdist_meta_dir or not os.path.isdir(self._xdist_meta_dir):
            return
        for name in sorted(os.listdir(self._xdist_meta_dir)):
            if not (name.startswith("meta.") and name.endswith(".json")):
                continue
            with contextlib.suppress(Exception):
                with open(os.path.join(self._xdist_meta_dir, name), encoding="utf-8") as fh:
                    self._merge_worker_meta(json.load(fh))

    def _on_xdist_node_down(self, node: Any, error: Any) -> None:
        if self.is_xdist_worker:
            return
        wo = getattr(node, "workeroutput", None)
        if isinstance(wo, dict):
            self._merge_worker_meta(wo.get("_pyrn_worker_meta"))
        if not error:
            return
        wid = str(getattr(getattr(node, "gateway", None), "id", "") or "")
        if wid:
            self._last_crashed_worker_id = wid
            self._crashed_worker_ids.add(wid)

    def _resolve_crash_worker_id(self, nodeid: str, report: Any) -> str:
        raw_lr = str(getattr(report, "longrepr", "") or "")
        parsed_wid = ""
        if "worker '" in raw_lr:
            parsed_wid = raw_lr.split("worker '", 1)[1].split("'", 1)[0]
        if self._last_crashed_worker_id and (
            not parsed_wid or parsed_wid == self._last_crashed_worker_id
        ):
            wid = self._last_crashed_worker_id
            self._last_crashed_worker_id = ""
            return wid
        if parsed_wid:
            return parsed_wid
        pending_wids = [wid for (wid, nid) in self.active_reports if nid == nodeid and wid]
        for wid in pending_wids:
            if wid in self._crashed_worker_ids:
                return wid
        if len(pending_wids) == 1:
            return pending_wids[0]
        for wid in pending_wids:
            if f"'{wid}'" in raw_lr or f" {wid} " in raw_lr:
                return wid
        return ""

    def pytest_runtest_logreport(self, report: Any) -> None:
        if self.is_xdist_worker:
            return
        node = getattr(report, "node", None)
        worker_id = str(getattr(getattr(node, "gateway", None), "id", "") or "")
        nodeid = self._norm_nodeid(report.nodeid)
        is_crash = getattr(report, "when", None) == "???"
        if not worker_id and is_crash:
            worker_id = self._resolve_crash_worker_id(nodeid, report)
        key = (worker_id, nodeid)
        self.active_reports.setdefault(key, []).append(report)
        if is_crash:
            # xdist's handle_crashitem emits a synthetic `when="???"` report without a
            # subsequent teardown or `pytest_runtest_logfinish`; finalize it immediately so
            # the live stream (and Rust watchdog) clear this test right away.
            reports = self.active_reports.pop(key, None)
            if reports:
                self._finalize_reports(nodeid, reports)

    def pytest_runtest_logfinish(self, nodeid: str, location: Any) -> None:
        if self.is_xdist_worker:
            return
        norm_nid = self._norm_nodeid(nodeid)
        reports = self.active_reports.pop(("", norm_nid), None)
        if reports:
            self._finalize_reports(norm_nid, reports)
            return
        matching = [key for key in self.active_reports if key[1] == norm_nid]
        if not matching:
            return
        target_key = matching[0]
        if len(matching) > 1:
            for key in matching:
                if any(
                    not _is_subtest_report(r) and getattr(r, "when", None) == "teardown"
                    for r in self.active_reports[key]
                ):
                    target_key = key
                    break
        reports = self.active_reports.pop(target_key, None)
        if reports:
            self._finalize_reports(norm_nid, reports)

    def pytest_sessionfinish(self, session: Any, exitstatus: Any) -> None:
        if self.is_xdist_worker:
            return
        self._load_xdist_worker_meta()
        for key in list(self.active_reports):
            reports = self.active_reports.pop(key, None)
            if reports:
                self._finalize_reports(key[1], reports)

    def pytest_warning_recorded(
        self,
        warning_message: Any,
        when: str,
        nodeid: str,
        location: Any,
    ) -> None:
        if self.is_xdist_worker:
            return
        cat = getattr(warning_message, "category", None)
        category = getattr(cat, "__name__", str(cat or "Warning"))
        message = str(getattr(warning_message, "message", ""))
        filename = _norm_repo_rel(
            str(getattr(warning_message, "filename", "") or ""),
            self.root_str,
            self.root_lower,
        )
        lineno = int(getattr(warning_message, "lineno", 0) or 0)
        norm_nid = self._norm_nodeid(str(nodeid or ""))
        key = (str(when or ""), norm_nid, category, message, filename, lineno)
        if key in self.warning_groups:
            self.warning_groups[key] += 1
        elif len(self.warning_groups) < self.MAX_WARNING_GROUPS:
            self.warning_groups[key] = 1
        else:
            self.warnings_dropped += 1

    def pytest_internalerror(self, excrepr: Any, excinfo: Any) -> None:
        if self.is_xdist_worker:
            return
        text = str(excrepr or "").strip()
        if text:
            self._record_collection_error(text, emit_live=False)


def _filter_ignored_collect_paths(
    paths: list[str],
    raw_init_paths: list[Any],
    session: Any,
    py_config: Any,
    project_root: Path,
    invocation_dir: Path,
) -> list[str]:
    root_abs = Path(os.path.abspath(str(project_root)))
    inv_abs = Path(os.path.abspath(str(invocation_dir)))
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
        try:
            pm._loadconftestmodules(
                parent_dir,
                importmode,
                py_config.rootpath,
                consider_namespace_packages=consider_ns_pkgs,
            )
        except TypeError:
            pm._loadconftestmodules(parent_dir, importmode, py_config.rootpath)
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
            os.path.abspath(str(p_obj if p_obj.is_absolute() else (inv_abs / p_obj)))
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
                if hasattr(pm, "_is_in_confcutdir") and not pm._is_in_confcutdir(parent):
                    break
                chain.insert(0, parent)

        ignored = False
        last_is_file = abs_p.is_file()
        try:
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
        except Exception:
            # Preserve path so pytest's native collection reports any conftest import failure.
            ignored = False
        if not ignored:
            kept.append(raw_p)

    return kept


def _parse_major_minor_version(raw: Any) -> tuple[int, int] | None:
    if not isinstance(raw, str):
        return None
    trimmed = raw.strip().strip("'\" ")
    parts = trimmed.split(".")
    if len(parts) < 2:
        return None
    parsed: list[int] = []
    for seg in parts[:2]:
        digits = ""
        for ch in seg:
            if "0" <= ch <= "9":
                digits += ch
            else:
                break
        if not digits:
            return None
        parsed.append(int(digits))
    return (parsed[0], parsed[1])


def _main() -> int:
    report_path = os.environ.pop("_PYRN_NATIVE_PYTEST_REPORT_PATH", "")
    raw_cfg = os.environ.pop("_PYRN_NATIVE_PYTEST_CFG", "{}")
    cfg = json.loads(raw_cfg) if raw_cfg else {}
    runner_file = os.path.abspath(__file__)
    _strip_runner_from_sys_path()

    argv = sys.argv[1:]
    sys.argv = ["pytest", *argv]

    raw_root = cfg.get("project_root") or os.getcwd()
    try:
        root_s = os.path.realpath(raw_root)
    except OSError:
        root_s = os.path.abspath(raw_root)
    if not root_s.endswith(os.sep):
        root_s = root_s + os.sep
    root_lower = root_s.lower()

    if cfg.get("enforce_runtime_floor"):
        py_ver = ".".join(map(str, sys.version_info[:3]))
        pytest_mod: Any = None
        pytest_ver: str | None = None
        try:
            import pytest as _pytest_mod

            pytest_mod = _pytest_mod
            raw_ver = getattr(_pytest_mod, "__version__", None)
            if isinstance(raw_ver, str) and raw_ver.strip():
                pytest_ver = raw_ver
        except Exception:
            pytest_ver = None
        pt_mm = _parse_major_minor_version(pytest_ver)
        if sys.version_info[:2] < (3, 12) or pt_mm is None or pt_mm < (8, 4):
            if report_path:
                with open(report_path, "w", encoding="utf-8") as fh:
                    json.dump(
                        {
                            "exit_code": 2,
                            "collection_finished": False,
                            "runtime_floor_error": {
                                "python": py_ver,
                                "pytest": pytest_ver,
                            },
                        },
                        fh,
                    )
            return 2
        pytest = pytest_mod
    else:
        import pytest

    cov = None
    cov_error: str | None = None
    cov_saved = False
    try:
        cov = _start_coverage(cfg, runner_file)
    except Exception as exc:
        cov_error = f"coverage initialization failed: {type(exc).__name__}: {exc}"

    stream_port = int(cfg.get("stream_port") or 0)
    stream_token = str(cfg.get("stream_token") or "")
    live_stream = _LiveStream(stream_port, stream_token) if stream_port > 0 else None

    lf_mode = str(cfg.get("last_failed_mode") or "")
    lf_by_file_raw = cfg.get("last_failed_by_file") or {}
    lf_by_file: dict[str, set[str]] = {
        str(k).replace("\\", "/"): {str(v).replace("\\", "/") for v in vals}
        for k, vals in lf_by_file_raw.items()
        if isinstance(vals, list) and vals
    }
    lf_no_failures = str(cfg.get("last_failed_no_failures") or "all")
    lf_cfg = (
        {
            "mode": lf_mode,
            "no_failures": lf_no_failures,
            "by_file": lf_by_file_raw,
        }
        if lf_mode in ("filter", "first") and lf_by_file
        else None
    )
    cov_cfg = (
        {
            "cov_shard_dir": cfg.get("cov_shard_dir"),
            "cov_source": cfg.get("cov_source"),
            "cov_include": cfg.get("cov_include"),
            "cov_omit": cfg.get("cov_omit"),
            "cov_config": cfg.get("cov_config"),
            "cov_branch": bool(cfg.get("cov_branch", False)),
        }
        if cfg.get("cov_shard_dir")
        else None
    )
    plugin = _PyrnNativePlugin(
        root_str=root_s,
        root_lower=root_lower,
        silence_terminal=bool(cfg.get("silence_terminal", False)),
        live_stream=live_stream,
        cov=cov,
        cov_cfg=cov_cfg,
        lf_cfg=lf_cfg,
        runner_file=runner_file,
    )

    class _XdistControllerHook:
        @pytest.hookimpl(optionalhook=True)
        def pytest_xdist_node_collection_finished(self, node: Any, ids: Any) -> None:
            plugin._on_xdist_collection_finished(ids)

        @pytest.hookimpl(optionalhook=True)
        def pytest_testnodedown(self, node: Any, error: Any) -> None:
            plugin._on_xdist_node_down(node, error)

    plugins: list[Any] = [plugin, _XdistControllerHook()]
    if cov is not None:

        class _NoCoverHook:
            @pytest.hookimpl(hookwrapper=True)
            def pytest_runtest_call(self, item: Any) -> Any:
                # Mirror pytest-cov: leave fixture setup/teardown covered and pause only the call phase.
                if not (
                    item.get_closest_marker("no_cover")
                    or "no_cover" in getattr(item, "fixturenames", ())
                ):
                    yield
                    return
                cov.stop()
                try:
                    yield
                finally:
                    cov.start()

        plugins.append(_NoCoverHook())
    if lf_mode in ("filter", "first") and lf_by_file:

        def _matches_lf(nodeid: str) -> bool:
            norm = plugin._norm_nodeid(nodeid).replace("\\", "/")
            rel_file = norm.split("::", 1)[0]
            entries = lf_by_file.get(rel_file)
            return bool(entries) and (norm in entries or rel_file in entries)

        class _LastFailedHook:
            @pytest.hookimpl(trylast=True)
            def pytest_collection_modifyitems(self, config: Any, items: list[Any]) -> None:
                matched = [item for item in items if _matches_lf(item.nodeid)]
                if lf_mode == "filter":
                    if matched:
                        deselected = [item for item in items if not _matches_lf(item.nodeid)]
                        if deselected:
                            config.hook.pytest_deselected(items=deselected)
                        items[:] = matched
                    elif lf_no_failures == "none" and items:
                        config.hook.pytest_deselected(items=list(items))
                        items[:] = []
                elif lf_mode == "first" and matched:
                    others = [item for item in items if not _matches_lf(item.nodeid)]
                    items[:] = matched + others

        plugins.append(_LastFailedHook())
    hybrid_init_paths = cfg.get("hybrid_explicit_init_paths")
    if hybrid_init_paths is not None:

        class _HybridIgnoreCollectHook:
            @pytest.hookimpl(hookwrapper=True, tryfirst=True)
            def pytest_collection(self, session: Any) -> Any:
                inv_dir = (
                    getattr(getattr(session.config, "invocation_params", None), "dir", None)
                    or os.getcwd()
                )
                session.config.args = _filter_ignored_collect_paths(
                    list(session.config.args),
                    hybrid_init_paths,
                    session,
                    session.config,
                    Path(raw_root),
                    Path(str(inv_dir)),
                )
                yield

        plugins.append(_HybridIgnoreCollectHook())
    orig_locate_config = None
    fp_mod = None
    if cfg.get("isolate_missing_config"):
        with contextlib.suppress(Exception):
            import _pytest.config.findpaths as _fp

            fp_mod = _fp
            orig_locate_config = _fp.locate_config
            _root_path = Path(cfg.get("project_root") or os.getcwd())
            _has_ignored_tuple = "ignored_config_files" in getattr(
                getattr(orig_locate_config, "__code__", None), "co_varnames", ()
            )

            def _isolated_locate_config(invocation_dir: Any, args: Any) -> Any:
                if _has_ignored_tuple:
                    return (_root_path, None, {}, [])
                return (_root_path, None, {})

            _fp.locate_config = _isolated_locate_config
    exit_code = 2
    if cov_error is None:
        try:
            raw_code = pytest.main(argv, plugins=plugins)
            exit_code = int(raw_code)
        except SystemExit as exc:
            if isinstance(exc.code, int):
                exit_code = exc.code
            elif exc.code is None:
                exit_code = 0
            else:
                exit_code = 1
                plugin.collection_errors.append(str(exc.code))
        finally:
            plugin.cleanup_xdist_worker()
            if fp_mod is not None and orig_locate_config is not None:
                fp_mod.locate_config = orig_locate_config
            if live_stream is not None:
                live_stream.close()
            if cov is not None and not plugin.xdist_cov_active:
                with contextlib.suppress(Exception):
                    cov.stop()
                    cov.save()
                    cov_saved = True
    else:
        if fp_mod is not None and orig_locate_config is not None:
            fp_mod.locate_config = orig_locate_config
        if live_stream is not None:
            live_stream.close()

    plugin._load_xdist_worker_meta()
    results: list[dict[str, Any]] = list(plugin.completed_records)
    for (_wid, norm_nid), reports in plugin.active_reports.items():
        rec = _aggregate_item_reports(norm_nid, reports)
        if rec is not None:
            results.append(rec)

    warnings_out = [
        {
            "when": when,
            "nodeid": nodeid,
            "category": category,
            "message": message,
            "filename": filename,
            "lineno": lineno,
            "count": count,
        }
        for (when, nodeid, category, message, filename, lineno), count in plugin.warning_groups.items()
    ]

    payload = {
        "exit_code": exit_code,
        "collection_finished": plugin.collection_finished,
        "collect_ms": plugin.collect_ms,
        "collected_nodeids": plugin.collected_nodeids,
        "deselected": plugin.effective_deselected(),
        "collection_errors": plugin.collection_errors,
        "collection_skips": plugin.collection_skips,
        "warnings": warnings_out,
        "warnings_dropped": plugin.warnings_dropped,
        "warnings_suppressed": plugin.warnings_suppressed,
        "results": results,
        "cov_saved": cov_saved,
        "cov_error": cov_error,
        "xdist_cov_active": plugin.xdist_cov_active,
    }
    if report_path and not plugin.is_xdist_worker:
        with open(report_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(_main())
"#;

/// Reason why native `python -m pytest` execution was selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativePytestReason {
    /// Explicit `--backend=pytest` or `.pyrn.toml` `[runner].backend = "pytest"`.
    Explicit,
    /// `Auto` mode routed a tiny cold run (`<= 2` discovered test files).
    AutoTinyCold { discovered_files: usize },
    /// `Auto` mode routed a statically confirmed single-unit cold run (`scheduled_units == 1`).
    AutoSingleUnit { discovered_files: usize },
    /// `Auto` mode routed an interactive or inspection flag (`--pdb`, `--markers`, `--fixtures`, `-- --trace`).
    AutoInteractive,
    /// Every discovered test file matched `pytest_files`, so the entire run delegated directly to
    /// native `pytest` without spawning an empty PyRN worker pool.
    HybridAllQuarantined { quarantined_files: usize },
    /// Quarantined file subset executing as the native `pytest` lane of a hybrid split run.
    HybridLane { quarantined_files: usize },
}

impl NativePytestReason {
    /// Machine-readable `RunReport.worker_limit_reason` tag.
    #[must_use]
    pub const fn limit_reason(self) -> &'static str {
        match self {
            Self::Explicit => "explicit_pytest_backend",
            Self::AutoTinyCold { .. } => "auto_native_pytest",
            Self::AutoSingleUnit { .. } => "auto_single_unit_pytest",
            Self::AutoInteractive => "auto_interactive_pytest",
            Self::HybridAllQuarantined { .. } => "hybrid_pytest_quarantine",
            Self::HybridLane { .. } => "hybrid_pytest_lane",
        }
    }

    /// Whether the embedded native `pytest` runner enforces PyRN's `Python >= 3.12` /
    /// `pytest >= 8.4` runtime floor in-process before pytest imports or collects user tests.
    #[must_use]
    pub const fn enforces_runtime_floor(self) -> bool {
        matches!(
            self,
            Self::AutoTinyCold { .. } | Self::AutoSingleUnit { .. } | Self::AutoInteractive
        )
    }

    /// Whether `pytest-xdist` options from `addopts`, `PYTEST_ADDOPTS`, and `-o addopts=...`
    /// should be preserved instead of stripped.
    ///
    /// Only explicit `--backend=pytest` preserves user-configured `pytest-xdist` parallelism;
    /// `Auto` tiny-suite passthrough, interactive/inspection runs, and hybrid quarantine lanes
    /// continue stripping xdist flags.
    #[must_use]
    pub const fn preserves_xdist(self) -> bool {
        matches!(self, Self::Explicit)
    }
}

/// Resolved execution backend selected for a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectedBackend {
    /// PyRN isolated cold worker pool or warm daemon.
    Pyrn,
    /// Native `python -m pytest` process.
    Pytest(NativePytestReason),
}

impl SelectedBackend {
    /// Concrete `BackendMode` (`Pyrn` or `Pytest`).
    #[must_use]
    pub const fn mode(self) -> BackendMode {
        match self {
            Self::Pyrn => BackendMode::Pyrn,
            Self::Pytest(_) => BackendMode::Pytest,
        }
    }
}

/// Inputs for deciding whether to execute via PyRN workers or native `python -m pytest`.
#[derive(Clone, Copy, Debug)]
pub struct BackendSelectionInputs<'a> {
    pub requested: BackendMode,
    pub daemon: bool,
    pub cache: bool,
    pub tia: bool,
    pub trace: bool,
    pub reruns: u32,
    pub last_failed: bool,
    pub failed_first: bool,
    pub workers: Option<usize>,
    pub interactive_or_inspection: bool,
    /// True when the project/run uses PyRN-specific runtime semantics (`xdist_worker_id`,
    /// `follow_python_children`, Django template optimization, or internal explicit nodeid maps)
    /// that `Auto` mode should conservatively keep on PyRN workers.
    pub requires_pyrn_runtime: bool,
    pub extra_pytest_args: &'a [String],
}

impl BackendSelectionInputs<'_> {
    /// Return `true` when `BackendMode::Auto` may route to the structured native `pytest`
    /// backend (`AutoTinyCold`) depending solely on the discovered test-file count.
    ///
    /// In that case, callers can skip the upfront `diagnostics::check_runtime` subprocess:
    /// `AutoTinyCold` enforces the runtime floor in-process inside `NATIVE_PYTEST_RUNNER_PY`
    /// before collection, while `SelectedBackend::Pyrn` runs `diagnostics::check_runtime`
    /// before starting workers.
    #[must_use]
    pub fn can_defer_auto_runtime_check(&self, has_hybrid_pytest_files: bool) -> bool {
        self.requested == BackendMode::Auto
            && !has_hybrid_pytest_files
            && !self.interactive_or_inspection
            && !has_interactive_or_inspection_flag(self.extra_pytest_args)
            && !self.daemon
            && !self.cache
            && !self.tia
            && !self.trace
            && self.reruns == 0
            && !self.last_failed
            && !self.failed_first
            && !self.requires_pyrn_runtime
            && !self.workers.is_some_and(|w| w > 1)
    }
}

/// Return `true` when pytest arguments contain an interactive or inspection flag
/// (`--pdb`, `--trace`, `--markers`, `--fixtures`, `--fixtures-per-test`) before `--`.
#[must_use]
pub fn has_interactive_or_inspection_flag(args: &[String]) -> bool {
    args.iter().take_while(|a| a.as_str() != "--").any(|flag| {
        matches!(
            flag.as_str(),
            "--pdb" | "--trace" | "--markers" | "--fixtures" | "--fixtures-per-test"
        )
    })
}

/// Validate and select the concrete execution backend (`SelectedBackend::Pyrn` or
/// `SelectedBackend::Pytest`) given the requested [`BackendMode`], run flags, and a lazy
/// test-file counter (`count_files_up_to(limit)`).
pub fn select_execution_backend<F>(
    inputs: &BackendSelectionInputs<'_>,
    count_files_up_to: F,
) -> Result<SelectedBackend>
where
    F: FnOnce(usize) -> usize,
{
    let interactive = inputs.interactive_or_inspection
        || has_interactive_or_inspection_flag(inputs.extra_pytest_args);

    match inputs.requested {
        BackendMode::Pytest => {
            if inputs.daemon {
                bail!(
                    "--backend=pytest cannot be combined with --daemon (use --backend=pyrn or --backend=auto)"
                );
            }
            if inputs.cache {
                bail!(
                    "--backend=pytest cannot be combined with --cache (use --backend=pyrn or --backend=auto)"
                );
            }
            if inputs.tia {
                bail!(
                    "--backend=pytest cannot be combined with --tia/--base/--changed (use --backend=pyrn or --backend=auto)"
                );
            }
            if inputs.trace {
                bail!(
                    "--backend=pytest cannot be combined with PyRN --trace/--trace-out (for pytest's debugger flag, pass -- --trace)"
                );
            }
            if inputs.reruns > 0 {
                bail!(
                    "--backend=pytest does not support PyRN --reruns (use --backend=pyrn or --backend=auto)"
                );
            }
            Ok(SelectedBackend::Pytest(NativePytestReason::Explicit))
        }
        BackendMode::Pyrn => {
            if interactive {
                bail!(
                    "interactive debugging or pytest inspection flags (--pdb, --trace, --markers, --fixtures) require native pytest; use --backend=auto or --backend=pytest"
                );
            }
            Ok(SelectedBackend::Pyrn)
        }
        BackendMode::Auto => {
            if interactive {
                if inputs.daemon || inputs.cache || inputs.tia {
                    bail!(
                        "interactive debugging or pytest inspection flags (--pdb, --trace, --markers, --fixtures) cannot be combined with --daemon, --cache, or --tia"
                    );
                }
                return Ok(SelectedBackend::Pytest(NativePytestReason::AutoInteractive));
            }
            let eligible_for_tiny_cold = inputs.can_defer_auto_runtime_check(false);
            if !eligible_for_tiny_cold {
                return Ok(SelectedBackend::Pyrn);
            }
            let threshold = AUTO_TINY_MAX_TEST_FILES + 1;
            let count = count_files_up_to(threshold);
            if count <= AUTO_TINY_MAX_TEST_FILES {
                Ok(SelectedBackend::Pytest(NativePytestReason::AutoTinyCold {
                    discovered_files: count,
                }))
            } else {
                Ok(SelectedBackend::Pyrn)
            }
        }
    }
}

/// Fast pure-Rust early-exit test-file counter used by `BackendMode::Auto`.
///
/// Stops walking as soon as `limit` distinct candidate test files are found (zero Python
/// subprocesses, zero `site-packages` scanning).
#[must_use]
pub fn count_candidate_test_files_up_to(
    project_root: &Path,
    cfg: &PyrnConfig,
    resolved_targets: &ResolvedTargets,
    doctest_modules: bool,
    limit: usize,
) -> usize {
    if limit == 0 {
        return 0;
    }
    let mut found: BTreeSet<String> = BTreeSet::new();
    for file in &resolved_targets.whole_files {
        found.insert(file.clone());
        if found.len() >= limit {
            return limit;
        }
    }
    for file in resolved_targets.explicit_nodeids_by_file.keys() {
        found.insert(file.clone());
        if found.len() >= limit {
            return limit;
        }
    }
    let should_walk = resolved_targets.is_empty() || !resolved_targets.whole_dirs.is_empty();
    if !should_walk {
        return found.len();
    }

    let roots: Vec<String> = if !resolved_targets.whole_dirs.is_empty() {
        resolved_targets.whole_dirs.iter().cloned().collect()
    } else {
        cfg.testpaths_in_dir(project_root)
    };
    for root_rel in &roots {
        let start_path = if root_rel == "." || root_rel.is_empty() {
            project_root.to_path_buf()
        } else {
            project_root.join(root_rel)
        };
        if start_path.is_file() {
            let rel = to_rel_posix(project_root, &start_path);
            if !rel.is_empty() {
                found.insert(rel);
                if found.len() >= limit {
                    return limit;
                }
            }
            continue;
        }
        if !start_path.is_dir() {
            continue;
        }
        let walker = WalkDir::new(&start_path)
            .follow_links(false)
            .into_iter()
            .filter_entry(|entry| {
                if entry.depth() == 0 {
                    return true;
                }
                if !entry.file_type().is_dir() {
                    return true;
                }
                let name = entry.file_name().to_string_lossy();
                if name.eq_ignore_ascii_case(".git") || name == "__pycache__" {
                    return false;
                }
                let rel = to_rel_posix(project_root, entry.path());
                if rel.is_empty() {
                    return true;
                }
                !cfg.is_norecursedir(&name, Some(&rel))
                    && !cfg.is_collection_ignored_below(&rel, &roots)
            });
        for entry in walker.flatten() {
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = to_rel_posix(project_root, entry.path());
            if rel.is_empty() || cfg.is_collection_ignored_below(&rel, &roots) {
                continue;
            }
            if cfg.matches_test_filename(&rel)
                || cfg.matches_doctest_filename(&rel)
                || (doctest_modules && rel.ends_with(".py"))
            {
                found.insert(rel);
                if found.len() >= limit {
                    return limit;
                }
            }
        }
    }
    found.len()
}

/// Configuration for direct inherited-TTY `python -m pytest` passthrough (interactive/inspection).
#[derive(Clone, Debug)]
pub struct NativePytestPassthroughConfig {
    pub project_root: PathBuf,
    pub cwd: PathBuf,
    pub python_exe: String,
    pub config_file: Option<PathBuf>,
    pub args: Vec<String>,
    pub env_overrides: BTreeMap<String, String>,
    /// True when the invocation is interactive (`--pdb`, `-- --trace`) so Unix leaves the child
    /// in the foreground process group for controlling-TTY access.
    pub interactive_tty: bool,
    /// Pin `--rootdir=<project_root>` and authoritative project config when no explicit
    /// `-c`/`--rootdir` was supplied so invocations cannot inherit a parent directory's config.
    pub pin_rootdir: bool,
    /// Optional failed nodeids from PyRN's shared `LastFailedStore` to seed a temporary pytest
    /// cache for interactive `--lf`/`--ff` debugger invocations.
    pub last_failed_nodeids: Option<Vec<String>>,
}

/// RAII process-tree guard ensuring Windows Job Objects or Unix process groups terminate any
/// lingering child/grandchild processes on completion, cancellation, or drop.
struct ChildProcessGuard {
    #[cfg(windows)]
    job: Option<std::os::windows::io::OwnedHandle>,
    #[cfg(unix)]
    process_group_pid: Option<u32>,
}

impl ChildProcessGuard {
    fn attach(child: &Child, #[allow(unused_variables)] isolate_unix_group: bool) -> Self {
        #[cfg(windows)]
        let job = pyrn_win32::worker_job(child).ok();
        #[cfg(unix)]
        let process_group_pid = if isolate_unix_group { child.id() } else { None };
        Self {
            #[cfg(windows)]
            job,
            #[cfg(unix)]
            process_group_pid,
        }
    }

    /// Terminate any surviving child/grandchild processes immediately.
    ///
    /// Called immediately after `child.wait()` (and before draining pipes) so descendants that
    /// inherited stdout/stderr handles cannot keep pipes open after pytest exits.
    fn terminate_tree(&mut self) {
        #[cfg(windows)]
        {
            drop(self.job.take());
        }
        #[cfg(unix)]
        if let Some(pid) = self.process_group_pid.take()
            && let Ok(raw) = i32::try_from(pid)
            && let Some(pgid) = rustix::process::Pid::from_raw(raw).filter(|p| !p.is_init())
        {
            let _ = rustix::process::kill_process_group(pgid, rustix::process::Signal::KILL);
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        self.terminate_tree();
    }
}

/// Strip supervisor-managed report/coverage (and optionally `pytest-xdist`) arguments from
/// `addopts` / `PYTEST_ADDOPTS` when invoking native `pytest`, returning `(kept, modified)`.
///
/// When `preserve_xdist` is `true` (explicit `--backend=pytest`), all `pytest-xdist` options are
/// preserved while PyRN-managed coverage/JUnit flags continue to be stripped.
fn strip_managed_pytest_addopts(tokens: &[String], preserve_xdist: bool) -> (Vec<String>, bool) {
    const XDIST_VALUE_FLAGS: &[&str] = &[
        "-n",
        "--numprocesses",
        "--dist",
        "--tx",
        "--px",
        "--maxprocesses",
        "--max-worker-restart",
        "--maxschedchunk",
        "--testrunuid",
        "--rsyncdir",
        "--rsyncignore",
    ];
    const MANAGED_VALUE_FLAGS: &[&str] = &[
        "--cov-report",
        "--cov-config",
        "--cov-fail-under",
        "--cov-context",
        "--cov-precision",
        "--junitxml",
        "--junit-xml",
    ];
    const XDIST_BOOL_FLAGS: &[&str] = &[
        "--loadscope-reorder",
        "--no-loadscope-reorder",
        "--worksteal",
        "--looponfail",
        "-f",
        "-d",
        "--boxed",
        "--forked",
    ];
    const MANAGED_BOOL_FLAGS: &[&str] = &[
        "--cov-branch",
        "--cov-append",
        "--no-cov",
        "--no-cov-on-fail",
        "--cov-reset",
    ];

    let mut kept = Vec::with_capacity(tokens.len());
    let mut modified = false;
    let mut i = 0usize;
    while i < tokens.len() {
        let tok = &tokens[i];
        if tok == "--" {
            kept.extend(tokens[i..].iter().cloned());
            break;
        }
        if matches!(
            tok.as_str(),
            "-c" | "--config-file"
                | "-k"
                | "-m"
                | "-o"
                | "--override-ini"
                | "-r"
                | "-W"
                | "--pythonwarnings"
        ) || (preserve_xdist && XDIST_VALUE_FLAGS.contains(&tok.as_str()))
        {
            kept.push(tok.clone());
            if i + 1 < tokens.len() {
                kept.push(tokens[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if MANAGED_BOOL_FLAGS.contains(&tok.as_str())
            || (!preserve_xdist && XDIST_BOOL_FLAGS.contains(&tok.as_str()))
        {
            modified = true;
            i += 1;
            continue;
        }
        if MANAGED_VALUE_FLAGS.contains(&tok.as_str())
            || (!preserve_xdist && XDIST_VALUE_FLAGS.contains(&tok.as_str()))
        {
            modified = true;
            i += if i + 1 < tokens.len() { 2 } else { 1 };
            continue;
        }
        if tok == "--cov" {
            modified = true;
            if i + 1 < tokens.len() && !tokens[i + 1].starts_with('-') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if !preserve_xdist
            && let Some((rebuilt, consume_next, trailing_value)) = strip_conflicting_short_cluster(
                tok,
                tokens.get(i + 1).map(String::as_str),
                false,
                &[],
            )
        {
            modified = true;
            if let Some(out_tok) = rebuilt {
                kept.push(out_tok);
                if trailing_value && i + 1 < tokens.len() {
                    kept.push(tokens[i + 1].clone());
                    i += 2;
                    continue;
                }
            }
            i += if consume_next { 2 } else { 1 };
            continue;
        }
        if let Some((flag, _)) = tok.split_once('=')
            && (MANAGED_VALUE_FLAGS.contains(&flag)
                || flag == "--cov"
                || (!preserve_xdist && XDIST_VALUE_FLAGS.contains(&flag)))
        {
            modified = true;
            i += 1;
            continue;
        }
        kept.push(tok.clone());
        i += 1;
    }
    (kept, modified)
}

fn flag_takes_separate_value(tok: &str) -> bool {
    matches!(
        tok,
        "-c" | "--config-file"
            | "-k"
            | "--keyword"
            | "-m"
            | "-r"
            | "-W"
            | "--pythonwarnings"
            | "-p"
            | "-n"
            | "--numprocesses"
            | "--dist"
            | "--tx"
            | "--px"
            | "--maxprocesses"
            | "--max-worker-restart"
            | "--maxschedchunk"
            | "--testrunuid"
            | "--rsyncdir"
            | "--rsyncignore"
            | "--rootdir"
            | "--confcutdir"
            | "--basetemp"
            | "--tb"
            | "--capture"
            | "--color"
            | "--durations"
            | "--doctest-glob"
            | "--junitxml"
            | "--junit-xml"
            | "--ignore"
            | "--ignore-glob"
            | "--deselect"
            | "--maxfail"
    )
}

fn split_ini_override<'a>(raw: &'a str, key: &str) -> Option<(&'a str, &'a str)> {
    let (k, v) = raw.split_once('=')?;
    let trimmed = k.trim();
    trimmed.eq_ignore_ascii_case(key).then_some((trimmed, v))
}

fn sanitize_addopts_value(raw: &str, preserve_xdist: bool) -> Option<String> {
    let tokens = split_shell_tokens(raw);
    let (kept, modified) = strip_managed_pytest_addopts(&tokens, preserve_xdist);
    modified.then(|| {
        kept.iter()
            .map(|t| shlex_quote_ini_token(t))
            .collect::<Vec<_>>()
            .join(" ")
    })
}

/// Sanitize supervisor-managed flags inside explicit `-o addopts=...` / `--override-ini`
/// overrides before `--` while preserving argument order, returning `(rewritten, modified)`.
fn sanitize_extra_addopts_overrides_tracked(
    args: &[String],
    preserve_xdist: bool,
) -> (Vec<String>, bool) {
    let mut out = Vec::with_capacity(args.len());
    let mut modified = false;
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            out.extend(args[i..].iter().cloned());
            break;
        }
        if matches!(tok, "-o" | "--override-ini") {
            out.push(args[i].clone());
            if let Some(val) = args.get(i + 1) {
                if let Some((key, rhs)) = split_ini_override(val, "addopts")
                    && let Some(sanitized) = sanitize_addopts_value(rhs, preserve_xdist)
                {
                    out.push(format!("{key}={sanitized}"));
                    modified = true;
                } else {
                    out.push(val.clone());
                }
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--override-ini=") {
            if let Some((key, rhs)) = split_ini_override(rest, "addopts")
                && let Some(sanitized) = sanitize_addopts_value(rhs, preserve_xdist)
            {
                out.push(format!("--override-ini={key}={sanitized}"));
                modified = true;
            } else {
                out.push(args[i].clone());
            }
            i += 1;
            continue;
        }
        if let Some(rest) = tok.strip_prefix("-o")
            && !tok.starts_with("--")
            && !rest.is_empty()
        {
            if let Some((key, rhs)) = split_ini_override(rest, "addopts")
                && let Some(sanitized) = sanitize_addopts_value(rhs, preserve_xdist)
            {
                out.push(format!("-o{key}={sanitized}"));
                modified = true;
            } else {
                out.push(args[i].clone());
            }
            i += 1;
            continue;
        }
        if flag_takes_separate_value(tok) {
            out.push(args[i].clone());
            if i + 1 < args.len() {
                out.push(args[i + 1].clone());
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    (out, modified)
}

fn sanitize_extra_addopts_overrides(args: &[String], preserve_xdist: bool) -> Vec<String> {
    sanitize_extra_addopts_overrides_tracked(args, preserve_xdist).0
}

fn extra_args_override_addopts(args: &[String]) -> bool {
    args_override_ini_key(args, "addopts")
}

fn adjust_path_for_exec_cwd(
    raw: &str,
    project_root: &Path,
    invocation_dir: Option<&str>,
) -> String {
    let Some(dir) = invocation_dir
        .map(|d| d.trim_matches('/'))
        .filter(|d| !d.is_empty())
    else {
        return raw.to_owned();
    };
    let (path_part, suffix) = raw
        .split_once("::")
        .map_or((raw, None), |(p, rest)| (p, Some(rest)));
    if path_part.is_empty() || Path::new(path_part).is_absolute() {
        return raw.to_owned();
    }
    let norm = path_part.replace('\\', "/");
    let stripped = norm.strip_prefix("./").unwrap_or(&norm);
    let prefix_slash = format!("{dir}/");
    let adjusted = if stripped == dir {
        ".".to_owned()
    } else if let Some(rest) = stripped.strip_prefix(&prefix_slash) {
        if rest.is_empty() {
            ".".to_owned()
        } else {
            rest.to_owned()
        }
    } else {
        project_root.join(path_part).to_string_lossy().into_owned()
    };
    match suffix {
        Some(rest) => format!("{adjusted}::{rest}"),
        None => adjusted,
    }
}

fn adjust_glob_for_exec_cwd(
    raw: &str,
    project_root: &Path,
    invocation_dir: Option<&str>,
) -> String {
    let Some(dir) = invocation_dir
        .map(|d| d.trim_matches('/'))
        .filter(|d| !d.is_empty())
    else {
        return raw.to_owned();
    };
    if Path::new(raw).is_absolute() || !raw.contains(['/', '\\']) {
        return raw.to_owned();
    }
    let norm = raw.replace('\\', "/");
    let stripped = norm.strip_prefix("./").unwrap_or(&norm);
    let prefix_slash = format!("{dir}/");
    if let Some(rest) = stripped.strip_prefix(&prefix_slash) {
        return rest.to_owned();
    }
    project_root.join(stripped).to_string_lossy().into_owned()
}

fn apply_child_env(
    cmd: &mut Command,
    env_overrides: &BTreeMap<String, String>,
    sanitized_env_addopts: Option<&str>,
    strip_env_addopts: bool,
) {
    for (k, v) in env_overrides {
        if v == ENV_REMOVE_SENTINEL {
            cmd.env_remove(k);
        } else {
            cmd.env(k, v);
        }
    }
    cmd.env_remove(INVOCATION_DIR_KEY);
    // Strip xdist bleed so single-process native pytest never thinks it's an xdist worker.
    for key in [
        "PYTEST_XDIST_WORKER",
        "PYTEST_XDIST_WORKER_COUNT",
        "PYTEST_XDIST_TESTRUNUID",
    ] {
        if !env_overrides.keys().any(|k| {
            #[cfg(windows)]
            {
                k.eq_ignore_ascii_case(key)
            }
            #[cfg(not(windows))]
            {
                k == key
            }
        }) {
            cmd.env_remove(key);
        }
    }
    if strip_env_addopts {
        match sanitized_env_addopts {
            Some(val) if !val.is_empty() => {
                cmd.env("PYTEST_ADDOPTS", val);
            }
            _ => {
                cmd.env_remove("PYTEST_ADDOPTS");
            }
        }
    }
}

pub(crate) fn resolve_effective_python(
    project_root: &Path,
    python_exe: &str,
    env_overrides: &BTreeMap<String, String>,
) -> String {
    let mut merged = crate::collect_normalized_env();
    for (k, v) in env_overrides {
        #[cfg(windows)]
        {
            merged.retain(|existing, _| !existing.eq_ignore_ascii_case(k));
        }
        #[cfg(not(windows))]
        {
            merged.remove(k);
        }
        if v != ENV_REMOVE_SENTINEL {
            #[cfg(windows)]
            {
                merged.insert(k.to_ascii_uppercase(), v.clone());
            }
            merged.insert(k.clone(), v.clone());
        }
    }
    resolve_python_exe_for_project(python_exe, project_root, &merged)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| python_exe.to_owned())
}

pub(crate) struct SanitizedAddopts {
    pub(crate) config_override: Option<String>,
    pub(crate) sanitized_env: Option<String>,
    pub(crate) env_modified: bool,
    pub(crate) config_tokens: Vec<String>,
    pub(crate) env_tokens: Vec<String>,
    pub(crate) raw_env_addopts: Option<String>,
}

pub(crate) fn compute_sanitized_addopts(
    project_root: &Path,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_overrides: &BTreeMap<String, String>,
    preserve_xdist: bool,
) -> SanitizedAddopts {
    let ambient_addopts = std::env::var("PYTEST_ADDOPTS").ok();
    let raw_env_addopts = env_get(env_overrides, "PYTEST_ADDOPTS")
        .or(ambient_addopts.as_deref())
        .filter(|v| *v != ENV_REMOVE_SENTINEL)
        .map(str::to_owned);
    let (config_tokens, _) = configured_pytest_args(
        project_root,
        config_file,
        extra_pytest_args,
        raw_env_addopts.as_deref(),
    );
    let config_override = if !extra_args_override_addopts(extra_pytest_args) {
        let (kept, modified) = strip_managed_pytest_addopts(&config_tokens, preserve_xdist);
        modified.then(|| {
            kept.iter()
                .map(|t| shlex_quote_ini_token(t))
                .collect::<Vec<_>>()
                .join(" ")
        })
    } else {
        None
    };
    let (sanitized_env, env_modified, env_tokens) = match raw_env_addopts.as_deref() {
        Some(raw) => {
            let tokens = split_shell_tokens(raw);
            let (kept, modified) = strip_managed_pytest_addopts(&tokens, preserve_xdist);
            let (kept, override_modified) =
                sanitize_extra_addopts_overrides_tracked(&kept, preserve_xdist);
            let modified = modified || override_modified;
            if modified {
                let joined = kept
                    .iter()
                    .map(|t| shlex_quote_ini_token(t))
                    .collect::<Vec<_>>()
                    .join(" ");
                (Some(joined), true, kept)
            } else {
                (None, false, tokens)
            }
        }
        None => (None, false, Vec::new()),
    };
    SanitizedAddopts {
        config_override,
        sanitized_env,
        env_modified,
        config_tokens,
        env_tokens,
        raw_env_addopts,
    }
}

fn extra_args_set_confcutdir(args: &[String]) -> bool {
    args.iter()
        .take_while(|a| a.as_str() != "--")
        .any(|tok| tok == "--confcutdir" || tok.starts_with("--confcutdir="))
}

fn has_doctest_glob_flag(tokens: &[String]) -> bool {
    tokens
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|tok| tok == "--doctest-glob" || tok.starts_with("--doctest-glob="))
}

/// Forward effective `doctest_glob` patterns from `pytest.ini` / `pyproject.toml` / `-o` to native
/// pytest via `--doctest-glob=<pat>` (matching `effective_worker_pytest_args_with_env`).
fn append_effective_doctest_globs(
    argv: &mut Vec<String>,
    eff_doctest_globs: &[String],
    config_addopts_tokens: &[String],
    env_addopts_tokens: &[String],
    extra_pytest_args: &[String],
) {
    if eff_doctest_globs.is_empty()
        || eff_doctest_globs == ["test*.txt"]
        || has_doctest_glob_flag(config_addopts_tokens)
        || has_doctest_glob_flag(env_addopts_tokens)
        || has_doctest_glob_flag(extra_pytest_args)
    {
        return;
    }
    for pat in eff_doctest_globs {
        if !pat.trim().is_empty() {
            argv.push(format!("--doctest-glob={pat}"));
        }
    }
}

/// Return `true` when pytest argument tokens contain a selection filter or early-stop flag
/// (`-k`, `-m`, `--deselect`, `-x`, `--maxfail`, `--lf`, `--sw`, `--ignore*`) before `--`.
pub(crate) fn tokens_have_partial_selection_flag(tokens: &[String]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        let s = tokens[i].as_str();
        if s == "--" {
            break;
        }
        if matches!(
            s,
            "-k" | "--keyword"
                | "-m"
                | "--markers"
                | "--deselect"
                | "-x"
                | "--exitfirst"
                | "--maxfail"
                | "--lf"
                | "--last-failed"
                | "--sw"
                | "--stepwise"
                | "--stepwise-skip"
                | "--sw-skip"
                | "--ignore"
                | "--ignore-glob"
        ) || s.starts_with("--keyword=")
            || s.starts_with("--markers=")
            || s.starts_with("--deselect=")
            || s.starts_with("--maxfail=")
            || s.starts_with("--ignore=")
            || s.starts_with("--ignore-glob=")
        {
            return true;
        }
        if matches!(
            s,
            "-c" | "--config-file"
                | "-o"
                | "--override-ini"
                | "-r"
                | "-W"
                | "--pythonwarnings"
                | "-p"
                | "-n"
                | "--numprocesses"
                | "--rootdir"
                | "--confcutdir"
                | "--basetemp"
                | "--tb"
                | "--capture"
                | "--color"
                | "--durations"
                | "--doctest-glob"
                | "--junitxml"
                | "--junit-xml"
        ) {
            i += 2;
            continue;
        }
        if let Some(rest) = s.strip_prefix('-')
            && !s.starts_with("--")
            && !rest.is_empty()
        {
            for ch in rest.chars() {
                if matches!(ch, 'k' | 'm' | 'x') {
                    return true;
                }
                if matches!(ch, 'c' | 'o' | 'r' | 'W' | 'p' | 'n') {
                    break;
                }
            }
        }
        i += 1;
    }
    false
}

fn extra_args_set_config_file(args: &[String]) -> bool {
    for tok in args.iter().take_while(|a| a.as_str() != "--") {
        if matches!(tok.as_str(), "-c" | "--config-file")
            || tok.starts_with("--config-file=")
            || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
        {
            return true;
        }
    }
    false
}

fn args_override_ini_key(args: &[String], key: &str) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            break;
        }
        if matches!(tok, "-o" | "--override-ini") {
            if args
                .get(i + 1)
                .is_some_and(|v| split_ini_override(v, key).is_some())
            {
                return true;
            }
            i += 2;
            continue;
        }
        if let Some(rest) = tok.strip_prefix("--override-ini=")
            && split_ini_override(rest, key).is_some()
        {
            return true;
        }
        if let Some(rest) = tok.strip_prefix("-o")
            && !tok.starts_with("--")
            && !rest.is_empty()
            && split_ini_override(rest, key).is_some()
        {
            return true;
        }
        if flag_takes_separate_value(tok) {
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// Forward discovery overrides explicitly configured in `.pyrn.toml` / `[tool.pyrn]` via `-o`
/// so native `pytest` collects the exact same suite as PyRN discovery.
///
/// Precedence matches PyRN: explicit `-c` config > CLI `-o` (emitted later) > `PYTEST_ADDOPTS` `-o`
/// > `.pyrn.toml` / `[tool.pyrn]` > `pytest.ini` / `[tool.pytest]`.
fn append_pyrn_discovery_overrides(
    argv: &mut Vec<String>,
    pyrn_cfg: &PyrnConfig,
    config_file: Option<&Path>,
    extra_pytest_args: &[String],
    env_addopts_tokens: &[String],
    include_testpaths: bool,
    absolutize_testpaths_root: Option<&Path>,
) {
    if !pyrn_cfg.pyrn_discovery_overrides.any()
        || config_file.is_some()
        || extra_args_set_config_file(extra_pytest_args)
    {
        return;
    }
    let mut emit = |key: &str, values: &[String]| {
        if args_override_ini_key(env_addopts_tokens, key) {
            return;
        }
        let joined = values
            .iter()
            .map(|t| shlex_quote_ini_token(t))
            .collect::<Vec<_>>()
            .join(" ");
        argv.push("-o".to_owned());
        argv.push(format!("{key}={joined}"));
    };
    let ov = pyrn_cfg.pyrn_discovery_overrides;
    if ov.testpaths && include_testpaths {
        if let Some(root) = absolutize_testpaths_root {
            let resolved: Vec<String> = pyrn_cfg
                .testpaths
                .iter()
                .map(|tp| {
                    let p = Path::new(tp);
                    if p.is_absolute() {
                        tp.clone()
                    } else {
                        root.join(p).to_string_lossy().into_owned()
                    }
                })
                .collect();
            emit("testpaths", &resolved);
        } else {
            emit("testpaths", &pyrn_cfg.testpaths);
        }
    }
    if ov.python_files {
        emit("python_files", &pyrn_cfg.python_files);
    }
    if ov.python_classes {
        emit("python_classes", &pyrn_cfg.python_classes);
    }
    if ov.python_functions {
        emit("python_functions", &pyrn_cfg.python_functions);
    }
    if ov.norecursedirs {
        emit("norecursedirs", &pyrn_cfg.norecursedirs);
    }
}

/// Resolve `-c` / `--config-file` against `exec_cwd` (falling back to `project_root`) and
/// canonicalize it so pytest's `config.rootpath` shares the same real-path prefix as
/// `project_root` / `exec_cwd` across symlinks (for example `/var` -> `/private/var` on macOS).
fn canonicalize_config_file_for_cwd(file: &Path, project_root: &Path, exec_cwd: &Path) -> PathBuf {
    let candidate = if file.is_absolute() {
        file.to_path_buf()
    } else {
        let from_cwd = exec_cwd.join(file);
        if from_cwd.exists() {
            from_cwd
        } else {
            project_root.join(file)
        }
    };
    fs::canonicalize(&candidate)
        .map(clean_canonical_path)
        .unwrap_or_else(|_| file.to_path_buf())
}

/// Resolve the authoritative pytest config file strictly within `project_root` (never walking
/// above `project_root`). Returns `None` when the project has no pytest config file.
fn project_pytest_config_file(project_root: &Path, pyrn_cfg: &PyrnConfig) -> Option<PathBuf> {
    pyrn_cfg
        .pytest_config_source
        .as_deref()
        .map(|src| project_root.join(src))
        .filter(|p| p.is_file())
}

/// Execute `python -m pytest` directly with inherited TTY stdio for interactive/inspection flags
/// (`--pdb`, `--markers`, `--fixtures`, `-- --trace`).
pub async fn execute_native_pytest_passthrough(cfg: &NativePytestPassthroughConfig) -> Result<i32> {
    let project_root = clean_canonical_path(
        fs::canonicalize(&cfg.project_root).unwrap_or_else(|_| cfg.project_root.clone()),
    );
    let exec_cwd =
        clean_canonical_path(fs::canonicalize(&cfg.cwd).unwrap_or_else(|_| cfg.cwd.clone()));
    let rel_invocation_dir = exec_cwd.strip_prefix(&project_root).ok().and_then(|p| {
        let s = p.to_string_lossy().replace('\\', "/");
        let trimmed = s.trim_matches('/').to_owned();
        (!trimmed.is_empty()).then_some(trimmed)
    });
    let python_exe = resolve_effective_python(&project_root, &cfg.python_exe, &cfg.env_overrides);
    let addopts = compute_sanitized_addopts(
        &project_root,
        cfg.config_file.as_deref(),
        &cfg.args,
        &cfg.env_overrides,
        false,
    );
    let pyrn_cfg = PyrnConfig::try_load_from_dir(&project_root).unwrap_or_default();
    let eff_discovery = resolve_effective_discovery_for_project_and_config_root(
        &project_root,
        &project_root,
        &pyrn_cfg,
        cfg.config_file.as_deref(),
        &cfg.args,
        EffectiveDiscoveryEnv {
            addopts: addopts.raw_env_addopts.as_deref(),
            plugins: None,
            pythonpath: None,
            invocation_dir: rel_invocation_dir.as_deref(),
        },
        false,
    );
    let project_cfg_file = project_pytest_config_file(&project_root, &pyrn_cfg);
    let needs_empty_ini = cfg.config_file.is_none()
        && !extra_args_set_rootdir_or_config(&cfg.args)
        && project_cfg_file.is_none();
    let needs_temp_dir = needs_empty_ini || cfg.last_failed_nodeids.is_some();
    let temp_dir = if needs_temp_dir {
        Some(
            tempfile::Builder::new()
                .prefix("pyrn-pytest-pass-")
                .tempdir()
                .context("create temporary directory for native pytest passthrough")?,
        )
    } else {
        None
    };

    let mut cmd = Command::new(&python_exe);
    cmd.current_dir(&exec_cwd)
        .args(["-m", "pytest"])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);

    if let Some(ref file) = cfg.config_file {
        cmd.arg("-c").arg(canonicalize_config_file_for_cwd(
            file,
            &project_root,
            &exec_cwd,
        ));
    } else if !extra_args_set_rootdir_or_config(&cfg.args) {
        let pinned_cfg = match project_cfg_file {
            Some(path) => path,
            None => {
                let empty_ini = temp_dir
                    .as_ref()
                    .expect("temp_dir created")
                    .path()
                    .join("empty_pytest.ini");
                fs::write(&empty_ini, "[pytest]\n")
                    .context("write empty fallback pytest.ini to isolate project config")?;
                empty_ini
            }
        };
        cmd.arg(format!("--rootdir={}", project_root.display()));
        if !extra_args_set_confcutdir(&cfg.args) {
            cmd.arg(format!("--confcutdir={}", project_root.display()));
        }
        cmd.arg("-c").arg(&pinned_cfg);
    }
    if let Some(ref sanitized_addopts) = addopts.config_override {
        cmd.arg("-o").arg(format!("addopts={sanitized_addopts}"));
    }
    if let Some(ref nodeids) = cfg.last_failed_nodeids
        && !args_override_ini_key(&cfg.args, "cache_dir")
        && !args_override_ini_key(&addopts.env_tokens, "cache_dir")
    {
        let cache_root = temp_dir
            .as_ref()
            .expect("temp_dir created")
            .path()
            .join("pytest-cache");
        let lf_dir = cache_root.join("v").join("cache");
        fs::create_dir_all(&lf_dir).context("create seeded pytest lastfailed cache dir")?;
        let cfg_rel_prefix = cfg.config_file.as_deref().and_then(|file| {
            let abs = if file.is_absolute() {
                file.to_path_buf()
            } else {
                exec_cwd.join(file)
            };
            let parent = clean_canonical_path(
                fs::canonicalize(abs.parent()?)
                    .unwrap_or_else(|_| abs.parent().unwrap().to_path_buf()),
            );
            let rel = parent.strip_prefix(&project_root).ok()?;
            let s = rel.to_string_lossy().replace('\\', "/");
            let trimmed = s.trim_matches('/').to_owned();
            (!trimmed.is_empty()).then_some(trimmed)
        });
        let mut map = serde_json::Map::with_capacity(nodeids.len());
        for nid in nodeids {
            let norm = nid.replace('\\', "/");
            let rebased = match cfg_rel_prefix.as_deref() {
                Some(prefix) => adjust_path_for_exec_cwd(&norm, &project_root, Some(prefix)),
                None => norm,
            };
            map.insert(rebased, serde_json::Value::Bool(true));
        }
        fs::write(
            lf_dir.join("lastfailed"),
            serde_json::to_vec(&serde_json::Value::Object(map))?,
        )
        .context("write seeded pytest lastfailed cache")?;
        cmd.arg("-o")
            .arg(format!("cache_dir={}", cache_root.display()));
    }
    let mut discovery_args = Vec::new();
    append_pyrn_discovery_overrides(
        &mut discovery_args,
        &pyrn_cfg,
        cfg.config_file.as_deref(),
        &cfg.args,
        &addopts.env_tokens,
        cfg.pin_rootdir,
        needs_empty_ini.then_some(project_root.as_path()),
    );
    append_effective_doctest_globs(
        &mut discovery_args,
        &eff_discovery.doctest_globs,
        &addopts.config_tokens,
        &addopts.env_tokens,
        &cfg.args,
    );
    // Forward `.pyrn.toml` / `[tool.pyrn]` `ignore` and `ignore_globs`, rebased to `cfg.cwd`.
    let mut seen_ignores: BTreeSet<String> = cfg
        .args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .filter_map(|a| a.strip_prefix("--ignore=").map(str::to_owned))
        .collect();
    for ignore in &pyrn_cfg.ignore {
        let trimmed = ignore.trim();
        if trimmed.is_empty() {
            continue;
        }
        let adjusted =
            adjust_path_for_exec_cwd(trimmed, &project_root, rel_invocation_dir.as_deref());
        if seen_ignores.insert(adjusted.clone()) {
            discovery_args.push(format!("--ignore={adjusted}"));
        }
    }
    let mut seen_globs: BTreeSet<String> = cfg
        .args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .filter_map(|a| a.strip_prefix("--ignore-glob=").map(str::to_owned))
        .collect();
    for glob in &pyrn_cfg.ignore_globs {
        let trimmed = glob.trim();
        if trimmed.is_empty() {
            continue;
        }
        let adjusted =
            adjust_glob_for_exec_cwd(trimmed, &project_root, rel_invocation_dir.as_deref());
        if seen_globs.insert(adjusted.clone()) {
            discovery_args.push(format!("--ignore-glob={adjusted}"));
        }
    }
    cmd.args(&discovery_args);
    cmd.args(sanitize_extra_addopts_overrides(&cfg.args, false));

    #[cfg(unix)]
    if !cfg.interactive_tty {
        cmd.process_group(0);
    }

    apply_child_env(
        &mut cmd,
        &cfg.env_overrides,
        addopts.sanitized_env.as_deref(),
        addopts.env_modified,
    );

    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawn native pytest with '{python_exe}'"))?;
    let mut guard = ChildProcessGuard::attach(&child, !cfg.interactive_tty);
    let child_pid = child.id().unwrap_or(0);
    let status = if cfg.interactive_tty {
        child.wait().await.context("wait for native pytest")?
    } else {
        let mut interrupt = ColdInterruptWatcher::register(None);
        tokio::select! {
            res = child.wait() => res.context("wait for native pytest")?,
            () = interrupt.recv() => {
                kill_process_tree(child_pid, &mut child).await;
                guard.terminate_tree();
                bail!("test run interrupted by signal");
            }
        }
    };
    guard.terminate_tree();
    Ok(status.code().unwrap_or(2))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct NativeRuntimeFloorError {
    #[serde(default)]
    python: Option<String>,
    #[serde(default)]
    pytest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NativePytestPayload {
    exit_code: i32,
    #[serde(default = "default_true")]
    collection_finished: bool,
    #[serde(default)]
    collect_ms: f64,
    #[serde(default)]
    collected_nodeids: Vec<String>,
    #[serde(default)]
    deselected: usize,
    #[serde(default)]
    collection_errors: Vec<String>,
    #[serde(default)]
    collection_skips: BTreeMap<String, String>,
    #[serde(default)]
    warnings: Vec<WarningRecord>,
    #[serde(default)]
    warnings_dropped: usize,
    #[serde(default)]
    warnings_suppressed: bool,
    #[serde(default)]
    results: Vec<NativeTestRecord>,
    #[serde(default)]
    cov_saved: bool,
    #[serde(default)]
    cov_error: Option<String>,
    #[serde(default)]
    xdist_cov_active: bool,
    #[serde(default)]
    runtime_floor_error: Option<NativeRuntimeFloorError>,
}

#[derive(Debug, Deserialize)]
struct NativeTestRecord {
    nodeid: String,
    outcome: String,
    #[serde(default)]
    setup_ms: f64,
    #[serde(default)]
    call_ms: f64,
    #[serde(default)]
    teardown_ms: f64,
    #[serde(default)]
    longrepr: Option<String>,
}

fn parse_test_outcome(raw: &str) -> TestOutcome {
    match raw {
        "passed" => TestOutcome::Passed,
        "failed" => TestOutcome::Failed,
        "skipped" => TestOutcome::Skipped,
        "xfailed" => TestOutcome::Xfailed,
        "xpassed" => TestOutcome::Xpassed,
        "error" => TestOutcome::Error,
        "timed_out" => TestOutcome::TimedOut,
        "crashed" => TestOutcome::Crashed,
        "flaky" => TestOutcome::Flaky,
        "cached" => TestOutcome::Cached,
        _ => TestOutcome::Error,
    }
}

fn extract_cli_error_lines(stdout: &str, stderr: &str) -> Vec<String> {
    let mut errors = Vec::new();
    for stream in [stderr, stdout] {
        for line in stream.lines() {
            let trimmed = line.trim();
            if (trimmed.starts_with("ERROR:")
                || trimmed.starts_with("pytest: error:")
                || trimmed.starts_with("INTERNALERROR>"))
                && !errors.iter().any(|e| e == trimmed)
            {
                errors.push(trimmed.to_owned());
            }
        }
    }
    if errors.is_empty() {
        let fallback = stderr.trim();
        let fallback = if fallback.is_empty() {
            stdout.trim()
        } else {
            fallback
        };
        if !fallback.is_empty() {
            let tail: String = fallback
                .lines()
                .rev()
                .take(20)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n");
            errors.push(tail);
        }
    }
    errors
}

fn extra_args_set_rootdir_or_config(args: &[String]) -> bool {
    for tok in args.iter().take_while(|a| a.as_str() != "--") {
        if matches!(tok.as_str(), "-c" | "--config-file" | "--rootdir")
            || tok.starts_with("--config-file=")
            || tok.starts_with("--rootdir=")
            || (tok.starts_with("-c") && tok.len() > 2 && !tok.starts_with("--"))
        {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn build_native_pytest_args(
    cfg: &RunConfig,
    project_root: &Path,
    pyrn_cfg: &PyrnConfig,
    original_targets: &[String],
    invocation_dir: Option<&str>,
    addopts: &SanitizedAddopts,
    pinned_config_file: Option<&Path>,
    eff_doctest_globs: &[String],
    preserve_xdist: bool,
) -> Vec<String> {
    let mut argv = Vec::new();
    let exec_cwd = match invocation_dir {
        Some(rel) if !rel.is_empty() => project_root.join(rel),
        _ => project_root.to_path_buf(),
    };
    if let Some(ref file) = cfg.config_file {
        argv.push("-c".to_owned());
        argv.push(
            canonicalize_config_file_for_cwd(file, project_root, &exec_cwd)
                .to_string_lossy()
                .into_owned(),
        );
    } else if !extra_args_set_rootdir_or_config(&cfg.extra_pytest_args) {
        // Pin `--rootdir` and `--confcutdir` to `project_root`, plus `-c` when a real project
        // pytest config exists. For config-less projects, `isolate_missing_config` in the
        // embedded runner isolates `locate_config` in-process so `inipath` remains `None` and
        // never points into a temp directory.
        argv.push(format!("--rootdir={}", project_root.display()));
        if !extra_args_set_confcutdir(&cfg.extra_pytest_args) {
            argv.push(format!("--confcutdir={}", project_root.display()));
        }
        if let Some(pinned) = pinned_config_file {
            argv.push("-c".to_owned());
            argv.push(pinned.to_string_lossy().into_owned());
        }
    }
    if let Some(ref sanitized) = addopts.config_override {
        argv.push("-o".to_owned());
        argv.push(format!("addopts={sanitized}"));
    }
    append_pyrn_discovery_overrides(
        &mut argv,
        pyrn_cfg,
        cfg.config_file.as_deref(),
        &cfg.extra_pytest_args,
        &addopts.env_tokens,
        invocation_dir.is_none(),
        None,
    );
    append_effective_doctest_globs(
        &mut argv,
        eff_doctest_globs,
        &addopts.config_tokens,
        &addopts.env_tokens,
        &cfg.extra_pytest_args,
    );
    if let Some(ref markers) = cfg.markers {
        argv.push("-m".to_owned());
        argv.push(markers.clone());
    }
    if let Some(ref keyword) = cfg.keyword {
        argv.push("-k".to_owned());
        argv.push(keyword.clone());
    }
    if let Some(maxfail) = cfg.maxfail.filter(|&n| n > 0) {
        argv.push(format!("--maxfail={maxfail}"));
    }
    if cfg.collect_only {
        argv.push("--collect-only".to_owned());
    }
    let mut seen_ignores: BTreeSet<String> = BTreeSet::new();
    for ignore in pyrn_cfg.ignore.iter().chain(cfg.ignore.iter()) {
        let trimmed = ignore.trim();
        if trimmed.is_empty() {
            continue;
        }
        let adjusted = adjust_path_for_exec_cwd(trimmed, project_root, invocation_dir);
        if seen_ignores.insert(adjusted.clone()) {
            argv.push(format!("--ignore={adjusted}"));
        }
    }
    let mut seen_globs: BTreeSet<String> = BTreeSet::new();
    for glob in pyrn_cfg.ignore_globs.iter().chain(cfg.ignore_globs.iter()) {
        let trimmed = glob.trim();
        if trimmed.is_empty() {
            continue;
        }
        let adjusted = adjust_glob_for_exec_cwd(trimmed, project_root, invocation_dir);
        if seen_globs.insert(adjusted.clone()) {
            argv.push(format!("--ignore-glob={adjusted}"));
        }
    }
    argv.extend(sanitize_extra_addopts_overrides(
        &cfg.extra_pytest_args,
        preserve_xdist,
    ));
    for target in original_targets {
        let adjusted = adjust_path_for_exec_cwd(target, project_root, invocation_dir);
        argv.push(adjusted);
    }
    argv
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum NativeLiveEvent {
    Auth {
        token: String,
    },
    Collected {
        count: usize,
        files: usize,
    },
    CollectError,
    TestStarted {
        nodeid: String,
    },
    TestFinished {
        nodeid: String,
        outcome: String,
        #[serde(default)]
        duration_ms: f64,
        #[serde(default)]
        longrepr: Option<String>,
    },
}

fn drain_streamed_results(
    finished: &[TestRecord],
    report: &mut RunReport,
) -> (f64, BTreeSet<String>) {
    let mut total_exec_ms = 0.0f64;
    let mut executed_files: BTreeSet<String> = BTreeSet::new();
    for rec in finished {
        total_exec_ms += rec.total_ms;
        if let Some(file) = rec.nodeid.split("::").next()
            && !file.is_empty()
        {
            executed_files.insert(file.replace('\\', "/"));
        }
        match rec.outcome {
            TestOutcome::Passed => report.passed += 1,
            TestOutcome::Failed => report.failed += 1,
            TestOutcome::Skipped => report.skipped += 1,
            TestOutcome::Xfailed => report.xfailed += 1,
            TestOutcome::Xpassed => report.xpassed += 1,
            TestOutcome::Error => report.errors += 1,
            TestOutcome::TimedOut => report.timed_out += 1,
            TestOutcome::Crashed => report.crashed += 1,
            TestOutcome::Flaky => report.flaky += 1,
            TestOutcome::Cached => report.tests_cached += 1,
        }
        report.results.push(rec.clone());
    }
    (total_exec_ms, executed_files)
}

/// Execute a structured native `python -m pytest` run under PyRN's normalized `RunReport` contract.
///
/// `original_targets` should be the caller's explicit CLI targets (before `configured_run_targets`
/// appends positional `addopts` targets, which `pytest` reads itself).
#[allow(clippy::too_many_arguments)]
pub async fn execute_native_pytest_run(
    cfg: &RunConfig,
    pyrn_cfg: &PyrnConfig,
    original_targets: &[String],
    layout: &CacheLayout,
    resource_budget: &ResourceBudget,
    reason: NativePytestReason,
    empty_exit_code: u8,
    discovery_ms: u64,
) -> Result<RunReport> {
    let (report, streamed_live) = execute_native_pytest_run_defer_finish(
        cfg,
        pyrn_cfg,
        original_targets,
        layout,
        resource_budget,
        reason,
        empty_exit_code,
        discovery_ms,
    )
    .await?;
    if cfg.ndjson {
        if streamed_live {
            crate::diagnostics::emit_ndjson_run_finished(&report);
        } else {
            crate::diagnostics::emit_ndjson_from_report(&report, &cfg.project_root);
        }
    }
    Ok(report)
}

struct NativeWatchdogState {
    in_collection: bool,
    active_tests: Vec<(String, Instant)>,
    last_activity: Instant,
    collected_count: usize,
    collected_files: usize,
    finished_results: Vec<TestRecord>,
}

impl NativeWatchdogState {
    fn on_test_started(&mut self, nodeid: String, now: Instant) {
        self.in_collection = false;
        self.active_tests.push((nodeid, now));
        self.last_activity = now;
    }

    fn on_test_finished(&mut self, nodeid: &str, now: Instant) {
        self.in_collection = false;
        if let Some(pos) = self.active_tests.iter().position(|(n, _)| n == nodeid) {
            self.active_tests.remove(pos);
        }
        self.last_activity = now;
    }

    /// Compute the next watchdog deadline, the test nodeid that will expire at that deadline
    /// (if any), and whether the timeout applies to collection.
    ///
    /// While in collection, the budget is `2 * timeout_secs` (minimum 2s) from `last_activity`.
    /// Once tests are executing, each active test tracks its own start time so sibling worker
    /// completions in `pytest-xdist` runs cannot reset the deadline of a hung test on another
    /// worker. When no tests are currently active, fall back to `last_activity + timeout_secs`.
    fn next_deadline(&self, timeout_secs: u64) -> (Instant, Option<String>, bool) {
        if self.in_collection {
            let budget = std::time::Duration::from_secs(timeout_secs.saturating_mul(2).max(2));
            return (self.last_activity + budget, None, true);
        }
        let budget = std::time::Duration::from_secs(timeout_secs);
        if let Some((nodeid, started_at)) =
            self.active_tests.iter().min_by_key(|(_, started)| *started)
        {
            (*started_at + budget, Some(nodeid.clone()), false)
        } else {
            (self.last_activity + budget, None, false)
        }
    }
}

enum NativeChildWaitOutcome {
    Exited(std::io::Result<std::process::ExitStatus>),
    Interrupted,
    TimedOut {
        nodeid: Option<String>,
        in_collection: bool,
    },
}

async fn await_bounded_pipe_handle(
    handle: Option<tokio::task::JoinHandle<String>>,
    interrupt: &mut ColdInterruptWatcher,
) -> Result<String> {
    let Some(mut h) = handle else {
        return Ok(String::new());
    };
    tokio::select! {
        res = &mut h => Ok(res.unwrap_or_default()),
        () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
            h.abort();
            Ok(String::new())
        }
        () = interrupt.recv() => {
            h.abort();
            bail!("test run interrupted by signal");
        }
    }
}

/// Like [`execute_native_pytest_run`], returning whether live NDJSON events were already streamed
/// so the caller (`execute_unified_run_with_empty_exit_code`) can emit the final `run_finished`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_native_pytest_run_defer_finish(
    cfg: &RunConfig,
    pyrn_cfg: &PyrnConfig,
    original_targets: &[String],
    layout: &CacheLayout,
    resource_budget: &ResourceBudget,
    reason: NativePytestReason,
    empty_exit_code: u8,
    discovery_ms: u64,
) -> Result<(RunReport, bool)> {
    execute_native_pytest_run_inner(
        cfg,
        pyrn_cfg,
        original_targets,
        layout,
        resource_budget,
        reason,
        empty_exit_code,
        discovery_ms,
        false,
    )
    .await
}

/// Execute the native `pytest` quarantine lane of a hybrid run, optionally deferring coverage
/// reporting and `--cov-fail-under` enforcement until both lanes' shards are combined.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn execute_native_pytest_run_for_hybrid_lane(
    cfg: &RunConfig,
    pyrn_cfg: &PyrnConfig,
    lane_targets: &[String],
    layout: &CacheLayout,
    resource_budget: &ResourceBudget,
    reason: NativePytestReason,
    empty_exit_code: u8,
    discovery_ms: u64,
    skip_cov_reports: bool,
) -> Result<RunReport> {
    let (report, _) = execute_native_pytest_run_inner(
        cfg,
        pyrn_cfg,
        lane_targets,
        layout,
        resource_budget,
        reason,
        empty_exit_code,
        discovery_ms,
        skip_cov_reports,
    )
    .await?;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
async fn execute_native_pytest_run_inner(
    cfg: &RunConfig,
    pyrn_cfg: &PyrnConfig,
    original_targets: &[String],
    layout: &CacheLayout,
    resource_budget: &ResourceBudget,
    reason: NativePytestReason,
    empty_exit_code: u8,
    discovery_ms: u64,
    skip_cov_reports: bool,
) -> Result<(RunReport, bool)> {
    let t_start = Instant::now();
    validate_cov_filters(&cfg.cov_source, &cfg.cov_include)?;
    let parsed_cov_reports = validate_cov_report_specs(&cfg.cov_report)?;
    let validated_fail_under = validate_cov_fail_under(cfg.cov_fail_under)?;
    let effective_cov = cfg.coverage_enabled() && !cfg.collect_only;

    let project_root = clean_canonical_path(
        fs::canonicalize(&cfg.project_root).unwrap_or_else(|_| cfg.project_root.clone()),
    );
    let resolved_cov_config = resolve_cov_config(&project_root, cfg.cov_config.as_deref())?;
    let invocation_dir = env_get(&cfg.env_overrides, INVOCATION_DIR_KEY);
    let exec_cwd = match invocation_dir {
        Some(rel) if !rel.is_empty() => project_root.join(rel),
        _ => project_root.clone(),
    };

    // Consult PyRN's shared `LastFailedStore` before spawning pytest so `--lf` / `--ff` honor
    // failures recorded by PyRN workers (and work even when `-p no:cacheprovider` is set).
    let preloaded_lf = if cfg.last_failed || cfg.failed_first {
        Some(LastFailedStore::load_existing(
            &layout.last_failed_path,
            &project_root,
        ))
    } else {
        None
    };
    if cfg.last_failed
        && cfg.last_failed_no_failures == LastFailedNoFailures::None
        && preloaded_lf.as_ref().is_none_or(LastFailedStore::is_empty)
    {
        let wall_ms = t_start.elapsed().as_millis() as u64;
        let report = empty_report(
            "pytest",
            cfg.role,
            cfg.tier,
            1,
            "last_failed_none",
            wall_ms,
            discovery_ms,
        );
        return Ok((report, false));
    }

    let preserve_xdist = reason.preserves_xdist();
    let python_exe = resolve_effective_python(&project_root, &cfg.python_exe, &cfg.env_overrides);
    let addopts = compute_sanitized_addopts(
        &project_root,
        cfg.config_file.as_deref(),
        &cfg.extra_pytest_args,
        &cfg.env_overrides,
        preserve_xdist,
    );
    let eff_discovery = resolve_effective_discovery_for_project_and_config_root(
        &project_root,
        &project_root,
        pyrn_cfg,
        cfg.config_file.as_deref(),
        &cfg.extra_pytest_args,
        EffectiveDiscoveryEnv {
            addopts: addopts.raw_env_addopts.as_deref(),
            plugins: None,
            pythonpath: None,
            invocation_dir,
        },
        false,
    );

    let temp_dir = tempfile::Builder::new()
        .prefix("pyrn-pytest-")
        .tempdir()
        .context("create temporary directory for native pytest runner")?;
    let runner_script = temp_dir.path().join("pyrn_native_pytest.py");
    let report_path = temp_dir.path().join("report.json");
    fs::write(&runner_script, NATIVE_PYTEST_RUNNER_PY)
        .context("write native pytest runner script")?;
    let no_user_root_or_cfg =
        cfg.config_file.is_none() && !extra_args_set_rootdir_or_config(&cfg.extra_pytest_args);
    let pinned_config_file = if no_user_root_or_cfg {
        project_pytest_config_file(&project_root, pyrn_cfg)
    } else {
        None
    };
    let isolate_missing_config = no_user_root_or_cfg && pinned_config_file.is_none();

    let (cov_data_file, cov_shard_dir, xdist_cov_shard_dir, resolved_cov_target) = if effective_cov
    {
        let target_cov = cfg
            .cov_out
            .clone()
            .unwrap_or_else(|| layout.default_cov_out_path.clone());
        let resolved_target = if target_cov.is_absolute() {
            target_cov
        } else {
            exec_cwd.join(target_cov)
        };
        if cfg.cov_append {
            let shard_dir = temp_dir.path().join("cov-shards");
            fs::create_dir_all(&shard_dir).context("create native pytest coverage shard dir")?;
            let shard_file = shard_dir.join(".coverage.pytest");
            let xdist_dir = preserve_xdist.then(|| shard_dir.clone());
            (
                Some(shard_file),
                Some(shard_dir),
                xdist_dir,
                Some(resolved_target),
            )
        } else {
            // Defer parent-dir creation and stale-file removal to `NATIVE_PYTEST_RUNNER_PY`
            // (after runtime-floor validation and `import coverage`) so a rejected startup
            // never erases pre-existing coverage data.
            let xdist_dir = preserve_xdist.then(|| temp_dir.path().join("cov-shards"));
            (
                Some(resolved_target.clone()),
                None,
                xdist_dir,
                Some(resolved_target),
            )
        }
    } else {
        (None, None, None, None)
    };

    let progress = Arc::new(LiveProgress::for_run(cfg, 1, 1, t_start));
    let enforce_runtime_floor = reason.enforces_runtime_floor();
    let watchdog_timeout_secs = (cfg.test_timeout_secs > 0).then_some(cfg.test_timeout_secs);
    let streamed_ndjson = Arc::new(AtomicBool::new(false));
    let streamed_progress = Arc::new(AtomicBool::new(false));
    let live_stream_authed = Arc::new(AtomicBool::new(false));
    let (child_exited_tx, child_exited_rx) = tokio::sync::watch::channel(false);
    let watchdog_state = Arc::new(Mutex::new(NativeWatchdogState {
        in_collection: true,
        active_tests: Vec::new(),
        last_activity: Instant::now(),
        collected_count: 0,
        collected_files: 0,
        finished_results: Vec::new(),
    }));
    let watchdog_notify = Arc::new(Notify::new());

    // Always bind the loopback live event stream when available so abrupt mid-run crashes
    // (`os._exit`, segfaults, OOM kills) still recover completed results and the active test
    // even when `--timeout=0`, `--json`, and non-TTY progress are used.
    let (stream_port, stream_token, stream_task) = if let Ok(listener) =
        TcpListener::bind("127.0.0.1:0").await
    {
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
        let token = generate_auth_token();
        let token_clone = token.clone();
        let progress_clone = Arc::clone(&progress);
        let streamed_ndjson_clone = Arc::clone(&streamed_ndjson);
        let streamed_progress_clone = Arc::clone(&streamed_progress);
        let live_stream_authed_clone = Arc::clone(&live_stream_authed);
        let mut child_exited_rx = child_exited_rx;
        let watchdog_state_clone = Arc::clone(&watchdog_state);
        let watchdog_notify_clone = Arc::clone(&watchdog_notify);
        let emit_ndjson = cfg.ndjson;
        let role = cfg.role;
        let tier = cfg.tier;
        let root_str = project_root.to_string_lossy().into_owned();
        let task = tokio::spawn(async move {
            let mut authed_reader = None;
            let mut line_buf = Vec::with_capacity(512);
            for _ in 0..MAX_LIVE_AUTH_ATTEMPTS {
                let accept_res = if *child_exited_rx.borrow() {
                    tokio::time::timeout(std::time::Duration::from_millis(25), listener.accept())
                        .await
                        .ok()
                } else {
                    tokio::select! {
                        res = listener.accept() => Some(res),
                        _ = child_exited_rx.changed() => {
                            tokio::time::timeout(
                                std::time::Duration::from_millis(25),
                                listener.accept(),
                            )
                            .await
                            .ok()
                        }
                    }
                };
                let Some(Ok((stream, _))) = accept_res else {
                    return;
                };
                let mut reader = BufReader::new(stream);
                let Ok(Ok(true)) = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    read_bounded_line(&mut reader, &mut line_buf, MAX_LIVE_EVENT_LINE_BYTES),
                )
                .await
                else {
                    continue;
                };
                let Ok(line_str) = std::str::from_utf8(&line_buf) else {
                    continue;
                };
                let Ok(NativeLiveEvent::Auth { token: got }) =
                    serde_json::from_str::<NativeLiveEvent>(line_str.trim_end())
                else {
                    continue;
                };
                if constant_time_eq(got.as_bytes(), token_clone.as_bytes()) {
                    live_stream_authed_clone.store(true, Ordering::Release);
                    authed_reader = Some(reader);
                    break;
                }
            }
            let Some(mut reader) = authed_reader else {
                return;
            };
            let _busy = progress_clone.worker_busy_guard();
            loop {
                match read_bounded_line(&mut reader, &mut line_buf, MAX_LIVE_EVENT_LINE_BYTES).await
                {
                    Ok(false) | Err(_) => break,
                    Ok(true) => {
                        let Ok(line_str) = std::str::from_utf8(&line_buf) else {
                            continue;
                        };
                        let Ok(ev) = serde_json::from_str::<NativeLiveEvent>(line_str.trim_end())
                        else {
                            continue;
                        };
                        match ev {
                            NativeLiveEvent::Auth { .. } => {}
                            NativeLiveEvent::Collected { count, files } => {
                                {
                                    let mut wd = watchdog_state_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    wd.in_collection = false;
                                    wd.last_activity = Instant::now();
                                    wd.collected_count = count;
                                    wd.collected_files = files;
                                }
                                watchdog_notify_clone.notify_one();
                                streamed_progress_clone.store(true, Ordering::Release);
                                progress_clone.collected("pytest", count);
                                if emit_ndjson
                                    && !streamed_ndjson_clone.swap(true, Ordering::AcqRel)
                                {
                                    emit_stream(&StreamEvent::RunStarted {
                                        mode: "pytest".to_owned(),
                                        role,
                                        tier,
                                        project_root: root_str.clone(),
                                        workers: 1,
                                        files_discovered: files,
                                        units_scheduled: usize::from(files > 0 || count > 0),
                                        tests_cached: 0,
                                    });
                                }
                            }
                            NativeLiveEvent::CollectError => {
                                {
                                    let mut wd = watchdog_state_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    wd.last_activity = Instant::now();
                                }
                                watchdog_notify_clone.notify_one();
                                streamed_progress_clone.store(true, Ordering::Release);
                                progress_clone.on_collection_error();
                            }
                            NativeLiveEvent::TestStarted { nodeid } => {
                                {
                                    let mut wd = watchdog_state_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    wd.on_test_started(nodeid.clone(), Instant::now());
                                }
                                watchdog_notify_clone.notify_one();
                                progress_clone.on_test_started(&nodeid);
                            }
                            NativeLiveEvent::TestFinished {
                                nodeid,
                                outcome,
                                duration_ms,
                                longrepr,
                            } => {
                                let parsed = parse_test_outcome(&outcome);
                                {
                                    let mut wd = watchdog_state_clone
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner());
                                    wd.on_test_finished(&nodeid, Instant::now());
                                    wd.finished_results.push(TestRecord {
                                        nodeid: nodeid.clone(),
                                        outcome: parsed,
                                        setup_ms: 0.0,
                                        call_ms: duration_ms,
                                        teardown_ms: 0.0,
                                        total_ms: duration_ms,
                                        worker_id: "pytest".to_owned(),
                                        lane: ResourceLane::Hermetic,
                                        fast_path: false,
                                        attempts: 1,
                                        longrepr,
                                    });
                                }
                                watchdog_notify_clone.notify_one();
                                streamed_progress_clone.store(true, Ordering::Release);
                                progress_clone.on_worker_result(
                                    parsed,
                                    &nodeid,
                                    duration_ms,
                                    false,
                                );
                                if emit_ndjson {
                                    if !streamed_ndjson_clone.swap(true, Ordering::AcqRel) {
                                        emit_stream(&StreamEvent::RunStarted {
                                            mode: "pytest".to_owned(),
                                            role,
                                            tier,
                                            project_root: root_str.clone(),
                                            workers: 1,
                                            files_discovered: 1,
                                            units_scheduled: 1,
                                            tests_cached: 0,
                                        });
                                    }
                                    emit_stream(&StreamEvent::TestFinished {
                                        nodeid,
                                        outcome: parsed,
                                        duration_ms,
                                        worker_id: "pytest".to_owned(),
                                        fast_path: false,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        });
        (port, token, Some(task))
    } else {
        (0, String::new(), None)
    };

    let ticker_task = if progress.is_enabled() {
        let progress_tick = Arc::clone(&progress);
        let interval = progress.tick_interval();
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                progress_tick.tick_render();
            }
        }))
    } else {
        None
    };

    let lf_mode = if let Some(ref lf) = preloaded_lf
        && !lf.is_empty()
    {
        if cfg.last_failed {
            "filter"
        } else if cfg.failed_first {
            "first"
        } else {
            ""
        }
    } else {
        ""
    };
    let lf_no_failures = match cfg.last_failed_no_failures {
        LastFailedNoFailures::All => "all",
        LastFailedNoFailures::None => "none",
    };
    let runner_cfg = serde_json::json!({
        "project_root": project_root.to_string_lossy(),
        "enforce_runtime_floor": enforce_runtime_floor,
        "silence_terminal": cfg.passthrough_stdout,
        "isolate_missing_config": isolate_missing_config,
        "stream_port": stream_port,
        "stream_token": stream_token,
        "cov_data_file": cov_data_file.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "cov_shard_dir": xdist_cov_shard_dir.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "cov_clear_existing": effective_cov && !cfg.cov_append,
        "cov_source": cfg.cov_source,
        "cov_include": cfg.cov_include,
        "cov_omit": cfg.cov_omit,
        "cov_config": resolved_cov_config.as_ref().map(|p| p.to_string_lossy().into_owned()),
        "cov_branch": cfg.cov_branch,
        "last_failed_mode": lf_mode,
        "last_failed_no_failures": lf_no_failures,
        "last_failed_by_file": if lf_mode.is_empty() {
            None
        } else {
            preloaded_lf.as_ref().map(|lf| &lf.failed_by_file)
        },
        "hybrid_explicit_init_paths": if matches!(reason, NativePytestReason::HybridLane { .. }) {
            cfg.explicit_init_paths
                .as_ref()
                .map(|set| set.iter().cloned().collect::<Vec<_>>())
        } else {
            None
        },
    });

    let argv = build_native_pytest_args(
        cfg,
        &project_root,
        pyrn_cfg,
        original_targets,
        invocation_dir,
        &addopts,
        pinned_config_file.as_deref(),
        &eff_discovery.doctest_globs,
        preserve_xdist,
    );

    let mut cmd = Command::new(&python_exe);
    cmd.current_dir(&exec_cwd)
        .arg(&runner_script)
        .args(&argv)
        .stdin(Stdio::null())
        .stdout(if cfg.passthrough_stdout {
            Stdio::inherit()
        } else {
            Stdio::piped()
        })
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(unix)]
    cmd.process_group(0);

    apply_child_env(
        &mut cmd,
        &cfg.env_overrides,
        addopts.sanitized_env.as_deref(),
        addopts.env_modified,
    );
    if effective_cov {
        cmd.env("COVERAGE_CORE", "sysmon");
    }
    cmd.env(NATIVE_REPORT_PATH_ENV, &report_path);
    cmd.env(NATIVE_CFG_JSON_ENV, runner_cfg.to_string());

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            if let Some(t) = ticker_task {
                t.abort();
            }
            if let Some(t) = stream_task {
                t.abort();
            }
            progress.finish();
            if enforce_runtime_floor {
                return Err(anyhow::Error::new(
                    crate::diagnostics::check_versions(None, None)
                        .expect_err("unavailable runtime is always unsupported"),
                ));
            }
            return Err(err).with_context(|| format!("spawn native pytest with '{python_exe}'"));
        }
    };
    let mut guard = ChildProcessGuard::attach(&child, true);

    let stdout_handle = child
        .stdout
        .take()
        .map(|pipe| tokio::spawn(read_bounded_pipe(pipe, MAX_CAPTURED_PIPE_BYTES)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|pipe| tokio::spawn(read_bounded_pipe(pipe, MAX_CAPTURED_PIPE_BYTES)));

    let child_pid = child.id().unwrap_or(0);
    let mut interrupt = ColdInterruptWatcher::register(None);
    let wd_state_for_wait = Arc::clone(&watchdog_state);
    let wd_notify_for_wait = Arc::clone(&watchdog_notify);
    let watchdog_fut = async move {
        let Some(timeout_secs) = watchdog_timeout_secs else {
            std::future::pending::<(Option<String>, bool)>().await;
            unreachable!()
        };
        loop {
            let (deadline, nodeid, in_collection) = {
                let state = wd_state_for_wait.lock().unwrap_or_else(|e| e.into_inner());
                state.next_deadline(timeout_secs)
            };
            if deadline <= Instant::now() {
                return (nodeid, in_collection);
            }
            tokio::select! {
                () = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                    let state = wd_state_for_wait.lock().unwrap_or_else(|e| e.into_inner());
                    let (rechecked_deadline, rechecked_nodeid, rechecked_in_collection) =
                        state.next_deadline(timeout_secs);
                    if rechecked_deadline <= Instant::now() {
                        return (rechecked_nodeid, rechecked_in_collection);
                    }
                }
                () = wd_notify_for_wait.notified() => {}
            }
        }
    };

    let wait_outcome = tokio::select! {
        res = child.wait() => NativeChildWaitOutcome::Exited(res),
        () = interrupt.recv() => NativeChildWaitOutcome::Interrupted,
        (nodeid, in_collection) = watchdog_fut => NativeChildWaitOutcome::TimedOut { nodeid, in_collection },
    };

    let status = match wait_outcome {
        NativeChildWaitOutcome::Exited(Ok(status)) => {
            // Terminate any surviving descendants BEFORE draining pipes so grandchildren that
            // inherited stdout/stderr handles cannot block pipe EOF on Unix or Windows.
            guard.terminate_tree();
            let _ = child_exited_tx.send(true);
            status
        }
        NativeChildWaitOutcome::Exited(Err(err)) => {
            kill_process_tree(child_pid, &mut child).await;
            guard.terminate_tree();
            if let Some(t) = ticker_task {
                t.abort();
            }
            if let Some(t) = stream_task {
                t.abort();
            }
            if let Some(h) = stdout_handle {
                h.abort();
            }
            if let Some(h) = stderr_handle {
                h.abort();
            }
            progress.finish();
            return Err(err).context("wait for native pytest process");
        }
        NativeChildWaitOutcome::Interrupted => {
            kill_process_tree(child_pid, &mut child).await;
            guard.terminate_tree();
            if let Some(t) = ticker_task {
                t.abort();
            }
            if let Some(t) = stream_task {
                t.abort();
            }
            if let Some(h) = stdout_handle {
                h.abort();
            }
            if let Some(h) = stderr_handle {
                h.abort();
            }
            progress.finish();
            bail!("test run interrupted by signal");
        }
        NativeChildWaitOutcome::TimedOut {
            nodeid,
            in_collection,
        } => {
            kill_process_tree(child_pid, &mut child).await;
            guard.terminate_tree();
            if let Some(t) = ticker_task {
                t.abort();
            }
            if let Some(t) = stream_task {
                t.abort();
            }
            if let Some(h) = stdout_handle {
                h.abort();
            }
            if let Some(h) = stderr_handle {
                h.abort();
            }
            let wall_ms = t_start.elapsed().as_millis() as u64;
            let mut report = empty_report(
                "pytest",
                cfg.role,
                cfg.tier,
                1,
                reason.limit_reason(),
                wall_ms,
                discovery_ms,
            );
            let timeout_secs = cfg.test_timeout_secs.max(1);
            let budget_secs = if in_collection {
                timeout_secs.saturating_mul(2).max(2)
            } else {
                timeout_secs
            };
            let wd = watchdog_state.lock().unwrap_or_else(|e| e.into_inner());
            let (mut total_exec_ms, mut executed_files) =
                drain_streamed_results(&wd.finished_results, &mut report);
            let timeout_ms = (budget_secs as f64) * 1000.0;
            if in_collection {
                report.collection_errors.push(format!(
                    "native pytest collection exceeded hard watchdog timeout of {budget_secs}s"
                ));
                report.timed_out += 1;
                progress.on_collection_error();
            } else {
                let nid = nodeid.unwrap_or_else(|| "<unknown>".to_owned());
                if let Some(file) = nid.split("::").next()
                    && !file.is_empty()
                    && file != "<unknown>"
                {
                    executed_files.insert(file.replace('\\', "/"));
                }
                let msg = format!(
                    "test `{nid}` exceeded hard watchdog timeout of {budget_secs}s on native pytest"
                );
                total_exec_ms += timeout_ms;
                report.timed_out += 1;
                report.results.push(TestRecord {
                    nodeid: nid.clone(),
                    outcome: TestOutcome::TimedOut,
                    setup_ms: 0.0,
                    call_ms: timeout_ms,
                    teardown_ms: 0.0,
                    total_ms: timeout_ms,
                    worker_id: "pytest".to_owned(),
                    lane: ResourceLane::Hermetic,
                    fast_path: false,
                    attempts: 1,
                    longrepr: Some(msg),
                });
                progress.on_worker_result(TestOutcome::TimedOut, &nid, timeout_ms, false);
                if cfg.ndjson && streamed_ndjson.load(Ordering::Acquire) {
                    emit_stream(&StreamEvent::TestFinished {
                        nodeid: nid,
                        outcome: TestOutcome::TimedOut,
                        duration_ms: timeout_ms,
                        worker_id: "pytest".to_owned(),
                        fast_path: false,
                    });
                }
            }
            report.total_collected = wd.collected_count.max(report.results.len());
            report.tests_selected = report.total_collected;
            report.full_pytest_tests = report.results.len();
            report.verdict = ExecVerdict::Failed;
            report.exit_code = 1;
            let files_scheduled = wd.collected_files.max(executed_files.len());
            let units_run = usize::from(files_scheduled > 0 || !report.results.is_empty());
            report.worker_stats = vec![WorkerStats {
                worker_id: "pytest".to_owned(),
                lane: ResourceLane::Hermetic.as_str().to_owned(),
                boot_ms: 0.0,
                collect_ms: 0.0,
                db_setup_ms: 0.0,
                db_template_hits: 0,
                exec_ms: total_exec_ms,
                wall_active_ms: wall_ms as f64,
                tests_run: report.results.len(),
                fast_path_tests: 0,
                units_run,
                restarts: 0,
            }];
            report.schedule_diagnostics = Some(ScheduleDiagnostics {
                worker_budget: resource_budget.selected_workers,
                auto_recommended_workers: cfg.workers.is_none().then_some(1),
                files_scheduled,
                scheduled_units: units_run,
                ..Default::default()
            });
            drop(wd);
            if !cfg.collect_only {
                let mut lf_store =
                    LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
                lf_store.update_from_results_and_collection_errors(
                    &report.results,
                    &report.collection_errors,
                    true,
                );
                lf_store.save(&layout.last_failed_path);
            }
            progress.on_unit_finished();
            progress.finish();
            return Ok((report, streamed_ndjson.load(Ordering::Acquire)));
        }
    };

    if let Some(t) = ticker_task {
        t.abort();
    }
    if let Some(mut t) = stream_task {
        tokio::select! {
            _ = &mut t => {}
            () = tokio::time::sleep(std::time::Duration::from_secs(2)) => {
                t.abort();
            }
        }
    }

    let captured_stdout = await_bounded_pipe_handle(stdout_handle, &mut interrupt).await?;
    let captured_stderr = await_bounded_pipe_handle(stderr_handle, &mut interrupt).await?;

    let wall_ms = t_start.elapsed().as_millis() as u64;
    let mut report = empty_report(
        "pytest",
        cfg.role,
        cfg.tier,
        1,
        reason.limit_reason(),
        wall_ms,
        discovery_ms,
    );

    let payload_opt: Option<NativePytestPayload> = fs::read(&report_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());

    let Some(payload) = payload_opt else {
        if enforce_runtime_floor
            && !live_stream_authed.load(Ordering::Acquire)
            && let Err(err) = crate::diagnostics::check_runtime(&project_root, &python_exe).await
        {
            progress.finish();
            return Err(anyhow::Error::new(err));
        }
        let code = status.code().unwrap_or(1);
        let wd = watchdog_state.lock().unwrap_or_else(|e| e.into_inner());
        let (total_exec_ms, mut executed_files) =
            drain_streamed_results(&wd.finished_results, &mut report);
        let cli_errs = extract_cli_error_lines(&captured_stdout, &captured_stderr);
        let remaining_active: Vec<String> =
            wd.active_tests.iter().map(|(nid, _)| nid.clone()).collect();
        if !remaining_active.is_empty() {
            for nid in remaining_active {
                if let Some(file) = nid.split("::").next()
                    && !file.is_empty()
                    && file != "<unknown>"
                {
                    executed_files.insert(file.replace('\\', "/"));
                }
                let detail = if cli_errs.is_empty() {
                    format!(
                        "test `{nid}` crashed (native pytest exited unexpectedly with status {status})"
                    )
                } else {
                    format!(
                        "test `{nid}` crashed (native pytest exited unexpectedly with status {status}):\n{}",
                        cli_errs.join("\n")
                    )
                };
                report.crashed += 1;
                report.results.push(TestRecord {
                    nodeid: nid.clone(),
                    outcome: TestOutcome::Crashed,
                    setup_ms: 0.0,
                    call_ms: 0.0,
                    teardown_ms: 0.0,
                    total_ms: 0.0,
                    worker_id: "pytest".to_owned(),
                    lane: ResourceLane::Hermetic,
                    fast_path: false,
                    attempts: 1,
                    longrepr: Some(detail),
                });
                progress.on_worker_result(TestOutcome::Crashed, &nid, 0.0, false);
                if cfg.ndjson && streamed_ndjson.load(Ordering::Acquire) {
                    emit_stream(&StreamEvent::TestFinished {
                        nodeid: nid,
                        outcome: TestOutcome::Crashed,
                        duration_ms: 0.0,
                        worker_id: "pytest".to_owned(),
                        fast_path: false,
                    });
                }
            }
        } else {
            report.crashed += 1;
            let mut errs = cli_errs;
            if errs.is_empty() {
                errs.push(format!(
                    "native pytest exited unexpectedly with status {status}"
                ));
            }
            report.collection_errors = errs;
            if !streamed_progress.load(Ordering::Acquire) {
                progress.on_collection_error();
            }
        }
        report.total_collected = wd.collected_count.max(report.results.len());
        report.tests_selected = report.total_collected;
        report.full_pytest_tests = report.results.len();
        report.verdict = ExecVerdict::Failed;
        report.exit_code = if code == 0 { 1 } else { code };
        let files_scheduled = wd.collected_files.max(executed_files.len());
        let units_run = usize::from(files_scheduled > 0 || !report.results.is_empty());
        report.worker_stats = vec![WorkerStats {
            worker_id: "pytest".to_owned(),
            lane: ResourceLane::Hermetic.as_str().to_owned(),
            boot_ms: 0.0,
            collect_ms: 0.0,
            db_setup_ms: 0.0,
            db_template_hits: 0,
            exec_ms: total_exec_ms,
            wall_active_ms: wall_ms as f64,
            tests_run: report.results.len(),
            fast_path_tests: 0,
            units_run,
            restarts: 0,
        }];
        report.schedule_diagnostics = Some(ScheduleDiagnostics {
            worker_budget: resource_budget.selected_workers,
            auto_recommended_workers: cfg.workers.is_none().then_some(1),
            files_scheduled,
            scheduled_units: units_run,
            ..Default::default()
        });
        drop(wd);
        if !cfg.collect_only {
            let mut lf_store =
                LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
            lf_store.update_from_results_and_collection_errors(
                &report.results,
                &report.collection_errors,
                true,
            );
            lf_store.save(&layout.last_failed_path);
        }
        progress.on_unit_finished();
        progress.finish();
        return Ok((report, streamed_ndjson.load(Ordering::Acquire)));
    };

    if let Some(floor_err) = payload.runtime_floor_error {
        progress.finish();
        let err = crate::diagnostics::check_versions(
            floor_err.python.as_deref(),
            floor_err.pytest.as_deref(),
        )
        .err()
        .unwrap_or_else(|| {
            crate::diagnostics::check_versions(None, None)
                .expect_err("unavailable runtime is always unsupported")
        });
        return Err(anyhow::Error::new(err));
    }

    if let Some(cov_err) = payload.cov_error {
        progress.finish();
        bail!("{cov_err}");
    }

    report.collect_total_ms = payload.collect_ms;
    report.collected_nodeids = payload.collected_nodeids;
    report.deselected = payload.deselected;
    report.collection_errors = payload.collection_errors;
    report.collection_skips = payload.collection_skips;
    report.warnings = payload.warnings;
    report.warnings_dropped = payload.warnings_dropped;
    report.warnings_suppressed = payload.warnings_suppressed;

    let mut executed_files: BTreeSet<String> = BTreeSet::new();
    let mut total_exec_ms = 0.0f64;
    for raw in payload.results {
        let outcome = parse_test_outcome(&raw.outcome);
        let total_ms = (raw.setup_ms + raw.call_ms + raw.teardown_ms).max(0.0);
        total_exec_ms += total_ms;
        if let Some(file) = raw.nodeid.split("::").next()
            && !file.is_empty()
        {
            executed_files.insert(file.replace('\\', "/"));
        }
        match outcome {
            TestOutcome::Passed => report.passed += 1,
            TestOutcome::Failed => report.failed += 1,
            TestOutcome::Skipped => report.skipped += 1,
            TestOutcome::Xfailed => report.xfailed += 1,
            TestOutcome::Xpassed => report.xpassed += 1,
            TestOutcome::Error => report.errors += 1,
            TestOutcome::TimedOut => report.timed_out += 1,
            TestOutcome::Crashed => report.crashed += 1,
            TestOutcome::Flaky => report.flaky += 1,
            TestOutcome::Cached => report.tests_cached += 1,
        }
        report.results.push(TestRecord {
            nodeid: raw.nodeid,
            outcome,
            setup_ms: raw.setup_ms,
            call_ms: raw.call_ms,
            teardown_ms: raw.teardown_ms,
            total_ms,
            worker_id: "pytest".to_owned(),
            lane: ResourceLane::Hermetic,
            fast_path: false,
            attempts: 1,
            longrepr: raw.longrepr,
        });
    }

    // Collection skips count toward `report.skipped` without inflating `total_collected`.
    report.skipped = report.skipped.saturating_add(report.collection_skips.len());
    report.total_collected = if !report.collected_nodeids.is_empty() {
        report.collected_nodeids.len()
    } else {
        report.results.len()
    };
    report.tests_selected = report.total_collected;
    report.full_pytest_tests = report.results.len();

    let raw_exit = payload.exit_code;
    if (matches!(raw_exit, 2..=4) || (raw_exit == 5 && !payload.collection_finished))
        && report.collection_errors.is_empty()
    {
        let extracted = extract_cli_error_lines(&captured_stdout, &captured_stderr);
        if !extracted.is_empty() {
            report.collection_errors = extracted;
        } else if !payload.collection_finished && raw_exit != 0 {
            report.collection_errors.push(format!(
                "pytest exited before collection completed (exit code {raw_exit})"
            ));
        }
    }

    // Fallback progress updates only when the live stream did not connect.
    if !streamed_progress.load(Ordering::Acquire) {
        progress.collected("pytest", report.total_collected);
        for rec in &report.results {
            progress.on_worker_result(rec.outcome, &rec.nodeid, rec.total_ms, false);
        }
        if !report.collection_errors.is_empty() {
            progress.on_collection_error();
        }
    }
    progress.on_unit_finished();
    progress.finish();

    if raw_exit == 4 {
        report.verdict = ExecVerdict::ConfigError;
        report.exit_code = 4;
    } else if matches!(raw_exit, 2 | 3) || !report.collection_errors.is_empty() {
        report.verdict = ExecVerdict::ConfigError;
        report.exit_code = 2;
    } else if raw_exit == 5
        && payload.collection_finished
        && report.total_collected == 0
        && report.results.is_empty()
    {
        if cfg.last_failed && cfg.last_failed_no_failures == LastFailedNoFailures::None {
            report.verdict = ExecVerdict::Pass;
            report.exit_code = 0;
            report.worker_limit_reason = "last_failed_none".to_owned();
        } else if empty_exit_code == 0 {
            report.verdict = ExecVerdict::Pass;
            report.exit_code = 0;
        } else {
            report.verdict = ExecVerdict::Failed;
            report.exit_code = i32::from(empty_exit_code);
        }
    } else {
        report.verdict = compute_verdict(
            report.failed,
            report.errors,
            report.timed_out,
            report.crashed,
            report.flaky,
            !report.collection_errors.is_empty(),
        );
        if raw_exit != 0 {
            report.exit_code = raw_exit;
            if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                report.verdict = ExecVerdict::Failed;
            }
        } else {
            report.exit_code = report.verdict.exit_code();
        }
    }

    let files_scheduled = match reason {
        NativePytestReason::AutoTinyCold { discovered_files }
        | NativePytestReason::AutoSingleUnit { discovered_files } => {
            discovered_files.max(executed_files.len())
        }
        NativePytestReason::HybridAllQuarantined { quarantined_files }
        | NativePytestReason::HybridLane { quarantined_files } => {
            quarantined_files.max(executed_files.len())
        }
        _ => {
            if !executed_files.is_empty() {
                executed_files.len()
            } else {
                report
                    .collected_nodeids
                    .iter()
                    .filter_map(|nid| nid.split("::").next())
                    .collect::<BTreeSet<_>>()
                    .len()
            }
        }
    };
    let units_run = usize::from(files_scheduled > 0 || !report.results.is_empty());
    report.worker_stats = vec![WorkerStats {
        worker_id: "pytest".to_owned(),
        lane: ResourceLane::Hermetic.as_str().to_owned(),
        boot_ms: 0.0,
        collect_ms: report.collect_total_ms,
        db_setup_ms: 0.0,
        db_template_hits: 0,
        exec_ms: total_exec_ms,
        wall_active_ms: wall_ms as f64,
        tests_run: report.results.len(),
        fast_path_tests: 0,
        units_run,
        restarts: 0,
    }];
    report.schedule_diagnostics = Some(ScheduleDiagnostics {
        worker_budget: resource_budget.selected_workers,
        auto_recommended_workers: cfg.workers.is_none().then_some(1),
        files_scheduled,
        scheduled_units: units_run,
        ..Default::default()
    });

    // Post-run coverage merge/reporting + `--cov-fail-under` enforcement.
    if effective_cov && let Some(ref resolved_target) = resolved_cov_target {
        let active_shard_dir = if payload.xdist_cov_active {
            xdist_cov_shard_dir.as_ref()
        } else {
            cov_shard_dir.as_ref()
        };
        if let Some(shard_dir) = active_shard_dir {
            let (merged_opt, cov_outcome) = merge_and_report_coverage_shards_with_env(
                &python_exe,
                &project_root,
                shard_dir,
                resolved_target,
                resolved_cov_config.as_deref(),
                cfg.cov_append,
                &cfg.cov_source,
                &cfg.cov_include,
                &cfg.cov_omit,
                &parsed_cov_reports,
                validated_fail_under,
                skip_cov_reports,
                &cfg.env_overrides,
            )
            .await?;
            report.coverage_file = merged_opt.map(|p| p.to_string_lossy().into_owned());
            report.coverage_term_report = cov_outcome.term_report;
            report.coverage_reports = cov_outcome.generated_reports;
            if let Some(err) = cov_outcome.threshold_error {
                report.coverage_threshold_error = Some(err);
                if report.exit_code == 0 {
                    report.exit_code = 1;
                }
                if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                    report.verdict = ExecVerdict::Failed;
                }
            } else if report.coverage_file.is_none()
                && !skip_cov_reports
                && let Some(pct) = validated_fail_under
                && report.total_collected > 0
            {
                report.coverage_threshold_error = Some(format!(
                    "Coverage failure: no coverage data produced to satisfy --cov-fail-under={pct}"
                ));
                if report.exit_code == 0 {
                    report.exit_code = 1;
                }
                if matches!(report.verdict, ExecVerdict::Pass | ExecVerdict::Flaky) {
                    report.verdict = ExecVerdict::Failed;
                }
            }
        } else {
            if payload.cov_saved && resolved_target.is_file() {
                report.coverage_file = Some(resolved_target.to_string_lossy().into_owned());
            }
            if !skip_cov_reports {
                apply_coverage_reports(
                    cfg,
                    &mut report,
                    resolved_cov_config.as_deref(),
                    &parsed_cov_reports,
                    validated_fail_under,
                )
                .await?;
            }
        }
    }

    // Best-effort update of `LastFailedStore` so subsequent `--lf` runs see failures from tiny runs
    // without wiping unrelated failures after implicit subdirectory or addopts-filtered partial runs.
    if !cfg.collect_only {
        let mut lf_store = LastFailedStore::load_existing(&layout.last_failed_path, &project_root);
        let configured_sources = [
            &addopts.config_tokens[..],
            &addopts.env_tokens[..],
            &cfg.extra_pytest_args[..],
        ];
        let has_configured_targets = configured_run_targets(
            &project_root,
            &configured_sources,
            invocation_dir,
            Vec::new(),
        )
        .is_ok_and(|targets| !targets.is_empty());
        let ran_partial = !original_targets.is_empty()
            || invocation_dir.is_some()
            || has_configured_targets
            || cfg.markers.is_some()
            || cfg.keyword.is_some()
            || cfg.last_failed
            || cfg.maxfail.is_some_and(|n| n > 0)
            || !cfg.ignore.is_empty()
            || !cfg.ignore_globs.is_empty()
            || cfg.explicit_nodeids_by_file.is_some()
            || report.deselected > 0
            || tokens_have_partial_selection_flag(&addopts.config_tokens)
            || tokens_have_partial_selection_flag(&addopts.env_tokens)
            || tokens_have_partial_selection_flag(&cfg.extra_pytest_args);
        lf_store.update_from_results_and_collection_errors(
            &report.results,
            &report.collection_errors,
            ran_partial,
        );
        lf_store.save(&layout.last_failed_path);
    }

    report.wall_ms = t_start.elapsed().as_millis() as u64;
    Ok((report, streamed_ndjson.load(Ordering::Acquire)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_inputs(requested: BackendMode) -> BackendSelectionInputs<'static> {
        BackendSelectionInputs {
            requested,
            daemon: false,
            cache: false,
            tia: false,
            trace: false,
            reruns: 0,
            last_failed: false,
            failed_first: false,
            workers: None,
            interactive_or_inspection: false,
            requires_pyrn_runtime: false,
            extra_pytest_args: &[],
        }
    }

    #[test]
    fn auto_routes_tiny_cold_and_interactive_runs_to_native_pytest() {
        let mut inputs = default_inputs(BackendMode::Auto);
        assert_eq!(
            select_execution_backend(&inputs, |_| 1).unwrap(),
            SelectedBackend::Pytest(NativePytestReason::AutoTinyCold {
                discovered_files: 1
            })
        );
        assert_eq!(
            select_execution_backend(&inputs, |_| 2).unwrap(),
            SelectedBackend::Pytest(NativePytestReason::AutoTinyCold {
                discovered_files: 2
            })
        );
        assert_eq!(
            select_execution_backend(&inputs, |_| 3).unwrap(),
            SelectedBackend::Pyrn
        );

        // Explicit `-w 1` still qualifies for tiny cold native pytest; `-w > 1` stays on PyRN.
        inputs.workers = Some(1);
        assert_eq!(
            select_execution_backend(&inputs, |_| 1).unwrap(),
            SelectedBackend::Pytest(NativePytestReason::AutoTinyCold {
                discovered_files: 1
            })
        );
        inputs.workers = Some(2);
        assert_eq!(
            select_execution_backend(&inputs, |_| 1).unwrap(),
            SelectedBackend::Pyrn
        );

        // Daemon, cache, TIA, trace, reruns, and last-failed stay on PyRN in Auto mode.
        for mutate in [
            |i: &mut BackendSelectionInputs<'_>| i.daemon = true,
            |i: &mut BackendSelectionInputs<'_>| i.cache = true,
            |i: &mut BackendSelectionInputs<'_>| i.tia = true,
            |i: &mut BackendSelectionInputs<'_>| i.trace = true,
            |i: &mut BackendSelectionInputs<'_>| i.reruns = 1,
            |i: &mut BackendSelectionInputs<'_>| i.last_failed = true,
            |i: &mut BackendSelectionInputs<'_>| i.failed_first = true,
        ] {
            let mut cur = default_inputs(BackendMode::Auto);
            mutate(&mut cur);
            assert_eq!(
                select_execution_backend(&cur, |_| 1).unwrap(),
                SelectedBackend::Pyrn
            );
        }

        // Interactive / inspection flags route to native pytest in Auto mode.
        let pdb_args = vec!["--pdb".to_owned()];
        let mut interactive = default_inputs(BackendMode::Auto);
        interactive.extra_pytest_args = &pdb_args;
        assert_eq!(
            select_execution_backend(&interactive, |_| 99).unwrap(),
            SelectedBackend::Pytest(NativePytestReason::AutoInteractive)
        );

        // Explicit `--backend=pyrn` refuses interactive flags and forces PyRN even on 1 file.
        let mut forced_pyrn = default_inputs(BackendMode::Pyrn);
        assert_eq!(
            select_execution_backend(&forced_pyrn, |_| 1).unwrap(),
            SelectedBackend::Pyrn
        );
        forced_pyrn.interactive_or_inspection = true;
        assert!(select_execution_backend(&forced_pyrn, |_| 1).is_err());

        // Explicit `--backend=pytest` selects native pytest even for large suites, rejects incompatible flags.
        let forced_pytest = default_inputs(BackendMode::Pytest);
        assert_eq!(
            select_execution_backend(&forced_pytest, |_| 50).unwrap(),
            SelectedBackend::Pytest(NativePytestReason::Explicit)
        );
        let mut bad_pytest = default_inputs(BackendMode::Pytest);
        bad_pytest.daemon = true;
        assert!(select_execution_backend(&bad_pytest, |_| 1).is_err());
    }

    #[test]
    fn detects_interactive_and_inspection_flags_before_double_dash_only() {
        assert!(has_interactive_or_inspection_flag(&["--pdb".into()]));
        assert!(has_interactive_or_inspection_flag(&["--trace".into()]));
        assert!(has_interactive_or_inspection_flag(&["--markers".into()]));
        assert!(has_interactive_or_inspection_flag(&["--fixtures".into()]));
        assert!(has_interactive_or_inspection_flag(&[
            "--fixtures-per-test".into()
        ]));
        assert!(!has_interactive_or_inspection_flag(&[
            "--".into(),
            "--pdb".into()
        ]));
        assert!(!has_interactive_or_inspection_flag(&[
            "-q".into(),
            "-k".into(),
            "pdb".into()
        ]));
    }

    #[test]
    fn adjusts_nested_invocation_paths_and_sanitizes_addopts() {
        let root = Path::new("/repo");
        assert_eq!(
            adjust_path_for_exec_cwd("tests/test_a.py::test_x", root, Some("tests")),
            "test_a.py::test_x"
        );
        assert_eq!(adjust_path_for_exec_cwd("tests", root, Some("tests")), ".");
        assert_eq!(
            adjust_glob_for_exec_cwd("tests/*_slow.py", root, Some("tests")),
            "*_slow.py"
        );
        assert_eq!(
            adjust_glob_for_exec_cwd("*_slow.py", root, Some("tests/unit")),
            "*_slow.py"
        );
        assert_eq!(
            adjust_glob_for_exec_cwd("tests/*/test_bad.py", root, Some("tests/unit")),
            root.join("tests/*/test_bad.py").to_string_lossy()
        );

        let tokens: Vec<String> = [
            "-q",
            "--cov=pkg",
            "--cov-report",
            "term-missing",
            "--junitxml=out.xml",
            "-n",
            "4",
            "-k",
            "smoke",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let (kept, modified) = strip_managed_pytest_addopts(&tokens, false);
        assert!(modified);
        assert_eq!(kept, vec!["-q", "-k", "smoke"]);

        let (kept_xdist, modified_xdist) = strip_managed_pytest_addopts(&tokens, true);
        assert!(modified_xdist);
        assert_eq!(kept_xdist, vec!["-q", "-n", "4", "-k", "smoke"]);

        let override_args: Vec<String> = [
            "-o",
            "addopts=--cov=app -q",
            "--override-ini",
            "addopts = --cov=app --cov-report=term",
            "--override-ini=addopts=-n 4 -k 'foo bar'",
            "-oaddopts=--cov app -v",
            "-o",
            "log_cli=true",
            "-k",
            "-oaddopts=--cov=untouched",
            "--",
            "-oaddopts=--cov=post_dash",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert!(extra_args_override_addopts(&override_args));
        assert_eq!(
            sanitize_extra_addopts_overrides(&override_args, false),
            vec![
                "-o",
                "addopts=-q",
                "--override-ini",
                "addopts=",
                "--override-ini=addopts=-k 'foo bar'",
                "-oaddopts=-v",
                "-o",
                "log_cli=true",
                "-k",
                "-oaddopts=--cov=untouched",
                "--",
                "-oaddopts=--cov=post_dash",
            ]
        );
        assert_eq!(
            sanitize_extra_addopts_overrides(&override_args, true),
            vec![
                "-o",
                "addopts=-q",
                "--override-ini",
                "addopts=",
                "--override-ini=addopts=-n 4 -k 'foo bar'",
                "-oaddopts=-v",
                "-o",
                "log_cli=true",
                "-k",
                "-oaddopts=--cov=untouched",
                "--",
                "-oaddopts=--cov=post_dash",
            ]
        );
    }

    #[test]
    fn strip_managed_pytest_addopts_preserves_all_xdist_flags_only_when_requested() {
        let xdist_tokens = split_shell_tokens(
            "-n auto -n4 -vn2 --numprocesses=4 --numprocesses 2 --dist=loadscope --dist loadfile \
             --tx popen --px id=p1 --maxprocesses=8 --max-worker-restart=2 --maxschedchunk=4 \
             --testrunuid=run123 --rsyncdir src --rsyncignore *.pyc --loadscope-reorder \
             --no-loadscope-reorder --worksteal --looponfail -f -d -vd --boxed --forked",
        );
        let mut combined = xdist_tokens.clone();
        combined.extend(split_shell_tokens(
            "--cov=pkg --cov other --cov-report=term-missing --cov-branch \
             --junitxml=out.xml --junit-xml alt.xml -q",
        ));

        let (stripped_auto, mod_auto) = strip_managed_pytest_addopts(&combined, false);
        assert!(mod_auto);
        assert_eq!(stripped_auto, vec!["-v", "-v", "-q"]);

        let (kept_explicit, mod_explicit) = strip_managed_pytest_addopts(&combined, true);
        assert!(mod_explicit);
        let mut expected_explicit = xdist_tokens.clone();
        expected_explicit.push("-q".to_owned());
        assert_eq!(kept_explicit, expected_explicit);

        let (kept_pure, mod_pure) = strip_managed_pytest_addopts(&xdist_tokens, true);
        assert!(!mod_pure);
        assert_eq!(kept_pure, xdist_tokens);

        assert!(NativePytestReason::Explicit.preserves_xdist());
        for reason in [
            NativePytestReason::AutoTinyCold {
                discovered_files: 1,
            },
            NativePytestReason::AutoSingleUnit {
                discovered_files: 4,
            },
            NativePytestReason::AutoInteractive,
            NativePytestReason::HybridAllQuarantined {
                quarantined_files: 1,
            },
            NativePytestReason::HybridLane {
                quarantined_files: 1,
            },
        ] {
            assert!(!reason.preserves_xdist());
        }
    }

    #[tokio::test]
    async fn bounded_pipe_retains_tail_and_constant_time_eq_compares_strictly() {
        assert!(constant_time_eq(b"secret-token", b"secret-token"));
        assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
        assert!(!constant_time_eq(b"short", b"longer"));

        let data = b"prefix-dropped-ERROR: tail kept";
        let retained = read_bounded_pipe(&data[..], 16).await;
        assert_eq!(retained, "ERROR: tail kept");
    }

    #[test]
    fn partial_selection_flag_detection_and_requires_pyrn_runtime_guard() {
        assert!(!tokens_have_partial_selection_flag(&[
            "-rx".into(),
            "-o".into(),
            "foo=-x".into(),
            "-q".into(),
        ]));
        assert!(tokens_have_partial_selection_flag(&["-vx".into()]));
        assert!(tokens_have_partial_selection_flag(&[
            "-k".into(),
            "unit".into()
        ]));
        assert!(tokens_have_partial_selection_flag(&[
            "--deselect=tests/test_a.py::test_x".into()
        ]));
        assert!(!tokens_have_partial_selection_flag(&[
            "--".into(),
            "-x".into()
        ]));

        let mut rt = default_inputs(BackendMode::Auto);
        rt.requires_pyrn_runtime = true;
        assert_eq!(
            select_execution_backend(&rt, |_| 1).unwrap(),
            SelectedBackend::Pyrn
        );

        let missing = Path::new("does_not_exist_pytest.ini");
        assert_eq!(
            canonicalize_config_file_for_cwd(missing, Path::new("."), Path::new(".")),
            missing
        );
    }

    #[test]
    fn runtime_floor_deferral_and_enforcement_cover_auto_native_only() {
        assert!(
            NativePytestReason::AutoTinyCold {
                discovered_files: 1
            }
            .enforces_runtime_floor()
        );
        assert!(
            NativePytestReason::AutoSingleUnit {
                discovered_files: 4
            }
            .enforces_runtime_floor()
        );
        assert_eq!(
            NativePytestReason::AutoSingleUnit {
                discovered_files: 4
            }
            .limit_reason(),
            "auto_single_unit_pytest"
        );
        assert!(NativePytestReason::AutoInteractive.enforces_runtime_floor());
        assert!(!NativePytestReason::Explicit.enforces_runtime_floor());
        assert!(
            !NativePytestReason::HybridAllQuarantined {
                quarantined_files: 1
            }
            .enforces_runtime_floor()
        );
        assert!(
            !NativePytestReason::HybridLane {
                quarantined_files: 1
            }
            .enforces_runtime_floor()
        );

        let mut auto = default_inputs(BackendMode::Auto);
        assert!(auto.can_defer_auto_runtime_check(false));
        assert!(!auto.can_defer_auto_runtime_check(true));

        auto.workers = Some(1);
        assert!(auto.can_defer_auto_runtime_check(false));
        auto.workers = Some(2);
        assert!(!auto.can_defer_auto_runtime_check(false));

        assert!(!default_inputs(BackendMode::Pyrn).can_defer_auto_runtime_check(false));
        assert!(!default_inputs(BackendMode::Pytest).can_defer_auto_runtime_check(false));

        let pdb = vec!["--pdb".to_owned()];
        for mutate in [
            |i: &mut BackendSelectionInputs<'_>| i.daemon = true,
            |i: &mut BackendSelectionInputs<'_>| i.cache = true,
            |i: &mut BackendSelectionInputs<'_>| i.tia = true,
            |i: &mut BackendSelectionInputs<'_>| i.trace = true,
            |i: &mut BackendSelectionInputs<'_>| i.reruns = 1,
            |i: &mut BackendSelectionInputs<'_>| i.last_failed = true,
            |i: &mut BackendSelectionInputs<'_>| i.failed_first = true,
            |i: &mut BackendSelectionInputs<'_>| i.requires_pyrn_runtime = true,
            |i: &mut BackendSelectionInputs<'_>| i.interactive_or_inspection = true,
        ] {
            let mut cur = default_inputs(BackendMode::Auto);
            mutate(&mut cur);
            assert!(!cur.can_defer_auto_runtime_check(false));
        }
        let mut with_pdb = default_inputs(BackendMode::Auto);
        with_pdb.extra_pytest_args = &pdb;
        assert!(!with_pdb.can_defer_auto_runtime_check(false));
    }

    #[test]
    fn native_watchdog_tracks_concurrent_active_tests_independently() {
        let t0 = Instant::now();
        let mut wd = NativeWatchdogState {
            in_collection: true,
            active_tests: Vec::new(),
            last_activity: t0,
            collected_count: 0,
            collected_files: 0,
            finished_results: Vec::new(),
        };

        // Collection uses 2x timeout budget from last_activity.
        assert_eq!(
            wd.next_deadline(5),
            (t0 + std::time::Duration::from_secs(10), None, true)
        );

        // Post-collection idle falls back to 1x timeout from last_activity.
        wd.in_collection = false;
        wd.last_activity = t0 + std::time::Duration::from_secs(1);
        assert_eq!(
            wd.next_deadline(5),
            (t0 + std::time::Duration::from_secs(6), None, false)
        );

        // Worker 0 starts a hanging test at t0 + 2s.
        let hang = "tests/test_hang.py::test_hang".to_owned();
        wd.on_test_started(hang.clone(), t0 + std::time::Duration::from_secs(2));
        assert_eq!(
            wd.next_deadline(5),
            (
                t0 + std::time::Duration::from_secs(7),
                Some(hang.clone()),
                false
            )
        );

        // Worker 1 starts and finishes multiple fast tests; neither event may reset or clear
        // the deadline or nodeid of Worker 0's hung test.
        wd.on_test_started(
            "tests/test_fast.py::test_1".to_owned(),
            t0 + std::time::Duration::from_secs(3),
        );
        wd.on_test_finished(
            "tests/test_fast.py::test_1",
            t0 + std::time::Duration::from_secs(4),
        );
        assert_eq!(
            wd.next_deadline(5),
            (
                t0 + std::time::Duration::from_secs(7),
                Some(hang.clone()),
                false
            )
        );

        wd.on_test_started(
            "tests/test_fast.py::test_2".to_owned(),
            t0 + std::time::Duration::from_secs(5),
        );
        wd.on_test_finished(
            "tests/test_fast.py::test_2",
            t0 + std::time::Duration::from_secs(6),
        );
        assert_eq!(
            wd.next_deadline(5),
            (
                t0 + std::time::Duration::from_secs(7),
                Some(hang.clone()),
                false
            )
        );

        // Once the earliest test finishes, deadline advances to the next oldest active test.
        let slow = "tests/test_slow.py::test_slow".to_owned();
        wd.on_test_started(slow.clone(), t0 + std::time::Duration::from_secs(4));
        wd.on_test_finished(&hang, t0 + std::time::Duration::from_secs(6));
        assert_eq!(
            wd.next_deadline(5),
            (
                t0 + std::time::Duration::from_secs(9),
                Some(slow.clone()),
                false
            )
        );
        wd.on_test_finished(&slow, t0 + std::time::Duration::from_secs(7));
        assert_eq!(
            wd.next_deadline(5),
            (t0 + std::time::Duration::from_secs(12), None, false)
        );

        // Duplicate concurrent nodeids (`--dist=each`) remove only one entry on completion.
        let each = "tests/test_each.py::test_each".to_owned();
        wd.on_test_started(each.clone(), t0 + std::time::Duration::from_secs(8));
        wd.on_test_started(each.clone(), t0 + std::time::Duration::from_secs(9));
        wd.on_test_finished(&each, t0 + std::time::Duration::from_secs(10));
        assert_eq!(
            wd.next_deadline(5),
            (
                t0 + std::time::Duration::from_secs(14),
                Some(each.clone()),
                false
            )
        );
        wd.on_test_finished(&each, t0 + std::time::Duration::from_secs(11));
        assert_eq!(
            wd.next_deadline(5),
            (t0 + std::time::Duration::from_secs(16), None, false)
        );
    }
}
