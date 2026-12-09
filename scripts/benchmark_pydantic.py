"""Compare repeated Pydantic Verify CAS runs against one outcome inventory."""

from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time

import pytest


CASE_COUNT = 13_573
ADDRESS = re.compile(r"0x[0-9a-fA-F]{8,}")
SERIALIZER_CASE = "tests/pydantic_core/serializers/test_any.py::test_any_python"
SERIALIZER_FIELDS = re.compile(
    r'("[ab]": SerField \{\\n.+?required: true,\\n.+?\},\\n)'
    r'(\s*)("[ab]": SerField \{\\n.+?required: true,\\n.+?\},\\n)'
)


def normalize(nodeid, state):
    base, bracket, params = nodeid.partition("[")
    if not bracket:
        return nodeid
    params = ADDRESS.sub("<address>", params.replace(str(state), "<cache-dir>"))
    if base == SERIALIZER_CASE and params.startswith("MyModel("):
        def order_fields(match):
            first, gap, second = match.groups()
            return min(first, second) + gap + max(first, second)

        params = SERIALIZER_FIELDS.sub(order_fields, params)
    return base + bracket + params


def tracked_changes(repo):
    return subprocess.check_output(["git", "status", "--porcelain"], cwd=repo, text=True)


def run_profile(repo, binary, output, state, profile):
    receipt = state.parent / f"{profile}.json"
    argv = [
        str(binary), "run", "--repo", str(repo), "--python", sys.executable,
        "--role", "verify", "--tier", "strict", "--workers", "4", "--cache",
        "--trace-granularity", "symbol", "--test-timeout", "120", "--quiet",
        "--cache-dir", str(state), "--json-out", str(receipt), "tests",
    ]
    env = dict(
        os.environ,
        PATH=f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
        LANG="C.UTF-8",
        LC_ALL="C.UTF-8",
        PYTHONHASHSEED="0",
        PYTHONNOUSERSITE="1",
        PYTHONDONTWRITEBYTECODE="1",
        PYTEST_ADDOPTS="",
    )
    print(f"Starting {profile}", flush=True)
    with (output / f"{profile}.log").open("wb") as log:
        started = time.monotonic()
        result = subprocess.run(
            argv, cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT,
            timeout=420, check=False,
        )
        elapsed = time.monotonic() - started
    report = json.loads(receipt.read_bytes()) if receipt.is_file() else {}
    outcomes = [(row["nodeid"], row["outcome"]) for row in report.get("results", [])]
    (output / f"{profile}.outcomes.json").write_text(
        json.dumps(outcomes, ensure_ascii=True), encoding="utf-8"
    )
    receipt.unlink(missing_ok=True)
    counts = Counter(outcome for _, outcome in outcomes)
    normalized = [(normalize(nodeid, state), status) for nodeid, status in outcomes]
    result = {
        "profile": profile,
        "argv": argv,
        "elapsed_seconds": round(elapsed, 3),
        "exit_code": result.returncode,
        "wall_ms": report.get("wall_ms"),
        "workers_reported": report.get("workers_requested"),
        "num_cases": len(outcomes),
        "outcomes": dict(counts),
        "normalizations": sum(a != b for a, b in zip(outcomes, normalized)),
        "cache_hits": report.get("tests_cached"),
        "session_finalization_required": report.get("session_finalization_required"),
        "checkout_changes": tracked_changes(repo),
    }
    return result, Counter(normalized)


def main(repo, binaries, output, state_root, rounds):
    out = {
        "python": platform.python_version(),
        "pytest": pytest.__version__,
        "revision": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip(),
        "profiles": [],
    }
    if dirty := tracked_changes(repo):
        raise RuntimeError(f"Workload checkout is dirty before timing: {dirty}")
    reference = None
    for ordinal, version in rounds:
        state = state_root / f"{version}-{ordinal}"
        if state.exists():
            raise RuntimeError(f"Cold state already exists: {state}")
        for phase in ("cold", "warm"):
            result, outcomes = run_profile(
                repo, binaries / f"pyrn-{version}", output, state, f"{version}-{ordinal}-{phase}"
            )
            if reference is None:
                reference = outcomes
            missing = reference - outcomes
            extra = outcomes - reference
            result["case_outcomes_match"] = not (missing or extra)
            out["profiles"].append(result)
            if missing or extra:
                (output / f"{result['profile']}.differences.json").write_text(
                    json.dumps({"missing": list(missing.items()), "extra": list(extra.items())}),
                    encoding="utf-8",
                )
            (output / "paired-summary.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
            print({k: v for k, v in result.items() if k != "argv"}, flush=True)
            if (
                result["num_cases"] != CASE_COUNT
                or result["exit_code"]
                or result["checkout_changes"]
                or not result["case_outcomes_match"]
            ):
                raise SystemExit(f"Unqualified profile: {result['profile']}")


if __name__ == "__main__":
    repo, binaries, output, state_root = map(Path, sys.argv[1:5])
    output.mkdir(parents=True, exist_ok=True)
    state_root.mkdir(parents=True, exist_ok=True)
    rounds = [(1, "baseline"), (1, "candidate")]
    if "--single-pair" not in sys.argv[5:]:
        rounds.extend([(2, "candidate"), (2, "baseline")])
    main(repo.resolve(), binaries.resolve(), output.resolve(), state_root.resolve(), rounds)
