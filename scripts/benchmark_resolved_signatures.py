"""Measure paired Verify CAS runs with exact case coverage on pinned FastAPI."""

from collections import Counter
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from benchmark_release_hosted import Benchmark

CONTROL = ["--", "-p", "no:inline_snapshot", "--no-logfire"]


def run_profile(benchmark, profile, version, pytest_args):
    cache = benchmark.cache(profile)
    for phase in ("cold", "warm"):
        label = f"{profile}-{phase}"
        receipt = benchmark.work / f"{label}.json"
        command = [
            str(benchmark.binaries / f"pyrn-{version}"), "run",
            *benchmark.daemon_args(cache), "--tier", "strict",
            "--workers", str(benchmark.workers), "--test-timeout", "120",
            "--quiet", "--json-out", str(receipt), "--cache",
            "--trace-granularity", "symbol", "tests", "scripts/tests", *pytest_args,
        ]
        benchmark.measure(label, command, receipt)


def compare_cases(benchmark):
    reference = benchmark.cases["baseline-1-cold"]
    if len(reference) != 5281 or reference.total() != 5281:
        raise RuntimeError("Expected 5,281 independent FastAPI case IDs")
    families = {}
    for case, outcome in reference:
        families.setdefault(case.split("[", 1)[0], []).append((case, outcome))

    for row in benchmark.profiles:
        reconstructed = Counter()
        reused = 0
        safe_reuse = True
        for (case, outcome), count in benchmark.cases[row["profile"]].items():
            if outcome != "cached":
                reconstructed[(case, outcome)] += count
                continue
            family = families.get(case, ())
            if count != 1 or not family or any(value != "passed" for _, value in family):
                safe_reuse = False
            reused += len(family)
            reconstructed.update(family)
        row["passing_cases_reused"] = reused
        row["exact_case_parity"] = safe_reuse and reconstructed == reference
        row["outcome_differences"] = sum((reconstructed - reference).values()) + sum(
            (reference - reconstructed).values()
        )


def main():
    repo, binaries, output = map(Path, sys.argv[1:])
    benchmark = Benchmark("fastapi", repo, binaries, output)
    for repeat, versions in enumerate((("baseline", "candidate"), ("candidate", "baseline")), 1):
        for version in versions:
            run_profile(benchmark, f"{version}-{repeat}", version, CONTROL)
    run_profile(benchmark, "candidate-standard", "candidate", [])

    compare_cases(benchmark)
    summary = {
        "runner": os.environ["GITHUB_SHA"],
        "baseline": os.environ["BASELINE"],
        "candidate": os.environ["CANDIDATE"],
        "workload": os.environ["WORKLOAD"],
        "python": sys.version.split()[0],
        "pytest": pytest.__version__,
        "workers": benchmark.workers,
        "profiles": benchmark.profiles,
    }
    (output / "paired-summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    tracked = subprocess.check_output(["git", "status", "--porcelain", "--untracked-files=no"], cwd=repo)
    assert not tracked, tracked
    assert all(row["exit_code"] == 0 and row["exact_case_parity"] for row in benchmark.profiles), (
        "Every cold and warm run must account for the same case IDs and outcomes"
    )


if __name__ == "__main__":
    main()
