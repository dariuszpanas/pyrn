"""Measure one pinned public workload on a fresh hosted runner."""

import json
import os
import signal
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path


SQLITE_LANE = "not live_cluster and not real_ray and not tooling and (not postgresql or sqlite_compatible)"
TARGETS = {
    "django-ray": ["tests", "-m", SQLITE_LANE],
    "fastapi": ["tests", "scripts/tests"],
    "flask": ["tests"],
    "pydantic": ["tests"],
    "rich": ["tests"],
}


def pytest_receipt(path, args):
    import pytest

    class Receipts:
        def __init__(self):
            self.pending = {}
            self.results = []

        def pytest_runtest_logreport(self, report):
            if report.failed:
                self.pending[report.nodeid] = (
                    "failed" if report.when == "call" else "error"
                )
            elif report.skipped:
                self.pending[report.nodeid] = (
                    "xfailed" if hasattr(report, "wasxfail") else "skipped"
                )
            elif report.when == "call":
                self.pending[report.nodeid] = (
                    "xpassed" if hasattr(report, "wasxfail") else "passed"
                )
            if report.when == "teardown":
                self.results.append({
                    "nodeid": report.nodeid,
                    "outcome": self.pending.pop(report.nodeid, "error"),
                })

    recorder = Receipts()
    code = pytest.main(
        ["-q", "-p", "no:cacheprovider", "-p", "no:cov", *args],
        plugins=[recorder],
    )
    path.write_text(json.dumps({"results": recorder.results}), encoding="utf-8")
    return code


class Benchmark:
    def __init__(self, suite, repo, binaries, output):
        self.suite = suite
        self.repo = repo
        self.output = output
        self.work = output.parent / "benchmark-state"
        self.work.mkdir()
        home = self.work / "home"
        home.mkdir()
        self.workers = min(4, len(os.sched_getaffinity(0)))
        self.env = {
            "HOME": str(home),
            "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "PYTHONHASHSEED": "0",
            "PYTHONNOUSERSITE": "1",
            "PYTEST_ADDOPTS": "",
            "RAY_USAGE_STATS_ENABLED": "0",
        }
        self.binaries = binaries
        self.profiles = []
        self.cases = {}
        self.daemon_start_seconds = None
        self.daemon_error = None
        if suite == "fastapi":
            tracked = subprocess.check_output(
                ["git", "ls-files", "--", "log.txt", "coverage"], cwd=repo, text=True
            )
            if tracked.strip():
                raise RuntimeError("A FastAPI benchmark output path is tracked")

    def cache(self, label):
        return self.work / f"cache-{label}"

    def daemon_args(self, cache):
        return [
            "--repo", str(self.repo),
            "--python", sys.executable,
            "--role", "verify",
            "--cache-dir", str(cache),
        ]

    def pyrn(self, label, version, cache, *options):
        path = self.work / f"{label}.json"
        command = [
            str(self.binaries / f"pyrn-{version}"), "run",
            *self.daemon_args(cache),
            "--tier", "strict",
            "--workers", str(self.workers),
            "--quiet", "--json-out", str(path),
            *options, *TARGETS[self.suite],
        ]
        return self.measure(label, command, path)

    def pytest(self, label, *options):
        path = self.work / f"{label}.json"
        command = [
            sys.executable, str(Path(__file__).resolve()), "pytest-receipt", str(path),
            *options, *TARGETS[self.suite],
        ]
        return self.measure(label, command, path)

    def measure(self, label, command, path):
        print(f"Running {self.suite} {label}", flush=True)
        with (self.output / f"{label}.stdout").open("w") as stdout, (
            self.output / f"{label}.stderr"
        ).open("w") as stderr:
            start = time.monotonic()
            child = subprocess.Popen(
                command, cwd=self.repo, env=self.env, stdout=stdout, stderr=stderr,
                start_new_session=True,
            )
            try:
                code = child.wait(timeout=1_200)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                stop_process(child)
                raise
            elapsed = time.monotonic() - start

        report = json.loads(path.read_text()) if path.is_file() else {}
        cases = [(r["nodeid"], r["outcome"]) for r in report.get("results", [])]
        self.cases[label] = Counter(cases)
        row = {
            "profile": label,
            "argv": command,
            "exit_code": code,
            "elapsed_seconds": round(elapsed, 3),
            "runner_wall_ms": report.get("wall_ms"),
            "collected": report.get("total_collected", len(cases)),
            "outcomes": dict(Counter(outcome for _, outcome in cases)),
            "cache_hits": report.get("tests_cached", 0),
            "session_finalization_required": report.get("session_finalization_required"),
            "dynamic_plugin_registered": report.get("dynamic_plugin_registered"),
        }
        self.profiles.append(row)
        (self.output / f"{label}.outcomes.json").write_text(json.dumps(cases))
        if self.suite == "fastapi":
            outputs = [self.repo / "log.txt", *(self.repo / "coverage").glob(".coverage.*")]
            for item in outputs:
                if item.is_file() and not item.is_symlink():
                    item.rename(self.work / f"{label}-{item.name}")
        print(json.dumps(row), flush=True)
        return code == 0 and bool(cases)

    def daemon_pair(self):
        cache = self.cache("daemon")
        binary = str(self.binaries / "pyrn-0.5.0")
        common = self.daemon_args(cache)
        with (self.output / "daemon.log").open("w") as log:
            start = time.monotonic()
            daemon = subprocess.Popen(
                [binary, "daemon", "start", *common, "--workers", str(self.workers)],
                cwd=self.repo, env=self.env, stdout=log, stderr=log, start_new_session=True,
            )
            try:
                deadline = start + 45
                while time.monotonic() < deadline and daemon.poll() is None:
                    status = subprocess.run(
                        [binary, "daemon", "status", *common],
                        cwd=self.repo, env=self.env, capture_output=True, timeout=10,
                    )
                    if status.returncode == 0:
                        self.daemon_start_seconds = round(time.monotonic() - start, 3)
                        break
                    time.sleep(0.25)
                if self.daemon_start_seconds is None:
                    raise RuntimeError("Benchmark daemon did not report ready")
                self.pyrn("rc-daemon-first", "0.5.0", cache, "--daemon")
                self.pyrn("rc-daemon-repeat", "0.5.0", cache, "--daemon")
            finally:
                if daemon.poll() is None:
                    try:
                        subprocess.run(
                            [binary, "daemon", "stop", *common],
                            cwd=self.repo, env=self.env, stdout=log, stderr=log, timeout=15,
                        )
                    finally:
                        stop_process(daemon)

    def run(self):
        if self.suite == "rich" and os.environ.get("PYRN_BENCH_CHECKOUT_CACHE") == "1":
            for version, label in (
                ("baseline", "before-1"),
                ("candidate", "after-1"),
                ("candidate", "after-2"),
                ("baseline", "before-2"),
            ):
                cache = Path(".pyrn-cache") / label
                for phase in ("cold", "warm"):
                    if not self.pyrn(
                        f"{label}-{phase}", version, cache, "--cache",
                        "--trace-granularity", "symbol",
                    ):
                        raise RuntimeError(f"Rich checkout-local cache {label} {phase} failed")
            cache = Path(".pyrn-cache") / "existing"
            for version, label in (
                ("baseline", "existing-baseline-cold"),
                ("baseline", "existing-baseline-warm"),
                ("candidate", "existing-candidate-first"),
                ("candidate", "existing-candidate-warm"),
            ):
                if not self.pyrn(
                    label, version, cache, "--cache", "--trace-granularity", "symbol",
                ):
                    raise RuntimeError(f"Rich existing cache {label} failed")
            return
        if self.suite == "django-ray":
            self.pytest("pytest-serial")
            self.pytest("pytest-xdist", "-n", str(self.workers))
            for version, label in (
                ("0.4.0", "stable-cold-1"),
                ("0.5.0", "rc-cold-1"),
                ("0.5.0", "rc-cold-2"),
                ("0.4.0", "stable-cold-2"),
            ):
                self.pyrn(label, version, self.cache(label))
            try:
                self.daemon_pair()
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                self.daemon_error = str(error)
                print(f"Daemon comparison unavailable: {error}", flush=True)
        if self.suite in ("fastapi", "pydantic"):
            cache = self.cache("plain")
            self.pyrn("rc-plain-first", "0.5.0", cache)
            self.pyrn("rc-plain-repeat", "0.5.0", cache)
        cache = self.cache("verify-cas")
        cold = self.pyrn("rc-cas-cold", "0.5.0", cache, "--cache", "--trace-granularity", "symbol")
        warm = self.pyrn("rc-cas-warm", "0.5.0", cache, "--cache", "--trace-granularity", "symbol")
        if not (cold and warm):
            raise RuntimeError(f"{self.suite} failed the Verify CAS pair")

    def write_summary(self):
        import pytest

        reference = (
            self.cases.get("before-1-cold")
            or self.cases.get("pytest-serial")
            or self.cases.get("rc-cas-cold", Counter())
        )
        comparisons = {}
        for profile, cases in self.cases.items():
            if next(r for r in self.profiles if r["profile"] == profile)["cache_hits"]:
                continue
            comparisons[profile] = {
                "exact_nodeids_and_outcomes": bool(reference) and cases == reference,
                "outcomes_by_base_nodeid": bool(reference)
                and base_outcomes(cases) == base_outcomes(reference),
            }
        summary = {
            "suite": self.suite,
            "workload_revision": subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=self.repo, text=True
            ).strip(),
            "runner_commit": os.environ.get("GITHUB_SHA"),
            "run_id": os.environ.get("GITHUB_RUN_ID"),
            "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT"),
            "runner_image": os.environ.get("ImageOS"),
            "python": sys.version.split()[0],
            "pytest": pytest.__version__,
            "workers": self.workers,
            "daemon_start_seconds": self.daemon_start_seconds,
            "daemon_error": self.daemon_error,
            "profiles": self.profiles,
            "parity": comparisons,
        }
        (self.output / "timings.json").write_text(json.dumps(summary, indent=2) + "\n")
        print(json.dumps(summary), flush=True)


def base_outcomes(cases):
    return Counter((nodeid.split("[", 1)[0], outcome) for nodeid, outcome in cases.elements())


def stop_process(process):
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait()
        return
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait()


if __name__ == "__main__":
    if sys.argv[1] == "pytest-receipt":
        sys.exit(pytest_receipt(Path(sys.argv[2]), sys.argv[3:]))
    suite, repo, binaries, output = sys.argv[1:]
    benchmark = Benchmark(suite, Path(repo), Path(binaries), Path(output))
    try:
        benchmark.run()
    finally:
        benchmark.write_summary()
