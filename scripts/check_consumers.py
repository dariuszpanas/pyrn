"""Run a focused compatibility check on an installed downstream checkout.

Use the project's own virtual environment. See docs/contributing.md for the
tested revisions and setup. This script does not download or patch projects.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

SAMPLES = {
    "oscar": [
        "tests/unit/basket",
        "tests/unit/catalogue",
        "tests/unit/checkout",
        "tests/unit/dashboard",
    ],
    "fastapi-users": [
        "tests/test_router_users.py",
        "tests/test_router_auth.py",
        "tests/test_authentication_transport_bearer.py",
        "tests/test_authentication_transport_cookie.py",
    ],
    "cookiecutter": [
        "tests/test_cli.py::test_cli_version",
        "tests/test_cli.py::test_cli_help",
        "tests/test_generate_context.py::test_apply_overwrites_does_not_modify_choices_for_invalid_overwrite",
    ],
}


def reference(output, args):
    import pytest

    cases, warnings = [], []

    class Recorder:
        def pytest_runtest_logreport(self, report):
            if report.when == "call" or not report.passed:
                cases.append(
                    {
                        "nodeid": report.nodeid,
                        "outcome": report.outcome,
                        "worker_id": getattr(report, "worker_id", "main"),
                    }
                )

        def pytest_warning_recorded(self, warning_message, when, nodeid):
            warnings.append(
                {
                    "category": warning_message.category.__name__,
                    "message": str(warning_message.message),
                    "when": when,
                }
            )

    code = pytest.main(args, plugins=[Recorder()])
    output.write_text(
        json.dumps({"results": cases, "warnings": warnings}), encoding="utf-8"
    )
    return code


def check_report(report, workers, label):
    rows = report["results"]
    cases = Counter((r["nodeid"].replace("\\", "/"), r["outcome"]) for r in rows)
    active = len({r["worker_id"] for r in rows if r["outcome"] == "passed"})
    if active != workers or report.get("worker_restarts", 0):
        raise SystemExit(
            f"{label} used {active}/{workers} workers or restarted a worker"
        )
    if report.get("warnings_dropped", 0):
        raise SystemExit(f"{label} exceeded the retained warning limit")
    # xdist repeats config warnings in the controller and each worker. Python
    # compiler warnings also depend on which files already have bytecode.
    messages = set()
    runtime = Counter()
    for warning in report.get("warnings", []):
        if warning["category"] == "SyntaxWarning":
            continue
        key = (warning["category"], warning["message"])
        messages.add(key)
        if warning["when"] == "runtest":
            runtime[key] += warning.get("count", 1)
    print(
        f"{label}: {len(rows)} cases, workers active {active}/{workers}, "
        f"{len(messages)} warning groups, {runtime.total()} runtime warnings"
    )
    return cases, messages, runtime


def covered_lines(path):
    files = json.loads(path.read_text(encoding="utf-8"))["files"]
    if not files or not any(f["executed_lines"] for f in files.values()):
        raise SystemExit("Empty coverage result")
    return {
        name.replace("\\", "/"): sorted(f["executed_lines"])
        for name, f in files.items()
    }


def compare_whole_project(repo, binary):
    """Keep normal project defaults. Do not inject the sampled lane's flags."""
    scripts = Path(sys.executable).parent
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PYRN_", "PYTEST_", "PYTHON", "COVERAGE_", "COV_CORE_"))
    }
    env.update(
        VIRTUAL_ENV=sys.prefix, PATH=os.pathsep.join((str(scripts), env["PATH"]))
    )
    pytest = scripts / ("pytest.exe" if os.name == "nt" else "pytest")
    counts = {}
    for label, command in (("pytest", [pytest]), ("pyrn", [binary, "run"])):
        start = time.monotonic()
        result = subprocess.run(
            command,
            cwd=repo,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=600,
            check=False,
        )
        elapsed = time.monotonic() - start
        output = re.sub(rb"\x1b\[[0-9;]*m", b"", result.stdout)
        outcomes = {}
        for number, kind in re.findall(
            rb"(\d+) (passed|failed|skipped|xfailed|xpassed|errors?)\b", output
        ):
            outcomes[
                kind.decode().rstrip("s")
                if kind.startswith(b"error")
                else kind.decode()
            ] = int(number)
        print(
            f"{label} exit={result.returncode} seconds={elapsed:.2f} outcomes={outcomes}",
            flush=True,
        )
        if result.returncode != 0 or not outcomes.get("passed"):
            sys.stderr.buffer.write(result.stdout[-8000:])
            raise SystemExit(f"{label} did not complete a passing baseline")
        counts[label] = {k: v for k, v in outcomes.items() if v}
    if counts["pytest"] != counts["pyrn"]:
        raise SystemExit("Whole-project outcome counts differ")


def compare(project, repo, binary, tmp):
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(
            (
                "PYRN_",
                "PYTEST_",
                "PYTHON",
                "COVERAGE_",
                "DJANGO_",
                "DATABASE_",
                "COOKIECUTTER_",
            )
        )
    }
    env.update(
        VIRTUAL_ENV=sys.prefix,
        PATH=os.pathsep.join((str(Path(sys.executable).parent), env["PATH"])),
        HOME=str(tmp),
        USERPROFILE=str(tmp),
        PIP_NO_INDEX="1",
        UV_OFFLINE="1",
    )
    options = []
    if project == "oscar":
        env.update(
            DATABASE_ENGINE="django.db.backends.sqlite3", DATABASE_NAME=":memory:"
        )
        options = ["--sqlite"]
    cli = project == "cookiecutter"
    workers = 1 if cli else 2
    control = tmp / "control.json"
    actual = tmp / "actual.json"
    py = [
        sys.executable,
        # Keep the checkout as the import root, as in python -m pytest.
        # Executing the recorder by filename would put scripts/ there.
        "-c",
        "import runpy,sys;sys.argv.pop(0);runpy.run_path(sys.argv[0], run_name='__main__')",
        str(Path(__file__).resolve()),
        "--reference",
        str(control),
        "-q",
    ]
    run = [
        str(binary),
        "--plain",
        "run",
        "-w",
        str(workers),
        "--json-out",
        str(actual),
        "--cache-dir",
        str(tmp / "cache"),
    ]
    if cli:
        py += [f"--cov-report=json:{tmp / 'expected-cov.json'}"]
        run += [
            "--cov-out",
            str(tmp / "actual.coverage"),
            f"--cov-report=json:{tmp / 'actual-cov.json'}",
        ]
    else:
        py += ["-n", str(workers)]
    for label, cmd in [
        ("pytest", py + SAMPLES[project] + options),
        ("pyrn", run + SAMPLES[project] + (["--"] + options if options else [])),
    ]:
        started = time.perf_counter()
        subprocess.run(
            cmd,
            check=True,
            cwd=repo,
            timeout=360,
            env={**env, "COVERAGE_FILE": str(tmp / f"{label}.coverage")},
        )
        print(f"{label} sampled elapsed={time.perf_counter() - started:.3f}s")
    expected = check_report(
        json.loads(control.read_text(encoding="utf-8")), workers, "pytest"
    )
    observed = check_report(
        json.loads(actual.read_text(encoding="utf-8")), workers, "pyrn"
    )
    for field, before, after in zip(
        ("test outcomes", "warning messages", "runtime warnings"),
        expected,
        observed,
        strict=True,
    ):
        if before != after:
            raise SystemExit(
                f"Different {field}: {len(before - after)} missing, {len(after - before)} extra"
            )
    if cli and covered_lines(tmp / "expected-cov.json") != covered_lines(
        tmp / "actual-cov.json"
    ):
        raise SystemExit("Different executed lines")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--reference"]:
        sys.exit(reference(Path(sys.argv[2]), sys.argv[3:]))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", choices=SAMPLES)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--pyrn", type=Path, required=True)
    parser.add_argument(
        "--whole-project",
        action="store_true",
        help="Compare plain pytest and pyrn run in a configured disposable checkout",
    )
    args = parser.parse_args()
    if args.whole_project:
        compare_whole_project(
            args.repo.resolve(strict=True), args.pyrn.resolve(strict=True)
        )
        sys.exit(0)
    scratch = TemporaryDirectory(prefix="pyrn-consumer-")
    try:
        compare(
            args.project,
            args.repo.resolve(strict=True),
            args.pyrn.resolve(strict=True),
            Path(scratch.name),
        )
    finally:
        # Windows can retain a file handle briefly after the workers exit.
        for attempt in range(6):
            try:
                scratch.cleanup()
                break
            except PermissionError:
                if os.name != "nt" or attempt == 5:
                    raise
                time.sleep(0.1 * 2**attempt)
