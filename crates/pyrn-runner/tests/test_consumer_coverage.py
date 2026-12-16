"""Compare a downstream Click/Rich command with pytest-cov on the same interpreter."""

import json
import os
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path


def make_project(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir(parents=True)
    (repo / "pytest.ini").write_text(
        "[pytest]\naddopts = -p pytest_cov --strict-markers --cov=sample_cli\n"
    )
    (repo / "sample_cli.py").write_text("""import warnings
import click
from rich.console import Console

@click.command()
@click.argument("mode")
def main(mode):
    warnings.warn("legacy mode", UserWarning)
    console = Console(color_system=None)
    if mode == "preview":
        console.print("preview")
    elif mode == "draft":
        console.print("draft")
    else:
        console.print("published")
""")
    (repo / "test_cli.py").write_text("""import pytest
from click.testing import CliRunner
from sample_cli import main

def invoke(mode):
    result = CliRunner().invoke(main, [mode])
    assert result.exit_code == 0, result.output
    assert result.output.strip() == mode

@pytest.mark.no_cover
def test_preview():
    invoke("preview")

def test_draft(no_cover):
    invoke("draft")

def test_later():
    invoke("published")
""")
    return repo


def plain_run(repo, runner, expected, *args):
    """Compare the same commands a developer uses after activating a venv."""
    binary = Path(os.environ["PYRN_TEST_BINARY"])
    assert binary.is_absolute()
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PYRN_", "PYTEST_", "PYTHON", "COVERAGE_", "COV_CORE_"))
    }
    # Mirror normal venv activation. Let both commands discover the project,
    # its tests, plugins and report settings without CLI overrides.
    scripts = Path(sys.executable).parent
    env.update(
        VIRTUAL_ENV=sys.prefix, PATH=os.pathsep.join((str(scripts), env["PATH"]))
    )

    executable = scripts / ("pytest.exe" if os.name == "nt" else "pytest")
    command = [executable] if runner == "pytest" else [binary, "run"]
    started = time.perf_counter()
    result = subprocess.run(
        [*command, *args], cwd=repo, env=env, capture_output=True, timeout=60, text=True
    )
    elapsed = time.perf_counter() - started
    print(f"{repo.parent.name} {runner} exit={result.returncode} seconds={elapsed:.3f}")
    assert result.returncode == expected, result.stdout + result.stderr
    return result.stdout


def test_plain_run_honors_coverage_gate_and_reports(tmp_path):
    """A successful test suite can still fail its configured coverage gate."""

    def check(name):
        repo = make_project(tmp_path / name)
        ini = repo / "pytest.ini"
        ini.write_text(
            ini.read_text().rstrip()
            + " --cov-fail-under=100 --cov-report=json:cov.json --junitxml=tests.xml\n"
        )
        output = plain_run(repo, name, 1)
        assert "3 warnings" in output or "Pytest warnings (3)" in output
        assert (repo / ".coverage").stat().st_size > 0
        cases = ET.parse(repo / "tests.xml").findall(".//testcase")
        assert len(cases) == 3
        assert all(
            case.find("failure") is None and case.find("error") is None
            for case in cases
        )
        measured = json.loads((repo / "cov.json").read_text())["files"]["sample_cli.py"]
        assert 0 < measured["summary"]["percent_covered"] < 100
        return measured["executed_lines"], measured["missing_lines"]

    reference = check("pytest")
    assert check("pyrn") == reference


def test_plain_run_tracks_failing_edit_and_empty_suite(tmp_path):
    """Exercise default discovery without pytest arguments or runner flags."""
    for runner in ("pytest", "pyrn"):
        repo = tmp_path / runner / "project"
        repo.mkdir(parents=True)
        (repo / "pytest.ini").write_text("[pytest]\n")
        plain_run(repo, runner, 5)
        (repo / "test_control.py").write_text("def test_control(): pass\n")
        nested = repo / "site"
        nested.mkdir()
        (nested / "test_result.py").write_text(
            "from pathlib import Path\n"
            "def test_result(): assert Path('data.txt').read_text() == 'ok'\n"
        )
        data = repo / "data.txt"
        data.write_text("ok")
        assert "2 passed" in plain_run(repo, runner, 0)
        data.write_text("broken")
        output = plain_run(repo, runner, 1)
        assert "1 failed" in output and "test_result" in output


def test_plain_run_bare_coverage_preserves_project_files_and_config(tmp_path):
    repo = tmp_path / "project"
    tests = repo / "tests"
    tests.mkdir(parents=True)
    (repo / "pytest.ini").write_text("[pytest]\npythonpath = .\n")
    (repo / ".coveragerc").write_text("[run]\nomit = */skip_this.py\n")
    (repo / "skip_this.py").write_text("VALUE = 1\n")
    (repo / "pyrn_worker_options.py").write_text("VALUE = 2\n")
    (tests / "test_cli.py").write_text(
        "import pyrn_worker_options, skip_this\n"
        "def test_ok(): assert pyrn_worker_options.VALUE + skip_this.VALUE == 3\n"
    )
    (tests / "test_other.py").write_text("def test_other(): assert False\n")
    plain_run(repo, "pyrn", 0, "--cov", "tests/test_cli.py", "--cov-report=json:report.json")
    files = json.loads((repo / "report.json").read_text())["files"]
    assert files["pyrn_worker_options.py"]["executed_lines"] == [1]
    assert "skip_this.py" not in files
    assert not any(Path(name).name.startswith("pyrn_worker_") and name != "pyrn_worker_options.py" for name in files)


def test_plain_run_inherits_parent_fixtures_and_limits_child_scope(tmp_path):
    for runner in ("pytest", "pyrn"):
        repo = tmp_path / runner / "project"
        tests = repo / "tests"
        tests.mkdir(parents=True)
        (repo / "pytest.ini").write_text("[pytest]\n")
        (repo / "conftest.py").write_text(
            "import pytest\n@pytest.fixture\ndef parent_value(): return 17\n"
        )
        (repo / "test_sibling.py").write_text("def test_sibling(): assert False\n")
        (tests / "test_child.py").write_text(
            "def test_child(parent_value): assert parent_value == 17\n"
        )
        assert "1 passed" in plain_run(tests, runner, 0)
        output = plain_run(repo, runner, 1)
        assert "1 failed" in output and "1 passed" in output


def test_plain_run_uses_nested_coverage_gate_and_report_directory(tmp_path):
    for runner in ("pytest", "pyrn"):
        repo = tmp_path / runner / "project"
        child = repo / "tests"
        (child / "src").mkdir(parents=True)
        (repo / "pytest.ini").write_text(
            "[pytest]\naddopts = --cov=src --cov-report=json:cov.json --junitxml=tests.xml\n"
        )
        # Capture and reporting must use the same directory. A parent's
        # omit rule would hide the only untested file from the gate.
        (repo / ".coveragerc").write_text("[run]\nomit = */missed.py\n")
        (child / ".coveragerc").write_text("[report]\nfail_under = 100\n")
        (child / "src/app.py").write_text(
            "def work():\n    return 1\n"
        )
        (child / "src/__init__.py").write_text("")
        (child / "src/missed.py").write_text("def untouched():\n    return 2\n")
        (child / "test_pass.py").write_text(
            "from src.app import work\ndef test_true(): assert work() == 1\n"
        )
        plain_run(child, runner, 1)
        measured = json.loads((child / "cov.json").read_text())["files"]
        assert measured[str(Path("src/app.py"))]["missing_lines"] == []
        assert measured[str(Path("src/missed.py"))]["missing_lines"] == [1, 2]
        assert len(ET.parse(child / "tests.xml").findall(".//testcase")) == 1
        assert (child / ".coverage").is_file()
        assert not (repo / ".coverage").exists()


def test_plain_run_cache_is_opt_in_and_respects_no_cache(tmp_path):
    repo = tmp_path / "project"
    repo.mkdir()
    (repo / "pytest.ini").write_text("[pytest]\naddopts = --strict-markers\n")
    (repo / "test_volatile.py").write_text(
        "import pytest\n@pytest.mark.no_cache\ndef test_volatile(): pass\n"
    )
    (repo / "test_stable.py").write_text(
        "from pathlib import Path\n"
        "def test_stable(): assert Path('value.txt').read_text() == 'good'\n"
    )
    value = repo / "value.txt"
    value.write_text("good")

    def check(code, passed, cached, *flags):
        data = json.loads(plain_run(repo, "pyrn", code, "--json", *flags))
        receipt = data["receipt"]
        assert (receipt["tests_passed"], receipt["tests_cached"]) == (passed, cached), (
            data
        )
        return data

    check(0, 2, 0)
    assert check(0, 2, 0, "--cache")["cache_seeded"] == 1
    check(0, 1, 1, "--cache")
    check(0, 2, 0)
    value.write_text("bad")
    check(1, 1, 0, "--cache")


def test_cli_coverage_and_warning_count(tmp_path):
    binary = Path(os.environ["PYRN_TEST_BINARY"])
    assert binary.is_absolute()
    repo = make_project(tmp_path)
    env = {**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONWARNINGS"):
        env.pop(key, None)

    def run(name, *command):
        coverage = tmp_path / f"{name}.json"
        result = subprocess.run(
            [
                *command,
                "--disable-warnings",
                f"--cov-report=json:{coverage}",
                "test_cli.py",
            ],
            cwd=repo,
            env={**env, "COVERAGE_FILE": str(tmp_path / f"{name}.coverage")},
            capture_output=True,
            check=False,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "legacy mode" not in result.stdout + result.stderr
        lines = json.loads(coverage.read_text())["files"]["sample_cli.py"][
            "executed_lines"
        ]
        return result.stdout, set(lines)

    reference, expected = run(
        "pytest", sys.executable, "-m", "pytest", "-q", "--color=no"
    )
    assert "3 passed, 3 warnings" in reference
    report = tmp_path / "report.json"
    terminal, actual = run(
        "pyrn",
        binary,
        "--plain",
        "run",
        "--python",
        sys.executable,
        "-w",
        "1",
        "--progress",
        "log",
        "--cache-dir",
        tmp_path / "cache",
        "--json-out",
        report,
        "--cov=sample_cli",
    )
    assert actual == expected
    source = (repo / "sample_cli.py").read_text().splitlines()
    measured = {source[line - 1].strip() for line in actual}
    assert {s for s in measured if s.startswith("console.print")} == {
        'console.print("published")'
    }
    assert "Pytest warnings (3)" in terminal
    data = json.loads(report.read_text())
    assert data["passed"] == 3 and data["warnings_suppressed"]
    assert {w["nodeid"] for w in data["warnings"]} == {
        f"test_cli.py::test_{name}" for name in ("preview", "draft", "later")
    }
    assert all(
        w["message"] == "legacy mode" and w["count"] == 1 for w in data["warnings"]
    )
