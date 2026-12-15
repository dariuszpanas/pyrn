"""Compare a downstream Click/Rich command with pytest-cov on the same interpreter."""

import json
import os
import subprocess
import sys
from pathlib import Path


def test_cli_coverage_and_warning_count(tmp_path):
    binary = Path(os.environ["PYRN_TEST_BINARY"])
    assert binary.is_absolute()
    repo = tmp_path / "project"
    repo.mkdir()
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
