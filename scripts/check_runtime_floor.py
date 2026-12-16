"""Exercise the standalone CLI from a deliberately unsupported test environment."""

import json
import os
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory


def check(binary: Path, repo: Path) -> None:
    python_version = f"{sys.version_info.major}.{sys.version_info.minor}"
    pytest_version = version("pytest")

    (repo / "pytest.ini").write_text("[pytest]\n")
    (repo / "test_control.py").write_text(
        "from pathlib import Path\nPath('collected').touch()\ndef test_pass(): pass\n"
    )
    for command, expected in [("doctor", 1), ("run", 2)]:
        result = subprocess.run(
            [binary, command, "--json"],
            env={k: v for k, v in os.environ.items() if k != "PYRN_PYTHON"}
            | {"VIRTUAL_ENV": sys.prefix},
            cwd=repo,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert result.returncode == expected, result
        report = json.loads(result.stdout)
        assert report["ok"] is False and report["exit_code"] == expected, report
        message = report["error"]
        assert "Python >= 3.12" in message and "pytest >= 8.4" in message, message
        assert (
            f"Python {python_version}" in message
            and f"pytest {pytest_version}" in message
        ), message
        assert not (repo / "collected").exists(), result


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        check(Path(sys.argv[1]).resolve(strict=True), Path(tmp))
