"""Check child evidence using the installed wheel and its own bundled executable."""

import json
import os
import subprocess
import sys
from importlib.metadata import distribution
from pathlib import Path
from tempfile import TemporaryDirectory


def check(work: Path) -> None:
    wheel = distribution("pyrn")
    assert wheel.metadata["Requires-Python"] == ">=3.12"
    assert not wheel.requires, "The standalone launcher must install without pytest"

    repo = work / "project"
    repo.mkdir()
    report = work / "report.json"
    trace = work / "trace.json"
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        env.pop(key, None)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"

    def invoke(module: str, *args: str, expected: int = 0) -> str:
        result = subprocess.run(
            [sys.executable, "-m", module, *args],
            cwd=repo, env=env, timeout=90, capture_output=True, text=True, check=False,
        )
        if result.returncode != expected:
            raise RuntimeError(f"{module} exited {result.returncode}\n{result.stdout}\n{result.stderr}")
        return result.stdout

    def run(expected: int = 0) -> dict:
        report.unlink(missing_ok=True)
        invoke(
            "pyrn", "--plain", "run", "--role", "verify", "--python", sys.executable,
            "-w", "1", "--cache", "--cache-dir", str(work / "cache"),
            "--trace-granularity", "symbol", "--trace-out", str(trace),
            "--json-out", str(report), expected=expected,
        )
        return json.loads(report.read_text(encoding="utf-8"))

    (repo / ".pyrn.toml").write_text("[runner]\nfollow_python_children = true\n", encoding="utf-8")
    (repo / "test_message.py").write_text(
        'from pyrn.child import run_script\n'
        'def test_message():\n'
        '    result = run_script("greet.py", "name.txt", "omit-this-argument")\n'
        '    assert result.stdout.strip() == "Ada"\n',
        encoding="utf-8",
    )
    (repo / "greet.py").write_text(
        'from pathlib import Path\nimport sys\n'
        'print(Path(sys.argv[1]).read_text(encoding="utf-8").strip())\n',
        encoding="utf-8",
    )
    data = repo / "name.txt"
    data.write_text("Ada", encoding="utf-8")
    other = repo / "other.py"
    other.write_text("value = 1\n", encoding="utf-8")
    (repo / "test_other.py").write_text(
        "from other import value\n\ndef test_other(): assert value > 0\n", encoding="utf-8",
    )
    invoke("pytest", "-q")
    cold = run()
    assert (cold["passed"], cold["tests_cached"]) == (2, 0), cold
    exported = trace.read_text(encoding="utf-8")
    assert "verified_python_child" in exported and "name.txt" in exported
    assert "omit-this-argument" not in exported
    other.write_text("value = 2\n", encoding="utf-8")
    plan = json.loads(invoke("pyrn", "plan", "--json", "--trace-in", str(trace), "--changed", "other.py"))
    assert plan["selected_files"] == ["test_other.py"], plan
    warm = run()
    assert warm["tests_cached"] == 1, warm
    data.write_text("Grace", encoding="utf-8")
    invoke("pytest", "-q", expected=1)
    failed = run(expected=1)
    assert (failed["failed"], failed["tests_cached"]) == (1, 1), failed


if __name__ == "__main__":
    with TemporaryDirectory() as tmp:
        check(Path(tmp))
