"""Check the pytest owner of package fixtures and pytest-asyncio loops."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.parametrize("owner", ["Session", "Package"])
def test_package_ownership(tmp_path, owner):
    root = tmp_path / "repo"
    tests = root / "tests"
    tests.mkdir(parents=True)
    (tests / "__init__.py").touch()
    (root / "pytest.ini").write_text(
        "[pytest]\nfilterwarnings = error\nasyncio_default_fixture_loop_scope = function\n"
    )
    (root / "probe.py").write_text("""import os
from pathlib import Path
import pytest

def record(event):
    with (Path(os.environ['EVENTS']) / str(os.getpid())).open('a') as f:
        print(event, file=f)

@pytest.fixture(scope='package')
def resource(request):
    record('setup:' + type(request.node).__name__)
    yield
    record('teardown')
""")
    hook = """def pytest_fixture_setup(fixturedef, request):
    if request.scope == 'package' and fixturedef.argname != 'resource':
        from probe import record
        record('loop:' + type(request.node).__name__)
"""
    if owner == "Session":
        hook += "pytest_plugins = ('probe',)\n"
    else:
        (tests / "conftest.py").write_text("from probe import resource\n")
    (root / "conftest.py").write_text(hook)
    for index in range(4):
        (tests / f"test_{index}.py").write_text("""import asyncio
import pytest
from probe import record

@pytest.mark.asyncio(loop_scope="package")
async def test_loop(resource):
    record("test:" + str(id(asyncio.get_running_loop())))
""")

    report = tmp_path / "report.json"
    binary = Path(os.environ["PYRN_TEST_BINARY"])
    assert binary.is_absolute()
    pyrn = [binary, "run", "-w", "2", "--json-out", report]
    for name, command in (
        ("pytest", [sys.executable, "-m", "pytest", "-q"]),
        ("pyrn", pyrn),
    ):
        events = tmp_path / name
        events.mkdir()
        env = dict(
            os.environ,
            VIRTUAL_ENV=sys.prefix,
            EVENTS=str(events),
            PYRN_CACHE_DIR=str(tmp_path / "cache"),
            PYTEST_DISABLE_PLUGIN_AUTOLOAD="1",
            PYTEST_ADDOPTS="-p pytest_asyncio.plugin",
        )
        env.pop("PYRN_PYTHON", None)
        result = subprocess.run(
            command, cwd=root, env=env, capture_output=True, text=True, timeout=60
        )
        assert result.returncode == 0, result.stdout + result.stderr
        logs = [p.read_text().splitlines() for p in events.iterdir()]
        expected = 1
        if name == "pyrn":
            run = json.loads(report.read_text(encoding="utf-8"))
            assert run["passed"] == 4
            grouped = owner == "Package"
            diagnostics = run["schedule_diagnostics"]
            assert diagnostics["package_grouped_files"] == (4 if grouped else 0)
            assert run["workers_requested"] == (1 if grouped else 2)
            # A worker may boot after the last unit has been dispatched.
            # Count actual sessions that executed tests, independent of timing.
            expected = sum(worker["units_run"] > 0 for worker in run["worker_stats"])
        assert len(logs) == expected
        count = 0
        for lines in logs:
            assert lines.count(f"setup:{owner}") == lines.count("teardown") == 1, lines
            assert lines.count("loop:Session") == 1, lines
            loops = [line for line in lines if line.startswith("test:")]
            assert len(set(loops)) == 1
            count += len(loops)
        assert count == 4
