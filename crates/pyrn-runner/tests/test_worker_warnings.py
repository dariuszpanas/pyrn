"""Exercise the Python worker's warning events without building the supervisor."""

import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
from types import SimpleNamespace
import warnings

import pytest


WORKER = Path(__file__).resolve().parents[1] / "python" / "pyrn_worker.py"


def run_units(root, *files, args=(), collect_only=False, capture_boot_trace=True):
    env = {**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONWARNINGS"):
        env.pop(key, None)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(15)
        host, port = listener.getsockname()
        config = dict(
            host=host, port=port, auth_token="test", worker_id="w0", lane="hermetic",
            project_root=str(root), conftest_seed_dir=str(root), extra_pytest_args=args,
            capture_boot_trace=capture_boot_trace,
        )
        command = [sys.executable, "-B", str(WORKER), json.dumps(config)]
        with subprocess.Popen(command, cwd=root, env=env) as process:
            try:
                with listener.accept()[0] as client, client.makefile("rb") as events:
                    client.settimeout(15)
                    assert json.loads(events.readline())["event"] == "hello"
                    for file in files:
                        unit = dict(cmd="run_unit", unit_id=file, paths=[file], collect_only=collect_only)
                        client.sendall(json.dumps(unit).encode() + b"\n")
                    client.sendall(b'{"cmd":"shutdown"}\n')
                    result = [json.loads(line) for line in events]
                assert process.wait(timeout=15) == 0
                assert result[-1]["event"] == "session_closed"
                return result
            finally:
                if process.poll() is None:
                    process.kill()


def test_cold_worker_skips_unrequested_observers(tmp_path):
    (tmp_path / "test_plain.py").write_text("""import sys

def test_lazy_worker():
    modules = vars(sys.modules["__main__"])["_WORKER_MODULES"]
    assert "trace" not in modules
    assert "django" not in modules
""")
    events = run_units(tmp_path, "test_plain.py", capture_boot_trace=False)
    assert [e["outcome"] for e in events if e["event"] == "test_result"] == ["passed"], events


def test_warning_lifetimes_and_filtering(tmp_path):
    (tmp_path / "conftest.py").write_text("""import pytest, warnings
warnings.warn("startup")
def pytest_configure(config):
    config.issue_config_time_warning(pytest.PytestConfigWarning("configuration"), stacklevel=2)
    warnings.warn("direct warning")
def pytest_sessionstart(session):
    warnings.warn("session start")
@pytest.fixture(scope="session", autouse=True)
def cleanup():
    yield
    warnings.warn("teardown")
def pytest_sessionfinish(session):
    warnings.warn("finish")
""")
    (tmp_path / "test_run.py").write_text("""import pytest, warnings
warnings.warn("collection")
@pytest.mark.filterwarnings("always::RuntimeWarning")
def test_repeat():
    for _ in range(2):
        warnings.warn("repeat", RuntimeWarning)
    with pytest.warns(UserWarning):
        warnings.warn("caught")
@pytest.mark.filterwarnings("ignore::UserWarning")
def test_ignored():
    warnings.warn("filtered")
""")
    (tmp_path / "test_error.py").write_text(
        'import warnings\nwarnings.warn("before failure")\nraise ValueError("oops")\n'
    )
    events = run_units(tmp_path, "test_run.py", "test_error.py")
    assert [e["outcome"] for e in events if e["event"] == "test_result"] == ["passed", "passed"]
    batches = [(e, events[i + 1]["event"]) for i, e in enumerate(events) if e["event"] == "warnings"]
    assert [end for _, end in batches] == ["unit_done", "unit_collect_error", "session_closed"]
    assert all(not e["suppressed"] and not e["dropped"] for e, _ in batches)
    records = [w for e, _ in batches for w in e["warnings"]]
    assert [(w["when"], w["message"]) for w in records] == [
        ("config", "startup"), ("config", "configuration"),
        ("config", "direct warning"), ("config", "session start"),
        ("collect", "collection"), ("runtest", "repeat"),
        ("collect", "before failure"), ("sessionfinish", "teardown"), ("sessionfinish", "finish"),
    ]
    assert records[5] == dict(
        when="runtest", nodeid="test_run.py::test_repeat", category="RuntimeWarning",
        message="repeat", filename="test_run.py", lineno=6, count=2,
    )


def test_collect_only_reports_unknown_mark_but_warning_as_error_fails_collection(tmp_path):
    (tmp_path / "test_mark.py").write_text("import pytest\n@pytest.mark.unknown\ndef test_ok(): pass\n")
    events = run_units(tmp_path, "test_mark.py", collect_only=True)
    assert [e["event"] for e in events][-3:] == ["warnings", "unit_done", "session_closed"]
    [record] = events[-3]["warnings"]
    assert record["category"] == "PytestUnknownMarkWarning"
    assert record["when"] == "collect" and record["nodeid"] == ""
    assert (record["filename"], record["lineno"]) == ("test_mark.py", 2)
    events = run_units(tmp_path, "test_mark.py", args=["-W", "error"], collect_only=True)
    assert not any(e["event"] == "warnings" for e in events)
    assert events[-2]["event"] == "unit_collect_error"
    assert "PytestUnknownMarkWarning" in events[-2]["error"]


@pytest.mark.parametrize("args,outcome", [
    (["-W", "error"], "failed"),
    (["-p", "no:warnings"], "passed"),
    (["--disable-warnings"], "passed"),
])
def test_warning_policy(tmp_path, args, outcome):
    (tmp_path / "test_warn.py").write_text('import warnings\ndef test_run(): warnings.warn("example")\n')
    events = run_units(tmp_path, "test_warn.py", args=args)
    assert [e["outcome"] for e in events if e["event"] == "test_result"] == [outcome]
    batches = [e for e in events if e["event"] == "warnings"]
    if args == ["--disable-warnings"]:
        assert len(batches) == 1 and batches[0]["suppressed"]
        assert batches[0]["warnings"][0]["message"] == "example"
    else:
        assert not batches


def test_warning_limits_and_broken_formatting(tmp_path):
    class BrokenWarning(Warning):
        def __str__(self):
            raise ValueError("cannot render")

    worker = runpy.run_path(str(WORKER))
    plugin = worker["_session"]._WorkerPlugin(str(tmp_path), str(tmp_path).lower(), object)
    limit = worker["_session"]._MAX_WARNING_GROUPS
    for number in range(limit + 1):
        message = warnings.WarningMessage("x" * 4096, UserWarning, "source.py", number + 1)
        plugin.pytest_warning_recorded(message, "collect", "")
    broken = warnings.WarningMessage(BrokenWarning(), BrokenWarning, "source.py", 1)
    plugin.pytest_warning_recorded(broken, "collect", "")
    batches = []
    channel = SimpleNamespace(send=batches.append)
    config = SimpleNamespace(pluginmanager=SimpleNamespace(hasplugin=lambda _: True), option=None)
    plugin.flush_warnings(channel, config)
    plugin.flush_warnings(channel, config)
    assert len(batches) == 1 and batches[0]["dropped"] == 2
    assert len(batches[0]["warnings"]) == limit
    assert len(batches[0]["warnings"][0]["message"]) == 2048
