"""Exercise the real inventory wire protocol, including multiple pulls per worker."""

import contextlib
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
from types import ModuleType, SimpleNamespace

import pytest


WORKER = Path(__file__).resolve().parents[1] / "python" / "pyrn_worker.py"


@contextlib.contextmanager
def inventory(root, paths, *, static=None, splits=None, invocation_dir=None, finish_error=None,
              late_seed_veto=False, **options):
    env = {**os.environ, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    for name in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "PYTHONWARNINGS"):
        env.pop(name, None)
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(15)
        host, port = listener.getsockname()
        config = dict(
            host=host, port=port, auth_token="test", worker_id="w0", lane="hermetic",
            project_root=str(root), conftest_seed_dir=str(root), invocation_dir=invocation_dir,
        )
        command = [sys.executable, "-B", str(WORKER), json.dumps(config)]
        with subprocess.Popen(command, cwd=root, env=env) as process:
            try:
                with listener.accept()[0] as client, client.makefile("rb") as events:
                    client.settimeout(15)

                    def send(cmd, **values):
                        client.sendall(json.dumps(dict(cmd=cmd, unit_id="i", **values)).encode() + b"\n")

                    def receive(event):
                        data = json.loads(events.readline())
                        while finish_error and data["event"] == "session_finalization_required":
                            data = json.loads(events.readline())
                        assert data["event"] == event, data
                        return data

                    receive("hello")
                    if late_seed_veto:
                        client.sendall(b'{"cmd":"stop_seed_trace"}\n')
                    send(
                        "run_unit", paths=paths, full_inventory=True, shard_index=0, shard_total=2,
                        shard_positions=static or list(range(len(paths))),
                        inventory_splits=splits or [1] * len(paths), **options,
                    )
                    ready = receive("inventory_ready")

                    def assign(jobs, *, final, max_results=None):
                        send("assign_inventory", jobs=jobs, final=final)
                        chunk = receive("unit_collected")
                        assert chunk["inventory_digest"] == ready["inventory_digest"]
                        results = []
                        for nid in chunk["nodeids"][:max_results]:
                            assert receive("test_start")["nodeid"] == nid
                            result = receive("test_result")
                            assert result["nodeid"] == nid
                            results.append(result)
                        receive("unit_done" if final or max_results else "inventory_next")
                        return chunk, results

                    yield ready, assign
                    send("shutdown")
                    if finish_error:
                        assert finish_error in receive("worker_error")["message"]
                    receive("session_closed")
                assert process.wait(timeout=15) == int(bool(finish_error))
            finally:
                if process.poll() is None:
                    process.kill()


def test_late_seed_veto_does_not_cancel_the_next_traced_unit_or_its_assignments(tmp_path):
    (tmp_path / "test_a.py").write_text("def test_a(): pass\n")
    with inventory(tmp_path, ["test_a.py"], late_seed_veto=True, trace=True) as (_, assign):
        _, results = assign([[0, 0]], final=True)
        assert results[0]["outcome"] == "passed" and "trace" in results[0]


def test_seed_veto_probe_only_peeks_at_complete_commands(monkeypatch):
    cls = runpy.run_path(str(WORKER))["_JsonChannel"]
    channel = cls.__new__(cls)
    for data, veto in [
        (b'{"cmd":"stop_seed_trace"}\n', True),
        (b'{"cmd":"stop_seed_trace"}', False),
        (b'{"cmd":"shutdown"}\n', False),
        (b'{"cmd":"assign_inventory","jobs":[]}\n', False),
    ]:
        with contextlib.ExitStack() as stack:
            reader, writer = (stack.enter_context(s) for s in socket.socketpair())
            channel._sock = reader
            writer.sendall(data)
            writer.shutdown(socket.SHUT_WR)
            assert channel.seed_veto_pending() is veto
            assert reader.recv(256) == data

    def unavailable(*args):
        raise ValueError("descriptor exceeds select limit")

    monkeypatch.setitem(cls.seed_veto_pending.__globals__, "_socket_ready", unavailable)
    assert not channel.seed_veto_pending()


def test_directory_inventory_keeps_transitive_owners_without_joining_other_jobs(tmp_path):
    (tmp_path / "pytest.ini").write_text(
        "[pytest]\ntestpaths = tests\nmarkers = xdist_group(name)\n"
    )
    (tmp_path / "conftest.py").write_text("""
import pytest

def pytest_ignore_collect(collection_path):
    return collection_path.name == "test_ignored.py"

def pytest_collection_finish(session):
    root = session.config.rootpath
    assert session._initialpaths == {root / "tests"}
    (root / "finished").touch(exist_ok=False)
    for item in session.items:
        for mark in {"a": ["a"], "b": ["a", "b"], "p": ["b"]}.get(item.name[5:], ()):
            item.add_marker(pytest.mark.xdist_group(name=mark))

@pytest.fixture(autouse=True, scope="session")
def once(pytestconfig):
    (pytestconfig.rootpath / "session").touch(exist_ok=False)

@pytest.fixture(autouse=True)
def full(request):
    assert len(request.session.items) == 14
""")
    tests = tmp_path / "tests"
    pkg = tests / "pkg"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "conftest.py").write_text("""
import pytest
@pytest.fixture(scope="package", autouse=True)
def shared(pytestconfig):
    (pytestconfig.rootpath / "setup").touch(exist_ok=False)
    yield
    (pytestconfig.rootpath / "teardown").touch(exist_ok=False)
""")
    for name in ("a", "b", "pkg/p", "pkg/q", "free", "static"):
        directory, _, base = name.rpartition("/")
        (tests / directory / f"test_{base}.py").write_text(f"def test_{base}(): pass\n")
    (tests / "test_heavy.py").write_text("""
import pytest
@pytest.mark.parametrize("i", range(6))
def test_many(i): pass
""")
    (tests / "test_scoped.py").write_text("""
import pytest
@pytest.fixture(scope="module")
def fixture(): return 1
def test_1(fixture): pass
def test_2(fixture): pass
""")
    (tests / "test_empty.py").write_text("")
    for name in ("ignored", "outside"):
        (tests / f"test_{name}.py").write_text("raise AssertionError('must stay excluded')\n")
    paths = [
        "tests/test_a.py", "tests/test_b.py", "tests/pkg/test_p.py", "tests/pkg/test_q.py",
        "tests/test_free.py", "tests/test_heavy.py", "tests/test_empty.py",
        "tests/test_ignored.py", "tests/test_scoped.py", "tests/test_static.py",
    ]
    with inventory(
        tmp_path, paths, static=[0, 1, 2, 3, 4, 5, 6, 7, 8, 0], splits=[3] * len(paths),
        explicit_init_paths=[], check_package_scope=[],
    ) as (ready, assign):
        assert ready["file_groups"] == [0, 0, 0, 0, 4, 5, 6, 7, 8, 0]
        assert ready["file_counts"] == [1, 0, 0, 0, 1, 3, 0, 0, 1, 0]
        _, first = assign([[4, 0], [5, 0]], final=False)
        chunk, second = assign([[0, 0], [5, 1], [8, 0]], final=False)
        assert chunk["collect_ms"] == 0 and chunk["deselected"] == 0
        assert (tmp_path / "teardown").exists()
        _, last = assign([[5, 2]], final=True)
        results = first + second + last
        assert len(results) == len({r["nodeid"] for r in results}) == 14
        assert all(r["outcome"] == "passed" for r in results), results


def test_session_teardown_and_finish_keep_the_inventory_including_unassigned_items(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "conftest.py").write_text("""
import pytest

def pytest_collection_finish(session):
    assert len(session.items) == 3

@pytest.fixture(scope="session", autouse=True)
def watch_items(request):
    yield
    assert len(request.session.items) == 3

def pytest_sessionfinish(session, exitstatus):
    if any(item.name == "test_forbidden" for item in session.items):
        session.exitstatus = 1
""")
    paths = ["test_a.py", "test_b.py", "test_c.py"]
    for path in paths[:2]:
        (tmp_path / path).write_text("def test_ok(): pass\n")
    (tmp_path / paths[2]).write_text("def test_forbidden(): assert False\n")
    with inventory(
        tmp_path, paths, finish_error="pytest_sessionfinish changed exit status from 0 to 1",
    ) as (_, assign):
        for i in range(2):
            _, results = assign([[i, 0]], final=i == 1)
            assert [r["outcome"] for r in results] == ["passed"]


def test_empty_final_and_maxfail_do_not_request_another_assignment(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\n")
    (tmp_path / "test_case.py").write_text(
        "def test_failure(): assert False\ndef test_sibling(): assert False\n"
    )
    path = "test_case.py"
    selectors = [f"{path}::test_failure"]
    for empty in (True, False):
        with inventory(
            tmp_path, [path], collection_nodeids={path: selectors}, explicit_init_paths=[path],
            explicit_nodeids=selectors, maxfail=1,
        ) as (_, assign):
            if empty:
                chunk, results = assign([], final=True)
                assert chunk["nodeids"] == [] and not results
            else:
                chunk, results = assign([[0, 0]], final=False, max_results=1)
                assert chunk["nodeids"] == selectors
                assert results[0]["outcome"] == "failed"


def test_directory_inventory_preserves_ignore_flags_and_runtime_class_scope(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\naddopts = --ignore=tests/test_excluded.py\n")
    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_excluded.py").write_text("raise AssertionError('ignored file')\n")
    (tests / "test_class.py").write_text("""
import pytest

@pytest.fixture(scope=lambda **kwargs: "class")
def state():
    return []

class TestState:
    @pytest.mark.parametrize("i", range(4))
    def test_value(self, state, i):
        state.append(i)
        assert len(state) == i + 1
""")
    with inventory(
        tmp_path, ["tests/test_excluded.py", "tests/test_class.py"],
        explicit_init_paths=["tests"], splits=[1, 3],
    ) as (ready, assign):
        assert ready["file_counts"] == [0, 1]
        _, results = assign([[1, 0]], final=True)
        assert len(results) == 4 and all(r["outcome"] == "passed" for r in results), results


def test_finish_inputs_reuse_the_same_wrapper_until_the_import_is_rebound(tmp_path):
    worker = runpy.run_path(str(WORKER))
    root = str(tmp_path) + os.sep
    plugin = worker["_session"]._WorkerPlugin(root, root.lower(), pytest.Module)
    plugin.collection_wrappers = {"conftest.py": [("Thing", "Checked", "target")]}
    module = ModuleType("conftest")
    source = """
class Thing: pass
class Checked:
    def __init__(self, value): self.target = value
    def touch(self): self.used = True
    def __getattr__(self, name): raise AssertionError("must not inspect user attributes")
def pytest_collection_finish(session):
    setattr(session, "Thing", Checked(Thing))
"""
    exec(compile(source, str(tmp_path / "conftest.py"), "exec"), vars(module))
    handlers = [
        SimpleNamespace(function=module.pytest_collection_finish, plugin=module),
        SimpleNamespace(function=lambda: None, plugin=ModuleType("unrelated")),
    ]
    hook = SimpleNamespace(pytest_collection_finish=SimpleNamespace(get_hookimpls=lambda: handlers))
    session = SimpleNamespace(config=SimpleNamespace(hook=hook))
    original = module.Thing
    implementation = handlers[0]
    with plugin.collection_imports(session):
        implementation.function(module)
        first = module.Thing
    assert implementation.function is module.pytest_collection_finish
    assert first.target is original
    handlers.reverse()
    helper = ModuleType("helper")
    with pytest.raises(RuntimeError), plugin.collection_imports(session):
        assert module.Thing is first
        implementation.function(helper)
        assert helper.Thing is first
        assert "setattr" not in vars(module)
        raise RuntimeError("a later plugin failed")
    assert implementation.function is module.pytest_collection_finish
    assert module.Thing is first
    first.touch()
    another = ModuleType("another")
    with plugin.collection_imports(session):
        implementation.function(another)
        assert another.Thing is first
        assert another.Thing.used
    # The hook wrote one object for the whole inventory. Additional units
    # must also see the user's edits to that object, including its target.
    changed = first.target = object()
    with plugin.collection_imports(session):
        implementation.function(another)
        assert module.Thing is another.Thing is first
        assert another.Thing.target is changed
    first.target = original
    rebound = module.Thing = module.Checked(original)
    with plugin.collection_imports(session):
        assert module.Thing is rebound
        assert implementation.function is module.pytest_collection_finish


def test_limited_inventory_uses_only_relevant_testpaths_from_the_callers_directory(tmp_path):
    (tmp_path / "pytest.ini").write_text("[pytest]\ntestpaths = tests/unit tests/other\n")
    tests = tmp_path / "tests"
    unit = tests / "unit"
    unit.mkdir(parents=True)
    (tests / "other").mkdir()
    (tests / "other" / "conftest.py").write_text("raise AssertionError('unselected root')\n")
    (unit / "test_outside.py").write_text("raise AssertionError('unscheduled file')\n")
    (unit / "test_cases.py").write_text("""
from pathlib import Path
def test_keep(request):
    assert request.session._initialpaths == {Path.cwd()}
    assert Path('data.txt').read_text() == 'caller'
def test_drop():
    assert False
""")
    (tmp_path / "data.txt").write_text("root")
    (unit / "data.txt").write_text("caller")
    for init in ([], ["tests/unit"]):
        with inventory(
            tmp_path, ["tests/unit/test_cases.py"], invocation_dir="tests/unit",
            explicit_init_paths=init, keyword="keep",
        ) as (_, assign):
            chunk, results = assign([[0, 0]], final=True)
            assert chunk["deselected"] == 1
            assert len(results) == 1 and results[0]["outcome"] == "passed", results
