"""Launch a project Python entry point in an isolated, fresh interpreter.

These functions work with ordinary pytest too. They capture UTF-8 text and
raise CalledProcessError on failure unless check=False. Run from the project
root. Local imports, site packages and implicit bytecode lookup are disabled.
"""

from __future__ import annotations

import os
import subprocess
import sys

__all__ = ["run_module", "run_script"]

# Keep the launcher self-contained. The worker verifies the exact code passed
# to -c, so changing this program requires updating its SHA-256 in pyrn_worker.py.
_BOOTSTRAP = r'''
import ast
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

nonce, entry, *args = sys.argv[1:]
sys.argv = [entry, *args]
root = Path.cwd()
target = root / entry
source = target.read_bytes()
program = compile(source, entry, "exec", dont_inherit=True)


def approved():
    """Accept only deterministic data operations over constants and captured reads."""
    prefix = Path(sys.base_prefix).resolve()
    paths = [Path(p).resolve() for p in sys.path]
    if (len(source) > 65536 or not sys.flags.isolated or not sys.flags.no_site
            or not sys.flags.ignore_environment or not sys.flags.dont_write_bytecode
            or not sys.flags.utf8_mode
            or any(p.is_relative_to(root) or not p.is_relative_to(prefix) for p in paths)):
        return False
    names = set()
    imports = set()

    def expr(x):
        if isinstance(x, ast.Constant):
            return type(x.value) in (str, int, bool, type(None))
        if isinstance(x, ast.Name):
            return x.id in names
        if isinstance(x, ast.Subscript):
            argv = (isinstance(x.value, ast.Attribute) and x.value.attr == "argv"
                    and isinstance(x.value.value, ast.Name) and x.value.value.id == "sys"
                    and "sys" in imports)
            return isinstance(x.slice, ast.Constant) and (argv or expr(x.value))
        if isinstance(x, ast.BinOp) and isinstance(x.op, ast.Add):
            return expr(x.left) and expr(x.right)
        if isinstance(x, ast.JoinedStr):
            return all(isinstance(v, ast.Constant) or (
                isinstance(v, ast.FormattedValue) and v.format_spec is None and expr(v.value)
            ) for v in x.values)
        if not isinstance(x, ast.Call) or not all(map(expr, x.args)):
            return False
        f = x.func
        if isinstance(f, ast.Name):
            return f.id in ("str", "len", "int") and len(x.args) == 1 and not x.keywords
        if not isinstance(f, ast.Attribute):
            return False
        base = f.value
        if f.attr in ("strip", "upper", "lower", "split", "join"):
            return not x.keywords and expr(base)
        if f.attr in ("loads", "dumps"):
            return (isinstance(base, ast.Name) and base.id == "json" and "json" in imports
                    and not x.keywords and len(x.args) == 1)
        if not (isinstance(base, ast.Call) and isinstance(base.func, ast.Name)
                and len(base.args) == 1 and expr(base.args[0]) and not x.args):
            return False
        if f.attr == "read_text" and base.func.id == "Path" and "Path" in imports and not base.keywords:
            kw = x.keywords
        elif f.attr == "read" and base.func.id == "open" and not x.keywords:
            kw = base.keywords
        else:
            return False
        return not kw or (len(kw) == 1 and kw[0].arg == "encoding"
                          and isinstance(kw[0].value, ast.Constant) and kw[0].value.value == "utf-8")

    body = ast.parse(source).body
    if body and isinstance(body[-1], ast.If) and not body[-1].orelse:
        guard = body.pop()
        if ast.unparse(guard.test) != "__name__ == '__main__'":
            return False
        body.extend(guard.body)
    if len(body) > 1 and isinstance(body[-2], ast.FunctionDef) and ast.unparse(body[-1]) == "main()":
        main = body[-2]
        if (main.name != "main" or main.decorator_list or main.returns
                or getattr(main, "type_params", None) or main.args.args or main.args.posonlyargs
                or main.args.kwonlyargs or main.args.vararg or main.args.kwarg):
            return False
        body[-2:] = main.body
    for node in body:
        if isinstance(node, ast.Import) and all(
            a.name in ("sys", "json") and not a.asname for a in node.names
        ):
            imports.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and ast.unparse(node) == "from pathlib import Path":
            imports.add("Path")
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if (name.startswith("_") or name in ("sys", "Path", "json", "open", "print", "len", "int", "str")
                    or not expr(node.value)):
                return False
            names.add(name)
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            continue
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if not (isinstance(call.func, ast.Name) and call.func.id == "print"
                    and not call.keywords and all(map(expr, call.args))):
                return False
        else:
            return False
    return True


def regular(path):
    if (not isinstance(path, str) or not path.isascii() or len(path) > 240
            or not all(c.isalnum() or c in "_-./" for c in path)
            or any(p in ("", ".", "..") or p.endswith(".") for p in path.split("/"))):
        raise ValueError()
    p = root / path
    if p.resolve(strict=True) != p or any(
        part.is_symlink() or getattr(part, "is_junction", lambda: False)()
        for part in (p, *p.parents) if part != root and part.is_relative_to(root)
    ):
        raise ValueError()
    st = p.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > 1048576:
        raise ValueError()
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


seen = {}
ready = entered = finished = False
valid = False


def audit(event, values):
    global valid, ready, entered
    if not valid or finished:
        return
    try:
        if event == "pyrn.child.ready" and not ready:
            ready = True
        elif event == "exec" and not entered and values[0] is program:
            entered = True
        elif event == "open" and entered and values[1] == "r" and len(seen) < 8:
            path = values[0]
            stamp = regular(path)
            if seen.setdefault(path, stamp) != stamp:
                valid = False
        else:
            valid = False
    except Exception:
        valid = False


try:
    valid = approved() and regular(entry) is not None
    if valid:
        sys.addaudithook(audit)
        sys.audit("pyrn.child.ready")
except Exception:
    valid = False

exec(program, {"__name__": "__main__", "__file__": entry, "__package__": None})
finished = True
if valid and ready and entered:
    try:
        inputs = {entry: hashlib.sha256(source).hexdigest()}
        for path, stamp in seen.items():
            data = (root / path).read_bytes()
            if len(data) > 1048576 or regular(path) != stamp or path == entry:
                raise ValueError()
            inputs[path] = hashlib.sha256(data).hexdigest()
        data = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode("ascii")
        sys.stderr.buffer.write(b"\x1epyrn:" + nonce.encode("ascii") + b":" + data)
    except Exception:
        pass
'''


def run_module(name: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run the exact project file corresponding to a dotted module name."""
    parts = name.split(".")
    if not all(part.isidentifier() for part in parts):
        raise ValueError("expected a dotted Python module name")
    return run_script("/".join(parts) + ".py", *args, check=check)


def run_script(path: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """Run a project-relative .py file without importing its package initializers."""
    if (not path.endswith(".py") or "\\" in path or ":" in path
            or any(p in ("", ".", "..") for p in path.split("/"))):
        raise ValueError("expected a project-relative Python path")
    nonce = os.urandom(12).hex()
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-X", "utf8", "-c", _BOOTSTRAP, nonce, path, *args],
        # Keep CPython on the same fork/exec path whether or not this libc
        # supports POSIX_SPAWN_CLOSEFROM. posix_spawn may iterate os.environ.
        cwd="." if os.name == "posix" else None,
        input=b"", capture_output=True,
    )
    stderr, marker, _ = proc.stderr.rpartition(b"\x1epyrn:" + nonce.encode("ascii") + b":")
    result = subprocess.CompletedProcess(
        [path], proc.returncode, proc.stdout.decode().replace("\r\n", "\n"),
        (stderr if marker else proc.stderr).decode().replace("\r\n", "\n"),
    )
    if check:
        result.check_returncode()
    return result
