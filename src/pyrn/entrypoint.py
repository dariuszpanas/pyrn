"""Launch the Rust ``pyrn`` executable bundled with this zero-dependency Python wheel."""

from __future__ import annotations

import importlib.metadata
import os
import subprocess
import sys
from pathlib import Path

_LAUNCHER_ENV_KEYS = (
    "PYRN_LAUNCHER_BINARY",
    "PYRN_LAUNCHER_PYTHON",
    "PYRN_LAUNCHER_PREFIX",
    "PYRN_LAUNCHER_INSTALLER",
)


def _bundled_candidates() -> list[Path]:
    import pyrn

    binary_name = "pyrn.exe" if os.name == "nt" else "pyrn"
    candidates: list[Path] = []
    for entry in getattr(pyrn, "__path__", ()):
        candidates.append(Path(entry) / "_bin" / binary_name)
    candidates.append(Path(__file__).resolve().parent / "_bin" / binary_name)
    return candidates


def _is_bundled_binary(executable: Path) -> bool:
    try:
        target = executable.resolve()
    except OSError:
        return False
    for candidate in _bundled_candidates():
        try:
            if candidate.resolve() == target:
                return True
        except OSError:
            continue
    return False


def _read_bundled_installer(executable: Path) -> str | None:
    try:
        site_packages = executable.resolve().parent.parent.parent
    except OSError:
        return None
    try:
        for dist in importlib.metadata.distributions(path=[str(site_packages)]):
            name = (dist.metadata.get("Name") or "").strip().lower().replace("_", "-")
            if name == "pyrn":
                installer = (dist.read_text("INSTALLER") or "").strip()
                return installer or None
    except Exception:
        return None
    return None


def _launcher_environment(executable: Path) -> dict[str, str]:
    environment = dict(os.environ)
    for key in _LAUNCHER_ENV_KEYS:
        environment.pop(key, None)

    if not _is_bundled_binary(executable):
        return environment

    try:
        resolved_binary = str(executable.resolve())
    except OSError:
        resolved_binary = os.path.abspath(str(executable))
    environment["PYRN_LAUNCHER_BINARY"] = resolved_binary
    if sys.executable:
        environment["PYRN_LAUNCHER_PYTHON"] = os.path.abspath(sys.executable)
    if sys.prefix:
        environment["PYRN_LAUNCHER_PREFIX"] = os.path.abspath(sys.prefix)
    installer = _read_bundled_installer(executable)
    if installer:
        environment["PYRN_LAUNCHER_INSTALLER"] = installer
    return environment


def find_pyrn_bin() -> Path:
    """Return the path to the bundled ``pyrn`` native executable."""
    candidates: list[Path] = []
    override = os.environ.get("PYRN_BIN")
    if override:
        candidates.append(Path(override))
    candidates.extend(_bundled_candidates())

    seen: set[Path] = set()
    for candidate in candidates:
        resolved = candidate.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(
        "pyrn installation is missing its native executable. Reinstall the pyrn platform wheel."
    )


def main(argv: list[str] | None = None) -> int:
    """Console entry point for the ``pyrn`` script and ``python -m pyrn``."""
    args = sys.argv[1:] if argv is None else list(argv)
    return _launch(args, console=argv is None)


def run_native(args: list[str]) -> int:
    """Invoke the bundled ``pyrn`` executable and return its exit code."""
    return _launch(list(args), console=False)


def _launch(args: list[str], *, console: bool) -> int:
    try:
        executable = find_pyrn_bin()
    except FileNotFoundError as error:
        print(str(error), file=sys.stderr)
        return 2

    environment = _launcher_environment(executable)
    if console and os.name == "posix":
        os.execve(executable, [str(executable), *args], environment)
    return _call(executable, args, environment)


def _call(executable: Path, args: list[str], environment: dict[str, str]) -> int:
    try:
        code = subprocess.call([str(executable), *args], env=environment)
    except KeyboardInterrupt:
        return 130
    return 128 - code if code < 0 else code
