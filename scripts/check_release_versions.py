"""Validate all published package versions without importing the checkout."""

import argparse
import ast
from pathlib import Path
import tomllib


def check_versions(root: Path, tag: str | None = None) -> str:
    workspace = tomllib.loads((root / "Cargo.toml").read_text("utf-8"))["workspace"]
    version = workspace["package"]["version"]
    expected = tag.removeprefix("v") if tag else version
    found = {
        "Cargo.toml [workspace.package]": version,
        "pyproject.toml": tomllib.loads((root / "pyproject.toml").read_text("utf-8"))[
            "project"
        ]["version"],
    }
    module = ast.parse((root / "src/pyrn/__init__.py").read_text("utf-8"))
    [found["pyrn.__version__"]] = [
        ast.literal_eval(node.value)
        for node in module.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "__version__" for t in node.targets)
    ]
    locked = tomllib.loads((root / "Cargo.lock").read_text("utf-8"))["package"]
    for directory in workspace["members"]:
        member = tomllib.loads((root / directory / "Cargo.toml").read_text("utf-8"))["package"]
        name = member["name"]
        declared = member["version"]
        found[directory] = version if declared == {"workspace": True} else declared
        [found[f"Cargo.lock {name}"]] = [
            p["version"] for p in locked if p["name"] == name and "source" not in p
        ]
    for name, spec in workspace["dependencies"].items():
        if isinstance(spec, dict) and "path" in spec:
            found[f"Cargo.toml dependency {name}"] = spec.get("version")
    errors = [f"{key} has {v!r}, expected {expected!r}" for key, v in found.items() if v != expected]
    if errors:
        raise ValueError("\n".join(errors))
    return expected


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag")
    args = parser.parse_args()
    print("Verified package versions", check_versions(Path(__file__).resolve().parents[1], args.tag))
