"""Tests des versions fixées."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _requirements(name: str) -> list[str]:
    lines = (ROOT / name).read_text("utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith(("#", "-r"))]


def test_dependencies_are_pinned_and_identical_in_both_files() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
    runtime = _requirements("requirements.txt")
    dev = _requirements("requirements-dev.txt")

    for spec in [*runtime, *dev, *project["dependencies"], *project["optional-dependencies"]["dev"]]:
        assert re.fullmatch(r"[A-Za-z0-9_.-]+(\[[a-z]+\])?==[0-9][0-9A-Za-z.]*", spec), spec

    assert sorted(runtime) == sorted(project["dependencies"])
    assert set(dev) <= set(project["optional-dependencies"]["dev"])
