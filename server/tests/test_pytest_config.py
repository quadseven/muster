"""Guards for parallel pytest configuration in server/pyproject.toml.

pytest-xdist stays in [dependency-groups] dev so test-only tooling stays out of
the runtime CA process, while addopts enables -n auto --dist worksteal so CI
and local runs use all available cores without changing the CLI invocation.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"


def _pyproject() -> dict[str, object]:
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


def _requirement_names(specs: list[str]) -> set[str]:
    return {
        re.split(r"[<>=!~;\[\s]", spec, maxsplit=1)[0].strip().lower()
        for spec in specs
    }


def _has_option_pair(addopts: list[str], flag: str, value: str) -> bool:
    return any(
        addopts[i : i + 2] == [flag, value]
        for i in range(len(addopts) - 1)
    )


def test_pytest_xdist_is_a_dev_dependency_only() -> None:
    config = _pyproject()
    dev_specs = config["dependency-groups"]["dev"]
    runtime_specs = config["project"]["dependencies"]

    assert "pytest-xdist" in _requirement_names(dev_specs)
    assert "pytest-xdist" not in _requirement_names(runtime_specs)


def test_pytest_addopts_enables_auto_workers_with_worksteal() -> None:
    config = _pyproject()
    addopts = config["tool"]["pytest"]["ini_options"].get("addopts")

    assert isinstance(addopts, list)
    assert _has_option_pair(addopts, "-n", "auto")
    assert _has_option_pair(addopts, "--dist", "worksteal")
