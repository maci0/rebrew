"""What pytest, with this config, collects from ``tests/``, for the collection audits.

``test_coverage_shards`` and ``test_package_metadata`` both prove that pytest
collects every test file and declared test. A full-suite session has already
collected them, so :func:`inventory` reads its own record; files that session
left out (``make test`` ignores ``test_platforms.py``) or a narrower run's
whole suite are collected by one ``pytest --collect-only`` child, shared
through :func:`session_cache.build_once`.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

import pytest
from session_cache import build_once

from tools.coverage_shards import discover_test_files

_ROOT = Path(__file__).resolve().parents[1]


class Inventory(NamedTuple):
    """Collected node ids, and the files skipped whole (module-level skip or ``importorskip``)."""

    nodeids: set[str]
    skipped_files: set[str]


_SESSION: pytest.StashKey[Inventory] = pytest.StashKey()


def pytest_configure(config: pytest.Config) -> None:
    seen = Inventory(set(), set())
    config.stash[_SESSION] = seen
    config.pluginmanager.register(_SkippedFiles(seen.skipped_files), "skipped-files")


class _SkippedFiles:
    """Records the files a module-level skip leaves empty (collect reports carry no config)."""

    def __init__(self, files: set[str]) -> None:
        self._files = files

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:
            self._files.add(report.nodeid)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Record the items before ``-k`` and ``-m`` drop some."""
    config.stash[_SESSION].nodeids.update(item.nodeid for item in items)


def _collect_only(tmp_path_factory: pytest.TempPathFactory, paths: list[str]) -> Inventory:
    """Collect *paths* in a child pytest; asserts that it succeeds."""

    def _collect(_directory: Path) -> dict[str, str | int]:
        # Pin standard mode: an ambient PYTHONOPTIMIZE=1 would otherwise
        # optimize the child too, stripping asserts/__debug__ from what
        # --collect-only imports while still listing tests. The parent
        # process refuses -O runs before any test executes, but this
        # helper must name the suite's mode itself so its listing is
        # always the shipped-mode inventory, matching coverage_shards'
        # shard/merge pins.
        env = {**os.environ, "PYTHONOPTIMIZE": "0"}
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                *paths,
                "--collect-only",
                "-q",
                "-rs",
                "-p",
                "no:cacheprovider",
                "-p",
                "no:xdist",
                "-p",
                "no:slipcover",
            ],
            cwd=_ROOT,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=600,
            check=False,
        )
        return {"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

    _, output = build_once(tmp_path_factory, "pytest-collect-only", _collect)
    out = str(output["stdout"]) + str(output["stderr"])
    # 5: a listing of nothing but files that skip whole.
    assert output["returncode"] in (0, 5), out[-4000:]
    return Inventory(
        {line for line in out.splitlines() if line.startswith("tests/") and "::" in line},
        set(re.findall(r"SKIPPED \[\d+\] (tests/\S+?):\d+:", out)),
    )


def inventory(request: pytest.FixtureRequest) -> Inventory:
    """The full suite's :class:`Inventory`."""
    tmp_path_factory = request.getfixturevalue("tmp_path_factory")
    seen = request.config.stash[_SESSION]
    known = {nodeid.partition("::")[0] for nodeid in seen.nodeids} | seen.skipped_files
    files = [path.relative_to(_ROOT).as_posix() for path in discover_test_files(_ROOT / "tests")]
    # A selection inside a file (``test_x.py::test_y``) records part of it.
    partial = any("::" in arg for arg in request.config.args)
    left = [name for name in files if name not in known]
    if partial or 2 * len(left) > len(files):
        return _collect_only(tmp_path_factory, ["tests"])
    if not left:
        return seen
    rest = _collect_only(tmp_path_factory, left)
    return Inventory(seen.nodeids | rest.nodeids, seen.skipped_files | rest.skipped_files)
