"""Everyday runs: ``--everyday`` leaves out the tests whose CPU cost is highest.

``make test`` passes ``--everyday``; ``make test-all``, ``make pr-check``, the pre-push hook and CI's coverage
gate run every test. :data:`COSTLY` names test functions, one node id without parameters per line, so a new
test runs everywhere until the list is measured again::

    uv run --frozen pytest tests --ignore=tests/test_platforms.py --record-cost .scratch/cost.jsonl
    uv run --frozen python tools/costly_tests.py --budget 60 .scratch/cost.jsonl
"""

from __future__ import annotations

import json
import os
from pathlib import Path
lazy import resource
lazy from collections.abc import Generator

import pytest

COSTLY = Path(__file__).with_name("costly_tests.txt")


def pytest_addoption(parser: pytest.Parser) -> None:
    parser.addoption(
        "--everyday", action="store_true", help=f"Leave out the tests tests/{COSTLY.name} lists"
    )
    parser.addoption(
        "--record-cost", metavar="FILE", help="Append each test's CPU seconds to FILE as JSON lines"
    )


def pytest_configure(config: pytest.Config) -> None:
    if config.option.record_cost:
        import python_server

        # A preloaded server's CPU is nobody's; a cold child's is its test's.
        python_server.PRELOADED = False
        config.pluginmanager.register(_Recorder(Path(config.option.record_cost)), "record-cost")


def function_id(nodeid: str) -> str:
    """*nodeid* without its parameters."""
    return nodeid.partition("[")[0]


def costly_tests(path: Path = COSTLY) -> frozenset[str]:
    lines = path.read_text(encoding="utf-8").splitlines()
    return frozenset(line for line in lines if line and not line.startswith("#"))


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    if not config.option.everyday:
        return
    costly = costly_tests()
    left_out = [item for item in items if function_id(item.nodeid) in costly]
    if left_out:
        config.hook.pytest_deselected(items=left_out)
        items[:] = [item for item in items if function_id(item.nodeid) not in costly]


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    if terminalreporter.config.option.everyday:
        terminalreporter.write_line(
            f"SKIPPED-costly-tests: tests/{COSTLY.name} left out (make test-all runs every test)"
        )


class _Recorder:
    """Writes a line per test: its process's CPU time and its reaped children's."""

    def __init__(self, path: Path) -> None:
        self._path = path.resolve()

    @staticmethod
    def _cpu() -> float:
        used = [resource.getrusage(w) for w in (resource.RUSAGE_SELF, resource.RUSAGE_CHILDREN)]
        return sum(usage.ru_utime + usage.ru_stime for usage in used)

    @pytest.hookimpl(wrapper=True, tryfirst=True)
    def pytest_runtest_protocol(self, item: pytest.Item) -> Generator[None, object, object]:
        before = self._cpu()
        result = yield
        line = json.dumps({"id": item.nodeid, "cpu": round(self._cpu() - before, 6)}) + "\n"
        # One write per line: the workers append to the same file.
        descriptor = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)
        try:
            os.write(descriptor, line.encode())
        finally:
            os.close(descriptor)
        return result
