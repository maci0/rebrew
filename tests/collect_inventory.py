"""One ``pytest --collect-only`` run per session, shared by the collection audits.

``test_coverage_shards`` and ``test_package_metadata`` both prove that pytest,
with this config, collects every test file and declared test. Each started its
own full collection subprocess (about 20 s of CPU apiece); :func:`collect_only`
runs it once per session through :func:`session_cache.build_once`.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path

from session_cache import build_once
lazy import pytest

_ROOT = Path(__file__).resolve().parents[1]


def collect_only(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str | int]:
    """``{"returncode", "stdout", "stderr"}`` of ``pytest tests --collect-only -q -rs``."""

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
                "tests",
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
    return output


class CollectRun:
    """A :func:`collect_only` run on a thread, overlapped with caller work.

    The collecting subprocess spends its seconds importing every test
    module; the audits meanwhile parse the same tree again. Running the
    collect in the background lets the two overlap instead of paying
    both back to back. :meth:`finish` joins and re-raises its failure.
    """

    def __init__(self, tmp_path_factory: pytest.TempPathFactory) -> None:
        self._result: dict[str, str | int] | None = None
        self._error: BaseException | None = None

        def _run() -> None:
            try:
                self._result = collect_only(tmp_path_factory)
            except BaseException as error:  # re-raised by finish()
                self._error = error

        self._thread = threading.Thread(target=_run, name="collect-only", daemon=True)
        self._thread.start()

    def finish(self) -> dict[str, str | int]:
        """The collect output, waiting for the background run."""
        self._thread.join()
        if self._error is not None:
            raise self._error
        assert self._result is not None
        return self._result


def start_collect_only(tmp_path_factory: pytest.TempPathFactory) -> CollectRun:
    """Start :func:`collect_only` now; :meth:`CollectRun.finish` collects it."""
    return CollectRun(tmp_path_factory)
