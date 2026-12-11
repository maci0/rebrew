"""One ``pytest --collect-only`` run per session, shared by the collection audits.

``test_coverage_shards`` and ``test_package_metadata`` both prove that pytest,
with this config, collects every test file and declared test. Each started its
own full collection subprocess (about 20 s of CPU apiece); :func:`collect_only`
runs it once per session through :func:`session_cache.build_once`.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from session_cache import build_once
lazy import pytest

_ROOT = Path(__file__).resolve().parents[1]


def collect_only(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str | int]:
    """``{"returncode", "stdout", "stderr"}`` of ``pytest tests --collect-only -q -rs``."""

    def _collect(_directory: Path) -> dict[str, str | int]:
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
