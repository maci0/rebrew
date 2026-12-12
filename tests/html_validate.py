"""Lint the dashboard shell and generated reports with Biome.

Biome parses the HTML (unclosed and mismatched tags) and lints it and its
inline ``<style>`` CSS with every rule in ``tests/biome-html.jsonc``.
Tests skip when the ``biome`` launcher is absent from PATH.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
lazy from collections.abc import Sequence

#: Not named biome.json: a nested root config breaks the repository's own ``biome check``.
_CONFIG = Path(__file__).with_name("biome-html.jsonc")

#: Seconds one lint run may take; Biome checks a whole report site in well under one.
_TIMEOUT_S = 60


def assert_valid(paths: Sequence[Path]) -> None:
    """Assert every file in *paths* parses and lints clean, warnings included.

    A warning fails the assertion too: a gate that only fails on errors lets
    borderline constructs pile up until they become the errors.
    """
    import pytest

    if not paths:
        return
    biome = shutil.which("biome")
    if biome is None:
        pytest.skip(
            "SKIPPED-biome: biome not on PATH; HTML lint not run "
            "(install with 'make biome'; CI installs it)"
        )
    result = subprocess.run(
        [
            biome,
            "lint",
            f"--config-path={_CONFIG}",
            "--error-on-warnings",
            "--max-diagnostics=none",
            "--colors=off",
            *[str(path) for path in paths],
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_TIMEOUT_S,
        check=False,
    )
    report = result.stdout + result.stderr
    assert result.returncode == 0, f"biome exited {result.returncode}:\n{report}"
