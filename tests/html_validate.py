"""Validate the dashboard shell and generated reports with W3C Nu.

Invalid nesting can change the document tree browsers expose to assistive
technology.
Tests skip when the ``vnu`` launcher is absent from PATH.
"""

from __future__ import annotations

import shutil
import subprocess
lazy from collections.abc import Sequence
lazy from pathlib import Path

#: Seconds one validation run may take.  A cold JVM start is a second or two;
#: a run over a whole report site is a handful.
_TIMEOUT_S = 180


def assert_valid(paths: Sequence[Path]) -> None:
    """Assert every file in *paths* is error- and warning-free HTML/CSS.

    ``--also-check-css`` covers the inline ``<style>`` block both surfaces
    ship, which is where a retuned token lands first.  A warning fails the
    assertion too: a validator that only gates on errors lets the deprecated
    and borderline constructs pile up until they become the errors.
    """
    import pytest

    if not paths:
        return
    vnu = shutil.which("vnu")
    if vnu is None:
        pytest.skip(
            "SKIPPED-vnu: vnu not on PATH; HTML validation not run "
            "(install with 'make vnu'; CI installs it)"
        )
    result = subprocess.run(
        [vnu, "--format", "text", "--also-check-css", *[str(path) for path in paths]],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_TIMEOUT_S,
        check=False,
    )
    report = result.stdout + result.stderr
    # A launcher whose jar was never installed (``make vnu`` not run) exits
    # naming the missing jar, not a validation finding: that is the same
    # unavailable state as a launcher off PATH, so skip instead of failing.
    if "Unable to access jarfile" in report:
        pytest.skip(
            "SKIPPED-vnu: vnu launcher present but its jar is missing; "
            "HTML validation not run (install with 'make vnu'; CI installs it)"
        )
    # The text formatter emits both block headings and file-prefixed diagnostics.
    findings = [
        line
        for line in report.splitlines()
        if line.startswith(("Error:", "Warning:")) or ": error:" in line or ": warning:" in line
    ]
    assert not findings, "vnu reported:\n" + "\n".join(findings)
    assert result.returncode == 0, f"vnu exited {result.returncode}:\n{report}"
