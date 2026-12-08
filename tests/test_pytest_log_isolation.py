"""A CLI run's logging setup must not leak into the next test's ``caplog``."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
#: Fails a wedged child pytest instead of hanging the suite; a healthy run takes about 2 s.
_CHILD_HANG_BOUND_SECONDS = 120

_PROBE = """\
import logging

from rebrew.cli import configure_logging


def test_a_cli_run_configures_logging():
    configure_logging()


def test_b_caplog_keeps_the_logged_path(caplog):
    logging.getLogger("probe").warning("cannot read %s", "/home/someone/x.bin")
    assert "/home/someone/x.bin" in caplog.text
"""


def test_configure_logging_formatter_does_not_outlive_its_test(tmp_path: Path) -> None:
    """``configure_logging`` swaps every root handler's formatter for the redacting one.

    pytest's capture handlers live for the whole session, so the swap made by
    one CLI test used to redact ``/home/<user>`` out of every later test's
    ``caplog.text`` on that worker: four suite tests failed whenever TMPDIR sat
    under a home directory. The suite plugin restores the handlers after each test.
    """
    probe = tmp_path / "test_probe.py"
    probe.write_text(_PROBE, encoding="utf-8")
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-c",
            str(_ROOT / "pyproject.toml"),
            "--rootdir",
            str(_ROOT),
            str(probe),
        ],
        capture_output=True,
        text=True,
        timeout=_CHILD_HANG_BOUND_SECONDS,
        cwd=_ROOT,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "2 passed" in result.stdout, result.stdout
