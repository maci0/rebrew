"""One child pytest run under the suite's configuration, shared by the tests that inspect such a run.

The child starts a second of imports, so the session runs it once: :data:`_PROBES` holds one probe file per
fact, and each caller reads its own part of the :class:`ProbeRun`.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

from session_cache import build_once
lazy import pytest

ROOT = Path(__file__).resolve().parents[1]
#: Fails a wedged child instead of hanging the suite; a healthy run takes about 2 s.
_HANG_BOUND_SECONDS = 180

_PROBES = {
    # The names keep the CLI run first: the check is about the test after it.
    "test_log_isolation.py": """\
import logging

from rebrew.cli import configure_logging


def test_a_cli_run_configures_logging():
    configure_logging()


def test_b_caplog_keeps_the_logged_path(caplog):
    logging.getLogger("probe").warning("cannot read %s", "/home/someone/x.bin")
    assert "/home/someone/x.bin" in caplog.text
""",
    "test_color.py": """\
from typer.testing import CliRunner

from rebrew import __version__
from rebrew.app.main import app


def test_version_is_one_word():
    result = CliRunner().invoke(app, ["--version"])
    assert result.exit_code == 0
    assert __version__ in result.output
    assert "\\x1b[" not in result.output


def test_unknown_skill_is_plain():
    result = CliRunner().invoke(app, ["skills", "show", "no-such-skill"])
    assert result.exit_code != 0
    assert "no-such-skill" in result.output
    assert "\\x1b[" not in result.output
""",
    "test_holds_lief.py": """\
import lief

HELD = lief.ELF.ARCH.MIPS


def test_nothing():
    pass
""",
}


class ProbeRun(NamedTuple):
    returncode: int
    stdout: str
    stderr: str
    #: The names of the tests that passed.
    passed: list[str]
    junit: str


def probe_run(tmp_path_factory: pytest.TempPathFactory) -> ProbeRun:
    """The session's probe run: ``FORCE_COLOR`` and ``GITHUB_ACTIONS`` set, no recipe-level color guards."""
    _directory, result = build_once(tmp_path_factory, "suite-probe", _run)
    return ProbeRun(*result)


def _run(directory: Path) -> tuple[int, str, str, list[str], str]:
    for name, text in _PROBES.items():
        (directory / name).write_text(text, encoding="utf-8")
    env = {**os.environ, "FORCE_COLOR": "1", "GITHUB_ACTIONS": "true"}
    for key in ("NO_COLOR", "TERM", "_TYPER_FORCE_DISABLE_TERMINAL", "PYTEST_XDIST_WORKER"):
        env.pop(key, None)
    record = directory / "junit.xml"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "--tb=short",
            "-p",
            "no:cacheprovider",
            "-c",
            str(ROOT / "pyproject.toml"),
            "--rootdir",
            str(ROOT),
            f"--basetemp={directory / 'base'}",
            f"--junitxml={record}",
            *(str(directory / name) for name in _PROBES),
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=_HANG_BOUND_SECONDS,
        check=False,
    )
    junit = record.read_text(encoding="utf-8") if record.is_file() else ""
    # A testcase element without children passed.
    passed = re.findall(r'<testcase [^>]*name="([^"]+)" time="[^"]*" />', junit)
    return result.returncode, result.stdout, result.stderr, passed, junit
