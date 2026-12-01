"""Run a script under several ``PYTHONHASHSEED`` values: a set's iteration order differs between them.

A result that must not depend on a set's order is compared across the children's stdout.  Each child imports
this checkout's ``src`` and the ``tests`` helpers, and reads *stdin*.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

#: Seeds that order small sets of strings differently from one another.
HASH_SEEDS = ("1", "2", "3", "4", "5", "6")

_TESTS = Path(__file__).resolve().parent


def outputs_under_hash_seeds(script: str, stdin: str = "") -> list[str]:
    """*script*'s stdout from a child Python per seed in :data:`HASH_SEEDS`."""
    return [
        subprocess.run(
            [sys.executable, "-c", script],
            input=stdin,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=True,
            timeout=120,
            env={
                **os.environ,
                "PYTHONHASHSEED": seed,
                "PYTHONPATH": os.pathsep.join([str(_TESTS.parent / "src"), str(_TESTS)]),
            },
        ).stdout
        for seed in HASH_SEEDS
    ]
