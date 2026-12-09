"""Run a script under several ``PYTHONHASHSEED`` values: a set's iteration order differs between them.

A result that must not depend on a set's order is compared across the children's stdout.  Each child imports
this checkout's ``src`` and the ``tests`` helpers, and reads *stdin*.
"""

from __future__ import annotations

import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

#: Seeds 1 to 6. Over 200 random two-string sets, seeds 1 to 3 iterated 49 of them in one
#: order (a set-order bug in those tests stays hidden); seeds 1 to 6 did so for 6.
HASH_SEEDS = ("1", "2", "3", "4", "5", "6")

_TESTS = Path(__file__).resolve().parent


def _run_seed(script: str, stdin: str, seed: str, pythonpath: str) -> str:
    return subprocess.run(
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
            "PYTHONPATH": pythonpath,
        },
    ).stdout


def outputs_under_hash_seeds(script: str, stdin: str = "") -> list[str]:
    """*script*'s stdout from a child Python per seed in :data:`HASH_SEEDS`."""
    pythonpath = os.pathsep.join([str(_TESTS.parent / "src"), str(_TESTS)])
    with ThreadPoolExecutor(max_workers=len(HASH_SEEDS)) as pool:
        return list(pool.map(lambda seed: _run_seed(script, stdin, seed, pythonpath), HASH_SEEDS))
