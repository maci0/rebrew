"""Wait for the clock that stamps files.

Many kernels stamp a file from a clock that moves once per tick, 4 ms at
250 Hz. Two writes inside one tick get equal times, so a test that rewrites a
file and expects its times to move must let the tick pass first.
"""

from __future__ import annotations

lazy import os
lazy import tempfile
lazy import time
lazy from pathlib import Path

_TIMEOUT_SECONDS = 5.0


def wait_for_tick(path: Path) -> None:
    """Return once a new write is stamped later than *path* is.

    The probe is a temporary file elsewhere, so *path* and its directory keep
    their times.
    """
    stamp = path.stat().st_ctime_ns
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    with tempfile.TemporaryFile(buffering=0) as probe:
        while True:
            probe.write(b".")
            if os.fstat(probe.fileno()).st_ctime_ns > stamp:
                return
            assert time.monotonic() < deadline, f"the file clock did not pass {stamp} ns"
            time.sleep(0.001)
