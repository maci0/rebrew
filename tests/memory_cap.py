"""Shared helper: an address-space cap for tests that feed forged size fields.

A reader that sizes a buffer from a forged header field asks for gigabytes.
Under :func:`address_space_cap` that request fails inside the test as
``MemoryError`` instead of growing the worker until the kernel OOM-kills it,
along with whatever else shares the host's memory cgroup.  The cap is the
process's current mapping plus a headroom, so it holds in a worker that has
already loaded the suite's libraries, and the previous limit is restored on
exit.  Linux only: the current mapping is read from ``/proc/self/statm``.

Imports from a tests/ file work because pytest inserts the test directory into
``sys.path``.
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path
lazy from collections.abc import Generator

try:
    import resource
except ImportError:  # Windows: no RLIMIT_AS; the cap is a no-op there.
    resource = None  # type: ignore[assignment]

#: Address space a capped block may map beyond what the process already maps.
#: The forged-header cases parse files of a few KiB; a regression asks for GiBs.
CAP_HEADROOM_BYTES = 512 * 1024 * 1024


@contextlib.contextmanager
def address_space_cap(headroom: int = CAP_HEADROOM_BYTES) -> Generator[None]:
    """Lower ``RLIMIT_AS`` to the current mapping plus *headroom* for the block.

    Hosts without ``resource`` (Windows) or ``/proc`` (macOS) cannot cap
    this way; the context then yields uncapped rather than failing import
    or collection. The forged-size cases still assert their parsers raise.
    """
    if resource is None or sys.platform == "darwin" or not Path("/proc/self/statm").exists():
        yield
        return
    # Bool is an int subclass: True would set headroom to 1 byte and OOM the
    # test body. A negative headroom pulls the soft limit below the mapping.
    if type(headroom) is not int or headroom < 0:
        headroom = CAP_HEADROOM_BYTES
    soft, hard = resource.getrlimit(resource.RLIMIT_AS)
    mapped = (
        int(Path("/proc/self/statm").read_text(encoding="utf-8").split()[0])
        * resource.getpagesize()
    )
    # Never raise an existing, tighter limit (a run under `prlimit --as`).
    cap = min(
        [mapped + headroom] + [limit for limit in (soft, hard) if limit != resource.RLIM_INFINITY]
    )
    resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
    try:
        yield
    finally:
        resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
