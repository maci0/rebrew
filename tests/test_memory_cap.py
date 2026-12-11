"""Guards for :func:`memory_cap.address_space_cap` headroom arithmetic."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from memory_cap import CAP_HEADROOM_BYTES, address_space_cap

pytestmark = pytest.mark.skipif(
    sys.platform == "darwin" or not Path("/proc/self/statm").exists(),
    reason="RLIMIT_AS cap needs Linux /proc",
)


def _expected_cap(mapped: int, soft: int, hard: int) -> int:
    import resource

    return min(
        [mapped + CAP_HEADROOM_BYTES]
        + [limit for limit in (soft, hard) if limit != resource.RLIM_INFINITY]
    )


def test_bool_headroom_does_not_clamp_to_one_byte() -> None:
    """``True`` is an int subclass; headroom=1 would OOM ordinary allocations."""
    try:
        import resource
    except ImportError:
        pytest.skip("no resource module")

    soft_before, hard = resource.getrlimit(resource.RLIMIT_AS)
    mapped = (
        int(Path("/proc/self/statm").read_text(encoding="utf-8").split()[0])
        * resource.getpagesize()
    )
    with address_space_cap(True):  # type: ignore[arg-type]
        soft, _ = resource.getrlimit(resource.RLIMIT_AS)
        assert soft == _expected_cap(mapped, soft_before, hard)
        assert soft != mapped + 1
    assert resource.getrlimit(resource.RLIMIT_AS) == (soft_before, hard)


def test_negative_headroom_falls_back_to_default() -> None:
    """A negative headroom must not pull the soft limit below the mapping."""
    try:
        import resource
    except ImportError:
        pytest.skip("no resource module")

    soft_before, hard = resource.getrlimit(resource.RLIMIT_AS)
    mapped = (
        int(Path("/proc/self/statm").read_text(encoding="utf-8").split()[0])
        * resource.getpagesize()
    )
    with address_space_cap(-1):
        soft, _ = resource.getrlimit(resource.RLIMIT_AS)
        assert soft >= mapped
        assert soft == _expected_cap(mapped, soft_before, hard)
    assert resource.getrlimit(resource.RLIMIT_AS) == (soft_before, hard)
