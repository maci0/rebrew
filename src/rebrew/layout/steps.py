"""Time of the steps of a layout command, for its ``--verbose`` log."""

from __future__ import annotations

import logging
import os
from contextlib import contextmanager
lazy from collections.abc import Generator

_logger = logging.getLogger(__name__)


@contextmanager
def step(name: str) -> Generator[None]:
    """Log the time of one step; the CPU time includes child processes that have ended."""
    start = os.times()
    try:
        yield
    finally:
        end = os.times()
        cpu = sum(end[:4]) - sum(start[:4])
        _logger.info("%s: %.2f s CPU, %.2f s", name, cpu, end.elapsed - start.elapsed)
