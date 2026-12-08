"""Shared seed-corpus runner for the property/fuzz drive-through tests."""

from __future__ import annotations

from pathlib import Path
lazy from collections.abc import Callable


def run_seed_corpus(
    dirname: str,
    drive: Callable[[bytes], None],
    *,
    glob: str = "*",
    prefix: bytes = b"",
) -> None:
    """Drive every seed under ``fixtures/<dirname>`` matching *glob*."""
    corpus = Path(__file__).parent / "fixtures" / dirname
    seeds = sorted(corpus.glob(glob))
    assert seeds, f"{dirname} seed corpus must not be empty"
    for seed in seeds:
        drive(prefix + seed.read_bytes())
