"""Property drive-through for the sync-baseline Atheris harness.

Same harness body as ``tests/fuzz_sync_baseline.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror the committed
``sync_baseline`` seeds (current, member-only legacy, damaged) under
drawn byte patches and an optional truncation, plus arbitrary small
bytes, so the shared ``run_one_input`` assertions (``ValueError``
only, foreign-hash discard, non-negative non-bool struct extents,
write/read round trip) execute over generated sidecars.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_sync_baseline import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_sync_baseline")


_FIXTURES = Path(__file__).parent / "fixtures" / "sync_baseline"

#: The committed seed shapes the mutation strategy patches.
_SEEDS = tuple(sorted(_FIXTURES.glob("*")))
_MUTATE_SPAN = max((len(seed.read_bytes()) for seed in _SEEDS), default=1)
_mutated_seeds = mutated_strategy(_SEEDS, _MUTATE_SPAN)


def _with_selector(data: bytes) -> bytes:
    """Draw a selector byte so both hash arguments stay reachable."""
    return bytes([random.Random(data[:4]).randrange(256)]) + data


@settings(max_examples=60, deadline=None)
@given(_mutated_seeds())
@example(b"\x00" + _SEEDS[0].read_bytes())
def test_mutated_seeds_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: damaged sidecars reject, accepted extents stay sane."""
    _run_one_input(_with_selector(data))


@settings(max_examples=60, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: only ``ValueError`` may escape the baseline reader."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    assert _SEEDS, "sync_baseline seeds must not be empty"
    for seed in _SEEDS:
        _run_one_input(b"\x00" + seed.read_bytes())
        _run_one_input(b"\x01" + seed.read_bytes())
