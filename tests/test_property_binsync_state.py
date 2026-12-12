"""Property drive-through for the BinSync-state Atheris harness.

Same harness body as ``tests/fuzz_binsync_state.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_binsync_serial.py`` and ``tests/test_binsync_state.py``:
the committed ``binsync_state`` seeds (one shape per artifact kind)
under drawn byte patches and an optional truncation, plus arbitrary
small bytes, so the shared ``run_one_input`` assertions (``ValueError``
only, nonnegative sizes, re-load pair, manifest keyset) execute over
generated inputs.  Without the ``binsync`` extra the serial-backed
loaders raise their documented ``ValueError`` and the manifest half
still runs, so this twin is green with and without declib.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import example, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_binsync_state import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_binsync_state")


_FIXTURES = Path(__file__).parent / "fixtures" / "binsync_state"

#: The committed seed shapes the mutation strategy patches.
_SEEDS = tuple(sorted(p.read_bytes() for p in _FIXTURES.rglob("*") if p.is_file()))
_MUTATE_SPAN = 1024


def _with_selector(data: bytes) -> bytes:
    """Prefix a drawn slot selector so every artifact kind is reachable."""
    rng = random.Random(data[:4])
    return bytes([rng.randrange(7)]) + data


_mutated_seeds = mutated_strategy(list(_SEEDS), _MUTATE_SPAN)


@settings(max_examples=40, deadline=None)
@given(_mutated_seeds())
@example(_SEEDS[0])
def test_mutated_seeds_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: loaders fail documented or keep nonnegative sizes."""
    _run_one_input(_with_selector(data))


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes_keep_the_documented_verdict_shape(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: only ``ValueError`` may escape the loaders."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    assert _SEEDS, "binsync_state seeds must not be empty"
    for seed in _SEEDS:
        _run_one_input(b"\x00" + seed)
