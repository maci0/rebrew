"""Property drive-through for the NE-segment-loader Atheris harness.

Same harness body as ``tests/fuzz_ne_segment_loader.py`` (Hypothesis
in CI, libFuzzer locally).  Generated shapes mirror
``tests/test_property_ne_slice.py``: the committed
``ne_segment_loader/segment_calls.exe`` seed under drawn byte patches
and an optional truncation, plus arbitrary small bytes, so the shared
``run_one_input`` assertions (``NeParseError`` only, accepted segments
keep file geometry, uncovered bytes untouched, re-load pair) execute
over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_strategy
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_ne_segment_loader import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_ne_segment_loader")


_SEED = (
    Path(__file__).parent / "fixtures" / "ne_segment_loader" / "segment_calls.exe"
).read_bytes()
_MUTATE_SPAN = 1024


_mutated_images = mutated_strategy([_SEED], _MUTATE_SPAN)


@settings(max_examples=50, deadline=None)
@given(_mutated_images())
def test_generated_images(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: ``NeParseError`` only, accepted segments consistent."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: loader fails documented or keeps geometry."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """The committed seed runs clean through the harness."""
    assert _SEED, "segment_calls.exe seed must not be empty"
    _run_one_input(_SEED)
