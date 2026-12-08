"""Property drive-through for the residue Atheris harness.

Same harness body as ``tests/fuzz_residue.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_residue.py``: the committed ref/built image pair
with drawn byte patches and an optional truncation (split at the
midpoint), plus the ``B`` baseline and ``S`` section-walk selectors,
so the shared ``run_one_input`` assertions (``ResidueError`` only,
accepted reports tiling every differing byte exactly once, extents
clipped to the buffer) execute over generated inputs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input
from hypothesis import given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_residue import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_residue")


_FIXTURES = Path(__file__).parent / "fixtures" / "residue"
_SEEDS = (
    (_FIXTURES / "ref.dll").read_bytes(),
    (_FIXTURES / "built.dll").read_bytes(),
)
_BASELINE = (_FIXTURES / "baseline.json").read_bytes()
_MUTATE_SPAN = 1024


def _mutated(seed: bytes, draw: st.DrawFn) -> bytes:
    """*seed* with drawn byte patches and an optional truncation."""
    data = bytearray(seed)
    span = min(_MUTATE_SPAN, len(data)) or 1
    patches = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=span - 1), st.binary(min_size=1, max_size=4)
            ),
            max_size=10,
        )
    )
    for offset, chunk in patches:
        data[offset : offset + len(chunk)] = chunk
    if draw(st.booleans()):
        data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
    return bytes(data)


@st.composite
def _mutated_pairs(draw: st.DrawFn) -> bytes:
    """A ref/built pair (midpoint split) with drawn patches/truncation."""
    return _mutated(_SEEDS[0], draw) + _mutated(_SEEDS[1], draw)


@st.composite
def _mutated_selectors(draw: st.DrawFn) -> bytes:
    """A ``B`` baseline or ``S`` section-walk input over a drawn seed."""
    selector = draw(st.sampled_from([b"B", b"S"]))
    if selector == b"B" and draw(st.booleans()):
        return b"B" + _mutated(_BASELINE, draw)
    return selector + _mutated(draw(st.sampled_from(_SEEDS)), draw)


@settings(max_examples=50, deadline=None)
@given(_mutated_pairs())
def test_generated_pairs(data: bytes) -> None:  # type: ignore[misc]
    """Mutated pairs: ``ResidueError`` only, accepted reports tile exactly."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(_mutated_selectors())
def test_generated_selectors(data: bytes) -> None:  # type: ignore[misc]
    """Mutated baselines/sections: documented errors, clipped extents."""
    _run_one_input(data)


@settings(max_examples=50, deadline=None)
@given(st.binary(max_size=1024))
def test_arbitrary_bytes(data: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes: never raise beyond ``ResidueError``/decode paths."""
    _run_one_input(data)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness (each view)."""
    for seed in _SEEDS:
        assert seed, "residue seed corpus must not be empty"
    _run_one_input(b"".join(_SEEDS))
    _run_one_input(b"B" + _BASELINE)
    _run_one_input(b"S" + _SEEDS[0])
    _run_one_input(b"S" + _SEEDS[1])
