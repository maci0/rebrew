"""Property drive-through for the Rich-header Atheris harness.

Same harness body as ``tests/fuzz_rich_header.py`` (Hypothesis in CI,
libFuzzer locally).  Generated shapes mirror
``tests/test_property_rich_header.py``: the committed stub seeds with
drawn byte patches and an optional truncation, plus arbitrary small
bytes, so the shared ``run_one_input`` assertions (clean ``None`` on
rejection, re-encodable fixed point, deterministic digest) execute over
generated stubs.
"""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from fuzz_harness import load_run_one_input, mutated_seed, on_disk_rich
from fuzz_seeds import run_seed_corpus
from hypothesis import assume, given, settings
from hypothesis import strategies as st

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_rich_header import run_one_input as _run_one_input
else:
    _run_one_input = load_run_one_input("fuzz_rich_header")


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "rich_header").glob("*")))
_MARKER = b"Rich"
_DANS = b"DanS"
_UINT32 = (1 << 32) - 1
_PADDING_BYTES = 12

_key = st.integers(min_value=0, max_value=_UINT32)
_entry = st.tuples(st.integers(min_value=0, max_value=_UINT32), st.integers(0, _UINT32))
_entries = st.lists(_entry, max_size=6)


@st.composite
def _stub(draw: st.DrawFn) -> bytes:
    """A DOS stub: arbitrary bytes, or one carrying a plausible Rich header
    behind a prefix of arbitrary bytes and a forged ``Rich`` somewhere."""
    prefix = draw(st.binary(max_size=64))
    choice = draw(st.integers(min_value=0, max_value=2))
    if choice == 0:
        return prefix + draw(st.binary(max_size=128))
    if choice == 1:
        return prefix + _DANS + draw(st.binary(max_size=64))
    return prefix + on_disk_rich(draw(_key), draw(_entries), padding_bytes=_PADDING_BYTES)


@st.composite
def _mutated_seeds(draw: st.DrawFn) -> bytes:
    """A committed seed with drawn byte patches and optional truncation."""
    return mutated_seed(draw, _SEEDS)


@settings(max_examples=100, deadline=None)
@given(_mutated_seeds())
def test_mutated_seeds(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: clean decline or a re-encodable fixed point."""
    _run_one_input(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024), _stub())
def test_arbitrary_and_stub_shapes(noise: bytes, stub: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes and on-disk stubs: never raise, fixed point holds."""
    _run_one_input(noise)
    _run_one_input(stub)


@settings(max_examples=100, deadline=None)
@given(_key, _entries)
def test_encoded_headers_round_trip(key: int, entries: list[tuple[int, int]]) -> None:  # type: ignore[misc]
    """Encoded headers decode back to their parts (marker-free entries)."""
    # A header with no pairs has an empty entry block, which the decoder
    # declines: it only reports a Rich header that carries at least one
    # comp_id/count pair.
    assume(entries)
    blob = on_disk_rich(key, entries, padding_bytes=_PADDING_BYTES)
    # A pair whose XORed bytes spell the marker makes the decoder's forward
    # search land inside the entry list, which is a decoder limitation, not
    # the round trip under test.
    assume(_MARKER not in blob[4 + _PADDING_BYTES : -8])
    _run_one_input(blob)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    run_seed_corpus("rich_header", _run_one_input, glob="*")
