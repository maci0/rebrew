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

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from rebrew.binary.fingerprints import rich_header_bytes_from_parts

if TYPE_CHECKING:  # avoids importing atheris in the ordinary pytest run
    from fuzz_rich_header import run_one_input as _run_one_input
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    _spec = importlib.util.spec_from_file_location(
        "fuzz_rich_header", Path(__file__).with_name("fuzz_rich_header.py")
    )
    assert _spec is not None and _spec.loader is not None
    _fuzz_module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_fuzz_module)
    _run_one_input = _fuzz_module.run_one_input


def _drive(data: bytes) -> None:
    """Drive the shared harness body (typed for mypy, plain at runtime)."""
    _run_one_input(data)


_SEEDS = tuple(sorted((Path(__file__).parent / "fixtures" / "rich_header").glob("*")))
_MARKER = b"Rich"
_DANS = b"DanS"
_UINT32 = (1 << 32) - 1
_PADDING_BYTES = 12

_key = st.integers(min_value=0, max_value=_UINT32)
_entry = st.tuples(st.integers(min_value=0, max_value=_UINT32), st.integers(0, _UINT32))
_entries = st.lists(_entry, max_size=6)


def _on_disk_rich(key: int, entries: list[tuple[int, int]]) -> bytes:
    """A Rich header as the linker writes it: ``DanS`` and the padding XORed
    with *key* as well (the canonical encoder leaves them as zero bytes)."""
    canonical = rich_header_bytes_from_parts(key, entries)
    head = b"".join(
        (int.from_bytes(canonical[i : i + 4], "little") ^ key).to_bytes(4, "little")
        for i in range(0, 4 + _PADDING_BYTES, 4)
    )
    return head + canonical[4 + _PADDING_BYTES :]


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
    return prefix + _on_disk_rich(draw(_key), draw(_entries))


@st.composite
def _mutated_seeds(draw: st.DrawFn) -> bytes:
    """A committed seed with drawn byte patches and optional truncation."""
    seed = draw(st.sampled_from(_SEEDS)).read_bytes()
    data = bytearray(seed)
    patches = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=len(data) - 1),
                st.binary(min_size=1, max_size=4),
            ),
            max_size=10,
        )
    )
    for offset, chunk in patches:
        data[offset : offset + len(chunk)] = chunk
    if draw(st.booleans()):
        data = data[: draw(st.integers(min_value=0, max_value=len(data)))]
    return bytes(data)


@settings(max_examples=100, deadline=None)
@given(_mutated_seeds())
def test_mutated_seeds(data: bytes) -> None:  # type: ignore[misc]
    """Mutated seeds: clean decline or a re-encodable fixed point."""
    _drive(data)


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=1024), _stub())
def test_arbitrary_and_stub_shapes(noise: bytes, stub: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes and on-disk stubs: never raise, fixed point holds."""
    _drive(noise)
    _drive(stub)


@settings(max_examples=100, deadline=None)
@given(_key, _entries)
def test_encoded_headers_round_trip(key: int, entries: list[tuple[int, int]]) -> None:  # type: ignore[misc]
    """Encoded headers decode back to their parts (marker-free entries)."""
    # A header with no pairs has an empty entry block, which the decoder
    # declines: it only reports a Rich header that carries at least one
    # comp_id/count pair.
    assume(entries)
    blob = _on_disk_rich(key, entries)
    # A pair whose XORed bytes spell the marker makes the decoder's forward
    # search land inside the entry list, which is a decoder limitation, not
    # the round trip under test.
    assume(_MARKER not in blob[4 + _PADDING_BYTES : -8])
    _drive(blob)


def test_seed_corpus_passes() -> None:
    """Every committed seed runs clean through the harness."""
    corpus = Path(__file__).parent / "fixtures" / "rich_header"
    seeds = sorted(corpus.glob("*"))
    assert seeds, "rich_header seed corpus must not be empty"
    for seed in seeds:
        _drive(seed.read_bytes())
