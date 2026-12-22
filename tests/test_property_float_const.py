"""Property-based tests for ``find_float_consts``, used by ``rebrew binary analyze``.

The scanner runs over raw code buffers taken from a target binary the user
pointed the CLI at, so its instruction bytes, operand displacements, and
section spans are untrusted.  The properties below hold the scanner to its
documented contract: a constant lies wholly inside one read-only region, its
size follows its opcode, a short read from the image reader skips instead of
raising, and each address is yielded once.
"""

from __future__ import annotations

import math
import struct
lazy from collections.abc import Callable

from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.binary.analysis import capstone_for
from rebrew.c_syntax.float_const import (
    FLOAT_OPCODES,
    find_float_consts,
    find_float_instructions_in_buffer,
)

#: Bounds that keep the disassembler workload bounded: x86 is variable length,
#: so an unbounded buffer would make the run time a function of the example
#: count rather than of the code under test.
_MAX_BUFFER = 512
_BASE_VA = 0x00401000
_CONST_VA = 0x00402000
_CONST_SPAN = 0x200


#: Absolute disp32 operands for FLD (D9 05 / DD 05) and FST (D9 15 / DD 15).
#: D9 addresses a 32-bit float and DD a 64-bit float. Planting these forms
#: in random buffers makes valid references common enough to exercise.
_FLOAT_OPCODES = (b"\xd9\x05", b"\xd9\x15", b"\xdd\x05", b"\xdd\x15")


@st.composite
def _code_region(draw: st.DrawFn) -> tuple[int, bytes]:
    """A code buffer that sometimes carries a real float reference."""
    noise = draw(st.binary(max_size=_MAX_BUFFER))
    if draw(st.booleans()):
        target = _CONST_VA + draw(st.integers(min_value=0, max_value=_CONST_SPAN - 8))
        insn = draw(st.sampled_from(_FLOAT_OPCODES)) + struct.pack("<I", target)
        noise = insn + noise if draw(st.booleans()) else noise + insn
    return _BASE_VA + draw(st.integers(min_value=0, max_value=0x1000)), noise


_CODE_REGIONS = st.lists(_code_region(), max_size=2)
_CONST_REGIONS = st.lists(
    st.tuples(
        st.integers(min_value=0, max_value=0x400),
        st.integers(min_value=0, max_value=0x400),
    ),
    max_size=2,
)


@st.composite
def _image(draw: st.DrawFn) -> tuple[list[tuple[int, bytes]], list[tuple[int, int]], bool]:
    """Drawn code regions, const regions, and a short-read toggle."""
    regions = draw(_CODE_REGIONS)
    consts = draw(_CONST_REGIONS)
    return regions, consts, draw(st.booleans())


def _reader(short: bool) -> Callable[[int, int], bytes]:
    """An image reader that serves a fixed image, optionally truncating."""
    image = bytes(range(256)) * 4

    def read_at(va: int, size: int) -> bytes:
        if va < 0 or size < 0:
            return b""
        offset = va - _CONST_VA
        if offset < 0 or offset >= len(image):
            return b""
        chunk = image[offset : offset + size]
        return chunk[:1] if short and len(chunk) == size else chunk

    return read_at


@settings(max_examples=100, deadline=None)
@given(_image())
def test_find_float_consts_yields_invariants(  # type: ignore[misc]
    sample: tuple[list[tuple[int, bytes]], list[tuple[int, int]], bool],
) -> None:
    regions, spans, short = sample
    code_regions = [(_BASE_VA + va, data) for va, data in regions if data]
    const_regions = [(_CONST_VA + start, _CONST_VA + start + length) for start, length in spans]

    consts = list(find_float_consts(code_regions, const_regions, _reader(short)))

    seen: set[int] = set()
    for const in consts:
        assert const.size in (4, 8)
        assert const.address not in seen, "the same constant was yielded twice"
        seen.add(const.address)
        assert any(
            start <= const.address and const.address + const.size <= end
            for start, end in const_regions
        ), "constant outside every const region"
        assert isinstance(const.value, float)
        # A single-precision yield must round-trip through the same <f read.
        fmt = "<f" if const.size == 4 else "<d"
        expected = struct.unpack(fmt, struct.pack(fmt, const.value))[0]
        if math.isnan(expected) or math.isnan(const.value):
            # NaN is never equal to itself, and a NaN bit pattern in the bytes
            # is a constant the extractor must still report (0x7FC00000 in a
            # float pool is data, not padding): compare by kind, not by ==.
            assert math.isnan(expected) and math.isnan(const.value)
        else:
            assert expected == const.value


@settings(max_examples=100, deadline=None)
@given(st.binary(max_size=_MAX_BUFFER), st.binary(min_size=1, max_size=8))
def test_find_float_consts_truncated_reader_yields_nothing(code: bytes, image: bytes) -> None:  # type: ignore[misc]
    """A reader that never returns the full ``size`` yields nothing, never raises."""
    consts = list(
        find_float_consts([(_BASE_VA, code)], [(0, 0x1000)], lambda va, size: image[: size - 1])
    )
    assert consts == []


@settings(max_examples=200, deadline=None)
@given(
    st.lists(
        st.one_of(
            st.binary(max_size=12),
            st.builds(
                lambda opcode, tail: bytes(opcode) + tail,
                st.sampled_from(sorted(FLOAT_OPCODES)),
                st.binary(min_size=4, max_size=6),
            ),
        ),
        max_size=12,
    ).map(b"".join)
)
def test_float_scan_equals_a_fully_detailed_decode(code: bytes) -> None:  # type: ignore[misc]
    expected = []
    for insn in capstone_for().disasm(code, _BASE_VA):
        found = list(find_float_instructions_in_buffer(bytes(insn.bytes), insn.address))
        expected.extend(found[:1])
    assert list(find_float_instructions_in_buffer(code, _BASE_VA)) == expected
