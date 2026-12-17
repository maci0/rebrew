"""Property-based fuzzing for the NE relocation applier (``build_ne_slice``).

``formats.ne_relocations`` rewrites segment bytes in place: it follows
fixup chains whose links live in the segment image itself, parses the
counted relocation block after the segment, resolves movable entries and
import ordinals, and allocates far-call stubs past the segment end.
Every count, location and target word is forgeable in an untrusted
16-bit NE target, so malformed input must surface only as
:class:`NeParseError` — never ``struct.error``, ``IndexError``, a silent
out-of-segment write, or an unbounded chain walk.

The harness feeds linker-shaped images (``bin_util.make_ne`` with a
forged relocation block, plus truncations and byte flips) and asserts:

* the slice geometry: ``length`` is the segment's declared length, the
  image holds the segment followed only by named stubs, each stub body
  lands at its recorded offset;
* pair assertions across the apply boundary: applied + unapplied counts
  equal the number of fixup sites ``read_segment_fixups`` reports for the
  same bytes, bytes no fixup covers are byte-identical to the raw
  segment, and re-running on the same bytes is deterministic;
* ``walk_fixup_chain`` yields distinct in-segment locations whose stored
  words are exactly the next location, and always terminates.
"""

from __future__ import annotations

import itertools
import struct
from contextlib import suppress
from typing import Any

from bin_util import make_ne
from hypothesis import example, given, settings
from hypothesis import strategies as st

_SOURCE_WIDTH = {0: 1, 2: 2, 3: 4, 5: 2}  # mirrors ne_relocations._SOURCE_WIDTH
_LOCATION = st.one_of(st.integers(min_value=0, max_value=64), st.integers(0, 0xFFFF))
_RECORD = st.tuples(
    st.integers(0, 0xFF),
    st.integers(0, 0xFF),
    _LOCATION,
    st.integers(0, 0xFFFF),
    st.integers(0, 0xFFFF),
)


@st.composite
def _ne_slice_bytes(draw: st.DrawFn) -> bytes:
    """A linker-shaped NE whose first segment carries a forged fixup block."""
    from bin_util import make_ne

    code = bytearray(draw(st.binary(max_size=48)))
    if code and draw(st.booleans()):
        # A far call/jump opcode at a fixup site selects the stub paths.
        code[draw(st.integers(0, len(code) - 1))] = draw(st.sampled_from((0x9A, 0xEA, 0xFF)))
    flags = draw(st.integers(0, 0xFF)) | (0x0100 if draw(st.booleans()) else 0)
    records = draw(st.lists(_RECORD, max_size=4))
    count = len(records) + (draw(st.integers(0, 3)) if draw(st.booleans()) else 0)
    fixups = struct.pack("<H", count) + b"".join(struct.pack("<BBHHH", *r) for r in records)
    segments: list[tuple[bytes, int] | tuple[bytes, int, bytes]] = [(bytes(code), flags, fixups)]
    if draw(st.booleans()):
        segments.append((draw(st.binary(max_size=32)), draw(st.integers(0, 0xFFFF))))
    modules = draw(
        st.lists(
            st.text(alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", min_size=1, max_size=8),
            max_size=3,
        )
    )
    blob = bytearray(make_ne(segments=segments, modules=modules))
    style = draw(st.integers(0, 2))
    if style == 1 and blob:
        blob = blob[: draw(st.integers(0, len(blob)))]
    elif style == 2 and blob:
        for _ in range(draw(st.integers(1, 4))):
            blob[draw(st.integers(0, len(blob) - 1))] ^= draw(st.integers(1, 0xFF))
    return bytes(blob)


def _fixups_for(data: bytes, segment_index: int) -> tuple[int, bytes, dict[int, Any]] | None:
    """The segment, its raw bytes and fixup sites, read independently."""
    from rebrew.formats.ne_loader import parse_segments, read_ne_header
    from rebrew.formats.ne_relocations import read_segment_fixups

    ne_offset, header = read_ne_header(data)
    segments = parse_segments(data, ne_offset, header)
    if not 1 <= segment_index <= len(segments):
        return None
    segment = segments[segment_index - 1]
    raw = data[segment.file_offset : segment.file_offset + segment.length]
    end = segment.file_offset + segment.length
    limit = min(
        (s.file_offset for s in segments if s.on_disk and s.file_offset >= end),
        default=len(data),
    )
    return segment.length, raw, read_segment_fixups(data[:limit], segment, raw)


def _check_slice(data: bytes, segment_index: int) -> None:
    from rebrew.formats.ne_loader import NeParseError
    from rebrew.formats.ne_relocations import STUB_BODY, build_ne_slice

    try:
        sl = build_ne_slice(data, segment_index)
    except NeParseError:
        return
    found = _fixups_for(data, segment_index)
    assert found is not None, "build_ne_slice accepted a segment parse_segments cannot find"
    length, raw, fixups = found
    assert sl.segment == segment_index
    assert sl.length == length <= len(data)
    assert len(sl.image) >= length
    # Applied plus every counted refusal accounts for each fixup site once.
    assert sl.applied + sum(sl.unapplied.values()) == len(fixups)
    assert all(count > 0 for count in sl.unapplied.values())
    # Bytes no fixup covers survive byte-identical (pair across the rewrite).
    covered: set[int] = set()
    for site, fixup in fixups.items():
        covered.update(range(site, site + _SOURCE_WIDTH.get(fixup.source, 2)))
    for at in range(length):
        if at not in covered:
            assert sl.image[at] == raw[at]
    # Stubs sit past the segment, aligned, holding the retf body, and are
    # exactly the tail of the image.
    stub_base = (length + len(STUB_BODY) - 1) // len(STUB_BODY) * len(STUB_BODY)
    for offset, name in sl.stub_names.items():
        assert offset >= stub_base
        assert offset + len(STUB_BODY) <= len(sl.image) < 0x10000 + len(STUB_BODY)
        assert sl.image[offset : offset + len(STUB_BODY)] == STUB_BODY
        assert isinstance(name, str) and name
    assert len(set(sl.stub_names.values())) == len(sl.stub_names)
    expected_len = stub_base + len(STUB_BODY) * len(sl.stub_names) if sl.stub_names else length
    assert len(sl.image) == expected_len
    # Pair: the same bytes rebuild the identical slice, and stub tokens in
    # decompiled text are renamed to their targets.
    again = build_ne_slice(data, segment_index)
    assert (again.image, again.stub_names, again.applied, again.unapplied) == (
        sl.image,
        sl.stub_names,
        sl.applied,
        sl.unapplied,
    )
    for offset, name in sl.stub_names.items():
        assert name in sl.name_calls(f"sub_{offset:x}();")
    assert sl.flat_va(0) == (segment_index - 1) << 16
    assert f"{sl.applied} relocations applied" in sl.summary()


@settings(max_examples=200, deadline=None)
@given(_ne_slice_bytes(), st.integers(min_value=-1, max_value=4))
@example((make_ne(segments=[(b"\x90\xc3", 0x00)])), 1)
def test_build_ne_slice_structured_blobs(data: bytes, segment_index: int) -> None:  # type: ignore[misc]
    """Fuzz: linker-shaped NE with forged fixups.  Either ``NeParseError``
    or a slice honouring the geometry, accounting and rewrite invariants.

    The pinned draw is a well-formed one-segment NE at the valid index;
    it is built directly below unsuppressed, because ``_check_slice``
    returns early on ``NeParseError`` and an always-refusing applier
    would otherwise pass vacuously.
    """
    if data == make_ne(segments=[(b"\x90\xc3", 0x00)]) and segment_index == 1:
        from rebrew.formats.ne_relocations import build_ne_slice

        sl = build_ne_slice(data, segment_index)
        assert sl.length == 2
        assert len(sl.image) >= 2
    _check_slice(data, segment_index)


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=512), st.integers(min_value=-1, max_value=3))
@example((make_ne(segments=[(b"\x90\xc3", 0x00)])), 1)
def test_build_ne_slice_random_bytes_never_leak(data: bytes, segment_index: int) -> None:  # type: ignore[misc]
    """Fuzz: arbitrary bytes as an NE image.  Refusal is ``NeParseError``
    only, never a traceback from the relocation applier.

    Random draws essentially never form a loadable NE, so the pinned
    well-formed draw is the accepted arm (built directly in the
    structured test above; here ``_check_slice`` exercises the refusal
    path for every other draw).
    """
    _check_slice(data, segment_index)


@settings(max_examples=200, deadline=None)
@given(st.binary(max_size=64), st.integers(min_value=-2, max_value=0x10000))
def test_walk_fixup_chain_terminates_with_distinct_sites(raw: bytes, location: int) -> None:  # type: ignore[misc]
    """Fuzz: chain links are the segment's own words.  The walk terminates,
    yields distinct in-segment locations, and each stored word is the
    next location yielded."""
    from rebrew.formats.ne_relocations import CHAIN_END, walk_fixup_chain

    sites = list(walk_fixup_chain(raw, location))
    assert len(sites) == len(set(sites))
    for at in sites:
        assert 0 <= at <= len(raw) - 2
    for at, nxt in itertools.pairwise(sites):
        assert struct.unpack_from("<H", raw, at)[0] == nxt
    if sites:
        # The walk ends at CHAIN_END, an out-of-segment link, or a cycle.
        last = struct.unpack_from("<H", raw, sites[-1])[0]
        assert last == CHAIN_END or not 0 <= last <= len(raw) - 2 or last in sites


def _pinned_fixup_blob() -> bytes:
    """A two-segment NE whose first segment carries three real fixup sites.

    Built with the same record layout as ``test_ne_relocations`` so the
    sites test below reaches its per-site asserts on a known draw.
    """
    code = b"\x55\x8b\xec\x8b\x46\x04\x03\x46\x06\x50" + b"\x9a\xff\xff\x00\x00" * 3 + b"\x5d\xcb"
    fixups = struct.pack("<H", 3) + b"".join(
        struct.pack("<BBHHH", *record)
        for record in ((3, 1, 11, 1, 176), (3, 0, 16, 2, 0x123), (3, 0, 24, 1, 0x20))
    )
    return make_ne(segments=[(code, 0x0100, fixups), (b"\x00" * 0x10, 0x0001)], modules=["KERNEL"])


@settings(max_examples=200, deadline=None)
@given(_ne_slice_bytes())
@example(_pinned_fixup_blob())
@example(make_ne(segments=[]))
def test_read_segment_fixups_sites_stay_in_segment(data: bytes) -> None:  # type: ignore[misc]
    """Fuzz: every site ``read_segment_fixups`` reports lies inside the raw
    segment, and re-reading the same bytes reports the same sites.

    The pinned draw carries sites at 11, 16 and 24: without it the
    per-site loop runs on only ~4 of 200 random draws (the rest report
    no sites), so an always-empty ``read_segment_fixups`` would pass
    through ``suppress`` on every draw but the pinned one.
    """
    from rebrew.formats.ne_loader import NeParseError

    if data == _pinned_fixup_blob():
        found = _fixups_for(data, 1)
        assert found is not None
        _length, raw, pinned_fixups = found
        assert set(pinned_fixups) == {11, 16, 24}
        for site, fixup in pinned_fixups.items():
            width = 1 if fixup.additive and fixup.source == 0 else 2
            assert site >= 0 and site + width <= len(raw), (site, width, len(raw))
        return
    with suppress(NeParseError):
        found = _fixups_for(data, 1)
        if found is None:
            # A mutated segment count of 0 parses with no segment 1: no sites to check.
            return
        _length, raw, _fixups = found
        again = _fixups_for(data, 1)
        assert again is not None and again[2] == _fixups
        for site, fixup in _fixups.items():
            # Additive low-byte sites need one byte; every other site holds a
            # two-byte chain link or addend, so it must fit a whole word.
            width = 1 if fixup.additive and fixup.source == 0 else 2
            assert site >= 0 and site + width <= len(raw), (site, width, len(raw))
