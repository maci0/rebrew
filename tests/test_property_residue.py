"""Hypothesis fuzz for the residue image parsers (untrusted PE bytes).

``rebrew.buildsys.residue`` reads the built image and the reference target byte for
byte, so every field it takes from the PE header (section count, raw pointers,
raw sizes, virtual sizes) is attacker-controlled when the input is not the
image the toolchain produced.  These targets assert the invariants that make
the reader safe: a non-PE raises the module's own error, a parsed section
table never claims bytes outside the buffer, and a report is only produced
when there is a ``.text`` extent to compare.
"""

from __future__ import annotations

import bisect
import struct

import pytest
from hypothesis import assume, example, given, settings
from hypothesis import strategies as st

from rebrew.buildsys.residue import (
    ResidueError,
    _name_column,
    _section_diffs,
    _sections,
    layout_map_gate_note,
    residue_report,
)


def _pe_image(sections: list[tuple[str, int, int, int, int]], total: int = 0x400) -> bytes:
    """Build a minimal PE carrying *sections* as (name, va, vsize, raw_size, raw_ptr)."""
    raw = bytearray(total)
    raw[0:2] = b"MZ"
    raw[0x3C:0x40] = struct.pack("<I", 0x80)
    raw[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<H", raw, 0x80 + 6, len(sections))
    struct.pack_into("<H", raw, 0x80 + 20, 0xE0)
    off = 0x80 + 24 + 0xE0
    for index, (name, va, vsize, raw_size, raw_ptr) in enumerate(sections):
        entry = off + index * 40
        raw[entry : entry + 8] = name.encode("latin1").ljust(8, b"\0")[:8]
        struct.pack_into("<IIII", raw, entry + 8, vsize, va, raw_size, raw_ptr)
    return bytes(raw)


def _text_pe(body: bytes, raw_ptr: int = 0x200, raw_size: int | None = None) -> bytes:
    return _pe_image(
        [
            (".text", 0x1000, len(body), len(body) if raw_size is None else raw_size, raw_ptr),
            (".data", 0x2000, 0, 0, 0),
        ],
        total=max(0x400, raw_ptr + len(body)),
    )


def _text_image(body: bytes) -> bytes:
    """A minimal PE whose .text raw bytes are *body*."""
    image = _text_pe(body)
    return image[:0x200] + body + image[0x200 + len(body) :]


def _mutate(blob: bytes, noise: bytes) -> bytes:
    data = bytearray(blob)
    for index, value in enumerate(noise):
        data[(value * 7 + index * 13) % len(data)] ^= value or 1
    return bytes(data)


@given(st.binary(max_size=512))
@settings(max_examples=300, deadline=None)
# Pin a parseable PE: random bytes essentially never carry a valid section
# table, so without this example the bounds loop below asserts nothing and
# a _sections returning {} for every input would pass unseen.
@example(_text_pe(b"\x90" * 16))
def test_sections_rejects_or_bounds_arbitrary_bytes(blob: bytes) -> None:  # type: ignore[misc]
    """Arbitrary bytes into ``_sections`` raise ``ResidueError`` or return a
    table whose extents lie inside the buffer -- never struct.error,
    IndexError, or a section pointing past the end of the image."""
    try:
        sections = _sections(blob)
    except ResidueError:
        return
    for name, (_va, _vsize, raw_ptr, raw_size) in sections.items():
        assert raw_size > 0, name
        assert 0 <= raw_ptr < len(blob), name
        assert raw_ptr + raw_size <= len(blob), name


@given(
    st.binary(max_size=64),
    st.lists(
        st.tuples(
            st.integers(min_value=-0x10000, max_value=0x10000),
            st.integers(min_value=-0x10000, max_value=0x10000),
        ),
        min_size=1,
        max_size=6,
    ),
)
@settings(max_examples=200, deadline=None)
def test_residue_report_bounds_hostile_section_geometry(  # type: ignore[misc]
    body: bytes, geometry: list[tuple[int, int]]
) -> None:
    """Section extents that point outside the image (negative, past EOF, huge)
    must be clipped, and the reported text span must stay in bounds."""
    ref_body = body or b"\x01"
    raw_size, raw_ptr = geometry[0]
    reference = _text_pe(ref_body, raw_ptr=0x200, raw_size=raw_size & 0xFFFF)
    built = _text_pe(bytes(reference[0x200 : 0x200 + len(ref_body)]))
    try:
        report = residue_report(built, reference, [], 0)
    except ResidueError:
        return
    assert 0 <= report["text_size"] <= len(ref_body)
    assert report["text_differing"] <= report["text_size"]
    assert 0.0 <= report["text_percent"] <= 100.0
    assert sum(f["bytes"] for f in report["functions"]) == report["text_differing"]


@given(st.binary(max_size=48), st.binary(max_size=48))
@settings(max_examples=150, deadline=None)
def test_residue_report_rejects_malformed_images(ref_body: bytes, built_body: bytes) -> None:  # type: ignore[misc]
    """Two fuzzed images either both parse and report, or fail loudly with
    ``ResidueError`` -- a truncated or headerless image is never reported as a
    clean zero residue."""
    noise = ref_body + built_body
    reference = _mutate(_text_pe(ref_body or b"\x01"), noise)
    built = _mutate(_text_pe(built_body or b"\x02"), noise)
    assume(reference or built)
    try:
        report = residue_report(built, reference, [], 0)
    except ResidueError:
        return
    # A surviving report must be a measurement, not a clean zero: both sides
    # carry .text (a missing one raises above), the sections dict names it,
    # and text_percent is floor_pct(differing, size) -- a regression that
    # dropped the .text check would report text_size 0 here and pass a
    # bare ``>= 0``.
    assert report["text_size"] > 0
    assert report["text_differing"] <= report["text_size"]
    # floor_pct(differing, size, 2): exact integer floor to 2 decimals.
    assert (
        report["text_percent"]
        == ((100 * report["text_differing"] * 100) // report["text_size"]) / 100
    )
    assert ".text" in report["sections"]


def test_residue_report_requires_text_on_both_sides() -> None:
    """A PE with no .text is a measurement error, not a zero residue."""
    image = _pe_image([(".data", 0x1000, 0x10, 0x10, 0x200)])
    with pytest.raises(ResidueError):
        residue_report(image, image, [], 0)


def test_sections_clips_extent_past_eof() -> None:
    """A raw size reaching past the end of the file is truncated, not trusted."""
    image = _pe_image([(".text", 0x1000, 0x100, 0x4000, 0x200)], total=0x400)
    sections = _sections(image)
    assert sections[".text"][3] == 0x400 - 0x200


def test_residue_report_stops_at_the_raw_size_not_the_virtual_size() -> None:
    """A .text whose virtual size exceeds its raw size compares only raw bytes.

    The indices run from ``pointer_to_raw_data``, so a virtual tail past
    ``SizeOfRawData`` would otherwise read the next section's file bytes and
    report them as ``.text`` residue: a reference whose ``.text`` holds 0x10
    bytes of code at raw 0x200 and a 0x20-byte ``.rdata`` at 0x210, against a
    built image with the same 0x10 code bytes, must report 0 differing, not
    the whole of ``.rdata``.
    """
    reference = _pe_image(
        [
            (".text", 0x1000, 0x100, 0x10, 0x200),  # vsize 0x100 > raw size 0x10
            (".rdata", 0x2000, 0x20, 0x20, 0x210),
        ]
    )
    body = b"\x01" * 0x10
    built = _pe_image([(".text", 0x1000, 0x100, 0x10, 0x200)])
    built = built[:0x200] + body + built[0x210:]
    reference = reference[:0x200] + body + reference[0x210:]
    # The reference carries payload in .rdata the built image does not, so a
    # span that runs past the raw size counts those bytes as .text residue.
    reference = reference[:0x210] + b"\x5a" * 0x20 + reference[0x230:]
    report = residue_report(built, reference, [], 0)
    assert report["text_size"] == 0x10
    assert report["text_differing"] == 0
    assert report["text_percent"] == 0.0


def test_residue_report_attributes_each_diff_to_one_function() -> None:
    """Residue rows cover the whole .text once, in address order.

    The extents run to the next function, so a diff past a body's size still
    belongs to it; a diff past the last function is reported as outside.
    *bad* arrives in metadata order, not address order.
    """
    body = b"\xaa" * 0x40
    changed = bytearray(body)
    for offset in (0x05, 0x15, 0x25, 0x35):
        changed[offset] = 0x55
    reference = _text_image(body)
    built = _text_image(bytes(changed))
    bad = [(0x20, 0x10, "c"), (0x00, 0x10, "a"), (0x10, 0x10, "b")]

    report = residue_report(built, reference, bad, 0)

    assert report["text_differing"] == 4
    assert report["inside_nonmatching"] == 3
    assert report["outside"] == 1
    rows = {row["name"]: row for row in report["functions"]}
    assert rows["a"]["bytes"] == 1
    assert rows["b"]["bytes"] == 1
    assert rows["c"]["bytes"] == 1
    assert rows["a"]["first_diff_va"] == hex(0x1005)
    assert rows["<outside the non-matching functions>"]["first_diff_va"] == hex(0x1035)
    assert sum(row["bytes"] for row in report["functions"]) == report["text_differing"]


def test_residue_report_extends_an_extent_past_its_size() -> None:
    """A body's jump table sits past its size but before the next function."""
    body = b"\xaa" * 0x20
    changed = bytearray(body)
    changed[0x0C] = 0x55
    bad = [(0x00, 0x08, "a"), (0x10, 0x10, "b")]

    report = residue_report(_text_image(bytes(changed)), _text_image(body), bad, 0)

    assert report["inside_nonmatching"] == 1
    assert report["outside"] == 0
    assert report["functions"] == [
        {"name": "a", "bytes": 1, "first_diff_va": hex(0x100C)},
    ]


def test_layout_map_gate_reports_unmeasured_for_an_empty_map() -> None:
    """No layout-map entries means alignment was never measured.

    Dividing by the empty denominator used to print "coverage 0.00% below
    gate; output is intermediate, not runnable" — a fabricated measurement
    that contradicts ``postlink.check_text_alignment``, which returns
    silently on the same input.
    """
    note = layout_map_gate_note((0, 0, 0, 0))
    assert note is not None
    assert "not measured" in note
    assert "%" not in note


def test_layout_map_gate_flags_a_real_shortfall_and_passes_a_full_map() -> None:
    """A populated map keeps the percentage gate: 50% warns, 100% is silent."""
    below = layout_map_gate_note((5, 10, 0, 0))
    assert below is not None
    assert "50.00% below gate" in below
    assert layout_map_gate_note((10, 10, 5, 5)) is None


@given(st.text())
@settings(max_examples=200)
@example("\u200d")  # a trailing zero-width joiner joins the first padding space
def test_name_column_is_exactly_the_declared_width(text: str) -> None:  # type: ignore[misc]
    """The name column holds ``_NAME_COLUMN`` terminal columns, whatever the text.

    Padding by code points (``f"{name:40s}"``) let a CJK or emoji symbol name
    push the byte counts to its right out of alignment, because those occupy
    two columns per code point.
    """
    from rich.cells import cell_len

    from rebrew.buildsys.residue import _NAME_COLUMN

    assert cell_len(_name_column(text)) == _NAME_COLUMN


def test_name_column_keeps_a_wide_name_and_cuts_a_long_one() -> None:
    """Wide characters are not dropped, and an over-long name is still cut."""
    from rich.cells import cell_len

    assert _name_column("日本語テスト").startswith("日本語")
    assert cell_len(_name_column("🎮" * 40)) == 40
    assert len(_name_column("🎮" * 40)) < 40


def test_name_column_truncation_keeps_grapheme_whole() -> None:
    """A ZWJ sequence at the cut backs off whole, never ending on a joiner."""
    family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
    column = _name_column("a" * 39 + family + "zzzz")
    assert not column.rstrip().endswith("\u200d")
    assert not column.rstrip().endswith("\U0001f468")


def test_section_diffs_clips_span_to_available_bytes() -> None:
    """Vector diff span is clipped: negative wraps no tail, overruns compare prefix only.

    Scalar definition: span is bytes present on both sides; differing counts
    mismatched bytes in that prefix.
    """
    built, reference = b"abce", b"abcd"
    assert _section_diffs(built, reference, {".text": (0, 0, 0, 4)}, {".text": (0, 0, 0, -2)}) == {
        ".text": {"ref_raw": -2, "built_raw": 4, "differing": 0, "span": 0}
    }
    assert _section_diffs(built, reference, {".text": (0, 0, 0, 4)}, {".text": (0, 0, 2, 4)}) == {
        ".text": {"ref_raw": 4, "built_raw": 4, "differing": 2, "span": 2}
    }
    assert _section_diffs(built, reference, {".text": (0, 0, 0, 4)}, {".text": (0, 0, 0, 3)}) == {
        ".text": {"ref_raw": 3, "built_raw": 4, "differing": 0, "span": 3}
    }


def test_section_diffs_differing_matches_scalar_scan() -> None:
    """The vector differing count equals a lane-for-lane scalar scan.

    ``_section_diffs`` counts mismatches with ``count_nonzero`` over the
    clipped span; the scalar oracle recomputes the span and every lane
    from the section tuples, so an off-by-one span, a lane read at the
    wrong offset, or swapped ref/built extents fails here instead of
    quietly misreporting how far a build is from byte identity. Offsets
    span negative, mid-buffer and at-the-end; sizes span negative,
    zero and overrunning; sections go missing on one side.
    """
    import random

    rng = random.Random(29)

    def _scalar(
        built: bytes,
        reference: bytes,
        sp: dict[str, tuple[int, int, int, int]],
        sr: dict[str, tuple[int, int, int, int]],
    ) -> dict[str, dict[str, object]]:
        out: dict[str, dict[str, object]] = {}
        for name in sorted(set(sr) | set(sp)):
            if name not in sr or name not in sp:
                out[name] = {"status": "missing-on-one-side"}
                continue
            _, _, pr_r, rs_r = sr[name]
            _, _, pr_p, rs_p = sp[name]
            span = max(0, min(rs_r, rs_p, len(reference) - pr_r, len(built) - pr_p))
            diff = sum(reference[max(pr_r, 0) + i] != built[max(pr_p, 0) + i] for i in range(span))
            out[name] = {"ref_raw": rs_r, "built_raw": rs_p, "differing": diff, "span": span}
        return out

    cases: list[
        tuple[
            bytes, bytes, dict[str, tuple[int, int, int, int]], dict[str, tuple[int, int, int, int]]
        ]
    ] = [
        # First and last lanes differ; interior lanes agree.
        (
            b"\xaa" + b"\x00" * 6 + b"\xbb",
            b"\x55" + b"\x00" * 6 + b"\x66",
            {".text": (0, 0, 0, 8)},
            {".text": (0, 0, 0, 8)},
        ),
        # Every lane differs, at a nonzero offset on both sides.
        (
            b"hdr" + b"\xaa" * 5,
            b"hdr" + b"\x55" * 5,
            {".text": (0, 0, 3, 5)},
            {".text": (0, 0, 3, 5)},
        ),
        # Offset at the end: span clips to nothing.
        (b"abc", b"abc", {".text": (0, 0, 3, 4)}, {".text": (0, 0, 3, 4)}),
        # Negative offset reads from the buffer start, span bounded by size.
        (b"abcd", b"abce", {".text": (0, 0, -2, 4)}, {".text": (0, 0, -1, 3)}),
        # Section present on one side only.
        (b"abcd", b"abcd", {".text": (0, 0, 0, 4), ".data": (0, 0, 0, 2)}, {".text": (0, 0, 0, 4)}),
        # Empty buffers.
        (b"", b"", {".text": (0, 0, 0, 0)}, {".text": (0, 0, 0, 5)}),
    ]
    for _ in range(200):
        n_b, n_r = rng.randint(0, 48), rng.randint(0, 48)
        built = bytes(rng.randrange(256) for _ in range(n_b))
        reference = bytes(rng.randrange(256) for _ in range(n_r))

        def _section(size: int) -> tuple[int, int, int, int]:
            ptr = rng.randint(-2, size)
            # A negative pointer reads from 0, so its size must fit the buffer.
            raw = rng.randint(-2, size if ptr < 0 else size + 3)
            return (0, 0, ptr, raw)

        sp = {name: _section(n_b) for name in (".text", ".data") if rng.random() < 0.85}
        sr = {name: _section(n_r) for name in (".text", ".data") if rng.random() < 0.85}
        cases.append((built, reference, sp, sr))

    for built, reference, sp, sr in cases:
        assert _section_diffs(built, reference, sp, sr) == _scalar(built, reference, sp, sr)


def test_residue_report_attribution_matches_scalar_scan() -> None:
    """Vector diff attribution equals a lane-for-lane scalar scan.

    ``residue_report`` finds differing lanes with ``flatnonzero`` and
    assigns each to an extent with ``bisect``; the reference here scans
    every byte and assigns it by the same extent rule (extent runs to
    the next start; duplicate starts keep the first row; a diff before
    the first start or at/after the last extent end is outside). Cases
    put diffs before the first function, exactly on an extent boundary,
    and on duplicate starts, so a bisect off-by-one or a dropped
    duplicate row fails instead of misattributing residue bytes.
    """
    body = b"\xaa" * 0x40
    changed = bytearray(body)
    for offset in (0x02, 0x10, 0x1F, 0x20, 0x35):
        changed[offset] = 0x55
    reference = _text_image(body)
    built = _text_image(bytes(changed))
    bad = [(0x20, 0x08, "dup-second"), (0x10, 0x10, "b"), (0x20, 0x08, "c")]

    report = residue_report(built, reference, bad, 0)

    ordered = sorted(bad, key=lambda row: row[0])
    starts = [lo for lo, _size, _name in ordered]
    extents: list[tuple[int, int, str]] = []
    for lo, size, name in ordered:
        if extents and lo == extents[-1][0]:
            continue
        nxt = bisect.bisect_right(starts, lo)
        end = ordered[nxt][0] if nxt < len(starts) else lo + size
        extents.append((lo, end, name))
    want_counts: dict[str, int] = {}
    want_first: dict[str, int] = {}
    for i in range(len(body)):
        if body[i] == changed[i]:
            continue
        owner = next((name for lo, end, name in extents if lo <= i < end), None)
        if owner is None:
            owner = "<outside the non-matching functions>"
        want_counts[owner] = want_counts.get(owner, 0) + 1
        want_first.setdefault(owner, i)
    assert report["text_differing"] == 5
    # Counts and first-diff VAs must match the scalar scan lane for lane.
    # Row order is descending bytes with extent order breaking ties (the
    # impl inserts in extent order, then outside last), so compare by name.
    got = {row["name"]: row for row in report["functions"]}
    want = {
        name: {"name": name, "bytes": count, "first_diff_va": hex(want_first[name] + 0x1000)}
        for name, count in want_counts.items()
    }
    assert got == want
    assert [row["bytes"] for row in report["functions"]] == sorted(
        (row["bytes"] for row in report["functions"]), reverse=True
    )
    assert sum(row["bytes"] for row in report["functions"]) == report["text_differing"]


def test_residue_text_percent_does_not_round_up_to_100() -> None:
    """19999 of 20000 differing bytes floors to 99.99%, never 100.0%.

    ``round(100.0 * 19999 / 20000, 2)`` is 100.0: one matching byte read
    as a fully differing .text. Progress figures floor (``floor_pct``).
    """
    body = b"\xaa" * 20000
    reference = _text_image(body)
    differing = bytearray(body)
    for i in range(19999):
        differing[i] = 0x55
    report = residue_report(_text_image(bytes(differing)), reference, [], 0)
    assert report["text_differing"] == 19999
    assert report["text_size"] == 20000
    assert report["text_percent"] == 99.99


def test_residue_report_rejects_empty_text() -> None:
    """A .text with no raw bytes compares nothing, so it is an error, not a zero residue."""
    image = _pe_image([(".text", 0x1000, 0x10, 0, 0x200)])
    with pytest.raises(ResidueError):
        residue_report(image, image, [], 0)
