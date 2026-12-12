"""Atheris (libFuzzer) target: NE segment loader (``load_ne_segment``).

``rebrew.formats.ne_relocations.load_ne_segment`` runs the ``_Loader``
fixup chain over a Delphi 1.0 target image on every verify/test of an
NE function (``rebrew.compiler.delphi_compare``): it reads the segment
table, walks the fixup records, resolves imports by module/ordinal,
and rewrites segment bytes in place.  Its sibling ``build_ne_slice``
(``_Builder``) has a harness (``tests/fuzz_ne_slice.py``); the loader
path did not, so a crash or geometry bug there reached production
verify runs unguarded.

Same harness body and invariants as
``tests/test_property_ne_segment_loader.py`` (Hypothesis drives it in
CI; this file is the coverage-guided libFuzzer entry point for local /
OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_segment_loader.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_segment_loader.py tests/fixtures/ne_segment_loader -runs=1000

Seed corpus: tests/fixtures/ne_segment_loader/ carries one committed
``make_ne`` shape exercising every fixup source kind (real committed
test shapes, never production traffic).  The first byte selects the
segment index, so mutations reach every segment the seed declares.
"""

from __future__ import annotations

from fuzz_harness import run_main

from rebrew.formats.ne_loader import NeParseError, parse_segments, read_ne_header
from rebrew.formats.ne_relocations import load_ne_segment


def run_one_input(data: bytes) -> None:
    """Malformed images fail ``NeParseError`` only; accepted segments
    keep file geometry and leave non-fixup bytes untouched.

    Pair assertions across the trust boundary: ``raw`` must be exactly
    the segment bytes of the input (before write), and a second load of
    the same bytes must agree (after read).
    """
    if not data:
        return
    index = (data[0] % 4) + 1
    try:
        loaded = load_ne_segment(data, index)
    except NeParseError:
        return
    # Accepted segment exists in the image's own segment table.
    offset, header = read_ne_header(data)
    segments = parse_segments(data, offset, header)
    segment = next((s for s in segments if s.index == index), None)
    assert segment is not None, "load_ne_segment accepted a segment parse_segments lacks"
    # Pair: raw is the file slice of the segment, before any fixup.
    assert loaded.raw == data[segment.file_offset : segment.file_offset + segment.length]
    assert isinstance(loaded.raw, bytes) and loaded.raw
    # The loader never grows or shrinks the segment image.
    assert isinstance(loaded.image, bytes)
    assert len(loaded.image) == len(loaded.raw) == segment.length
    assert isinstance(loaded.fixups, dict)
    for site, fixup in loaded.fixups.items():
        assert 0 <= site < segment.length, f"fixup site {site} outside segment"
        assert fixup.source in (0, 2, 3, 5), f"discovered source kind {fixup.source}"
    # Pair: re-loading identical bytes is deterministic.
    assert load_ne_segment(data, index) == loaded
    # Bytes no fixup covers must survive the loader byte-for-byte.
    covered = bytearray(len(loaded.raw))
    for site, fixup in loaded.fixups.items():
        width = fixup.width
        for pos in range(site, min(site + width, len(covered))):
            covered[pos] = 1
    for pos, (before, after) in enumerate(zip(loaded.raw, loaded.image, strict=True)):
        if not covered[pos]:
            assert before == after, f"uncovered byte {pos} changed"


def TestOneInput(data: bytes) -> None:
    """Atheris entry point: same body as the Hypothesis twin."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
