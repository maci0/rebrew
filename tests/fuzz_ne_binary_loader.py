"""Atheris (libFuzzer) target: NE binary loader and function sweep.

``rebrew.formats.ne_loader.load_ne_binary`` + ``enumerate_ne_functions``
run on every untrusted 16-bit NE target (``rebrew binary ...``,
``status``/``todo`` inventory, catalog): the loader parses the header,
segment/import tables and probes code segments with capstone, then the
linear sweep decodes each code segment under a forgeable decode budget.
Individual table walkers (``parse_segments``, ``parse_imports``,
``load_ne_segment``, ``build_ne_slice``) have their own harnesses; this
composition did not, so a crash or geometry bug in the probe/sweep or in
how the loader aggregates sections reached production unguarded.

Same harness body and invariants as
``tests/test_property_ne_binary_loader.py`` (Hypothesis drives it in CI;
this file is the coverage-guided libFuzzer entry point for local/OSSFuzz
runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_binary_loader.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_binary_loader.py tests/fixtures/mini_ne.exe -runs=1000

Seed corpus: tests/fixtures/mini_ne.exe and
tests/fixtures/ne_segment_loader/segment_calls.exe (real committed
shapes, never production traffic).
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from fuzz_harness import run_main

from rebrew.formats.ne_loader import (
    NeParseError,
    enumerate_ne_functions,
    load_ne_binary,
    parse_segments,
    read_ne_header,
)
lazy from rebrew.formats.binary_model import BinaryInfo


def _load(data: bytes) -> BinaryInfo | None:
    """``load_ne_binary`` over *data* on disk; ``None`` when it reports the file unparseable."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "ne-probe.exe"
        path.write_bytes(data)
        try:
            return load_ne_binary(path)
        except NeParseError:
            return None


def run_one_input(data: bytes) -> None:
    """Malformed images fail ``NeParseError`` only; accepted images keep
    loader geometry, and the sweep stays inside its segments.

    Pair assertions across the trust boundary: a second load of the same
    bytes written to disk yields the same header/segments/sections/imports
    and the same function list.
    """
    info = _load(data)
    if info is None:
        return
    # Header/segment table the loader used is the file's own table.
    offset, header = read_ne_header(data)
    segments = parse_segments(data, offset, header)
    assert info.ne_header == header
    # load_ne_binary stamps is_code on its segment copies; compare geometry.
    assert len(info.ne_segments) == len(segments)
    for loaded_seg, parsed_seg in zip(info.ne_segments, segments, strict=True):
        assert (
            loaded_seg.index,
            loaded_seg.file_offset,
            loaded_seg.length,
            loaded_seg.flags,
            loaded_seg.min_allocation,
            loaded_seg.on_disk,
        ) == (
            parsed_seg.index,
            parsed_seg.file_offset,
            parsed_seg.length,
            parsed_seg.flags,
            parsed_seg.min_allocation,
            parsed_seg.on_disk,
        )
    assert info.format == "ne"
    assert info.data == data
    # One section per segment, named SEGn, at the segment's synthetic VA.
    assert set(info.sections) == {f"SEG{seg.index}" for seg in segments}
    for seg in segments:
        section = info.sections[f"SEG{seg.index}"]
        assert section.va == seg.base_va
        assert section.file_offset == seg.file_offset
        assert section.size == max(seg.length, seg.min_allocation)
        if seg.is_iterated or not seg.on_disk:
            assert section.raw_size == 0
        else:
            assert section.raw_size == min(seg.length, max(0, len(data) - seg.file_offset))
            assert 0 <= section.raw_size <= seg.length
        loaded_seg = info.ne_segments[seg.index - 1]
        assert section.is_code == loaded_seg.is_code
    # text_* aggregates exactly the code segments (is_code is stamped by
    # the loader, so read it off the loaded copies, not the fresh parse).
    code = [seg for seg in info.ne_segments if seg.is_code]
    assert info.text_size == sum(seg.length for seg in code)
    assert info.text_va == (code[0].base_va if code else 0)
    assert info.text_raw_offset == (code[0].file_offset if code else 0)
    # Sweep: sorted, unique, in-segment, credible spans; deterministic pair.
    funcs = enumerate_ne_functions(info)
    vas = [fn.va for fn in funcs]
    assert vas == sorted(vas), "functions not sorted by VA"
    assert len(vas) == len(set(vas)), "duplicate function VAs"
    by_index = {seg.index: seg for seg in info.ne_segments}
    for fn in funcs:
        segment = by_index[fn.segment]
        assert segment.is_code, f"function in non-code segment {fn.segment}"
        assert fn.va == segment.base_va + fn.offset
        assert fn.offset >= 0 and fn.size >= 3
        assert fn.offset + fn.size <= segment.length
        assert fn.name == f"sub_{fn.va:05x}"
    # Pair: same bytes on disk again -> identical load and sweep.
    again = _load(data)
    assert again is not None, "second load rejected bytes the first accepted"
    assert again.ne_header == info.ne_header
    assert again.ne_segments == info.ne_segments
    assert again.ne_imports == info.ne_imports
    assert again.sections == info.sections
    assert enumerate_ne_functions(again) == funcs


def TestOneInput(data: bytes) -> None:
    """Atheris entry point: same body as the Hypothesis twin."""
    run_one_input(data)


if __name__ == "__main__":
    run_main(TestOneInput)
