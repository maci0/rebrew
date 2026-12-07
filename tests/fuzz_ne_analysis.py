"""Atheris (libFuzzer) target: NE analysis surface.

``formats.ne_analysis.NeImage`` parses an untrusted 16-bit NE target
(header, segment table, exports) and then walks its own relocation
blocks; ``WindowIndex`` / ``covered_bytes`` / ``byte_score`` /
``comparison_content`` / ``score_region`` run the numpy window-hashing
comparison over the same bytes, and ``internal_far_calls`` /
``relocation_census`` follow fixup chains inside segment data.  Arbitrary
bytes must fail only with ``NeParseError`` (or ``ValueError`` for a
nonpositive window, which this harness never passes), and whatever is
accepted must keep its geometry: segments lie inside the input, scoring
never counts a byte twice or past the image, and re-reading the same
bytes reproduces the same image.

Same harness body and invariants as tests/test_property_ne_analysis_fuzz.py
(Hypothesis drives it in CI; this file is the coverage-guided libFuzzer
entry point for local/OSSFuzz runs).

    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_analysis.py <corpus_dir> [flags]
    uv run --frozen --group fuzz --group dev python tests/fuzz_ne_analysis.py tests/fixtures/ne_analysis -runs=1000

Seed corpus: tests/fixtures/ne_analysis/*.exe (linker-shaped images built
with ``bin_util.make_ne`` plus the committed mini_ne.exe; real committed
shapes, never production traffic).
"""

from __future__ import annotations

import contextlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

try:
    import atheris  # type: ignore[import-untyped]
except ImportError:  # Hypothesis twin import in a fuzz-less env (bare pytest)

    class _MissingAtheris:
        @staticmethod
        def Setup(*_args: object) -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

        @staticmethod
        def Fuzz() -> None:
            raise ImportError("atheris is required to fuzz; install --group fuzz")

    atheris = _MissingAtheris()

from rebrew.formats.ne_analysis import (
    NeImage,
    WindowIndex,
    byte_score,
    comparison_content,
    covered_bytes,
    internal_far_calls,
    relocation_census,
    score_region,
)
from rebrew.formats.ne_loader import NeParseError

_FAKE_PATH = Path("fuzz.exe")
_WINDOWS = (1, 3, 32)
_MAX_BYTES = 4096  # bound work per input; the fuzzer keeps what matters


def _check_image(img: NeImage) -> None:
    """Geometry of one accepted image, plus the analyses over it."""
    assert img.data is not None
    assert len(img.segments) == img.seg_count
    assert isinstance(img.module, str)
    for index, segment in enumerate(img.segment_records):
        assert segment.index == index + 1
        assert segment.file_offset >= 0
        if segment.on_disk:
            assert segment.file_offset + segment.length <= len(img.data)
        else:
            assert segment.file_offset == 0 and segment.length == 0
    for index in range(img.seg_count):
        raw = img.seg_bytes(index)
        off, length, _flags = img.segments[index]
        assert raw == img.data[off : off + length]
        assert len(raw) == length
    # Window scoring over the image itself: a byte is counted once and
    # never past the image that holds it.
    for window in _WINDOWS:
        windex = WindowIndex(img.data, window)
        starts = windex.starts(img.data)
        assert len(starts) == max(0, len(img.data) - window + 1)
        assert set(starts) <= {0, 1}
        assert covered_bytes(img.data, windex) == len(img.data)
        assert byte_score(img, img, window) == (len(img.data), len(img.data))
        covered, total, rows = comparison_content(img, img, window)
        assert total == len(img.data)
        assert covered == len(img.data)
        assert [row[0] for row in rows] == [*range(img.seg_count), -1]
        # Segment lengths plus the trailing row tile the file only when
        # segments are packed; gaps between them are not a segment row.
        assert sum(row[1] for row in rows) <= len(img.data)
        for _idx, length, row_covered in rows:
            assert 0 <= row_covered <= length
        region = score_region(img.data, windex)
        assert region["bytes"] == len(img.data)
        assert region["windows"] == max(0, len(img.data) - window + 1)
        assert region["matched"] == region["windows"]
        assert region["covered"] == len(img.data)
        assert region["verbatim_at"] == 0
        longest = region["longest"]
        assert longest is not None and 0 <= longest <= (region["windows"] or 0)
    # Fixup walks: either a clean census/call map or a truncated-block
    # NeParseError — never a struct/IndexError escape.
    addr_types: dict[int, int] | None
    reloc_types: dict[int, int] | None
    try:
        addr_types, reloc_types = relocation_census(img)
    except NeParseError:
        addr_types = reloc_types = None
    if addr_types is not None and reloc_types is not None:
        total_fixups = sum(len(img.fixups(i)) for i in range(img.seg_count))
        assert sum(addr_types.values()) == total_fixups
        assert sum(reloc_types.values()) == total_fixups
        for fixup_type in (*addr_types, *reloc_types):
            assert 0 <= fixup_type <= 0xFF
    try:
        calls = internal_far_calls(img)
    except NeParseError:
        calls = {}
    for (seg_no, site), (target, _offset) in calls.items():
        assert 1 <= seg_no <= img.seg_count
        assert site >= 0
        assert 1 <= target <= img.seg_count


def run_one_input(data: bytes) -> None:
    """One harness iteration; ``TestOneInput`` is the Atheris entry point."""
    raw = data[:_MAX_BYTES]
    try:
        img = NeImage.from_bytes(_FAKE_PATH, raw)
    except NeParseError:
        return
    _check_image(img)
    # Pair: the same bytes re-parsed yield the identical image.
    again = NeImage.from_bytes(_FAKE_PATH, raw)
    assert again.segments == img.segments
    assert again.seg_count == img.seg_count
    assert again.module == img.module
    assert [again.seg_bytes(i) for i in range(img.seg_count)] == [
        img.seg_bytes(i) for i in range(img.seg_count)
    ]
    if img.seg_count:
        with contextlib.suppress(NeParseError):
            assert again.fixups(0) == img.fixups(0)
    # Raw WindowIndex surface: any bytes are a legal image to index.
    for window in _WINDOWS:
        windex = WindowIndex(raw, window)
        starts = windex.starts(raw)
        assert len(starts) == max(0, len(raw) - window + 1)
        assert set(starts) <= {0, 1}
        # Self-match: every window of the image occurs in itself.
        assert covered_bytes(raw, windex) == len(raw)


def TestOneInput(data: bytes) -> None:
    """``NeImage`` fails only with ``NeParseError``; an accepted image
    keeps its geometry, scores itself perfectly, and re-reads
    identically (pair assertions across the parse boundary)."""
    run_one_input(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()
