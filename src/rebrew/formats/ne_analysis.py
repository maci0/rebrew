"""Validated NE segment/fixup inventories and explicitly positional/content comparisons."""

from __future__ import annotations

from dataclasses import dataclass
lazy import collections
lazy import re
lazy import struct
lazy from pathlib import Path

lazy from rebrew.formats.ne_loader import (
    NeParseError,
    parse_exports,
    parse_segments,
    read_ne_header,
)
lazy from rebrew.formats.ne_relocations import (
    ADDITIVE_FLAG,
    FAR_CALL_OPCODE,
    MOVABLE_SEGMENT,
    SOURCE_FAR_POINTER,
    SOURCE_SELECTOR,
    TARGET_MASK,
    walk_fixup_chain,
)


@dataclass(frozen=True)
class NeFixup:
    """One declared fixup record; source chains are not expanded into code references."""

    address_type: int
    relocation_type: int
    target: int
    addend: int


class NeImage:
    """Physical NE image. Segment indices here are zero-based, selectors are one-based."""

    def __init__(self, path: Path) -> None:
        self._load(path, path.read_bytes())

    @classmethod
    def from_bytes(cls, path: Path, data: bytes) -> NeImage:
        """Read an existing snapshot without opening its path again."""
        image = cls.__new__(cls)
        image._load(path, data)
        return image

    def _load(self, path: Path, data: bytes) -> None:
        self.path = path
        self.data = data
        self.header, header = read_ne_header(self.data)
        self.align = header.sector_size
        self.seg_count = header.segment_count
        exports = parse_exports(self.data, self.header, header)
        self.module = next((e.name for e in exports if e.ordinal == 0), "")
        self.segment_records = parse_segments(self.data, self.header, header)
        self.segments = [(s.file_offset, s.length, s.flags) for s in self.segment_records]
        for segment in self.segment_records:
            if segment.on_disk and segment.file_offset + segment.length > len(self.data):
                raise NeParseError(f"segment {segment.index} extends beyond the file")

    def seg_bytes(self, index: int) -> bytes:
        """Stored bytes, including encoded iterated data; no virtual expansion is implied."""
        off, length, _ = self.segments[index]
        return self.data[off : off + length]

    def fixups(self, index: int) -> list[NeFixup]:
        """Read a complete relocation block; reject truncation instead of partial counts."""
        return [fixup for _, fixup in self.fixup_records(index)]

    def fixup_records(self, index: int) -> list[tuple[int, NeFixup]]:
        """Return source offsets and their declared fixups for a zero-based segment."""
        segment = self.segment_records[index]
        if not segment.flags & 0x0100:
            return []
        if not segment.on_disk:
            raise NeParseError(f"segment {index + 1} has fixups without stored bytes")
        start = segment.file_offset + segment.length
        limit = min(
            (s.file_offset for s in self.segment_records if s.on_disk and s.file_offset >= start),
            default=len(self.data),
        )
        if start + 2 > limit:
            raise NeParseError(f"segment {index + 1} has a truncated fixup count")
        count = struct.unpack_from("<H", self.data, start)[0]
        if start + 2 + count * 8 > limit:
            raise NeParseError(f"segment {index + 1} has a truncated fixup block")
        records = []
        for i in range(count):
            address_type, relocation_type, source, target, addend = struct.unpack_from(
                "<BBHHH", self.data, start + 2 + i * 8
            )
            records.append((source, NeFixup(address_type, relocation_type, target, addend)))
        return records


def block_set(image: bytes, size: int) -> set[bytes]:
    """All overlapping full windows; incomplete tails do not become matches."""
    if size < 1:
        raise ValueError("window size must be positive")
    return {image[i : i + size] for i in range(len(image) - size + 1)}


def covered_bytes(data: bytes, runs: set[bytes], window: int) -> int:
    """Union of complete matching window spans, counted once per byte."""
    if window < 1:
        raise ValueError("window size must be positive")
    covered = end = 0
    for i in range(len(data) - window + 1):
        if data[i : i + window] in runs:
            next_end = i + window
            covered += next_end - max(i, end)
            end = next_end
    return covered


def byte_score(a: NeImage, b: NeImage, window: int = 32) -> tuple[int, int]:
    """Matched content anywhere in the rebuild; this is not file or source equality."""
    return covered_bytes(a.data, block_set(b.data, window), window), len(a.data)


def comparison_content(
    a: NeImage, b: NeImage, window: int = 32, *, windows: set[bytes] | None = None
) -> tuple[int, int, list[tuple[int, int, int]]]:
    """Whole-file and segment overlap against the same rebuilt windows."""
    if window < 1:
        raise ValueError("window size must be positive")
    runs = block_set(b.data, window) if windows is None else windows
    data = a.data
    starts = bytes(data[i : i + window] in runs for i in range(len(data) - window + 1))
    gaps = re.compile(rb"(?<!\x00)\x00{%d,}" % min(window, len(starts) + 1))

    def coverage(start: int, stop: int) -> int:
        stop -= window - 1
        if stop <= start:
            return 0
        if window == 1:
            return starts.count(b"\x01", start, stop)
        first = starts.find(b"\x01", start, stop)
        if first < 0:
            return 0
        last = starts.rfind(b"\x01", first, stop)
        # A gap of k missing starts leaves k + 1 - window bytes uncovered.
        uncovered = sum(
            gap.end() - gap.start() + 1 - window for gap in gaps.finditer(starts, first, last)
        )
        return last - first + window - uncovered

    rows = [
        (i, length, coverage(off, off + length)) for i, (off, length, _) in enumerate(a.segments)
    ]
    last = max((off + length for off, length, _ in a.segments), default=0)
    rows.append((-1, len(data) - last, coverage(last, len(data))))
    return coverage(0, len(data)), len(data), rows


def relocation_census(ne: NeImage) -> tuple[collections.Counter[int], collections.Counter[int]]:
    """Histograms of declared fixup address and relocation types."""
    records = [fixup for i in range(ne.seg_count) for fixup in ne.fixups(i)]
    return (
        collections.Counter(f.address_type for f in records),
        collections.Counter(f.relocation_type for f in records),
    )


def score_region(
    data: bytes, rebuilt: bytes, windows: set[bytes], window: int
) -> dict[str, int | None]:
    """Measure a bounded reference range against exact windows anywhere in a rebuild."""
    if window < 1:
        raise ValueError("window size must be positive")
    covered = matched = runs = longest = longest_at = run = end = 0
    previous = -2
    total = max(0, len(data) - window + 1)
    for start in range(total):
        if data[start : start + window] not in windows:
            continue
        matched += 1
        covered += start + window - max(start, end)
        end = start + window
        run = run + 1 if start == previous + 1 else 1
        runs += run == 1
        if run > longest:
            longest, longest_at = run, start - run + 1
        previous = start
    position = rebuilt.find(data) if data else -1
    return {
        "bytes": len(data),
        "windows": total,
        "matched": matched,
        "covered": covered,
        "runs": runs,
        "longest": longest,
        "longest_at": longest_at,
        "verbatim_at": position if position >= 0 else None,
    }


def internal_far_calls(ne: NeImage) -> dict[tuple[int, int], tuple[int, int]]:
    """Return fixup-proven internal far CALL sites as one-based segment and offset pairs."""
    targets: dict[tuple[int, int], tuple[int, int]] = {}
    for segment in ne.segment_records:
        if not segment.on_disk or segment.is_iterated:
            continue
        records = ne.fixup_records(segment.index - 1)
        if not records:
            continue
        raw = ne.seg_bytes(segment.index - 1)
        direct: dict[int, tuple[int, int] | None] = {}
        chained: dict[int, tuple[int, int] | None] = {}
        for location, fixup in records:
            kind = fixup.address_type & 0xF
            if (
                kind not in (SOURCE_SELECTOR, SOURCE_FAR_POINTER)
                or fixup.relocation_type & (TARGET_MASK | ADDITIVE_FLAG)
                or fixup.target == MOVABLE_SEGMENT
                or not 1 <= fixup.target <= ne.seg_count
            ):
                continue
            field = 3 if kind == SOURCE_SELECTOR else 1
            for word in walk_fixup_chain(raw, location):
                site = word - field
                if site < 0 or site + 5 > len(raw) or raw[site] != FAR_CALL_OPCODE:
                    continue
                offset = (
                    int.from_bytes(raw[site + 1 : site + 3], "little")
                    if kind == SOURCE_SELECTOR
                    else fixup.addend
                )
                result = (fixup.target, offset)
                claims = direct if word == location else chained
                if claims.setdefault(site, result) != result:
                    claims[site] = None
        targets.update(
            ((segment.index, site), result)
            for site, result in (chained | direct).items()
            if result is not None
        )
    return targets
