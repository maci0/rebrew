"""Validated NE segment/fixup inventories and explicitly positional/content comparisons."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
lazy import collections
lazy import re
lazy import struct
lazy from pathlib import Path
lazy from typing import Any

lazy import numpy as np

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
        # Same 512 MiB cap as ``BinaryInfo.data``: ``WindowIndex`` keeps
        # fixed-width position lanes over the image, and an unbounded read
        # here let a >4 GiB file wrap those lanes into wrong matches
        # (and pull gigabytes into memory) instead of refusing.
        from rebrew.formats.binary_model import MAX_BINARY_SIZE

        size = path.stat().st_size
        if size > MAX_BINARY_SIZE:
            raise NeParseError(f"NE image too large ({size} bytes): {path}")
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


#: Two primes below 2**32, so a residue times a residue stays below 2**64 in uint64 arithmetic.
#: A window's key is its polynomial hash modulo each, under fixed bases: a fixed
#: base modulo 2**64 collides on chosen input (Thue-Morse strings), but these
#: keys are residues modulo two distinct primes, and every match is verified
#: against the bytes. Fixed bases keep one run replayable byte-for-byte; the
#: verification loop is what carries correctness, not base entropy.
_WINDOW_HASH_PRIMES = (4_294_967_291, 4_294_967_279)
_WINDOW_HASH_BASES = (257, 263)


def _powers(base: int, count: int, prime: int) -> np.ndarray[Any, Any]:
    """``base**k % prime`` for ``k`` in ``range(count)``, filled by doubling."""
    if count <= 0:
        return np.empty(0, dtype=np.uint64)
    out = np.empty(count, dtype=np.uint64)
    out[0] = 1
    filled, step = 1, base % prime
    while filled < count:
        n = min(filled, count - filled)
        out[filled : filled + n] = out[:n] * np.uint64(step) % np.uint64(prime)
        filled += n
        step = step * step % prime
    return out


def _window_keys(image: bytes, window: int, bases: tuple[int, int]) -> np.ndarray[Any, Any]:
    """One 64-bit key per full window of *image*: its hash modulo each prime, high and low."""
    count = len(image) - window + 1
    data = np.frombuffer(image, dtype=np.uint8)
    keys = np.zeros(count, dtype=np.uint64)
    for base, prime in zip(bases, _WINDOW_HASH_PRIMES, strict=True):
        p = np.uint64(prime)
        # sum(d[k] * base**-k) over a window, scaled by base**(i + window - 1), is the window's
        # hash sum(d[i + m] * base**(window - 1 - m)); the running sum stays below 2**64
        # while len(image) * prime < 2**64 (terms are residues below each prime).
        # Past that the uint64 cumsum wraps and window sums read wrong, so
        # reduce periodically instead of letting the wrap stand.
        running = _powers(pow(base, -1, prime), len(image), prime)
        running *= data
        running %= p
        if len(image) * prime >= 2**64:
            # Chunk the cumsum: reduce each block modulo p before it can
            # wrap, carrying the residue forward. Block bound keeps every
            # partial sum below 2**64 with room for the carry.
            block = max(1, (2**64 - 1) // (2 * prime))
            carry = np.uint64(0)
            for off in range(0, len(running), block):
                chunk = running[off : off + block]
                np.cumsum(chunk, out=chunk)
                chunk += carry
                chunk %= p
                carry = chunk[-1].copy()
            # ``running`` now holds prefix sums modulo p; window differences
            # below are taken modulo p as well, so wrap-around differences
            # (negative in integers) reduce correctly.
        else:
            np.cumsum(running, out=running)
        sums = running[window - 1 :].copy()
        sums[1:] -= running[: count - 1]
        del running
        sums %= p
        sums *= _powers(base, count, prime)
        sums %= p
        sums *= np.uint64(pow(base, window - 1, prime))
        sums %= p
        keys <<= np.uint64(32)
        keys |= sums
    return keys


def _equal_runs(data: np.ndarray[Any, Any]) -> tuple[np.ndarray[Any, Any], np.ndarray[Any, Any]]:
    """Start offsets and lengths of the maximal runs of one repeated byte."""
    starts = np.flatnonzero(np.diff(data, prepend=np.int16(-1)))
    return starts, np.diff(starts, append=len(data))


class WindowIndex:
    """Every full ``window``-byte run of one image, for exact lookups at any offset.

    Memory is a few 8-byte words per image byte whatever the window: windows are held
    as keys, not bytes.  A window of one repeated byte is answered from the image's
    longest run of that byte.  Any other key match is verified against the bytes once,
    then followed along its diagonal (``data[i + k]`` against ``image[j + k]``) one byte
    per further start, so a run costs one window comparison however long it is.
    """

    def __init__(self, image: bytes, window: int) -> None:
        if window < 1:
            raise ValueError("window size must be positive")
        self.image, self.window = image, window
        self._bases = _WINDOW_HASH_BASES
        count = len(image) - window + 1
        if count < 1:
            self._order = np.empty(0, dtype=np.uint64)
            self._ranked = np.empty(0, dtype=np.uint64)
        else:
            keys = _window_keys(image, window, self._bases)
            # uint64 positions, not uint32: ``NeImage`` reads are capped at
            # 512 MiB, but ``WindowIndex`` also takes raw ``bytes`` from
            # callers with no cap (fuzz/catalog lanes), where a >4 GiB image
            # would wrap uint32 positions onto the wrong windows. The wider
            # lane costs one extra word per window and never wraps below
            # 2**64 bytes.
            self._order = np.argsort(keys, kind="stable").astype(np.uint64)
            self._ranked = keys[self._order]
            del keys
        run_starts, run_lengths = _equal_runs(np.frombuffer(image, dtype=np.uint8))
        self._longest_run = np.zeros(256, dtype=np.int64)
        np.maximum.at(
            self._longest_run, np.frombuffer(image, dtype=np.uint8)[run_starts], run_lengths
        )

    def starts(self, data: bytes) -> bytes:
        """``b"\\x01"`` at each ``i`` where ``data[i:i + window]`` occurs in the image, else ``b"\\x00"``."""
        window, image = self.window, self.image
        count = len(data) - window + 1
        if count < 1:
            return b""
        found = np.zeros(count, dtype=np.uint8)
        if self._ranked.size == 0:
            return found.tobytes()
        raw = np.frombuffer(data, dtype=np.uint8)
        # changes[k]: how many of raw[1..k] differ from the byte before; a window with
        # none inside is one repeated byte c, and occurs iff the image has a run of c that long.
        # int64, not int32: a batch past 2 GiB wrapped the counter negative,
        # so a non-constant window read as constant (and vice versa).
        changes = np.zeros(len(raw), dtype=np.int64)
        np.cumsum(raw[1:] != raw[:-1], out=changes[1:])
        constant = changes[window - 1 : window - 1 + count] == changes[:count]
        del changes
        found[constant] = self._longest_run[raw[:count][constant]] >= window
        keys = _window_keys(data, window, self._bases)
        first = np.searchsorted(self._ranked, keys, "left")
        hit = first < len(self._ranked)
        hit[hit] = self._ranked[first[hit]] == keys[hit]
        candidates = np.flatnonzero(hit & ~constant)
        del hit, constant
        pixels = np.frombuffer(image, dtype=np.uint8)
        index = 0
        while index < len(candidates):
            i = int(candidates[index])
            piece = data[i : i + window]
            j = int(self._order[first[i]])
            if image[j : j + window] != piece:
                # A key collision: any other window with this key may still hold the bytes.
                stop = int(np.searchsorted(self._ranked, keys[i], "right"))
                j = next(
                    (
                        k
                        for k in self._order[int(first[i]) + 1 : stop].tolist()
                        if image[k : k + window] == piece
                    ),
                    -1,
                )
            if j < 0:
                index += 1
                continue
            # data[i:i + window] == image[j:j + window], so each further start on this diagonal
            # matches while one more byte agrees.
            extra = _agreeing_prefix(raw, i + window, pixels, j + window)
            found[i : i + extra + 1] = 1
            index = int(np.searchsorted(candidates, i + extra + 1, "left"))
        return found.tobytes()


#: First span the diagonal walk compares; each further span doubles, so a run of n
#: agreeing bytes costs O(n) array work and O(log n) Python steps.
_AGREE_FIRST_SPAN = 64


def _agreeing_prefix(
    left: np.ndarray[Any, Any], left_at: int, right: np.ndarray[Any, Any], right_at: int
) -> int:
    """How many bytes ``left[left_at:]`` and ``right[right_at:]`` share from the start."""
    limit = min(len(left) - left_at, len(right) - right_at)
    done, span = 0, _AGREE_FIRST_SPAN
    while done < limit:
        size = min(span, limit - done)
        differ = np.flatnonzero(
            left[left_at + done : left_at + done + size]
            != right[right_at + done : right_at + done + size]
        )
        if len(differ):
            return done + int(differ[0])
        done += size
        span *= 2
    return done


@lru_cache(maxsize=64)
def _gap_pattern_for(run: int) -> re.Pattern[bytes]:
    """Runs of at least *run* zero bytes, the gaps that leave bytes uncovered."""
    return re.compile(rb"(?<!\x00)\x00{%d,}" % run)


def _gap_pattern(window: int, starts: bytes) -> re.Pattern[bytes]:
    """Runs of at least *window* missing starts, the gaps that leave bytes uncovered."""
    return _gap_pattern_for(min(window, len(starts) + 1))


def _covered(starts: bytes, window: int, gaps: re.Pattern[bytes], start: int, stop: int) -> int:
    """Bytes of ``[start, stop)`` inside a matching window that lies wholly in that range."""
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


def covered_bytes(data: bytes, windows: WindowIndex) -> int:
    """Union of complete matching window spans, counted once per byte."""
    starts = windows.starts(data)
    return _covered(starts, windows.window, _gap_pattern(windows.window, starts), 0, len(data))


def byte_score(a: NeImage, b: NeImage, window: int = 32) -> tuple[int, int]:
    """Matched content anywhere in the rebuild; this is not file or source equality."""
    return covered_bytes(a.data, WindowIndex(b.data, window)), len(a.data)


def comparison_content(
    a: NeImage, b: NeImage, window: int = 32, *, windows: WindowIndex | None = None
) -> tuple[int, int, list[tuple[int, int, int]]]:
    """Whole-file and segment overlap against the same rebuilt windows."""
    index = WindowIndex(b.data, window) if windows is None else windows
    data = a.data
    starts = index.starts(data)
    gaps = _gap_pattern(index.window, starts)
    rows = [
        (i, length, _covered(starts, index.window, gaps, off, off + length))
        for i, (off, length, _) in enumerate(a.segments)
    ]
    last = max((off + length for off, length, _ in a.segments), default=0)
    rows.append((-1, len(data) - last, _covered(starts, index.window, gaps, last, len(data))))
    return _covered(starts, index.window, gaps, 0, len(data)), len(data), rows


def relocation_census(ne: NeImage) -> tuple[collections.Counter[int], collections.Counter[int]]:
    """Histograms of declared fixup address and relocation types."""
    records = [fixup for i in range(ne.seg_count) for fixup in ne.fixups(i)]
    return (
        collections.Counter(f.address_type for f in records),
        collections.Counter(f.relocation_type for f in records),
    )


def score_region(data: bytes, windows: WindowIndex) -> dict[str, int | None]:
    """Measure a bounded reference range against exact windows anywhere in a rebuild."""
    window, rebuilt = windows.window, windows.image
    covered = matched = runs = longest = longest_at = 0
    total = max(0, len(data) - window + 1)
    if total > 0:
        starts = windows.starts(data)
        arr = np.frombuffer(starts, dtype=np.uint8, count=total)
        matched = int(np.count_nonzero(arr))
        if matched:
            covered = _covered(starts, window, _gap_pattern(window, starts), 0, len(data))
            padded = np.empty(total + 2, dtype=np.int8)
            padded[0] = 0
            padded[1:-1] = arr
            padded[-1] = 0
            edges = np.flatnonzero(np.diff(padded))
            run_starts = edges[0::2]
            run_lens = edges[1::2] - run_starts
            runs = int(run_starts.size)
            best_idx = int(np.argmax(run_lens))
            longest = int(run_lens[best_idx])
            longest_at = int(run_starts[best_idx])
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
        # (kind, word) -> the record values that walked on from it, at most two.  A record
        # whose values already walked from a word would claim the rest of the chain again
        # with the same results; past a word two different values walked, every chained
        # claim is a conflict already.  Each word is walked at most twice per kind.
        walked: dict[tuple[int, int], set[tuple[int, int]]] = {}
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
            values = (fixup.target, fixup.addend if kind == SOURCE_FAR_POINTER else 0)
            for word in walk_fixup_chain(raw, location):
                walkers = walked.setdefault((kind, word), set())
                done = values in walkers or len(walkers) >= 2
                if done and word != location:
                    break
                if len(walkers) < 2:
                    walkers.add(values)
                site = word - field
                if site >= 0 and site + 5 <= len(raw) and raw[site] == FAR_CALL_OPCODE:
                    offset = (
                        int.from_bytes(raw[site + 1 : site + 3], "little")
                        if kind == SOURCE_SELECTOR
                        else fixup.addend
                    )
                    result = (fixup.target, offset)
                    claims = direct if word == location else chained
                    if claims.setdefault(site, result) != result:
                        claims[site] = None
                if done:  # the head's own direct claim is made; the rest is walked already
                    break
        targets.update(
            ((segment.index, site), result)
            for site, result in (chained | direct).items()
            if result is not None
        )
    return targets
