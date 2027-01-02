"""NE (New Executable) loader for 16-bit Windows 3.x binaries.

Borland Delphi 1.0 / Turbo Pascal Windows applications ship as NE
executables (MZ stub + "NE" header) — e.g. ``holiday.exe``.  rebrew's
flat-VA model (PE/ELF/Mach-O) does not apply directly: NE uses segmented
addressing, so this module maps each segment to a synthetic flat VA of
``((segment_index - 1) << 16) | offset`` (segment 1 → 0x00000..0x0FFFF, …).
The VAs are the project's zero-based inventory space, where rows below
0x10000 must stay addressable; NE's own segment numbers remain one-based
and are what section names ``SEGn`` carry.

Parses the NE header, segment table, resident name table (named exports),
module reference table + imported names table (Win16 imports).  Exposes
:func:`load_ne_binary` which produces a :class:`rebrew.formats.binary_model.BinaryInfo`
(``format="ne"``) so the rest of rebrew (strings, analyze, asm, discover)
can operate on 16-bit targets.

References: the NE format documentation in the Windows 3.1 SDK / Wine
source (``dlls/winedump/ne.c``); field offsets below follow that layout.
"""

from __future__ import annotations

import logging
import re
import struct
from dataclasses import dataclass, field
from typing import Any, override
lazy import itertools
lazy from collections.abc import Iterable
lazy from pathlib import Path

lazy import capstone

from rebrew.errors import RebrewError
lazy from rebrew.formats.binary_loader import X86_MAX_INSN_BYTES, capstone_handle
lazy from rebrew.formats.binary_model import BinaryInfo, SectionInfo, read_binary_capped

logger = logging.getLogger(__name__)
_NE_PROLOG_RE = re.compile(rb"(?=\x55|\xc8..\x00)", re.DOTALL)
_DEEP_PROLOG_RE = re.compile(rb"\x55\x8b\xec|\xc8")
_PRINTABLE_ASCII = re.compile(rb"[\x20-\x7e]*")
_UNPACK_U16 = struct.Struct("<H").unpack_from
_SEGMENT_RECORD = struct.Struct("<HHHH")

NE_MAGIC = b"NE"

# Segment flags (OS/2 NE spec, as in wine's winbase16.h): ALLOCATED 0x0002,
# LOADED 0x0004, ITERATED 0x0008.  Iterated data has no on-disk raw form.
SEG_ITERATED = 0x0008
#: Segment type bit: set for a data segment, clear for code.
SEG_DATA = 0x0001


@dataclass(slots=True)
class NeHeader:
    """Parsed NE header fields."""

    entry_table_offset: int
    entry_table_length: int
    autodata_segment: int
    segment_count: int
    module_reference_count: int
    segment_table_offset: int
    resident_names_offset: int
    module_ref_table_offset: int
    imported_names_offset: int
    alignment_shift: int
    entry_segment: int = 0  # CS of the program entry (1-based segment), 0 for a library with none
    entry_offset: int = 0  # IP of the program entry

    @property
    def sector_size(self) -> int:
        """Logical sector size: segments are byte-aligned to this.

        Caps the shift at 16 (64 KiB sectors): a larger value is never
        emitted by a real NE linker, and ``1 <<`` of a forged u16 would
        dominate every ``sector_off * sector_size`` product in
        :func:`parse_segments`.
        """
        if self.alignment_shift > 16:
            raise NeParseError(f"corrupt NE alignment_shift {self.alignment_shift}")
        return 1 << self.alignment_shift


@dataclass(slots=True)
class NeSegment:
    """One entry from the NE segment table."""

    index: int  # 1-based
    file_offset: int  # absolute file offset of the segment data
    length: int  # length of the segment data on disk
    flags: int
    min_allocation: int
    is_code: bool = False  # set by load_ne_binary from the DATA flag
    on_disk: bool = True  # sector offset 0 == "not present in the file" (zero-filled)

    @property
    def is_iterated(self) -> bool:
        """True when the segment uses iterated (run-length) loading."""
        return self.flags & SEG_ITERATED != 0

    @property
    def base_va(self) -> int:
        """Synthetic flat VA for segment:offset addressing (segment 1 → 0x00000).

        ``index`` is NE's one-based segment number; the VA space is the
        project's zero-based inventory space, so the first segment starts
        at 0 and inventory rows below 0x10000 exist.
        """
        return (self.index - 1) << 16


#: x86-16 opcodes that mark a likely code start in a Borland segment.
#: Delphi 1.0 prologs are ``enter`` (0xC8) or ``push bp`` (0x55); the
#: startup segment begins with a chain of far calls (0x9A).
_CODE_ANCHORS = frozenset({0x55, 0xC8, 0x9A, 0xE8, 0xEB, 0xE9})

#: Capstone mnemonics the near probe treats as control flow.
_CONTROL_FLOW_MNEMS = frozenset({"call", "jmp", "ret", "retf", "loop", "jcxz", "int"})

#: Capstone mnemonics that prove a deep-pass candidate reached a return.
_RET_MNEMS = frozenset({"ret", "retf"})

#: Capstone mnemonics that end a function body in the linear sweep.
_EPILOG_MNEMS = frozenset({"ret", "retf", "retn", "jmp"})

#: Bounds the whole-segment search a near-window miss triggers: candidate
#: count, each decoding at most PROBE_DECODE_INSTRUCTIONS instructions.
PROBE_MAX_CANDIDATES = 512
PROBE_DECODE_INSTRUCTIONS = 24

#: Bytes of x86-16 one code segment may decode during the linear sweep. Each
#: prolog candidate decodes to its epilog, so a ret-free data segment costs
#: candidates x length (hours for 64 KiB unbudgeted). Candidates are charged
#: decoded bytes; real code hits its epilog in a few dozen, never the budget.
SWEEP_DECODE_BUDGET = 1 << 20
#: Bytes the sweep may decode per segment byte, below :data:`SWEEP_DECODE_BUDGET`; without it many
#: short ret-free segments each decode length squared. Unbudgeted, the 428 code segments of the real
#: NE programs on hand (MSVC 1.52 tools, fixtures) decode at most 7.34x their length (DISPTEST.EXE
#: SEG59), most under 2x.
SWEEP_DECODE_PER_BYTE = 16


def _looks_like_name_string(data: bytes, off: int) -> bool:
    """True when *off* starts a length-prefixed printable string (Borland
    segment-name convention: ``\\xNN`` followed by *NN* ASCII chars)."""
    if not 0 <= off < len(data):
        return False
    ln = data[off]
    if not (1 <= ln <= 40) or off + 1 + ln > len(data):
        return False
    return all(0x20 <= c < 0x7F for c in data[off + 1 : off + 1 + ln])


def _stream_has_mnems(
    decoded: Iterable[Any], *, min_insns: int, mnems: frozenset[str], lite: bool
) -> bool:
    """True when a decoded stream has ≥ *min_insns* and a mnemonic in *mnems*.

    Stops as soon as both conditions hold so a long window is not materialised
    into a list only to ask ``len`` and ``any``. *lite* streams yield
    ``(addr, size, mnem, op_str)`` tuples; full streams yield instructions.
    """
    count = 0
    found = False
    for item in decoded:
        count += 1
        if (item[2] if lite else item.mnemonic) in mnems:
            found = True
        if count >= min_insns and found:
            return True
    return count >= min_insns and found


def probe_is_code(data: bytes, file_offset: int, length: int, index: int = 0) -> bool:
    """Heuristically decide whether a segment holds 16-bit code.

    Borland NE segments are ``[index\\x00][name-string][content]``: the
    leading string is a Delphi unit/app name and the content that follows
    may be code or data.  MSVC 16-bit NE segments start directly with code
    and carry no marker.  When *index* is given and the ``[index\\x00]``
    marker is actually present, it is skipped; otherwise the scan starts at
    the raw segment start.  This finds the first *code anchor* (ENTER / PUSH
    BP / call / jmp) after any name string and verifies it with a clean
    capstone x86-16 decode: code when ≥ 8 instructions decode with control
    flow before hitting invalid bytes. When that near window misses, a
    bounded deep pass walks the whole segment for anchor bytes and accepts a
    candidate that decodes into a function with a ret or retf in it.
    """

    content = file_offset
    if index and has_borland_marker(data, file_offset, index):
        content = file_offset + 2  # Borland [index\x00] marker
    # ``length`` is the raw u16 and a Borland marker advanced ``content`` by
    # 2, so the window can go negative; clamp at zero (empty is a miss).
    window = data[content : content + max(min(length - (content - file_offset), 512), 0)]
    if len(window) < 4:
        return False

    # Skip a leading name string (length-prefixed printable ASCII).
    pos = 0
    while pos < len(window) and _looks_like_name_string(window, pos):
        pos += 1 + window[pos]

    md = capstone_handle(capstone.CS_ARCH_X86, capstone.CS_MODE_16)

    # Near pass: first code anchor within 128 bytes after the name (the rule
    # existing verdicts rest on). A miss falls through to the deep pass.
    for i in range(pos, min(pos + 128, len(window))):
        if window[i] in _CODE_ANCHORS:
            if _stream_has_mnems(
                md.disasm_lite(window[i:], 0),
                min_insns=5,
                mnems=_CONTROL_FLOW_MNEMS,
                lite=True,
            ):
                return True
            break

    # Deep pass: search the rest for a function *prologue* (code after a
    # literal pool or relocation header starts late: 0x0997 and past 0x1700
    # in real segments). Bare anchor bytes are too common in data, so a
    # candidate must open with `enter` or `push bp; mov bp, sp` and reach
    # `ret`/`retf` within PROBE_DECODE_INSTRUCTIONS instructions.
    use_lite = capstone.Cs.disasm.__qualname__ == "Cs.disasm"
    segment = data[content : content + max(length - (content - file_offset), 0)]
    mv = memoryview(segment)
    for tried, match in enumerate(_DEEP_PROLOG_RE.finditer(segment, pos), start=1):
        if tried > PROBE_MAX_CANDIDATES:
            break
        offset = match.start()
        if use_lite:
            if _stream_has_mnems(
                md.disasm_lite(
                    mv[offset : offset + PROBE_DECODE_INSTRUCTIONS * X86_MAX_INSN_BYTES],
                    0,
                    count=PROBE_DECODE_INSTRUCTIONS,
                ),
                min_insns=8,
                mnems=_RET_MNEMS,
                lite=True,
            ):
                return True
        elif _stream_has_mnems(
            md.disasm(segment[offset:], 0, count=PROBE_DECODE_INSTRUCTIONS),
            min_insns=8,
            mnems=_RET_MNEMS,
            lite=False,
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# Function enumeration (16-bit linear sweep)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class NeFunction:
    """A function discovered by :func:`enumerate_ne_functions`."""

    va: int  # synthetic flat VA ((segment - 1) << 16 | offset)
    segment: int  # 1-based segment index
    offset: int  # offset within the segment
    size: int
    name: str


def has_borland_marker(data: bytes, file_offset: int, index: int) -> bool:
    """True when the segment at *file_offset* starts with the Borland
    ``[index\\x00]`` marker (Delphi 1.0 / Turbo Pascal for Windows).
    MSVC 16-bit NE segments carry no marker and start directly with code."""
    return (
        len(data) >= file_offset + 2 and data[file_offset] == index and data[file_offset + 1] == 0
    )


def _segment_content_start(raw: bytes, index: int) -> int:
    """Offset of real content within an NE code segment.

    Borland segments are ``[index\\x00][name-string][content]`` while MSVC
    16-bit NE segments start directly with code.  Returns the offset just
    past the marker and any length-prefixed name string, or 0 when no
    marker is present (MSVC-style).
    """
    if has_borland_marker(raw, 0, index):
        off = 2
        while _looks_like_name_string(raw, off):
            off += 1 + raw[off]
            if off + 1 >= len(raw):
                # Truncated name string: clamp the unrecoverable content
                # offset to the segment end (as probe_is_code does).
                break
        return off
    return 0


#: Entry-table bundle segment indicators: 0 = unused slots, 0xFF = movable entries (6 bytes), 0xFE = constants.
_ENTRY_UNUSED, _ENTRY_MOVABLE, _ENTRY_CONSTANT = 0x00, 0xFF, 0xFE
_ENTRY_FIXED_SIZE, _ENTRY_MOVABLE_SIZE = 3, 6


def parse_entry_table(data: bytes, ne_offset: int, header: NeHeader) -> list[tuple[int, int, int]]:
    """Entry table as ``(ordinal, segment, offset)``: the program's exported and called-by-far entry points.

    Ordinals count from 1 across the table.  Unused slots and constants (segment indicator 0xFE) carry no
    code address and are skipped.  A table that runs past its declared length or the file ends the walk.
    """
    pos = ne_offset + header.entry_table_offset
    end = min(pos + header.entry_table_length, len(data))
    out: list[tuple[int, int, int]] = []
    ordinal = 0
    while pos + 2 <= end:
        count, indicator = data[pos], data[pos + 1]
        pos += 2
        if count == 0:
            break
        if indicator == _ENTRY_UNUSED:
            ordinal += count
            continue
        if indicator == _ENTRY_CONSTANT:
            ordinal += count
            pos += count * _ENTRY_FIXED_SIZE
            continue
        size = _ENTRY_MOVABLE_SIZE if indicator == _ENTRY_MOVABLE else _ENTRY_FIXED_SIZE
        for _ in range(count):
            if pos + size > end:
                return out
            ordinal += 1
            if indicator == _ENTRY_MOVABLE:
                out.append((ordinal, data[pos + 3], u16(data, pos + 4)))
            else:
                out.append((ordinal, indicator, u16(data, pos + 1)))
            pos += size
    return out


def ne_entry_seeds(data: bytes, header: NeHeader) -> set[tuple[int, int]]:
    """``(segment, offset)`` of the program entry and every entry-table entry: addresses that start functions."""
    ne_offset = struct.unpack_from("<I", data, 0x3C)[0]
    seeds = {(seg, off) for _, seg, off in parse_entry_table(data, ne_offset, header)}
    if header.entry_segment:
        seeds.add((header.entry_segment, header.entry_offset))
    return seeds


def enumerate_ne_functions(info: BinaryInfo) -> list[NeFunction]:
    """Linear-sweep function discovery over an NE binary's code segments.

    Scans each code segment (DATA flag clear in the segment table) for
    prologs (``push bp`` / ``enter``) and walks the instruction stream to the
    next ``ret``/``retf`` to size each function.  Handles both Borland
    segments (``[index\\x00][name-string][content]``) and MSVC 16-bit
    segments (code from offset 0, with the segment entry forced as a
    function start).  Functions whose body fails to decode or whose size is
    implausible (< 3 bytes) are dropped.  Returns a list sorted by VA with
    synthetic flat VAs (``((segment - 1) << 16) | offset``).
    """

    data = info.data
    md = capstone_handle(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    funcs: list[NeFunction] = []
    seeds = ne_entry_seeds(data, info.ne_header) if info.ne_header else set()
    seeded_vas: set[int] = set()
    for seg in info.ne_segments:
        if not seg.is_code:
            continue
        raw = data[seg.file_offset : seg.file_offset + seg.length]
        if len(raw) < 4:
            continue
        # Find candidate prologs, starting after any Borland marker/name
        # prefix (MSVC segments have none, so the scan starts at 0).
        content_start = _segment_content_start(raw, seg.index)
        limit = len(raw) - 3
        candidates: set[int] = {
            m.start() for m in _NE_PROLOG_RE.finditer(raw, content_start) if m.start() < limit
        }
        # MSVC-style segments (no Borland ``[index\x00]`` marker) start with
        # the entry function even without a recognizable prolog (16-bit MSVC
        # entry code: ``push ds/pop ax/nop/inc bp``); force a candidate so it
        # is not orphaned. NOT for Borland: after the name string may sit a
        # far-call fixup table, and functions start at their own prolog.
        if content_start == 0 and content_start < len(raw) - 3:
            candidates.add(content_start)
        # The program entry and the entry-table entries start functions whatever their bytes look like.
        for seg_no, off in seeds:
            if seg_no == seg.index and 0 <= off < len(raw) - 3:
                candidates.add(off)
                seeded_vas.add(seg.base_va + off)
        if not candidates:
            continue
        # Each candidate ends at the first ret/retf/jmp closing a balanced run,
        # bounded by segment end and decode budget. Cache decoded instruction
        # boundaries -> (end_off, insns_to_end, found_epilog) per segment so
        # overlapping candidates reuse shared tails in O(1) instead of
        # re-disassembling O(k^2 * L) bytes.
        budget = min(SWEEP_DECODE_BUDGET, SWEEP_DECODE_PER_BYTE * len(raw))
        warned = False
        mv = memoryview(raw)
        raw_len = len(raw)
        decoded_tail: dict[int, tuple[int, int, bool]] = {}
        tail_get = decoded_tail.get
        epilog_ends = _EPILOG_MNEMS
        # Seeded entries are known function starts: they are decoded first and charged like the
        # guessed prologs, since the file sets how many there are.
        for start in sorted(candidates, key=lambda off: (seg.base_va + off not in seeded_vas, off)):
            if budget <= 0:
                if not warned:
                    logger.warning(
                        "NE segment %d: decode budget exhausted at offset 0x%x, "
                        "the candidates not yet decoded in this segment are not listed",
                        seg.index,
                        start,
                    )
                    warned = True
                continue
            va = seg.base_va + start
            limit = min(raw_len, start + budget)
            pos = start
            size = 0
            insn_count = 0
            found_epilog = False
            natural_end = False
            visited: list[int] = []
            visited_append = visited.append
            chunk = 128
            while pos < limit:
                cached = tail_get(pos)
                if cached is not None and cached[0] <= limit:
                    end_off, tail_insns, tail_epilog = cached
                    size = end_off - start
                    insn_count += tail_insns
                    found_epilog = tail_epilog
                    natural_end = True
                    break
                end = min(limit, pos + chunk)
                chunk_va = seg.base_va + pos
                advanced = 0
                hit_cache = False
                for addr, insn_size, mnemonic, _op_str in md.disasm_lite(mv[pos:end], chunk_va):
                    insn_off = addr - seg.base_va
                    if insn_off != pos:
                        cached = tail_get(insn_off)
                        if cached is not None and cached[0] <= limit:
                            end_off, tail_insns, tail_epilog = cached
                            size = end_off - start
                            insn_count += tail_insns
                            found_epilog = tail_epilog
                            natural_end = True
                            hit_cache = True
                            break
                    visited_append(insn_off)
                    insn_count += 1
                    size = addr - va + insn_size
                    advanced = addr + insn_size - chunk_va
                    if mnemonic in epilog_ends:
                        found_epilog = True
                        natural_end = True
                        break
                if found_epilog or hit_cache:
                    break
                if advanced == 0 or end >= limit:
                    if advanced == 0 or end >= raw_len:
                        natural_end = True
                    break
                pos += advanced
                if chunk < 4096:
                    chunk *= 4
            if natural_end and visited:
                end_off = start + size
                for k, off in enumerate(visited):
                    decoded_tail[off] = (end_off, insn_count - k, found_epilog)
            budget -= size
            # Keep only credible bodies: a ret/retf epilog or a long run. A
            # lone `enter`/`push bp` in data decodes to 1-2 instructions.
            if not found_epilog and insn_count < 10 and va not in seeded_vas:
                continue
            if 3 <= size <= len(raw) - start:
                funcs.append(
                    NeFunction(
                        va=va, segment=seg.index, offset=start, size=size, name=f"sub_{va:05x}"
                    )
                )
    # De-duplicate overlaps: pass 1 stops every candidate at its first epilog
    # (ret/retf/retn/jmp), so no strict prefix of a pass-1 body ends at an
    # epilog. Only a seeded entry can truncate an overlapping outer span.
    funcs.sort(key=lambda f: (f.va, f.size))
    deduped: list[NeFunction] = []
    for f in funcs:
        if deduped and f.va < deduped[-1].va + deduped[-1].size:
            prev = deduped[-1]
            # A seeded entry is a real function start: the outer span ends there.
            if f.va in seeded_vas and f.va > prev.va:
                prev.size = f.va - prev.va
                deduped.append(f)
                continue
            # False prolog / unclear boundary, keep the outer span, drop f.
            continue
        deduped.append(f)
    return deduped


@dataclass(slots=True)
class NeImport:
    """A single Win16 import: by name or by ordinal."""

    name: str | None = None
    ordinal: int | None = None

    @override
    def __str__(self) -> str:
        return self.name if self.name is not None else f"ordinal {self.ordinal}"


@dataclass(slots=True)
class NeImportModule:
    """One imported DLL (module) and its imports."""

    module: str
    imports: list[NeImport] = field(default_factory=list)


class NeParseError(RebrewError, ValueError):
    """Raised when a file claims to be NE but its tables are malformed."""


def u16(data: bytes, off: int) -> int:
    """Little-endian unsigned 16-bit word at *off*; raises on truncation."""
    return _UNPACK_U16(data, off)[0]


@dataclass(slots=True)
class NeExport:
    """A named export from the resident name table."""

    name: str
    ordinal: int


def parse_ne_header(data: bytes, ne_offset: int) -> NeHeader:
    """Parse the NE header at *ne_offset* (the MZ ``e_lfanew``).

    Rejects ``alignment_shift`` above 16 here (not only in
    :func:`read_ne_header`): ``sector_size`` is ``1 << alignment_shift``, and
    callers such as property fuzz that invoke :func:`parse_segments` on this
    return value would otherwise multiply segment sector offsets by
    ``1 << 65535`` for a forged u16 shift and hang before any later gate.
    """
    if ne_offset < 0 or ne_offset + 0x40 > len(data):
        raise NeParseError("NE header truncated")
    if data[ne_offset : ne_offset + 2] != NE_MAGIC:
        raise NeParseError("not an NE executable")
    h = ne_offset
    try:
        alignment_shift = u16(data, h + 0x32)
        if alignment_shift > 16:
            raise NeParseError(f"corrupt NE alignment_shift {alignment_shift}")
        return NeHeader(
            entry_table_offset=u16(data, h + 0x04),
            entry_table_length=u16(data, h + 0x06),
            autodata_segment=u16(data, h + 0x0E),
            segment_count=u16(data, h + 0x1C),
            module_reference_count=u16(data, h + 0x1E),
            segment_table_offset=u16(data, h + 0x22),
            resident_names_offset=u16(data, h + 0x26),
            module_ref_table_offset=u16(data, h + 0x28),
            imported_names_offset=u16(data, h + 0x2A),
            alignment_shift=alignment_shift,
            entry_offset=u16(data, h + 0x14),
            entry_segment=u16(data, h + 0x16),
        )
    except (struct.error, IndexError) as exc:
        raise NeParseError("corrupt NE header") from exc


def parse_segments(data: bytes, ne_offset: int, header: NeHeader) -> list[NeSegment]:
    """Parse the segment table into :class:`NeSegment` entries."""
    h = ne_offset
    sector = header.sector_size
    # Cap table walks: a corrupt segment_count of 0xFFFF must not hang or
    # raise a raw ``struct.error`` past EOF, raise NeParseError instead.
    table_start = h + header.segment_table_offset
    data_length = len(data)
    max_by_bytes = max(0, (data_length - table_start) // 8)
    if header.segment_count > max_by_bytes:
        raise NeParseError(
            f"corrupt NE segment table: count {header.segment_count} exceeds "
            f"{max_by_bytes} entries remaining in file"
        )
    segments: list[NeSegment] = []
    try:
        count = header.segment_count
        if table_start >= 0 and count > 0:
            table_end = table_start + count * 8
            records = _SEGMENT_RECORD.iter_unpack(memoryview(data)[table_start:table_end])
        else:
            records = (_SEGMENT_RECORD.unpack_from(data, table_start + i * 8) for i in range(count))
        for index, (sector_off, length, flags, min_alloc) in enumerate(records, start=1):
            segments.append(
                NeSegment(
                    index=index,
                    file_offset=sector_off * sector,
                    length=(length or 0x10000) if sector_off else 0,
                    flags=flags,
                    min_allocation=min_alloc or 0x10000,
                    # Sector offset 0: not in the file (zero-filled at load);
                    # reading offset 0 would return the MZ/NE header.
                    on_disk=sector_off != 0,
                )
            )
    except (struct.error, IndexError, OverflowError) as exc:
        raise NeParseError("corrupt NE segment table") from exc
    # No linker lays two segments over the same bytes, and every per-segment pass (the prolog sweep,
    # the dispatch-table scan) would read them once per entry.
    on_disk = sorted((s for s in segments if s.on_disk), key=lambda s: s.file_offset)
    for prev, nxt in itertools.pairwise(on_disk):
        if nxt.file_offset < prev.file_offset + prev.length and nxt.file_offset < data_length:
            first, second = sorted((prev.index, nxt.index))
            raise NeParseError(
                f"corrupt NE segment table: segments {first} and {second} share file bytes"
            )
    return segments


def _pascal_string(data: bytes, off: int) -> tuple[str, int]:
    """Read a length-prefixed (Pascal) string at *off*; return (str, next_off)."""
    ln = data[off]
    end = off + 1 + ln
    if end > len(data):
        raise IndexError("truncated NE Pascal string")
    return data[off + 1 : end].decode("latin-1", "replace"), end


def parse_imports(data: bytes, ne_offset: int, header: NeHeader) -> list[NeImportModule]:
    """Parse the module reference + imported names tables into imports.

    The module reference table holds offsets into the imported names table
    (Pascal strings = module names).  The import table follows the entry
    table: per module, a uint16 count then that many uint16 entries; bit 15
    set = import by name (low 15 bits = offset into the imported names table),
    clear = import by ordinal (the value itself).

    The per-import detail is best-effort: Borland and MSVC 16-bit linkers
    emit different layouts and some binaries carry no classic import table at
    all (Win16 imports then flow through entry-table entries + segment
    thunks).  A malformed or implausible block (a count that is not a
    sane value, or by-name offsets that do not resolve to printable Pascal
    strings) degrades to the module list only rather than fabricating
    ordinal garbage.
    """
    h = ne_offset
    impnames = h + header.imported_names_offset
    modtab = h + header.module_ref_table_offset
    impnames_end = h + header.entry_table_offset  # names table ends at the entry table

    # Cap like parse_segments: a forged module_reference_count of 0xFFFF
    # must not walk past EOF or allocate tens of thousands of modules.
    max_by_bytes = max(0, (len(data) - modtab) // 2)
    if header.module_reference_count > max_by_bytes:
        raise NeParseError(
            f"corrupt NE module reference table: count {header.module_reference_count} "
            f"exceeds {max_by_bytes} entries remaining in file"
        )

    modules: list[NeImportModule] = []
    try:
        for i in range(header.module_reference_count):
            name_off = u16(data, modtab + i * 2)
            name, _ = _pascal_string(data, impnames + name_off)
            modules.append(NeImportModule(module=name))
    except struct.error, IndexError:
        # A malformed module reference table must not propagate, the import
        # detail below is already best-effort, so degrade to no module names.
        modules = []

    def _import_name(off: int) -> str:
        pos = impnames + off
        if not impnames <= pos < impnames_end:
            raise ValueError("by-name offset outside names table")
        length = data[pos]
        start = pos + 1
        end = start + length
        if not 1 <= length <= 40 or end > impnames_end or end > len(data):
            raise ValueError("by-name offset outside names table")
        raw = data[start:end]
        if _PRINTABLE_ASCII.fullmatch(raw) is None:
            raise ValueError("non-printable import name")
        return raw.decode("ascii")

    try:
        # Import table starts right after the entry table.
        pos = h + header.entry_table_offset + header.entry_table_length
        for mod in modules:
            if pos + 2 > len(data):
                break
            count = u16(data, pos)
            pos += 2
            if count == 0xFFFF:
                break  # table terminator
            # Larger counts mean this is no import table (MSVC-built NEs such
            # as 1991 SkiFree have the non-resident name table here).
            if not (0 < count <= 0x1000) or pos + count * 2 > len(data):
                break
            end = pos + count * 2
            if pos >= 0:
                words = struct.unpack_from(f"<{count}H", data, pos)
            else:
                # Direct callers can supply negative offsets, which u16
                # interprets relative to the end of the file.
                words = tuple(u16(data, off) for off in range(pos, end, 2))
            pos = end
            for v in words:
                if v & 0x8000:
                    mod.imports.append(NeImport(name=_import_name(v & 0x7FFF)))
                else:
                    mod.imports.append(NeImport(ordinal=v))
    except struct.error, IndexError, ValueError:
        # Malformed/misplaced import table, keep the module names we have.
        for mod in modules:
            mod.imports.clear()
    return modules


def parse_exports(data: bytes, ne_offset: int, header: NeHeader) -> list[NeExport]:
    """Parse the resident name table (named exports: name + ordinal)."""
    h = ne_offset
    pos = h + header.resident_names_offset
    # The resident name table ends at the next table (module ref, imported
    # names, entry table), else at file length when those offsets are zero
    # (import-free binaries).
    candidates = [
        header.module_ref_table_offset,
        header.imported_names_offset,
        header.entry_table_offset,
    ]
    end = h + min((o for o in candidates if o > header.resident_names_offset), default=len(data))
    data_length = len(data)
    table_limit = min(end, data_length)
    exports: list[NeExport] = []
    try:
        while pos < end and pos + 2 <= data_length:
            ln = data[pos]
            if ln == 0 or ln > 63:
                break  # empty name or implausible length ends the table
            name_end = pos + 1 + ln
            if name_end + 2 > table_limit:
                break
            name = data[pos + 1 : name_end].decode("latin-1")
            pos = name_end
            ordinal = u16(data, pos)
            pos += 2
            exports.append(NeExport(name=name, ordinal=ordinal))
    except (struct.error, IndexError) as exc:
        # A corrupt resident name table must surface as a parse error, not a
        # raw traceback.
        raise NeParseError(f"corrupt resident name table at 0x{pos:x}") from exc
    return exports


def read_ne_header(data: bytes) -> tuple[int, NeHeader]:
    """Read a validated MZ/NE header from bytes, returning its offset and fields.

    ``alignment_shift`` is validated inside :func:`parse_ne_header`.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise NeParseError("NE image needs a complete MZ header")
    ne_offset = struct.unpack_from("<I", data, 0x3C)[0]
    return ne_offset, parse_ne_header(data, ne_offset)


def segment_file_ranges(data: bytes) -> list[tuple[int, int]]:
    """Physical byte ranges of NE segments; unallocated virtual bytes have no range."""
    offset, header = read_ne_header(data)
    return [
        (segment.file_offset, min(len(data), segment.file_offset + segment.length))
        for segment in parse_segments(data, offset, header)
        if segment.on_disk
    ]


def load_ne_binary(path: Path) -> BinaryInfo:
    """Parse a 16-bit NE executable into a rebrew ``BinaryInfo``.

    Segments become sections named ``SEG1``..``SEGn`` with synthetic flat VAs
    of ``((index - 1) << 16)`` so segment:offset addressing maps onto rebrew's
    flat-VA tools (asm, strings, analyze) in the zero-based inventory space.  Iterated-data segments (flag
    SEG_ITERATED) have no on-disk raw form; their raw_size is reported as 0.
    """
    path = Path(path)
    try:
        data = read_binary_capped(path, what="NE")
    except ValueError as exc:
        raise NeParseError(str(exc)) from exc
    ne_offset, header = read_ne_header(data)
    segments = parse_segments(data, ne_offset, header)

    sections: dict[str, SectionInfo] = {}
    code_va: int | None = None
    code_size = 0
    code_raw_offset: int | None = None
    for seg in segments:
        # Clamp at zero: a segment past EOF would give a negative raw_size,
        # poisoning byte extraction and coverage math.
        raw_on_disk = max(0, len(data) - seg.file_offset)
        raw_size = 0 if (seg.is_iterated or not seg.on_disk) else min(seg.length, raw_on_disk)
        # The segment table states the type; iterated or absent bytes have no raw form.
        seg.is_code = seg.on_disk and not seg.is_iterated and not seg.flags & SEG_DATA
        sections[f"SEG{seg.index}"] = SectionInfo(
            name=f"SEG{seg.index}",
            va=seg.base_va,
            size=max(seg.length, seg.min_allocation),
            file_offset=seg.file_offset,
            raw_size=raw_size,
            # Numbered NE sections need the table's type because their names
            # provide no code classification.
            is_code=seg.is_code,
        )
        if seg.is_code:
            # Aggregate code segments so tools (catalog coverage, report)
            # see a non-zero text_size for NE targets.
            if code_va is None:
                code_va = seg.base_va
                code_raw_offset = seg.file_offset
            code_size += seg.length

    return BinaryInfo(
        path=path,
        format="ne",
        image_base=0,
        text_va=code_va or 0,
        text_size=code_size,
        text_raw_offset=code_raw_offset or 0,
        sections=sections,
        ne_header=header,
        ne_segments=segments,
        ne_imports=parse_imports(data, ne_offset, header),
        _data=data,
    )
