"""rebrew binary functions — function enumeration for a target binary.

Function discovery is the weak link in onboarding: rizin's ``aaa`` mis-merges
functions on some toolchains (the MinGW GCC family) and ``aap`` misses
frameless functions, and rizin sizes are frequently off by a few bytes.  This
command chains several strategies and merges the best result:

1. rizin ``aaa`` (full analysis)
2. rizin ``aa; aap`` (function-prelude analysis)
3. a capstone linear sweep over .text: function starts after padding runs,
   ``push ebp; mov ebp, esp`` prologues, and direct-call targets
4. unwind tables, which a stripped binary keeps: an ELF's ``.eh_frame``
   records (every function, on a default x86-64 or AArch64 build) and an x64
   PE's ``.pdata`` runtime functions (every non-leaf function), each an exact
   start and size

Unwind records supply exact extents and ELF function symbols contribute
candidates. The merged inventory uses disassembly, padding and adjacent
function starts to refine heuristic extents and recover missed boundaries.

Usage:

    rebrew binary functions original/game.exe
    rebrew binary functions game.exe --output src/game/function_structure.json
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
lazy import bisect
lazy import hashlib
lazy import itertools
lazy import re
lazy import shutil
lazy import struct
lazy import subprocess
lazy from collections import Counter
lazy from concurrent.futures import Future
lazy from operator import itemgetter
lazy from typing import Any

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    page_truncated,
    page_window,
    print_truncated_if,
    resolve_binary_arg,
    select_output_fields,
)
from rebrew.errors import RebrewError
lazy from rebrew.binary import analysis as _analysis
lazy from rebrew.binary.analysis import (
    direct_call_target,
    is_function_opener,
    is_x86_padding_bytes,
    iter_decoded,
    x86_multibyte_nop_len,
)
lazy from rebrew.cache_scope import PERSISTENT_CACHES
lazy from rebrew.fact_cache import command_facts, image_key
lazy from rebrew.formats.binary_loader import lief, load_binary
lazy from rebrew.formats.binary_model import read_binary_capped
lazy from rebrew.formats.import_table import IMPORT_THUNK_SIZE, find_import_stubs
lazy from rebrew.utils import (
    argv_operand,
    atomic_write_text,
    available_cpus,
    context_thread_pool,
    counted,
    file_lock,
    read_json_text,
    run_process_group,
    truncate_text,
    try_parse_int,
)

#: ``push bp/ebp; mov bp/ebp, sp/esp`` prologue bytes scanned for in the
#: linear sweep (16-bit and 32-bit forms share the same opcode pair).
_PROLOGUE_RE = re.compile(rb"\x55\x8b\xec")
_NOP_RUN_RE = re.compile(rb"\x90[\x90\xcc]+")
_PADDING_RUN_RE = re.compile(rb"[\xcc\x90]+")

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew binary functions mini.exe  # List functions, sizes validated\n\n"
    "  # Write the inventory\n"
    "  rebrew binary functions mini.exe --output src/game/function_structure.json\n\n"
    "  rebrew binary functions mini.exe --min-size 32 --json\n\n"
    "  # Page a large inventory\n"
    "  rebrew binary functions mini.exe --limit 50 --offset 100 --json\n\n"
    "  # Select JSON item fields\n"
    "  rebrew binary functions mini.exe --json --fields va,name\n"
)

app = typer.Typer(
    help="List the binary's functions and their sizes.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

_FUNCTION_FIELDS = ("va", "size", "name")


def _requested_function_fields(fields: str | None, *, json_mode: bool) -> list[str] | None:
    """Validate a JSON field projection before resolving or scanning a binary."""
    selected = select_output_fields(fields, _FUNCTION_FIELDS, json_mode=json_mode)
    return list(selected) or None


def _function_rows(
    functions: list[tuple[int, int, str]], selected: list[str] | None
) -> list[dict[str, Any]]:
    """Render function records, optionally projecting only requested fields."""
    rows = [{"va": f"0x{va:08x}", "size": size, "name": name} for va, size, name in functions]
    if selected is None:
        return rows
    return [{name: row[name] for name in selected} for row in rows]


#: Entry-point group for extra function discoverers: callables
#: ``fn(binary: Path) -> list[tuple[va, size, name]]`` keyed by entry-point
#: name, e.g. a Ghidra/rizin alternative emitting ``discover --output``'s
#: triples. Optional registry: a broken plugin is skipped with a warning.
DISCOVERER_ENTRY_POINT_GROUP = "rebrew.discoverers"

#: A function discoverer: binary path in, ``[(va, size, name)]`` out.
#: Empty list = nothing found (never None, never raises; providers that
#: fail return [] so one broken backend cannot abort the merge).
Discoverer = Callable[[Path], list[tuple[int, int, str]]]

logger = logging.getLogger(__name__)


class PaddingReadError(RebrewError, ValueError):
    """A padding check could not read the bytes between a ``ret`` and the next start.

    Distinct from other refine failures so callers can refuse oversized gap
    sizes without treating every refine exception as fatal.
    """


@dataclass(slots=True)
class Discovery:
    """A merged function-discovery result."""

    functions: list[tuple[int, int, str]] = field(default_factory=list)
    sources: dict[str, int] = field(default_factory=dict)  # strategy -> count


#: The only rizin ``-c`` commands this module may join into one string.
#: The join is a command-language sink: a future caller passing binary- or
#: config-derived text would inject rizin commands (``;``, ``#!``), so the
#: sink admits only these literal analysis verbs.
_RIZIN_CMDS = frozenset({"aaa", "aa", "aap"})


def _rizin_functions(binary: Path, cmds: list[str]) -> list[tuple[int, int, str]]:
    """Run rizin with *cmds* and parse ``afl`` output (3- or 4-column)."""
    from rebrew.catalog import parse_rizin_afl

    if not cmds or not set(cmds) <= _RIZIN_CMDS:
        logger.warning("rizin %s refused: not an allowed analysis command", " ".join(cmds))
        return []
    try:
        # Group kill: rizin's analysis helpers must not outlive the timeout.
        r = run_process_group(
            ["rizin", "-q", "-c", "; ".join(cmds) + "; afl", argv_operand(binary)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
    except FileNotFoundError:
        # Both analyses land here: _warn_without_rizin says it once.
        logger.debug("rizin %s skipped for %s: not installed", cmds, binary)
        return []
    except OSError as exc:
        logger.warning("rizin %s could not run on %s: %s", " ".join(cmds), binary, exc)
        return []
    except subprocess.TimeoutExpired:
        logger.warning("rizin %s timed out after 300 s on %s", " ".join(cmds), binary)
        return []
    if r.returncode != 0:
        logger.debug(
            "rizin %s failed (rc=%d): %s", cmds, r.returncode, truncate_text(r.stderr or "", 500)
        )
        return []
    return parse_rizin_afl(r.stdout)


def _discover_rizin_aaa(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: rizin full analysis."""
    return _rizin_functions(binary, ["aaa"])


def _discover_rizin_aap(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: rizin function-prelude analysis."""
    return _rizin_functions(binary, ["aa", "aap"])


def _sweep_modules() -> tuple[str, ...]:
    """Source files whose change alters a sweep or refine result."""
    return __file__, _analysis.__file__, load_binary.__code__.co_filename


def _discover_capstone_sweep(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: capstone linear sweep (sizes unvalidated)."""

    try:
        if not PERSISTENT_CACHES.get():
            return _capstone_sweep(binary)
        facts = command_facts("function-starts", *_sweep_modules())
        before = hashlib.sha256(read_binary_capped(binary)).digest()
        stored = facts.find(b"sweep\0" + before)
        if stored is not None:
            return [(va, size, name) for va, size, name in stored]
        starts = _capstone_sweep(binary)
        # A failed load warns on every run, so only a found start is stored, and
        # only for a file that was not replaced while it was swept.
        if starts and hashlib.sha256(load_binary(binary).data).digest() == before:
            facts.put(b"sweep\0" + before, starts)
        return starts
    except Exception as exc:
        # A fallback source's absence must not be silent; without it,
        # rizin-derived sizes go unvalidated.
        logger.warning("capstone linear sweep failed (sizes unvalidated): %s", exc)
        return []


#: DW_EH_PE value formats (the encoding's low nibble) with a fixed width;
#: ``absptr`` (0x00) is the target's pointer width and is added per call.
_EH_PE_FORMATS = {0x02: "H", 0x03: "I", 0x04: "Q", 0x0A: "h", 0x0B: "i", 0x0C: "q"}
_EH_PE_PCREL = 0x10
_EH_PE_APPLICATION_MASK = 0x70
_EH_PE_OMIT = 0xFF
#: A record length of this value means a 64-bit length follows.
_EH_EXTENDED_LENGTH = 0xFFFFFFFF

#: A 64-bit ULEB128 is at most 10 bytes (7 payload bits each). A longer
#: continuation is not a length this parser can place, and an unterminated
#: run would otherwise build an arbitrary-width integer up to the section end.
_ULEB128_MAX_BYTES = 10


def _uleb128(data: bytes, pos: int) -> tuple[int, int]:
    """``(value, next position)`` of the ULEB128 at *pos*.

    IndexError when the encoding runs past *data*. ValueError when the
    continuation bit is still set after 10 bytes.
    """
    value = shift = 0
    for _ in range(_ULEB128_MAX_BYTES):
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte & 0x80 == 0:
            return value, pos
        shift += 7
    raise ValueError(f"ULEB128 longer than {_ULEB128_MAX_BYTES:,} bytes")


def _parse_eh_frame(
    data: bytes, section_va: int, *, pointer_size: int, big_endian: bool
) -> list[tuple[int, int]]:
    """``(start, size)`` of every FDE in the ``.eh_frame`` image *data* mapped at *section_va*.

    Reads CIEs for their FDE pointer encoding (the ``zR`` augmentation) and
    each FDE's initial location and address range.  Parsing stops at the zero
    terminator or at the first malformed record, keeping what was read before
    it; it never raises on bad input.  An FDE whose CIE was not seen, or whose
    range is zero, is skipped.
    """
    order = ">" if big_endian else "<"
    formats = {0x00: "Q" if pointer_size == 8 else "I", **_EH_PE_FORMATS}
    unpackers = {
        code: (s.unpack_from, s.size)
        for code, ch in formats.items()
        for s in (struct.Struct(order + ch),)
    }

    def pointer(pos: int, encoding: int, *, pc_relative: bool = True) -> tuple[int, int]:
        unpack_fn, width = unpackers[encoding & 0x0F]
        (value,) = unpack_fn(data, pos)
        if pc_relative and encoding & _EH_PE_APPLICATION_MASK == _EH_PE_PCREL:
            value += section_va + pos
        return value, pos + width

    def fde_encoding(pos: int, end: int) -> int:
        version = data[pos]
        terminator = data.index(b"\0", pos + 1, end)
        augmentation = data[pos + 1 : terminator]
        pos = terminator + 1
        if b"eh" in augmentation:  # pre-DWARF-2 GCC: an EH data pointer follows
            pos += pointer_size
        _code_align, pos = _uleb128(data, pos)
        _data_align, pos = _uleb128(data, pos)  # SLEB128, but only skipped
        pos = pos + 1 if version == 1 else _uleb128(data, pos)[1]
        encoding = 0x00
        if augmentation.startswith(b"z"):
            _length, pos = _uleb128(data, pos)
            for letter in augmentation[1:].decode("ascii"):
                if letter == "R":
                    encoding = data[pos]
                    pos += 1
                elif letter == "P":
                    _personality, pos = pointer(pos + 1, data[pos])
                elif letter == "L":
                    pos += 1
                elif letter not in "SB":
                    break  # unknown letter: the rest of the data is unknown
        return encoding

    u32 = struct.Struct(order + "I").unpack_from
    u64 = struct.Struct(order + "Q").unpack_from
    encodings: dict[int, int] = {}
    extents: list[tuple[int, int]] = []
    data_len = len(data)
    pos = 0
    try:
        while pos + 4 <= data_len:
            (length,) = u32(data, pos)
            if length == 0:
                break
            body, id_unpack, id_size = pos + 4, u32, 4
            if length == _EH_EXTENDED_LENGTH:
                (length,) = u64(data, body)
                body, id_unpack, id_size = body + 8, u64, 8
            end = body + length
            if end > data_len:
                break
            (cie_id,) = id_unpack(data, body)
            fields = body + id_size
            if cie_id == 0:
                encodings[pos] = fde_encoding(fields, end)
            else:
                encoding = encodings.get(body - cie_id)
                if encoding is not None and encoding != _EH_PE_OMIT:
                    start, fields = pointer(fields, encoding)
                    size, _ = pointer(fields, encoding & 0x0F, pc_relative=False)
                    if size > 0:
                        extents.append((start, size))
            pos = end
    except struct.error, KeyError, ValueError, IndexError:
        logger.debug("malformed .eh_frame record at offset 0x%x; kept what came before", pos)
    return extents


def _discover_eh_frame(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: exact function extents from an ELF's ``.eh_frame``.

    Only extents that start inside a code section are kept.  Empty for a
    non-ELF binary or one without unwind records.
    """
    try:
        info = load_binary(binary)
    except (OSError, ValueError) as exc:
        logger.warning("eh_frame discoverer: cannot load %s: %s", binary, exc)
        return []
    if info.format != "elf":
        return []
    section = next((s for s in info.sections.values() if s.name == ".eh_frame"), None)
    if section is None or section.file_offset < 0 or section.raw_size <= 0:
        return []
    data = info.data[section.file_offset : section.file_offset + section.raw_size]
    code = [(s.va, s.va + s.size) for s in info.sections.values() if s.is_code]
    extents = _parse_eh_frame(
        data,
        section.va,
        pointer_size=info.pointer_size,
        big_endian=info.endian == "big",
    )
    in_code = _ranges_contains(code)
    return [(va, size, f"fcn.{va:08x}") for va, size in sorted(set(extents)) if in_code(va)]


def elf_function_symbols(binary: Path) -> list[tuple[int, int, str]]:
    """Defined ELF function symbols in executable sections, excluding linkage stubs.

    One ``ELF.parse`` serves both the symbol table and the executable-section
    filter: a preceding ``load_binary`` only re-read and re-parsed the same
    image for section flags already available on the LIEF object.
    """

    from rebrew.formats.binary_loader import decode_binary_name

    try:
        path = Path(binary)
        if not path.exists():
            raise FileNotFoundError(f"Binary not found: {path}")
        elf = lief.ELF.parse(str(path))
        if elf is None:
            return []
        # ELF PF_X / LIEF Segment.FLAGS.X; same bit load_binary uses for
        # sectionless images that still expose executable PT_LOAD spans.
        exec_flag = int(lief.ELF.Section.FLAGS.EXECINSTR)
        pf_x = 1
        code_ranges: list[tuple[int, int]] = []
        for section in elf.sections:
            raw_name = section.name
            if not raw_name:
                continue
            name = decode_binary_name(raw_name)
            # try_parse_int: bare int() truncates a float size/VA (12.9 -> 12)
            # and raises on None/NaN, aborting the whole ELF discoverer (caught
            # below as unreadable) instead of skipping one bad section.
            flags = try_parse_int(getattr(section, "flags", None))
            if name.startswith(".plt") or flags is None or not (flags & exec_flag):
                continue
            size = try_parse_int(getattr(section, "size", None))
            va = try_parse_int(getattr(section, "virtual_address", None))
            if size is None or va is None or size <= 0 or va < 0:
                continue
            code_ranges.append((va, va + size))
        if not code_ranges:
            # Match load_binary: sstripped / sectionless images keep code in
            # executable PT_LOAD segments when section headers say none.
            for segment in elf.segments:
                if segment.type != lief.ELF.Segment.TYPE.LOAD:
                    continue
                flags = getattr(segment, "flags", None)
                seg_flags = try_parse_int(getattr(flags, "value", flags))
                if seg_flags is None or not (seg_flags & pf_x):
                    continue
                size = try_parse_int(getattr(segment, "physical_size", None))
                if size is None or size <= 0:
                    continue
                va = try_parse_int(getattr(segment, "virtual_address", None))
                if va is None or va < 0:
                    continue
                vsize = try_parse_int(getattr(segment, "virtual_size", None))
                if vsize is None or vsize <= 0:
                    vsize = size
                code_ranges.append((va, va + vsize))
        if not code_ranges:
            return []
        containing = _ranges_containing(code_ranges)
        found: dict[int, tuple[int, str]] = {}
        for symbol in elf.symbols:
            va = try_parse_int(getattr(symbol, "value", None))
            size = try_parse_int(getattr(symbol, "size", None))
            if va is None or size is None or size < 0:
                continue
            name = decode_binary_name(symbol.name)
            if symbol.type != lief.ELF.Symbol.TYPE.FUNC or not symbol.shndx or not name:
                continue
            if not any(not size or va + size <= hi for _lo, hi in containing(va)):
                continue
            previous = found.get(va)
            if previous is None or (size > previous[0]):
                found[va] = (size, name)
        return [(va, size, name) for va, (size, name) in sorted(found.items())]
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        # Same signal as the eh_frame/pdata discoverers: a failure to read
        # the image must not look like "no ELF symbols". OverflowError
        # covers leftover bare int() on enum constants (exec_flag).
        logger.warning("elf symbols discoverer: cannot read %s: %s", binary, exc)
        return []


def _discover_pdata(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: exact function extents from an x64 PE's ``.pdata``.

    A runtime function whose unwind info chains to another describes a
    fragment of that function, not a start, and is skipped.  Empty for any
    other binary.
    """

    config = lief.PE.ParserConfig()
    config.parse_exceptions = True
    try:
        # PE.parse returns None for a non-PE; a preceding is_pe only re-reads
        # the header bytes (same shape as fingerprints._parse_pe).
        pe = lief.PE.parse(str(binary), config)
    except (OSError, ValueError) as exc:
        logger.warning("pdata discoverer: cannot parse %s: %s", binary, exc)
        return []
    if pe is None:
        return []
    base = try_parse_int(getattr(pe.optional_header, "imagebase", None))
    if base is None or base < 0:
        return []
    out: list[tuple[int, int, str]] = []
    for entry in pe.exceptions:
        if not isinstance(entry, lief.PE.RuntimeFunctionX64):
            continue
        info = entry.unwind_info
        if info is not None and info.chained is not None:
            continue
        rva_start = try_parse_int(getattr(entry, "rva_start", None))
        rva_end = try_parse_int(getattr(entry, "rva_end", None))
        if rva_start is None or rva_end is None or rva_start < 0 or rva_end < 0:
            continue
        size = rva_end - rva_start
        if size > 0:
            va = base + rva_start
            out.append((va, size, f"fcn.{va:08x}"))
    return sorted(set(out))


def _interval_contains(
    intervals: list[tuple[int, int]], *, strict_start: bool
) -> Callable[[int], bool]:
    starts = [lo for lo, _hi in intervals]
    prefix_max_end = [0]
    for _lo, hi in intervals:
        prefix_max_end.append(max(prefix_max_end[-1], hi))
    locate = bisect.bisect_left if strict_start else bisect.bisect_right

    def contains(va: int) -> bool:
        index = locate(starts, va)
        return index > 0 and prefix_max_end[index] > va

    return contains


def _extent_contains(extents: list[tuple[int, int]]) -> Callable[[int], bool]:
    """Whether a VA falls strictly inside a sorted ``(start, size)`` extent."""
    return _interval_contains([(s, s + sz) for s, sz in extents], strict_start=True)


def _ranges_contains(ranges: list[tuple[int, int]]) -> Callable[[int], bool]:
    """Whether a VA falls in any ``[lo, hi)`` range; ranges need not be sorted."""
    return _interval_contains(sorted(ranges), strict_start=False)


def _ranges_containing(
    ranges: list[tuple[int, int]],
) -> Callable[[int], Iterator[tuple[int, int]]]:
    """Every ``[lo, hi)`` range holding a VA, latest start first; ranges need not be sorted.

    The prefix-max of ends stops the walk back only once no earlier range
    reaches the VA, so a short range starting inside a wider one cannot hide it.
    """
    ordered = sorted(ranges)
    starts = [lo for lo, _hi in ordered]
    prefix_max_end = list(itertools.accumulate((hi for _lo, hi in ordered), max))

    def containing(va: int) -> Iterator[tuple[int, int]]:
        at = bisect.bisect_right(starts, va) - 1
        while at >= 0 and prefix_max_end[at] > va:
            if ordered[at][1] > va:
                yield ordered[at]
            at -= 1

    return containing


def _discover_ne_loader(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: 16-bit NE native loader (None unless NE)."""
    from rebrew.formats.binary_loader import is_ne
    from rebrew.formats.ne_loader import enumerate_ne_functions

    if not is_ne(binary):
        return []
    info = load_binary(binary)
    return [(f.va, f.size, f.name) for f in enumerate_ne_functions(info)]


def _discover_mz_sweep(binary: Path) -> list[tuple[int, int, str]]:
    """Packaged discoverer: 16-bit DOS MZ sweep (None unless MZ)."""
    from rebrew.formats.binary_loader import is_mz

    if not is_mz(binary):
        return []
    return sorted(_mz_capstone_sweep(binary))


#: Packaged discoverers: name -> provider.  Plugins join via the
#: ``rebrew.discoverers`` entry-point group (see :func:`discoverer_map`).
_PACKAGED_DISCOVERERS: dict[str, Discoverer] = {
    "rizin aaa": _discover_rizin_aaa,
    "rizin aa;aap": _discover_rizin_aap,
    "capstone sweep": _discover_capstone_sweep,
    "eh_frame": _discover_eh_frame,
    "elf symbols": elf_function_symbols,
    "pdata": _discover_pdata,
    "ne loader": _discover_ne_loader,
    "mz sweep": _discover_mz_sweep,
}


def discoverer_map() -> dict[str, Discoverer]:
    """Packaged discoverers + ``rebrew.discoverers`` entry-point plugins.

    Merging order: packaged first, then plugins in discovery order.  A
    broken or conflicting plugin is skipped with a warning (discovery
    degrades to the packaged set) instead of bricking onboarding.
    """
    from rebrew.registry import RegistryError, iter_optional_callables, merge_into

    merged: dict[str, Discoverer] = dict(_PACKAGED_DISCOVERERS)
    for reg, discoverer in iter_optional_callables(
        DISCOVERER_ENTRY_POINT_GROUP, logger, expected="discoverer"
    ):
        try:
            merge_into(merged, reg.name, discoverer, reg.origin, group=reg.group)
        except RegistryError as exc:
            logger.warning("skipping %s registration %r: %s", reg.group, reg.name, exc)
    return merged


_DISCOVERERS_LOCK = threading.Lock()
#: Serializes inventory publishes in-process; paired with the per-destination
#: ``file_lock`` in the CLI writer so Windows threads wait instead of raising
#: after ``msvcrt.locking``'s retry window (same shape as stock digests /
#: signature install / vendor).
_DISCOVER_OUTPUT_LOCK = threading.Lock()


def refresh_discoverers() -> dict[str, Discoverer]:
    """Re-run discovery and refresh the discoverer snapshot.

    Long-lived processes can pick up discoverers installed after startup
    without a restart."""
    global _DISCOVERER_MAP

    discovered = discoverer_map()
    with _DISCOVERERS_LOCK:
        _DISCOVERER_MAP = discovered
    return dict(discovered)


_DISCOVERER_MAP = discoverer_map()


def _capstone_sweep(binary: Path) -> list[tuple[int, int, str]]:
    """Linear-sweep candidates from .text: post-padding starts, frame prologues, call targets.

    x86-32/64 uses the full heuristic set (int3/nop padding runs, ``push
    ebp; mov ebp,esp`` prologues, ``e8 rel32`` call targets).  Other arches
    use a minimal sweep of the .text base plus direct call
    targets (``bl``/``blx``, ``jal``, ``bsr``, including Capstone's ``#0x``
    form) via the arch-aware disassembler — until arch-specific padding
    and prologue patterns land with the first real target.
    """
    try:
        info = load_binary(binary)
    except (OSError, ValueError) as exc:
        logger.warning("capstone sweep: cannot load %s: %s", binary, exc)
        return []
    text = next((s for s in info.sections.values() if s.name.lower() == ".text"), None)
    if text is None:
        return []
    # Past its raw data a section has no file bytes: what follows is the next
    # section or the overlay, and decoding it would fabricate starts.
    file_size = min(text.size, text.raw_size)
    if file_size <= 0 or text.file_offset < 0:
        return []
    if text.file_offset + file_size > len(info.data):
        return []
    data = info.data
    raw = data[text.file_offset : text.file_offset + file_size]
    va_base = text.va

    arch = getattr(info, "arch", "") or ""
    text_end = text.va + text.size
    # Direct call targets inside .text (x86 ``e8 rel32``, ``bl``/``blx``, ``jal``, ``bsr``).
    starts: set[int] = {va_base}
    for _addr, _size, mnem, op_str in iter_decoded(info, text.va, file_size):
        target = direct_call_target(mnem, op_str)
        if target is not None and text.va <= target < text_end:
            starts.add(target)
    if arch and not arch.startswith("x86"):
        # Minimal non-x86 sweep: .text base + direct call targets.
        return [(va, 0, f"fcn.{va:08x}") for va in sorted(starts)]

    # Bytes after padding runs (int3 / nop alignment, documented
    # multi-byte NOP forms only; never a bare 0x0F, which is a real opcode)
    n = len(raw)
    pos = 0
    for m in _PADDING_RUN_RE.finditer(raw):
        i = m.start()
        if i < pos:
            continue
        if i >= n - 1:
            break
        j = m.end()
        while j < n:
            b = raw[j]
            if b in (0xCC, 0x90):
                j += 1
                continue
            nop_len = x86_multibyte_nop_len(raw, j) if b in (0x0F, 0x66) else 0
            if nop_len:
                j += nop_len
                continue
            break
        # a padding run of >= 3 bytes: the byte after it starts a function.
        if j - i >= 3 and j < n:
            starts.add(va_base + j)
        pos = j
    for m in _PROLOGUE_RE.finditer(raw):
        starts.add(va_base + m.start())

    funcs: list[tuple[int, int, str]] = [(va, 0, f"fcn.{va:08x}") for va in sorted(starts)]
    return funcs


def _is_padding(info: Any, va: int, end: int) -> bool:
    """True when [va, end) disassembles to nothing but padding bytes.

    A read failure raises: treating it as ``False`` ("not padding") selects the
    full gap as the function size and swallows every start between ``ret`` and
    the next candidate, which then ships as a validated inventory.
    """
    try:
        raw = _analysis.extract_bytes(info, va, end - va)
    except Exception as exc:
        _report_prologue_read_failed(
            "could not read %d bytes at 0x%x for a padding test (%s); "
            "refusing to size functions without the padding check",
            end - va,
            va,
            exc,
        )
        raise PaddingReadError(
            f"could not read {end - va} bytes at 0x{va:x} for a padding test ({exc})"
        ) from exc
    return is_x86_padding_bytes(raw)


#: Warn once when a failed read makes a prologue or padding test inconclusive.
#: The lock protects this flag when sweep workers probe in parallel.
_prologue_read_failed = False
_prologue_lock = threading.Lock()


def _report_prologue_read_failed(message: str, *args: object) -> None:
    """Warn once per process that a prologue/padding read failed."""
    global _prologue_read_failed
    with _prologue_lock:
        if _prologue_read_failed:
            return
        _prologue_read_failed = True
    logger.warning(message, *args)


def _function_start(info: Any, va: int) -> int | None:
    """Return the prologue VA after optional nop padding, or None.

    The second way a function ends, alongside trailing padding: the next
    function begins.  A compiler prologue is `push ebp; mov ebp, esp`,
    `sub esp, imm`, or the SEH form `push -1; push <handler>`, and MSVC pads
    the join with `nop` (or `int3`, which it uses between functions in a
    code segment).  Deliberately narrow: a false positive truncates a real
    function, so anything that is not one of those exact shapes returns None
    and the caller keeps the conservative gap.
    """
    try:
        window = _analysis.extract_bytes(info, va, 16)
    except Exception as exc:
        _report_prologue_read_failed(
            "could not read 16 bytes at 0x%x for a prologue test (%s); "
            "every such failure is treated as 'not a prologue', so a "
            "systematic read problem looks exactly like 'no boundaries "
            "found' -- which is how a fix that did nothing once shipped",
            va,
            exc,
        )
        return None
    if not window:
        return None
    i = 0
    while i < len(window) and window[i] in (0x90, 0xCC):
        i += 1
    # The `a1` (`mov eax, [<global>]`) and `[esp+4]` openers in
    # ``is_function_opener`` stay narrow because this is only consulted
    # directly after a `ret`, which keeps a mid-function instance harmless.
    return va + i if is_function_opener(window[i:]) else None


#: The version of the discovery rule: which function starts, extents and kinds
#: :func:`discover_functions` and the coverage grid produce.  Bump it in every
#: change that moves a start, an extent or a kind of any binary's functions;
#: ``rebrew.analyse`` stamps each analysis with it and ``rebrew.vocabulary``
#: answers the current one, so a client can tell an analysis made under an
#: older rule (docs/CLI.md, "Discovery rule").
DISCOVERY_RULE = 1

#: Bytes decoded past a function start that has no known successor.
_UNBOUNDED_WINDOW = 0x400


def _section_code_end(s: Any) -> int:
    sz, rsz = s.size, s.raw_size
    if sz > 0 and rsz > 0:
        return int(s.va) + (min(rsz, sz))
    if sz > 0:
        return int(s.va) + int(sz)
    if rsz > 0:
        return int(s.va) + int(rsz)
    return int(s.va)


def _code_limit_index(
    info: Any,
) -> tuple[
    tuple[int, ...],
    tuple[int, ...],
    tuple[tuple[int, int, int], ...],
    list[int],
    tuple[tuple[int, int], ...],
]:
    """Section index and sorted data-directory starts for repeated limits.

    Mirrors ``section_at_va`` selection (sorted starts, prefix-max extent
    ends, first containing section walking back) so precomputing the index
    once per discovery matches the ``_code_limit_for`` scan exactly, overlaps included.
    """
    sections = getattr(info, "sections", None) or {}
    values = sections.values() if hasattr(sections, "values") else sections
    ordered = tuple(sorted(values, key=lambda s: s.va))
    prefix_max: list[int] = []
    ordered_spans: list[tuple[int, int, int]] = []
    running = -1
    for s in ordered:
        full_end = s.va + (s.size or s.raw_size)
        running = max(running, full_end)
        prefix_max.append(running)
        ordered_spans.append((s.va, full_end, _section_code_end(s)))
    dir_starts = sorted(d.va for d in getattr(info, "data_directories", ()))
    mapping_spans = tuple((s.va, _section_code_end(s)) for s in values)
    return (
        tuple(s.va for s in ordered),
        tuple(prefix_max),
        tuple(ordered_spans),
        dir_starts,
        mapping_spans,
    )


def _code_limit_for(
    index: tuple[
        tuple[int, ...],
        tuple[int, ...],
        tuple[tuple[int, int, int], ...],
        list[int],
        tuple[tuple[int, int], ...],
    ],
    va: int,
) -> int | None:
    """Code limit for *va* via a precomputed index; see :func:`_code_limit_index`."""
    starts, prefix_max, ordered_spans, dir_starts, mapping_spans = index
    at = bisect.bisect_right(starts, va) - 1
    while at >= 0:
        if va >= prefix_max[at]:
            break
        s_va, full_end, code_end = ordered_spans[at]
        if va < full_end:
            if s_va <= va < code_end:
                if dir_starts:
                    at_dir = bisect.bisect_right(dir_starts, va)
                    if at_dir < len(dir_starts) and dir_starts[at_dir] < code_end:
                        return dir_starts[at_dir]
                return code_end
            break
        at -= 1
    # Fallback scan in mapping order when the selected section does not hold
    # *va* by its min(size, raw_size) end (or none did).
    for s_va, code_end in mapping_spans:
        if s_va <= va < code_end:
            if dir_starts:
                at_dir = bisect.bisect_right(dir_starts, va)
                if at_dir < len(dir_starts) and dir_starts[at_dir] < code_end:
                    return dir_starts[at_dir]
            return code_end
    return None


def _refined(
    info: Any,
    funcs: list[tuple[int, int, str]],
    vouched: frozenset[int],
    thunks: frozenset[int],
) -> list[tuple[int, int, str]]:
    """:func:`_validate_and_refine`, kept per image and candidate list.

    A verbose run always refines, because refining logs each recovered start.
    """
    refined: list[tuple[int, int, str]] = []

    def refine() -> list[tuple[int, int, str]] | None:
        refined[:] = _validate_and_refine(info, funcs, vouched=vouched, thunks=thunks)
        return None if _prologue_read_failed else refined

    if not PERSISTENT_CACHES.get() or logger.isEnabledFor(logging.INFO):
        refine()
        return refined
    key = image_key(info, funcs, sorted(vouched), sorted(thunks))
    stored = command_facts("function-starts", *_sweep_modules()).get(key, refine)
    return refined if stored is None else [(va, size, name) for va, size, name in stored]


def _validate_and_refine(
    info: Any,
    funcs: list[tuple[int, int, str]],
    *,
    vouched: frozenset[int] = frozenset(),
    thunks: frozenset[int] = frozenset(),
) -> list[tuple[int, int, str]]:
    """Drop candidates that are inside another function's span; size = gap, trimmed of padding.

    A start in *vouched* (one an unwind record names) is never dropped: code
    that ends in a call to a noreturn function runs straight into the next
    function with no ``ret``.  A start in *thunks* (an import thunk, ``jmp
    [iat slot]``) ends the function before it and is never returned: it is
    an import, not a function, whatever bytes follow it.

    A candidate is a *real* function start when the previous function's code
    reaches a ``ret`` followed by padding before the candidate.  If the code
    runs straight into the candidate with no ret+padding boundary, the
    candidate is a false positive (a call target inside the previous
    function).  Sizes are the gap to the next validated start, minus trailing
    padding — the size a compiler actually emits.  No extent runs past
    the code limit (:func:`_code_limit_for`), and no candidate inside a declared PE data directory
    is a function; a function with no successor before that limit ends at its
    first ``ret``, and has size 0 (unknown) without one.
    """
    # Precompute section ends and data-directory indexes once: this loop
    # runs per candidate, and rescanning sections/dirs per candidate was
    # pure overhead on whole-image discovery.
    code_index = _code_limit_index(info)
    dir_intervals = sorted((d.va, d.va + d.size) for d in getattr(info, "data_directories", ()))
    dir_starts_idx = [lo for lo, _hi in dir_intervals]
    dir_prefix_max: list[int] = []
    _best = 0
    for _lo, _hi in dir_intervals:
        _best = max(_best, _hi)
        dir_prefix_max.append(_best)

    def _in_dir(va: int) -> bool:
        at = bisect.bisect_right(dir_starts_idx, va) - 1
        while at >= 0 and dir_prefix_max[at] > va:
            if dir_intervals[at][1] > va:
                return True
            at -= 1
        return False

    funcs = sorted(
        [
            *(f for f in funcs if not _in_dir(f[0])),
            *((va, IMPORT_THUNK_SIZE, "") for va in thunks),
        ],
        key=itemgetter(0),
    )
    vouched |= thunks
    starts = Counter(f[0] for f in funcs)
    out: list[tuple[int, int, str]] = []
    # After an interior candidate is dropped, the decode of funcs[i] resumes where it stopped (at
    # that candidate, with no ret before it) instead of starting over: a run of call targets cost
    # one decode per dropped candidate from the function's start.  ``(decoded_end, last mnemonic)``.
    resume: tuple[int, str] | None = None
    # Reversed stack: pop() = current, pending[-1] = next; dropping or inserting
    # the next candidate is O(1) instead of O(N) list shifting.
    pending = list(reversed(funcs))
    while pending:
        cur = pending.pop()
        va, _s, name = cur
        if va in thunks:
            continue
        nxt = pending[-1][0] if pending else None
        limit = _code_limit_for(code_index, va)
        if nxt is not None and limit is not None and nxt > limit:
            nxt = None
        gap = (nxt - va) if nxt else None
        window = gap or (_UNBOUNDED_WINDOW if limit is None else min(_UNBOUNDED_WINDOW, limit - va))

        # Find the function's end within the gap.  The FIRST ret is not it when
        # the function returns early and keeps going -- so the sweep records the
        # first ret and, past it, the first ret that a real prologue follows.
        # Only the second ends a function; treating the first as the end truncates
        # every function with an early return, and treating the gap as the end
        # swallows the next function.  `_looks_like_inventory_merge` in
        # rebrew.verify.cli scans for the same openers, so the two agree on what a
        # merge is.
        ret_end = None
        boundary_end = None
        boundary_start = None
        decoded_end, last_mnemonic = resume if resume is not None else (va, "")
        resume = None
        try:
            rem = max(0, window - (decoded_end - va))
            for insn_addr, insn_size, mnem, _op_str in iter_decoded(info, decoded_end, rem):
                last_mnemonic = mnem
                decoded_end = insn_addr + insn_size
                if not mnem.startswith("ret"):
                    continue
                if ret_end is None:
                    ret_end = decoded_end - va
                boundary_start = _function_start(info, decoded_end)
                if boundary_start is not None:
                    boundary_end = decoded_end - va
                    break
        except Exception:
            # Disassembly failure at this candidate: ret_end stays None, so the
            # size falls back to the raw gap. Log it; a mis-sized function in
            # the catalog is otherwise indistinguishable from a correct one.
            logger.debug(
                "instruction sweep failed at candidate 0x%x (size = raw gap)", va, exc_info=True
            )

        # Drop an interior candidate only when decoding reaches it without a
        # return, tail jump or padding boundary. Keep it if decoding finds no instructions.
        # Only code that decodes all the way to the candidate runs into it: a
        # window cut short (the section's file bytes end first, as at the end of
        # an ELF `.plt`) proves nothing.  A prefixed jump (`bnd jmp`, `notrack
        # jmp`) is a tail jump, and `nop` is padding, like int3/hlt/ud2.
        hit_nxt = (
            ret_end is None
            and gap is not None
            and nxt is not None
            and nxt not in vouched
            and decoded_end >= nxt
            and last_mnemonic
            and (
                last_mnemonic.rsplit(None, 1)[-1] != "jmp"
                if " " in last_mnemonic
                else last_mnemonic != "jmp"
            )
            and last_mnemonic not in ("int3", "hlt", "ud2", "nop")
        )

        if hit_nxt:
            # code runs straight into the next candidate with no ret; that
            # candidate is a false positive inside this function: drop it.
            removed = pending.pop()[0]
            starts[removed] -= 1
            if not starts[removed]:
                del starts[removed]
            resume = (decoded_end, last_mnemonic)
            pending.append(cur)
            continue

        # A `ret` immediately followed by a real prologue ends the function just
        # as surely as trailing padding does -- and it means the discoverers
        # MISSED the function that starts there.  Recovered here, before the
        # size is decided, so the new candidate takes part in the normal
        # gap/size logic and the next iteration sizes it too.
        if boundary_start is not None:
            nxt_va = boundary_start
            if nxt_va not in starts:
                starts[nxt_va] += 1
                pending.append((nxt_va, 0, f"fcn.{nxt_va:x}"))
                logger.info(
                    "discoverer missed a function at 0x%x (inside 0x%x); recovered "
                    "from the ret-then-prologue boundary",
                    nxt_va,
                    va,
                )

        if ret_end is not None and gap is not None:
            tail = gap - ret_end
            # `ret_end` is the function's size only when what follows is padding.
            # Without this, a candidate whose successor is far away keeps the
            # whole gap as its size and swallows every function in between --
            # guild-rebrew's inventory held 0x1000d8a0 at 2208 bytes where the
            # binary has a function ending at +142 and another at +144.
            size = (
                boundary_end
                if boundary_end is not None and boundary_end < gap
                else ret_end
                if tail > 0 and nxt is not None and _is_padding(info, va + ret_end, nxt)
                else gap
            )
        else:
            size = gap if gap is not None else (ret_end or 0)
        out.append((va, size, name))
    return out


def _mz_capstone_sweep(binary: Path) -> list[tuple[int, int, str]]:
    """Linear-sweep candidates for a plain DOS MZ executable.

    Rizin cannot analyze MZ; the code region (after the header + relocation
    table) is swept in 16-bit mode for the classic cdecl prologue
    ``push bp; mov bp,sp``, padding runs, the CS:IP entry point, and
    ``e8 rel16`` call targets inside the region.  VAs are linear
    ``segment*16+offset`` addresses (the DOS convention).
    """
    from rebrew.formats.binary_loader import parse_mz_header

    h = parse_mz_header(binary)
    with Path(binary).open("rb") as f:
        f.seek(h["code_offset"])
        raw = f.read(h["code_size"])
    if not raw:
        return []
    # VAs are segment-relative linear addresses: the code region starts at
    # VA 0 and the header's code segment ``e_cs`` lands at ``e_cs*16``
    # (entry at ``e_cs*16 + e_ip``), consistent with load_binary's pseudo
    # .text section.  VA(F) = F - code_offset.
    va_base = h["va_base"]
    starts: set[int] = set()

    starts.add(va_base)
    entry = h["entry_va"]
    if va_base <= entry < va_base + len(raw):
        starts.add(entry)
    # Bytes after padding runs (nop alignment)
    n = len(raw)
    for m in _NOP_RUN_RE.finditer(raw):
        end = m.end()
        if end < n:
            starts.add(va_base + end)
    for m in _PROLOGUE_RE.finditer(raw):
        starts.add(va_base + m.start())
    # Direct-call targets (e8 rel16) inside the region
    try:
        import capstone

        from rebrew.binary.analysis import capstone_handle
        from rebrew.formats.binary_loader import parse_branch_immediate

        md = capstone_handle(capstone.CS_ARCH_X86, capstone.CS_MODE_16, detail=False)
    except Exception:
        logger.debug(
            "16-bit capstone unavailable; direct-call targets in %d bytes at 0x%x skipped",
            len(raw),
            va_base,
            exc_info=True,
        )
        md = None
    if md is not None:
        for _addr, _size, mnem, op_str in md.disasm_lite(raw, va_base):
            if (
                mnem == "call"
                and (tgt := parse_branch_immediate(op_str)) is not None
                and va_base <= tgt < va_base + n
            ):
                starts.add(tgt)

    # Sizes: extent up to the next candidate (linear-sweep convention);
    # the last candidate runs to the end of the code region.
    ordered = sorted(starts)
    region_end = va_base + n
    out: list[tuple[int, int, str]] = []
    for i, va in enumerate(ordered):
        end = ordered[i + 1] if i + 1 < len(ordered) else region_end
        out.append((va, max(0, end - va), f"fcn.{va:04x}"))
    return out


def _is_discovery_result(found: Any) -> bool:
    """True when *found* is a list of ``(va >= 0, size >= 0, name: str)`` rows."""
    return isinstance(found, list) and all(
        isinstance(row, tuple)
        and len(row) == 3
        and isinstance(row[0], int)
        and isinstance(row[1], int)
        and isinstance(row[2], str)
        and row[0] >= 0
        and row[1] >= 0
        for row in found
    )


#: Providers that do not read one another, started together: two rizin child
#: processes and the in-process capstone sweep.
_CONCURRENT_PROVIDERS = ("rizin aaa", "rizin aa;aap", "capstone sweep")


def _run_providers(
    names: list[str],
    binary: Path,
    d: Discovery,
    *,
    providers: dict[str, Discoverer],
    started: dict[str, Future[Any]] | None = None,
) -> dict[str, list[tuple[int, int, str]]]:
    """Run named providers, recording per-source counts on *d*.

    A name in *started* takes that future's result instead of calling the
    provider again. A provider that raises, or returns anything but a list of
    ``(va: int >= 0, size: int >= 0, name: str)`` rows, is recorded as empty
    (one broken backend cannot abort the merge).  Returns
    ``{name: [(va, size, name)]}``.
    """
    out: dict[str, list[tuple[int, int, str]]] = {}
    for name in names:
        fn = providers.get(name)
        if fn is None:
            continue
        try:
            found = started[name].result() if started and name in started else fn(binary)
        except Exception as exc:
            logger.warning("discoverer %r failed (skipped): %s", name, exc)
            found = []
        if not _is_discovery_result(found):
            logger.warning(
                "discoverer %r returned %s (expected list[(va, size, name)]; skipped)",
                name,
                type(found).__name__,
            )
            found = []
        d.sources[name] = len(found)
        out[name] = found
    return out


def _merge_union(
    found: dict[str, list[tuple[int, int, str]]], *, min_size: int = 0
) -> dict[int, tuple[int, str]]:
    """Prefer-larger-size union over provider outputs."""
    merged: dict[int, tuple[int, str]] = {}
    for funcs in found.values():
        for va, size, name in funcs:
            if min_size and size < min_size:
                continue
            cur = merged.get(va)
            if cur is None or size > cur[0]:
                merged[va] = (size, name)
    return merged


def discover_functions(binary: Path, *, min_size: int = 8) -> Discovery:
    """Chain packaged + plugin discoverers and merge into validated functions.

    For NE, use the native loader because rizin reports file offsets. For DOS
    MZ, size the 16-bit sweep candidates by the gap to the next start.
    Other formats merge unwind records, symbols, rizin and a Capstone sweep,
    then validate heuristic extents. Plugins join each branch under their
    ``rebrew.discoverers`` entry-point name.
    """
    from rebrew.formats.binary_loader import is_mz, is_ne

    d = Discovery()
    # Copy under the lock: refresh_discoverers swaps the map object, so the
    # snapshot keeps one generation for the whole merge below.
    with _DISCOVERERS_LOCK:
        providers = dict(_DISCOVERER_MAP)
    plugins = [n for n in providers if n not in _PACKAGED_DISCOVERERS]

    if is_ne(binary):
        merged = _merge_union(
            _run_providers(["ne loader", *plugins], binary, d, providers=providers),
            min_size=min_size,
        )
        d.functions = sorted((va, size, name) for va, (size, name) in merged.items())
        return d

    if is_mz(binary):
        # Sizes are unknown in a bare MZ sweep (no symbol table); estimate
        # each candidate's extent as the gap to the next candidate so
        # --min-size is honored (a size-0 filter would drop everything).
        merged = _merge_union(
            _run_providers(["mz sweep", *plugins], binary, d, providers=providers)
        )
        pairs = sorted(merged.items())
        sized: list[tuple[int, int, str]] = []
        for idx, (va, (_size, name)) in enumerate(pairs):
            nxt = pairs[idx + 1][0] if idx + 1 < len(pairs) else va + 0x100
            sized.append((va, max(1, nxt - va), name))
        d.functions = [f for f in sized if f[1] >= min_size]
        return d

    # The rizin analyses are child processes and the sweep needs none of their
    # output: start all three, then merge in the order below. Cap the pool at
    # the CPUs this process may run on (``utils.available_cpus``): a pinned
    # process must not spawn provider threads past its affinity.
    # Submit stays inside the shutdown finally: a raise while building
    # ``started`` (BrokenThreadPool, cancel during interpreter shutdown)
    # previously leaked the pool and its in-flight workers.
    pool = context_thread_pool(min(len(_CONCURRENT_PROVIDERS), available_cpus()))
    try:
        started = {
            name: pool.submit(providers[name], binary)
            for name in _CONCURRENT_PROVIDERS
            if name in providers
        }
        return _merge_discovered(binary, d, providers, plugins, started, min_size)
    finally:
        pool.shutdown(wait=True)


#: Sources whose key is not how a sentence names them.
_SOURCE_NAMES = {
    "merged-rizin": "rizin",
    "elf symbols": "ELF symbols",
    "capstone sweep": "a capstone sweep",
}


def _source_counts(sources: dict[str, int]) -> list[str]:
    """``"80 from a capstone sweep"`` for each source that found functions.

    The two rizin analyses overlap, so they read as their merged count.
    """
    return [
        f"{count:,} from {_SOURCE_NAMES.get(name, name)}"
        for name, count in sources.items()
        if count and name not in ("rizin aaa", "rizin aa;aap")
    ]


def _warn_without_rizin(sources: dict[str, int]) -> None:
    """Say once that rizin's analyses are missing from the merge, and what is left."""
    used = [_SOURCE_NAMES.get(name, name) for name, count in sources.items() if count]
    listed = " and ".join(filter(None, (", ".join(used[:-1]), *used[-1:])))
    logger.warning(
        "rizin is not installed, so functions come from %s",
        listed or "no other source either",
    )


def _merge_discovered(
    binary: Path,
    d: Discovery,
    providers: dict[str, Discoverer],
    plugins: list[str],
    started: dict[str, Future[Any]],
    min_size: int,
) -> Discovery:
    """The rizin, unwind, symbol, plugin and sweep candidates merged and validated."""
    from rebrew.formats.binary_loader import iat_slot_vas

    found = _run_providers(
        ["rizin aaa", "rizin aa;aap", "eh_frame", "pdata", "elf symbols", *plugins],
        binary,
        d,
        providers=providers,
        started=started,
    )
    # Merge: prefer-larger-size union over every provider (rizin strategies
    # and plugins alike); the merged-rizin count tracks the rizin pair only.
    merged = _merge_union(found)
    symbols = {va: (size, name) for va, size, name in found.get("elf symbols", [])}
    merged.update(symbols)
    # Count distinct rizin VAs directly: the full ``_merge_union`` copy/sort
    # was discarded except for its length.
    d.sources["merged-rizin"] = len(
        {va for k in ("rizin aaa", "rizin aa;aap") if k in found for va, _size, _name in found[k]}
    )

    sweep = _run_providers(["capstone sweep"], binary, d, providers=providers, started=started)[
        "capstone sweep"
    ]
    sweep_names = {va: name for va, _, name in sweep}
    for va, name in sweep_names.items():
        if va not in merged:
            merged[va] = (0, name)
    d.sources["capstone sweep"] = len(sweep_names)
    if shutil.which("rizin") is None:
        _warn_without_rizin(d.sources)

    # An unwind record is the compiler's own statement of a function's extent:
    # any other candidate inside one is a branch target, not a function.
    unwind = {
        va: size for source in ("eh_frame", "pdata") for va, size, _name in found.get(source, [])
    }
    extents = sorted(unwind.items())
    if extents:
        inside = _extent_contains(extents)
        merged = {va: entry for va, entry in merged.items() if va in symbols or not inside(va)}

    # A PE's import address table is pointer data, and MSVC can open .text with
    # it (Win2k notepad): a sweep reads its slots as code, so no candidate may
    # start between its first and last slot.
    slots = iat_slot_vas(binary)
    if slots:
        first_slot, last_slot = min(slots), max(slots)
        merged = {va: entry for va, entry in merged.items() if not first_slot <= va <= last_slot}

    # An import thunk (`jmp [iat slot]`) is an import, not a function, whatever
    # follows it: no candidate starts at or inside one, and the refine pass
    # keeps it only as the boundary that ends the code before it.
    thunks = frozenset(find_import_stubs(binary))
    in_thunk = {va + offset for va in thunks for offset in range(IMPORT_THUNK_SIZE)}
    merged = {va: entry for va, entry in merged.items() if va not in in_thunk}

    # Validate: drop candidates that fall inside a larger span. ``ordered``
    # is already VA-sorted, so the kept list needs no second sort.
    ordered = sorted(merged.items())
    funcs: list[tuple[int, int, str]] = []
    for i, (va, (size, name)) in enumerate(ordered):
        nxt_va = ordered[i + 1][0] if i + 1 < len(ordered) else None
        if nxt_va is not None and nxt_va - va <= 2 and va not in symbols:
            continue  # duplicate/adjacent junk
        funcs.append((va, size, name))

    # Refine heuristic extents using decoded boundaries and padding.
    info = None
    try:
        info = load_binary(binary)
        funcs = _refined(info, funcs, frozenset(unwind) | frozenset(symbols), thunks)
    except PaddingReadError:
        # A failed padding read used to select the full gap and swallow starts
        # between ret and the next candidate; refuse instead of shipping that.
        raise
    except Exception as exc:
        # Unvalidated gap-based sizes are still emitted for other refine
        # failures, but the user must know the refine pass was skipped.
        logger.warning("size refine step failed (emitting unvalidated sizes): %s", exc)

    funcs = [
        (va, symbols[va][0] if va in symbols and symbols[va][0] else unwind.get(va, size), name)
        for va, size, name in funcs
    ]
    if info is not None and getattr(info, "format", "") == "elf":
        plt = [(s.va, s.va + s.size) for s in info.sections.values() if s.name.startswith(".plt")]
        in_plt = _ranges_contains(plt)
        funcs = [f for f in funcs if not in_plt(f[0])]
        in_code = _ranges_containing(
            [
                (s.va, s.va + s.size)
                for s in info.sections.values()
                if s.is_code and not s.name.startswith(".plt")
            ]
        )

        def _clamped(va: int, size: int, name: str) -> tuple[int, int, str]:
            hi = next((hi for _lo, hi in in_code(va)), None)
            return (va, size if hi is None else min(size, hi - va), name)

        funcs = [_clamped(va, size, name) for va, size, name in funcs]
    funcs = [f for f in funcs if f[1] >= min_size or (f[0] in symbols and symbols[f[0]][0] > 0)]

    d.functions = funcs
    return d


@app.callback(invoke_without_command=True)
def main(
    binary: Path | None = typer.Argument(
        None, help="Binary path (default: configured project target)"
    ),
    output: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write function_structure.json to this path (default: stdout as text)",
        metavar="<path>",
    ),
    min_size: int = typer.Option(8, "--min-size", help="Drop functions smaller than this", min=0),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum functions to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many functions before listing"),
    fields: str | None = typer.Option(
        None,
        "--fields",
        help="Comma-separated JSON item fields (envelope fields are always included)",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Enumerate functions with chained strategies and validated sizes."""
    binary = option_default(binary, None)
    output = option_default(output, None)
    min_size = option_default(min_size, 8)
    limit = option_default(limit, None)
    offset = option_default(offset, 0)
    fields = option_default(fields, None)
    json_output = option_default(json_output, False)
    target = option_default(target, None)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    selected_fields = _requested_function_fields(fields, json_mode=json_output)
    bin_path = resolve_binary_arg(binary, target=target, json_mode=json_output)

    try:
        d = discover_functions(bin_path, min_size=min_size)
    except PaddingReadError as exc:
        error_exit(str(exc), json_mode=json_output)
    total = len(d.functions)
    paged = d.functions[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))
    text = "".join(f"0x{va:08x} {name} {size}\n" for va, size, name in paged)

    if output:
        import json

        destination = Path(output)
        try:
            destination.parent.mkdir(parents=True, exist_ok=True)
            # Thread lock pairs with the sidecar ``file_lock``: on Windows
            # ``msvcrt.locking`` raises after its retry window, so concurrent
            # in-process writers (ops workers, parallel discover) must wait
            # on a process lock instead of failing the inventory publish.
            with (
                _DISCOVER_OUTPUT_LOCK,
                file_lock(destination.with_suffix(destination.suffix + ".lock")),
            ):
                if destination.exists():
                    import msgspec

                    previous = msgspec.json.decode(read_json_text(destination))
                    if not isinstance(previous, list) or any(
                        not isinstance(row, dict) for row in previous
                    ):
                        raise ValueError("existing output is not a native function inventory")
                    if any(row.get("extent_history") for row in previous):
                        raise ValueError(
                            "inventory contains reviewed extent history; reconcile it or choose a new output path"
                        )
                atomic_write_text(
                    destination,
                    json.dumps(
                        [{"va": va, "size": size, "name": name} for va, size, name in d.functions],
                        indent=2,
                    )
                    + "\n",
                )
        except (OSError, ValueError) as exc:
            error_exit(str(exc), json_mode=json_output)

    if json_output:
        rows = _function_rows(paged, selected_fields)
        json_print(
            {
                "binary": str(bin_path),
                "functions": total,
                "sources": d.sources,
                "output": output,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "items": rows,
                "sample": rows[:10],
            }
        )
    else:
        console.print(
            f"{counted(total, 'function')}, candidates: {', '.join(_source_counts(d.sources)) or 'none'}"
        )
        print_truncated_if(
            truncated,
            len(paged),
            total,
            offset_val,
            limit_val,
            hint="increase --limit or use --json for all",
        )
        if output:
            console.print(f"  wrote {output}")
        else:
            print(text, end="")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
