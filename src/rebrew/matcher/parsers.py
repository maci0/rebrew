"""Object file and binary parsers for rebrew.

Provides functions to extract symbol bytes and relocation offsets from
object files (COFF and OMF ``.obj``, ELF ``.o``, Mach-O ``.o``) and to extract
function bytes from linked binaries (PE, ELF, Mach-O).

COFF, ELF, and Mach-O parsing is backed by LIEF.  LIEF cannot read OMF:
OMF16 objects go through :mod:`rebrew.formats.omf16`, other OMF objects are
converted to COFF with objconv first.
"""

from __future__ import annotations

import logging
import os
import re
import struct
import threading
from collections import OrderedDict
from dataclasses import dataclass
lazy import bisect
lazy import io
lazy import warnings
lazy from collections.abc import Iterable, Sequence
lazy from pathlib import Path
lazy from typing import Any

from rebrew.formats.binary_loader import PADDING_BYTES
lazy from rebrew.compare.coff_reloc import CoffRelocRecord
lazy from rebrew.formats.binary_loader import decode_binary_name, lief
lazy from rebrew.utils import is_racy_stat as _is_racy_stat
lazy from rebrew.utils import try_parse_int

_PADDING_STRIP = bytes(PADDING_BYTES)

_IMAGE_FILE_MACHINE_POWERPCBE = 0x01F2
_COFF_RELOC_SIZE = 10  # IMAGE_RELOCATION
_MACHO_RELOC_SIZE = 8  # relocation_info, scattered_relocation_info
_MACHO_R_SCATTERED = 0x80000000
_PPC_RELOC_PAIR = 1

log = logging.getLogger(__name__)

__all__ = [
    "alternate_obj_symbols",
    "detect_obj_format",
    "detect_obj_format_data",
    "extract_function_from_binary",
    "list_obj_symbols",
    "parse_coff_bytes_symbol_and_relocs",
    "parse_obj_relocs_full",
    "parse_obj_symbol_and_relocs",
    "parse_obj_symbol_bytes",
]


# ---------------------------------------------------------------------------
# Shared helpers for format-specific parsers
# ---------------------------------------------------------------------------


def _next_symbol_end(sec_offsets: Sequence[int], func_start: int, fallback: int) -> int:
    """End offset of the function at *func_start*: the next symbol's offset
    in *sec_offsets* (sorted ascending), or *fallback* (section end) when
    there is no later symbol.  Shared by the COFF/ELF/Mach-O extractors."""
    idx = bisect.bisect_right(sec_offsets, func_start)
    if idx < len(sec_offsets):
        return sec_offsets[idx]
    return fallback


def _elf_section_is_rela(elf: Any) -> bool:
    """True when the ELF's relocation sections are RELA (explicit addends).

    MIPS/PPC objects are commonly REL, where the addend lives in the slot
    bytes and LIEF reports ``addend == 0``; only a RELA section (``SHT_RELA``)
    carries an explicit addend the linker uses instead of the inline field.
    """
    for section in elf.sections:
        if "rela" in section.name.lower() or "rela" in str(section.type).lower():
            return True
    return False


def _extract_reloc_name(reloc: Any) -> str:
    """Extract target symbol name from a relocation entry."""
    if hasattr(reloc, "symbol") and reloc.symbol is not None:
        return decode_binary_name(getattr(reloc.symbol, "name", ""))
    return ""


def _collect_relocs(relocations: Iterable[Any], func_start: int, func_end: int) -> dict[int, str]:
    """Relocation offsets inside a function's byte range, mapped to symbol names."""
    offsets: dict[int, str] = {}
    for reloc in relocations:
        rva = reloc.address
        if func_start <= rva < func_end:
            offsets[rva - func_start] = _extract_reloc_name(reloc)
    return offsets


# ---------------------------------------------------------------------------
# Type-aware object relocation extraction
# ---------------------------------------------------------------------------


def parse_obj_relocs_full(obj_path: str | Path, symbol: str) -> list[CoffRelocRecord]:
    """Return the typed relocations the object parser recovered for ``symbol``."""
    _, _, records = parse_obj_symbol_and_relocs(obj_path, symbol)
    return records


def parse_obj_symbol_and_relocs(
    obj_path: str | Path, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Parse an object ONCE, returning (code_bytes, reloc_offsets, typed_records).

    ``compile_and_compare``/``_test_multi`` call this instead of
    ``parse_obj_symbol_bytes`` then ``parse_obj_relocs_full``, so the hot
    compile path parses the object once rather than twice.
    """

    path_str = str(obj_path)
    cached_coff = _peek_parsed_coff(path_str)
    if cached_coff is not None:
        return _extract_from_parsed_coff(cached_coff, symbol)
    cached_elf = _peek_parsed_elf(path_str)
    if cached_elf is not None:
        return _extract_from_parsed_elf(cached_elf, symbol)

    # Read the magic prefix to select the parser. OMF needs the full object,
    # so finish reading it from the same handle. LIEF reads other files itself.
    try:
        with Path(obj_path).open("rb") as handle:
            magic = handle.read(4)
            fmt = detect_obj_format_data(magic)
            data = magic + handle.read() if fmt == "omf" else None
    except OSError as exc:
        log.debug("cannot read object %s: %s", obj_path, exc)
        return None, None, []
    if fmt == "elf":
        return _parse_elf_cached(path_str, symbol)
    if fmt == "macho":
        macho_records: list[CoffRelocRecord] = []
        code, relocs = _parse_macho_symbol_bytes(str(obj_path), symbol, macho_records)
        return code, relocs, macho_records
    if fmt == "omf":
        from rebrew.formats.omf16 import is_omf16, parse_obj_omf16

        assert data is not None
        if is_omf16(data):
            external_fixups: dict[int, str] = {}
            code, reloc_dict = parse_obj_omf16(
                obj_path, symbol, data=data, external_fixups=external_fixups
            )
            if code is not None:
                types = {"disp32": 0x06, "rel32": 0x14}
                omf_records = (
                    [
                        CoffRelocRecord(off, types[kind], external_fixups[off], "omf-i386")
                        if off in external_fixups and kind in types
                        else CoffRelocRecord(off, 0, kind, "omf-inferred")
                        for off, kind in reloc_dict.items()
                    ]
                    if any(
                        off in external_fixups and kind in types for off, kind in reloc_dict.items()
                    )
                    else []
                )
                return code, reloc_dict, omf_records
            # The built-in parser handles 16-bit MSVC near/far records;
            # objconv is the fallback when it cannot extract the symbol.
        # objconv into a TemporaryDirectory: the .coff is removed per OMF compile.
        import tempfile

        with tempfile.TemporaryDirectory(prefix="omfcoff-") as td:
            coff_path = Path(td) / "conv.coff"
            try:
                _omf_to_coff(obj_path, coff_path)
            except (ValueError, OSError) as exc:
                log.warning("objconv failed for OMF object %s: %s", obj_path, exc)
                return None, None, []
            return _parse_coff(obj_path, coff_path, symbol)

    return _parse_coff(obj_path, None, symbol)


@dataclass(slots=True)
class _CoffSectionData:
    """Plain-Python snapshot of one COFF section (retains no LIEF C++ handles)."""

    content: bytes
    sec_offsets: tuple[int, ...]
    reloc_addrs: tuple[int, ...]
    #: Per-relocation tuple: address, symbol name, raw type, and local symbol value.
    reloc_items: tuple[tuple[int, str, int, int | None], ...]
    relocs_sorted: bool
    fmt: str


@dataclass(slots=True)
class _ParsedCoff:
    """Cached parsed COFF object validated by stat identity (+ bytes when racy)."""

    stat_key: tuple[int, int, int, int]
    data: bytes | None
    sections: dict[int, _CoffSectionData]
    # symbol name -> (section_key, func_start) for first matching symbol with a section
    sym_lookup: dict[str, tuple[int, int]]
    # Populated only when a direct lookup and ordinary spellings both miss.
    aliases: dict[str, list[str]] | None = None


_COFF_MEMO_MAX = 8
_COFF_MEMO: OrderedDict[str, _ParsedCoff] = OrderedDict()
_COFF_MEMO_LOCK = threading.Lock()


def _peek_parsed_coff(path_str: str) -> _ParsedCoff | None:
    """Return a validated cached COFF snapshot for *path_str*, or None on miss/stale."""
    with _COFF_MEMO_LOCK:
        entry = _COFF_MEMO.get(path_str)
    if entry is None:
        return None
    try:
        st = os.stat(path_str)  # ruff: ignore[os-stat] -- hot-path stat without Path churn
    except OSError:
        return None
    stat_key = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
    if entry.stat_key != stat_key:
        with _COFF_MEMO_LOCK:
            # Drop only the stale entry we rejected; leave a peer's fresher
            # publish for the next lookup (same shape as walk_up_to_root).
            if _COFF_MEMO.get(path_str) is entry:
                del _COFF_MEMO[path_str]
        return None
    if _is_racy_stat(st.st_mtime_ns):
        try:
            current_bytes = Path(path_str).read_bytes()
        except OSError:
            return None
        if entry.data is None or current_bytes != entry.data:
            with _COFF_MEMO_LOCK:
                if _COFF_MEMO.get(path_str) is entry:
                    del _COFF_MEMO[path_str]
            return None
    # Promote only when the memo still holds the snapshot we validated (or an
    # identical peer republish). Without this, a hot path under ``-j N`` never
    # refreshes LRU order and the eight-slot memo thrash-evicts live objects,
    # forcing re-parses that race compiler rewrites of the same path.
    with _COFF_MEMO_LOCK:
        peer = _COFF_MEMO.get(path_str)
        if peer is entry or (peer is not None and peer.stat_key == entry.stat_key):
            _COFF_MEMO.move_to_end(path_str)
            return peer
    return entry


def _extract_from_parsed_coff(
    parsed: _ParsedCoff, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Extract ``(code, reloc_offsets, records)`` for *symbol* from a cached COFF snapshot."""
    if symbol.startswith("_"):
        stripped = symbol[1:]
        sym_names = (symbol, stripped, stripped + "_")
    else:
        sym_names = (symbol, "_" + symbol, symbol + "_")

    sym_lookup = parsed.sym_lookup
    hit: tuple[int, int] | None = None
    for candidate in sym_names:
        hit = sym_lookup.get(candidate)
        if hit is not None:
            break
    if hit is None:
        return None, None, []

    sec_key, func_start = hit
    sec = parsed.sections[sec_key]
    func_end = _next_symbol_end(sec.sec_offsets, func_start, len(sec.content))
    code = sec.content[func_start:func_end].rstrip(_PADDING_STRIP)
    if not code:
        return None, None, []

    offsets: dict[int, str] = {}
    records: list[CoffRelocRecord] = []
    reloc_items = sec.reloc_items
    if reloc_items:
        fmt = sec.fmt
        if sec.relocs_sorted:
            lo = bisect.bisect_left(sec.reloc_addrs, func_start)
            hi = bisect.bisect_left(sec.reloc_addrs, func_end, lo=lo)
            window: Any = (reloc_items[idx] for idx in range(lo, hi))
        else:
            window = (item for item in reloc_items if func_start <= item[0] < func_end)
        for rva, name, rtype, sym_val in window:
            rel_off = rva - func_start
            offsets[rel_off] = name
            records.append(
                CoffRelocRecord(
                    offset=rel_off,
                    type=rtype,
                    symbol=name,
                    format=fmt,
                    local_offset=None if sym_val is None else sym_val - func_start,
                )
            )
    return code, offsets, records


def _build_parsed_coff(
    parse_path: str,
    coff: Any,
    stat_key: tuple[int, int, int, int],
    raw_data: bytes | None,
    shared_data: bytes | None = None,
) -> _ParsedCoff:
    """Snapshot all sections, symbols, and relocations from a LIEF COFF object."""
    symbols = list(coff.symbols)
    is_ppc = int(coff.header.machine) == _IMAGE_FILE_MACHINE_POWERPCBE
    fmt = "coff-ppc" if is_ppc else "coff-i386"

    sym_lookup: dict[str, tuple[int, int]] = {}
    offsets_by_sec: dict[int, list[int]] = {}
    sec_objs: dict[int, Any] = {}
    for s in symbols:
        sec_idx = getattr(s, "section_idx", None)
        section = s.section
        if section is None:
            continue
        sec_key = sec_idx if sec_idx is not None else id(section)
        sec_objs.setdefault(sec_key, section)
        name = s.name
        if name not in sym_lookup:
            sym_lookup[name] = (sec_key, s.value)
        if not str(name).startswith(("$", ".")):
            offsets_by_sec.setdefault(sec_key, []).append(s.value)

    # PPC relocation types live in the raw file, not LIEF's decode. Load the
    # file bytes once for every section instead of once per section (was
    # one full read per section on the PPC-only path).
    file_bytes = shared_data
    sections: dict[int, _CoffSectionData] = {}
    for sec_key, section in sec_objs.items():
        content = bytes(section.content)
        sec_offsets = tuple(sorted(offsets_by_sec.get(sec_key, ())))
        target_off = getattr(section, "offset", None)
        relocations = list(section.relocations)
        if is_ppc and relocations:
            if file_bytes is None:
                file_bytes = Path(parse_path).read_bytes()
            types: list[int] | None = _coff_reloc_types_data(file_bytes, section, relocations)
        else:
            types = None
        reloc_items_list: list[tuple[int, str, int, int | None]] = []
        reloc_addrs_list: list[int] = []
        prev_addr = -1
        relocs_sorted = True
        for index, reloc in enumerate(relocations):
            rva = int(reloc.address)
            if rva < prev_addr:
                relocs_sorted = False
            prev_addr = rva
            reloc_addrs_list.append(rva)
            rname = _extract_reloc_name(reloc)
            sym_val: int | None = None
            rsym = getattr(reloc, "symbol", None)
            if target_off is not None and rsym is not None:
                rsec = rsym.section
                if rsec is not None and getattr(rsec, "offset", None) == target_off:
                    sym_val = rsym.value
            rtype = int(reloc.type) & 0xFFFF if types is None else types[index]
            reloc_items_list.append((rva, rname or "", rtype, sym_val))
        sections[sec_key] = _CoffSectionData(
            content=content,
            sec_offsets=sec_offsets,
            reloc_addrs=tuple(reloc_addrs_list),
            reloc_items=tuple(reloc_items_list),
            relocs_sorted=relocs_sorted,
            fmt=fmt,
        )

    return _ParsedCoff(
        stat_key=stat_key,
        data=raw_data,
        sections=sections,
        sym_lookup=sym_lookup,
    )


def parse_coff_bytes_symbol_and_relocs(
    data: bytes, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]] | None:
    """Parse in-memory COFF object bytes via ``lief.COFF.parse(data)``.

    Returns ``(code, reloc_offsets, records)`` when *data* is a COFF object
    (avoiding a temporary directory write+read+rmtree on compile-cache hits),
    or ``None`` for non-COFF formats (OMF16, ELF, Mach-O) so callers fall back
    to the file-backed parser.
    """
    if len(data) < 4 or detect_obj_format_data(data[:4]) != "coff":
        return None
    try:
        coff = lief.COFF.parse(data)
    except Exception as exc:
        log.debug("LIEF in-memory COFF parse failed: %s", exc)
        return None, None, []
    if coff is None:
        return None, None, []
    return _extract_from_parsed_coff(
        _build_parsed_coff("", coff, (0, 0, 0, 0), None, shared_data=data), symbol
    )


def _parse_coff_symbol_and_relocs(
    obj_path: str | Path, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """``parse_obj_symbol_and_relocs`` for an object already known to be COFF.

    Skips the magic-prefix open, which otherwise costs a second open on the
    dominant MSVC path: the caller has already read the 4 bytes to dispatch.
    """
    return _parse_coff(obj_path, None, symbol)


def _parse_coff(
    obj_path: str | Path, coff_path: Path | None, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Parse a COFF object and extract *symbol*'s code + relocations.

    *coff_path* is the objconv-converted file (inside a TemporaryDirectory
    owned by the caller) when the source was OMF; ``None`` for a native
    COFF object (parsed in place).
    """
    if coff_path is None:
        path_str = str(obj_path)
        cached = _peek_parsed_coff(path_str)
        if cached is not None:
            return _extract_from_parsed_coff(cached, symbol)
        try:
            st = os.stat(path_str)  # ruff: ignore[os-stat] -- hot-path stat without Path churn
            stat_key: tuple[int, int, int, int] | None = (
                st.st_mtime_ns,
                st.st_ctime_ns,
                st.st_size,
                st.st_ino,
            )
            raw_data = Path(path_str).read_bytes() if _is_racy_stat(st.st_mtime_ns) else None
        except OSError:
            stat_key = None
            raw_data = None
        try:
            coff = lief.COFF.parse(path_str)
        except Exception as exc:
            log.debug("LIEF COFF parse failed for %s: %s", path_str, exc)
            return None, None, []
        if coff is None:
            return None, None, []
        if stat_key is not None:
            parsed = _build_parsed_coff(path_str, coff, stat_key, raw_data, shared_data=raw_data)
            with _COFF_MEMO_LOCK:
                # Do not clobber a peer's fresher publish: a slow LIEF parse
                # that started on an older inode can finish after a rewrite
                # and would otherwise pin the eight-slot memo on stale bytes
                # until the next successful store (peek would keep missing).
                try:
                    st_now = os.stat(path_str)  # ruff: ignore[os-stat] -- publish guard
                    live_key = (
                        st_now.st_mtime_ns,
                        st_now.st_ctime_ns,
                        st_now.st_size,
                        st_now.st_ino,
                    )
                except OSError:
                    live_key = None
                if live_key == stat_key:
                    existing = _COFF_MEMO.get(path_str)
                    if existing is None or existing.stat_key != stat_key:
                        _COFF_MEMO[path_str] = parsed
                    _COFF_MEMO.move_to_end(path_str)
                    while len(_COFF_MEMO) > _COFF_MEMO_MAX:
                        _COFF_MEMO.popitem(last=False)
            return _extract_from_parsed_coff(parsed, symbol)
        return _extract_from_parsed_coff(
            _build_parsed_coff(path_str, coff, (0, 0, 0, 0), None), symbol
        )

    parse_path = str(coff_path)
    try:
        coff = lief.COFF.parse(parse_path)
    except Exception as exc:
        log.debug("LIEF COFF parse failed for %s: %s", parse_path, exc)
        return None, None, []
    if coff is None:
        return None, None, []
    return _extract_from_parsed_coff(
        _build_parsed_coff(parse_path, coff, (0, 0, 0, 0), None), symbol
    )


_UNPACK_COFF_RELOC = struct.Struct("<IIH").unpack_from
_UNPACK_MACHO_RELOC = struct.Struct(">II").unpack_from


def _coff_reloc_types_data(data: bytes, section: Any, relocations: list[Any]) -> list[int]:
    """The raw ``IMAGE_REL_*`` type of each of *section*'s *relocations*, in order, from *data*.

    LIEF 1.0 reports every ``IMAGE_REL_PPC_*`` type as ``UNKNOWN``, so the types
    come from the section's relocation table (VirtualAddress, SymbolTableIndex,
    Type; little-endian). Caller supplies the file bytes so a multi-section
    object is read once, not once per section.
    """
    start = section.pointerto_relocation
    if section.has_extended_relocations:
        start += _COFF_RELOC_SIZE  # the first entry holds the count
    types = []
    unpack = _UNPACK_COFF_RELOC
    for index, reloc in enumerate(relocations):
        try:
            address, _symbol, rtype = unpack(data, start + index * _COFF_RELOC_SIZE)
        except struct.error as exc:
            raise ValueError("COFF relocation table is truncated") from exc
        if address != reloc.address:
            raise ValueError("COFF relocation table disagrees with its parse")
        types.append(rtype)
    return types


# ---------------------------------------------------------------------------
# Object file format detection
# ---------------------------------------------------------------------------


def detect_obj_format(obj_path: str) -> str:
    """Detect object file format from magic bytes."""
    try:
        with Path(obj_path).open("rb") as f:
            magic = f.read(4)
    except OSError:
        return "unknown"
    return detect_obj_format_data(magic)


def detect_obj_format_data(magic: bytes) -> str:
    """Detect object file format from a 4-byte magic prefix.

    Data-based sibling of :func:`detect_obj_format` so hot paths that
    already hold the file bytes (e.g. the OMF branch of
    ``parse_obj_symbol_and_relocs``) do not re-open the file to re-detect.
    """
    if magic == b"\x7fELF":
        return "elf"
    if magic in (
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
    ):
        return "macho"
    # COFF: validate machine type in first 2 bytes (multiple architectures)
    if len(magic) >= 2:
        (machine,) = struct.unpack_from("<H", magic, 0)
        if machine in (0x14C, 0x8664, 0x1C0, 0xAA64, 0x1F2):
            return "coff"
    # OMF: first record type in 0x80..0xA0 with a plausible length field.
    if len(magic) >= 3 and 0x80 <= magic[0] <= 0xA0:
        ln = magic[1] | (magic[2] << 8)
        if 1 <= (ln & 0x7FFF) <= 0x4000:
            return "omf"
    return "unknown"


def _omf_to_coff(obj_path: str | Path, out_path: str | Path) -> None:
    """Convert an OMF object to COFF via the vendored objconv.

    Open Watcom / MSVC 1.52 emit OMF ("8086 relocatable"), which LIEF
    cannot parse — objconv converts it to a real i386 COFF that the
    existing LIEF path consumes unchanged (verified: reloc offsets land on
    the expected call/disp slots)."""
    import shutil
    import subprocess

    # Prefer the vendored (pinned, checkout-only) objconv over PATH: it is
    # byte-reproducible and carries the 16-bit OMF fix; a system one may be
    # any version.
    from rebrew.utils import argv_operand, find_install_tool, run_process_group, tail_text

    path_objconv = shutil.which("objconv")
    objconv: Path | None = find_install_tool("tools/objconv/objconv") or (
        Path(path_objconv) if path_objconv else None
    )
    if objconv is None or not objconv.exists():
        # ``tools/objconv`` exists only in a contributor checkout; a wheel
        # install has no ``make`` and must put objconv on PATH instead.
        raise FileNotFoundError(
            "objconv not found (needed to parse OMF objects) — install objconv on PATH "
            "(or, in a rebrew checkout, build the vendored copy with `make build-objconv`)"
        )
    # run_process_group kills the whole group on timeout; plain subprocess.run
    # would leave objconv's children running after the 60s bound.
    try:
        r = run_process_group(
            [str(objconv), "-fcoff", argv_operand(obj_path), "-o", argv_operand(out_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=60,
        )
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"objconv timed out converting OMF {obj_path}") from exc
    # Existence is not proof: a failed objconv run can leave a zero-length
    # file LIEF silently parses as None. Require a clean exit AND non-empty
    # output (a real COFF object has at least the 20-byte file header).
    out = Path(out_path)
    if r.returncode != 0 or not out.exists() or out.stat().st_size == 0:
        raise ValueError(f"objconv failed to convert OMF {obj_path}: {tail_text(r.stderr, 300)}")


# ---------------------------------------------------------------------------
# COFF .obj parsing via LIEF
# ---------------------------------------------------------------------------


def _list_coff_symbols(obj_path: str) -> list[str]:
    """List all public symbols in a COFF .obj file using LIEF."""

    coff = lief.COFF.parse(str(obj_path))
    if coff is None:
        log.warning("cannot parse COFF object %s; listing no symbols", obj_path)
        return []

    return [
        str(sym.name)
        for sym in coff.symbols
        if sym.section is not None
        and not str(sym.name).startswith("$")
        and sym.storage_class == lief.COFF.Symbol.STORAGE_CLASS.EXTERNAL
    ]


# ---------------------------------------------------------------------------
# ELF .o parsing via LIEF
# ---------------------------------------------------------------------------


def _elf_section_key(section: Any) -> tuple[str, int]:
    """Identify a section by its location, including same-named COMDAT sections."""
    return section.name, getattr(section, "file_offset", 0)


def _elf_thumb_symbol(symbol: Any) -> bool:
    return bool(getattr(symbol, "type", -1) == lief.ELF.Symbol.TYPE.FUNC and symbol.value & 1)


def _elf_symbol_offset(symbol: Any, is_arm: bool) -> int:
    return symbol.value & ~1 if is_arm and _elf_thumb_symbol(symbol) else symbol.value


@dataclass(slots=True)
class _ElfSectionData:
    """Plain-Python snapshot of one ELF section (retains no LIEF C++ handles)."""

    content: bytes
    func_offsets: tuple[int, ...]
    reloc_addrs: tuple[int, ...]
    #: Per-relocation tuple: (address, name, type, addend, width, local value, Thumb).
    reloc_items: tuple[tuple[int, str, int, int, int, int | None, bool], ...]


@dataclass(slots=True)
class _ParsedElf:
    """Cached parsed ELF object validated by stat identity (+ bytes when racy)."""

    stat_key: tuple[int, int, int, int]
    data: bytes | None
    machine_type: Any
    big_endian: bool
    is_rela: bool
    sections: dict[tuple[str, int], _ElfSectionData]
    #: symbol name -> (section identity, normalized value, size)
    sym_lookup: dict[str, tuple[tuple[str, int], int, int]]


_ELF_MEMO_MAX = 8
_ELF_MEMO: OrderedDict[str, _ParsedElf] = OrderedDict()
_ELF_MEMO_LOCK = threading.Lock()


def _peek_parsed_elf(path_str: str) -> _ParsedElf | None:
    """Return a validated cached ELF snapshot for *path_str*, or None on miss/stale."""
    with _ELF_MEMO_LOCK:
        entry = _ELF_MEMO.get(path_str)
    if entry is None:
        return None
    try:
        st = os.stat(path_str)  # ruff: ignore[os-stat] -- hot-path stat without Path churn
    except OSError:
        return None
    stat_key = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
    if entry.stat_key != stat_key:
        with _ELF_MEMO_LOCK:
            if _ELF_MEMO.get(path_str) is entry:
                del _ELF_MEMO[path_str]
        return None
    if entry.data is not None or _is_racy_stat(max(st.st_mtime_ns, st.st_ctime_ns)):
        try:
            current_bytes = Path(path_str).read_bytes()
        except OSError:
            return None
        if entry.data is None or current_bytes != entry.data:
            with _ELF_MEMO_LOCK:
                if _ELF_MEMO.get(path_str) is entry:
                    del _ELF_MEMO[path_str]
            return None
    with _ELF_MEMO_LOCK:
        peer = _ELF_MEMO.get(path_str)
        if peer is entry:
            _ELF_MEMO.move_to_end(path_str)
            return peer
    return entry


def _build_parsed_elf(
    elf: Any,
    stat_key: tuple[int, int, int, int],
    raw_data: bytes | None,
) -> _ParsedElf:
    """Build a plain-Python snapshot of *elf* in one linear pass over symbols and relocations."""
    machine = elf.header.machine_type
    is_arm = machine == lief.ELF.ARCH.ARM
    big_endian = getattr(elf.header, "identity_data", None) == lief.ELF.Header.ELF_DATA.MSB
    is_rela = _elf_section_is_rela(elf)

    sym_lookup: dict[str, tuple[tuple[str, int], int, int]] = {}
    sec_contents: dict[tuple[str, int], bytes] = {}
    sec_func_offsets: dict[tuple[str, int], list[int]] = {}

    for sym in elf.symbols:
        section = getattr(sym, "section", None)
        if section is None:
            continue
        sec_name = _elf_section_key(section)
        if sec_name not in sec_contents:
            sec_contents[sec_name] = bytes(section.content)
        sym_name = sym.name
        off = _elf_symbol_offset(sym, is_arm)
        if sym_name and sym_name not in sym_lookup:
            sym_lookup[sym_name] = (sec_name, off, sym.size)
        if sym.type == lief.ELF.Symbol.TYPE.FUNC or sym.binding != lief.ELF.Symbol.BINDING.LOCAL:
            sec_func_offsets.setdefault(sec_name, []).append(off)

    sec_relocs_raw: dict[
        tuple[str, int], list[tuple[int, str, int, int, int, int | None, bool]]
    ] = {}
    for reloc in elf.relocations:
        rsec = getattr(reloc, "section", None)
        if rsec is None:
            continue
        sec_name = _elf_section_key(rsec)
        name = _extract_reloc_name(reloc)
        bits = try_parse_int(getattr(reloc, "size", 32))
        width = (bits // 8) if bits is not None and bits > 0 else 0
        if machine not in (lief.ELF.ARCH.I386, lief.ELF.ARCH.M68K):
            width = 0
        if machine == lief.ELF.ARCH.MIPS:
            rtype = int(reloc.type) & 0xFFFF
            sym = reloc.symbol
            sym_section = sym.section if sym is not None else None
            local_sym_val: int | None = (
                sym.value
                if sym is not None
                and sym.type == lief.ELF.Symbol.TYPE.SECTION
                and sym_section is not None
                and _elf_section_key(sym_section) == sec_name
                else None
            )
        elif machine in (
            lief.ELF.ARCH.PPC,
            lief.ELF.ARCH.I386,
            lief.ELF.ARCH.M68K,
            lief.ELF.ARCH.ARM,
        ):
            rtype = (
                reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
                if hasattr(reloc, "r_info")
                else int(reloc.type) & 0xFF
            )
            local_sym_val = None
        else:
            rtype = 0
            local_sym_val = None
        if is_arm:
            width = {5: 2, 8: 1, 102: 2, 103: 2}.get(rtype, 0)
        sec_relocs_raw.setdefault(sec_name, []).append(
            (
                reloc.address,
                name,
                rtype,
                getattr(reloc, "addend", 0),
                width,
                local_sym_val,
                is_arm and _elf_thumb_symbol(reloc.symbol),
            )
        )

    sections: dict[tuple[str, int], _ElfSectionData] = {}
    for sec_name, content in sec_contents.items():
        offsets = tuple(sorted(sec_func_offsets.get(sec_name, ())))
        relocs = sec_relocs_raw.get(sec_name, [])
        if machine != lief.ELF.ARCH.MIPS:
            relocs.sort(key=lambda item: item[0])
        sections[sec_name] = _ElfSectionData(
            content=content,
            func_offsets=offsets,
            reloc_addrs=tuple(item[0] for item in relocs),
            reloc_items=tuple(relocs),
        )

    return _ParsedElf(
        stat_key=stat_key,
        data=raw_data,
        machine_type=machine,
        big_endian=big_endian,
        is_rela=is_rela,
        sections=sections,
        sym_lookup=sym_lookup,
    )


def _extract_from_parsed_elf(
    parsed: _ParsedElf, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Extract ``(code, reloc_offsets, records)`` for *symbol* from a cached ELF snapshot."""
    hit = parsed.sym_lookup.get(symbol)
    if hit is None:
        alias = symbol[1:] if symbol.startswith("_") else "_" + symbol
        hit = parsed.sym_lookup.get(alias)
    if hit is None:
        return None, None, []

    sec_name, func_start, sym_size = hit
    sec = parsed.sections.get(sec_name)
    if sec is None:
        return None, None, []

    machine = parsed.machine_type
    if sym_size > 0:
        func_end = func_start + sym_size
    else:
        func_end = _next_symbol_end(sec.func_offsets, func_start, len(sec.content))

    code = sec.content[func_start:func_end]
    if sym_size == 0 and machine in (lief.ELF.ARCH.I386, lief.ELF.ARCH.X86_64):
        code = code.rstrip(_PADDING_STRIP)

    reloc_offsets: dict[int, str] = {}
    records: list[CoffRelocRecord] = []
    if machine == lief.ELF.ARCH.MIPS:
        # HI16/LO16 pairs follow the relocation table, independent of address.
        items = (item for item in sec.reloc_items if func_start <= item[0] < func_end)
    else:
        start_idx = bisect.bisect_left(sec.reloc_addrs, func_start)
        end_idx = bisect.bisect_left(sec.reloc_addrs, func_end)
        items = iter(sec.reloc_items[start_idx:end_idx])
    for addr, name, rtype, addend, width, local_sym_val, thumb in items:
        offset = addr - func_start
        reloc_offsets[offset] = name
        if machine == lief.ELF.ARCH.PPC and parsed.big_endian:
            records.append(
                CoffRelocRecord(
                    offset, rtype, name, "elf-ppc", addend, addend_explicit=parsed.is_rela
                )
            )
        elif machine == lief.ELF.ARCH.I386:
            records.append(CoffRelocRecord(offset, rtype, name, "elf-i386", width=width))
        elif machine == lief.ELF.ARCH.M68K:
            records.append(CoffRelocRecord(offset, rtype, name, "elf-m68k", width=width))
        elif machine == lief.ELF.ARCH.ARM:
            records.append(
                CoffRelocRecord(
                    offset,
                    rtype,
                    name,
                    "elf-armeb" if parsed.big_endian else "elf-arm",
                    addend,
                    addend_explicit=parsed.is_rela,
                    width=width,
                    thumb=thumb,
                )
            )
        elif machine == lief.ELF.ARCH.MIPS:
            fmt = "elf-mips" if parsed.big_endian else "elf-mipsel"
            local = (local_sym_val - func_start) if local_sym_val is not None else None
            records.append(
                CoffRelocRecord(
                    offset,
                    rtype,
                    name,
                    fmt,
                    addend,
                    addend_explicit=parsed.is_rela,
                    local_offset=local,
                )
            )

    return code, reloc_offsets, records


def _parse_elf_cached(
    path_str: str, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Parse an ELF object once and cache its plain-Python snapshot in ``_ELF_MEMO``."""
    stat_key: tuple[int, int, int, int] | None = None
    raw_data: bytes | None = None
    try:
        st = os.stat(path_str)  # ruff: ignore[os-stat] -- hot-path stat without Path churn
        stat_key = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        if _is_racy_stat(max(st.st_mtime_ns, st.st_ctime_ns)):
            raw_data = Path(path_str).read_bytes()
    except OSError:
        stat_key = None

    elf = lief.ELF.parse(io.BytesIO(raw_data) if raw_data is not None else path_str)
    if elf is None:
        return None, None, []
    if elf.header.machine_type == lief.ELF.ARCH.XTENSA:
        return _parse_xtensa_symbol(elf, symbol)
    if int(elf.header.machine_type) == 6502:
        log.warning("MOS objects compile successfully but relocation-aware matching is unsupported")
        return None, None, []

    parsed = _build_parsed_elf(elf, stat_key or (0, 0, 0, 0), raw_data)
    if stat_key is not None:
        with _ELF_MEMO_LOCK:
            try:
                current_bytes = Path(path_str).read_bytes() if raw_data is not None else None
                st_now = os.stat(path_str)  # ruff: ignore[os-stat] -- publish guard
                live_key = (
                    st_now.st_mtime_ns,
                    st_now.st_ctime_ns,
                    st_now.st_size,
                    st_now.st_ino,
                )
            except OSError:
                live_key = None
            if live_key == stat_key and current_bytes == raw_data:
                existing = _ELF_MEMO.get(path_str)
                if existing is None or existing.stat_key != stat_key or existing.data != raw_data:
                    _ELF_MEMO[path_str] = parsed
                _ELF_MEMO.move_to_end(path_str)
                while len(_ELF_MEMO) > _ELF_MEMO_MAX:
                    _ELF_MEMO.popitem(last=False)
    return _extract_from_parsed_elf(parsed, symbol)


def _parse_elf_symbol_bytes(
    obj_path: str, symbol: str, *, elf: Any = None, records: list[CoffRelocRecord] | None = None
) -> tuple[bytes | None, dict[int, str] | None]:
    """Extract code bytes + relocation offsets for a symbol from ELF .o using LIEF."""

    if elf is None:
        elf = lief.ELF.parse(str(obj_path))
    if elf is None:
        return None, None

    # shortcut: MOS fixups are 1–3 bytes, enable matching after width-aware scoring.
    if int(elf.header.machine_type) == 6502:
        log.warning("MOS objects compile successfully but relocation-aware matching is unsupported")
        return None, None

    if elf.header.machine_type == lief.ELF.ARCH.XTENSA:
        code, offsets, records = _parse_xtensa_symbol(elf, symbol)
        if records:
            log.warning("Xtensa relocation comparison requires typed records and target bindings")
            return None, None
        return code, offsets

    target_sym = None
    names = {symbol, symbol[1:] if symbol.startswith("_") else "_" + symbol}
    for sym in elf.symbols:
        if sym.name in names and getattr(sym, "section", None) is not None:
            target_sym = sym
            if sym.name == symbol:
                break

    if target_sym is None:
        return None, None

    section = target_sym.section
    if section is None:
        return None, None

    content = bytes(section.content)
    is_arm = elf.header.machine_type == lief.ELF.ARCH.ARM
    func_start = _elf_symbol_offset(target_sym, is_arm)
    section_key = _elf_section_key(section)

    # Determine function size from symbol's size attribute or next symbol
    if target_sym.size > 0:
        func_end = func_start + target_sym.size
    else:
        sec_offsets = sorted(
            _elf_symbol_offset(sym, is_arm)
            for sym in elf.symbols
            if hasattr(sym, "section")
            and sym.section is not None
            and _elf_section_key(sym.section) == section_key
            and (
                sym.type == lief.ELF.Symbol.TYPE.FUNC
                or sym.binding != lief.ELF.Symbol.BINDING.LOCAL
            )
        )
        func_end = _next_symbol_end(sec_offsets, func_start, len(content))

    code = content[func_start:func_end]
    if target_sym.size == 0 and elf.header.machine_type in (
        lief.ELF.ARCH.I386,
        lief.ELF.ARCH.X86_64,
    ):
        code = code.rstrip(_PADDING_STRIP)

    # Filter to section-local relocations (ELF exposes all relocations globally)
    section_relocs = (
        r
        for r in elf.relocations
        if hasattr(r, "section")
        and r.section is not None
        and _elf_section_key(r.section) == section_key
    )
    reloc_offsets = {}
    for reloc in section_relocs:
        if not func_start <= reloc.address < func_end:
            continue
        offset = reloc.address - func_start
        name = _extract_reloc_name(reloc)
        reloc_offsets[offset] = name
        # ELF reloc.size is bits; CoffRelocRecord.width is bytes, with 0 =
        # consumer default. Bare ``int(size)//8`` then ``max(..., 1)`` turned
        # size 0 (unknown/NONE) into a 1-byte slot, so scoring masked one byte
        # of a 4-byte abs32 fixup and invented structural diffs. Non-integral
        # floats and bools truncate or become 1 under ``int()``; reject them.
        bits = try_parse_int(getattr(reloc, "size", 32))
        width = (bits // 8) if bits is not None and bits > 0 else 0
        if elf.header.machine_type not in (lief.ELF.ARCH.I386, lief.ELF.ARCH.M68K):
            width = 0
        # A records-less caller gets only offsets, which the four-byte
        # matcher cannot narrow; keep refusing sub-word I386/M68K fixups there.
        if (
            records is None
            and elf.header.machine_type in (lief.ELF.ARCH.I386, lief.ELF.ARCH.M68K)
            and bits != 32
        ):
            log.warning("ELF relocation width is unsupported by the four-byte matcher")
            return None, None
        big_endian = getattr(elf.header, "identity_data", None) == lief.ELF.Header.ELF_DATA.MSB
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.PPC and big_endian:
            # The raw r_info type: LIEF warns on reading ``type`` for one it has no
            # member for (EMB_SDA21, SDAREL16).
            rtype = reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
            # PPC ELF is RELA: r_addend (even 0) is explicit, inline field is
            # a placeholder the linker ignores.
            _ppc_rela = _elf_section_is_rela(elf)
            records.append(
                CoffRelocRecord(
                    offset, rtype, name, "elf-ppc", reloc.addend, addend_explicit=_ppc_rela
                )
            )
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.I386:
            # REL: the addend is the slot's own bytes, which the comparison reads.
            rtype = reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
            records.append(CoffRelocRecord(offset, rtype, name, "elf-i386", width=width))
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.M68K:
            rtype = reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
            records.append(CoffRelocRecord(offset, rtype, name, "elf-m68k", width=width))
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.ARM:
            rtype = (
                reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
                if hasattr(reloc, "r_info")
                else int(reloc.type) & 0xFF
            )
            records.append(
                CoffRelocRecord(
                    offset,
                    rtype,
                    name,
                    "elf-armeb" if big_endian else "elf-arm",
                    getattr(reloc, "addend", 0),
                    addend_explicit=_elf_section_is_rela(elf),
                    width={5: 2, 8: 1, 102: 2, 103: 2}.get(rtype, 0),
                    thumb=_elf_thumb_symbol(reloc.symbol),
                )
            )
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.MIPS:
            fmt = "elf-mips" if big_endian else "elf-mipsel"
            # A call to a static function names the section symbol, so its
            # destination is only known relative to this function.
            sym = reloc.symbol
            sym_section = sym.section if sym is not None else None
            local = (
                sym.value - func_start
                if sym is not None
                and sym.type == lief.ELF.Symbol.TYPE.SECTION
                and sym_section is not None
                and _elf_section_key(sym_section) == section_key
                else None
            )
            # MIPS ELF objects are commonly REL (addend in the slot, LIEF
            # reports 0); RELA objects carry an explicit addend. Only RELA
            # records may treat addend 0 as explicit.
            records.append(
                CoffRelocRecord(
                    offset,
                    int(reloc.type) & 0xFFFF,
                    name,
                    fmt,
                    reloc.addend,
                    addend_explicit=_elf_section_is_rela(elf),
                    local_offset=local,
                )
            )
    return code, reloc_offsets


def _parse_xtensa_symbol(
    elf: Any, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Preserve Xtensa RELA types without LIEF's unsupported-type conversion."""
    from rebrew.formats.xtensa import find_elf_symbol, xtensa_symbol_relocations

    target = find_elf_symbol(elf, symbol)
    if target is None:
        return None, None, []
    if elf.header.identity_data.name != "LSB" or not target.size:
        raise ValueError("Xtensa extraction requires a sized little-endian ELF32 symbol")
    start, end = target.value, target.value + target.size
    data = bytes(target.section.content)
    if end > len(data):
        raise ValueError("Xtensa function extends outside its section")
    records = [
        CoffRelocRecord(
            offset, kind, name, "elf-xtensa", addend, addend_explicit=True, local_offset=local
        )
        for offset, kind, name, addend, local in xtensa_symbol_relocations(elf, target)
    ]
    return data[start:end], {}, records


def _list_elf_symbols(obj_path: str) -> list[str]:
    """List all public symbols in an ELF .o file using LIEF."""

    elf = lief.ELF.parse(str(obj_path))
    if elf is None:
        log.warning("cannot parse ELF object %s; listing no symbols", obj_path)
        return []

    return [
        str(sym.name)
        for sym in elf.symbols
        if sym.name
        and sym.value is not None
        and sym.binding == lief.ELF.Symbol.BINDING.GLOBAL
        and (
            sym.type == lief.ELF.Symbol.TYPE.FUNC
            or (
                sym.type == lief.ELF.Symbol.TYPE.NOTYPE
                and sym.section is not None
                and int(sym.section.flags) & 0x4
            )
        )
    ]


# ---------------------------------------------------------------------------
# Mach-O .o parsing via LIEF
# ---------------------------------------------------------------------------


def _parse_macho_symbol_bytes(
    obj_path: str, symbol: str, records: list[CoffRelocRecord] | None = None
) -> tuple[bytes | None, dict[int, str] | None]:
    """Extract code bytes + relocation offsets for a symbol from Mach-O .o using LIEF.

    A PowerPC object's typed relocations are appended to *records* when given.
    """

    fat = lief.MachO.parse(str(obj_path))
    if fat is None:
        return None, None
    binary = fat.at(0)
    if binary is None:
        return None, None

    target_sym = None
    for sym in binary.symbols:
        if sym.name in (symbol, f"_{symbol}"):
            target_sym = sym
            break

    if target_sym is None:
        return None, None

    section: lief.MachO.Section | None = getattr(target_sym, "section", None)

    if section is None:
        # Try __text section
        for sec in binary.sections:
            if sec.name == "__text":
                section = sec
                break

    if section is None:
        return None, None

    content = bytes(section.content)
    func_start = target_sym.value - section.virtual_address

    if func_start < 0 or func_start >= len(content):
        return None, None

    sec_name = getattr(section, "name", None)
    sec_offsets = sorted(
        sym.value - section.virtual_address
        for sym in binary.symbols
        if hasattr(sym, "section")
        and sym.section is not None
        and getattr(sym.section, "name", None) == sec_name
    )
    func_end = _next_symbol_end(sec_offsets, func_start, len(content))

    code = content[func_start:func_end].rstrip(_PADDING_STRIP)
    if not code:
        return None, None
    if binary.header.cpu_type == lief.MachO.Header.CPU_TYPE.POWERPC:
        reloc_offsets, ppc_records = _macho_ppc_relocs(
            obj_path, binary, section, func_start, func_end
        )
        if records is not None:
            records.extend(ppc_records)
        return code, reloc_offsets
    return code, _collect_relocs(section.relocations, func_start, func_end)


def _macho_ppc_relocs(
    obj_path: str, binary: Any, section: Any, func_start: int, func_end: int
) -> tuple[dict[int, str], list[CoffRelocRecord]]:
    """PowerPC relocations inside a function's range, read from *section*'s table.

    LIEF 1.0 decodes a big-endian entry's bit fields in little-endian order (a
    non-scattered entry reads as a one-byte VANILLA with no symbol) and offsets
    each address by the section's file offset, so the entries are decoded here
    (mach-o/reloc.h). A PAIR holds the other half of a HI16/LO16 expression, not
    an address, and is skipped.
    """
    data = Path(obj_path).read_bytes()
    symbols = list(binary.symbols)
    offsets: dict[int, str] = {}
    records: list[CoffRelocRecord] = []
    unpack = _UNPACK_MACHO_RELOC
    for index in range(section.numberof_relocations):
        try:
            first, second = unpack(data, section.relocation_offset + index * _MACHO_RELOC_SIZE)
        except struct.error as exc:
            raise ValueError("Mach-O relocation table is truncated") from exc
        name = ""
        if first & _MACHO_R_SCATTERED:
            address, r_type, r_length = first & 0xFFFFFF, first >> 24 & 0xF, first >> 28 & 0x3
        else:
            address, r_type, r_length = first, second & 0xF, second >> 5 & 0x3
            if second >> 4 & 1:  # r_extern: r_symbolnum indexes the symbol table
                if second >> 8 >= len(symbols):
                    raise ValueError("Mach-O relocation names no symbol")
                name = decode_binary_name(symbols[second >> 8].name)
        if r_type == _PPC_RELOC_PAIR or not func_start <= address < func_end:
            continue
        offsets[address - func_start] = name
        records.append(
            CoffRelocRecord(address - func_start, r_length << 4 | r_type, name, "macho-ppc")
        )
    return offsets, records


def _list_macho_symbols(obj_path: str) -> list[str]:
    """List all public symbols in a Mach-O .o file using LIEF."""

    fat = lief.MachO.parse(str(obj_path))
    if fat is None:
        log.warning("cannot parse Mach-O object %s; listing no symbols", obj_path)
        return []
    binary = fat.at(0)
    if binary is None:
        log.warning("Mach-O object %s has no binaries; listing no symbols", obj_path)
        return []

    symbols = []
    for sym in binary.symbols:
        if sym.name and getattr(sym, "type", 0) > 0:
            # Strip leading underscore (Mach-O convention): exactly one
            name = sym.name[1:] if str(sym.name).startswith("_") else sym.name
            symbols.append(str(name))
    return symbols


# ---------------------------------------------------------------------------
# Public API: unified dispatchers
# ---------------------------------------------------------------------------


def parse_obj_symbol_bytes(
    obj_path: str | Path, symbol: str
) -> tuple[bytes | None, dict[int, str] | None]:
    """Extract code bytes + relocation offsets for a symbol from an object file.

    Supports COFF ``.obj``, ELF ``.o``, Mach-O ``.o``, and OMF (Watcom /
    MSVC 1.52 — via objconv or the built-in 16-bit parser).
    """
    path_str = str(obj_path)
    cached_coff = _peek_parsed_coff(path_str)
    if cached_coff is not None:
        code, relocs, _ = _extract_from_parsed_coff(cached_coff, symbol)
        return code, relocs
    fmt = detect_obj_format(path_str)

    if fmt == "coff":
        code, relocs, _ = _parse_coff_symbol_and_relocs(path_str, symbol)
        return code, relocs
    if fmt == "elf":
        return _parse_elf_symbol_bytes(path_str, symbol)
    if fmt == "macho":
        return _parse_macho_symbol_bytes(path_str, symbol)
    if fmt == "omf":
        code, relocs, _ = parse_obj_symbol_and_relocs(obj_path, symbol)
        return code, relocs
    return None, None


_DECORATION_TAIL = re.compile(r"(?<!@)@+[0-9]+$")


def _demangled_c_name(symbol: str) -> str:
    """C name behind a COFF decoration (``_f``, ``_f@8``, ``@f@4``, ``f@@8``) or a
    Borland C++ free function (``@f$qpii``)."""
    if symbol.startswith("@") and "$q" in symbol:
        return symbol[1 : symbol.index("$q")]
    name = symbol[1:] if symbol.startswith("_") else symbol
    name = _DECORATION_TAIL.sub("", name)
    return name.lstrip("@")


def alternate_obj_symbols(obj_path: str, symbol: str) -> list[str]:
    """Other public symbols spelling the same C name, in object order."""
    base = _demangled_c_name(symbol)
    parsed = _peek_parsed_coff(obj_path)
    if parsed is None:
        return [
            name
            for name in list_obj_symbols(obj_path)
            if name != symbol and _demangled_c_name(name) == base
        ]

    # A multi-function object may need the same fallback for every binding.
    # Keep the index with its validated snapshot and never publish a partial
    # result or hold the shared lock across a file read.
    with _COFF_MEMO_LOCK:
        aliases = parsed.aliases
    if aliases is None:
        aliases = {}
        for name in list_obj_symbols(obj_path):
            aliases.setdefault(_demangled_c_name(name), []).append(name)
        if aliases and _peek_parsed_coff(obj_path) is parsed:
            with _COFF_MEMO_LOCK:
                parsed.aliases = aliases
    return [name for name in aliases.get(base, ()) if name != symbol]


def list_obj_symbols(obj_path: str | Path) -> list[str]:
    """List all public symbols in an object file.

    Supports COFF ``.obj``, ELF ``.o``, Mach-O ``.o``, and the OMF dialects
    :mod:`rebrew.formats.omf16` decodes.
    """
    path_str = str(obj_path)
    fmt = detect_obj_format(path_str)
    if fmt == "omf":
        from rebrew.formats.omf16 import Omf16Error, omf_symbols

        try:
            return omf_symbols(path_str)
        except Omf16Error as exc:
            log.warning("cannot parse OMF object %s (%s); listing no symbols", obj_path, exc)
            return []

    if fmt == "coff":
        return _list_coff_symbols(path_str)
    if fmt == "elf":
        return _list_elf_symbols(path_str)
    if fmt == "macho":
        return _list_macho_symbols(path_str)
    log.warning("cannot detect object format of %s; listing no symbols", obj_path)
    return []


# ---------------------------------------------------------------------------
# Binary extraction (linked executables)
# ---------------------------------------------------------------------------


def extract_function_from_binary(bin_path: Path, va: int, size: int) -> bytes | None:
    """Extract raw bytes from a binary file at a given VA.

    Supports PE, ELF, and Mach-O via ``binary_loader``.
    """
    try:
        from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

        info = load_binary(bin_path)
        return extract_bytes_at_va(info, va, size, padding_bytes=tuple(PADDING_BYTES))
    except (ImportError, OSError, KeyError, ValueError) as e:
        warnings.warn(f"Error extracting from binary: {e}", stacklevel=2)
    return None
