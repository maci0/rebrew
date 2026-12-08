"""Object file and binary parsers for rebrew.

Provides functions to extract symbol bytes and relocation offsets from
object files (COFF and OMF ``.obj``, ELF ``.o``, Mach-O ``.o``) and to extract
function bytes from linked binaries (PE, ELF, Mach-O).

COFF, ELF, and Mach-O parsing is backed by LIEF.  LIEF cannot read OMF:
OMF16 objects go through :mod:`rebrew.formats.omf16`, other OMF objects are
converted to COFF with objconv first.
"""

import logging
lazy import bisect
lazy import struct
lazy import warnings
lazy from collections.abc import Iterable
lazy from pathlib import Path
lazy from typing import Any

from rebrew.formats.binary_loader import PADDING_BYTES
lazy from rebrew.compare.coff_reloc import CoffRelocRecord
lazy from rebrew.formats.binary_loader import decode_binary_name

_PADDING_STRIP = bytes(PADDING_BYTES)

_IMAGE_FILE_MACHINE_POWERPCBE = 0x01F2
_COFF_RELOC_SIZE = 10  # IMAGE_RELOCATION
_MACHO_RELOC_SIZE = 8  # relocation_info, scattered_relocation_info
_MACHO_R_SCATTERED = 0x80000000
_PPC_RELOC_PAIR = 1

log = logging.getLogger(__name__)

__all__ = [
    "detect_obj_format",
    "detect_obj_format_data",
    "extract_function_from_binary",
    "list_obj_symbols",
    "parse_obj_relocs_full",
    "parse_obj_symbol_and_relocs",
    "parse_obj_symbol_bytes",
]


# ---------------------------------------------------------------------------
# Shared helpers for format-specific parsers
# ---------------------------------------------------------------------------


def _next_symbol_end(sec_offsets: list[int], func_start: int, fallback: int) -> int:
    """End offset of the function at *func_start*: the next symbol's offset
    in *sec_offsets* (sorted ascending), or *fallback* (section end) when
    there is no later symbol.  Shared by the COFF/ELF/Mach-O extractors."""
    idx = bisect.bisect_right(sec_offsets, func_start)
    if idx < len(sec_offsets):
        return sec_offsets[idx]
    return fallback


def _extract_reloc_name(reloc: Any) -> str:
    """Extract target symbol name from a relocation entry."""
    if hasattr(reloc, "symbol") and reloc.symbol is not None:
        return decode_binary_name(getattr(reloc.symbol, "name", ""))
    return ""


def _collect_relocs(
    relocations: Iterable[Any],
    func_start: int,
    func_end: int,
    section_offset: int | None = None,
    types: list[int] | None = None,
    fmt: str = "coff-i386",
) -> tuple[dict[int, str], list[CoffRelocRecord]]:
    """Relocations inside a function's byte range, as offsets and as records.

    With *section_offset* (the file offset of the function's section), a
    record whose symbol is defined in that section carries ``local_offset``:
    the symbol's offset from the function start. *types* replaces LIEF's
    type for each relocation, in order; records carry *fmt*.

    One walk builds both views from the same range filter and symbol names.
    """
    offsets: dict[int, str] = {}
    records: list[CoffRelocRecord] = []
    for index, reloc in enumerate(relocations):
        rva = reloc.address
        if not func_start <= rva < func_end:
            continue
        name = _extract_reloc_name(reloc)
        offsets[rva - func_start] = name or ""
        local = None
        symbol = getattr(reloc, "symbol", None)
        if section_offset is not None and symbol is not None:
            section = symbol.section
            if section is not None and getattr(section, "offset", None) == section_offset:
                local = symbol.value - func_start
        records.append(
            CoffRelocRecord(
                offset=rva - func_start,
                type=int(reloc.type) & 0xFFFF if types is None else types[index],
                symbol=name,
                format=fmt,
                local_offset=local,
            )
        )
    return offsets, records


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

    # Read the magic prefix to select the parser. OMF needs the full object,
    # so finish reading it from the same handle. LIEF reads other files itself.
    try:
        with open(obj_path, "rb") as handle:
            magic = handle.read(4)
            fmt = detect_obj_format_data(magic)
            data = magic + handle.read() if fmt == "omf" else None
    except OSError as exc:
        log.debug("cannot read object %s: %s", obj_path, exc)
        return None, None, []
    if fmt == "elf":
        import lief

        elf = lief.ELF.parse(str(obj_path))
        if elf is not None and elf.header.machine_type == lief.ELF.ARCH.XTENSA:
            return _parse_xtensa_symbol(elf, symbol)
        records: list[CoffRelocRecord] = []
        code, relocs = _parse_elf_symbol_bytes(str(obj_path), symbol, elf=elf, records=records)
        return code, relocs, records
    if fmt == "macho":
        macho_records: list[CoffRelocRecord] = []
        code, relocs = _parse_macho_symbol_bytes(str(obj_path), symbol, macho_records)
        return code, relocs, macho_records
    if fmt == "omf":
        from rebrew.formats.omf16 import is_omf16, parse_obj_omf16

        assert data is not None
        if is_omf16(data):
            code, reloc_dict = parse_obj_omf16(obj_path, symbol, data=data)
            if code is not None:
                return code, reloc_dict, []
            # The built-in parser handles supported 16-bit MSVC near and far
            # records. Fall back to objconv when it cannot extract the symbol.
        # Convert via objconv into a TemporaryDirectory so the .coff is
        # cleaned up after each OMF compile.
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


def _parse_coff_symbol_and_relocs(
    obj_path: str | Path, symbol: str
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """``parse_obj_symbol_and_relocs`` for an object already known to be COFF.

    Skips the magic-prefix open, which otherwise costs a second open on the
    dominant MSVC path: the caller has already read the 4 bytes to dispatch.
    """
    return _parse_coff(obj_path, None, symbol)


def _parse_coff(
    obj_path: str | Path,
    coff_path: Path | None,
    symbol: str,
) -> tuple[bytes | None, dict[int, str] | None, list[CoffRelocRecord]]:
    """Parse a COFF object and extract *symbol*'s code + relocations.

    *coff_path* is the objconv-converted file (inside a TemporaryDirectory
    owned by the caller) when the source was OMF; ``None`` for a native
    COFF object (parsed in place).
    """
    import lief

    parse_path = coff_path if coff_path is not None else obj_path
    try:
        coff = lief.COFF.parse(str(parse_path))
    except Exception as exc:
        log.debug("LIEF COFF parse failed for %s: %s", parse_path, exc)
        return None, None, []
    if coff is None:
        return None, None, []

    # Match the symbol across compiler naming conventions: MSVC prefixes
    # (_name), Watcom/Borland suffix (name_), or bare (name).  wcc386 emits
    # trailing underscores (callg_); the rebrew annotation layer derives
    # MSVC-style leading-underscore symbols.
    sym_names = [symbol]
    if symbol.startswith("_"):
        sym_names.append(symbol[1:])
        sym_names.append(symbol[1:] + "_")
    else:
        sym_names.append("_" + symbol)
        sym_names.append(symbol + "_")
    # Materialize the symbols once: lazily-iterated coff.symbols generators
    # hold nanobind iterator refs that LIEF's refleak detector flags at
    # interpreter shutdown (every parse leaked → non-zero exit).
    symbols = list(coff.symbols)
    target_sym = next(
        (s for s in symbols if s.name in sym_names and s.section is not None),
        None,
    )
    if target_sym is None:
        return None, None, []

    section = target_sym.section
    assert section is not None  # filtered non-None above; LIEF 1.0 stubs type it Optional
    content = bytes(section.content)
    func_start = target_sym.value
    target_off = getattr(section, "offset", None)
    # Match symbols by COFF section_idx (LIEF 1.0 exposes it directly as an int),
    # avoiding per-symbol Section wrapper allocations while still separating
    # COMDAT sections that share the ".text" name.
    target_sec_idx = getattr(target_sym, "section_idx", None)
    sec_offsets: list[int] = []
    for s in symbols:
        # "." names are section symbols and the line-number records .bf/.lf/.ef,
        # which sit inside a function and do not end it.
        if str(s.name).startswith(("$", ".")):
            continue
        if target_sec_idx is not None:
            if getattr(s, "section_idx", None) != target_sec_idx:
                continue
        else:
            sym_section = s.section
            if sym_section is None:
                continue
            if target_off is not None and getattr(sym_section, "offset", None) != target_off:
                continue
        sec_offsets.append(s.value)
    sec_offsets.sort()
    func_end = _next_symbol_end(sec_offsets, func_start, len(content))

    code = content[func_start:func_end].rstrip(_PADDING_STRIP)
    if not code:
        return None, None, []
    relocations = list(section.relocations)
    types, fmt = None, "coff-i386"
    if int(coff.header.machine) == _IMAGE_FILE_MACHINE_POWERPCBE:
        types, fmt = _coff_reloc_types(parse_path, section, relocations), "coff-ppc"
    reloc_offsets, records = _collect_relocs(
        relocations, func_start, func_end, target_off, types, fmt
    )
    return code, reloc_offsets, records


def _coff_reloc_types(path: str | Path, section: Any, relocations: list[Any]) -> list[int]:
    """The raw ``IMAGE_REL_*`` type of each of *section*'s *relocations*, in order.

    LIEF 1.0 reports every ``IMAGE_REL_PPC_*`` type as ``UNKNOWN``, so the types
    come from the section's relocation table (VirtualAddress, SymbolTableIndex,
    Type; little-endian).
    """
    data = Path(path).read_bytes()
    start = section.pointerto_relocation
    if section.has_extended_relocations:
        start += _COFF_RELOC_SIZE  # the first entry holds the count
    types = []
    for index, reloc in enumerate(relocations):
        try:
            address, _symbol, rtype = struct.unpack_from(
                "<IIH", data, start + index * _COFF_RELOC_SIZE
            )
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
        with open(obj_path, "rb") as f:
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

    # Prefer the vendored (pinned) objconv over a PATH binary — the vendored
    # copy is the byte-reproducible one and carries the 16-bit OMF fix; a
    # system objconv may be an arbitrary version (vendored only in a checkout).
    from rebrew.utils import argv_operand, find_install_tool, run_process_group

    path_objconv = shutil.which("objconv")
    objconv: Path | None = find_install_tool("tools/objconv/objconv") or (
        Path(path_objconv) if path_objconv else None
    )
    if objconv is None or not objconv.exists():
        raise FileNotFoundError(
            "objconv not found (needed to parse OMF objects) — vendored at tools/objconv"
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
    # Mere existence of the output is not proof of conversion: a failed
    # objconv run can leave a zero-length file that LIEF would silently
    # parse as None.  Require a non-empty output AND a clean exit — a real
    # COFF object is always at least the 20-byte file header.
    out = Path(out_path)
    if r.returncode != 0 or not out.exists() or out.stat().st_size == 0:
        raise ValueError(f"objconv failed to convert OMF {obj_path}: {r.stderr[-300:]}")


# ---------------------------------------------------------------------------
# COFF .obj parsing via LIEF
# ---------------------------------------------------------------------------


def _parse_coff_symbol_bytes(
    obj_path: str, symbol: str
) -> tuple[bytes | None, dict[int, str] | None]:
    """Extract code bytes + relocation offsets for a symbol from COFF .obj using LIEF."""
    code, reloc_offsets, _ = _parse_coff_symbol_and_relocs(obj_path, symbol)
    return code, reloc_offsets


def _list_coff_symbols(obj_path: str) -> list[str]:
    """List all public symbols in a COFF .obj file using LIEF."""
    import lief

    coff = lief.COFF.parse(str(obj_path))
    if coff is None:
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


def _parse_elf_symbol_bytes(
    obj_path: str,
    symbol: str,
    *,
    elf: Any = None,
    records: list[CoffRelocRecord] | None = None,
) -> tuple[bytes | None, dict[int, str] | None]:
    """Extract code bytes + relocation offsets for a symbol from ELF .o using LIEF."""
    import lief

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
    func_start = target_sym.value

    if elf.header.machine_type == lief.ELF.ARCH.ARM:
        func_start &= ~1  # Thumb symbols use bit zero as the instruction-set marker.

    # Determine function size from symbol's size attribute or next symbol
    if target_sym.size > 0:
        func_end = func_start + target_sym.size
    else:
        # Build sorted offsets for this section to find func_end in O(log n)
        sec_offsets = sorted(
            sym.value
            for sym in elf.symbols
            if hasattr(sym, "section")
            and sym.section is not None
            and sym.section.name == section.name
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
        if hasattr(r, "section") and r.section is not None and r.section.name == section.name
    )
    reloc_offsets = {}
    for reloc in section_relocs:
        if not func_start <= reloc.address < func_end:
            continue
        offset = reloc.address - func_start
        name = _extract_reloc_name(reloc)
        reloc_offsets[offset] = name
        width = max(int(getattr(reloc, "size", 32)) // 8, 1)
        if elf.header.machine_type not in (lief.ELF.ARCH.I386, lief.ELF.ARCH.M68K):
            width = 0
        # A records-less caller gets only offsets, which the four-byte
        # matcher cannot narrow; keep refusing sub-word I386/M68K fixups there.
        if (
            records is None
            and elf.header.machine_type in (lief.ELF.ARCH.I386, lief.ELF.ARCH.M68K)
            and reloc.size != 32
        ):
            log.warning("ELF relocation width is unsupported by the four-byte matcher")
            return None, None
        big_endian = elf.header.identity_data == lief.ELF.Header.ELF_DATA.MSB
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.PPC and big_endian:
            # The raw r_info type: LIEF warns on reading ``type`` for one it has no
            # member for (EMB_SDA21, SDAREL16).
            rtype = reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
            records.append(CoffRelocRecord(offset, rtype, name, "elf-ppc", reloc.addend))
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.I386:
            # REL: the addend is the slot's own bytes, which the comparison reads.
            rtype = reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
            records.append(CoffRelocRecord(offset, rtype, name, "elf-i386", width=width))
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.M68K:
            rtype = reloc.r_info(lief.ELF.Header.CLASS.ELF32) & 0xFF
            records.append(CoffRelocRecord(offset, rtype, name, "elf-m68k", width=width))
        if records is not None and elf.header.machine_type == lief.ELF.ARCH.MIPS:
            fmt = "elf-mips" if big_endian else "elf-mipsel"
            # A call to a static function names the section symbol, so its
            # destination is only known relative to this function.
            sym = reloc.symbol
            local = (
                sym.value - func_start
                if sym is not None
                and sym.type == lief.ELF.Symbol.TYPE.SECTION
                and getattr(sym, "section", None) is not None
                and sym.section.name == section.name
                else None
            )
            records.append(
                CoffRelocRecord(offset, int(reloc.type) & 0xFFFF, name, fmt, reloc.addend, local)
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
        CoffRelocRecord(offset, kind, name, "elf-xtensa", addend, local)
        for offset, kind, name, addend, local in xtensa_symbol_relocations(elf, target)
    ]
    return data[start:end], {}, records


def _list_elf_symbols(obj_path: str) -> list[str]:
    """List all public symbols in an ELF .o file using LIEF."""
    import lief

    elf = lief.ELF.parse(str(obj_path))
    if elf is None:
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
    import lief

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

    section = None
    if hasattr(target_sym, "section") and target_sym.section is not None:
        section = target_sym.section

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

    # Build sorted offsets for this section to find func_end in O(log n)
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
    reloc_offsets, _records = _collect_relocs(section.relocations, func_start, func_end)
    return code, reloc_offsets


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
    for index in range(section.numberof_relocations):
        try:
            first, second = struct.unpack_from(
                ">II", data, section.relocation_offset + index * _MACHO_RELOC_SIZE
            )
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
    import lief

    fat = lief.MachO.parse(str(obj_path))
    if fat is None:
        return []
    binary = fat.at(0)
    if binary is None:
        return []

    symbols = []
    for sym in binary.symbols:
        if sym.name and getattr(sym, "type", 0) > 0:
            # Strip leading underscore (Mach-O convention) — exactly one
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
    fmt = detect_obj_format(path_str)

    if fmt == "coff":
        return _parse_coff_symbol_bytes(path_str, symbol)
    if fmt == "elf":
        return _parse_elf_symbol_bytes(path_str, symbol)
    if fmt == "macho":
        return _parse_macho_symbol_bytes(path_str, symbol)
    if fmt == "omf":
        code, relocs, _ = parse_obj_symbol_and_relocs(obj_path, symbol)
        return code, relocs
    return None, None


def list_obj_symbols(obj_path: str | Path) -> list[str]:
    """List all public symbols in an object file.

    Supports COFF ``.obj``, ELF ``.o``, and Mach-O ``.o`` files.
    """
    path_str = str(obj_path)
    fmt = detect_obj_format(path_str)

    if fmt == "coff":
        return _list_coff_symbols(path_str)
    if fmt == "elf":
        return _list_elf_symbols(path_str)
    if fmt == "macho":
        return _list_macho_symbols(path_str)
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
