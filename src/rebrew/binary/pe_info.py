"""pe_info.py — read-only PE metadata dump via LIEF.

Reports the identity of a binary (format, arch, bits, image base, entry
point, the entry point's first bytes as hex, subsystem, timestamp, checksum,
size, PE type), the PE section table
with resolved read/write/execute protection flags, the full ``IMAGE_SCN_*``
characteristic names and Shannon entropy per section, the DllCharacteristics
security flags plus the load-config-derived GS and SafeSEH state, the
11-item mitigation checklist the portal renders (with its enabled score),
the export table, the resource-entry count, the Authenticode signature
summary, the debug directory (CodeView PDB path, GUID and age when LIEF
exposes them), the Rich header (key and entries), and the presence plus
counts of the TLS directory, load config, resources, relocations, exports,
and imports.

The loader directories LIEF parses but does not enumerate are reported in
full through :mod:`rebrew.formats.pe_symbols`: the delay-import slots (with the DLL
and ordinal), the TLS callback addresses, the SafeSEH handler table, the
``/guard:cf`` target table, plus the version resource's company, product,
file version, and original filename.  A value the image does not carry is
``null``, never a fabricated ``false`` or ``0`` (a directory LIEF could not
read at all is ``null``; a directory that is genuinely absent is an empty
list).

ELF and Mach-O reports carry shared identity fields. NE adds segment, entry,
import and resource facts. Plain DOS MZ reports DOS header identity. LIEF
attributes that the installed version does not expose are omitted. The
payload excludes the time of the run.

Usage:
    rebrew binary pe [binary] [--json] [--target NAME]
"""

from __future__ import annotations

lazy import datetime as dt
lazy import logging
lazy import math
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import EXIT_ERROR, TargetOption, console, error_exit, json_print, resolve_binary_arg
lazy from rebrew.formats.binary_loader import (
    decode_binary_name,
    detect_format_and_arch,
    lief,
    parse_mz_header,
    pe_section_names,
)
lazy from rebrew.formats.binary_model import read_binary_capped
lazy from rebrew.formats.pe_headers import PE32_PLUS_MAGIC
lazy from rebrew.formats.pe_symbols import (
    PeDirectories,
    export_table,
    forwarder_target,
    pe_directories,
)
lazy from rebrew.formats.pe_symbols import (
    as_list as _safe_list,
)
lazy from rebrew.present import field_label, field_list
lazy from rebrew.utils import (
    TerminalTable,
    byte_size,
    floor_places,
    format_name,
    untrusted_ident,
    va_hex,
    when,
)

# ---------------------------------------------------------------------------
# Named constants
# ---------------------------------------------------------------------------

# IMAGE_DLLCHARACTERISTICS bits (winnt.h), read from the raw dword so output
# survives LIEF enum renames.
_DLL_HIGH_ENTROPY_VA = 0x0020
_DLL_DYNAMIC_BASE = 0x0040
_DLL_FORCE_INTEGRITY = 0x0080
_DLL_NX_COMPAT = 0x0100
_DLL_NO_ISOLATION = 0x0200
_DLL_NO_SEH = 0x0400
_DLL_APPCONTAINER = 0x1000
_DLL_WDM_DRIVER = 0x2000
_DLL_GUARD_CF = 0x4000
_DLL_TERMINAL_SERVER_AWARE = 0x8000

# IMAGE_FILE_HEADER.Characteristics bits used to name the PE type.
_FILE_EXECUTABLE_IMAGE = 0x0002
_FILE_DLL = 0x2000

# IMAGE_SCN_* section characteristics (winnt.h), low bit first. The ALIGN
# nibble is a value: ALIGN_nBYTES = (log2(n) + 1) << 20, so nibble - 1
# indexes _SECTION_ALIGN_NAMES.
_SECTION_ALIGN_MASK = 0x00F00000
_SECTION_ALIGN_FIRST = 0x00100000
_SECTION_ALIGN_NAMES: tuple[str, ...] = tuple(f"IMAGE_SCN_ALIGN_{1 << i}BYTES" for i in range(14))
#: ``(bit, name)``, ascending; ``name`` is None for the value-named ALIGN
#: nibble. 0x00020000 is both IMAGE_SCN_MEM_PURGEABLE and IMAGE_SCN_MEM_16BIT.
_SECTION_CHARACTERISTIC_NAMES: tuple[tuple[int, str | None], ...] = (
    (0x00000008, "IMAGE_SCN_TYPE_NO_PAD"),
    (0x00000020, "IMAGE_SCN_CNT_CODE"),
    (0x00000040, "IMAGE_SCN_CNT_INITIALIZED_DATA"),
    (0x00000080, "IMAGE_SCN_CNT_UNINITIALIZED_DATA"),
    (0x00000100, "IMAGE_SCN_LNK_OTHER"),
    (0x00000200, "IMAGE_SCN_LNK_INFO"),
    (0x00000800, "IMAGE_SCN_LNK_REMOVE"),
    (0x00001000, "IMAGE_SCN_LNK_COMDAT"),
    (0x00008000, "IMAGE_SCN_GPREL"),
    (0x00020000, "IMAGE_SCN_MEM_16BIT"),
    (0x00040000, "IMAGE_SCN_MEM_LOCKED"),
    (0x00080000, "IMAGE_SCN_MEM_PRELOAD"),
    (_SECTION_ALIGN_MASK, None),
    (0x01000000, "IMAGE_SCN_LNK_NRELOC_OVFL"),
    (0x02000000, "IMAGE_SCN_MEM_DISCARDABLE"),
    (0x04000000, "IMAGE_SCN_MEM_NOT_CACHED"),
    (0x08000000, "IMAGE_SCN_MEM_NOT_PAGED"),
    (0x10000000, "IMAGE_SCN_MEM_SHARED"),
    (0x20000000, "IMAGE_SCN_MEM_EXECUTE"),
    (0x40000000, "IMAGE_SCN_MEM_READ"),
    (0x80000000, "IMAGE_SCN_MEM_WRITE"),
)

# IMAGE_SCN_MEM_* R/W/X bits again, read directly for the protection column.
_SECTION_MEM_EXECUTE = 0x20000000
_SECTION_MEM_READ = 0x40000000
_SECTION_MEM_WRITE = 0x80000000

#: Portal mitigation checklist in display order: key, DllCharacteristics bit,
#: winnt.h name, and whether the bit DISABLES the mitigation (enabled when
#: clear). ``bound_image`` comes from the bound-import directory instead.
_SECURITY_ITEMS: tuple[tuple[str, int, str, bool], ...] = (
    ("aslr", _DLL_DYNAMIC_BASE, "DYNAMIC_BASE", False),
    ("dep", _DLL_NX_COMPAT, "NX_COMPAT", False),
    ("cfg", _DLL_GUARD_CF, "GUARD_CF", False),
    ("driver_model", _DLL_WDM_DRIVER, "WDM_DRIVER", False),
    ("app_container", _DLL_APPCONTAINER, "APPCONTAINER", False),
    ("terminal_server_aware", _DLL_TERMINAL_SERVER_AWARE, "TERMINAL_SERVER_AWARE", False),
    ("image_isolation", _DLL_NO_ISOLATION, "NO_ISOLATION", True),
    ("code_integrity", _DLL_FORCE_INTEGRITY, "FORCE_INTEGRITY", False),
    ("high_entropy", _DLL_HIGH_ENTROPY_VA, "HIGH_ENTROPY_VA", False),
    ("seh", _DLL_NO_SEH, "NO_SEH", True),
)

#: The bound-import directory type name the checklist reads.
_BOUND_IMPORT_DIRECTORY = "BOUND_IMPORT"

#: Security flag key → label, in ``flags_summary`` order; only these reach it
#: (``certificate_table`` is a presence fact, not a mitigation).
_SECURITY_FLAG_LABELS: tuple[tuple[str, str], ...] = (
    ("aslr", "ASLR"),
    ("nx", "DEP"),
    ("cfg", "CFG"),
    ("gs", "GS"),
    ("safe_seh", "SafeSEH"),
    ("seh", "SEH"),
    ("high_entropy_va", "HighEntropyVA"),
    ("force_integrity", "ForceIntegrity"),
    ("isolation", "Isolation"),
)

#: Presence flag key → LIEF ``has_*`` attribute.
_PRESENCE_ATTRS: tuple[tuple[str, str], ...] = (
    ("tls_directory", "has_tls"),
    ("load_config", "has_configuration"),
    ("resources", "has_resources"),
    ("relocations", "has_relocations"),
    ("exports", "has_exports"),
    ("imports", "has_imports"),
)

#: Keys of the payload rendered as nested tables rather than identity rows.
_STRUCTURED_KEYS = frozenset(
    [
        "note",
        "sections",
        "security_flags",
        "security",
        "security_score",
        "exports",
        "flags_summary",
        "authenticode",
        "debug",
        "rich_header",
        "presence",
        "counts",
        "delay_imports",
        "tls_callbacks",
        "safe_seh_handlers",
        "cfg_targets",
        "version_info",
    ]
)

#: Rows rendered per directory table (a ``/guard:cf`` table can hold
#: thousands). The terminal truncates with an omitted count; ``--json`` keeps all.
_MAX_TABLE_ROWS = 64

#: Note of a file that is no PE: the PE fields its payload leaves out.
_PE_ONLY_NOTE = (
    "This is {fmt} file. Only PE files have security flags, an Authenticode "
    "signature, a debug directory and a Rich header."
)

#: ELF ``sh_flags`` bits the section map reads.
_SHF_WRITE = 0x1
_SHF_ALLOC = 0x2
_SHF_EXECINSTR = 0x4
_SHF_NAMES = (
    (_SHF_WRITE, "SHF_WRITE"),
    (_SHF_ALLOC, "SHF_ALLOC"),
    (_SHF_EXECINSTR, "SHF_EXECINSTR"),
)
#: ``SHT_NOBITS``: a section (``.bss``) that occupies memory but no file bytes.
_SHT_NOBITS = 8

#: Entry-point bytes ``entry_bytes`` carries, as hex: enough to recognize a
#: packer stub (``pushad``, call/pop, bare jump) with headroom over the
#: portal's 16-character file-type prefix, without a whole function.
_ENTRY_BYTES_LENGTH = 16


# ---------------------------------------------------------------------------
# Guarded LIEF access
# ---------------------------------------------------------------------------


def _to_int(value: Any) -> int | None:
    """*value* as an int, or ``None`` when it is not integer-like.

    Finite integral floats are accepted; non-integral floats and
    non-finite values are rejected so ``int(12.9)`` cannot invent a
    truncated RVA/size and ``int(inf)`` cannot crash on
    ``OverflowError``.  Integral floats past ``2**53`` are rejected
    too: past that magnitude a float cannot name every integer, so
    ``int(float(2**60 + 1))`` invents ``2**60`` — a VA/size nobody
    wrote (same guard as ``utils.try_parse_int``).  ``bool`` follows
    the module's existing rule (read as 0/1).
    """
    # Unwrap LIEF enum-like values (``.value``) iteratively; the identity
    # set bounds a cyclic ``.value`` chain instead of looping forever.
    seen: set[int] = set()
    while True:
        if value is None:
            return None
        if isinstance(value, bool):
            return int(value)
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return (
                int(value)
                if math.isfinite(value) and value.is_integer() and abs(value) <= 2**53
                else None
            )
        try:
            return int(value)
        except TypeError, ValueError, OverflowError:
            inner = getattr(value, "value", None)
        # An inner of 0/False is a real value, not absence: only ``None``
        # (or a cycle back to an id already unwrapped) stops the walk.
        if inner is None or id(value) in seen:
            return None
        seen.add(id(value))
        value = inner


def _text(value: Any) -> str:
    """Display string for a LIEF name/enum: its ``name`` when it has one."""
    if isinstance(value, bytes):
        return decode_binary_name(value)
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    return str(value)


# ---------------------------------------------------------------------------
# Payload builders
# ---------------------------------------------------------------------------


def pe_info(path: str | Path) -> dict[str, object]:
    """Metadata payload for the binary at *path*.

    PE gets the full header report, ELF and Mach-O get shared identity,
    NE gets segmented layout and imports, and DOS MZ gets DOS identity.
    A missing path raises ``FileNotFoundError``. An unparseable or unsupported
    file raises ``ValueError``.
    """
    target = Path(path)
    try:
        size = target.stat().st_size
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Binary not found: {target}") from exc

    from rebrew.formats.binary_loader import raise_malformed_binary
    from rebrew.formats.ne_loader import NeParseError

    fmt, arch = detect_format_and_arch(target)

    # Magic naming a format the file does not hold is the file's fault:
    # every failure below is UnsupportedBinaryFormat.
    if fmt == "ne":
        try:
            return _ne_payload(target, size, arch or "")
        except NeParseError as exc:
            raise_malformed_binary(target, exc)
    if fmt == "mz":
        return _mz_payload(target, size, arch or "")

    if fmt == "pe":
        pe = lief.PE.parse(str(target))
        if pe is None:
            raise_malformed_binary(target, ValueError("LIEF cannot parse it as PE"))
        if pe.optional_header.magic not in (lief.PE.PE_TYPE.PE32, lief.PE.PE_TYPE.PE32_PLUS):
            raise_malformed_binary(target, ValueError("unsupported PE optional-header magic"))
        return _pe_payload(pe, target, size, arch or "")

    if fmt == "elf":
        elf = lief.ELF.parse(str(target))
        if elf is None:
            raise_malformed_binary(target, ValueError("LIEF cannot parse it as ELF"))
        return _elf_payload(elf, size, arch or "")

    if fmt == "macho":
        macho = lief.MachO.parse(str(target))
        if macho is None:
            raise_malformed_binary(target, ValueError("LIEF cannot parse it as Mach-O"))
        return _macho_payload(macho, size, arch or "")

    raise ValueError(f"Unsupported binary format: {target}")


#: NE header "target operating system" byte (offset 0x36).
_NE_TARGET_OS = {0: "unknown", 1: "os2", 2: "windows", 3: "dos4", 4: "windows386"}


def _ne_payload(path: Path, size: int, arch: str) -> dict[str, object]:
    """Identity block of a 16-bit NE executable: module, segments, entry, imports, resources."""
    from rebrew.formats.ne_loader import (
        NeParseError,
        parse_exports,
        parse_imports,
        parse_segments,
        read_ne_header,
    )

    try:
        data = read_binary_capped(path, what="NE")
    except ValueError as exc:
        raise NeParseError(str(exc)) from exc
    ne_offset, header = read_ne_header(data)
    segments = parse_segments(data, ne_offset, header)
    names = parse_exports(data, ne_offset, header)
    entry = int.from_bytes(data[ne_offset + 0x14 : ne_offset + 0x18], "little")
    entry_segment, entry_offset = entry >> 16, entry & 0xFFFF
    target_os = data[ne_offset + 0x36]
    description_at = int.from_bytes(data[ne_offset + 0x2C : ne_offset + 0x30], "little")
    description_size = int.from_bytes(data[ne_offset + 0x20 : ne_offset + 0x22], "little")
    return {
        "format": "ne",
        "arch": arch,
        "bits": 16,
        "size": size,
        "dos_stub_size": ne_offset,
        "module_name": names[0].name if names else None,
        "description": _ne_description(data, description_at, description_size),
        "target_os": _NE_TARGET_OS.get(target_os, f"unknown-{target_os}"),
        # A segmented image has no single base: addresses are segment:offset, and the flat analysis space puts
        # segment n at (n - 1) << 16 (NeSegment.base_va), which is what entry_point is in.
        "image_base": None,
        "entry_point": ((entry_segment - 1) << 16) + entry_offset
        if entry_segment
        else entry_offset,
        "entry_address": f"{entry_segment}:{entry_offset:04X}" if entry_segment else None,
        "entry_segment": entry_segment,
        "entry_offset": entry_offset,
        "segment_count": len(segments),
        "segments": [
            {
                "index": seg.index,
                "file_offset": seg.file_offset,
                "size": seg.length,
                "min_allocation": seg.min_allocation,
                "flags": seg.flags,
                "kind": "code" if seg.flags & _NE_SEG_DATA == 0 else "data",
                "iterated": seg.is_iterated,
            }
            for seg in segments
        ],
        "imported_modules": [module.module for module in parse_imports(data, ne_offset, header)],
        "resource_count": _ne_resource_count(data, ne_offset),
    }


#: Offsets in the NE header of the resource table and the resident name table that follows it.
_NE_RESOURCE_TABLE_AT = 0x24
_NE_RESIDENT_NAMES_AT = 0x26
#: One resource type entry before its resources (type, count, reserved) and one resource entry (NAMEINFO), in bytes.
_NE_TYPEINFO_BYTES = 8
_NE_NAMEINFO_BYTES = 12


def _ne_resource_count(data: bytes, ne_offset: int) -> int:
    """Resources in the Windows NE resource table (the table runs up to the resident names).

    A table with no entries, or one whose counts run past the data or its own end, counts what fits: the
    header facts must not fail on a damaged resource directory.
    """
    start = int.from_bytes(
        data[ne_offset + _NE_RESOURCE_TABLE_AT : ne_offset + _NE_RESOURCE_TABLE_AT + 2], "little"
    )
    end = int.from_bytes(
        data[ne_offset + _NE_RESIDENT_NAMES_AT : ne_offset + _NE_RESIDENT_NAMES_AT + 2], "little"
    )
    if start == 0 or end <= start:
        return 0
    pos, limit = (
        ne_offset + start + 2,
        min(ne_offset + end, len(data)),
    )  # past the alignment shift word
    total = 0
    while pos + 2 <= limit:
        if int.from_bytes(data[pos : pos + 2], "little") == 0:  # the table ends with a zero type
            break
        if pos + _NE_TYPEINFO_BYTES > limit:
            break
        # A count larger than the table has room for is damage: count what fits.
        count = min(
            int.from_bytes(data[pos + 2 : pos + 4], "little"),
            (limit - pos - _NE_TYPEINFO_BYTES) // _NE_NAMEINFO_BYTES,
        )
        total += count
        pos += _NE_TYPEINFO_BYTES + _NE_NAMEINFO_BYTES * count
    return total


#: NE segment flag: set for a data segment, clear for code (OS/2 NE spec).
_NE_SEG_DATA = 0x0001


def _ne_description(data: bytes, offset: int, size: int) -> str | None:
    """First entry of the non-resident name table: the module description, when present."""
    if size <= 1 or offset + 1 > len(data):
        return None
    # *size* is the whole table extent (length byte included); a corrupt
    # length byte must not read past it into the following entries/file.
    length = min(data[offset], size - 1)
    text = data[offset + 1 : offset + 1 + length]
    return decode_binary_name(text) if text else None


def _mz_payload(path: Path, size: int, arch: str) -> dict[str, object]:
    """Identity block of a plain DOS MZ executable."""
    header = parse_mz_header(path)
    return {
        "format": "mz",
        "arch": arch,
        "bits": 16,
        "image_base": 0,
        "size": size,
        "dos_stub_size": header["code_offset"],
        "code_size": header["code_size"],
        "entry_point": header["entry_va"],
    }


def _export_timestamp(pe: Any) -> int | None:
    """Export-directory TimeDateStamp as an unsigned DWORD, or ``None``.

    Mask a signed binding's high-bit view (post-2038), like
    :func:`_pe_identity`'s timestamp, so the two stamps agree in sign.
    """
    stamp = _to_int(getattr(export_table(pe), "timestamp", None))
    return (stamp & 0xFFFFFFFF) if stamp is not None else None


def _pe_payload(pe: Any, path: Path, size: int, arch: str) -> dict[str, object]:
    """Full PE payload: identity, sections, security, exports, debug, Rich.

    The loader-directory blocks (delay imports, TLS callbacks, SafeSEH, CFG
    targets, the security cookie) come from :func:`rebrew.formats.pe_symbols.pe_directories`,
    the shared reader, so the report and the symbol export never disagree.
    """
    security = _security_flags(pe)
    checklist = _security(pe)
    exports = _exports(pe)
    directories = pe_directories(path, pe=pe)
    known = _directories_known(pe)
    payload: dict[str, object] = {
        **_pe_identity(pe, size, arch),
        "binary": str(path),
        "export_timestamp": _export_timestamp(pe),
        "sections": _pe_sections(pe),
        "security_flags": security,
        "security": checklist,
        "security_score": _security_score(checklist),
        "flags_summary": [label for key, label in _SECURITY_FLAG_LABELS if security.get(key)],
        "exports": exports,
        "export_count": len(exports),
        "resource_count": _resource_count(pe),
        "authenticode": _authenticode(pe),
        "debug": _debug_entries(pe),
        "rich_header": _rich_header(pe),
        "presence": _presence(pe),
        "counts": _counts(pe),
        "delay_imports": _delay_import_payload(directories, known),
        "tls_callbacks": _optional_list(directories.tls_callbacks, _tls_known(pe)),
        "safe_seh_handlers": _optional_list(directories.safe_seh_handlers, known),
        "cfg_targets": _optional_list(directories.cfg_targets, known),
        "version_info": _version_info(pe),
    }
    return payload


def _directories_known(pe: Any) -> bool:
    """Whether LIEF exposed the data directory table at all.

    An empty table means the image has no directories (a real "none"); a
    missing table means every directory question is unanswerable, which the
    payload reports as ``null`` rather than as a fabricated empty list.
    """
    return bool(_safe_list(pe, "data_directories"))


def _tls_known(pe: Any) -> bool:
    """Whether LIEF exposed the TLS presence flag."""
    return getattr(pe, "has_tls", None) is not None


def _optional_list(values: tuple[int, ...], known: bool) -> list[int] | None:
    """*values* as a list when the source is readable, else ``null``."""
    return list(values) if known else None


def _delay_import_payload(
    directories: PeDirectories, known: bool
) -> list[dict[str, object]] | None:
    """Delay-import records as ``{dll, name, ordinal, va}``, or ``null``."""
    if not known:
        return None
    return [
        {
            "dll": record.dll,
            "name": record.name or None,
            "ordinal": record.ordinal,
            "va": record.va,
        }
        for record in directories.delay_imports
    ]


#: Version-resource string key → payload field, in report order.
_VERSION_FIELDS: tuple[tuple[str, str], ...] = (
    ("company_name", "CompanyName"),
    ("product_name", "ProductName"),
    ("file_version", "FileVersion"),
    ("original_filename", "OriginalFilename"),
)


def _version_info(pe: Any) -> dict[str, str] | None:
    """The version resource's named string fields, or ``None``.

    Reads LIEF's parsed version resource (``string_file_info`` blocks) rather
    than the raw resource bytes.  Only the four fields the report names are
    kept, so a version resource carrying none of them reports ``null`` instead
    of an empty object that would read as "present and blank".
    """
    manager = getattr(pe, "resources_manager", None)
    if manager is None:
        return None
    try:
        versions = list(getattr(manager, "version", None) or [])
    except AttributeError, TypeError, ValueError, RuntimeError:
        return None
    values: dict[str, str] = {}
    for version in versions:
        info = getattr(version, "string_file_info", None)
        if info is None:
            continue
        try:
            tables = list(getattr(info, "children", None) or [])
        except AttributeError, TypeError, ValueError, RuntimeError:
            continue
        for table in tables:
            try:
                entries = list(getattr(table, "entries", None) or [])
            except AttributeError, TypeError, ValueError, RuntimeError:
                continue
            for entry in entries:
                key = getattr(entry, "key", None)
                value = getattr(entry, "value", None)
                if not isinstance(key, str) or not isinstance(value, str):
                    continue
                for field, resource_key in _VERSION_FIELDS:
                    if key == resource_key and field not in values:
                        values[field] = value
    return values or None


def _entry_bytes(binary: Any, address: int) -> str | None:
    """Hex of the first ``_ENTRY_BYTES_LENGTH`` bytes at *address*.

    ``None`` when the address is 0 (no entry point recorded), when the image
    has no bytes there, or when LIEF refuses the read: an entry point outside
    the mapped image must not cost the whole report.  The bytes are the
    link-time contents at that address, so a PIE's are image-relative.
    """
    if not address:
        return None
    try:
        content = binary.get_content_from_virtual_address(address, _ENTRY_BYTES_LENGTH)
    except Exception:  # guarded LIEF call: an unmapped entry point yields no bytes
        logging.getLogger(__name__).debug("entry bytes read failed at 0x%x", address, exc_info=True)
        return None
    data = bytes(int(byte) & 0xFF for byte in content or [])
    return data.hex() if data else None


def _pe_identity(pe: Any, size: int, arch: str) -> dict[str, object]:
    """PE identity block in the documented field order."""
    header = getattr(pe, "header", None)
    optional = getattr(pe, "optional_header", None)
    image_base = _to_int(getattr(optional, "imagebase", 0)) or 0
    entry_rva = _to_int(getattr(optional, "addressof_entrypoint", 0)) or 0
    timestamp = _to_int(getattr(header, "time_date_stamps", None))
    if timestamp is None:
        timestamp = _to_int(getattr(header, "time_date_stamp", None))
    checksum = _to_int(getattr(optional, "checksum", None))
    magic = getattr(optional, "magic", None)
    identity: dict[str, object] = {
        "format": "pe",
        "arch": arch,
        "bits": 64 if _is_pe32_plus(magic) else 32,
        "image_base": image_base,
        "entry_point": image_base + entry_rva,
        "entry_bytes": _entry_bytes(pe, image_base + entry_rva),
    }
    pe_type = _pe_type(header)
    if pe_type is not None:
        identity["type"] = pe_type
    subsystem = getattr(optional, "subsystem", None)
    if subsystem is not None:
        identity["subsystem"] = _text(subsystem)
    if timestamp is not None:
        # PE TimeDateStamp is a DWORD; keep the reported integer unsigned so
        # a signed binding's high-bit stamp stays in the PE calendar range.
        stamp = timestamp & 0xFFFFFFFF
        identity["timestamp"] = stamp
        iso = _timestamp_iso(stamp)
        if iso is not None:
            identity["timestamp_iso"] = iso
    if checksum is not None:
        identity["checksum"] = checksum
    identity["size"] = size
    return identity


def _pe_type(header: Any) -> str | None:
    """``"dll"`` or ``"exe"`` from the file-header characteristics, else None.

    The DLL bit wins over EXECUTABLE_IMAGE: a DLL carries both.  Neither bit
    set (or an unreadable characteristics word) is reported as unknown rather
    than guessed.
    """
    characteristics = _to_int(getattr(header, "characteristics", None))
    if characteristics is None:
        return None
    if characteristics & _FILE_DLL:
        return "dll"
    if characteristics & _FILE_EXECUTABLE_IMAGE:
        return "exe"
    return None


def _elf_payload(elf: Any, size: int, arch: str) -> dict[str, object]:
    """ELF identity block, its mapped sections, and the note on what only a PE has."""
    header = getattr(elf, "header", None)
    entry_point = _to_int(getattr(elf, "entrypoint", 0)) or 0
    image_base = _to_int(getattr(elf, "imagebase", 0)) or 0
    return {
        "format": "elf",
        "arch": arch,
        "bits": _elf_bits(header),
        "image_base": image_base,
        "entry_point": entry_point,
        "entry_bytes": _entry_bytes(elf, entry_point),
        "size": size,
        "sections": _elf_sections(elf, image_base),
        "note": _PE_ONLY_NOTE.format(fmt="an ELF"),
    }


def _elf_sections(elf: Any, image_base: int) -> list[dict[str, object]]:
    """Every mapped (``SHF_ALLOC``) section in the PE section shape.

    ``virtual_address`` is relative to *image_base*, as a PE RVA is, so one
    reader serves both formats.  A ``SHT_NOBITS`` section (``.bss``) has no
    file bytes: ``raw_size`` and ``raw_offset`` are 0.  ``characteristics``
    names the ELF flags, and ``characteristics_value`` is the raw
    ``sh_flags``; neither is an ``IMAGE_SCN_*`` value.
    """
    sections: list[dict[str, object]] = []
    for section in _safe_list(elf, "sections"):
        flags = _to_int(getattr(section, "flags", 0)) or 0
        if not flags & _SHF_ALLOC:
            continue
        va = _to_int(getattr(section, "virtual_address", 0)) or 0
        size = _to_int(getattr(section, "size", 0)) or 0
        no_bits = (_to_int(getattr(section, "type", 0)) or 0) == _SHT_NOBITS
        sections.append(
            {
                "name": _text(getattr(section, "name", "")),
                "virtual_address": va - image_base,
                "virtual_size": size,
                "raw_size": 0 if no_bits else size,
                "raw_offset": 0 if no_bits else _to_int(getattr(section, "file_offset", 0)) or 0,
                "entropy": None if no_bits else _section_entropy(section),
                "characteristics_value": flags,
                "characteristics": [name for bit, name in _SHF_NAMES if flags & bit],
                "read": True,
                "write": bool(flags & _SHF_WRITE),
                "execute": bool(flags & _SHF_EXECINSTR),
            }
        )
    return sections


def _macho_payload(macho: Any, size: int, arch: str) -> dict[str, object]:
    """Mach-O identity block plus the note that PE-only fields do not apply."""
    binary = macho.at(0) if isinstance(macho, lief.MachO.FatBinary) else macho
    header = getattr(binary, "header", None)
    entry_point = _to_int(getattr(binary, "entrypoint", 0)) or 0
    return {
        "format": "macho",
        "arch": arch,
        "bits": _macho_bits(header),
        "image_base": _macho_image_base(binary),
        "entry_point": entry_point,
        "entry_bytes": _entry_bytes(binary, entry_point),
        "size": size,
        "note": _PE_ONLY_NOTE.format(fmt="a Mach-O") + " Its sections are not listed.",
    }


def _is_pe32_plus(magic: Any) -> bool:
    """True when the optional-header magic marks a PE32+ (64-bit) image."""
    if _text(magic) == "PE32_PLUS":
        return True
    return _to_int(magic) == PE32_PLUS_MAGIC


def _elf_bits(header: Any) -> int | None:
    """32 or 64 from the ELF identity class, or ``None`` when unknown."""
    identity_class = getattr(header, "identity_class", None)
    name = _text(identity_class) if identity_class is not None else ""
    if name == "ELF64":
        return 64
    if name == "ELF32":
        return 32
    return None


def _macho_bits(header: Any) -> int | None:
    """32 or 64 from the Mach-O header, or ``None`` when unknown."""
    if getattr(header, "is_64bit", None):
        return 64
    if getattr(header, "is_32bit", None):
        return 32
    return None


def _macho_image_base(binary: Any) -> int:
    """Virtual address of the Mach-O ``__TEXT`` segment, else 0."""
    for segment in _safe_list(binary, "segments"):
        if _text(getattr(segment, "name", "")) == "__TEXT":
            return _to_int(getattr(segment, "virtual_address", 0)) or 0
    return 0


def _timestamp_iso(timestamp: int) -> str | None:
    """UTC ISO-8601 rendering of a PE timestamp, or ``None`` when implausible.

    Derives only from the value already in the file, so it stays
    deterministic; ``0`` (unstamped) and out-of-range values are omitted
    rather than rendered as a bogus 1970 date.

    PE ``TimeDateStamp`` is a DWORD (unsigned).  Mask before conversion so a
    binding that surfaces the high bit as a signed int32 (post-2038 stamps)
    still yields the PE calendar date instead of being dropped as ``<= 0``.
    Non-integral / non-finite values refuse (``None``) rather than raising
    ``TypeError`` on ``&`` or truncating to a date the file never carried.
    """
    parsed = _to_int(timestamp)
    if parsed is None:
        return None
    stamp = parsed & 0xFFFFFFFF
    if stamp == 0:
        return None
    try:
        moment = dt.datetime.fromtimestamp(stamp, dt.UTC)
    except OverflowError, OSError, ValueError:
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _pe_sections(pe: Any) -> list[dict[str, object]]:
    """Section table in file order, protections resolved from characteristics."""
    sections: list[dict[str, object]] = []
    for section in _safe_list(pe, "sections"):
        characteristics = _to_int(getattr(section, "characteristics", 0)) or 0
        sections.append(
            {
                "name": pe_section_names(section)[0],
                "virtual_address": _to_int(getattr(section, "virtual_address", 0)) or 0,
                "virtual_size": _to_int(getattr(section, "virtual_size", 0)) or 0,
                "raw_size": _to_int(getattr(section, "sizeof_raw_data", 0)) or 0,
                "raw_offset": _to_int(getattr(section, "pointerto_raw_data", 0)) or 0,
                "entropy": _section_entropy(section),
                "characteristics_value": characteristics,
                "characteristics": _section_characteristic_names(characteristics),
                "read": bool(characteristics & _SECTION_MEM_READ),
                "write": bool(characteristics & _SECTION_MEM_WRITE),
                "execute": bool(characteristics & _SECTION_MEM_EXECUTE),
            }
        )
    return sections


def _section_characteristic_names(characteristics: int) -> list[str]:
    """Full ``IMAGE_SCN_*`` name list for *characteristics*, ascending by bit."""
    names: list[str] = []
    for bit, name in _SECTION_CHARACTERISTIC_NAMES:
        if bit == _SECTION_ALIGN_MASK:
            align = characteristics & _SECTION_ALIGN_MASK
            if align:
                index = (align - _SECTION_ALIGN_FIRST) // _SECTION_ALIGN_FIRST
                if 0 <= index < len(_SECTION_ALIGN_NAMES):
                    names.append(_SECTION_ALIGN_NAMES[index])
            continue
        if name is not None and characteristics & bit:
            names.append(name)
    return names


def _section_entropy(section: Any) -> float | None:
    """LIEF's Shannon entropy for *section*, rounded, or ``None`` when unusable.

    LIEF reports entropy in bits per byte; a non-finite value (an empty or
    unreadable section) is omitted rather than rendered as a zero the source
    never produced.
    """
    value = getattr(section, "entropy", None)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        entropy = float(value)
    except OverflowError:
        # A huge int past float range is not a bits-per-byte measurement.
        return None
    if not math.isfinite(entropy):
        return None
    # Byte entropy lies in [0, 8]; outside is no measurement. Floor to 4dp like
    # every gated percent: rounding 7.99997 or 8.00004 both read 8.0.
    if entropy < 0.0 or entropy > 8.0:
        return None
    return floor_places(entropy, 4)


def _exports(pe: Any) -> list[dict[str, object]]:
    """Export table as ``name`` / ``va`` / ``ordinal`` / ``forwarder`` records.

    A forwarded export has no code address of its own (LIEF reports RVA 0), so
    its ``va`` is null and ``forwarder`` names the target (``DLL.Function``),
    keeping the record instead of dropping it.  An ordinal-only export keeps an
    empty ``name``; the ordinal identifies it.
    """
    export = export_table(pe)
    image_base = _to_int(getattr(getattr(pe, "optional_header", None), "imagebase", 0)) or 0
    entries: list[dict[str, object]] = []
    for entry in _safe_list(export, "entries"):
        forwarded = bool(getattr(entry, "is_forwarded", None))
        forwarder = forwarder_target(entry) if forwarded else None
        address = _to_int(getattr(entry, "address", None))
        entries.append(
            {
                "name": _text(getattr(entry, "name", "")),
                "va": None if forwarded or address is None else image_base + address,
                "ordinal": _to_int(getattr(entry, "ordinal", None)),
                "forwarder": forwarder,
            }
        )
    return entries


def _resource_count(pe: Any) -> int:
    """Number of resource data entries in the resource tree (0 when none).

    Counts the leaf records (one per icon, dialog, string table, ...); the
    directory nodes that group them have children and are not resources.  A
    node without children is a leaf in every resource tree LIEF builds.
    """
    root = getattr(pe, "resources", None)
    if root is None:
        return 0
    count = 0
    stack = [root]
    while stack:
        node = stack.pop()
        for child in _safe_list(node, "childs"):
            if _safe_list(child, "childs"):
                stack.append(child)
            else:
                count += 1
    return count


def _security(pe: Any) -> dict[str, object]:
    """The portal's 11-item mitigation checklist.

    Each item is ``{"enabled", "flag", "flag_name"}``.  ``enabled`` is null
    when the source value is unavailable (LIEF exposed no DllCharacteristics
    word, or no data directories), never a false the file did not state.
    ``flag`` is the raw DllCharacteristics bit for the ten word-derived items
    and the bound-import directory size for ``bound_image``; ``flag_name`` is
    the winnt.h name the bit comes from.
    """
    optional = getattr(pe, "optional_header", None)
    dllc = _to_int(getattr(optional, "dll_characteristics", None))
    items: dict[str, object] = {}
    for key, bit, flag_name, inverted in _SECURITY_ITEMS:
        if dllc is None:
            items[key] = {"enabled": None, "flag": None, "flag_name": flag_name}
            continue
        set_bit = bool(dllc & bit)
        items[key] = {
            "enabled": (not set_bit) if inverted else set_bit,
            "flag": bit,
            "flag_name": flag_name,
        }
    bound_size = _bound_import_size(pe)
    items["bound_image"] = {
        "enabled": None if bound_size is None else bound_size > 0,
        "flag": bound_size,
        "flag_name": _BOUND_IMPORT_DIRECTORY,
    }
    return items


def _bound_import_size(pe: Any) -> int | None:
    """Size of the bound-import data directory, or ``None`` when unreadable.

    ``None`` only when LIEF exposes no data directories at all; a directory
    list without the entry means the image has none (size 0).
    """
    directories = _safe_list(pe, "data_directories")
    if not directories:
        return None
    for directory in directories:
        if _text(getattr(directory, "type", "")) == _BOUND_IMPORT_DIRECTORY:
            return _to_int(getattr(directory, "size", 0)) or 0
    return 0


def _security_score(security: dict[str, object]) -> dict[str, int]:
    """Enabled count over known items only; unknowns are excluded, not scored as off.

    An item whose source value LIEF could not expose carries ``enabled=None``
    (see :func:`_security`). Counting it in the denominator reads an
    unreadable PE as fully unhardened (0/11) and a half-readable one as
    weaker than its known mitigations are (the two inverted items enabled
    on a zero DllCharacteristics word read 2/11 with ``bound_image``
    unknown, not 2/10). The denominator is the known-item count, so the
    ratio is over what was actually measured; all-unknown reads 0/0.
    """
    enabled = 0
    known = 0
    for item in security.values():
        if not isinstance(item, dict) or item.get("enabled") is None:
            continue
        known += 1
        if item.get("enabled") is True:
            enabled += 1
    return {"enabled": enabled, "total": known}


def _load_config(pe: Any) -> Any | None:
    """The PE load-configuration structure, or ``None``.

    Reads the structure directly rather than gating on ``has_configuration``:
    a LIEF version that exposes the structure but not the boolean would
    otherwise report GS and SafeSEH as absent.
    """
    return getattr(pe, "load_configuration", None)


def _security_flags(pe: Any) -> dict[str, object]:
    """DllCharacteristics mitigations plus the load-config GS/SafeSEH facts.

    Every entry is a boolean except ``dll_characteristics`` (the raw dword)
    and ``certificate_table`` (a data-directory presence fact).
    """
    optional = getattr(pe, "optional_header", None)
    dllc = _to_int(getattr(optional, "dll_characteristics", 0)) or 0
    config = _load_config(pe)
    gs = config is not None and _to_int(getattr(config, "security_cookie", 0)) not in (None, 0)
    safe_seh = config is not None and _to_int(getattr(config, "se_handler_table", 0)) not in (
        None,
        0,
    )
    return {
        "dll_characteristics": dllc,
        "aslr": bool(dllc & _DLL_DYNAMIC_BASE),
        "nx": bool(dllc & _DLL_NX_COMPAT),
        "cfg": bool(dllc & _DLL_GUARD_CF),
        "gs": gs,
        "safe_seh": safe_seh,
        "seh": not (dllc & _DLL_NO_SEH),
        "high_entropy_va": bool(dllc & _DLL_HIGH_ENTROPY_VA),
        "force_integrity": bool(dllc & _DLL_FORCE_INTEGRITY),
        "isolation": not (dllc & _DLL_NO_ISOLATION),
        "certificate_table": _certificate_table_present(pe),
    }


def _certificate_table_present(pe: Any) -> bool:
    """True when the certificate data-directory entry is non-empty."""
    for directory in _safe_list(pe, "data_directories"):
        if _text(getattr(directory, "type", "")) == "CERTIFICATE_TABLE":
            return (_to_int(getattr(directory, "size", 0)) or 0) > 0
    return False


def _authenticode(pe: Any) -> dict[str, object]:
    """Authenticode presence, signature count, and signer names."""
    signatures = _safe_list(pe, "signatures")
    signers: list[str] = []
    for signature in signatures:
        for signer in _safe_list(signature, "signers"):
            name = getattr(signer, "name", None)
            if isinstance(name, str) and name:
                signers.append(name)
    return {
        "present": bool(signatures) or _certificate_table_present(pe),
        "signature_count": len(signatures),
        "signers": list(dict.fromkeys(signers)),
    }


def _debug_entries(pe: Any) -> list[dict[str, object]]:
    """Debug directory entries; CodeView fields appear only when exposed."""
    entries: list[dict[str, object]] = []
    for entry in _safe_list(pe, "debug"):
        item: dict[str, object] = {"type": _text(getattr(entry, "type", "UNKNOWN"))}
        pdb_path = getattr(entry, "pdb_path", None)
        if isinstance(pdb_path, str) and pdb_path:
            item["pdb_path"] = pdb_path
        guid = _render_guid(getattr(entry, "guid", None))
        if guid:
            item["guid"] = guid
        age = _to_int(getattr(entry, "age", None))
        if age is not None:
            item["age"] = age
        entries.append(item)
    return entries


def _render_guid(value: Any) -> str | None:
    """Canonical hex rendering of a CodeView GUID, or ``None``.

    LIEF has exposed the GUID as a string, a bytes object, and a 16-int
    sequence across versions; the sequence form is rendered straight through
    as bytes, which is stable regardless of field byte order.
    """
    if value is None:
        return None
    if isinstance(value, str):
        return value or None
    if isinstance(value, bytes):
        return value.hex() or None
    try:
        items = list(value)
    except TypeError:
        return None
    if len(items) != 16:
        return None
    # _to_int: bare int() truncates a float octet (12.9 -> 12) and invents
    # a GUID byte nobody wrote; non-integral / non-finite values refuse.
    octets: list[int] = []
    for item in items:
        octet = _to_int(item)
        if octet is None:
            return None
        octets.append(octet)
    return "".join(f"{octet & 0xFF:02x}" for octet in octets)


def _rich_header(pe: Any) -> dict[str, object]:
    """Rich-header presence, XOR key, and decoded entries.

    LIEF exposes the key and the ``(id, build_id, count)`` entries directly;
    ``present`` is a real fact, so it is always reported, while ``key`` and
    ``entries`` appear only when LIEF parsed them.
    """
    rich = getattr(pe, "rich_header", None)
    present = rich is not None or bool(getattr(pe, "has_rich_header", None))
    payload: dict[str, object] = {"present": present}
    if rich is None:
        return payload
    key = _to_int(getattr(rich, "key", None))
    if key is not None:
        payload["key"] = key
    entries: list[dict[str, int]] = []
    for entry in _safe_list(rich, "entries"):
        entry_id = _to_int(getattr(entry, "id", None))
        build_id = _to_int(getattr(entry, "build_id", None))
        count = _to_int(getattr(entry, "count", None))
        if entry_id is None or build_id is None or count is None:
            continue
        entries.append({"id": entry_id, "build_id": build_id, "count": count})
    if entries:
        payload["entries"] = entries
    return payload


def _presence(pe: Any) -> dict[str, bool]:
    """Presence of the TLS, load-config, resource, reloc, export, import dirs."""
    present = {key: bool(getattr(pe, attr, None)) for key, attr in _PRESENCE_ATTRS}
    if _load_config(pe) is not None:
        present["load_config"] = True
    return present


def _counts(pe: Any) -> dict[str, int]:
    """Cheap directory counts: exports, imports, import DLLs, relocations."""
    return {
        "exports": len(_safe_list(pe, "exported_functions")),
        "imports": sum(len(_safe_list(module, "entries")) for module in _safe_list(pe, "imports")),
        "import_dlls": len(_safe_list(pe, "imports")),
        "relocations": len(_safe_list(pe, "relocations")),
    }


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _print_human(info: dict[str, object], binary: Path) -> None:
    """Render the payload as Rich tables on stderr."""
    fields: list[tuple[str, str]] = []
    for key, value in info.items():
        if key in _STRUCTURED_KEYS or value is None or key == "timestamp_iso":
            continue
        if key in ("image_base", "entry_point"):
            rendered = va_hex(value)
        elif key == "size" and isinstance(value, int):
            rendered = byte_size(value)
        elif key == "format":
            rendered = format_name(str(value))
        elif key == "timestamp" and isinstance(stamp := info.get("timestamp_iso"), str):
            rendered = f"{when(stamp)} ({value})"
        elif isinstance(value, bool):
            rendered = "yes" if value else "no"
        else:
            rendered = str(value)
        fields.append((field_label(key), untrusted_ident(rendered)))
    console.print(f"[bold]{untrusted_ident(binary.name)}[/bold]")
    console.print(field_list(fields))

    note = info.get("note")
    if isinstance(note, str):
        console.print(f"[dim]{untrusted_ident(note)}[/dim]")

    sections = info.get("sections")
    if isinstance(sections, list) and sections:
        console.print()
        table = TerminalTable(title="Sections")
        table.add_column("Name")
        table.add_column("RVA")
        table.add_column("Size", justify="right")
        table.add_column("Raw size", justify="right")
        table.add_column("File offset")
        table.add_column("Entropy", justify="right")
        table.add_column("Access")
        table.add_column("Characteristics", overflow="fold")
        for section in sections:
            if not isinstance(section, dict):
                continue
            entropy = section.get("entropy")
            table.add_row(
                untrusted_ident(section.get("name", "")),
                va_hex(section.get("virtual_address")),
                byte_size(section.get("virtual_size")),
                byte_size(section.get("raw_size")),
                va_hex(section.get("raw_offset")),
                # Floor like _section_entropy: ``:.4f`` nearest reads
                # 7.99997 (one ulp short of uniform) as a perfect 8.0000,
                # and a non-finite hand-built row would print verbatim.
                f"{floor_places(entropy, 4):.4f}"
                if section.get("raw_size") and isinstance(entropy, float) and math.isfinite(entropy)
                else "-",
                _protection_text(section),
                ", ".join(_names_text(section.get("characteristics"))) or "-",
            )
        console.print(table)

    security = info.get("security_flags")
    if isinstance(security, dict):
        table = TerminalTable(title="Security flags")
        table.add_column("Flag", style="bold")
        table.add_column("Value", justify="right")
        for key, value in security.items():
            if key == "dll_characteristics":
                rendered_flag = (
                    f"0x{int(value):04x}" if isinstance(value, int) else untrusted_ident(value)
                )
                table.add_row(untrusted_ident(field_label(key)), rendered_flag)
            else:
                table.add_row(
                    untrusted_ident(field_label(key)),
                    "yes" if value else "[dim]no[/dim]",
                )
        console.print(table)

    checklist = info.get("security")
    if isinstance(checklist, dict):
        table = TerminalTable(title="Security checklist")
        table.add_column("Item", style="bold")
        table.add_column("State")
        table.add_column("Flag", overflow="fold")
        for key, item in checklist.items():
            if not isinstance(item, dict):
                continue
            enabled = item.get("enabled")
            state = "yes" if enabled else "[dim]no[/dim]"
            if enabled is None:
                state = "[yellow]unknown[/yellow]"
            name = item.get("flag_name")
            raw = item.get("flag")
            raw_text = "-"
            if isinstance(raw, int) and not isinstance(raw, bool):
                # The bound-import row carries the size of a directory, the others a flag bit.
                raw_text = byte_size(raw) if key == "bound_image" else f"0x{raw:04x}"
            table.add_row(
                untrusted_ident(field_label(key)),
                state,
                f"{untrusted_ident(name or '-')} {raw_text}",
            )
        console.print(table)
        score = info.get("security_score")
        if isinstance(score, dict):
            console.print(f"{score.get('enabled')} of {score.get('total')} are on")

    exports = info.get("exports")
    if isinstance(exports, list) and exports:
        table = TerminalTable(title="Exports")
        table.add_column("Name", overflow="fold")
        table.add_column("VA")
        table.add_column("Ordinal", justify="right")
        table.add_column("Forwarder", overflow="fold")
        for entry in exports:
            if not isinstance(entry, dict):
                continue
            ordinal = entry.get("ordinal")
            table.add_row(
                untrusted_ident(entry.get("name", "")) or "(ordinal only)",
                va_hex(entry.get("va")) if entry.get("va") is not None else "-",
                str(ordinal) if ordinal is not None else "-",
                untrusted_ident(entry.get("forwarder", "")),
            )
        console.print(table)

    debug = info.get("debug")
    if isinstance(debug, list) and debug:
        table = TerminalTable(title="Debug")
        table.add_column("Type")
        table.add_column("PDB path", overflow="fold")
        table.add_column("GUID")
        table.add_column("Age", justify="right")
        for entry in debug:
            if not isinstance(entry, dict):
                continue
            table.add_row(
                untrusted_ident(entry.get("type", "")),
                untrusted_ident(entry.get("pdb_path", "")),
                str(entry.get("guid", "")),
                str(entry.get("age", "")),
            )
        console.print(table)

    delay = info.get("delay_imports")
    if isinstance(delay, list) and delay:
        table = TerminalTable(title="Delay imports")
        table.add_column("DLL", overflow="fold")
        table.add_column("Name", overflow="fold")
        table.add_column("Ordinal", justify="right")
        table.add_column("IAT VA")
        for entry in delay[:_MAX_TABLE_ROWS]:
            if not isinstance(entry, dict):
                continue
            ordinal = entry.get("ordinal")
            table.add_row(
                untrusted_ident(entry.get("dll", "")),
                untrusted_ident(entry.get("name") or "(ordinal only)"),
                str(ordinal) if ordinal is not None else "-",
                va_hex(entry.get("va")),
            )
        console.print(table)
        if len(delay) > _MAX_TABLE_ROWS:
            console.print(f"[dim]… and {len(delay) - _MAX_TABLE_ROWS:,} more (see --json)[/dim]")

    _print_va_table(info, "tls_callbacks", "TLS callbacks")
    _print_va_table(info, "safe_seh_handlers", "SafeSEH handlers")
    _print_va_table(info, "cfg_targets", "CFG targets")

    version = info.get("version_info")
    if isinstance(version, dict) and version:
        table = TerminalTable(title="Version info")
        table.add_column("Field", style="bold")
        table.add_column("Value", overflow="fold")
        for key, value in version.items():
            table.add_row(untrusted_ident(key), untrusted_ident(value))
        console.print(table)

    rich = info.get("rich_header")
    if isinstance(rich, dict) and rich.get("present"):
        entries = rich.get("entries")
        if isinstance(entries, list):
            table = TerminalTable(title="Rich header")
            table.add_column("ID", justify="right")
            table.add_column("Build", justify="right")
            table.add_column("Count", justify="right")
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                table.add_row(
                    str(entry.get("id")), str(entry.get("build_id")), str(entry.get("count"))
                )
            rich_key = rich.get("key")
            if isinstance(rich_key, int):
                console.print(f"Rich key: 0x{rich_key:08x}")
            console.print(table)


def _print_va_table(info: dict[str, object], key: str, title: str) -> None:
    """Render a payload list of VAs as an indexed table.

    A key the payload does not carry at all (an ELF or Mach-O payload) renders
    nothing.  A key carried as ``null`` means the source directory was
    unreadable or unexposed, which renders as "unknown" to keep it distinct
    from a directory that is genuinely empty.
    """
    if key not in info:
        return
    values = info.get(key)
    if values is None:
        console.print(f"[dim]{title}: unknown[/dim]")
        return
    if not isinstance(values, list) or not values:
        return
    table = TerminalTable(title=title)
    table.add_column("#", justify="right")
    table.add_column("VA")
    for index, value in enumerate(values[:_MAX_TABLE_ROWS]):
        table.add_row(str(index), va_hex(value) if value is not None else "-")
    console.print(table)
    if len(values) > _MAX_TABLE_ROWS:
        console.print(f"[dim]… and {len(values) - _MAX_TABLE_ROWS:,} more (see --json)[/dim]")


def _protection_text(section: dict[str, object]) -> str:
    """``rwx`` style protection string from the section's boolean flags."""
    return "".join(
        (
            "r" if section.get("read") else "-",
            "w" if section.get("write") else "-",
            "x" if section.get("execute") else "-",
        )
    )


def _names_text(value: object) -> list[str]:
    """The string items of a payload list value, ignoring anything else."""
    if not isinstance(value, list):
        return []
    return [item for item in value if isinstance(item, str)]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

app = typer.Typer(
    help=(
        "Dump PE metadata: identity, sections, security flags, loader "
        "directories, version info, debug, Rich header."
    ),
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary pe  # Dump the project's target binary\n\n"
        "  rebrew binary pe game.exe  # Dump a specific binary\n\n"
        "  rebrew binary pe game.exe --json\n\n"
        "[dim]Also reports identity for ELF, Mach-O, NE and DOS MZ inputs.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    binary: Path | None = typer.Argument(None, help="Binary path (default: project target)"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Dump PE metadata: identity, sections, security, directories, version info."""
    binary = resolve_binary_arg(binary, target=target, json_mode=json_output)

    try:
        info = pe_info(binary)
    except FileNotFoundError as exc:
        error_exit(str(exc), json_mode=json_output)
    except (OSError, ValueError) as exc:
        error_exit(f"cannot inspect {binary}: {exc}", json_mode=json_output, code=EXIT_ERROR)

    if json_output:
        json_print(info)
        return
    _print_human(info, binary)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
