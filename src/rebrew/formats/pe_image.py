"""PE32 image walk and the MSVC link options read off it.

Sections, exports, imports, and the header fields that map onto LINK
options (``/BASE``, ``/ALIGN``, ``/SUBSYSTEM``, ``/STACK``, ``/HEAP``).
This stays out of :mod:`rebrew.buildsys.gen_layout` so a caller can parse a
reference binary without importing that Typer command, and the CLI
graph under it.  :func:`rebrew.buildsys.layout_meta.extract_layout` walks the
same export and import tables for the text layout package; the two
agree on exports and on resolved imports.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import io
lazy from collections.abc import Iterator
lazy from typing import Any

lazy from rebrew.formats.pe_headers import pe_header, sections_at
lazy from rebrew.utils import try_parse_int

#: Cap on import name-table / descriptor slots read from one PE.
_MAX_IMPORT_SLOTS = 65536

#: Cap on export AddressOfFunctions / AddressOfNames entries.
_MAX_EXPORT_ENTRIES = 65536


def _lief_int(value: Any) -> int | None:
    """LIEF field as a non-negative int, or ``None`` when truncating would invent one.

    ``int(12.9)`` would shrink a size/VA/ordinal; ``int(True)`` is 1; ``±inf``
    raises ``OverflowError``. Match the try_parse_int contract used elsewhere.
    """
    parsed = try_parse_int(value)
    if parsed is None or parsed < 0:
        return None
    return parsed


# ---------------------------------------------------------------------------
# Image parse
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _Section:
    name: str
    va: int
    vs: int
    raw_size: int
    raw_ptr: int
    characteristics: int


@dataclass(slots=True)
class PeImport:
    """One PE import: the DLL plus a name, or an ordinal when unnamed."""

    dll: str
    name: str | None  # None = ordinal-only
    ordinal: int | None


def walk_import_slots(binary: Any) -> Iterator[tuple[str, str | None, int | None, Any]]:
    """Yield ``(dll, name, ordinal, entry)`` per import slot, in descriptor order.

    *name* is ``None`` for ordinal-only imports; an entry with neither name
    nor ordinal flag yields ``(dll, None, None, entry)`` and callers skip it.
    Raises once the slot count passes :data:`_MAX_IMPORT_SLOTS`.
    """
    slots = 0
    for imp in list(binary.imports):
        raw_dll = imp.name
        dll = raw_dll.decode("latin1") if isinstance(raw_dll, bytes) else (raw_dll or "?")
        for entry in list(imp.entries):
            slots += 1
            if slots > _MAX_IMPORT_SLOTS:
                raise ValueError("PE import slot limit exceeded")
            if entry.is_ordinal:
                ordinal = _lief_int(getattr(entry, "ordinal", None))
                if ordinal is None:
                    yield dll, None, None, entry
                else:
                    yield dll, None, ordinal & 0xFFFF, entry
            elif entry.name:
                raw_name = entry.name
                name = raw_name.decode("latin1") if isinstance(raw_name, bytes) else str(raw_name)
                yield dll, name, None, entry
            else:
                yield dll, None, None, entry


def parse_pe(
    data: bytes,
) -> tuple[list[_Section], list[dict[str, Any]], list[PeImport], dict[str, Any]]:
    """Return (sections, exports, imports, pe_params) from a PE32 image via LIEF."""
    from rebrew.formats.binary_loader import lief

    # Enforce PE32-only + header-fits-in-file validation consistently with
    # layout_meta.extract_layout before handing untrusted bytes to LIEF.
    e, nsec, optsz, _opt, image_base = pe_header(data)
    header_size = e + 4 + 20 + optsz + nsec * 40
    if header_size > len(data):
        raise ValueError("PE section table extends past EOF")

    binary = lief.PE.parse(io.BytesIO(data))
    if binary is None:
        raise ValueError("not a PE32 binary")

    hdr = binary.header
    opt = binary.optional_header
    # LIEF hands names back decoded as UTF-8, which changes non-ASCII bytes; the section
    # table's own names are byte-preserving (Latin-1).
    table = sections_at(data, _opt + optsz, nsec)
    if len(table) != len(binary.sections):
        raise ValueError("PE section table disagrees with its parse")
    sections: list[_Section] = []
    for raw, s in zip(table, binary.sections, strict=True):
        va = _lief_int(s.virtual_address)
        vs = _lief_int(s.virtual_size)
        raw_size = _lief_int(s.sizeof_raw_data)
        raw_ptr = _lief_int(s.pointerto_raw_data)
        characteristics = _lief_int(s.characteristics)
        if (
            va is None
            or vs is None
            or raw_size is None
            or raw_ptr is None
            or characteristics is None
        ):
            raise ValueError("PE section table carries a non-integral size or VA")
        sections.append(
            _Section(
                raw.name.split("\x00", 1)[0],
                va,
                vs,
                raw_size,
                raw_ptr,
                characteristics,
            )
        )

    exports: list[dict[str, Any]] = []
    exp = binary.get_export()
    if exp is not None:
        # Materialize LIEF iterator before any early break to avoid nanobind refleaks.
        for entry in list(exp.entries):
            if len(exports) >= _MAX_EXPORT_ENTRIES:
                break
            if entry.is_forwarded or not entry.address:
                continue
            ordinal = _lief_int(getattr(entry, "ordinal", None))
            address = _lief_int(getattr(entry, "address", None))
            if ordinal is None or address is None:
                continue
            exports.append(
                {
                    "name": entry.name or None,
                    "ordinal": ordinal,
                    "va": image_base + address,
                }
            )

    imports = [
        PeImport(dll, name, ordinal)
        for dll, name, ordinal, _entry in walk_import_slots(binary)
        if name is not None or ordinal is not None
    ]

    reloc_dir = binary.data_directory(lief.PE.DataDirectory.TYPES.BASE_RELOCATION_TABLE)
    if reloc_dir is not None:
        reloc_rva = _lief_int(reloc_dir.rva) or 0
        reloc_size = _lief_int(reloc_dir.size) or 0
    else:
        reloc_rva = 0
        reloc_size = 0
    reloc_section = next(
        (s for s in sections if s.va <= reloc_rva < s.va + max(s.vs, s.raw_size)), None
    )
    machine_val = hdr.machine
    subsystem_val = opt.subsystem

    def _header_int(value: Any, *, default: int = 0) -> int:
        parsed = _lief_int(value)
        return default if parsed is None else parsed

    # PE TimeDateStamp is a DWORD: mask a signed binding's high-bit view
    # (post-2038) to unsigned, like pe_info / layout_map, instead of
    # _header_int's negative-to-default-0 rule zeroing it.
    _stamp = try_parse_int(hdr.time_date_stamps)
    pe = {
        "image_base": image_base,
        "e_lfanew": e,
        "header_size": header_size,
        "time_date_stamp": (_stamp & 0xFFFFFFFF) if _stamp is not None else 0,
        "checksum": _header_int(opt.checksum),
        "size_of_image": _header_int(opt.sizeof_image),
        "size_of_initialized_data": _header_int(opt.sizeof_initialized_data),
        "base_of_data": _header_int(opt.baseof_data),
        "reloc_rva": reloc_rva,
        "reloc_va": image_base + reloc_rva if reloc_section else None,
        "reloc_size": reloc_size,
        "machine": _header_int(getattr(machine_val, "value", machine_val)),
        "characteristics": _header_int(hdr.characteristics),
        "section_alignment": _header_int(opt.section_alignment),
        "file_alignment": _header_int(opt.file_alignment),
        "subsystem": _header_int(getattr(subsystem_val, "value", subsystem_val)),
        "dll_characteristics": _header_int(opt.dll_characteristics),
        "stack_reserve": _header_int(opt.sizeof_stack_reserve),
        "stack_commit": _header_int(opt.sizeof_stack_commit),
        "heap_reserve": _header_int(opt.sizeof_heap_reserve),
        "heap_commit": _header_int(opt.sizeof_heap_commit),
    }
    return sections, exports, imports, pe


# ---------------------------------------------------------------------------
# LINK options read off the parsed header
# ---------------------------------------------------------------------------


def derive_link_options(pe: dict[str, Any]) -> tuple[list[str], str]:
    """Derive MSVC6 LINK options and a ``[link]`` toml block from the reference.

    Most PE header fields map 1:1 onto linker options, so they can be read
    straight off the binary and handed to the linker instead of post-fixed:

      ImageBase      -> /BASE            Subsystem        -> /SUBSYSTEM
      SectionAlign   -> /ALIGN           StackReserve/Commit -> /STACK
      FileAlign      -> /ALIGN:filealign (VC6 derives it)  HeapReserve/Commit -> /HEAP
      CheckSum!=0    -> /RELEASE         Characteristics 0x20 -> /LARGEADDRESSAWARE
      Machine        -> /MACHINE

    Returns ``(link_options, link_toml)``: the option strings for the link
    line, and a ``[link]`` block for ``rebrew-project.toml`` (the fields
    ``rebrew build round-trip --fix-headers`` consumes).

    The options are emitted as *deltas from the VC6 linker defaults*: adding
    an option that equals the default can change fields the default leaves
    alone (e.g. ``/ALIGN:0x1000`` is NOT a no-op: it forces FileAlignment to
    0x200 and shrinks SizeOfHeaders, while the plain default produces
    FileAlignment=0x1000).  Only emit what the original deviates on.
    """
    # VC6 LINK defaults (empirically verified against a plain /dll link)
    DEF_IMAGE_BASE = 0x400000
    DEF_SECTION_ALIGN = 0x1000
    DEF_SUBSYSTEM = 2  # WINDOWS
    DEF_STACK_RESERVE = 0x100000
    DEF_STACK_COMMIT = 0x1000
    DEF_HEAP_RESERVE = 0x100000
    DEF_HEAP_COMMIT = 0x1000
    DEF_MACHINE = 0x14C  # I386

    opts: list[str] = []
    if pe.get("image_base") != DEF_IMAGE_BASE:
        opts.append(f"/BASE:0x{pe['image_base']:x}")
    if pe.get("section_alignment") and pe["section_alignment"] != DEF_SECTION_ALIGN:
        opts.append(f"/ALIGN:0x{pe['section_alignment']:x}")
    sub = pe.get("subsystem") or DEF_SUBSYSTEM
    if sub != DEF_SUBSYSTEM:
        subsys = {1: "NATIVE", 2: "WINDOWS", 3: "CONSOLE", 9: "WINDOWSCE"}.get(sub, f"{sub}")
        opts.append(f"/SUBSYSTEM:{subsys}")

    # ``.get(key) or DEF`` treated a legitimate 0 as "absent" and dropped the
    # option, so the built binary never matched a reference whose field is 0.
    def _size(key: str, default: int) -> int:
        value = pe.get(key)
        if value is None:
            return default
        # Reject bool / non-integral float: int(True) is 1 and int(12.9)
        # truncates a corrupt header field into a wrong /STACK or /HEAP.
        parsed = try_parse_int(value)
        return default if parsed is None else parsed

    stack_reserve, stack_commit = (
        _size("stack_reserve", DEF_STACK_RESERVE),
        _size("stack_commit", DEF_STACK_COMMIT),
    )
    if (stack_reserve, stack_commit) != (DEF_STACK_RESERVE, DEF_STACK_COMMIT):
        opts.append(f"/STACK:0x{stack_reserve:x},0x{stack_commit:x}")
    heap_reserve, heap_commit = (
        _size("heap_reserve", DEF_HEAP_RESERVE),
        _size("heap_commit", DEF_HEAP_COMMIT),
    )
    if (heap_reserve, heap_commit) != (DEF_HEAP_RESERVE, DEF_HEAP_COMMIT):
        opts.append(f"/HEAP:0x{heap_reserve:x},0x{heap_commit:x}")
    if pe.get("characteristics", 0) & 0x20:
        opts.append("/LARGEADDRESSAWARE")
    if (pe.get("machine") or DEF_MACHINE) != DEF_MACHINE:
        mach = {0x14C: "I386", 0x8664: "X64", 0x1C0: "ARM"}.get(
            pe["machine"], f"0x{pe['machine']:x}"
        )
        opts.append(f"/MACHINE:{mach}")

    link = []
    link.append("[link]")
    link.append("# Derived by 'rebrew build layout' from the original binary.")
    if pe.get("file_alignment"):
        link.append(f'file_align = "0x{pe["file_alignment"]:x}"')
    if stack_reserve != DEF_STACK_RESERVE:
        link.append(f'stack_reserve = "0x{stack_reserve:x}"')
    if stack_commit != DEF_STACK_COMMIT:
        link.append(f'stack_commit = "0x{stack_commit:x}"')
    if pe.get("dll_characteristics", 0) & 0x8000:
        link.append("tsaware = true")
    # DWORD mask: a caller-built dict may still carry the signed view.
    link.append(f'timestamp = "0x{pe["time_date_stamp"] & 0xFFFFFFFF:x}"')
    return opts, "\n".join(link) + "\n"
