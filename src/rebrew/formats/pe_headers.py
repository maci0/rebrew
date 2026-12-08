"""formats/pe_headers.py — read/patch PE header fields for byte-identical reconstruction.

Byte-identical output needs more than matched function bytes: the PE header
carries linker/OS/subsystem versions, DLL characteristics (TSAWARE), stack/
heap sizes, timestamp, and checksum that MSVC6's default link does not
reproduce.  This module reads those fields from a PE, patches a byte copy
(the ``rebrew build round-trip --fix-headers`` path), and reports parity between
the original and the patched copy.

File alignment / section merge are NOT patched here — they require a relink
(`/ALIGN`, `/MERGE`) because they change raw section offsets.  Parity still
reports them so the gap is visible.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import struct

# (offset_from_e_lfanew, size_bytes, label) for each field checked or patched.
# Offsets are relative to the PE signature and cover COFF and PE32 optional-header fields.
_FIELD_SPECS: list[tuple[int, int, str]] = [
    (0x08, 4, "timestamp"),  # COFF TimeDateStamp
    (0x16, 2, "characteristics"),  # COFF Characteristics (e.g. DEBUG_STRIPPED)
    (0x1A, 1, "linker_version_major"),
    (0x1B, 1, "linker_version_minor"),
    (0x40, 2, "os_version_major"),
    (0x42, 2, "os_version_minor"),
    (0x44, 2, "image_version_major"),
    (0x46, 2, "image_version_minor"),
    (0x48, 2, "subsystem_version_major"),
    (0x4A, 2, "subsystem_version_minor"),
    (0x58, 4, "checksum"),  # recomputed, not copied
    (0x5E, 2, "dll_characteristics"),  # e.g. 0x8000 TSAWARE
    (0x60, 4, "stack_reserve"),
    (0x64, 4, "stack_commit"),
    (0x68, 4, "heap_reserve"),
    (0x6C, 4, "heap_commit"),
    (0x3C, 4, "file_align"),  # parity only — needs relink to change
]

#: The same fields for a PE32+ (64-bit) optional header.  Everything up to
#: DllCharacteristics shares the PE32 offsets because the ImageBase widening
#: is offset by PE32+ omitting BaseOfData; past it the stack/heap sizes are
#: 8 bytes each, which pushes HeapReserve and HeapCommit eight bytes later.
_PE32_PLUS_STACK_HEAP: dict[str, tuple[int, int]] = {
    "stack_reserve": (0x60, 8),
    "stack_commit": (0x68, 8),
    "heap_reserve": (0x70, 8),
    "heap_commit": (0x78, 8),
}
_FIELD_SPECS_PE32_PLUS: list[tuple[int, int, str]] = [
    (*_PE32_PLUS_STACK_HEAP[label], label)
    if label in _PE32_PLUS_STACK_HEAP
    else (offset, size, label)
    for offset, size, label in _FIELD_SPECS
]

# Fields --fix-headers actually patches (everything except file_align).
PATCHABLE = {label for _o, _s, label in _FIELD_SPECS if label != "file_align"}


#: Section-table entry size, fixed by the PE/COFF spec.
SECTION_ENTRY_SIZE = 40

#: Optional-header magic values: IMAGE_NT_OPTIONAL_HDR32_MAGIC and
#: IMAGE_NT_OPTIONAL_HDR64_MAGIC.  They select the optional header's field
#: widths (a PE32+ ImageBase is 8 bytes and starts four bytes earlier).
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

#: COFF field offsets, relative to e_lfanew.
_COFF_NUMBER_OF_SECTIONS = 0x06
_COFF_SIZE_OF_OPTIONAL_HEADER = 0x14
_OPTIONAL_HEADER_OFFSET = 0x18

#: Offset of the last optional-header byte an image walker reads
#: unconditionally (basereloc directory size, at optional+140).  A
#: SizeOfOptionalHeader can claim fewer bytes than that while the file ends
#: on the claim; the reads would raise ``struct.error``.
_OPT_FIELD_END = 144


def pe_lfanew(data: bytes | bytearray) -> int | None:
    """Return e_lfanew (offset of the PE signature) or None if not a PE.

    ``None`` covers every non-PE input: too short, not ``MZ``, a bad
    ``e_lfanew``, or a missing ``PE\\0\\0`` signature (which also excludes
    16-bit NE images, whose second signature is ``NE``).
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = int(struct.unpack_from("<I", data, 0x3C)[0])
    if e_lfanew + 4 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    return e_lfanew


@dataclass(frozen=True)
class PeSection:
    """One 40-byte section-table entry."""

    name: str
    header_offset: int  # file offset of the entry (for in-place patching)
    virtual_size: int  # +8
    virtual_address: int  # +12
    size_of_raw_data: int  # +16
    pointer_to_raw_data: int  # +20
    characteristics: int  # +36


@dataclass(frozen=True)
class PeLayout:
    """PE header geometry plus the section table.

    Read-only and format-agnostic: a PE32+ image parses fine (callers that
    require PE32 check :attr:`magic` themselves), and the section list is
    clipped to the buffer rather than raising, so a caller keeps whatever
    truncation policy it needs.
    """

    e_lfanew: int
    number_of_sections: int
    size_of_optional_header: int
    optional_header_offset: int
    section_table_offset: int
    magic: int | None
    sections: tuple[PeSection, ...]


def sections_at(
    data: bytes | bytearray, section_table_offset: int, count: int
) -> tuple[PeSection, ...]:
    """Read *count* section entries starting at *section_table_offset*.

    Entries that run past the end of *data* are omitted, so a truncated table
    yields a short tuple.  Section names decode as latin1 (byte-preserving).
    """
    sections: list[PeSection] = []
    for index in range(count):
        header_offset = section_table_offset + SECTION_ENTRY_SIZE * index
        if header_offset + SECTION_ENTRY_SIZE > len(data):
            break
        virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from(
            "<IIII", data, header_offset + 8
        )
        sections.append(
            PeSection(
                name=data[header_offset : header_offset + 8].rstrip(b"\x00").decode("latin1"),
                header_offset=header_offset,
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                size_of_raw_data=raw_size,
                pointer_to_raw_data=raw_ptr,
                characteristics=struct.unpack_from("<I", data, header_offset + 36)[0],
            )
        )
    return tuple(sections)


def pe_layout(data: bytes | bytearray) -> PeLayout | None:
    """Parse PE header geometry and the section table.  None if not a PE."""
    e_lfanew = pe_lfanew(data)
    if e_lfanew is None or e_lfanew + _OPTIONAL_HEADER_OFFSET > len(data):
        return None
    number_of_sections = int(struct.unpack_from("<H", data, e_lfanew + _COFF_NUMBER_OF_SECTIONS)[0])
    size_of_optional_header = int(
        struct.unpack_from("<H", data, e_lfanew + _COFF_SIZE_OF_OPTIONAL_HEADER)[0]
    )
    optional_header_offset = e_lfanew + _OPTIONAL_HEADER_OFFSET
    section_table_offset = optional_header_offset + size_of_optional_header
    magic = (
        int(struct.unpack_from("<H", data, optional_header_offset)[0])
        if optional_header_offset + 2 <= len(data)
        else None
    )
    return PeLayout(
        e_lfanew=e_lfanew,
        number_of_sections=number_of_sections,
        size_of_optional_header=size_of_optional_header,
        optional_header_offset=optional_header_offset,
        section_table_offset=section_table_offset,
        magic=magic,
        sections=sections_at(data, section_table_offset, number_of_sections),
    )


def pe_header(data: bytes) -> tuple[int, int, int, int, int]:
    """Return ``(e_lfanew, nsec, optsz, opt, image_base)`` for a PE32 image.

    The strict sibling of :func:`pe_layout`: it raises ``ValueError`` where
    ``pe_layout`` returns ``None`` or clips, so a caller that walks the
    optional header and the section table gets one named failure instead of a
    ``struct.error`` from a header that claims more bytes than the file has.
    PE32+ is rejected; its ImageBase is 8 bytes and starts four earlier.
    """
    if len(data) < 0x40:
        raise ValueError("file too small to be a PE")
    e = pe_lfanew(data)
    if e is None or e + _OPTIONAL_HEADER_OFFSET > len(data):
        raise ValueError("no PE signature")
    nsec = int(struct.unpack_from("<H", data, e + _COFF_NUMBER_OF_SECTIONS)[0])
    optsz = int(struct.unpack_from("<H", data, e + _COFF_SIZE_OF_OPTIONAL_HEADER)[0])
    opt = e + _OPTIONAL_HEADER_OFFSET
    # ImageBase ends at optional+32; the layout walkers read basereloc at
    # optional+140, so a claim shorter than that is truncated even when the
    # file ends on the claim.
    if optsz < _OPT_FIELD_END or opt + optsz > len(data):
        raise ValueError("truncated optional header")
    if opt + optsz + SECTION_ENTRY_SIZE * nsec > len(data):
        raise ValueError("truncated section table")
    magic = int(struct.unpack_from("<H", data, opt)[0])
    if magic != PE32_MAGIC:
        raise ValueError(f"unsupported optional-header magic 0x{magic:x} (PE32+ not supported)")
    return e, nsec, optsz, opt, int(struct.unpack_from("<I", data, opt + 28)[0])


def find_section(data: bytes | bytearray, name: str) -> PeSection | None:
    """Return the section named *name*, or None."""
    layout = pe_layout(data)
    if layout is None:
        return None
    for section in layout.sections:
        if section.name == name:
            return section
    return None


def pe_image_base(data: bytes | bytearray) -> int | None:
    """The image base, or None when *data* is not a PE with a known optional header.

    The field is 4 bytes at optional-header offset 28 on PE32 and 8 bytes at
    offset 24 on PE32+ (which has no BaseOfData in its place), so the width
    follows the magic rather than being assumed: a PE32+ base read at offset
    28 as a u32 returns the high half of the address.
    """
    layout = pe_layout(data)
    if layout is None:
        return None
    pos = layout.optional_header_offset
    if layout.magic == PE32_PLUS_MAGIC:
        if pos + 32 > len(data):
            return None
        return int.from_bytes(data[pos + 24 : pos + 32], "little")
    if layout.magic != PE32_MAGIC or pos + 32 > len(data):
        return None
    return int.from_bytes(data[pos + 28 : pos + 32], "little")


def _field_specs(data: bytes) -> list[tuple[int, int, str]]:
    """The header-field table matching *data*'s optional-header magic."""
    layout = pe_layout(data)
    if layout is not None and layout.magic == PE32_PLUS_MAGIC:
        return _FIELD_SPECS_PE32_PLUS
    return _FIELD_SPECS


def read_pe_header_fields(data: bytes) -> dict[str, int] | None:
    """Parse every known header field from *data*.  None if not a PE.

    Returns a plain ``{label: int}`` map (not a wrapper type); index the dict
    directly.
    """
    lfanew = pe_lfanew(data)
    if lfanew is None:
        return None
    values: dict[str, int] = {}
    for offset, size, label in _field_specs(data):
        pos = lfanew + offset
        if pos + size > len(data):
            continue
        # Read exactly *size* bytes: a 4-byte unpack would raise struct.error
        # when fewer than 4 bytes remain after *pos*.
        values[label] = int.from_bytes(data[pos : pos + size], "little")
    return values


def _pe_checksum(data: bytes) -> int:
    """Compute the PE checksum per the spec: sum of all 16-bit LE words with the
    checksum field itself treated as zero, plus the file length, folded."""
    import numpy as np

    mv = memoryview(data)
    buf_len = mv.nbytes
    lfanew = pe_lfanew(data)
    cksum_off = (lfanew + 0x58) if lfanew is not None else -1
    # Sum then fold is equivalent to fold-after-each for this reduction;
    # sum directly over *data* without a full-file bytearray copy, then add
    # any odd trailing byte (zero-padded high byte per spec) and subtract
    # the 4-byte checksum field when it fits completely inside the buffer.
    total = int(np.frombuffer(mv, dtype="<u2", count=buf_len // 2).sum(dtype=np.uint64))
    if buf_len & 1:
        total += mv[-1]
    if cksum_off >= 0 and cksum_off + 4 <= buf_len:
        if cksum_off & 1:
            total -= (
                (mv[cksum_off] << 8)
                + (mv[cksum_off + 1] | (mv[cksum_off + 2] << 8))
                + mv[cksum_off + 3]
            )
        else:
            total -= (mv[cksum_off] | (mv[cksum_off + 1] << 8)) + (
                mv[cksum_off + 2] | (mv[cksum_off + 3] << 8)
            )
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    # The spec (and pefile's reference implementation) ends with the ORIGINAL
    # file length added to the folded 16-bit sum — the result may exceed 0xFFFF
    # and is stored as a u32.  Folding again here destroyed the length term
    # (e.g. 0x2A492 -> 0xA494), so every non-trivial PE got a checksum that
    # Windows/pefile reject. Mask to the DWORD the field occupies: a
    # near-4GiB image's folded sum plus length passes 2**32, and
    # ``pack_into("<I", ...)`` would raise instead of wrapping as the
    # u32 field does.
    return ((total & 0xFFFF) + len(data)) & 0xFFFFFFFF


def patch_pe_headers(data: bytes, fields: dict[str, int]) -> bytes:
    """Patch *fields* into a byte copy of *data*.

    *fields* is ``{label: value}`` for any PATCHABLE label (file_align is
    ignored — it needs a relink).  The checksum is always recomputed last.
    """
    out = bytearray(data)
    lfanew = pe_lfanew(out)
    if lfanew is None:
        return bytes(out)
    for offset, size, label in _field_specs(data):
        if label not in PATCHABLE or label not in fields:
            continue
        pos = lfanew + offset
        if pos + size > len(out):
            continue
        # Write exactly *size* bytes: a 4-byte pack would clobber the
        # adjacent fields (e.g. linker_version_major at 1 byte would zero
        # linker_version_minor and spill into SizeOfCode).
        value = fields[label] & ((1 << (8 * size)) - 1)
        out[pos : pos + size] = value.to_bytes(size, "little")
    # Recompute checksum over the patched image.  A file whose optional header
    # stops before the checksum field is left as-is rather than raising
    # struct.error out of pack_into.
    cksum_pos = lfanew + 0x58
    if cksum_pos + 4 <= len(out):
        struct.pack_into("<I", out, cksum_pos, _pe_checksum(bytes(out)))
    return bytes(out)


def header_parity(
    original: bytes, candidate: bytes, configured: dict[str, int] | None = None
) -> list[dict[str, object]]:
    """Compare header fields between *original* and *candidate*.

    Returns one dict per field: ``{field, original, reasm, match}``.
    *configured* (from ``[link]``) values, when present, are shown as the
    intended value for fields that still differ.
    """
    orig = read_pe_header_fields(original)
    cand = read_pe_header_fields(candidate)
    if orig is None or cand is None:
        return []
    out: list[dict[str, object]] = []
    for _offset, _size, label in _field_specs(original):
        o = orig.get(label)
        c = cand.get(label)
        if o is None or c is None:
            continue
        out.append(
            {
                "field": label,
                "original": o,
                "reasm": c,
                "match": o == c,
                "configured": configured.get(label) if configured else None,
            }
        )
    return out


__all__ = [
    "PATCHABLE",
    "PE32_MAGIC",
    "PE32_PLUS_MAGIC",
    "SECTION_ENTRY_SIZE",
    "PeLayout",
    "PeSection",
    "find_section",
    "header_parity",
    "patch_pe_headers",
    "pe_header",
    "pe_image_base",
    "pe_layout",
    "pe_lfanew",
    "read_pe_header_fields",
    "sections_at",
]
