"""formats/pe_headers.py — read/patch PE header fields for byte-identical reconstruction.

Byte-identical output needs more than matched function bytes: the PE header
carries linker/OS/subsystem versions, DLL characteristics (TSAWARE), stack/
heap sizes, timestamp, and checksum that MSVC6's default link does not
reproduce.  This module reads those fields from a PE, patches a byte copy
(the ``rebrew build round-trip --fix-headers`` path), and reports parity between
the original and the patched copy.

File alignment / section merge are NOT patched here: they require a relink
(`/ALIGN`, `/MERGE`) because they change raw section offsets.  Parity still
reports them so the gap is visible.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

_UNPACK_U16 = struct.Struct("<H").unpack_from
_UNPACK_U32 = struct.Struct("<I").unpack_from
_UNPACK_SEC = struct.Struct("<8sIIII12xI").unpack_from
_PACK_U32_INTO = struct.Struct("<I").pack_into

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

#: The same fields for PE32+. Up to DllCharacteristics offsets match PE32
#: (the wider ImageBase replaces BaseOfData); past it 8-byte stack/heap sizes
#: push HeapReserve and HeapCommit eight bytes later.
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

#: IMAGE_NT_OPTIONAL_HDR32_MAGIC and IMAGE_NT_OPTIONAL_HDR64_MAGIC; they select
#: field widths (a PE32+ ImageBase is 8 bytes, starting four bytes earlier).
PE32_MAGIC = 0x10B
PE32_PLUS_MAGIC = 0x20B

#: COFF field offsets, relative to e_lfanew.
_COFF_NUMBER_OF_SECTIONS = 0x06
_COFF_SIZE_OF_OPTIONAL_HEADER = 0x14
_OPTIONAL_HEADER_OFFSET = 0x18

#: Offset of the last optional-header byte image walkers always read
#: (basereloc directory size, optional+140). A shorter SizeOfOptionalHeader
#: in a file ending on the claim would make those reads raise ``struct.error``.
_OPT_FIELD_END = 144


def pe_lfanew(data: bytes | bytearray) -> int | None:
    """Return e_lfanew (offset of the PE signature) or None if not a PE.

    ``None`` covers every non-PE input: too short, not ``MZ``, a bad
    ``e_lfanew``, or a missing ``PE\\0\\0`` signature (which also excludes
    16-bit NE images, whose second signature is ``NE``).
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = int(_UNPACK_U32(data, 0x3C)[0])
    if e_lfanew + 4 > len(data) or data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        return None
    return e_lfanew


@dataclass(frozen=True, slots=True)
class PeSection:
    """One 40-byte section-table entry."""

    name: str
    header_offset: int  # file offset of the entry (for in-place patching)
    virtual_size: int  # +8
    virtual_address: int  # +12
    size_of_raw_data: int  # +16
    pointer_to_raw_data: int  # +20
    characteristics: int  # +36


@dataclass(frozen=True, slots=True)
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
    data_len = len(data)
    unpack_sec = _UNPACK_SEC
    sections: list[PeSection] = []
    for index in range(count):
        header_offset = section_table_offset + SECTION_ENTRY_SIZE * index
        if header_offset + SECTION_ENTRY_SIZE > data_len:
            break
        raw_name, virtual_size, virtual_address, raw_size, raw_ptr, characteristics = unpack_sec(
            data, header_offset
        )
        sections.append(
            PeSection(
                name=raw_name.rstrip(b"\x00").decode("latin1"),
                header_offset=header_offset,
                virtual_size=virtual_size,
                virtual_address=virtual_address,
                size_of_raw_data=raw_size,
                pointer_to_raw_data=raw_ptr,
                characteristics=characteristics,
            )
        )
    return tuple(sections)


def pe_layout(data: bytes | bytearray) -> PeLayout | None:
    """Parse PE header geometry and the section table.  None if not a PE."""
    e_lfanew = pe_lfanew(data)
    if e_lfanew is None or e_lfanew + _OPTIONAL_HEADER_OFFSET > len(data):
        return None
    number_of_sections = int(_UNPACK_U16(data, e_lfanew + _COFF_NUMBER_OF_SECTIONS)[0])
    size_of_optional_header = int(_UNPACK_U16(data, e_lfanew + _COFF_SIZE_OF_OPTIONAL_HEADER)[0])
    optional_header_offset = e_lfanew + _OPTIONAL_HEADER_OFFSET
    section_table_offset = optional_header_offset + size_of_optional_header
    magic = (
        int(_UNPACK_U16(data, optional_header_offset)[0])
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
    nsec = int(_UNPACK_U16(data, e + _COFF_NUMBER_OF_SECTIONS)[0])
    optsz = int(_UNPACK_U16(data, e + _COFF_SIZE_OF_OPTIONAL_HEADER)[0])
    opt = e + _OPTIONAL_HEADER_OFFSET
    # Walkers read basereloc at optional+140 (ImageBase ends at +32), so a
    # shorter claim is truncated even when the file ends on it.
    if optsz < _OPT_FIELD_END or opt + optsz > len(data):
        raise ValueError("truncated optional header")
    if opt + optsz + SECTION_ENTRY_SIZE * nsec > len(data):
        raise ValueError("truncated section table")
    magic = int(_UNPACK_U16(data, opt)[0])
    if magic != PE32_MAGIC:
        raise ValueError(f"unsupported optional-header magic 0x{magic:x} (PE32+ not supported)")
    return e, nsec, optsz, opt, int(_UNPACK_U32(data, opt + 28)[0])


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
    lfanew = pe_lfanew(data)
    if lfanew is None:
        return None
    pos = lfanew + _OPTIONAL_HEADER_OFFSET
    if pos + 32 > len(data):
        return None
    magic = int(_UNPACK_U16(data, pos)[0])
    if magic == PE32_PLUS_MAGIC:
        return int.from_bytes(data[pos + 24 : pos + 32], "little")
    if magic != PE32_MAGIC:
        return None
    return int(_UNPACK_U32(data, pos + 28)[0])


def _field_specs(data: bytes | bytearray, lfanew: int | None = None) -> list[tuple[int, int, str]]:
    """The header-field table matching *data*'s optional-header magic."""
    if lfanew is None:
        lfanew = pe_lfanew(data)
    if lfanew is not None:
        opt = lfanew + _OPTIONAL_HEADER_OFFSET
        if opt + 2 <= len(data) and _UNPACK_U16(data, opt)[0] == PE32_PLUS_MAGIC:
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
    data_len = len(data)
    values: dict[str, int] = {}
    for offset, size, label in _field_specs(data, lfanew):
        pos = lfanew + offset
        if pos + size > data_len:
            continue
        # Read exactly *size* bytes: a 4-byte unpack would raise struct.error
        # when fewer than 4 bytes remain after *pos*.
        values[label] = int.from_bytes(data[pos : pos + size], "little")
    return values


def _pe_checksum(data: bytes | bytearray, *, lfanew: int | None = None) -> int:
    """Compute the PE checksum per the spec: sum of all 16-bit LE words with the
    checksum field itself treated as zero, plus the file length, folded.

    Word summing uses :func:`rebrew.utils.numpy_module` when present; the scalar
    walk is bit-identical and stays reachable so tests can force the plain form
    on a machine that has the wide one.
    """
    from rebrew.utils import numpy_module

    mv = memoryview(data)
    buf_len = mv.nbytes
    if lfanew is None:
        lfanew = pe_lfanew(data)
    cksum_off = (lfanew + 0x58) if lfanew is not None else -1
    # Sum-then-fold equals fold-after-each here. Sum *data* without a
    # bytearray copy, add an odd trailing byte (zero high byte per spec), and
    # subtract the 4-byte checksum field when it lies fully in the buffer.
    np = numpy_module()
    if np is not None:
        total = int(np.frombuffer(mv, dtype="<u2", count=buf_len // 2).sum(dtype=np.uint64))
    else:
        total = sum(
            int.from_bytes(mv[i : i + 2], "little") for i in range(0, buf_len - (buf_len & 1), 2)
        )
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
    # Per spec (and pefile), add the ORIGINAL file length to the folded
    # 16-bit sum; the u32 result may exceed 0xFFFF. Folding again destroyed
    # the length term (0x2A492 -> 0xA494), a checksum Windows/pefile reject.
    # Mask to the DWORD: near 4 GiB the sum passes 2**32 and
    # ``pack_into("<I", ...)`` would raise instead of wrapping.
    return ((total & 0xFFFF) + len(data)) & 0xFFFFFFFF


def patch_pe_headers(data: bytes, fields: dict[str, int]) -> bytes:
    """Patch *fields* into a byte copy of *data*.

    *fields* is ``{label: value}`` for any PATCHABLE label (file_align is
    ignored: it needs a relink).  The checksum is always recomputed last.
    """
    out = bytearray(data)
    lfanew = pe_lfanew(out)
    if lfanew is None:
        return bytes(out)
    out_len = len(out)
    for offset, size, label in _field_specs(out, lfanew):
        if label not in PATCHABLE or label not in fields:
            continue
        pos = lfanew + offset
        if pos + size > out_len:
            continue
        # Write exactly *size* bytes: a 4-byte pack of 1-byte
        # linker_version_major would zero linker_version_minor and spill
        # into SizeOfCode.
        value = fields[label] & ((1 << (8 * size)) - 1)
        out[pos : pos + size] = value.to_bytes(size, "little")
    # Recompute the checksum; an optional header ending before the checksum
    # field is left as-is rather than raising struct.error.
    cksum_pos = lfanew + 0x58
    if cksum_pos + 4 <= out_len:
        _PACK_U32_INTO(out, cksum_pos, _pe_checksum(out, lfanew=lfanew))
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
    for label, o in orig.items():
        c = cand.get(label)
        if c is None:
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
