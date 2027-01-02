"""Typed relocation spans for digest clients, independent of similarity heuristics."""

from __future__ import annotations

lazy import io
lazy from typing import Any

lazy from rebrew.formats.binary_loader import lief
lazy from rebrew.formats.binary_model import BinaryInfo, section_at_va

_MAX_SPANS = 1_000_000


def relocation_spans(info: BinaryInfo) -> list[tuple[int, int]]:
    """Absolute addresses and byte widths of supported linked-image fixups.

    Parse once per image, then intersect these spans with function ranges.
    Unsupported formats and relocation kinds raise instead of supplying an
    incomplete mask. Integer constants are never inferred to be addresses.
    """
    if info.arch not in ("x86_32", "x86_64") or info.format not in ("pe", "elf"):
        raise NotImplementedError(f"relocation spans unavailable for {info.format}/{info.arch}")
    spans = _pe_spans(info) if info.format == "pe" else _elf_spans(info)
    if len(spans) > _MAX_SPANS:
        raise ValueError("relocation span limit exceeded")
    data_len = len(info.data)
    cached_sec: Any = None
    cached_va = 0
    cached_end = 0
    for address, width in spans:
        if width <= 0:
            raise ValueError("relocation extends outside file-backed image bytes")
        if cached_sec is not None and cached_va <= address < cached_end:
            section = cached_sec
        else:
            found = section_at_va(info, address)
            if found is None:
                raise ValueError("relocation extends outside file-backed image bytes")
            cached_sec = section = found
            cached_va = found.va
            cached_end = found.va + (found.size or found.raw_size)
        offset = address - cached_va
        if offset + width > section.raw_size:
            raise ValueError("relocation extends outside file-backed image bytes")
        file_pos = section.file_offset + offset
        if file_pos < 0 or file_pos + width > data_len:
            raise ValueError("relocation extends outside file-backed image bytes")
    return sorted(set(spans))


def spans_in_range(
    spans: list[tuple[int, int]], starts: list[int], va: int, size: int
) -> list[int]:
    """Offsets in ``[va, va+size)`` covered by sorted *spans*, via *starts*.

    *spans* must be :func:`relocation_spans` output (sorted, deduped, no
    width above :data:`MAX_RELOCATION_WIDTH`); *starts* is ``[address for
    address, _width in spans]``. Bisection finds the spans that start within
    that width before *va*; spans are visited only while their start lies
    inside the range, so cost is O(log n + overlapping spans) instead of
    O(number of spans) per query.
    """
    import bisect

    # Any span starting less than the widest fixup before va may reach it,
    # even past a shorter span that does not.
    index = bisect.bisect_right(starts, va - MAX_RELOCATION_WIDTH)
    end = va + size
    offsets: list[int] = []
    while index < len(spans) and spans[index][0] < end:
        address, width = spans[index]
        lo = max(va, address)
        hi = min(end, address + width)
        if lo < hi:
            offsets.extend(range(lo - va, hi - va))
        index += 1
    # Sorted starts give ascending results unless spans overlap and repeat
    # bytes; only then dedup and sort.
    if len(offsets) > 1 and len(set(offsets)) != len(offsets):
        offsets = sorted(set(offsets))
    return offsets


#: Bytes a PE base relocation patches, by type name; the other types patch a
#: 16-bit half or are architecture specific, so their operand is not an address.
PE_RELOCATION_WIDTHS = {"HIGHLOW": 4, "DIR64": 8}
#: Widest fixup in :data:`PE_RELOCATION_WIDTHS` and the ELF table of :func:`_elf_spans`.
MAX_RELOCATION_WIDTH = 8


def pe_relocation_sites(info: BinaryInfo) -> dict[int, str]:
    """Absolute address -> type name of every non-ABSOLUTE PE base relocation.

    Raises ``ValueError`` when the image does not parse as the loaded PE layout,
    a block is not page aligned, a site has conflicting types, or the span limit is exceeded.
    """
    image_base = info.image_base
    binary = lief.PE.parse(io.BytesIO(info.data))
    if binary is None or binary.optional_header.imagebase != image_base:
        raise ValueError("PE relocation image does not match its loaded layout")
    absolute = lief.PE.RelocationEntry.BASE_TYPES.ABS
    sites: dict[int, str] = {}
    last_type = absolute
    kind = ""
    for block in binary.relocations:
        if block.virtual_address % 4096:
            raise ValueError("PE relocation block is not page aligned")
        for entry in block.entries:
            entry_type = entry.type
            if entry_type == absolute:
                continue
            address = image_base + entry.address
            if entry_type is not last_type:
                kind = entry_type.name
                last_type = entry_type
            if sites.setdefault(address, kind) != kind:
                raise ValueError(f"conflicting PE relocation types at {address:#x}")
            if len(sites) > _MAX_SPANS:
                raise ValueError("relocation span limit exceeded")
    return sites


def _pe_spans(info: BinaryInfo) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for address, kind in pe_relocation_sites(info).items():
        width = PE_RELOCATION_WIDTHS.get(kind)
        if width is None:
            raise NotImplementedError(f"unsupported PE relocation: {kind}")
        spans.append((address, width))
    return spans


def _elf_spans(info: BinaryInfo) -> list[tuple[int, int]]:
    binary = lief.ELF.parse(io.BytesIO(info.data))
    if binary is None or binary.imagebase != info.image_base:
        raise ValueError("ELF relocation image does not match its loaded layout")
    if binary.header.file_type not in (
        lief.ELF.Header.FILE_TYPE.EXEC,
        lief.ELF.Header.FILE_TYPE.DYN,
    ):
        raise NotImplementedError("ELF relocation spans require a linked image")
    kinds = lief.ELF.Relocation.TYPE
    widths = {
        kinds.X86_32: 4,
        kinds.X86_PC32: 4,
        kinds.X86_GOT32: 4,
        kinds.X86_PLT32: 4,
        kinds.X86_32PLT: 4,
        kinds.X86_GLOB_DAT: 4,
        kinds.X86_JUMP_SLOT: 4,
        kinds.X86_RELATIVE: 4,
        kinds.X86_GOTOFF: 4,
        kinds.X86_GOTPC: 4,
        kinds.X86_64_64: 8,
        kinds.X86_64_PC32: 4,
        kinds.X86_64_PLT32: 4,
        kinds.X86_64_GLOB_DAT: 8,
        kinds.X86_64_JUMP_SLOT: 8,
        kinds.X86_64_RELATIVE: 8,
        kinds.X86_64_GOTPCREL: 4,
        kinds.X86_64_GOTPC32: 4,
        kinds.X86_64_GOTPCRELX: 4,
        kinds.X86_64_REX_GOTPCRELX: 4,
        kinds.X86_64_32: 4,
        kinds.X86_64_32S: 4,
        kinds.X86_64_IRELATIVE: 8,
        kinds.X86_64_GOT64: 8,
        kinds.X86_64_GOTPC64: 8,
        kinds.X86_64_GOTPCREL64: 8,
        kinds.X86_64_GOTPLT64: 8,
        kinds.X86_64_PLTOFF64: 8,
    }
    spans: list[tuple[int, int]] = []
    for entry in binary.relocations:
        target = entry.section if entry.has_section else None
        if target is not None and not target.has(lief.ELF.Section.FLAGS.ALLOC):
            # Retained debug fixups use section offsets, outside the load image.
            continue
        if entry.type in (kinds.X86_NONE, kinds.X86_64_NONE):
            continue
        width = widths.get(entry.type)
        if width is None:
            raise NotImplementedError(f"unsupported ELF relocation: {entry.type}")
        spans.append((entry.address, width))
        if len(spans) > _MAX_SPANS:
            raise ValueError("relocation span limit exceeded")
    return spans
