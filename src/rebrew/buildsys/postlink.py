"""postlink.py — post-link layout normalization for byte-identical builds.

The MSVC6 linker (and most linkers) is not a source-order-preserving
assembler for every section: the IAT slot order, the import hint/name record
placement, and the ``.data`` COMDAT order are all determined by the linker's
internal hash-driven processing, so a recompiled binary whose *content* is
correct can still differ from the reference in *placement*.  This module
normalizes selected parts of the built PE to the reference layout:

* ``imports`` — verify the import set matches, rewrite ``.text`` IAT slot
  operands, and copy the reference's import bookkeeping (IAT arrays,
  descriptors, OFT arrays, hint/name records, DLL names) verbatim.  Valid
  because for an identical import set every byte of that region is derived
  from the import set — only its order is linker-determined.
* ``data`` — rewrite ``.text`` absolute data operands and E8/E9 call/jump
  targets to the reference's values (the code is position-aligned, so at each
  position the operand is the only difference), grow ``.data`` to the
  reference's raw size and copy it, replace ``.reloc``, and trim the extra
  ``.text`` tail (import thunks/stubs the original build dead-stripped).
* ``pe-metadata`` — normalize toolchain-stamped PE metadata: DOS stub /
  ``e_lfanew``, ``TimeDateStamp``, ``.data`` VirtualSize (BSS tail),
  ``.reloc`` VA, ``SizeOfImage``, export ``Characteristics``, and CheckSum.

Supply the text-only layout package from ``rebrew build layout`` to run
without the original DLL. If a reference binary is supplied instead, the
fixers extract the same metadata in memory.

Architecture notes:

- Fixers patch a bytearray in place. LIEF parses the built image;
  reserializing it through LIEF would also change unrelated bytes.
- Fixers run in dependency order: imports, data, then PE metadata.
- Data and PE metadata fixes need position-aligned code.
  ``check_text_alignment`` validates the sparse operand and branch maps
  against the built image before patching. Whole-file comparison measures
  any differences left by normalization.

Usage:
    rebrew build postlink <built.dll> [<reference.dll> | --layout layout/<target>]
                   [--fix imports|data|pe-metadata|all]
"""

from __future__ import annotations

import dataclasses
from collections.abc import Callable, Iterable
from fractions import Fraction
from typing import TYPE_CHECKING, Any
lazy import io
lazy import struct
lazy from itertools import pairwise
lazy from pathlib import Path

if TYPE_CHECKING:
    import lief

import typer

from rebrew.buildsys.layout_meta import (
    ImportMeta,
    LayoutMetadata,
    SectionMeta,
    extract_layout,
    load_package,
)
from rebrew.formats.binary_model import MAX_BINARY_SIZE, BinaryInfo, SectionInfo
lazy from rebrew.cli import EXIT_ERROR, console, error_exit, json_print
lazy from rebrew.config import (
    ConfigError,
    as_table,
    normalized_targets,
    read_project_toml,
    required_path,
)
lazy from rebrew.formats.binary_loader import lief, load_binary
lazy from rebrew.formats.pe_headers import find_section, pe_layout, pe_lfanew, sections_at
lazy from rebrew.utils import (
    atomic_write_bytes,
    byte_size,
    counted,
    file_bytes_equal,
    untrusted_ident,
)
lazy from rebrew.workspace import walk_up_to_root

# ---------------------------------------------------------------------------
# Fixer protocol
# ---------------------------------------------------------------------------


@dataclasses.dataclass(slots=True)
class FixerReport:
    """Outcome of one post-link fixer run."""

    name: str
    changed: bool
    messages: list[str] = dataclasses.field(default_factory=list)
    stats: dict[str, int] = dataclasses.field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        """Plain dict for ``--json`` output."""
        return {
            "fixer": self.name,
            "changed": self.changed,
            "messages": self.messages,
            "stats": self.stats,
        }


Fixer = Callable[[bytearray, LayoutMetadata, BinaryInfo], FixerReport]

#: Largest value of the PE dwords the fixers write (operands, header fields).
_U32_MAX = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Parsing helpers
# ---------------------------------------------------------------------------


def _pe(raw: bytes | bytearray) -> lief.PE.Binary:
    """Parse *raw* with LIEF, raising a clear error for non-PE input."""

    binary = lief.PE.parse(io.BytesIO(raw))
    if binary is None:
        raise ValueError("not a PE binary")
    return binary


def binary_info_from_bytes(raw: bytes, path: Path) -> BinaryInfo:
    """A :class:`BinaryInfo` parsed from already-patched bytes.

    ``load_binary`` reads geometry from the on-disk file, which lags the
    in-memory ``built`` buffer once a fixer rewrites the headers — later
    fixers would then patch at stale offsets.  Re-parse the buffer via
    :func:`binary_loader.load_pe_bytes`, falling back to ``load_binary`` for
    non-PE input.
    """
    from rebrew.formats.binary_loader import load_pe_bytes

    if pe_lfanew(raw) is None:
        return load_binary(path)
    return load_pe_bytes(raw, path)


def _rva_to_offset(info: BinaryInfo, rva: int) -> int:
    """Map an image RVA (e.g. ``0x24000``) to its file offset."""
    for section in info.sections.values():
        va = section.va - info.image_base
        if va <= rva < va + max(section.size, section.raw_size):
            return section.file_offset + (rva - va)
    raise ValueError(f"rva 0x{rva:x} not in any section")


def _section_table(info: BinaryInfo) -> tuple[int, int, int]:
    """Return (e_lfanew, optional-header offset, section-table offset)."""
    layout = pe_layout(info.data)
    if layout is None:
        raise ValueError("not a PE binary (bad e_lfanew)")
    return layout.e_lfanew, layout.optional_header_offset, layout.section_table_offset


def _section_header_offset(info: BinaryInfo, name: str) -> int:
    """File offset of the section-table entry for *name*."""
    section = find_section(info.data, name)
    if section is None:
        raise ValueError(f"section {name!r} not found")
    return section.header_offset


def _built_section(info_b: BinaryInfo, name: str) -> SectionInfo:
    """The built image's *name* section, or ``ValueError``.

    A corrupted or truncated built PE can be missing a section entirely (its
    name bytes forged, the table cut short).  The fixers index
    ``info_b.sections[...]`` directly, so without this guard a forged section
    table escapes as a bare ``KeyError`` instead of the module's documented
    ``ValueError`` — the single type every CLI caller of the fixers catches.
    """
    section = info_b.sections.get(name)
    if section is None:
        raise ValueError(f"built image has no {name} section")
    return section


def _built_raw_section(built: bytearray, info_b: BinaryInfo, name: str) -> SectionInfo:
    """The built *name* section with its raw data inside *built*, or ``ValueError``.

    The fixers scan, zero-fill and grow the image from a section's
    PointerToRawData and SizeOfRawData.  Both are forgeable header fields, so a
    raw extent past the end of the image is refused before anything is sized
    from it.
    """
    section = _built_section(info_b, name)
    end = section.file_offset + section.raw_size
    if end > len(built):
        raise ValueError(
            f"built {name} raw data ends at {end:#x}, past the end of the "
            f"{len(built):#x}-byte image"
        )
    return section


def _built_offset(built: bytearray, info_b: BinaryInfo, rva: int) -> int:
    """File offset of *rva* in the built image, or ``ValueError`` past its end.

    A forged section table can map the RVA gigabytes past the file, and the
    copy that follows would zero-fill the image up to it.
    """
    off = _rva_to_offset(info_b, rva)
    if off >= len(built):
        raise ValueError(
            f"rva 0x{rva:x} maps to file offset {off:#x}, past the end of the "
            f"{len(built):#x}-byte built image"
        )
    return off


def _meta_section(meta: LayoutMetadata, name: str) -> SectionMeta:
    """The layout package's *name* section, or ``ValueError``.

    ``LayoutMetadata.section`` raises ``KeyError``; a hand-edited or truncated
    ``rebrew-layout.toml`` is as forgeable as a binary, so the fixers convert
    it to the ``ValueError`` every other failure in this module uses.
    """
    try:
        return meta.section(name)
    except KeyError as exc:
        raise ValueError(f"layout package has no {name} section") from exc


# ---------------------------------------------------------------------------
# Fixer 1: imports
# ---------------------------------------------------------------------------


def _entry_key(dll: str | bytes, name: str | bytes | None, ordinal: int | None) -> tuple[str, str]:
    """Canonical import key: ``(dll, name)`` or ``(dll, "#<ordinal>")`` for ordinal-only.

    LIEF reports ordinal-only imports (WS2_32) with an *empty* name string —
    falsy names are treated as ordinals, matching the metadata (name=None).
    """
    return (str(dll), str(name) if name else f"#{ordinal}")


def _import_signature(meta_imports: Iterable[ImportMeta]) -> list[tuple[str, list[str]]]:
    """Import set from the metadata as ``[(dll, sorted [entry names or ordinals])]``.

    Entries are *sorted* so the signature is order-insensitive: the MSVC6
    linker assigns IAT slots in a hash-driven order that differs between
    builds, and the whole point of the imports fixer is to converge that
    order — comparing it here would make the fixer refuse the exact case it
    repairs.
    """
    sig: list[tuple[str, list[str]]] = []
    per_dll: dict[str, list[str]] = {}
    for imp in meta_imports:
        key = imp.name if imp.name else f"#{imp.ordinal}"
        per_dll.setdefault(imp.dll, []).append(key)
    for dll, names in per_dll.items():
        sig.append((dll, sorted(names)))
    # Sort the outer list too: the MSVC6 linker orders descriptors by hash, so
    # the built DLL order need not match the reference's, only the set does.
    sig.sort()
    return sig


def _pe_import_signature(pe: Any) -> list[tuple[str, list[str]]]:
    sig: list[tuple[str, list[str]]] = []
    for imp in pe.imports:
        names = sorted(str(e.name) if e.name else f"#{e.ordinal}" for e in imp.entries)
        sig.append((str(imp.name), names))
    sig.sort()  # descriptor order is linker-hash-driven — compare as a set
    return sig


def _fix_imports(built: bytearray, meta: LayoutMetadata, info_b: BinaryInfo) -> FixerReport:
    """Converge the built import layer onto the reference's.

    For an identical import set the IAT arrays, import descriptors, OFT
    arrays, hint/name records and DLL-name strings contain exactly the same
    bytes as the reference's — the MSVC6 linker just places the records in a
    hash-driven order and may assign IAT slots in a different order.  We
    rewrite the ``.text`` operands that point at moved slots and copy the two
    regions verbatim (from the text metadata).
    """
    report = FixerReport(name="imports", changed=False)
    pe_b = _pe(built)
    sig_b = _pe_import_signature(pe_b)
    sig_r = _import_signature(meta.imports)
    if sig_b != sig_r:
        _map_b = dict(sig_b)
        _map_r = dict(sig_r)
        _entry_diff: list[str] = []
        for _d in sorted(_map_b.keys() | _map_r.keys()):
            _eb = _map_b.get(_d, [])
            _er = _map_r.get(_d, [])
            _only_b = sorted(set(_eb) - set(_er))
            _only_r = sorted(set(_er) - set(_eb))
            if _only_b or _only_r:
                _built = ", ".join(_only_b) or "none"
                _ref = ", ".join(_only_r) or "none"
                _entry_diff.append(
                    f"{_d}: only in the build {_built}, only in the reference {_ref}"
                )
        raise ValueError(
            f"import sets differ, refusing to copy bookkeeping ({'; '.join(_entry_diff)})"
        )

    def data_dir(pe: lief.PE.Binary, kind: lief.PE.DataDirectory.TYPES) -> tuple[int, int]:
        for d in pe.data_directories:
            if d.type == kind:
                return d.rva, d.size
        return 0, 0

    iat_rva, iat_size = data_dir(pe_b, lief.PE.DataDirectory.TYPES.IAT)
    imp_rva, _ = data_dir(pe_b, lief.PE.DataDirectory.TYPES.IMPORT_TABLE)

    # ---- 1. rewrite .text operands that reference moved IAT slots ----
    # built slot VAs come from the built binary (LIEF); reference slot VAs
    # from the metadata.  Only slots that differ are remapped.
    slots_b: dict[tuple[str, str], int] = {}
    for imp_b in pe_b.imports:
        for e in imp_b.entries:
            slots_b[_entry_key(imp_b.name, e.name, e.ordinal)] = e.iat_address
    slots_r: dict[tuple[str, str], int] = {}
    for imp_m in meta.imports:
        slots_r[_entry_key(imp_m.dll, imp_m.name, imp_m.ordinal)] = imp_m.iat_va
    remap = {slots_b[k]: slots_r[k] for k in slots_b if slots_b[k] != slots_r[k]}
    if remap and iat_rva:
        if any(slot + info_b.image_base > _U32_MAX for slot in remap.values()):
            raise ValueError(
                f"reference IAT slot RVA plus image base {info_b.image_base:#x} does not fit "
                "a 32-bit operand"
            )
        text = _built_raw_section(built, info_b, ".text")
        moved = 0
        skipped = 0
        scan_start = text.file_offset + 2
        scan_end = text.file_offset + text.raw_size - 3
        if scan_end > scan_start:
            img_base = info_b.image_base
            if scan_end - scan_start >= 4096:
                import numpy as np

                min_va = min(remap) + img_base
                max_va = max(remap) + img_base
                sub = memoryview(built)[scan_start : scan_end + 3]
                sub_len = len(sub)
                cand_offs: list[int] = []
                for align in range(4):
                    n_words = (sub_len - align) // 4
                    if n_words <= 0:
                        continue
                    view = np.frombuffer(sub, dtype="<u4", count=n_words, offset=align)
                    hits = np.flatnonzero((view >= min_va) & (view <= max_va))
                    if hits.size:
                        cand_offs.extend(scan_start + align + idx * 4 for idx in hits.tolist())
                cand_offs.sort()
                candidates: Iterable[int] = cand_offs
            else:
                candidates = range(scan_start, scan_end)
            u32 = struct.Struct("<I")
            u32_unpack = u32.unpack_from
            u32_pack = u32.pack_into
            for off in candidates:
                if off >= scan_end:
                    continue
                v = u32_unpack(built, off)[0]
                slot = v - img_base
                if slot not in remap:
                    continue
                # Rewrite only remapped slot addresses preceded by FF 15 (indirect
                # call) or FF 25 (indirect jump) in the x86 byte stream.
                if built[off - 2] != 0xFF or built[off - 1] not in (0x15, 0x25):
                    skipped += 1
                    continue
                u32_pack(built, off, remap[slot] + img_base)
                moved += 1
        report.stats["slot_operands_rewritten"] = moved
        report.stats["slot_operands_skipped"] = skipped
        report.changed = report.changed or moved > 0

    # ---- 2. safety: the .rdata prefix must already match ----
    # The hint/name records and OFT arrays are derived from the content before
    # the import directory; if that prefix drifted the copy would be wrong.
    if meta.prefix:
        prefix_lo = _rva_to_offset(info_b, iat_rva + iat_size)
        prefix_hi = _rva_to_offset(info_b, imp_rva)
        if prefix_hi - prefix_lo != len(meta.prefix):
            # Report the measurement, not only a hypothesis.  The previous
            # message named just the /debug cause, which sent the reader after a
            # debug directory that is usually absent: measured on guild-rebrew,
            # the built .rdata was 0x40 bytes LONGER than the
            # reference with DataDirectory[6] == 0 in BOTH images, and the
            # message still said "check the debug directory".
            raise ValueError(
                "built .rdata prefix size does not match the reference: built "
                f"{counted(prefix_hi - prefix_lo, 'byte')} between the IAT "
                f"({iat_rva:#x}, size {iat_size:#x}) and the import directory "
                f"({imp_rva:#x}); the reference has {len(meta.prefix)}. "
                "Exactly 0x1c short means the /debug directory is present: "
                "/debug adds a 0x1c-byte entry that shifts the import "
                "directory. Any other value means the built .rdata is itself a "
                "different length: compare its VirtualSize against the "
                "reference's and find what added or dropped those bytes."
            )
        if memoryview(built)[prefix_lo:prefix_hi] != meta.prefix:
            raise ValueError(
                "built .rdata prefix between the IAT and the import directory "
                "does not match the reference, refusing to copy the import "
                "bookkeeping (check the debug directory: builds with /debug "
                "carry an extra 0x1c-byte directory that shifts everything)"
            )

    # ---- 3. copy the IAT arrays + the import bookkeeping verbatim ----
    if meta.iat:
        lo = _built_offset(built, info_b, iat_rva)
        built[lo : lo + len(meta.iat)] = meta.iat
    if meta.bookkeeping:
        lo = _built_offset(built, info_b, imp_rva)
        if lo + len(meta.bookkeeping) > len(built):
            built.extend(b"\x00" * (lo + len(meta.bookkeeping) - len(built)))
        built[lo : lo + len(meta.bookkeeping)] = meta.bookkeeping
    report.changed = True
    report.messages.append(
        f"copied IAT ({byte_size(len(meta.iat))}) and bookkeeping "
        f"({byte_size(len(meta.bookkeeping))})"
    )
    return report


# ---------------------------------------------------------------------------
# Fixer 2: data / reloc
# ---------------------------------------------------------------------------


def _fix_data(built: bytearray, meta: LayoutMetadata, info_b: BinaryInfo) -> FixerReport:
    """Converge ``.data``/``.reloc`` and the ``.text`` data operands.

    The linker's ``.data`` COMDAT order is hash-driven (not source-orderable),
    so once the content is correct the raw ``.data`` is copied from the
    reference.  The ``.text`` operand rewrite covers absolute pointers into
    ``.rdata``/``.data`` (the full VirtualSize, including the BSS tail beyond
    the raw size) and E8/E9 relative call/jump targets.  All reference bytes
    come from the text metadata (operands/calls sparse maps + hex dumps).
    """
    report = FixerReport(name="data", changed=False)
    text = _built_raw_section(built, info_b, ".text")
    rdata = _meta_section(meta, ".rdata")
    data_m = _meta_section(meta, ".data")

    text_m = _meta_section(meta, ".text")
    text_b = text
    data_b = _built_raw_section(built, info_b, ".data")
    reloc_b = _built_raw_section(built, info_b, ".reloc")
    reloc_m = _meta_section(meta, ".reloc")
    # Keep the BUILT link's own raw pointer.  A layout that has not converged
    # (sections shifted, .data longer than the reference's) must not have the
    # reference's pointers copied over bytes the fixer never wrote.
    new_rptr = reloc_b.file_offset
    # The zero fill runs to the reference's SizeOfRawData.  extract_layout
    # holds that inside the reference file; a layout package has no file to
    # hold it to, so the binary size limit bounds the grown image.
    reloc_size = max(len(meta.reloc), reloc_m.raw)
    if new_rptr + reloc_size > MAX_BINARY_SIZE:
        raise ValueError(
            f"reference .reloc raw size {reloc_m.raw:#x} at {new_rptr:#x} grows the image "
            f"past the {MAX_BINARY_SIZE:#x}-byte binary size limit"
        )
    planned = {
        ".text": (text.file_offset, text_m.raw),
        ".data": (data_b.file_offset, len(meta.data)),
        ".reloc": (new_rptr, reloc_size),
    }
    ranges = []
    for name, section in info_b.sections.items():
        start, length = planned.get(name, (section.file_offset, section.raw_size))
        if length:
            ranges.append((start, start + length, name))
    ranges.sort()
    for (_, left_end, left_name), (right_start, _, right_name) in pairwise(ranges):
        if left_end > right_start:
            raise ValueError(f"postlink raw sections overlap: {left_name} and {right_name}")

    # operand ranges, image-base-relative (== the reference's RVA space)
    lo_r = rdata.va
    hi_r = rdata.va + rdata.vs
    lo_d = data_m.va
    hi_d = data_m.va + data_m.vs

    # ---- 1. Absolute data operands (sparse map: every position where the
    # reference holds an image-relative address; only differing positions are
    # rewritten; a position past the end of the built image is skipped, as
    # map_coverage skips it) ----
    operands = 0
    out_of_image = 0
    text_off = text.file_offset
    built_len = len(built)
    img_base = info_b.image_base
    u32 = struct.Struct("<I")
    u32_unpack = u32.unpack_from
    u32_pack = u32.pack_into
    for off_rel, val in meta.operands.items():
        off = text_off + off_rel
        # A negative off_rel (programmatically built metadata; the text
        # loader rejects one) puts off before the buffer, where struct
        # offsets wrap to the tail instead of raising: the old
        # ``off + 4 > len`` check alone would patch the file's last bytes.
        if off < 0 or off + 4 > built_len:
            out_of_image += 1
            continue
        cur = u32_unpack(built, off)[0]
        if cur != val:
            rva = cur - img_base
            if lo_r <= rva < hi_r or lo_d <= rva < hi_d:
                u32_pack(built, off, val)
                operands += 1
    report.stats["data_operands"] = operands
    report.stats["data_operands_past_image"] = out_of_image
    report.changed = report.changed or operands > 0

    # ---- 2. E8/E9 relative call/jump targets (context-matched via the map) ----
    rel32 = 0
    skipped = 0
    for off_rel, (val, pre, suf, opcode) in meta.calls.items():
        off = text_off + off_rel
        # Old packages cannot prove whether this site was a call or a jump.
        # ``off < 3`` also keeps a negative off_rel (programmatic metadata)
        # from indexing built[off - 1] at a wrapped tail offset.
        if opcode is None or off < 3 or off + 6 > built_len or built[off - 1] != opcode:
            skipped += 1
            continue
        if u32_unpack(built, off)[0] == val:
            continue
        if ((built[off - 3] << 8) | built[off - 2]) == pre and (
            (built[off + 4] << 8) | built[off + 5]
        ) == suf:
            u32_pack(built, off, val)
            rel32 += 1
        else:
            skipped += 1
    report.stats["call_targets"] = rel32
    report.stats["call_targets_skipped"] = skipped
    report.changed = report.changed or rel32 > 0

    # ---- 3. trim the extra .text tail + fix .text VirtualSize ----
    #
    # Trim only beyond the reference raw extent. Keeping reference padding from VirtualSize to
    # the raw section end makes `postlink X X` reproduce X byte-for-byte. The fixer carries
    # sparse operand/call maps, no reference .text bytes. The retained tail comes from the built
    # binary (the reference itself for X X).
    #
    # Read each side's own headers. Start trimming at the built section's file offset plus the
    # reference raw size. Indexing the built buffer with the reference ``raw_ptr`` could zero
    # real .text when their file offsets differ.
    trim_start = text_b.file_offset + text_m.raw
    built_raw_end = text_b.file_offset + text_b.raw_size
    if trim_start < built_raw_end:
        built[trim_start:built_raw_end] = b"\x00" * (built_raw_end - trim_start)
        report.changed = True
    # The header must carry the REFERENCE's geometry whether or not there was
    # a tail to trim: a link whose .text raw size already matches still reports
    # its own VirtualSize (guild-rebrew: 0x22ad8 against the reference's
    # 0x22846 after the overshoot was zeroed). Guild's downstream
    # `verify_objective` script checks that field.
    _text_hdr = _section_header_offset(info_b, ".text")
    u32_pack(built, _text_hdr + 16, text_m.raw)
    u32_pack(built, _text_hdr + 8, text_m.vs)
    report.changed = True

    # The raw-size trim leaves bytes between reference VirtualSize and raw size. Zero that span
    # only when built .text exceeds reference VirtualSize, the span fits inside built raw size,
    # and it contains nonzero bytes. Then it holds code emitted beyond the reference's end.
    # Without overshoot it holds reference padding, which linkers can fill with 0xCC. Zeroing it
    # would corrupt a match.
    #
    # guild-rebrew overshot by 0x282 and shipped 638 bytes: a stub DllMain (`6a 01 58 c2 0c 00`)
    # and ~100 `ff 25` IAT thunks dead-stripped from the original. Its
    # ``scripts/postlink_residual.py`` in the guild-rebrew sibling repo (not this tree)
    # normalized them for measurement while `rebrew build postlink` still shipped them.
    if text_b.size > text_m.vs:
        pad_start = text_b.file_offset + text_m.vs
        pad_end = min(text_b.file_offset + text_m.raw, text_b.file_offset + text_b.raw_size)
        # Exact nonzero count via C-speed bytearray.count without slicing.
        stale = (
            (pad_end - pad_start) - built.count(0, pad_start, pad_end) if pad_start < pad_end else 0
        )
        if stale:
            built[pad_start:pad_end] = b"\x00" * (pad_end - pad_start)
            report.stats["text_overshoot_zeroed"] = stale
            report.changed = True

    # ---- 4. grow .data to the reference raw size and copy it ----
    if len(meta.data) > len(built) - data_b.file_offset:
        built.extend(b"\x00" * (data_b.file_offset + len(meta.data) - len(built)))
    built[data_b.file_offset : data_b.file_offset + len(meta.data)] = meta.data
    _data_hdr = _section_header_offset(info_b, ".data")
    u32_pack(built, _data_hdr + 16, len(meta.data))
    # Copy VirtualSize from the layout package. The raw copy above excludes
    # zero-fill tail bytes.
    u32_pack(built, _data_hdr + 8, data_m.vs)

    # ---- 5. replace .reloc (at the built file's own .reloc offset) ----
    # The built file's .reloc raw pointer comes from its own headers;
    # the reference's raw_ptr belongs to the reference's layout.
    if new_rptr + reloc_size > len(built):
        built.extend(b"\x00" * (new_rptr + reloc_size - len(built)))
    reloc_data_len = len(meta.reloc)
    built[new_rptr : new_rptr + reloc_data_len] = meta.reloc
    if reloc_size > reloc_data_len:
        built[new_rptr + reloc_data_len : new_rptr + reloc_size] = b"\x00" * (
            reloc_size - reloc_data_len
        )
    h = _section_header_offset(info_b, ".reloc")
    u32_pack(built, h + 8, reloc_m.vs)  # VirtualSize
    u32_pack(built, h + 16, reloc_size)
    u32_pack(built, h + 20, new_rptr)
    # .reloc data directory size
    _, opt, _ = _section_table(info_b)
    dd = opt + 96
    reloc_rva = reloc_b.va - img_base
    for i in range(16):
        rva = u32_unpack(built, dd + 8 * i)[0]
        if rva == reloc_rva:
            u32_pack(built, dd + 8 * i + 4, reloc_m.vs)
            break
    report.changed = True
    report.messages.append(
        f".data {byte_size(len(meta.data))}, .reloc {byte_size(reloc_size)} at 0x{new_rptr:08x}"
    )
    return report


# ---------------------------------------------------------------------------
# Fixer 3: PE metadata
# ---------------------------------------------------------------------------


def _fix_pe_metadata(built: bytearray, meta: LayoutMetadata, info_b: BinaryInfo) -> FixerReport:
    """Normalize toolchain-stamped PE metadata against the reference.

    The MSVC6 link step stamps the DOS stub (Rich header / different
    ``e_lfanew``), ``TimeDateStamp``, an empty CheckSum, a too-small ``.data``
    VirtualSize (BSS placeholders are emitted as ``char[1]``), and a
    ``.reloc`` VA that predates the BSS growth.  None of these are decomp
    content; this fixer copies the reference's header/stub values from the
    metadata.
    """
    report = FixerReport(name="pe-metadata", changed=False)
    b = built
    header = meta.header
    # extract_layout and load_package both hold meta.header to a whole PE32
    # header block (pe_header), so its e_lfanew and optional header are in it.
    e_r = struct.unpack_from("<I", header, 0x3C)[0]

    e_b, opt_b, _ = _section_table(info_b)

    # The header block ends at the reference's SizeOfHeaders (from the
    # reference optional header), never a hardcoded file alignment.
    size_of_headers = struct.unpack_from("<I", header, e_r + 24 + 60)[0]

    # ---- 1. DOS stub + e_lfanew (header block is relocated losslessly) ----
    if e_b != e_r or b[:e_r] != header[:e_r]:
        coff = e_b + 4
        n = struct.unpack_from("<H", b, coff + 2)[0]
        opt_size = struct.unpack_from("<H", b, coff + 16)[0]
        hdr_size = 4 + 20 + opt_size + n * 40
        if e_r + hdr_size > size_of_headers:
            raise ValueError("headers would overlap the first section")
        # The block below is zero-filled out to SizeOfHeaders, a forgeable
        # reference field, over whatever the built image holds there.
        if size_of_headers > len(b):
            raise ValueError(
                f"reference SizeOfHeaders {size_of_headers:#x} runs past the end of the "
                f"{len(b):#x}-byte built image"
            )
        for s in sections_at(b, e_b + 24 + opt_size, n):
            if s.size_of_raw_data and s.pointer_to_raw_data < size_of_headers:
                raise ValueError(
                    f"built {s.name} starts at file offset {s.pointer_to_raw_data:#x}, below "
                    f"the reference SizeOfHeaders {size_of_headers:#x}; relink with the "
                    "reference's FileAlignment"
                )
        hdr_block = bytes(b[e_b : e_b + hdr_size])
        b[:e_r] = header[:e_r]  # reference DOS stub (carries e_lfanew = e_r)
        b[e_r : e_r + hdr_size] = hdr_block
        if e_r + hdr_size < size_of_headers:
            b[e_r + hdr_size : size_of_headers] = b"\x00" * (size_of_headers - (e_r + hdr_size))
        report.changed = True
        # e_lfanew changed: recompute the header offsets before step 2
        relocated_e = pe_lfanew(b)
        if relocated_e is None:
            raise ValueError("built binary is not a PE")
        e_b = relocated_e
        opt_b = e_b + 24

    # ---- 2. copy the reference's full header block ----
    # COFF Characteristics, SizeOfInitializedData, BaseOfData, SizeOfImage,
    # TimeDateStamp, CheckSum and the section table are all linker-stamped.
    # If the section layout already converged (same names, RVAs and raw
    # pointers), every one of those fields is derivable from the reference and
    # can be copied verbatim; recomputing any of them would never match a
    # reference whose .text still differs.
    n_b = struct.unpack_from("<H", b, e_b + 4 + 2)[0]
    opt_size_b = struct.unpack_from("<H", b, e_b + 4 + 16)[0]

    def section_layout(
        raw: bytes | bytearray, e: int, n: int, opt_size: int
    ) -> list[tuple[str, int, int]]:
        """``(name, VirtualAddress, PointerToRawData)`` per section-table entry.

        The full header copy is only safe when the complete section layout
        already converged: the built section table carries the offsets
        ``_fix_data`` wrote ``.data``/``.reloc`` at, and copying the
        reference's raw pointers over them would point the header at bytes the
        fixer never wrote.
        """
        return [
            (s.name, s.virtual_address, s.pointer_to_raw_data)
            for s in sections_at(raw, e + 24 + opt_size, n)
        ]

    opt_size_r = struct.unpack_from("<H", header, e_r + 4 + 16)[0]
    hdr_size_r = 4 + 20 + opt_size_r + len(meta.sections) * 40  # bytes after e_r
    if section_layout(b, e_b, n_b, opt_size_b) == section_layout(
        header, e_r, len(meta.sections), opt_size_r
    ):
        b[e_b : e_b + hdr_size_r] = header[e_r : e_r + hdr_size_r]
        report.changed = True
    else:
        # Section layout not converged: fall back to stamping only the
        # fields that are safe regardless of layout.
        ts = struct.unpack_from("<I", header, e_r + 4 + 4)[0]
        if struct.unpack_from("<I", b, e_b + 4 + 4)[0] != ts:
            struct.pack_into("<I", b, e_b + 4 + 4, ts)
            report.changed = True
        cs_r = struct.unpack_from("<I", header, e_r + 24 + 64)[0]
        if struct.unpack_from("<I", b, opt_b + 64)[0] != cs_r:
            struct.pack_into("<I", b, opt_b + 64, cs_r)
            report.changed = True

    # ---- 3. copy the export-dir stamp pair ----
    # LINK writes the link time into the export directory's TimeDateStamp
    # (and Characteristics); the original carries its own values.  Copy the
    # 8-byte Characteristics+TimeDateStamp pair verbatim, only over bytes the
    # built image has: a slice assignment past its end would append them.
    if meta.exp_rva:
        try:
            eo_b = _rva_to_offset(info_b, meta.exp_rva)
        except ValueError:
            eo_b = None
        if eo_b is not None and eo_b + 8 > len(b):
            report.messages.append(
                f"export directory rva {meta.exp_rva:#x} maps to file offset {eo_b:#x}, "
                f"past the end of the {len(b):#x}-byte built image; stamp not copied"
            )
        elif eo_b is not None:
            stamp = struct.pack("<II", *meta.export_stamp)
            if b[eo_b : eo_b + 8] != stamp:
                b[eo_b : eo_b + 8] = stamp
                report.changed = True

    report.messages.append("normalized DOS stub, timestamp, VS, VA, SizeOfImage, checksum")
    return report


# ---------------------------------------------------------------------------
# Fixer registry + runner
# ---------------------------------------------------------------------------

FIXERS: dict[str, Fixer] = {
    "imports": _fix_imports,
    "data": _fix_data,
    "pe-metadata": _fix_pe_metadata,
}

FIXER_ORDER: tuple[str, ...] = ("imports", "data", "pe-metadata")

#: Minimum share of the layout package's sparse maps that must validate before
#: the fixers are allowed to run.  The maps are keyed by .text-relative offset,
#: so they only describe the built binary when the link placed every function
#: at the reference's VA.  Calibration: the reference validates 100%, a link
#: that is 0x3a29 bytes short on the library side (guild-rebrew, 2026-09-11)
#: validates 4%.  A wrong-offset patch is silent by construction (the operand
#: rewrite skips values outside .rdata/.data and the call rewrite checks the
#: E8/E9 opcode plus two bytes of context either side), so without this check a
#: misaligned .text is padded to the reference's VirtualSize and shipped.
#: Exact decimal gate (9/10), not the float ``0.9``: callers cross-multiply
#: ``ok * denominator >= total * numerator`` in integers, so a coverage one
#: entry below the floor can never round up to it in binary floating point.
# Exact fraction, not the float 0.9: gate compares cross-multiply in
# integers, so a share a hair below 9/10 can never round up to the floor.
MIN_LAYOUT_MAP_COVERAGE = Fraction(9, 10)


def map_coverage(
    built: bytes, meta: LayoutMetadata, info_b: BinaryInfo
) -> tuple[int, int, int, int]:
    """Return ``(operands_ok, operands_total, calls_ok, calls_total)``.

    An operand qualifies if it already has the reference value or points
    into the mapped ``.rdata`` or ``.data`` span. A call or jump must have the
    recorded opcode and either the reference displacement or the recorded
    two-byte context on both sides. A missing built ``.text`` or reference
    ``.rdata`` or ``.data`` section raises ``ValueError``.
    """
    text = _built_section(info_b, ".text")
    rdata = _meta_section(meta, ".rdata")
    data_m = _meta_section(meta, ".data")
    lo_r = rdata.va
    hi_r = rdata.va + rdata.vs
    lo_d = data_m.va
    hi_d = data_m.va + data_m.vs
    text_off = text.file_offset
    built_len = len(built)
    img_base = info_b.image_base
    u32_unpack = struct.Struct("<I").unpack_from

    operands_ok = 0
    for off_rel, val in meta.operands.items():
        off = text_off + off_rel
        if off < 0 or off + 4 > built_len:
            continue
        cur = u32_unpack(built, off)[0]
        if cur == val:
            operands_ok += 1
        else:
            rva = cur - img_base
            if lo_r <= rva < hi_r or lo_d <= rva < hi_d:
                operands_ok += 1

    calls_ok = 0
    for off_rel, (val, pre, suf, opcode) in meta.calls.items():
        if opcode is None:
            continue
        off = text_off + off_rel
        if off < 3 or off + 6 > built_len or built[off - 1] != opcode:
            continue
        if u32_unpack(built, off)[0] == val or (
            ((built[off - 3] << 8) | built[off - 2]) == pre
            and ((built[off + 4] << 8) | built[off + 5]) == suf
        ):
            calls_ok += 1

    return operands_ok, len(meta.operands), calls_ok, len(meta.calls)


def check_text_alignment(built: bytes, meta: LayoutMetadata, info_b: BinaryInfo) -> None:
    """Require sufficient position-alignment coverage for offset-based fixers.

    Apply ``MIN_LAYOUT_MAP_COVERAGE`` to the combined sparse operand and call
    maps. Raise ``ValueError`` when the fraction of valid entries is below
    the threshold. An empty map leaves alignment unmeasured. A passing score
    checks the mapped positions only.
    """
    op_ok, op_total, call_ok, call_total = map_coverage(built, meta, info_b)
    total = op_total + call_total
    if total == 0:
        return
    ok = op_ok + call_ok
    # Exact integer cross-multiplication: ok/total in float can round a
    # just-below-9/10 share up to the floor at huge map sizes.
    if ok * MIN_LAYOUT_MAP_COVERAGE.denominator >= MIN_LAYOUT_MAP_COVERAGE.numerator * total:
        return
    # Floored hundredth like every other progress figure: ``:.1f`` on the
    # float share rounds 8/9 to 88.9% (exact 88.888...) in a gate message
    # that elsewhere floors counts.
    from rebrew.utils import floor_pct

    coverage_pct = floor_pct(ok, total, 1)
    minimum_pct = MIN_LAYOUT_MAP_COVERAGE.numerator * 100 // MIN_LAYOUT_MAP_COVERAGE.denominator

    text_b = _built_section(info_b, ".text")
    text_m = _meta_section(meta, ".text")
    raise ValueError(
        "built .text is not position-aligned with the reference; "
        f"only {ok} of {total} layout-map entries validate ({coverage_pct:.1f}%, "
        f"minimum {minimum_pct:.0f}%). "
        f".text VirtualSize built 0x{text_b.size:x} vs reference 0x{text_m.vs:x}. "
        "The layout package patches by .text-relative offset, so every function "
        "must link at the reference's VA. Compare the built .text against the "
        "reference per function to find what the link no longer emits before "
        "re-running."
    )


def run_fixers(
    built_path: Path,
    reference_path: Path | None = None,
    fixer_names: Iterable[str] | None = None,
    layout_dir: Path | None = None,
) -> tuple[bytes, list[FixerReport]]:
    """Apply the named fixers (default: all) to *built_path*.

    The reference is the text layout package in *layout_dir* (preferred —
    zero binary bytes at rest) or a raw reference binary at *reference_path*
    (reduced to the same metadata in memory; useful for development/tests).

    Returns the patched bytes and the per-fixer reports.  Raises ``ValueError``
    if a fixer's preconditions are not met (import set mismatch, drifted
    prefix, etc.).
    """
    if layout_dir is not None:
        meta = load_package(layout_dir)
    elif reference_path is not None:
        meta = extract_layout(reference_path.read_bytes())
    else:
        raise ValueError("reference binary or --layout is required")

    info_b = load_binary(built_path)
    built = bytearray(info_b.data)

    names = list(fixer_names) if fixer_names is not None else []
    if not names:
        names = list(FIXER_ORDER)
    unknown = [n for n in names if n not in FIXERS]
    if unknown:
        raise ValueError(f"unknown fixers: {', '.join(unknown)}")
    names = [n for n in FIXER_ORDER if n in names]  # dependency order
    alignment_unmeasured = False
    if "data" in names or "pe-metadata" in names:
        check_text_alignment(info_b.data, meta, info_b)
        # An empty map passes the gate vacuously (see check_text_alignment):
        # named in the gated fixer's report so the pass does not read as a
        # measured alignment. Mirrors residue's unmeasured note.
        alignment_unmeasured = not meta.operands and not meta.calls

    reports: list[FixerReport] = []
    # Geometry from the last successful re-parse is still current while the
    # buffer is unchanged, so a fixer that changed nothing costs no re-parse
    # for its successor; the first fixer always re-parses (headers may have
    # moved since the on-disk load). ``before`` doubles as the re-parse
    # input: it is the same bytes, materialized once.
    geometry_current = False
    for name in names:
        before = bytes(built)
        # Earlier fixers rewrite the headers (section RVAs/sizes, e_lfanew),
        # so the geometry parsed up front is stale for later fixers.
        # Re-parse the patched bytes (LIEF parses buffers directly) so each
        # fixer sees the current layout. A failed re-parse must not silently
        # reuse the stale view: that patches at pre-rewrite offsets and the
        # report reads as a measured pass. Name it in this fixer's report
        # (mirrors the unmeasured-alignment note) so the verdict says so.
        stale_geometry = False
        if not geometry_current:
            try:
                info_b = binary_info_from_bytes(before, built_path)
                geometry_current = True
            except ValueError:
                stale_geometry = True
        report = FIXERS[name](built, meta, info_b)
        if stale_geometry:
            report.messages.append(
                "patched bytes did not re-parse; fixer ran on stale pre-rewrite "
                "geometry, so its result says nothing about the current layout"
            )
        report.changed = before != built  # byte-diff is authoritative (zero-copy)
        geometry_current = geometry_current and not report.changed
        if alignment_unmeasured and name in ("data", "pe-metadata"):
            report.messages.append(
                "layout package has no .text layout-map entries; "
                "position alignment was not measured"
            )
        reports.append(report)
    return bytes(built), reports


# ---------------------------------------------------------------------------
# Raw-link write protection
# ---------------------------------------------------------------------------


def _raw_link_owner(target: Path) -> str | None:
    """Find a target that uses the destination as verification evidence."""
    destination = target.resolve()
    roots = dict.fromkeys(
        walk_up_to_root(start) for start in (Path.cwd(), target.parent, destination.parent)
    )
    for root in roots:
        if root is None:
            continue
        raw = read_project_toml(root / "rebrew-project.toml")
        targets = normalized_targets(as_table(raw.get("targets"), "targets"))
        for name, settings in targets.items():
            if "raw_link" in settings:
                path = required_path(root, settings["raw_link"], "", f"targets.{name}.raw_link")
                if path.resolve() == destination:
                    return name
    return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Write the fixed copy to another file\n"
    "  rebrew build postlink build/game.exe original/game.exe -o build/fixed.exe\n\n"
    "  # Report the fixes, apply none\n"
    "  rebrew build postlink build/game.exe original/game.exe --dry-run\n\n"
    "  # Run only these fixers\n"
    "  rebrew build postlink build/game.exe original/game.exe --fix imports,data\n"
)


app = typer.Typer(
    help="Normalize a built binary's layout onto a reference (post-link fixes).",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

_FIX_CHOICES = ("all",) + FIXER_ORDER


def report_detail(report: FixerReport) -> str:
    """The counts of one fixer in words, without the ones that are zero."""
    stats = ", ".join(f"{k.replace('_', ' ')} {v:,}" for k, v in report.stats.items() if v)
    return f" ({stats})" if stats else ""


@app.callback(invoke_without_command=True)
def main(
    built: Path = typer.Argument(..., help="Built binary to fix (in place)"),
    reference: Path | None = typer.Argument(
        None,
        help="Reference binary to converge onto (omit when --layout is used; "
        "reduced to text metadata in memory)",
    ),
    layout: Path | None = typer.Option(
        None,
        "--layout",
        help="Read reference layout metadata from the directory written by rebrew build layout",
    ),
    fix: str = typer.Option(
        "all",
        "--fix",
        help="Comma-separated fixers: all, imports, data, pe-metadata",
    ),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Write the result here instead of in place"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Normalize the linked PE using a reference layout.

    Run after linking to repair import records, data COMDAT placement, or PE stamps.
    Remaining differences depend on the input and the fixers selected with --fix.

    Pass a text-only --layout package or the reference DLL.
    """
    if not built.exists():
        error_exit(f"built binary not found: {built}", json_mode=json_output, code=EXIT_ERROR)
    if layout is not None:
        if not layout.exists() or not layout.is_dir():
            error_exit(
                f"layout package not found: {layout} (expected layout/<target>/ "
                "with header.hex, data.hex, ...; run 'rebrew build layout')",
                json_mode=json_output,
                code=EXIT_ERROR,
            )
    elif reference is None:
        error_exit(
            "reference binary or --layout is required", json_mode=json_output, code=EXIT_ERROR
        )
    elif not reference.exists():
        error_exit(
            f"reference binary not found: {reference}", json_mode=json_output, code=EXIT_ERROR
        )

    fixers = [f.strip() for f in fix.split(",") if f.strip()]
    if not fixers:
        # ``--fix ""`` / ``--fix ","`` select nothing.  ``run_fixers`` treats an
        # empty iterable as "all fixers", so without this the user asking for no
        # fixer would get every fixer run.
        error_exit(
            f"no fixer selected; choose from {', '.join(_FIX_CHOICES)}",
            json_mode=json_output,
            code=EXIT_ERROR,
        )
    unknown = [f for f in fixers if f != "all" and f not in FIXERS]
    if unknown:
        error_exit(
            f"unknown fixers: {', '.join(unknown)}; choose from {', '.join(_FIX_CHOICES)}",
            json_mode=json_output,
            code=EXIT_ERROR,
        )
    if "all" in fixers:
        fixers = list(FIXER_ORDER)

    try:
        patched, reports = run_fixers(built, reference, fixers, layout_dir=layout)
    except (OSError, ValueError, KeyError) as exc:
        error_exit(f"postlink failed: {exc}", json_mode=json_output, code=EXIT_ERROR)

    target = output or built
    payload: dict[str, Any] = {
        "built": str(built),
        "reference": str(reference) if reference is not None else None,
        "layout": str(layout) if layout is not None else None,
        "output": str(target),
    }
    if dry_run:
        payload["dry_run"] = True
    payload["reports"] = [r.as_dict() for r in reports]

    if not dry_run:
        try:
            owner = _raw_link_owner(target)
            if owner is None:
                atomic_write_bytes(target, patched)
            elif not (
                target.is_file()
                and target.stat().st_size == len(patched)
                and file_bytes_equal(target, patched)
            ):
                error_exit(
                    f"refusing to overwrite configured raw_link for target {owner!r}: {target}",
                    json_mode=json_output,
                    code=EXIT_ERROR,
                    hint="Use --output to write the normalized image to a separate path.",
                )
        except (ConfigError, OSError, ValueError) as exc:
            error_exit(str(exc), json_mode=json_output, code=EXIT_ERROR)

    if json_output:
        json_print(payload)
        return

    if dry_run:
        fixes = ", ".join(report.name + report_detail(report) for report in reports) or "no fix"
        console.print(
            f"Dry run: would apply to {untrusted_ident(str(target))}: {untrusted_ident(fixes)}"
        )
        return
    for report in reports:
        detail = report_detail(report)
        console.print(
            f"{report.name}: {'changed' if report.changed else 'no change'}{untrusted_ident(detail)}"
        )
        for msg in report.messages:
            console.print(f"  {msg}")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
