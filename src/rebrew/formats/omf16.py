"""formats/omf16.py — minimal 16-bit OMF parser (MSVC 1.52 dialect).

MSVC 1.52 emits a 16-bit OMF dialect that objconv crashes on (buffer
overflow) and LIEF cannot parse.  Empirically mapped (docs/OMF_NOTES.md):

- **Unoptimized dialect** (no /O flags):
  - ``0xA0`` records carry the code: ``[seg:1][offset:2 LE][code...]``
  - ``0x90`` PUBDEF carries the public symbols: ``[len][name][offset:2 LE]``
    (verified: `_main` @ 0x1a lands exactly at the second function in the
    concatenated code stream of a real compile_c object).
- **Optimized dialect** (/O1 etc., the GA flag sweep's default):
  - ``0xC2`` records carry the code: ``[header][code...][checksum:1]``
    (one record per function, trailing byte makes the record sum ≡ 0 mod 256).
    The header length depends on the **code model**: near-code models
    (/AS small, /AC compact) use a 9-byte header and name the code segment
    ``_TEXT``; far-code models (/AM medium, /AL large) use a **7-byte
    header** and name it ``SRC_TEXT``.  The GRPDEF code-segment name picks
    the length.
  - ``0x96`` = public name list ``[len][name]...`` (distinct from the
    unoptimized GRPDEF ``0x96`` which starts with a ``00`` byte).
  - ``0xCA`` = static (local) name list ``[len][name]...``.
  - Name records (0xCA then 0x96) appear in the same order as their
    0xC2 code records, so function ``i`` maps to code record ``i``.

Borland C++ 5.0 uses the unoptimized record layout for 32-bit code: its code
SEGDEF sets the ACBP P bit (USE32), so relocation slots decode as 32-bit.

This parser extracts function bytes and public offsets. :func:`code_relocs`
infers relocation slots from decoded operands; FIXUPP/FIXUPP32 records on code
LEDATA add the slots the linker patches, including indexed table addresses.
"""

from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
lazy import logging
lazy from bisect import bisect_left, bisect_right
lazy from pathlib import Path

from rebrew.errors import RebrewError
lazy from rebrew.formats.binary_model import read_binary_capped
lazy from rebrew.utils import BoundedLRU

_PRINTABLE_ASCII = re.compile(rb"[\x20-\x7e]*")
# Legacy x86 prefix bytes that may precede a primary opcode.
_X86_PREFIXES = frozenset((0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3))
# A capstone handle is not thread-safe, so each thread keeps its own.
_disassemblers = threading.local()


class Omf16Error(RebrewError, RuntimeError):
    """The object is not a decodable 16-bit MSVC OMF."""


@dataclass(slots=True)
class Omf16Module:
    """Decoded 16-bit OMF: concatenated code + public symbol offsets."""

    code: bytes = b""
    publics: dict[str, int] = field(default_factory=dict)  # name -> code offset
    # Optimized dialect: one code record per function, in name-record order.
    # ``names`` joins the 0xCA (static) and 0x96 (public) lists in stream
    # order; ``code_records[i]`` holds function ``i``'s bytes.
    names: list[str] = field(default_factory=list)
    code_records: list[bytes] = field(default_factory=list)
    use32: bool = False  # a code SEGDEF sets the ACBP P bit (Borland C++ 5.0)
    # Code offset -> slot kind from FIXUPP records on code LEDATA.
    fixups: dict[int, str] = field(default_factory=dict)
    external_fixups: dict[int, int] = field(default_factory=dict)
    externals: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _MemoEntry:
    """Cached parsed OMF16 module plus pre-built lookup indexes."""

    data: bytes
    mod: Omf16Module
    public_offsets: tuple[int, ...]
    name_index: dict[str, int]
    fixup_keys: tuple[int, ...]
    fixup_items: tuple[tuple[int, str], ...]
    symbol_results: BoundedLRU[str, tuple[bytes, dict[int, str]]]


def _parse_name_list(body: bytes) -> list[str]:
    """Parse ``[len][name]...`` name lists (0x96 publics, 0xCA statics)."""
    names: list[str] = []
    i = 0
    body_len = len(body)
    fullmatch = _PRINTABLE_ASCII.fullmatch
    while i < body_len:
        ln = body[i]
        end = i + 1 + ln
        if ln == 0 or end > body_len:
            break
        raw = body[i + 1 : end]
        if fullmatch(raw):
            names.append(raw.decode("ascii", "replace"))
        i = end
    return names


def _omf_index(body: bytes, i: int) -> tuple[int, int]:
    """The OMF index field at *i* (one byte, two when the high bit is set) and the next position."""
    if i < len(body) and body[i] & 0x80 and i + 1 < len(body):
        return ((body[i] & 0x7F) << 8) | body[i + 1], i + 2
    return (body[i] if i < len(body) else 0), i + 1


def _segment_def(body: bytes, t: int, lnames: list[str]) -> tuple[str, int, bool]:
    """The class name (``""`` when unreadable), byte length and USE32 flag a
    SEGDEF (0x98) or SEGDEF32 (0x99) body declares."""
    i = 1
    if body and body[0] >> 5 == 0:  # absolute segment: frame number and offset follow
        i += 3
    width = 4 if t == 0x99 else 2
    length = int.from_bytes(body[i : i + width], "little")
    if body and body[0] & 0x02:  # B bit: the segment spans the whole 64K (or 4G) range
        length = 1 << (8 * width)
    i += width
    _name, i = _omf_index(body, i)
    cls, _ = _omf_index(body, i)
    use32 = bool(body and body[0] & 0x01)
    return (lnames[cls - 1] if 0 < cls <= len(lnames) else ""), length, use32


#: FIXUPP location type -> (width, segment-relative kind, self-relative kind).
_FIXUP_LOCATIONS: dict[int, tuple[int, str, str]] = {
    1: (2, "disp16", "rel16"),
    3: (4, "far16", "far16"),
    5: (2, "disp16", "rel16"),
    9: (4, "disp32", "rel32"),
    11: (6, "far32", "far32"),
    13: (4, "disp32", "rel32"),
}


def _fixup_slots(body: bytes, t: int, base: int, external_fixups: dict[int, int]) -> dict[int, str]:
    """Slots a FIXUPP (0x9C) or FIXUPP32 (0x9D) body patches, keyed by code offset.

    *base* is the offset of the LEDATA the record follows. Location types
    without an address-sized slot (low byte, segment base) are skipped.
    """
    slots: dict[int, str] = {}
    disp_width = 4 if t == 0x9D else 2
    end = len(body) - 1  # trailing checksum byte
    body_len = len(body)
    get_loc = _FIXUP_LOCATIONS.get
    i = 0
    while i < end:
        lead = body[i]
        if not lead & 0x80:  # THREAD: method in bits 4-2; methods 0-2 carry an index
            i += 1
            if (lead >> 2) & 0x07 < 3:
                if i < body_len and body[i] & 0x80 and i + 1 < body_len:
                    i += 2
                else:
                    i += 1
            continue
        if i + 2 > end:
            break
        locat = (lead << 8) | body[i + 1]
        fixdata = body[i + 2] if i + 2 < end else 0
        i += 3
        if not fixdata & 0x80 and (fixdata >> 4) & 0x07 < 3:  # frame datum
            if i < body_len and body[i] & 0x80 and i + 1 < body_len:
                i += 2
            else:
                i += 1
        if not fixdata & 0x08:  # target datum
            index, i = _omf_index(body, i)
            if i <= end and fixdata & 0x07 == 0x06:
                # Direct EXTDEF target with no record displacement.
                external_fixups[base + (locat & 0x3FF)] = index
        if not fixdata & 0x04:  # target displacement
            i += disp_width
        location = get_loc((locat >> 10) & 0x0F)
        if location is not None:
            slots[base + (locat & 0x3FF)] = location[1] if locat & 0x4000 else location[2]
    return slots


def omf_imports(data: bytes) -> list[tuple[str, str, str | None, int | None]]:
    """Read (internal name, DLL, export name, ordinal) from OMF IMPDEF records."""
    imports = []
    pos = 0
    data_len = len(data)
    while pos + 3 <= data_len:
        start = pos
        size = data[start + 1] | (data[start + 2] << 8)
        pos = start + 3 + size
        if not size or pos > data_len:
            break
        if data[start] != 0x88 or size < 8:
            continue
        body = data[start + 3 : pos - 1]
        if body[1:3] != b"\xa0\x01":
            continue
        symbol_end = 5 + body[4]
        if symbol_end >= len(body):
            continue
        dll_end = symbol_end + 1 + body[symbol_end]
        if dll_end >= len(body):
            continue
        symbol = body[5:symbol_end].decode("latin-1")
        dll = body[symbol_end + 1 : dll_end].decode("latin-1")
        entry = body[dll_end:]
        if body[3] and len(entry) == 2:
            imports.append((symbol, dll, None, int.from_bytes(entry, "little")))
        elif not body[3] and len(entry) == 1 + entry[0]:
            imports.append((symbol, dll, entry[1:].decode("latin-1") or symbol, None))
    return imports


def is_omf16(data: bytes) -> bool:
    """True when *data* looks like the MSVC 1.52 16-bit OMF dialect (an
    ``0xA0`` or ``0xC2`` code record present)."""
    pos = 0
    data_len = len(data)
    while pos + 3 <= data_len:
        t = data[pos]
        ln = data[pos + 1] | (data[pos + 2] << 8)
        end = pos + 3 + ln
        if ln < 1 or end > data_len:
            break
        if t in (0xA0, 0xC2):
            return True
        pos = end
    return False


def parse_omf16(data: bytes) -> Omf16Module:
    """Parse the 16-bit MSVC OMF dialect (see module docstring).

    Handles both the unoptimized (0xA0 code + 0x90 publics) and the
    optimized (0xC2 code + 0x96/0xCA name lists) dialects, and both code
    models within the optimized dialect (near-code 9-byte 0xC2 header vs
    far-code 7-byte; the GRPDEF code-segment name ``_TEXT``/``SRC_TEXT``
    picks the length).

    LEDATA and PUBDEF records count only for segments of class ``CODE``
    (named by SEGDEF and LNAMES): a data segment's LEDATA also starts at
    offset 0.  An object without SEGDEF records names no classes, and every
    LEDATA is read as code.
    """
    mod = Omf16Module()
    code = bytearray()
    saw_code = False
    c2_bodies: list[bytes] = []
    grp_names: list[str] = []
    lnames: list[str] = []
    seg_is_code: list[bool] = []
    seg_lengths: list[int] = []
    publics = mod.publics
    fixups = mod.fixups
    names = mod.names
    fullmatch = _PRINTABLE_ASCII.fullmatch

    has_other_externals = False
    ledata_base: int | None = None  # offset of the last code LEDATA, for FIXUPP
    c2_bodies_append = c2_bodies.append
    lnames_append = lnames.append
    pos = 0
    data_len = len(data)
    while pos + 3 <= data_len:
        t = data[pos]
        ln = data[pos + 1] | (data[pos + 2] << 8)
        rec_end = pos + 3 + ln
        if ln < 1 or rec_end > data_len:
            break
        # Module headers, comments, end records and 32-bit LEDATA do
        # not contribute to this 16-bit code model.
        if t in {0x80, 0x82, 0x88, 0x8A, 0x8B, 0xA1}:
            pos = rec_end
            continue
        body = data[pos + 3 : rec_end]
        pos = rec_end

        if t == 0xA0:
            ledata_base = None
            saw_code = True
            body_len = len(body)
            if body_len and body[0] & 0x80 and body_len > 1:
                segment = ((body[0] & 0x7F) << 8) | body[1]
                start = 2
            else:
                segment = body[0] if body_len else 0
                start = 1
            n_segs = len(seg_is_code)
            if n_segs and not (0 < segment <= n_segs and seg_is_code[segment - 1]):
                continue
            off = (
                body[start] | (body[start + 1] << 8)
                if start + 2 <= body_len
                else int.from_bytes(body[start : start + 2], "little")
            )
            ledata_base = off
            code_chunk = body[start + 2 :]
            # TCC/wcc16 end LEDATA with an OMF checksum byte (whole record
            # incl. type+length ≡ 0 mod 256); MSVC 1.52 does not. Drop it
            # when the sum says so, or a spurious byte breaks matching.
            if code_chunk and ((sum(body) + t + (ln & 0xFF) + ((ln >> 8) & 0xFF)) & 0xFF == 0):
                code_chunk = code_chunk[:-1]
            # Borland C++ 5.0 writes a zero checksum, which the sum test keeps:
            # no LEDATA runs past its SEGDEF length.
            if 0 < segment <= n_segs:
                max_len = seg_lengths[segment - 1] - off
                if max_len < len(code_chunk):
                    code_chunk = code_chunk[: max(0, max_len)]
            end = off + len(code_chunk)
            if len(code) < end:
                code.extend(bytes(end - len(code)))
            code[off:end] = code_chunk
        elif t == 0xC2:  # optimized dialect: one code record per function
            ledata_base = None
            saw_code = True
            c2_bodies_append(body)
        elif t in (0x9C, 0x9D) and ledata_base is not None:
            fixups.update(_fixup_slots(body, t, ledata_base, mod.external_fixups))
        elif t in (0x8C, 0xB4):  # EXTDEF / LEXTDEF
            i = 0
            body_end = len(body) - 1
            while i < body_end:
                name_end = i + 1 + body[i]
                if name_end >= body_end:
                    break
                mod.externals.append(body[i + 1 : name_end].decode("latin-1"))
                _, i = _omf_index(body, name_end)
        elif t in (0xB0, 0xB8, 0xBC):  # Other records in the external index space
            has_other_externals = True
        elif t == 0x96:
            # LNAMES: every name counts toward the index, the empty one too;
            # the last byte is the checksum.
            body_end = len(body) - 1
            i = 0
            while i < body_end:
                nlen = body[i]
                nxt = i + 1 + nlen
                if nxt > body_end:
                    break
                lnames_append(body[i + 1 : nxt].decode("ascii", "replace"))
                i = nxt
            if body:
                if body[0] != 0x00:
                    # optimized dialect: public name list (unoptimized GRPDEF
                    # starts with a 00 group-index byte).
                    names.extend(_parse_name_list(body))
                else:
                    # GRPDEF, capture the code-segment name to pick the 0xC2
                    # header length (near "_TEXT" -> 9B, far "SRC_TEXT" -> 7B).
                    grp_names.extend(_parse_name_list(body[1:]))
        elif t in (0x98, 0x99):
            cls_name, seg_len, use32 = _segment_def(body, t, lnames)
            is_code = cls_name.upper() == "CODE"
            seg_is_code.append(is_code)
            seg_lengths.append(seg_len)
            if use32 and is_code:
                mod.use32 = True
        elif t == 0x90:  # PUBDEF: public name/offset pairs (unoptimized)
            i = 0
            body_len = len(body)
            n_segs = len(seg_is_code)
            if n_segs:
                i = 2 if body_len and body[0] & 0x80 and body_len > 1 else 1
                if i < body_len and body[i] & 0x80 and i + 1 < body_len:
                    segment = ((body[i] & 0x7F) << 8) | body[i + 1]
                    i += 2
                else:
                    segment = body[i] if i < body_len else 0
                    i += 1
                if segment == 0:
                    i += 2  # base frame
                if not (0 < segment <= n_segs and seg_is_code[segment - 1]):
                    continue
            while i + 3 <= body_len:
                ln2 = body[i]
                name_end = i + 1 + ln2
                if ln2 == 0 or name_end + 2 > body_len:
                    i += 1
                    continue
                name = body[i + 1 : name_end]
                if fullmatch(name):
                    publics[name.decode("ascii", "replace")] = body[name_end] | (
                        body[name_end + 1] << 8
                    )
                    i = name_end + 2
                else:
                    i += 1
        elif t == 0xCA:  # optimized dialect: static (local) name list
            names.extend(_parse_name_list(body))
    if not saw_code:
        raise Omf16Error("no 0xA0/0xC2 code record; not a 16-bit MSVC OMF")
    # Slice the collected 0xC2 bodies now that the code model is known:
    # far-code models (SRC_TEXT segment) carry a 7-byte header.
    header_len = 7 if "SRC_TEXT" in grp_names else 9
    for body in c2_bodies:
        if len(body) > header_len:
            code_chunk = body[header_len:-1]  # trailing byte = checksum
            mod.code_records.append(code_chunk)
            code += code_chunk
    if has_other_externals:
        mod.external_fixups.clear()
    mod.code = bytes(code)
    return mod


def _has_abs_mem_operand(op_str: str) -> bool:
    """Return True if *op_str* may contain an absolute (no base/index) memory operand."""
    pos = 0
    while True:
        lb = op_str.find("[", pos)
        if lb < 0:
            return False
        rb = op_str.find("]", lb + 1)
        if rb < 0:
            return True
        if lb + 1 < rb:
            c = op_str[lb + 1]
            if "0" <= c <= "9" or c == "-":
                return True
        pos = rb + 1


def code_relocs(code: bytes, start: int, end: int, *, use32: bool = False) -> dict[int, str]:
    """Infer relocation slots in a USE16 or USE32 code segment's slice.

    Each key is the first operand byte relative to the start of
    ``code[start:end]``. Kinds give the encoded width, including any
    operand- or address-size override. Near calls and jumps use ``rel16``
    (2 bytes) or ``rel32`` (4 bytes). Absolute memory operands use
    ``disp16`` (2 bytes) or ``disp32`` (4 bytes). Direct far calls and
    jumps use ``far16`` (4 bytes) or ``far32`` (6 bytes), including
    the two-byte selector. Indexed and base-relative memory are excluded.
    :func:`parse_omf16` adds the FIXUPP slots inference cannot see.
    """
    import capstone

    relocs: dict[int, str] = {}
    buf = memoryview(code)[start:end]
    if not buf:
        return relocs

    mode = capstone.CS_MODE_32 if use32 else capstone.CS_MODE_16
    by_mode = getattr(_disassemblers, "by_mode", None)
    if by_mode is None:
        by_mode = _disassemblers.by_mode = {}
    pair = by_mode.get(mode)
    if pair is None:
        try:
            md_lite = capstone.Cs(capstone.CS_ARCH_X86, mode)
            md_detail = capstone.Cs(capstone.CS_ARCH_X86, mode)
            md_detail.detail = True
        except Exception:  # pragma: no cover: capstone is a core dep
            logging.getLogger(__name__).warning(
                "capstone unavailable; OMF relocation inference at 0x%x..0x%x skipped",
                start,
                end,
                exc_info=True,
            )
            return relocs
        pair = (md_lite, md_detail)
        by_mode[mode] = pair
    md_lite, md_detail = pair
    prefixes = _X86_PREFIXES
    x86_op_mem = capstone.x86.X86_OP_MEM

    for addr, size, _mnem, op_str in md_lite.disasm_lite(buf, 0):
        p = addr
        insn_end = addr + size
        has_opsize = False
        has_addrsize = False
        while p < insn_end:
            b = buf[p]
            if b not in prefixes:
                break
            if b == 0x66:
                has_opsize = True
            elif b == 0x67:
                has_addrsize = True
            p += 1
        if p >= insn_end:
            continue
        opcode = buf[p]
        if opcode in (0xE8, 0xE9):
            offset = (p - addr) + 1
            width = size - offset
            if width in (2, 4) and offset > 0:
                relocs[addr + offset] = "rel16" if width == 2 else "rel32"
        elif opcode in (0x9A, 0xEA):
            # Capstone's immediate metadata describes the selector, not the
            # whole far pointer. Offset followed by selector ends the instruction.
            wide = use32 != has_opsize
            width = 6 if wide else 4
            offset = size - width
            if offset > 0 and offset + width <= size:
                relocs[addr + offset] = "far32" if wide else "far16"
        elif "[" in op_str and _has_abs_mem_operand(op_str):
            addr32 = use32 != has_addrsize
            if 0xA0 <= opcode <= 0xA3:
                # Direct moffs8/16/32: displacement immediately follows opcode.
                offset = (p - addr) + 1
                width = 4 if addr32 else 2
                if offset + width <= size:
                    relocs[addr + offset] = "disp32" if addr32 else "disp16"
                continue
            if opcode == 0x0F:
                modrm_pos = p + 2 if p + 1 < insn_end and buf[p + 1] not in (0x38, 0x3A) else -1
            else:
                modrm_pos = p + 1
            if 0 <= modrm_pos < insn_end:
                modrm_lo = buf[modrm_pos] & 0xC7
                if not addr32:
                    if modrm_lo == 0x06:
                        offset = (modrm_pos - addr) + 1
                        if offset + 2 <= size:
                            relocs[addr + offset] = "disp16"
                        continue
                elif modrm_lo == 0x05:
                    offset = (modrm_pos - addr) + 1
                    if offset + 4 <= size:
                        relocs[addr + offset] = "disp32"
                    continue
                elif (
                    modrm_lo == 0x04
                    and modrm_pos + 1 < insn_end
                    and (buf[modrm_pos + 1] & 0x3F) == 0x25
                ):
                    offset = (modrm_pos - addr) + 2
                    if offset + 4 <= size:
                        relocs[addr + offset] = "disp32"
                    continue
            for insn in md_detail.disasm(buf[addr:insn_end], addr):
                if insn.disp_size in (2, 4) and any(
                    op.type == x86_op_mem and op.mem.base == 0 and op.mem.index == 0
                    for op in insn.operands
                ):
                    offset, width = insn.disp_offset, insn.disp_size
                    if offset > 0 and offset + width <= insn.size:
                        relocs[insn.address + offset] = "disp16" if width == 2 else "disp32"
    return relocs


def _symbol_candidates(symbol: str) -> tuple[str, str, str, str]:
    """Candidate symbol spellings across MSVC/Watcom/Borland calling conventions."""
    if symbol.startswith("_"):
        stripped = symbol[1:]
        return (symbol, stripped, stripped + "_", symbol.strip("_").upper())
    return (symbol, "_" + symbol, symbol + "_", symbol.strip("_").upper())


def _match_symbol_entry(entry: _MemoEntry, symbol: str) -> tuple[bytes | None, dict[int, str]]:
    """Fast symbol lookup using pre-indexed offsets and name table."""
    mod = entry.mod
    publics = mod.publics
    name_index = entry.name_index
    for name in _symbol_candidates(symbol):
        off = publics.get(name)
        if off is not None:  # unoptimized dialect
            offsets = entry.public_offsets
            pos = bisect_right(offsets, off)
            end = offsets[pos] if pos < len(offsets) else len(mod.code)
            relocs = code_relocs(mod.code, off, end, use32=mod.use32)
            # FIXUPP slots are the linker's own record; inference misses indexed tables.
            fixup_keys = entry.fixup_keys
            if fixup_keys:
                lo = bisect_left(fixup_keys, off)
                hi = bisect_left(fixup_keys, end, lo)
                fixup_items = entry.fixup_items
                for idx in range(lo, hi):
                    o, k = fixup_items[idx]
                    relocs[o - off] = k
            return mod.code[off:end], relocs
        if name_index:  # optimized dialect: order-mapped records
            idx = name_index.get(name)
            if idx is not None and idx < len(mod.code_records):
                rec = mod.code_records[idx]
                return rec, code_relocs(rec, 0, len(rec), use32=mod.use32)
    return None, {}


#: Parsed objects by path, so comparing every function of one translation
#: unit's object does not re-walk it each time. Entries are validated against
#: the bytes read now, so a rewritten object never serves stale code.
_OBJECT_MEMO_MAX = 8
_OBJECT_MEMO: dict[str, _MemoEntry] = {}
_OBJECT_MEMO_LOCK = threading.Lock()


def clear_object_memo() -> None:
    """Drop every retained decoded object."""
    with _OBJECT_MEMO_LOCK:
        _OBJECT_MEMO.clear()


def _read_capped(path: Path) -> bytes:
    """Whole object bytes, refused past the binary cap as an OMF fault."""
    try:
        return read_binary_capped(path, what="OMF object")
    except ValueError as exc:
        raise Omf16Error(str(exc)) from exc


def _get_memo_entry(path: Path, data: bytes) -> _MemoEntry:
    """Decode *data* once per unchanged object; evict the oldest path past the cap."""
    key = str(path)
    with _OBJECT_MEMO_LOCK:
        hit = _OBJECT_MEMO.get(key)
    # Byte equality is outside the lock: a multi-megabyte object compared
    # under ``_OBJECT_MEMO_LOCK`` parked every concurrent OMF lookup (verify
    # -j workers sharing one translation unit) behind a single memcmp.
    if hit is not None and hit.data == data:
        with _OBJECT_MEMO_LOCK:
            current = _OBJECT_MEMO.get(key)
            if current is hit:
                return current
    mod = parse_omf16(data)
    name_index: dict[str, int] = {}
    for index, candidate in enumerate(mod.names):
        name_index.setdefault(candidate, index)
    fixup_items = tuple(sorted(mod.fixups.items()))
    entry = _MemoEntry(
        data=data,
        mod=mod,
        public_offsets=tuple(sorted(set(mod.publics.values()))),
        name_index=name_index,
        fixup_keys=tuple(o for o, _ in fixup_items),
        fixup_items=fixup_items,
        symbol_results=BoundedLRU(
            4 * 1024 * 1024, getsizeof=lambda result: len(result[0]) + 64 * len(result[1]) + 256
        ),
    )
    with _OBJECT_MEMO_LOCK:
        raced = _OBJECT_MEMO.get(key)
    if raced is not None and raced.data == data:
        return raced
    with _OBJECT_MEMO_LOCK:
        # A peer may have published since the compare; prefer an identical
        # bytes object (O(1)) and otherwise store ours.
        raced = _OBJECT_MEMO.get(key)
        if raced is not None and raced.data is data:
            return raced
        _OBJECT_MEMO.pop(key, None)
        _OBJECT_MEMO[key] = entry
        while len(_OBJECT_MEMO) > _OBJECT_MEMO_MAX:
            _OBJECT_MEMO.pop(next(iter(_OBJECT_MEMO)))
    return entry


def omf_symbols(obj_path: str | Path, *, data: bytes | None = None) -> list[str]:
    """Public and named code symbols of an OMF object, in record order.

    *data* is the object's bytes when the caller already read them (the
    matcher reads the magic prefix to dispatch formats); passing it avoids
    a second read, as in :func:`parse_obj_omf16`.

    Raises :class:`Omf16Error` when the object has no decodable code records.
    """
    path = Path(obj_path)
    if data is None:
        data = _read_capped(path)
    mod = _get_memo_entry(path, data).mod
    # ``mod.publics`` is a dict: membership is O(1), so this stays linear.
    return [
        *mod.publics,
        *(name for name in mod.names[: len(mod.code_records)] if name not in mod.publics),
    ]


def parse_obj_omf16(
    obj_path: str | Path,
    symbol: str,
    *,
    data: bytes | None = None,
    external_fixups: dict[int, str] | None = None,
) -> tuple[bytes | None, dict[int, str]]:
    """Extract ``(code_bytes, reloc_offsets)`` for *symbol* from a 16-bit OMF.

    The symbol is matched across compiler conventions (``_name``/``name_``/
    ``name``). See :func:`code_relocs` for the inferred relocation slots.

    *data* is the object's bytes when the caller already read them (the
    matcher reads the magic prefix to dispatch formats); passing it avoids a
    second read.  Either way the decoded module is reused while the bytes are
    unchanged, and both return values are freshly built per call.
    """
    path = Path(obj_path)
    if data is None:
        data = _read_capped(path)
    entry = _get_memo_entry(path, data)
    cached = entry.symbol_results.get(symbol)
    if cached is None:
        code, slots = _match_symbol_entry(entry, symbol)
        if code is not None:
            entry.symbol_results.put(symbol, (code, slots.copy()))
    else:
        code, cached_slots = cached
        slots = cached_slots.copy()
    if external_fixups is not None and code is not None and entry.mod.use32:
        mod = entry.mod
        for candidate in _symbol_candidates(symbol):
            if candidate in mod.publics:
                start = mod.publics[candidate]
                for relative in slots:
                    index = mod.external_fixups.get(start + relative, 0)
                    if 0 < index <= len(mod.externals):
                        external_fixups[relative] = mod.externals[index - 1]
                break
    return code, slots


__all__ = [
    "Omf16Error",
    "Omf16Module",
    "clear_object_memo",
    "code_relocs",
    "is_omf16",
    "omf_imports",
    "omf_symbols",
    "parse_obj_omf16",
    "parse_omf16",
]
