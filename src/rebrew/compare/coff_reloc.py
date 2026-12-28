"""Core matching and relocation handling logic.

Provides byte-level comparison of compiled bytes against target binary bytes
with COFF relocation masking. NumPy lanes go through ``numpy_module`` with a
scalar fallback so forced-probe tests keep the same bits.
"""

from __future__ import annotations

import logging
import struct
import threading
from dataclasses import dataclass
from functools import lru_cache
lazy import hashlib
lazy import os
lazy from collections.abc import Callable, Iterable, Mapping, Sequence
lazy from pathlib import Path
lazy from typing import TYPE_CHECKING, Any, cast

from rebrew.errors import RebrewError
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    binary_fingerprint,
    counted,
    numpy_module,
    preset_module_key,
    resolved_path,
    sha256_file,
)

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig

log = logging.getLogger(__name__)

# IMAGE_REL_I386_* (the historical default reloc table)
_REL_ABSOLUTE = 0x0000
_REL_DIR32 = 0x0006
_REL_REL32 = 0x0014

# R_MIPS_* types the compare path links itself instead of masking.
_R_MIPS_26 = 4
_R_MIPS_HI16 = 5
_R_MIPS_LO16 = 6
_MIPS_ELF_FORMATS = frozenset({"elf-mips", "elf-mipsel"})
_MIPS_LINKED_KINDS = {_R_MIPS_26: "mips26", _R_MIPS_HI16: "mips_hi16", _R_MIPS_LO16: "mips_lo16"}
#: Kind names for :data:`_MIPS_LINKED_KINDS` — a frozenset so per-reloc
#: ``kind in …values()`` / set-literal rebuilds do not allocate on every record.
_MIPS_LINKED_KIND_NAMES = frozenset(_MIPS_LINKED_KINDS.values())
# R_PPC_REL24: ``apply_coff_relocations`` links the 24-bit field, so binding
# evidence and known-binding validation must link it too (a closed kind set;
# ``smart_reloc_compare``'s PPC field-mask arm would otherwise mask a branch
# to the wrong callee under ``check_known_bindings`` and reject a correct
# branch under ``strict``).
_R_PPC_REL24 = 10
_SUPPORTED_LINK_KINDS = frozenset({"abs32", "rel32", "ppc_rel24"}) | _MIPS_LINKED_KIND_NAMES


def _ppc_rel24_expected(word: int, target_va: int, eff_addend: int, pc: int) -> int:
    """The linked ``R_PPC_REL24`` word: opcode/hint/LK bits kept, delta re-filled."""
    delta = (target_va + eff_addend - pc) & 0x03FFFFFC
    return (word & 0xFC000003) | delta


def _ppc_rel24_eff_addend(word: int, record: CoffRelocRecord) -> int:
    """Effective addend of an ``R_PPC_REL24`` record, as ``apply_coff_relocations`` reads it."""
    imm26 = word & 0x03FFFFFC
    inline_addend = (imm26 - 0x04000000) if (imm26 & 0x02000000) else imm26
    return record.addend if record.addend or record.addend_explicit else inline_addend


# GP-, GOT-, literal- and PC-relative fixups that patch an instruction's low 16
# bits: GPREL16, LITERAL, GOT16, PC16, CALL16, GOT_DISP, GOT_PAGE, GOT_OFST,
# GOT_HI16, GOT_LO16, CALL_HI16, CALL_LO16.
_MIPS_IMM16_TYPES = frozenset({7, 8, 9, 10, 11, 19, 20, 21, 22, 23, 30, 31})

# PowerPC record formats: the instruction bits each relocation type writes. A type
# with no field model here is never masked.
_PPC_FORMATS = frozenset({"elf-ppc", "coff-ppc", "macho-ppc"})
_PPC_BRANCH_HINT = 0x00200000  # bit 10, the "y" bit of a conditional branch's BO field

# R_PPC_* (SysV PowerPC ABI; EMB_SDA21 from the EABI).
_R_PPC_NONE = 0
_R_PPC_ADDR32 = 1
_R_PPC_EMB_SDA21 = 109
_PPC_WORD_FIELDS = {
    **dict.fromkeys((2, 10, 18, 23), 0x03FFFFFC),  # ADDR24, REL24, PLTREL24, LOCAL24PC
    **dict.fromkeys((7, 11), 0x0000FFFC),  # ADDR14, REL14
    # The BRTAKEN and BRNTAKEN forms of ADDR14 and REL14 also write the branch hint.
    **dict.fromkeys((8, 9, 12, 13), 0x0000FFFC | _PPC_BRANCH_HINT),
    _R_PPC_EMB_SDA21: 0x001FFFFF,  # rA and the 16-bit displacement
}
# half16 types, whose r_offset addresses the halfword itself: ADDR16, ADDR16_LO,
# _HI, _HA, GOT16, GOT16_LO, _HI, _HA, SDAREL16.
_PPC_HALF16_TYPES = frozenset({3, 4, 5, 6, 14, 15, 16, 17, 32})

# IMAGE_REL_PPC_* (winnt.h): the low byte is the type, the high byte flags.
_COFF_PPC_ADDR32 = 0x0002
_COFF_PPC_NO_PATCH = frozenset({0x00, 0x12})  # ABSOLUTE; PAIR, which carries REFHI's addend
_COFF_PPC_BRANCH_HINT_FLAGS = 0x0600  # BRTAKEN, BRNTAKEN: the linker sets the branch hint
_COFF_PPC_BRANCH14 = frozenset({0x05, 0x07})  # ADDR14, REL14
_COFF_PPC_WORD_FIELDS = {
    **dict.fromkeys((0x03, 0x06), 0x03FFFFFC),  # ADDR24, REL24
    **dict.fromkeys((0x05, 0x07, 0x09), 0x0000FFFC),  # ADDR14, REL14, TOCREL14
    **dict.fromkeys((0x0A, 0x0B), 0xFFFFFFFF),  # ADDR32NB, SECREL
}
# 16-bit immediates, recorded on the instruction or on its low halfword: ADDR16,
# TOCREL16, SECREL16, REFHI, REFLO, SECRELLO, SECRELHI, GPREL.
_COFF_PPC_IMM16_TYPES = frozenset({0x04, 0x08, 0x0F, 0x10, 0x11, 0x13, 0x14, 0x15})

# PPC_RELOC_* (mach-o/ppc/reloc.h). A ``macho-ppc`` record's type is
# ``r_length << 4 | r_type``, as the width of VANILLA, SECTDIFF and BR14 depends on
# r_length. The fields are those cctools ld (ld/ppc_reloc.c) writes at r_address,
# the instruction's offset.
_MACHO_PPC_LONG = 2  # r_length of a 4-byte item
_MACHO_PPC_VANILLA_LONG = _MACHO_PPC_LONG << 4 | 0
_MACHO_PPC_BR14 = 2
_MACHO_PPC_PREDICTED = 3  # r_length of a predicted BR14, whose Y bit ld flips
_MACHO_PPC_WORD_TYPES = frozenset({8, 15})  # SECTDIFF, LOCAL_SECTDIFF
_MACHO_PPC_INSTRUCTION_FIELDS = {
    3: 0x03FFFFFC,  # BR24
    **dict.fromkeys((4, 5, 6, 10, 11, 12), 0x0000FFFF),  # HI16, LO16, HA16 and _SECTDIFF forms
    **dict.fromkeys((7, 14), 0x0000FFFC),  # LO14, LO14_SECTDIFF
}

# A conflicting identity is present but cannot resolve to a native address.
AMBIGUOUS_VA = -1

# Each table maps relocation types to their patch arithmetic. ``abs32``
# adds the target VA and addend, ``rel32`` also subtracts the PC, and
# ``none`` denotes an entry with no patch or symbol. Applying an unsupported
# relocation raises NotImplementedError. Tolerant comparison may mask it.
_RELOC_TABLES: dict[str, dict[int, str]] = {
    "coff-i386": {_REL_ABSOLUTE: "none", _REL_DIR32: "abs32", _REL_REL32: "rel32"},
    "elf-mips": {
        2: "abs32",  # R_MIPS_32
        3: "rel32",  # R_MIPS_REL32
        4: "mips26",  # R_MIPS_26 (jump/jal 26-bit instr_index)
        5: "mips_hi16",  # R_MIPS_HI16 (high 16 bits, paired with next LO16)
        6: "mips_lo16",  # R_MIPS_LO16 (low 16 bits, signed)
        # GOT16/CALL16 (O32 GOT calling convention) stay outside the table:
        # smart_reloc_compare masks types absent from the table, while
        # apply_coff_relocations raises NotImplementedError for them.
    },
    "elf-ppc": {
        1: "abs32",  # R_PPC_ADDR32
        10: "ppc_rel24",  # R_PPC_REL24 (24-bit word-aligned PC-relative branch)
    },
    # i386 ELF is REL: the addend is the slot's own bytes, and a PC-relative
    # one already holds the -4 to the next instruction (:func:`_rel32_pc_bias`).
    "elf-i386": {
        1: "abs32",  # R_386_32
        2: "rel32",  # R_386_PC32
        4: "rel32",  # R_386_PLT32 (a call, linked statically to the function)
    },
    # ARM32 ELF (AAELF32): only literal-pool R_ARM_ABS32 is a flat 32-bit
    # pointer. Encoded instruction relocations (R_ARM_THM_CALL, R_ARM_CALL,
    # R_ARM_JUMP24, R_ARM_THM_JUMP24, R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVT_ABS,
    # etc.) stay outside the table so smart_reloc_compare masks their slot
    # instead of feeding split-immediate / branch instruction words into x86
    # _validate_dir32 (where (actual - addend) can collide with catalog_vas).
    "elf-arm": {
        0: "none",  # R_ARM_NONE
        2: "abs32",  # R_ARM_ABS32
        40: "none",  # R_ARM_V4BX (interworking marker, no address patch)
    },
}
_RELOC_TABLES["elf-mipsel"] = _RELOC_TABLES["elf-mips"]
_RELOC_TABLES["elf-armeb"] = _RELOC_TABLES["elf-arm"]

_ARM_FORMATS = frozenset({"elf-arm", "elf-armeb"})
_OWN_EVIDENCE_FORMATS = frozenset({"elf-i386", "elf-ppc"}) | _ARM_FORMATS
_OWN_SMART_FORMATS = frozenset({"elf-i386", "omf-i386"}) | _ARM_FORMATS
_ARM_MOV_FIELDS = {
    1: 0x00FFFFFF,  # R_ARM_PC24 (ARM b/bl imm24)
    3: 0xFFFFFFFF,  # R_ARM_REL32 (32-bit PC-relative data slot)
    10: 0x3FFF07FF,  # R_ARM_THM_CALL (Thumb-2 bl/blx: hw1 S:imm10, hw2 J1:bl/blx:J2:imm11)
    24: 0xFFFFFFFF,  # R_ARM_GOTOFF32
    25: 0xFFFFFFFF,  # R_ARM_BASE_PREL
    26: 0xFFFFFFFF,  # R_ARM_GOT_BREL
    27: 0x00FFFFFF,  # R_ARM_PLT32 (ARM bl imm24)
    28: 0x01FFFFFF,  # R_ARM_CALL (ARM bl/blx imm24 + H)
    29: 0x00FFFFFF,  # R_ARM_JUMP24 (ARM b imm24)
    30: 0x2FFF07FF,  # R_ARM_THM_JUMP24 (Thumb-2 b.w: hw1 S:imm10, hw2 J1:J2:imm11)
    38: 0xFFFFFFFF,  # R_ARM_TARGET1 (32-bit init_array/data slot)
    42: 0x7FFFFFFF,  # R_ARM_PREL31 (31-bit PC-relative .ARM.exidx slot)
    43: 0x000F0FFF,  # R_ARM_MOVW_ABS_NC
    44: 0x000F0FFF,  # R_ARM_MOVT_ABS
    45: 0x000F0FFF,  # R_ARM_MOVW_PREL_NC
    46: 0x000F0FFF,  # R_ARM_MOVT_PREL
    47: 0x70FF040F,  # R_ARM_THM_MOVW_ABS_NC
    48: 0x70FF040F,  # R_ARM_THM_MOVT_ABS
    49: 0x70FF040F,  # R_ARM_THM_MOVW_PREL_NC
    50: 0x70FF040F,  # R_ARM_THM_MOVT_PREL
    51: 0x2FFF043F,  # R_ARM_THM_JUMP19 (Thumb-2 conditional b<cc>.w)
    104: 0xFFFFFFFF,  # R_ARM_TLS_GD32
    105: 0xFFFFFFFF,  # R_ARM_TLS_LDM32
    106: 0xFFFFFFFF,  # R_ARM_TLS_LDO32
    107: 0xFFFFFFFF,  # R_ARM_TLS_IE32
    108: 0xFFFFFFFF,  # R_ARM_TLS_LE32
}
_ARM_THM16_FIELDS = {
    102: 0x07FF,  # R_ARM_THM_JUMP11 (16-bit Thumb unconditional b.n imm11)
    103: 0x00FF,  # R_ARM_THM_JUMP8 (16-bit Thumb conditional b<cc>.n imm8)
}


# Addend-slot byte order per table. COFF/i386 is little-endian; the MIPS and
# PowerPC ELF objects are big-endian (IDO/N64 default, see
# binary_loader.endian_mode_bits). The table fixes the byte order: an R_MIPS_32
# addend read little-endian patches byte-reversed and silently mislinks.
_RELOC_BYTE_ORDER: dict[str, str] = {
    "coff-i386": "little",
    "elf-i386": "little",
    "elf-arm": "little",
    "elf-armeb": "big",
    "elf-mips": "big",
    "elf-mipsel": "little",
    "elf-ppc": "big",
    "coff-ppc": "big",
    "macho-ppc": "big",
}


_U16_LE = struct.Struct("<H")
_U32_LE = struct.Struct("<I")
_U32_BE = struct.Struct(">I")


_RELOC_TABLES["omf-i386"] = _RELOC_TABLES["coff-i386"]


def _reloc_struct(reloc_table: str) -> struct.Struct:
    """Precompiled 4-byte uint32 struct for *reloc_table*'s relocation slots."""
    return _U32_LE if _RELOC_BYTE_ORDER.get(reloc_table, "little") == "little" else _U32_BE


def _rel32_pc_bias(reloc_table: str) -> int:
    """Bytes past a PC-relative slot its value is measured from: COFF's REL32 counts from
    the end of the 4-byte field; ELF's ``R_386_PC32`` from the field, the -4 in its addend."""
    return 0 if reloc_table == "elf-i386" else 4


@dataclass(frozen=True, slots=True)
class CoffRelocRecord:
    """One relocation entry with its format's type preserved."""

    offset: int  # byte offset inside the function's .text slice
    # IMAGE_REL_I386_* (0x06=DIR32, 0x14=REL32) or IMAGE_REL_PPC_*, an ELF MIPS or
    # PowerPC type, or for macho-ppc ``r_length << 4 | r_type``
    type: int
    symbol: str  # target symbol name (with leading underscore on MSVC)
    format: str = "coff-i386"
    addend: int = 0
    #: True when *addend* is an explicit RELA addend (0 is a real addend, not
    #: "read the inline field"); False for REL records whose addend lives in
    #: the slot bytes. Parsers for RELA formats set it; hand-built REL records
    #: keep the inline fallback.
    addend_explicit: bool = False
    local_offset: int | None = None
    #: Slot width in bytes when the format carries narrower-than-pointer
    #: fixups (ELF reloc.size); 0 means the consumer's default width.
    width: int = 0
    thumb: bool = False  # The relocation names an ELF Thumb function.


def object_relocation_digest(records: Sequence[CoffRelocRecord]) -> str:
    """Hash typed relocations, retaining the order used to pair MIPS fixups."""
    fields = [
        (
            rec.offset,
            rec.format,
            rec.type,
            rec.symbol,
            rec.addend,
            rec.addend_explicit,
            rec.local_offset is not None,
            rec.local_offset or 0,
            rec.width,
            rec.thumb,
        )
        for rec in records
    ]
    if not any(rec.format in _MIPS_ELF_FORMATS for rec in records):
        fields.sort()
    return hashlib.sha256(repr(fields).encode("utf-8", errors="surrogateescape")).hexdigest()


_RELOC_ALIGNMENT = 4


def _ppc_field(rec: CoffRelocRecord) -> tuple[int, int] | None:
    """The offset of the 4-byte word a PowerPC record writes and the bits it writes
    there, or None when the type has no field model."""
    # A negative offset satisfies Python's ``%`` alignment tests
    # (-2 % 2 == 0, -4 % 4 == 0) and ``& ~3`` stays negative, so a
    # corrupt record would carry a negative slot downstream instead of
    # reading as unaligned/invalid at its own offset.
    if rec.offset < 0:
        return None
    if rec.format == "elf-ppc":
        if rec.type in _PPC_HALF16_TYPES:
            if rec.offset % 2:
                return None
            return rec.offset & ~3, 0xFFFF if rec.offset % 4 else 0xFFFF0000
        field = _PPC_WORD_FIELDS.get(rec.type)
        # binutils (elf32-ppc.c) reads an EMB_SDA21 instruction at r_offset & ~3:
        # producers put it on the instruction or on its displacement halfword.
        if field is not None and rec.type == _R_PPC_EMB_SDA21:
            return rec.offset & ~3, field
    elif rec.format == "coff-ppc":
        kind = rec.type & 0xFF
        if kind in _COFF_PPC_IMM16_TYPES:
            return (rec.offset & ~3, 0xFFFF) if rec.offset % 2 == 0 else None
        field = _COFF_PPC_WORD_FIELDS.get(kind)
        if (
            field is not None
            and kind in _COFF_PPC_BRANCH14
            and rec.type & _COFF_PPC_BRANCH_HINT_FLAGS
        ):
            field |= _PPC_BRANCH_HINT
    elif rec.format == "macho-ppc":
        r_length, r_type = rec.type >> 4, rec.type & 0xF
        if r_type == _MACHO_PPC_BR14:
            field = 0x0000FFFC | (_PPC_BRANCH_HINT if r_length == _MACHO_PPC_PREDICTED else 0)
        elif r_type in _MACHO_PPC_WORD_TYPES:
            field = 0xFFFFFFFF if r_length == _MACHO_PPC_LONG else None
        else:
            field = _MACHO_PPC_INSTRUCTION_FIELDS.get(r_type)
    else:
        return None
    return (rec.offset, field) if field is not None and rec.offset % 4 == 0 else None


_PPC_ABS32: frozenset[tuple[str, int]] = frozenset(
    {
        ("elf-ppc", _R_PPC_ADDR32),
        ("coff-ppc", _COFF_PPC_ADDR32),
        ("macho-ppc", _MACHO_PPC_VANILLA_LONG),
    }
)


def _ppc_no_patch(rec: CoffRelocRecord) -> bool:
    """True for a PowerPC record that writes nothing (R_PPC_NONE, ABSOLUTE, PAIR)."""
    return (rec.format == "elf-ppc" and rec.type == _R_PPC_NONE) or (
        rec.format == "coff-ppc" and rec.type & 0xFF in _COFF_PPC_NO_PATCH
    )


def _record_slot(rec: CoffRelocRecord) -> int:
    """Offset of the 4-byte window the comparison masks for *rec*."""
    field = _ppc_field(rec)
    return rec.offset if field is None else field[0]


# Accepted coff_relocs shapes for smart_reloc_compare
RelocInput = list[int] | dict[int, str] | Sequence[CoffRelocRecord] | None


# Fail-closed sentinel from build_name_to_va when the global/function scan
# fails: test/verify must not mask typed/dict relocs without a VA map, or
# wrong-callee calls report RELOC. A partial map still validates what it
# knows; only a total scan failure raises.
class CatalogScanError(RebrewError, Exception):
    """Raised when the global/function scan fails to build the VA map."""


class UnresolvedSymbolError(RebrewError, Exception):
    """Raised when a relocation references a symbol with no VA in the catalog.

    ``symbol`` names the reference that could not be resolved, so a consumer
    fixing a catalog does not have to parse it back out of the message.
    """

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "symbol")

    def __init__(self, symbol: str) -> None:
        super().__init__(symbol)
        self.symbol = symbol


def _stripped_index(by_name: dict[str, int]) -> dict[str, int]:
    """``name.lstrip("_") -> va`` for *by_name*; skip empty stripped keys."""
    by_stripped: dict[str, int] = {}
    for name, va in by_name.items():
        stripped = name.lstrip("_")
        if stripped:
            by_stripped[stripped] = va
    return by_stripped


def _resolver_from_indexes(
    by_name: dict[str, int],
    by_stripped: dict[str, int],
    data_by_name: dict[str, int],
    data_by_stripped: dict[str, int],
    extra_data_by_name: dict[str, int] | None = None,
    extra_data_by_stripped: dict[str, int] | None = None,
) -> Callable[[str], int | None]:
    """Symbol → VA lookup over prebuilt indexes (see :func:`build_symbol_resolver`)."""

    def resolve(symbol: str) -> int | None:
        # Functions win over data labels; within each, the exact spelling
        # beats the leading-underscore-stripped form (same precedence as
        # _resolve_exact_then_stripped, so test/verify and round-trip agree).
        va = _resolve_exact_then_stripped(by_name, symbol)
        if va is not None:
            return va if va != AMBIGUOUS_VA else None
        va = _resolve_exact_then_stripped(data_by_name, symbol)
        if va is not None:
            return va if va != AMBIGUOUS_VA else None
        if extra_data_by_name is not None:
            va = _resolve_exact_then_stripped(extra_data_by_name, symbol)
            if va is not None:
                return va if va != AMBIGUOUS_VA else None
        # Names indexed only under a stripped spelling (MSVC adds a second
        # leading underscore for some __cdecl variants) are a last resort.
        stripped = symbol.lstrip("_")
        if stripped in by_stripped:
            return by_stripped[stripped] if by_stripped[stripped] != AMBIGUOUS_VA else None
        if stripped in data_by_stripped:
            return (
                data_by_stripped[stripped] if data_by_stripped[stripped] != AMBIGUOUS_VA else None
            )
        if extra_data_by_stripped is not None and stripped in extra_data_by_stripped:
            return (
                extra_data_by_stripped[stripped]
                if extra_data_by_stripped[stripped] != AMBIGUOUS_VA
                else None
            )
        return None

    return resolve


def build_symbol_resolver(
    funcs_by_va: dict[int, str],
    data_by_name: dict[str, int],
    *,
    extra_data_by_name: dict[str, int] | None = None,
) -> Callable[[str], int | None]:
    """Compose a symbol → VA resolver from the function catalog + data metadata.

    Function names win on collision: a data label can never shadow a function
    name (caught in lint elsewhere). MSVC-style leading underscores in the
    caller's query are stripped on lookup.

    *extra_data_by_name* (round-trip's per-function string symbols) is consulted
    after *data_by_name* and before the stripped-form fallback, so callers need
    not copy-merge it into *data_by_name* once per function.
    """
    by_name = {name: va for va, name in funcs_by_va.items()}
    # Also index the leading-underscore-stripped form (MSVC prefixes __cdecl
    # names with `_`; `__ftol` is `___ftol` in COFF). Skip empty keys, which
    # would collide with bare-underscore symbols.
    return _resolver_from_indexes(
        by_name,
        _stripped_index(by_name),
        data_by_name,
        _stripped_index(data_by_name),
        extra_data_by_name,
        _stripped_index(extra_data_by_name) if extra_data_by_name is not None else None,
    )


def build_symbol_resolver_with_extras(
    funcs_by_va: dict[int, str], data_by_name: dict[str, int]
) -> Callable[[dict[str, int]], Callable[[str], int | None]]:
    """Bind catalog indexes once; each call adds one per-function extra map.

    Round-trip rebuilds a resolver per function whose only varying part is a
    small string-symbol map, so indexing the whole catalog per call was pure
    overhead.  The returned factory indexes only *extra_data_by_name*.
    """
    by_name = {name: va for va, name in funcs_by_va.items()}
    by_stripped = _stripped_index(by_name)
    data_by_stripped = _stripped_index(data_by_name)

    def factory(extra_data_by_name: dict[str, int]) -> Callable[[str], int | None]:
        return _resolver_from_indexes(
            by_name,
            by_stripped,
            data_by_name,
            data_by_stripped,
            extra_data_by_name,
            _stripped_index(extra_data_by_name),
        )

    return factory


# Mask set per (binary identity, configured thunks), a whole-run constant the
# batch paths request per function. The stat-fingerprint key keeps a rebuilt
# binary off stale entries; ``lru_cache`` is thread-safe and holds 16 entries.
_IAT_REGION_CACHE_MAX = 16

# Memo for the fingerprint itself: a fresh binary's fingerprint
# embeds a whole-file SHA-256 (``binary_fingerprint``'s racy-stat lane), and
# batch paths call ``build_iat_region`` per candidate only for the cache key.
# Entries are keyed by the cheap stat identity (mtime, size, inode, ctime),
# so a rewrite that changes any of them misses and re-fingerprints; only an
# equal-stat rewrite could serve a stale hash, which is exactly the racy
# case the embedded hash guards.  That residual is bounded by re-checking
# the cheap identity on every call (no stale hit across a detected change).
# Bounded LRU (not one slot): alternating targets in one batch must not
# evict each other's fingerprint and re-hash a whole binary per candidate.
_IAT_FINGERPRINT_LOCK = threading.Lock()
_IAT_FINGERPRINT_CACHE_MAX = 16
_iat_fingerprint_cache: dict[tuple[tuple[int, int, int, int], str], str] = {}


def _binary_fingerprint_cached(binary: str) -> str:
    """``binary_fingerprint(binary)`` without re-hashing an unchanged file.

    Keyed by ``(mtime_ns, size, inode, ctime_ns)`` as spelled by *binary*;
    a miss delegates verbatim (including the racy-stat content hash), so the
    result is byte-identical to the unmemoized call whenever the stat
    identity is unchanged between the two calls.
    """
    try:
        st = Path(binary).stat()
    except OSError:
        return binary_fingerprint(binary)
    identity = (st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    key = (identity, binary)
    with _IAT_FINGERPRINT_LOCK:
        hit = _iat_fingerprint_cache.pop(key, None)
        if hit is not None:
            _iat_fingerprint_cache[key] = hit
            return hit
    fingerprint = binary_fingerprint(binary)
    with _IAT_FINGERPRINT_LOCK:
        _iat_fingerprint_cache[key] = fingerprint
        while len(_iat_fingerprint_cache) > _IAT_FINGERPRINT_CACHE_MAX:
            _iat_fingerprint_cache.pop(next(iter(_iat_fingerprint_cache)))
    return fingerprint


@lru_cache(maxsize=_IAT_REGION_CACHE_MAX)
def _iat_region(binary: str, thunks: tuple[int, ...], _fingerprint: str) -> frozenset[int]:
    """Import-related slot VAs for one binary identity and thunk set."""
    region: set[int] = set()
    if Path(binary).exists():
        # Configured jmp-stub trampolines first (works even without LIEF).
        region.update(thunks)
        from rebrew.formats.binary_loader import iat_slot_vas

        region |= iat_slot_vas(binary)
    return frozenset(region)


def build_iat_region(cfg: ProjectConfig) -> frozenset[int]:
    """Return the set of import-related slot VAs to mask in comparisons.

    Used by :func:`smart_reloc_compare` to mask DIR32 slots whose target
    value lands in a linker-filled pointer region:

    - the PE **import-address table** (``imp.iat_address``), and
    - configured ``iat_thunks`` (jmp-stub trampolines, e.g.
      ``ff 25 <addr>`` in ``.text``) — a function calling *through* a stub
      dereferences the stub address, not the IAT slot.

    The policy permits name-to-VA discrepancies for import slots, such as
    swapped ordinal imports. If the binary exists but supplies no IAT slots,
    configured thunks still participate. With no binary, return an empty
    frozenset. The immutable result is shared across comparisons and keyed by
    the binary's stat fingerprint and the configured thunks.
    """
    binary = getattr(cfg, "target_binary", None)
    if not binary:
        return frozenset()
    thunks = tuple(
        # type() rejects bool: isinstance(True, int) would mask VA 1 as an IAT thunk.
        (va & 0xFFFFFFFF)
        for va in (getattr(cfg, "iat_thunks", None) or [])
        if type(va) is int
    )
    return _iat_region(str(binary), thunks, _binary_fingerprint_cached(str(binary)))


_ANNOTATION_FACT_FIELDS = ("va", "name", "symbol", "module", "kind", "filepath", "line")


def _annotation_from_fact(row: dict[str, Any]) -> Any:
    """Rebuild a source binding from an annotation fact row."""
    from rebrew.metadata.bindings import SourceBinding

    va = row.get("va")
    if isinstance(va, bool) or not isinstance(va, int):
        raise ValueError("name-map annotation fact has a non-integer VA")
    line = row.get("line") or 0
    if isinstance(line, bool) or not isinstance(line, int):
        raise ValueError("name-map annotation fact has a non-integer line")
    return SourceBinding(
        va=va,
        name=str(row.get("name") or ""),
        symbol=str(row.get("symbol") or ""),
        module=str(row.get("module") or ""),
        kind=str(row.get("kind") or ""),
        filepath=str(row.get("filepath") or ""),
        line=line,
    )


def build_name_to_va(
    cfg: ProjectConfig,
    *,
    annotations: Sequence[Any] | None = None,
    scan_facts: dict[str, dict[str, Any]] | None = None,
    scan_facts_out: dict[str, dict[str, Any]] | None = None,
    annotation_facts: dict[str, list[dict[str, Any]]] | None = None,
    annotation_facts_out: dict[str, list[dict[str, Any]]] | None = None,
) -> dict[str, int]:
    """Build a symbol-name → VA map from globals AND the function catalog.

    Shared by ``rebrew test`` and ``rebrew verify`` so both paths apply the
    same DIR32 absolute-address and REL32 callee checks.  Includes exported
    symbols, annotated functions, scanned globals, and data metadata.
    Without the function half, REL32 callee validation would miss every call
    target and mask wrong-function calls as valid RELOC.

    When *annotations* is provided (the list already returned by
    ``scan_reversed_dir``), the function-name half is filled from that list
    instead of re-walking and re-parsing every source. Verify's prepare
    pass already paid that cost once.

    *scan_facts* and *annotation_facts* are per-file parse records from an
    earlier call. Paths present there are not read again. The merge still
    visits every file, and the ``*_out`` dicts receive the records this call
    used. This function does not write a cache file.

    :raises CatalogScanError: the scan failed. Callers must fail closed
        (no reloc masking without validation) and must not mask on an empty map.
    """
    name_to_va: dict[str, int] = {}
    try:
        from rebrew.config import target_module
        from rebrew.data.scan import scan_globals

        # Scope every symbol-to-VA pair to the active target's module. A shared
        # source can bind the same symbol to a different address in each binary.
        # In guild-rebrew round 1292, unscoped reads resolved GOLDTL's log tables
        # to SERVER addresses beginning at 0x10027078.
        active_module = target_module(cfg)

        scan = scan_globals(
            cfg.reversed_dir,
            cfg,
            record_roles=False,
            # Names already stored do not need another C parse. An address
            # the store does not name still parses, so a new anchor is kept.
            declarations=False,
            fact_cache=scan_facts,
            facts_out=scan_facts_out,
        )
        for name, glob in scan.globals.items():
            if glob.has_address:
                name_to_va[name] = glob.va
        # scan_globals reads only .c sources; rebrew-data.toml holds the
        # authoritative name↔VA pairs, without which DIR32 validation no-ops.
        from rebrew.metadata.data import load_data_metadata
        from rebrew.metadata.functions import FUNCTION_IDENTITY_FIELDS, load_metadata

        metadata_dir = cfg.metadata_dir
        meta = load_data_metadata(metadata_dir, deepcopy=False)
        functions = load_metadata(metadata_dir, deepcopy=False, slim=True)
        active_module_key = preset_module_key(active_module) if active_module else ""
        for (_module, va), entry in meta.items():
            if active_module_key and _module and preset_module_key(_module) != active_module_key:
                continue
            for field in ("name", "link_symbol"):
                name = entry.get(field, "")
                # type() rejects bool: isinstance(True, int) would map a name to VA 1.
                if isinstance(name, str) and name and type(va) is int:
                    name_to_va[name] = va

        # Exported symbols + annotated function names, needed by REL32 callee
        # validation; without them wrong-function calls mask as RELOC.
        name_to_va.update(
            {
                name: va
                for va, name in (getattr(cfg, "dll_exports", None) or {}).items()
                if isinstance(name, str) and name and type(va) is int
            }
        )
        from rebrew.function_providers import compiled_source_annotations, select_source_bindings

        if annotations is None:
            from rebrew.metadata.bindings import iter_source_bindings

            sources = list(iter_sources(cfg.reversed_dir, cfg))
            annotations = []
            if annotation_facts is None and annotation_facts_out is None:
                for _path, rows in iter_source_bindings(
                    sources,
                    target=active_module,
                    base_dir=cfg.reversed_dir,
                    metadata_dir=metadata_dir,
                    project_root=getattr(cfg, "root", None),
                    inventory_only=True,
                    function_entries=functions,
                    include_evidence=False,
                    include_data=False,
                ):
                    annotations.extend(rows)
            else:
                uncached_sources: list[Path] = []
                uncached_keys: dict[Path, str] = {}
                for path in sources:
                    try:
                        fact_key = str(resolved_path(path))
                    except OSError:
                        fact_key = str(path)
                    cached_rows = (
                        annotation_facts.get(fact_key) if annotation_facts is not None else None
                    )
                    if isinstance(cached_rows, list) and all(
                        isinstance(row, dict) for row in cached_rows
                    ):
                        annotations.extend(_annotation_from_fact(row) for row in cached_rows)
                        if annotation_facts_out is not None:
                            annotation_facts_out[fact_key] = cached_rows
                    else:
                        uncached_sources.append(path)
                        uncached_keys[path] = fact_key
                if uncached_sources:
                    loaded_by_path: dict[Path, list[Any]] = dict(
                        iter_source_bindings(
                            uncached_sources,
                            target=active_module,
                            base_dir=cfg.reversed_dir,
                            metadata_dir=metadata_dir,
                            project_root=getattr(cfg, "root", None),
                            inventory_only=True,
                            function_entries=functions,
                            include_evidence=False,
                            include_data=False,
                        )
                    )
                    for path in uncached_sources:
                        rows = loaded_by_path.get(path, [])
                        annotations.extend(rows)
                        if annotation_facts_out is not None:
                            annotation_facts_out[uncached_keys[path]] = [
                                {name: getattr(ann, name) for name in _ANNOTATION_FACT_FIELDS}
                                for ann in rows
                            ]
            # Include compiled-source rows from rebrew-functions.toml (e.g. .cpp
            # TUs when cfg.source_ext is ".c", matching scan_reversed_dir in
            # `rebrew verify` and `rebrew test --all`).
            seen_vas = {ann.va for ann in annotations if getattr(ann, "va", None) is not None}
            annotations.extend(
                compiled_source_annotations(
                    cfg,
                    metadata=functions,
                    include_evidence=False,
                    skip_vas=seen_vas,
                )
            )
        selected, _duplicates = select_source_bindings(cfg, annotations)
        ambiguous_names: set[str] = set()
        for ann in selected:
            # Library identifications can have swapped attribution names;
            # provider selection does not establish a trusted native callee.
            if getattr(ann, "kind", "") == "LIBRARY":
                continue
            ann_name = getattr(ann, "name", None)
            ann_va = getattr(ann, "va", None)
            if isinstance(ann_name, str) and ann_name and isinstance(ann_va, int):
                prev_va = name_to_va.get(ann_name)
                if prev_va is not None and prev_va != ann_va:
                    ambiguous_names.add(ann_name)
                else:
                    name_to_va[ann_name] = ann_va
                ann_sym = getattr(ann, "symbol", "")
                if ann_sym and ann_sym != ann_name:
                    prev_sym_va = name_to_va.get(ann_sym)
                    if prev_sym_va is not None and prev_sym_va != ann_va:
                        ambiguous_names.add(ann_sym)
                    else:
                        name_to_va[ann_sym] = ann_va
        if ambiguous_names:
            ambiguous_keys: set[str] = set()
            for name in ambiguous_names:
                c_name = c_name_from_symbol(name)
                for spelling in (name, c_name, name.lstrip("_"), c_name.lstrip("_")):
                    if spelling:
                        ambiguous_keys.add(spelling)
            for name in tuple(name_to_va):
                c_name = (
                    c_name_from_symbol(name) if name and (name[0] == "_" or "@" in name) else name
                )
                if (
                    name in ambiguous_keys
                    or c_name in ambiguous_keys
                    or name.lstrip("_") in ambiguous_keys
                    or c_name.lstrip("_") in ambiguous_keys
                ):
                    name_to_va[name] = AMBIGUOUS_VA
            for name in ambiguous_keys:
                name_to_va[name] = AMBIGUOUS_VA
        # Only explicit, binary-bound full-object reviews establish library names.
        from rebrew.metadata.native_identity import validate_native_identity

        pending = []
        native_binary_hash: str | None = None
        for (owner, va), entry in functions.items():
            if (
                entry.get("kind") != "LIBRARY"
                or not entry.get("native_identity")
                or preset_module_key(owner) != active_module_key
            ):
                continue
            receipt = validate_native_identity(entry["native_identity"])
            if native_binary_hash is None:
                native_binary_hash = sha256_file(Path(cfg.target_binary))
            claim = {k: entry[k] for k in FUNCTION_IDENTITY_FIELDS if k in entry}
            if (
                receipt["binary_hash"] == native_binary_hash
                and receipt["size"] == entry.get("size")
                and receipt["claim"] == claim
            ):
                pending.append((va, receipt))
        # Reject conflicting reviewed names, including ambiguous aliases.
        claimed: dict[str, set[int]] = {}
        for va, receipt in pending:
            claimed.setdefault(receipt["symbol"], set()).add(va)
        while pending:
            remaining = []
            for va, receipt in pending:
                name = receipt["symbol"]
                if len(claimed[name]) != 1 or (name in name_to_va and name_to_va[name] != va):
                    continue
                if all(name_to_va.get(k) == value for k, value in receipt["bindings"].items()):
                    name_to_va[name] = va
                else:
                    remaining.append((va, receipt))
            if len(remaining) == len(pending):
                break
            pending = remaining
    except (ImportError, OSError, ValueError, KeyError, AttributeError) as exc:
        # Fail closed: callers cannot tell a scan failure from "nothing to
        # validate", so verify/test would skip reloc validation and report
        # wrong-callee calls as RELOC. Raise instead.
        detail = str(exc)
        if root := getattr(cfg, "root", None):
            detail = detail.replace(str(root) + os.sep, "")
        raise CatalogScanError(
            f"global/function scan failed, reloc validation unavailable: {detail}"
        ) from exc
    return name_to_va


_NAME_MAP_CACHE_FILENAME = "name_to_va_cache.json"
_NAME_MAP_SIDECAR_FILENAME = "name_to_va_cache.map.msgpack"
_NAME_MAP_CACHE_VERSION = 4


def _feed_hash(hasher: Any, text: str) -> None:
    hasher.update(text.encode("utf-8", "surrogateescape"))
    hasher.update(b"\n")


def load_cached_name_map(cfg: ProjectConfig) -> dict[str, int]:
    """Return the active target's name-to-VA map using the compact disk cache.

    Checks ``.rebrew/name_to_va_cache.map.msgpack`` first, then the header of
    ``.rebrew/name_to_va_cache.json`` (skipping ``files`` in C via ``msgspec``).
    Falls back to :func:`build_name_to_va` on any miss or error so callers
    remain exact without writing the full cache when invoked read-only.
    """
    import hashlib

    import msgspec

    from rebrew.config import METADATA_FILENAME, target_module
    from rebrew.metadata.data import DATA_METADATA_FILENAME, metadata_store
    from rebrew.source.discovery import iter_sources_and_headers, source_exts

    class _Head(msgspec.Struct):
        version: int = -1
        key: str = ""
        map: dict[str, int] | None = None

    try:
        exports = getattr(cfg, "dll_exports", None) or {}
        export_pairs = tuple(
            sorted(
                (va, name)
                for va, name in exports.items()
                if isinstance(name, str) and name and type(va) is int
            )
        )
        raw_modules = getattr(cfg, "target_modules", None) or ()
        modules = tuple(sorted(str(module) for module in raw_modules))
        binary = getattr(cfg, "target_binary", None)
        metadata_dir = Path(cfg.metadata_dir)
        id_hasher = hashlib.sha256()
        _feed_hash(id_hasher, f"v {_NAME_MAP_CACHE_VERSION}")
        _feed_hash(id_hasher, f"module {preset_module_key(target_module(cfg))}")
        _feed_hash(id_hasher, f"modules {modules!r}")
        _feed_hash(id_hasher, f"exports {export_pairs!r}")
        _feed_hash(id_hasher, f"exts {tuple(source_exts(cfg))!r}")
        _feed_hash(id_hasher, f"root {cfg.root}")
        _feed_hash(id_hasher, f"reversed {cfg.reversed_dir}")
        _feed_hash(id_hasher, f"metadata {metadata_dir}")
        _feed_hash(id_hasher, f"shared {getattr(cfg, 'shared_dir', '') or ''}")
        _feed_hash(id_hasher, f"binary {_binary_fingerprint_cached(str(binary)) if binary else ''}")
        _feed_hash(
            id_hasher,
            f"functions {metadata_store(metadata_dir / METADATA_FILENAME).fingerprint()!r}",
        )
        _feed_hash(
            id_hasher,
            f"data {metadata_store(metadata_dir / DATA_METADATA_FILENAME).fingerprint()!r}",
        )
        identity = id_hasher.hexdigest()
        tokens: dict[str, list[int] | None] = {}
        import stat as _stat

        for path in iter_sources_and_headers(Path(cfg.reversed_dir), cfg):
            try:
                lst = os.lstat(path)
            except OSError:
                tokens[str(path)] = None
                continue
            if _stat.S_ISLNK(lst.st_mode):
                try:
                    tkey = str(resolved_path(path))
                except OSError:
                    tkey = str(path)
                try:
                    st = path.stat()
                except OSError:
                    tokens[tkey] = None
                else:
                    tokens[tkey] = [st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns]
            else:
                tokens[str(path)] = [lst.st_mtime_ns, lst.st_size, lst.st_ino, lst.st_ctime_ns]
        key_hasher = hashlib.sha256()
        _feed_hash(key_hasher, identity)
        for path_str in sorted(tokens):
            _feed_hash(key_hasher, f"{path_str} {tokens[path_str]!r}")
        key = key_hasher.hexdigest()
    except OSError, ValueError, KeyError, AttributeError, TypeError:
        return build_name_to_va(cfg)

    cache_dir = Path(cfg.root) / ".rebrew"
    for candidate, is_msgpack in (
        (cache_dir / _NAME_MAP_SIDECAR_FILENAME, True),
        (cache_dir / _NAME_MAP_CACHE_FILENAME, False),
    ):
        try:
            raw = candidate.read_bytes()
            head = (
                msgspec.msgpack.decode(raw, type=_Head)
                if is_msgpack
                else msgspec.json.decode(raw, type=_Head)
            )
        except OSError, ValueError, TypeError, msgspec.DecodeError:
            continue
        if (
            head.version == _NAME_MAP_CACHE_VERSION
            and head.key == key
            and type(head.map) is dict
            and all(type(k) is str and type(v) is int for k, v in head.map.items())
        ):
            return dict(head.map)
    return build_name_to_va(cfg)


def apply_coff_relocations(
    text: bytes,
    relocs: list[CoffRelocRecord],
    resolve_va: Callable[[str], int | None],
    *,
    section_va: int,
    reloc_table: str = "coff-i386",
) -> bytes:
    """Apply COFF relocations to a .text byte blob.

    For each relocation, read the addend at ``relocs[i].offset``, resolve the
    target VA via ``resolve_va(symbol)``, compute the patched value per the
    relocation type, and write it back in *reloc_table*'s byte order. A MIPS
    ``R_MIPS_26``/``HI16``/``LO16`` or Xtensa record with ``local_offset`` targets
    ``section_va + local_offset`` instead of a name.

    :param text: Raw bytes for a single function as compiled.
    :param relocs: Relocation records from ``parse_obj_relocs_full``.
    :param resolve_va: Callable mapping symbol → absolute VA (None if unknown).
    :param section_va: VA of the function's start (used for REL32 PC-relative arithmetic).
    :param reloc_table: Which relocation-type table decodes ``coff-i386``
        records; it also fixes the byte order of their addend slots. A
        record of another format decodes by that format's table and byte
        order; a format with no table (``coff-ppc``, ``macho-ppc``) applies
        nothing and raises.

    :raises UnresolvedSymbolError: Symbol not in the catalog.
    :raises NotImplementedError: Unsupported relocation type.
    """
    buf = bytearray(text)
    # One HI16→LO16 index for the whole apply: built lazily on the first MIPS
    # record so x86/ARM/PPC objects skip the backward scan and list allocation.
    buf_len = len(buf)
    mips_lo16_after: list[int | None] | None = None
    for idx, r in enumerate(relocs):
        # A record of another format decodes by its own table, if it has one.
        coff_i386 = r.format == "coff-i386"
        rec_table = reloc_table if coff_i386 else r.format
        table = _RELOC_TABLES.get(rec_table, _RELOC_TABLES["coff-i386"] if coff_i386 else {})
        rec_struct = _reloc_struct(rec_table)
        if r.format == "elf-xtensa":
            from rebrew.formats.xtensa import apply_xtensa_relocation

            target_va = (
                section_va + r.local_offset if r.local_offset is not None else resolve_va(r.symbol)
            )
            if r.type not in (0, 11, 12) and (target_va is None or target_va < 0):
                raise UnresolvedSymbolError(r.symbol)
            apply_xtensa_relocation(buf, r.offset, r.type, (target_va or 0) + r.addend, section_va)
            continue
        kind = table.get(r.type)
        if kind == "none":
            continue  # IMAGE_REL_I386_ABSOLUTE: no patch, no symbol to resolve
        if kind is None:
            raise NotImplementedError(f"reloc type 0x{r.type:04x} not supported ({rec_table})")

        mips_linked = kind in _MIPS_LINKED_KIND_NAMES
        if mips_linked and r.local_offset is not None:
            # A symbol in the function's own section binds as smart_reloc_compare binds it.
            target_va = section_va + r.local_offset
        else:
            # Exact spelling first. ``hook@@12`` is ``hook``; one leading
            # ``_`` left that relocation unresolved. ``__foo`` is ``_foo``.
            target_va = resolve_va(r.symbol)
            if target_va is None:
                target_va = resolve_va(c_name_from_symbol(r.symbol))
        if target_va is None:
            raise UnresolvedSymbolError(r.symbol)
        if r.offset < 0 or r.offset + 4 > buf_len:
            # The record offset is bounded by the compiled bytes, not by the
            # function body handed in (which may be rstrip()ed shorter).
            continue
        addend = rec_struct.unpack_from(buf, r.offset)[0]
        if kind == "abs32":
            value = (target_va + addend) & 0xFFFFFFFF
        elif kind == "rel32":
            pc = section_va + r.offset + _rel32_pc_bias(rec_table)
            value = (target_va + addend - pc) & 0xFFFFFFFF
        elif mips_linked:
            if mips_lo16_after is None:
                mips_lo16_after = _mips_lo16_after(relocs, buf_len)
            value = _mips_linked_word(
                relocs, idx, buf, rec_struct, target_va, lo16_after=mips_lo16_after
            )
        elif kind == "ppc_rel24":
            # RELA records carry the addend explicitly: 0 is a real addend,
            # not "fall back to the inline field" (an explicit-0 RELA jump
            # to section_va read the slot's placeholder 0x400 as +0x400).
            value = _ppc_rel24_expected(
                addend, target_va, _ppc_rel24_eff_addend(addend, r), section_va + r.offset
            )
        else:
            raise NotImplementedError(f"reloc kind {kind!r} not supported")

        rec_struct.pack_into(buf, r.offset, value)

    return bytes(buf)


def _slot_in_prefix(offset: int, min_len: int) -> bool:
    """True when *offset* addresses a whole 4-byte slot inside the compared prefix.

    ``struct.unpack_from`` reads backwards from the end of the buffer for a
    negative offset, so an out-of-range record would otherwise be validated
    against the wrong window and reported as a reloc at a position the caller
    never has.  ``apply_coff_relocations`` guards the same way.
    """
    return offset >= 0 and offset + 4 <= min_len


def resolve_exact_then_stripped(name_to_va: dict[str, int], sym_name: str) -> int | None:
    """Look up *sym_name* in a name→VA map, exact spelling first.

    Single documented precedence shared by every tolerant lookup: the exact
    spelling wins, then the C name (``hook@@12`` is ``hook``, ``__foo`` is
    ``_foo``, ``___ftol`` is ``__ftol``), then a full leading-underscore
    strip. The strip stays so a catalog key that is already fully stripped
    still matches. Keeping one helper means ``rebrew test`` and
    ``rebrew build round-trip`` agree on the same VA when both spellings
    exist in the catalog.
    """
    va = name_to_va.get(sym_name)
    if va is not None:
        return va
    if not sym_name or (sym_name[0] != "_" and "@" not in sym_name):
        return None
    c_name = c_name_from_symbol(sym_name)
    if c_name and c_name != sym_name:
        va = name_to_va.get(c_name)
        if va is not None:
            return va
    # Guard against empty/bare-underscore queries — lstrip("_") on "__" yields ""
    # which may collide with a data label named "" or cause confusion in the caller.
    stripped = sym_name.lstrip("_")
    if stripped and stripped != sym_name:
        return name_to_va.get(stripped)
    return None


_resolve_exact_then_stripped = resolve_exact_then_stripped


def _abs32_expected(bound: int, addend: int, record: CoffRelocRecord | None) -> int:
    if record is not None and record.format in _ARM_FORMATS and record.thumb:
        bound |= 1
    return (bound + addend) & 0xFFFFFFFF


def _compiler_label_va(record: CoffRelocRecord | None, section_va: int | None) -> int | None:
    """VA of a compiler label (``$L123``) in the function's own section.

    The object fixes its distance from the function start, so a switch table
    entry has one right value although no catalog names the label.
    """
    if (
        record is None
        or section_va is None
        or record.format != "coff-i386"
        or record.local_offset is None
        or record.local_offset < 0
        or not record.symbol.startswith("$")
    ):
        return None
    return section_va + record.local_offset


def _validate_dir32(
    obj_bytes: bytes,
    target_bytes: bytes,
    offset: int,
    symbol: str,
    name_to_va: dict[str, int],
    catalog_vas: frozenset[int],
    iat_region: frozenset[int] | None = None,
    reloc_table: str = "coff-i386",
    *,
    strict: bool = False,
    check_known_bindings: bool = False,
    record: CoffRelocRecord | None = None,
    label_va: int | None = None,
) -> bool:
    """Return True if the DIR32 slot is valid (or uncatalogued).

    *label_va* binds a compiler label under *strict* or *check_known_bindings*.
    """
    target_va = _resolve_exact_then_stripped(name_to_va, symbol)
    if target_va is None and (strict or check_known_bindings):
        target_va = label_va
    unpack = _reloc_struct(reloc_table).unpack_from
    try:
        addend = unpack(obj_bytes, offset)[0]
        if record is not None and record.addend_explicit:
            addend = record.addend
        actual = unpack(target_bytes, offset)[0]
    except struct.error:
        return False
    # IAT values are linker-filled pointers: a catalog name↔VA mismatch there
    # (e.g. swapped ordinal import names) must not demote RELOC. Mask by position.
    if iat_region and actual in iat_region:
        return True
    if target_va == AMBIGUOUS_VA:
        return False
    if target_va is None:
        return not strict  # uncatalogued — agreement only, never a bound proof
    expected = _abs32_expected(target_va, addend, record)
    if actual == expected:
        return True
    if strict or check_known_bindings:
        return False
    # Wrong symbol, same addend? actual == (other + addend) & mask ⟺
    # other == (actual - addend) & mask: an O(1) lookup, not a catalog scan.
    other = (actual - addend) & 0xFFFFFFFF
    return other not in catalog_vas or other == target_va


def _validate_rel32(
    obj_bytes: bytes,
    target_bytes: bytes,
    offset: int,
    symbol: str,
    name_to_va: dict[str, int],
    section_va: int,
    reloc_table: str = "coff-i386",
    *,
    strict: bool = False,
) -> bool:
    """Return True if the REL32 slot matches ``symbol_va + addend - pc``."""
    target_va = _resolve_exact_then_stripped(name_to_va, symbol)
    if target_va == AMBIGUOUS_VA:
        return False
    if target_va is None:
        return not strict  # uncatalogued — agreement only, never a bound proof
    unpack = _reloc_struct(reloc_table).unpack_from
    try:
        addend = unpack(obj_bytes, offset)[0]
        actual = unpack(target_bytes, offset)[0]
    except struct.error:
        return False
    pc = section_va + offset + _rel32_pc_bias(reloc_table)
    expected = (target_va + addend - pc) & 0xFFFFFFFF
    return actual == expected


_CATALOG_VA_SET_LOCK = threading.Lock()
#: Per-map VA sets, keyed by the map object itself (``id`` → ``(map, set)``).
#: One slot thrashed when two callers alternated maps (verify/test batches
#: share one ``build_name_to_va`` result, but GA/sweep workers hold a second
#: bindings map), rebuilding a thousands-entry set per compare.  Holding the
#: map in the value keeps ``id`` from being reused for a different dict while
#: its entry lives; the bound drops the least-recently-used entry (and its
#: map) whole, never evicting the set a hot caller holds.
_CATALOG_VA_SET_CACHE_MAX = 8
_catalog_va_set_cache: dict[int, tuple[dict[str, int], frozenset[int]]] = {}
catalog_va_set_memo: tuple[dict[str, int], frozenset[int]] | None = None


def catalog_va_set(name_to_va: dict[str, int] | None) -> frozenset[int]:
    """``set(name_to_va.values())``, memoised per map object seen.

    Identity, not equality, so a fresh ``build_name_to_va`` result builds its
    own set instead of comparing a full symbol map on every call.  Entries are
    keyed by identity and bounded LRU (see ``_catalog_va_set_cache``), so two
    alternating maps each keep their set instead of evicting each other.

    Identity does NOT detect an in-place edit: a caller that mutates the dict
    after the first call still gets the set taken before the edit.  Every
    caller in the tree hands over a map ``build_name_to_va`` just built, so
    that does not arise; a caller that reuses and mutates one must pass a copy
    (or clear ``catalog_va_set_memo``).
    """
    global catalog_va_set_memo
    if not name_to_va:
        return frozenset()
    memo = catalog_va_set_memo
    if memo is not None and memo[0] is name_to_va:
        return memo[1]
    # Build under the lock: workers share ``name_to_va``, so an unlocked
    # ``set(values())`` could iterate a map being published or race the cache.
    with _CATALOG_VA_SET_LOCK:
        memo = catalog_va_set_memo
        if memo is not None and memo[0] is name_to_va:
            return memo[1]
        key = id(name_to_va)
        hit = _catalog_va_set_cache.get(key)
        if hit is not None and hit[0] is name_to_va:
            # Refresh recency so an alternating caller is not the LRU victim.
            _catalog_va_set_cache[key] = _catalog_va_set_cache.pop(key)
            catalog_va_set_memo = hit
            return hit[1]
        result = frozenset(name_to_va.values())
        entry = (name_to_va, result)
        _catalog_va_set_cache[key] = entry
        while len(_catalog_va_set_cache) > _CATALOG_VA_SET_CACHE_MAX:
            _catalog_va_set_cache.pop(next(iter(_catalog_va_set_cache)))
        catalog_va_set_memo = entry
        return result


def _mips_jump_word(
    word: int, target_va: int, addend: int, *, addend_explicit: bool = False
) -> int:
    # RELA: an explicit 0 addend links to target_va itself; only a REL
    # record (addend_explicit=False) reads its addend from the inline field.
    if not addend and not addend_explicit:
        addend = (word & 0x03FFFFFF) << 2
    return (word & 0xFC000000) | (((target_va + addend) >> 2) & 0x03FFFFFF)


def _sign16(word: int) -> int:
    imm = word & 0xFFFF
    return imm - 0x10000 if imm & 0x8000 else imm


def _mips_lo16_after(records: Sequence[CoffRelocRecord], buf_len: int) -> list[int | None]:
    """For each R_MIPS_HI16, index of the next in-prefix same-symbol LO16.

    Built once per reloc list (backward pass): each HI16 otherwise walks
    ``records[idx+1:]`` looking for its pair.
    """
    n = len(records)
    after: list[int | None] = [None] * n
    last_lo: dict[tuple[str, int | None], int] = {}
    for i in range(n - 1, -1, -1):
        rec = records[i]
        if rec.type == _R_MIPS_LO16 and _slot_in_prefix(rec.offset, buf_len):
            last_lo[rec.symbol, rec.local_offset] = i
        elif rec.type == _R_MIPS_HI16:
            after[i] = last_lo.get((rec.symbol, rec.local_offset))
    return after


def _mips_linked_word(
    records: Sequence[CoffRelocRecord],
    idx: int,
    buf: bytes | bytearray,
    rec_struct: struct.Struct,
    target_va: int,
    *,
    lo16_after: Sequence[int | None] | None = None,
) -> int:
    """The R_MIPS_26, R_MIPS_HI16 or R_MIPS_LO16 word at ``records[idx]`` linked to *target_va*."""
    rec = records[idx]
    unpack = rec_struct.unpack_from
    word: int = unpack(buf, rec.offset)[0]
    if rec.type == _R_MIPS_26:
        return _mips_jump_word(word, target_va, rec.addend, addend_explicit=rec.addend_explicit)
    if rec.type == _R_MIPS_LO16:
        return (word & 0xFFFF0000) | ((target_va + _sign16(word) + rec.addend) & 0xFFFF)
    # R_MIPS_HI16 takes the signed AHL addend from the next R_MIPS_LO16 for the same symbol.
    if lo16_after is not None:
        lo_idx = lo16_after[idx]
        lo_addend = _sign16(unpack(buf, records[lo_idx].offset)[0]) if lo_idx is not None else 0
    else:
        lo_addend = next(
            (
                _sign16(unpack(buf, paired.offset)[0])
                for paired in records[idx + 1 :]
                if paired.type == _R_MIPS_LO16
                and (paired.symbol, paired.local_offset) == (rec.symbol, rec.local_offset)
                and _slot_in_prefix(paired.offset, len(buf))
            ),
            0,
        )
    ahl = ((word & 0xFFFF) << 16) + lo_addend + rec.addend
    return (word & 0xFFFF0000) | (((target_va + ahl + 0x8000) >> 16) & 0xFFFF)


if __debug__:

    def _check_mips_lo16_index_matches_scan() -> None:
        # The O(n) HI16→LO16 index must keep every linked word the forward
        # scan produced. A missed LO16 (or pairing the wrong one) silently
        # rewrites HI16 halfwords and still looks like a successful link.
        fmt = "elf-mips"
        be = _U32_BE

        def rec(
            offset: int,
            rtype: int,
            symbol: str,
            *,
            addend: int = 0,
            local_offset: int | None = None,
        ) -> CoffRelocRecord:
            return CoffRelocRecord(
                offset,
                rtype,
                symbol,
                format=fmt,
                addend=addend,
                local_offset=local_offset,
            )

        # lui / lw placeholders: hi at 0, lo at 4; second pair at 8/12.
        buf = bytearray(
            (0x3C080000).to_bytes(4, "big")
            + (0x8D080000).to_bytes(4, "big")
            + (0x3C090000).to_bytes(4, "big")
            + (0x8D290000).to_bytes(4, "big")
        )
        cases: tuple[tuple[list[CoffRelocRecord], int], ...] = (
            # Simple adjacent HI16/LO16 pair.
            ([rec(0, _R_MIPS_HI16, "g"), rec(4, _R_MIPS_LO16, "g")], 0x80008000),
            # Two symbols interleaved: each HI16 must keep its own next LO16.
            (
                [
                    rec(0, _R_MIPS_HI16, "a"),
                    rec(4, _R_MIPS_LO16, "b"),
                    rec(8, _R_MIPS_HI16, "b"),
                    rec(12, _R_MIPS_LO16, "a"),
                ],
                0x80100000,
            ),
            # Two HI16s sharing one trailing LO16 (scan pairs both to that LO16).
            (
                [
                    rec(0, _R_MIPS_HI16, "g"),
                    rec(8, _R_MIPS_HI16, "g"),
                    rec(12, _R_MIPS_LO16, "g"),
                ],
                0x80001000,
            ),
            # LO16 outside the buffer prefix must not pair (scan skips it).
            (
                [
                    rec(0, _R_MIPS_HI16, "g"),
                    rec(4, _R_MIPS_LO16, "g"),
                    rec(16, _R_MIPS_LO16, "g"),  # offset 16 + 4 > len(buf)==16
                ],
                0x80002000,
            ),
            # HI16 with no following LO16: addend stays 0.
            ([rec(0, _R_MIPS_HI16, "g"), rec(4, _R_MIPS_26, "jal")], 0x80012340),
            # local_offset is part of the pair key.
            (
                [
                    rec(0, _R_MIPS_HI16, ".text", local_offset=0x20),
                    rec(4, _R_MIPS_LO16, ".text", local_offset=0x40),
                    rec(8, _R_MIPS_HI16, ".text", local_offset=0x40),
                    rec(12, _R_MIPS_LO16, ".text", local_offset=0x40),
                ],
                0x80000100,
            ),
        )
        for records, target_va in cases:
            indexed = _mips_lo16_after(records, len(buf))
            for idx, item in enumerate(records):
                # Only in-prefix slots: an out-of-extent LO16 is what the
                # index must ignore when pairing, not a word we unpack here.
                if item.type not in (_R_MIPS_HI16, _R_MIPS_LO16, _R_MIPS_26):
                    continue
                if not _slot_in_prefix(item.offset, len(buf)):
                    continue
                fast = _mips_linked_word(records, idx, buf, be, target_va, lo16_after=indexed)
                slow = _mips_linked_word(records, idx, buf, be, target_va)
                if fast != slow:
                    raise AssertionError(
                        f"mips linked-word index diverged from scan at idx={idx} "
                        f"type={item.type} symbol={item.symbol!r}: "
                        f"indexed={fast:#010x} scan={slow:#010x} records={records!r}"
                    )

    _check_mips_lo16_index_matches_scan()


def relocation_binding_evidence(
    obj_bytes: bytes,
    target_bytes: bytes,
    coff_relocs: RelocInput,
    name_to_va: dict[str, int] | None,
    *,
    section_va: int | None = None,
    iat_region: frozenset[int] | None = None,
    reloc_table: str = "coff-i386",
) -> list[dict[str, Any]]:
    """Explain bound, conflicting and unresolved operands without promoting masks to proof."""
    table = _RELOC_TABLES.get(reloc_table, _RELOC_TABLES["coff-i386"])
    records: list[tuple[int, str, str, CoffRelocRecord | None]]
    if isinstance(coff_relocs, dict):
        kind = "mask" if reloc_table in _ARM_FORMATS else "abs32"
        records = [(offset, kind, symbol, None) for offset, symbol in coff_relocs.items()]
    else:
        records = [
            (
                rec.offset,
                _MIPS_LINKED_KINDS.get(
                    rec.type, "mips_imm16" if rec.type in _MIPS_IMM16_TYPES else "abs32"
                )
                if rec.format in _MIPS_ELF_FORMATS
                else (
                    table.get(rec.type, "unsupported")
                    if rec.format in {"coff-i386", "omf-i386"}
                    else _RELOC_TABLES["elf-i386"].get(rec.type, "unsupported")
                    if rec.format == "elf-i386"
                    else _RELOC_TABLES[rec.format].get(rec.type, "unsupported")
                    if rec.format in _ARM_FORMATS
                    else _RELOC_TABLES["elf-ppc"].get(rec.type, "unsupported")
                    if rec.format == "elf-ppc"
                    else "unsupported"
                ),
                rec.symbol,
                rec,
            )
            if isinstance(rec, CoffRelocRecord)
            else (rec, "mask", "", None)
            for rec in coff_relocs or []
        ]
    evidence: list[dict[str, Any]] = []
    obj_len = len(obj_bytes)
    target_len = len(target_bytes)
    mips_lo16_after: list[int | None] | None = None
    for idx, (offset, kind, symbol, record) in enumerate(records):
        if record is not None and record.format == "omf-inferred":
            evidence.append(
                {
                    "offset": offset,
                    "symbol": "",
                    "kind": symbol,
                    "typed": False,
                    "status": (
                        "UNRESOLVED"
                        if _slot_in_prefix(offset, min(obj_len, target_len))
                        else "OUT_OF_EXTENT"
                    ),
                }
            )
            continue
        row: dict[str, Any] = {
            "offset": offset,
            "symbol": symbol,
            "kind": kind,
            "typed": record is not None,
        }
        if kind == "none":
            row["status"] = "IGNORED"
        elif not _slot_in_prefix(offset, obj_len):
            row["status"] = "OUT_OF_EXTENT"
        elif kind not in _SUPPORTED_LINK_KINDS:
            row["status"] = "UNSUPPORTED"
        else:
            mips = record is not None and record.format in _MIPS_ELF_FORMATS
            own_format = record is not None and (mips or record.format in _OWN_EVIDENCE_FORMATS)
            fmt = record.format if own_format and record is not None else reloc_table
            rec_struct = _reloc_struct(fmt)
            addend = rec_struct.unpack_from(obj_bytes, offset)[0]
            if record is not None and record.format in _ARM_FORMATS and record.addend_explicit:
                addend = record.addend
            bound = _resolve_exact_then_stripped(name_to_va or {}, symbol)
            if bound is None and kind == "abs32" and record is not None:
                bound = _compiler_label_va(record, section_va)
                if bound is not None:
                    row["local_offset"] = record.local_offset
            if mips and record is not None and record.local_offset is not None:
                row["local_offset"] = record.local_offset
                bound = None if section_va is None else section_va + record.local_offset
            row.update(
                {
                    "addend": addend,
                    "bound_va": bound,
                    "byte_order": "<" if _RELOC_BYTE_ORDER.get(fmt, "little") == "little" else ">",
                }
            )
            if kind == "ppc_rel24" and record is not None:
                row["record_addend"] = record.addend
                row["addend_explicit"] = record.addend_explicit
            if (
                bound is not None
                and bound != AMBIGUOUS_VA
                and (kind != "rel32" or section_va is not None)
                and (kind != "ppc_rel24" or section_va is not None)
            ):
                expected = _abs32_expected(bound, addend, record)
                if kind == "rel32" and section_va is not None:
                    expected = (expected - section_va - offset - _rel32_pc_bias(fmt)) & 0xFFFFFFFF
                if kind == "ppc_rel24" and section_va is not None and record is not None:
                    expected = _ppc_rel24_expected(
                        addend,
                        bound,
                        _ppc_rel24_eff_addend(addend, record),
                        section_va + offset,
                    )
                if kind in _MIPS_LINKED_KIND_NAMES:
                    if mips_lo16_after is None:
                        mips_lo16_after = _mips_lo16_after(
                            cast("Sequence[CoffRelocRecord]", coff_relocs), obj_len
                        )
                    expected = _mips_linked_word(
                        cast("Sequence[CoffRelocRecord]", coff_relocs),
                        idx,
                        obj_bytes,
                        rec_struct,
                        bound,
                        lo16_after=mips_lo16_after,
                    )
                row["expected_value"] = expected
            if not _slot_in_prefix(offset, target_len):
                row["status"] = "OUT_OF_EXTENT"
                evidence.append(row)
                continue
            actual = rec_struct.unpack_from(target_bytes, offset)[0]
            row["native_value"] = actual
            if kind == "abs32" and iat_region and actual in iat_region:
                row["status"] = "IAT_POLICY"
            elif bound is None or (kind in {"rel32", "ppc_rel24"} and section_va is None):
                row["status"] = "UNRESOLVED"
            elif bound == AMBIGUOUS_VA:
                row["status"] = "AMBIGUOUS"
                row.pop("expected_value", None)
            else:
                row["status"] = "VALIDATED" if actual == row["expected_value"] else "CONFLICT"
        evidence.append(row)
    return evidence


def binding_evidence_current(evidence: object, name_to_va: dict[str, int]) -> bool:
    """True when every recorded operand still resolves to its stored ``bound_va``.

    ``check_known_bindings`` serves a verify-cache row only with this proof.
    The list must be present; an empty list means the verdict had no operands.
    Each row needs a symbol, except a MIPS operand against its own section
    (``local_offset``). The VA of such an operand and of a compiler label with
    a ``local_offset`` follows the function's. Any other stored VA is compared with
    ``_resolve_exact_then_stripped``, the lookup that recorded it. A missing
    ``bound_va`` is a recorded unresolved binding when ``status`` is
    ``UNRESOLVED`` or ``IAT_POLICY``, because the cache TOML drops nulls.
    Any other gap fails closed, including a mask or unsupported row that
    never stored a VA. Native operand bytes are not read; callers must also
    validate the cached binary and compile-input identities.
    """
    if not isinstance(evidence, list):
        return False

    for row in evidence:
        if not isinstance(row, dict):
            return False
        symbol = row.get("symbol")
        if (
            type(row.get("local_offset")) is int
            and isinstance(symbol, str)
            and (not symbol or symbol.startswith("$"))
        ):
            continue
        if not isinstance(symbol, str) or not symbol:
            return False
        if "bound_va" in row:
            recorded = row["bound_va"]
            if recorded is not None and type(recorded) is not int:
                return False
        elif row.get("status") in {"UNRESOLVED", "IAT_POLICY"}:
            recorded = None
        else:
            return False
        if _resolve_exact_then_stripped(name_to_va, symbol) != recorded:
            return False
    return True


def relocation_referents(
    evidence: Sequence[Mapping[str, Any]], section_va: int | None
) -> dict[int, tuple[str, int]]:
    """Field offset → ``(kind, VA)`` each resolved x86 operand would reference once linked.

    Reads :func:`relocation_binding_evidence` rows. An ``abs32`` field
    references its ``expected_value``; a ``rel32`` field references the
    address after the field plus that displacement, which needs *section_va*.
    Rows without an ``expected_value`` (unresolved, ambiguous, unsupported)
    are omitted, and so are compiler labels, which :func:`self_relocations` lists.
    """
    referents: dict[int, tuple[str, int]] = {}
    for row in evidence:
        kind = row.get("kind")
        offset = row.get("offset")
        value = row.get("expected_value")
        if type(offset) is not int or type(value) is not int:
            continue
        if str(row.get("symbol") or "").startswith("$") and "local_offset" in row:
            continue
        if kind == "abs32":
            referents[offset] = (kind, value & 0xFFFFFFFF)
        elif kind == "rel32" and section_va is not None:
            referents[offset] = (kind, (section_va + offset + 4 + value) & 0xFFFFFFFF)
    return referents


def refresh_binding_evidence(
    evidence: list[dict[str, Any]], target_bytes: bytes, *, iat_region: frozenset[int] | None = None
) -> list[dict[str, Any]]:
    """Re-evaluate recorded operand expectations against a complete native window."""
    target_len = len(target_bytes)
    refreshed = []
    for original in evidence:
        row = dict(original)
        if "byte_order" in row:
            offset = row["offset"]
            row.pop("native_value", None)
            if not _slot_in_prefix(offset, target_len):
                row["status"] = "OUT_OF_EXTENT"
            else:
                order = row["byte_order"]
                fmt = (
                    order + "I"
                    if order in ("<", ">")
                    else ("<" if str(order).lower() in ("little", "le", "little-endian") else ">")
                )
                actual = struct.unpack_from(fmt, target_bytes, offset)[0]
                row["native_value"] = actual
                if row["kind"] == "abs32" and iat_region and actual in iat_region:
                    row["status"] = "IAT_POLICY"
                elif "expected_value" not in row:
                    row["status"] = "UNRESOLVED"
                else:
                    row["status"] = "VALIDATED" if actual == row["expected_value"] else "CONFLICT"
        refreshed.append(row)
    return refreshed


def known_bindings_match(
    evidence: list[dict[str, Any]], target_bytes: bytes, *, iat_region: frozenset[int] | None = None
) -> bool:
    """Recheck mapped operands in an extended comparison before writing a new SIZE."""
    return all(
        row["status"] in {"VALIDATED", "IAT_POLICY"}
        for row in refresh_binding_evidence(evidence, target_bytes, iat_region=iat_region)
        if "expected_value" in row
    )


def binding_summary(evidence: list[dict[str, Any]]) -> str:
    """A short explanation of conflicts and unresolved operand masks."""
    conflicts = [row for row in evidence if row["status"] == "CONFLICT"]
    unresolved = sum(row["status"] == "UNRESOLVED" for row in evidence)
    parts = []
    if conflicts:
        names = ", ".join(f"{row['symbol']} at +0x{row['offset']:x}" for row in conflicts[:8])
        parts.append(f"{counted(len(conflicts), 'known binding conflict')}: {names}")
    if unresolved:
        parts.append(f"{counted(unresolved, 'unresolved operand')}, masked without proof")
    return "; ".join(parts)


_NP_UNPROBED: Any = object()
"""Sentinel for "caller has not probed" vs a probed ``None`` (no NumPy)."""


def _equal_byte_count(
    left: bytes | bytearray, right: bytes | bytearray, n: int, np: Any = _NP_UNPROBED
) -> int:
    """Count equal bytes in ``left[:n]`` / ``right[:n]``.

    Routes through :func:`rebrew.utils.numpy_module` so tests can force the
    scalar lane the same way as span merge / ``ne_compare``; when the probe
    is empty the walk stays bit-identical to the NumPy count. ``n`` is capped
    to both buffers so a short view never raises in the NumPy lane while the
    scalar ``zip(..., strict=True)`` rejects unequal slices. *np* is the
    caller's already-probed module when given: the :data:`_NP_UNPROBED`
    sentinel separates "not probed" from a probed ``None``, so an
    unrelocated compare in the scalar lane does not re-probe through the
    delegate. The probe is otherwise taken here so direct callers keep
    the forced-lane contract.
    """
    n = min(n, len(left), len(right))
    if n <= 0:
        return 0
    if np is _NP_UNPROBED:
        np = numpy_module()
    if np is not None:
        return int(
            np.count_nonzero(
                np.frombuffer(left, dtype=np.uint8, count=n)
                == np.frombuffer(right, dtype=np.uint8, count=n)
            )
        )
    # Scalar lane: exact count via C-speed int XOR (same idiom as
    # ``compare.diff._write_blocker``): a zero XOR byte is an equal byte.
    return (
        (int.from_bytes(left[:n], "little") ^ int.from_bytes(right[:n], "little"))
        .to_bytes(n, "little")
        .count(0)
    )


def _infer_aligned_zero_slots(
    obj_bytes: bytes, target_bytes: bytes, min_len: int, np: Any = _NP_UNPROBED
) -> list[int]:
    """Aligned zero slots in *obj_bytes* whose target dword is nonzero.

    NumPy dword lanes and the scalar step walk stay bit-identical: ``min_len``
    is capped to both buffers so a short view never raises in ``frombuffer``
    while the scalar slice under-reads a shorter window. *np* is the
    caller's already-probed module when given; the probe is otherwise
    taken here so direct callers keep the forced-lane contract.
    """
    align = _RELOC_ALIGNMENT
    min_len = min(min_len, len(obj_bytes), len(target_bytes))
    if min_len < align:
        return []
    zero_slot = b"\x00" * align
    if np is _NP_UNPROBED:
        np = numpy_module() if align == 4 else None
    if np is not None:
        n_dwords = min_len // 4
        if not n_dwords:
            return []
        ou4 = np.frombuffer(obj_bytes, dtype="<u4", count=n_dwords)
        tu4 = np.frombuffer(target_bytes, dtype="<u4", count=n_dwords)
        return (np.flatnonzero((ou4 == 0) & (tu4 != 0)) * 4).tolist()
    return [
        i
        for i in range(0, min_len - align + 1, align)
        if obj_bytes[i : i + align] == zero_slot and target_bytes[i : i + align] != zero_slot
    ]


def _masked_equal_count(
    obj_bytes: bytes,
    target_bytes: bytes,
    min_len: int,
    valid_relocs: list[int],
    width_by_offset: dict[int, int],
    np: Any = _NP_UNPROBED,
) -> int:
    """Count bytes that match or sit under a valid reloc mask.

    ``min_len`` is capped to both buffers so NumPy ``frombuffer`` and the
    scalar index walk share the same window (a short view never raises in
    one lane while the other under-reads). *np* is the caller's
    already-probed module when given; the probe is otherwise taken here
    so direct callers keep the forced-lane contract.
    """
    min_len = min(min_len, len(obj_bytes), len(target_bytes))
    if min_len <= 0:
        return 0
    if np is _NP_UNPROBED:
        np = numpy_module()
    if not valid_relocs:
        # No mask to apply: delegate verbatim instead of allocating a
        # full-length zero mask (NumPy) or an empty masked set plus a
        # per-byte walk (scalar) around the same equal-byte count.
        return _equal_byte_count(obj_bytes, target_bytes, min_len, np)
    if np is not None:
        reloc_mask = np.zeros(min_len, dtype=bool)
        if valid_relocs and not width_by_offset:
            # Filter in Python ints first: a huge offset overflows intp,
            # while the scalar lane simply drops it as out of window.
            in_window = [r for r in valid_relocs if 0 <= r < min_len]
            r_arr = np.asarray(in_window, dtype=np.intp)
            if r_arr.size:
                for delta in range(4):
                    pos = r_arr + delta
                    reloc_mask[pos[pos < min_len]] = True
        else:
            for r in valid_relocs:
                if 0 <= r < min_len:
                    end = min(r + width_by_offset.get(r, 4), min_len)
                    # ``end <= r`` (zero/negative width) marks nothing, as
                    # in the scalar ``range``; a NumPy slice ``r:end``
                    # with ``end < r`` would wrap and mask the tail.
                    if end > r:
                        reloc_mask[r:end] = True
        obj_arr = np.frombuffer(obj_bytes, dtype=np.uint8, count=min_len)
        target_arr = np.frombuffer(target_bytes, dtype=np.uint8, count=min_len)
        return int(np.count_nonzero(reloc_mask | (obj_arr == target_arr)))
    masked: set[int] = set()
    get_width = width_by_offset.get
    for r in valid_relocs:
        if 0 <= r < min_len:
            masked.update(range(r, min(r + get_width(r, 4), min_len)))
    if not masked:
        return _equal_byte_count(obj_bytes, target_bytes, min_len)
    # Exact: equal bytes everywhere plus mismatches under the mask. The
    # masked set may be empty after the window clip (all relocs out of
    # range), which the branch above handles verbatim.
    equal = _equal_byte_count(obj_bytes, target_bytes, min_len)
    return equal + sum(obj_bytes[i] != target_bytes[i] for i in masked)


def smart_reloc_compare(
    obj_bytes: bytes,
    target_bytes: bytes,
    coff_relocs: RelocInput = None,
    name_to_va: dict[str, int] | None = None,
    *,
    section_va: int | None = None,
    iat_region: frozenset[int] | None = None,
    reloc_table: str = "coff-i386",
    strict: bool = False,
    check_known_bindings: bool = False,
) -> tuple[bool, int, int, list[int], list[int]]:
    """Compare bytes with relocation masking and target validation.

    Operates in four modes depending on *coff_relocs*:

    - **list[CoffRelocRecord]**: Typed relocs (preferred). DIR32 slots validated
      as ``actual == symbol_va + addend``; REL32 slots validated as
      ``actual == symbol_va + addend - pc`` when *section_va* is provided,
      otherwise masked without absolute checks.
    - **list[int]**: Plain offsets — 4 bytes at each offset are masked as valid
      relocations without symbol resolution.
    - **dict[int, str]**: Offset → symbol name mapping — when *name_to_va* is
      also provided, validates DIR32-style ``actual == symbol_va + addend``
      heuristically (wrong absolute symbols rejected; REL32-like values masked).
    - **None**: Falls back to zero-span detection (scanning for ``00 00 00 00``
      runs in *obj_bytes* aligned with non-zero *target_bytes*).

    *iat_region* is a set of VAs that are import-address-table slots (the
    ``.idata`` section).  A DIR32 whose target value lands inside it is masked
    without symbol-name validation: IAT slots are linker-filled pointers, so a
    catalog name↔VA mismatch there (e.g. swapped ordinal import names) must not
    convert a RELOC match into a byte mismatch.

    Fail-closed: a caller that could not build its VA map must surface a
    hard error (``CatalogScanError`` from ``build_name_to_va``) instead of
    comparing — an empty/unusable map marks every typed/dict reloc invalid
    (unresolved → mismatch), never silently masks.

    Args:
        obj_bytes: The compiled output bytes to verify.
        target_bytes: The original target bytes to compare against.
        coff_relocs: Offset list, dict mapping offset → symbol, or typed records.
        name_to_va: Symbol-to-VA map from :func:`build_name_to_va`.
        section_va: Function start VA — enables precise REL32 checks for typed
            reloc records.  Optional.
        iat_region: Set of import-address-slot VAs (``.idata``) — optional.
        reloc_table: Which relocation-type table decodes the records'
            ``type`` field: ``"coff-i386"`` (default), ``"elf-mips"``, or
            ``"elf-ppc"``.  Only consulted for typed ``coff-i386`` records; an
            unknown name falls back to ``coff-i386``. A MIPS ELF or a PowerPC
            record decodes by its own format. Tolerant comparison may mask a type
            absent from the table. Strict comparison rejects the claim, and
            :func:`apply_coff_relocations` raises for an unsupported type.
        strict: Require supplied relocation claims to resolve exactly. Known
            DIR32 targets must equal symbol VA plus addend, even when the
            competing native address is uncatalogued. Unbound symbols,
            unsupported types, REL32 without section_va, and plain offset
            masks fail the proof and appear in invalid_relocs. Implicit zero
            masking is disabled. Explicit IAT-region policy still applies.
            A compiler label (``$L123``) in the function's section binds to
            its offset when *section_va* is given. The default retains
            tolerant source agreement.
        check_known_bindings: Reject conflicting mapped DIR32 operands even
            when the competing native address is not catalogued, and switch
            table entries that name another compiler label. Unbound
            operands retain tolerant agreement; this is not a complete proof.

    Returns:
        (matched, match_count, total_bytes, valid_relocs, invalid_relocs)

    """
    # Defer ``numpy_module()`` until a lane actually needs it: exact matches
    # and masked-equal functions <= 4096 bytes never touch NumPy, so skipping
    # the lock-guarded probe on entry saves a lock acquire per compare.
    np: Any = _NP_UNPROBED
    is_seq = isinstance(coff_relocs, (list, tuple))
    is_typed_seq = is_seq and bool(coff_relocs) and isinstance(coff_relocs[0], CoffRelocRecord)
    if is_typed_seq and any(
        type(rec) is CoffRelocRecord and rec.format == "elf-xtensa" for rec in coff_relocs
    ):
        records = cast("list[CoffRelocRecord]", coff_relocs)
        # Empty buffers: refuse like the main path below, before any
        # resolve attempt - listing record offsets as invalid invented
        # failures over zero bytes compared.
        empty_total = max(len(obj_bytes), len(target_bytes))
        if empty_total == 0:
            return False, 0, 0, [], []
        if section_va is None:
            return False, 0, empty_total, [], [r.offset for r in records]
        try:
            resolved = apply_coff_relocations(
                obj_bytes, records, lambda name: (name_to_va or {}).get(name), section_va=section_va
            )
        except UnresolvedSymbolError, ValueError, NotImplementedError:
            return False, 0, empty_total, [], [r.offset for r in records]
        resolved_len = len(resolved)
        target_len = len(target_bytes)
        _common = min(resolved_len, target_len)
        count = _equal_byte_count(resolved, target_bytes, _common, np)
        # Empty buffers compare equal vacuously; refuse like the main path.
        max_len = max(resolved_len, target_len)
        return (
            resolved == target_bytes and max_len > 0,
            count,
            max_len,
            [],
            [],
        )

    min_len = min(len(obj_bytes), len(target_bytes))
    max_len = max(len(obj_bytes), len(target_bytes))

    if max_len == 0:
        # Zero bytes compared is no verification: a matched=True here read
        # as byte-identical over work never done (empty extraction passing
        # test/verify). The xtensa typed branch above already compares
        # resolved == target over empty buffers, so refuse here too.
        return False, 0, 0, [], []

    valid_relocs: list[int] = []
    invalid_relocs: list[int] = []
    width_by_offset: dict[int, int] = {}
    branch_conflict = False
    is_dict = isinstance(coff_relocs, dict)

    # Set for absolute-address validation, memoised per ``name_to_va`` object
    # (built once per config and shared by the whole compare run).
    catalog_vas: frozenset[int] = (
        catalog_va_set(name_to_va) if (name_to_va and (is_typed_seq or is_dict)) else frozenset()
    )

    if coff_relocs is not None:
        # Prefer typed CoffRelocRecord sequences. Fail closed without a VA
        # map: every typed/dict reloc is unresolved and mismatches instead of
        # masking blindly. ``{}`` means "scan failed or catalog empty"; callers
        # must raise CatalogScanError instead of passing it. Plain-offset and
        # zero-span modes carry no symbol claims and still mask (bytes outside
        # the mask must agree).
        map_unusable = not name_to_va
        if is_typed_seq:
            typed_relocs = cast("Sequence[CoffRelocRecord]", coff_relocs)
            table = _RELOC_TABLES.get(reloc_table, _RELOC_TABLES["coff-i386"])
            # Index lazily on the first MIPS record against the full object
            # buffer: HI16 pairing reads addends from obj_bytes, not the
            # truncated compare window.
            mips_lo16_after: list[int | None] | None = None
            slot_limit_4 = min_len - 4
            for idx, rec in enumerate(typed_relocs):
                if rec.width:
                    width_by_offset[rec.offset] = rec.width
                if rec.format == "coff-i386":
                    r = rec.offset
                    if not 0 <= r <= slot_limit_4:
                        if strict:
                            invalid_relocs.append(r)
                        continue
                    if map_unusable:
                        valid = False
                    elif name_to_va:
                        kind = table.get(rec.type)
                        if kind == "none":
                            continue
                        if kind == "abs32":
                            valid = _validate_dir32(
                                obj_bytes,
                                target_bytes,
                                r,
                                rec.symbol,
                                name_to_va,
                                catalog_vas,
                                iat_region,
                                reloc_table,
                                strict=strict,
                                check_known_bindings=check_known_bindings,
                                label_va=_compiler_label_va(rec, section_va),
                            )
                        elif kind == "rel32" and section_va is not None:
                            valid = _validate_rel32(
                                obj_bytes,
                                target_bytes,
                                r,
                                rec.symbol,
                                name_to_va,
                                section_va,
                                reloc_table,
                                strict=strict,
                            )
                        else:
                            valid = not strict
                    else:
                        valid = True
                    if valid:
                        valid_relocs.append(r)
                    else:
                        invalid_relocs.append(r)
                    continue
                ppc = rec.format in _PPC_FORMATS
                if ppc and _ppc_no_patch(rec):
                    continue
                arm = rec.format in _ARM_FORMATS
                if arm and _RELOC_TABLES[rec.format].get(rec.type) == "none":
                    continue
                ppc_field = _ppc_field(rec)
                r = rec.offset if ppc_field is None else ppc_field[0]
                width = (
                    (rec.width or 2)
                    if arm and rec.type in _ARM_THM16_FIELDS
                    else (rec.width or 4)
                    if arm and rec.type in {5, 8}
                    else 4
                )
                if width != 4 and r not in width_by_offset:
                    width_by_offset[r] = width
                if not 0 <= r <= min_len - width:
                    if strict:
                        invalid_relocs.append(r)
                    continue
                valid = True
                mips_elf = rec.format in _MIPS_ELF_FORMATS
                if mips_elf and rec.type in _MIPS_LINKED_KINDS:
                    if mips_lo16_after is None:
                        mips_lo16_after = _mips_lo16_after(typed_relocs, len(obj_bytes))
                    rec_struct = _reloc_struct(rec.format)
                    original = rec_struct.unpack_from(obj_bytes, r)[0]
                    actual = rec_struct.unpack_from(target_bytes, r)[0]
                    if rec.local_offset is None:
                        bound = _resolve_exact_then_stripped(name_to_va or {}, rec.symbol)
                    else:
                        bound = None if section_va is None else section_va + rec.local_offset
                    linked = (
                        None
                        if bound is None or bound < 0
                        else _mips_linked_word(
                            typed_relocs,
                            idx,
                            obj_bytes,
                            rec_struct,
                            bound,
                            lo16_after=mips_lo16_after,
                        )
                    )
                    # A bound jump must reach its callee. An external callee the
                    # catalog does not name is masked below like any unbound operand.
                    if (
                        rec.type == _R_MIPS_26
                        and linked is not None
                        and (rec.local_offset is None or section_va is not None)
                    ):
                        valid = actual == linked
                        branch_conflict |= not valid
                    else:
                        # Only the relocated field is masked. Like a DIR32, a known
                        # binding must agree under strict or check_known_bindings; a
                        # section-local jump without section_va is masked like a REL32.
                        field = 0x03FFFFFF if rec.type == _R_MIPS_26 else 0xFFFF
                        valid = not (original ^ actual) & ~field and (
                            (actual == linked or not (strict or check_known_bindings))
                            if linked is not None
                            else not strict and (rec.local_offset is not None or not map_unusable)
                        )
                elif map_unusable:
                    valid = False
                elif arm and rec.type != 2:
                    if rec.type in {5, 8}:
                        valid = not strict and rec.width == (2 if rec.type == 5 else 1)
                    elif rec.type in _ARM_THM16_FIELDS:
                        field = _ARM_THM16_FIELDS[rec.type] if rec.format == "elf-arm" else 0
                        original = _U16_LE.unpack_from(obj_bytes, r)[0]
                        actual = _U16_LE.unpack_from(target_bytes, r)[0]
                        valid = not strict and bool(field) and not ((original ^ actual) & ~field)
                    else:
                        # Without a field model, keep all bits significant. Big-endian
                        # objects can encode instructions differently from data slots.
                        field = _ARM_MOV_FIELDS.get(rec.type, 0) if rec.format == "elf-arm" else 0
                        original = _U32_LE.unpack_from(obj_bytes, r)[0]
                        actual = _U32_LE.unpack_from(target_bytes, r)[0]
                        valid = not strict and bool(field) and not ((original ^ actual) & ~field)
                elif mips_elf and rec.type in _MIPS_IMM16_TYPES:
                    # No gp or GOT model binds the value: mask the immediate only
                    # when the opcode and registers agree.
                    unpack = _reloc_struct(rec.format).unpack_from
                    original = unpack(obj_bytes, r)[0]
                    actual = unpack(target_bytes, r)[0]
                    valid = not strict and not (original ^ actual) & ~0xFFFF
                elif rec.format == "elf-ppc" and rec.type == _R_PPC_REL24:
                    # A bound REL24 branch must reach its callee, like the MIPS
                    # jump above; an unbound one masks only its field.
                    unpack = _reloc_struct(rec.format).unpack_from
                    original = unpack(obj_bytes, r)[0]
                    actual = unpack(target_bytes, r)[0]
                    bound = (
                        _resolve_exact_then_stripped(name_to_va or {}, rec.symbol)
                        if section_va is not None
                        else None
                    )
                    linked = (
                        None
                        if bound is None or bound < 0 or section_va is None
                        else _ppc_rel24_expected(
                            original,
                            bound,
                            _ppc_rel24_eff_addend(original, rec),
                            section_va + r,
                        )
                    )
                    if linked is not None:
                        # Like a DIR32: a known binding must agree under strict
                        # or check_known_bindings; otherwise only the field masks.
                        valid = (actual == linked or not (strict or check_known_bindings)) and (
                            not (original ^ actual) & ~0x03FFFFFC
                        )
                        if strict or check_known_bindings:
                            branch_conflict |= not valid
                    else:
                        valid = (
                            not strict
                            and not (original ^ actual) & ~0x03FFFFFC
                            and (rec.symbol in (name_to_va or {}) or not map_unusable)
                        )
                elif ppc_field is not None:
                    # Nothing binds the field: mask it only when every other bit agrees.
                    unpack = _reloc_struct(rec.format).unpack_from
                    original = unpack(obj_bytes, r)[0]
                    actual = unpack(target_bytes, r)[0]
                    valid = not strict and not (original ^ actual) & ~ppc_field[1]
                elif ppc and (rec.format, rec.type) not in _PPC_ABS32:
                    valid = False
                elif name_to_va:
                    # Other MIPS ELF fixups retain the legacy offset-map policy.
                    own = rec.format if rec.format in _OWN_SMART_FORMATS else reloc_table
                    kind = (
                        "abs32"
                        if mips_elf or ppc or rec.format == "omf-inferred"
                        else _RELOC_TABLES.get(own, table).get(rec.type)
                    )
                    if kind == "none":
                        # ABSOLUTE: a no-op reloc (alignment/terminator).  Do not
                        # mask — a real difference at this offset must show.
                        continue
                    if kind == "abs32":
                        valid = _validate_dir32(
                            obj_bytes,
                            target_bytes,
                            r,
                            rec.symbol,
                            name_to_va,
                            catalog_vas,
                            iat_region,
                            rec.format if mips_elf or ppc else own,
                            strict=strict,
                            check_known_bindings=check_known_bindings,
                            record=rec if arm else None,
                        )
                    elif kind == "rel32" and section_va is not None:
                        valid = _validate_rel32(
                            obj_bytes,
                            target_bytes,
                            r,
                            rec.symbol,
                            name_to_va,
                            section_va,
                            own,
                            strict=strict,
                        )
                    else:
                        # Agreement can mask a slot without an address model.
                        valid = not strict
                if valid:
                    valid_relocs.append(r)
                else:
                    invalid_relocs.append(r)
        elif is_dict:
            # Dict branch: offset -> symbol_name with heuristic DIR32 validation.
            dict_relocs = cast("dict[int, str]", coff_relocs)
            for r, raw_sym in dict_relocs.items():
                if not _slot_in_prefix(r, min_len):
                    if strict:
                        invalid_relocs.append(r)
                    continue
                valid = True
                if map_unusable:
                    valid = False
                elif reloc_table in _ARM_FORMATS:
                    # Untyped ARM32 dict relocs cannot distinguish R_ARM_ABS32
                    # from encoded Thumb-2/ARM instructions (MOVW/MOVT/BL);
                    # mask without x86 DIR32 arithmetic to avoid catalog_vas collisions.
                    valid = not strict
                elif name_to_va:
                    valid = _validate_dir32(
                        obj_bytes,
                        target_bytes,
                        r,
                        str(raw_sym),
                        name_to_va,
                        catalog_vas,
                        iat_region,
                        reloc_table,
                        strict=strict,
                        check_known_bindings=check_known_bindings,
                    )
                if valid:
                    valid_relocs.append(r)
                else:
                    invalid_relocs.append(r)
        # List[int] branch: plain offset list (no symbol resolution)
        elif strict:
            invalid_relocs.extend(r for r in coff_relocs if type(r) is int)
        else:
            slot_limit = min_len - 4
            valid_relocs.extend(r for r in coff_relocs if type(r) is int and 0 <= r <= slot_limit)
    # Zero-reloc objects: candidate slots are zero dwords at offsets divisible
    # by _RELOC_ALIGNMENT that differ from the target (unaligned zeros are
    # data). Skip the scan when no zero dword exists, common in leaf functions.
    elif (
        not strict
        and min_len >= _RELOC_ALIGNMENT
        and b"\x00" * _RELOC_ALIGNMENT in obj_bytes[:min_len]
    ):
        valid_relocs.extend(_infer_aligned_zero_slots(obj_bytes, target_bytes, min_len, np))

    # Ambiguous claims cannot inherit the tolerant policy for unknown names.
    # Only scan when the catalog actually holds an AMBIGUOUS_VA sentinel.
    ambiguous_offsets: set[int] = set()
    if name_to_va and AMBIGUOUS_VA in catalog_vas and (is_dict or is_typed_seq):
        if is_dict:
            dict_relocs = cast("dict[int, str]", coff_relocs)
            ambiguous_offsets = {
                offset
                for offset, name in dict_relocs.items()
                if _resolve_exact_then_stripped(name_to_va, name) == AMBIGUOUS_VA
            }
        else:
            typed_relocs = cast("Sequence[CoffRelocRecord]", coff_relocs)
            ambiguous_offsets = {
                _record_slot(r)
                for r in typed_relocs
                if isinstance(r, CoffRelocRecord)
                and r.type
                and not _ppc_no_patch(r)
                and not (r.format in _ARM_FORMATS and r.type == 40)
                and _resolve_exact_then_stripped(name_to_va, r.symbol) == AMBIGUOUS_VA
            }
    if ambiguous_offsets:
        valid_relocs = [offset for offset in valid_relocs if offset not in ambiguous_offsets]
        invalid_relocs = sorted(set(invalid_relocs) | ambiguous_offsets)

    # Fast zero-NumPy paths for exact matches and masked-equal functions (the
    # overwhelming majority of verify/test comparisons).
    obj_len = len(obj_bytes)
    target_len = len(target_bytes)
    obj_prefix = obj_bytes if obj_len == min_len else obj_bytes[:min_len]
    target_prefix = target_bytes if target_len == min_len else target_bytes[:min_len]
    if obj_prefix == target_prefix:
        match_count = min_len
    elif valid_relocs and min_len <= 4096:
        o_buf = bytearray(obj_prefix)
        t_buf = bytearray(target_prefix)
        if not width_by_offset:
            zero4 = b"\x00\x00\x00\x00"
            limit4 = min_len - 4
            for r in valid_relocs:
                if 0 <= r <= limit4:
                    o_buf[r : r + 4] = zero4
                    t_buf[r : r + 4] = zero4
                elif 0 <= r < min_len:
                    rem = min_len - r
                    z = b"\x00" * rem
                    o_buf[r:min_len] = z
                    t_buf[r:min_len] = z
        else:
            for r in valid_relocs:
                if 0 <= r < min_len:
                    end = min(r + width_by_offset.get(r, 4), min_len)
                    z = b"\x00" * (end - r)
                    o_buf[r:end] = z
                    t_buf[r:end] = z
        match_count = min_len if o_buf == t_buf else _equal_byte_count(o_buf, t_buf, min_len, np)
    else:
        # Masked compare: NumPy lanes when the shared probe is live, else the
        # scalar walk tests force via ``numpy_module`` (same contract as
        # span merge / ``ne_compare``).
        match_count = _masked_equal_count(
            obj_bytes, target_bytes, min_len, valid_relocs, width_by_offset, np
        )

    has_mismatch = match_count < min_len
    masked_match = (
        not has_mismatch
        and obj_len == target_len
        and not ((strict or ambiguous_offsets) and invalid_relocs)
        and not branch_conflict
    )
    return masked_match, match_count, max_len, valid_relocs, invalid_relocs


def self_relocations(records: Iterable[CoffRelocRecord]) -> dict[int, int]:
    """The i386 DIR32 fields among *records* that name a location in the
    function's own section: field offset -> that location's offset from the
    function start (``CoffRelocRecord.local_offset``)."""
    return {
        r.offset: r.local_offset
        for r in records
        if r.format == "coff-i386" and r.type == _REL_DIR32 and r.local_offset is not None
    }
