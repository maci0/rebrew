"""scoring.py – Binary comparison and scoring for GA matching.

Provides score_candidate() for computing match quality between target and
candidate function bytes, and diff_functions() for instruction-level diffs.
Uses capstone for x86 disassembly and ``numpy_module`` lanes (with a scalar
fallback) for byte comparison.
"""

from __future__ import annotations

import struct
import sys
import threading
from collections import OrderedDict
from fractions import Fraction
lazy from collections.abc import Callable
lazy from io import StringIO
lazy from typing import Any

import capstone
lazy from rapidfuzz.distance import Indel, LCSseq
lazy from rich.console import Console
lazy from rich.text import Text

from rebrew.errors import RebrewError
from rebrew.utils import floor_places
lazy from rebrew.formats.binary_loader import X86_MAX_INSN_BYTES
lazy from rebrew.utils import (
    TerminalTable,
    byte_size,
    counted,
    numpy_module,
)
lazy from rebrew.utils import (
    numpy_module_state as numpy_module_state,
)
lazy from rebrew.utils import (
    restore_numpy_module_state as restore_numpy_module_state,
)
lazy from rebrew.utils import (
    set_numpy_module as set_numpy_module,
)

lazy from .core import Score, StructuralSimilarity


class SimilarityUnavailable(RebrewError, RuntimeError):
    """The optional ``resembl`` scoring core is not installed.

    ``code_similarity`` is the only scoring entry point that needs it, so a
    consumer that never asks for a structural score never hits this.  It
    carries the shared :class:`~rebrew.errors.RebrewError` base so an
    embedding program's documented ``except RebrewError`` handler catches a
    missing extra like any other rebrew failure.
    """


# Default architecture (x86-32).  Functions accept optional arch/mode
# parameters so callers can override without circular config imports.
_DEFAULT_CS_ARCH = capstone.CS_ARCH_X86
_DEFAULT_CS_MODE = capstone.CS_MODE_32

#: ``flag_sensitive`` cuts: structural ratio under this plus mnemonic
#: agreement above :data:`_FLAG_SENSITIVE_MNEMONIC` means flags alone may
#: close the diff. Decided on exact counts / raw ratio, not the 4-decimal
#: stored ratio, which is floored (:func:`rebrew.utils.floor_places`), never
#: rounded: ``9999/20000`` reads ``0.4999`` (below the cut, like the sweep)
#: and ``19999/20000`` reads ``0.9999``, never a false ``1.0``. Consumers can
#: recompute the structural leg from the recorded counts, not the mnemonic
#: leg (``0.80004`` is stored as ``0.8``). Stored ratios are display only.
_FLAG_SENSITIVE_STRUCTURAL = Fraction(1, 2)
_FLAG_SENSITIVE_MNEMONIC = 0.8


# Capstone ``Cs`` handles mutate state on every ``disasm``, so one instance is
# not thread-safe, and ``score_candidate`` runs in ``flag_sweep`` /
# ``BinaryMatchingGA`` worker pools. The shared per-thread table in
# ``rebrew.formats.binary_loader.capstone_handle`` (also used by other
# per-function disassembly sites) skips reconstruction without a second,
# unbounded per-layer table.
#
# ``get_cs`` is called several times per scored candidate (normalizer,
# mnemonics, register mask), so its repeat-lookup cost matters: the local
# import alone re-resolved the lazy module attribute on every call. Keep a
# per-thread handle cache here keyed on the same (arch, mode, detail) triple
# ``capstone_handle`` uses (its ``skipdata`` is always False on this path, so
# it is not part of the key); a miss delegates to ``capstone_handle``, which
# owns construction and its own bound, so this layer holds at most the
# distinct triples this thread actually asked for.
_cs_tls = threading.local()


def get_cs(cs_arch: int, cs_mode: int, *, detail: bool = False) -> capstone.Cs:
    """Return a per-thread cached Capstone disassembler instance."""
    cache = getattr(_cs_tls, "cache", None)
    if cache is None:
        cache = {}
        _cs_tls.cache = cache
    key = (cs_arch, cs_mode, detail)
    md = cache.get(key)
    if md is None:
        from rebrew.formats.binary_loader import capstone_handle

        md = capstone_handle(cs_arch, cs_mode, detail=detail)
        cache[key] = md
    return md


def _get_x86_32_cs_pair() -> tuple[capstone.Cs, capstone.Cs]:
    """Return per-thread ``(detail=False, detail=True)`` Capstone handles for x86-32."""
    pair: tuple[capstone.Cs, capstone.Cs] | None = getattr(_cs_tls, "x86_32_pair", None)
    if pair is None:
        pair = (
            get_cs(_DEFAULT_CS_ARCH, _DEFAULT_CS_MODE, detail=False),
            get_cs(_DEFAULT_CS_ARCH, _DEFAULT_CS_MODE, detail=True),
        )
        _cs_tls.x86_32_pair = pair
    return pair


def _get_x86_32_iter_state() -> Any:
    """Return per-thread reusable ``cs_disasm_iter`` state for x86-32, or ``None``.

    Reusing one ``cs_insn`` buffer avoids Capstone's per-call ``cs_malloc``/
    ``cs_free``, ``ctypes.POINTER`` factory call, ``memoryview`` wrapper,
    generator frame, and unused ``op_str`` ASCII decode on the fallback path.
    """
    state = getattr(_cs_tls, "x86_32_iter", False)
    if state is not False:
        return state
    md, md_det = _get_x86_32_cs_pair()
    cs_lib = getattr(capstone, "_cs", None)
    cs_insn_cls = getattr(capstone, "_cs_insn", None)
    disasm_iter = getattr(cs_lib, "cs_disasm_iter", None) if cs_lib is not None else None
    if disasm_iter is None or cs_insn_cls is None:
        _cs_tls.x86_32_iter = None
        return None
    import ctypes

    insn = cs_insn_cls()
    insn_ref = ctypes.byref(insn)
    c_code = ctypes.c_char_p()
    c_size = ctypes.c_size_t()
    c_addr = ctypes.c_uint64()
    c_code_ref = ctypes.byref(c_code)
    c_size_ref = ctypes.byref(c_size)
    c_addr_ref = ctypes.byref(c_addr)
    state = (
        disasm_iter,
        md.csh,
        c_code,
        c_size,
        c_addr,
        c_code_ref,
        c_size_ref,
        c_addr_ref,
        insn,
        insn_ref,
        md_det,
    )
    _cs_tls.x86_32_iter = state
    return state


# ---------------------------------------------------------------------------
# Scoring weights: tuned empirically for MSVC6 x86 binary matching.
# ---------------------------------------------------------------------------
# Prologue bytes weigh extra: a matching entry (calling convention, frame
# setup) is a strong positive signal.
_PROLOGUE_LEN = 20  # first N bytes weighted as prologue
_PROLOGUE_WEIGHT = 3.0  # per-byte weight multiplier for prologue region
_PROLOGUE_BONUS = -100.0  # score reduction (improvement) when first 20 bytes match exactly

# Continuity bonus caps the reward for long matching mnemonic runs,
# preventing a single long match from overwhelming all other signals.
_CONTINUITY_CAP = 20.0  # maximum continuity bonus (points)
_CONTINUITY_PER_INSN = 0.5  # bonus per instruction in longest matching run
_CONTINUITY_MIN_RUN = 4  # a run must be LONGER than this to earn the bonus

# Thresholds above which a constant reads as a relocatable address: image
# bases and absolute VAs sit well above them. The imm32 bound is deliberately
# far above any image base (0x10000000 is unambiguously a VA); lower would
# misclassify ordinary large constants.
_PUSH_IMM_MIN = 0x10000000  # push imm32 / mov reg,imm32
_DISP_ABS_MIN = 0x10000  # |disp32| on a memory operand

# The final score is the weighted sum of the component scores, computed by
# ``Score.total``; the weights live in core.py beside that property.


def normalize_with_reloc_offsets(
    code: bytes,
    reloc_offsets: dict[int, str] | list[int] | None,
    pointer_size: int = 4,
    reloc_widths: dict[int, int] | None = None,
    *,
    _allocate_zero_spans: bool = False,
) -> bytes:
    """Zero relocation slots described by explicit relocation offsets.

    For each offset, zeros ``pointer_size`` consecutive bytes starting at
    that position (or the per-offset width from *reloc_widths* when given).
    When *reloc_offsets* is a dict, only the integer keys are used; the
    symbol-name values are ignored.

    ``_allocate_zero_spans``: when True, always write ``b"\\x00" * span`` so a
    caller can prove the in-place / ``_ZERO4`` hot path keeps the same bytes.
    """
    if reloc_offsets is None:
        return code
    out = bytearray(code)
    code_len = len(out)
    for ro in reloc_offsets:
        # Negative offsets are nonsensical (same rule as
        # _build_invalid_reloc_mask); clamping to 0 would zero a
        # [0, pointer_size) span.
        if ro < 0:
            continue
        width = reloc_widths.get(ro, pointer_size) if reloc_widths else pointer_size
        start = ro
        end = min(ro + width, code_len)
        if start < end:
            # Prefer the shared 4-byte zero; otherwise write in place so the
            # GA/flag-sweep hot path does not allocate a fresh zeros bytes
            # per reloc slot.
            span = end - start
            if _allocate_zero_spans:
                out[start:end] = b"\x00" * span
            elif span == 4:
                out[start:end] = _ZERO4
            else:
                for i in range(start, end):
                    out[i] = 0
    return bytes(out)


def _build_invalid_reloc_mask(
    code: bytes,
    invalid_relocs: list[int] | None,
    pointer_size: int = 4,
    reloc_widths: dict[int, int] | None = None,
) -> list[bool]:
    """Return a per-byte boolean mask of the invalid relocation spans in *code*.

    Each invalid reloc marks ``pointer_size`` consecutive bytes starting at
    its offset.  Used by :func:`diff_functions` so the overlap test per
    instruction is O(1) instead of scanning every invalid reloc.
    """
    if not invalid_relocs:
        return []
    code_len = len(code)
    mask = [False] * code_len
    for ro in invalid_relocs:
        # Capstone insn addresses are offsets into code; negative reloc offsets
        # are nonsensical for the mask and must not wrap via max(0, ro).
        if ro < 0:
            continue
        start = ro
        width = reloc_widths.get(ro, pointer_size) if reloc_widths else pointer_size
        end = min(ro + width, code_len)
        if start < end:
            for i in range(start, end):
                mask[i] = True
    return mask


def _invalid_prefix(mask: list[bool]) -> list[int]:
    """Running count of set bytes in *mask*: ``prefix[end] - prefix[start] > 0``.

    Answers the same overlap question ``any(mask[start:end])`` answered, in
    O(1) per instruction regardless of instruction length, instead of
    slicing a fresh list and scanning it for every exact/reloc pair.
    """
    prefix = [0] * (len(mask) + 1)
    running = 0
    for i, flagged in enumerate(mask, 1):
        if flagged:
            running += 1
        prefix[i] = running
    return prefix


#: ModR/M bytes selecting ``[abs32]`` (mod=00, r/m=101): FF /2 call, FF /4 jmp.
_FF_ABS32_MODRM = frozenset({0x15, 0x25})
#: ModR/M bytes selecting ``[abs32]`` for mov r32 <-> [abs32] (8B/89), any reg.
_MOV_ABS32_MODRM = frozenset({0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D})
#: Single-byte x86-32 opcodes with ModR/M(+SIB)+disp32 memory operands, handled
#: without Capstone detail re-disassembly unless a 0x67 prefix is present.
_STD_MODRM_DISP32_OPS = frozenset(
    {
        0x01,
        0x03,
        0x09,
        0x0B,
        0x11,
        0x13,
        0x19,
        0x1B,
        0x21,
        0x23,
        0x29,
        0x2B,
        0x31,
        0x33,
        0x39,
        0x3B,
        0x81,
        0x83,
        0x85,
        0x89,
        0x8B,
        0x8D,
        0xC7,
    }
)
_ZERO4 = b"\x00\x00\x00\x00"


def _zero_u32_at(out: bytearray, addr: int, start: int) -> None:
    """Zero four little-endian bytes of *out* starting at *addr + start*."""
    pos = addr + start
    end = pos + 4
    out_len = len(out)
    if end <= out_len:
        out[pos:end] = _ZERO4
    elif pos < out_len:
        out[pos:] = b"\x00" * (out_len - pos)


def _zero_reloc_common(
    addr: int, size: int, b: bytes, op0: int, after: int, out: bytearray
) -> bool:
    """Zero common 32-bit relocatable fields (call/jmp/mov abs32, cmp/jcc near, push imm32, indirect abs32).

    Returns True if a common pattern was matched and handled, False otherwise.
    """
    b_len = len(b)
    # call rel32 / jmp rel32 / MOV abs32 (A0-A3)
    if op0 in (0xE8, 0xE9, 0xA0, 0xA1, 0xA2, 0xA3):
        # The field follows the opcode, not offset 1: with a prefix (66 A1 …)
        # zeroing from 1 clobbered the opcode.
        _zero_u32_at(out, addr, after)
        return True
    # cmp [abs32], imm8 / conditional jmp near (0F 8x rel32)
    if (op0 == 0x83 and after < b_len and b[after] == 0x3D) or (
        op0 == 0x0F and after < b_len and (b[after] & 0xF0) == 0x80
    ):
        # 83 3D: disp32 at after+1; 0F 8x: rel32 at after+1 (after the 0F secondary).
        if size >= after + 5:
            _zero_u32_at(out, addr, after + 1)
        return True
    # push imm32 (if it looks like an address)
    if op0 == 0x68 or 0xB8 <= op0 <= 0xBF:
        if after + 4 <= b_len:
            imm = int.from_bytes(b[after : after + 4], byteorder="little")
            if imm > _PUSH_IMM_MIN:
                _zero_u32_at(out, addr, after)
        return True
    # call/jmp dword ptr [abs32] (FF 15/25) or mov reg,[abs32] / mov [abs32],reg
    if (
        size >= after + 5
        and after < b_len
        and (
            (op0 == 0xFF and b[after] in _FF_ABS32_MODRM)
            or (op0 in (0x8B, 0x89) and b[after] in _MOV_ABS32_MODRM)
        )
    ):
        _zero_u32_at(out, addr, after + 1)
        return True
    return False


def _zero_reloc_fields(insn: capstone.CsInsn, out: bytearray) -> None:
    """Zero the relocatable fields of one detail-disassembled x86-32 insn.

    Called by :func:`_normalize_and_mnems_x86_32`, which merges normalization
    and mnemonic extraction into one candidate disassembly for the GA hot path.

    Hot-path notes (the GA scores thousands of candidates): every relocatable
    field is a 32-bit immediate/displacement, so an instruction shorter than
    5 bytes can never carry one — those return before any attribute access
    (capstone attribute reads are the per-instruction cost).

    All payload indexes are relative to :func:`_opcode_index` so a legacy
    prefix (segment override, ``66``, ``F2``/``F3``, ``F0``) does not make the
    matcher read the opcode byte as ModR/M, miss a near ``jcc``, or clobber
    the opcode when zeroing a ``push imm32``.
    """
    if not insn.opcode:
        return
    size = insn.size
    if size < 5:
        return  # no room for a 32-bit relocatable field
    addr = insn.address
    b = insn.bytes
    opi = _opcode_index(b)
    op0 = insn.opcode[0]
    # Byte immediately after the (first) opcode byte: ModR/M or 0F secondary.
    after = opi + 1
    if _zero_reloc_common(addr, size, b, op0, after, out):
        return

    # Fallback: any disp32 that looks like an address (> _DISP_ABS_MIN), e.g.
    # SIB+disp32, lea reg, [reg*scale + disp32]. Instructions under 6 bytes
    # (opcode + modrm + disp32) skip the detail reads.
    if size >= 6 and insn.disp_size == 4 and insn.disp_offset > 0:
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM:
                disp = op.mem.disp
                if disp > _DISP_ABS_MIN or disp < -_DISP_ABS_MIN:
                    _zero_u32_at(out, addr, insn.disp_offset)


def _normalize_reloc_non_x86(code: bytes, cs_arch: int, cs_mode: int) -> bytes:
    """Zero relocatable branch/call target fields for MIPS/PPC/SH (ROADMAP 0.2).

    ``score_candidate``'s heuristic fallback (no explicit ``reloc_offsets``)
    zeroed x86-32 fields but returned other arches' bytes unchanged, so a
    MIPS ``jal``/PPC ``bl``/SH ``bra`` pair differing only in target scored
    as a byte mismatch instead of a relocation.  Only the target field is
    masked; opcode and link/absolute bits survive (``LK`` distinguishes
    ``b`` from ``bl``), endianness follows ``cs_mode`` (default BE for these
    arches per ``capstone_config_for``).  Other arches stay unchanged.
    """
    if cs_arch == capstone.CS_ARCH_MIPS:
        mnems, size, keep = ("j", "jal"), 4, 0xFC000000  # low 26 bits: word target
    elif cs_arch == capstone.CS_ARCH_PPC:
        mnems, size, keep = ("b", "bl"), 4, 0xFC000003  # LI bits 29..6; AA/LK kept
    elif cs_arch == capstone.CS_ARCH_SH:
        mnems, size, keep = ("bra", "bsr"), 2, 0xF000  # low 12 bits: disp12
    else:
        return code
    endian: Any = "big" if cs_mode & capstone.CS_MODE_BIG_ENDIAN else "little"
    out = bytearray(code)
    md = get_cs(cs_arch, cs_mode, detail=False)
    for addr, isize, mnem, _op in md.disasm_lite(code, 0):
        if mnem in mnems and isize == size and addr >= 0 and addr + size <= len(code):
            word = int.from_bytes(code[addr : addr + size], endian)
            out[addr : addr + size] = (word & keep).to_bytes(size, endian)
    return bytes(out)


_UNPACK_U32 = struct.Struct("<I").unpack_from
_UNPACK_I32 = struct.Struct("<i").unpack_from

#: x86-32 Jcc mnemonics ordered by the low nibble of ``0x70+n`` / ``0x0F80+n``.
#: Shared by the GA normalizer, similarity histograms, and instruction clones.
X86_32_JCC_MNEMS: tuple[str, ...] = (
    "jo",
    "jno",
    "jb",
    "jae",
    "je",
    "jne",
    "jbe",
    "ja",
    "js",
    "jns",
    "jp",
    "jnp",
    "jl",
    "jge",
    "jle",
    "jg",
)
#: Group-1 ALU mnemonics ordered by ModR/M ``reg`` for ``0x80``/``0x83``.
X86_32_GRP1_MNEMS: tuple[str, ...] = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")
#: Group-2 shift/rotate mnemonics ordered by ModR/M ``reg`` for ``0xC0``/``0xC1``.
_X86_32_GRP2_MNEMS: tuple[str, ...] = ("rol", "ror", "rcl", "rcr", "shl", "shr", "sal", "sar")
#: Opcode-byte → mnemonic for inc/dec/push/pop-reg, nop, cwde, cdq, ret, leave, and int3.
X86_32_ONE_BYTE_MNEMS: tuple[str | None, ...] = tuple(
    "inc"
    if 0x40 <= op <= 0x47
    else "dec"
    if 0x48 <= op <= 0x4F
    else "push"
    if 0x50 <= op <= 0x57
    else "pop"
    if 0x58 <= op <= 0x5F
    else {0x90: "nop", 0x98: "cwde", 0x99: "cdq", 0xC3: "ret", 0xC9: "leave", 0xCC: "int3"}.get(op)
    for op in range(256)
)
#: Opcode-byte → mnemonic for common ModR/M ALU / mov / lea / test forms (8-bit and 32-bit).
X86_32_MODRM_MNEMS: tuple[str | None, ...] = tuple(
    {
        0x00: "add",
        0x01: "add",
        0x02: "add",
        0x03: "add",
        0x08: "or",
        0x09: "or",
        0x0A: "or",
        0x0B: "or",
        0x20: "and",
        0x21: "and",
        0x22: "and",
        0x23: "and",
        0x28: "sub",
        0x29: "sub",
        0x2A: "sub",
        0x2B: "sub",
        0x30: "xor",
        0x31: "xor",
        0x32: "xor",
        0x33: "xor",
        0x38: "cmp",
        0x39: "cmp",
        0x3A: "cmp",
        0x3B: "cmp",
        0x84: "test",
        0x85: "test",
        0x88: "mov",
        0x89: "mov",
        0x8A: "mov",
        0x8B: "mov",
        0x8D: "lea",
    }.get(op)
    for op in range(256)
)
#: Fast x86-32 register-mask classification by first raw byte:
#: 0=fallback (prefixes/0F/rare), 1=no reg bits (return norm unchanged),
#: 2=opcode-reg at offset 0 (40..5F, 90..97, B8..BF), 3=ModR/M at offset 1.
_X86_32_REG_MASK_KIND: tuple[int, ...] = tuple(
    2
    if (0x40 <= op <= 0x5F or 0x90 <= op <= 0x97 or 0xB8 <= op <= 0xBF)
    else 1
    if (
        0x70 <= op <= 0x7F
        or 0xA0 <= op <= 0xA3
        or op in (0x68, 0x6A, 0x98, 0x99, 0xC2, 0xC3, 0xC9, 0xCC, 0xE8, 0xE9, 0xEB)
    )
    else 3
    if (
        X86_32_MODRM_MNEMS[op] is not None
        or op in (0x80, 0x81, 0x83, 0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3)
    )
    else 0
    for op in range(256)
)


def _normalize_and_mnems_via_detail(
    code: bytes, cs_arch: int = _DEFAULT_CS_ARCH, cs_mode: int = _DEFAULT_CS_MODE
) -> tuple[bytes, list[str]]:
    """Detail-walk normalization plus a separate mnemonic pass (the pre-merge form).

    Kept so :func:`_normalize_and_mnems_x86_32` can prove its raw-byte fast
    path still matches Capstone's detail walk after a decoder or reloc change.
    """
    md_det = get_cs(cs_arch, cs_mode, detail=True)
    md = get_cs(cs_arch, cs_mode, detail=False)
    out = bytearray(code)
    for insn in md_det.disasm(code, 0):
        _zero_reloc_fields(insn, out)
    mnems = [mnem for _addr, _size, mnem, _op in md.disasm_lite(code, 0)]
    return bytes(out), mnems


#: Single-lookup dispatch kind for ``_normalize_and_mnems_x86_32`` (256 entries):
#: 0=fallback, 1=1B, 2=ModR/M ALU/mov/lea/test, 3=5B call/jmp/moffs32,
#: 4=5B mov/push imm32, 5=2B jcc/jmp/push imm8, 6=0x83, 7=0xC0/0xC1,
#: 8=0xC2 ret imm16, 9=0x0F jcc rel32, 10=0xFF indirect abs32.
_X86_32_NORM_KIND: tuple[int, ...] = tuple(
    1
    if X86_32_ONE_BYTE_MNEMS[op] is not None
    else 2
    if X86_32_MODRM_MNEMS[op] is not None
    else 3
    if (op in (0xE8, 0xE9) or 0xA0 <= op <= 0xA3)
    else 4
    if (op == 0x68 or 0xB8 <= op <= 0xBF)
    else 5
    if (0x70 <= op <= 0x7F or op in (0xEB, 0x6A))
    else 6
    if op == 0x83
    else 7
    if op in (0xC0, 0xC1)
    else 8
    if op == 0xC2
    else 9
    if op == 0x0F
    else 10
    if op == 0xFF
    else 0
    for op in range(256)
)
_X86_32_FIXED_MNEM: tuple[str, ...] = tuple(
    "call"
    if op == 0xE8
    else "jmp"
    if op in (0xE9, 0xEB)
    else "mov"
    if (0xB8 <= op <= 0xBF or 0xA0 <= op <= 0xA3)
    else "push"
    if op in (0x68, 0x6A)
    else X86_32_JCC_MNEMS[op - 0x70]
    if 0x70 <= op <= 0x7F
    else ""
    for op in range(256)
)


_PACK_U32_INTO = struct.Struct("<I").pack_into
_X86_32_OP_MNEM: tuple[str, ...] = tuple(
    X86_32_ONE_BYTE_MNEMS[op] or X86_32_MODRM_MNEMS[op] or _X86_32_FIXED_MNEM[op]
    for op in range(256)
)
#: 256-entry ModR/M decode table for 1-byte ModR/M opcodes:
#: ``> 0`` = exact length with no disp32 (2, 3, or 4);
#: ``0`` = ``mod==0, rm==4`` (check SIB);
#: ``-6`` = ``mod==0, rm==5`` (6 bytes, disp32 at +2, always zero for 0x89/0x8B);
#: ``-7`` = ``mod==2, rm!=4`` (6 bytes, disp32 at +2, threshold check);
#: ``-8`` = ``mod==2, rm==4`` (7 bytes, disp32 at +3, threshold check).
_X86_32_MODRM_INFO: tuple[int, ...] = tuple(
    2
    if (m >> 6) == 3
    else (4 if (m & 7) == 4 else 3)
    if (m >> 6) == 1
    else (-6 if (m & 7) == 5 else (0 if (m & 7) == 4 else 2))
    if (m >> 6) == 0
    else (-8 if (m & 7) == 4 else -7)
    for m in range(256)
)
#: Frequency-ordered dispatch kind for the bounds-check-free fast loop in
#: ``_normalize_and_mnems_x86_32`` (1=ModR/M, 2=5B mov/push imm32,
#: 3=5B call/jmp/moffs32, 4=0x83, 5=1B, 6=2B, 7=0xFF, 8=0x0F jcc,
#: 9=0xC0/0xC1 shift/rotate imm8, 10=0xC2 ret imm16, 0=tail/fallback).
_X86_32_FAST_KIND_MAP: tuple[int, ...] = (0, 5, 1, 3, 2, 6, 4, 9, 10, 8, 7)
_X86_32_FAST_NORM_KIND: tuple[int, ...] = tuple(_X86_32_FAST_KIND_MAP[k] for k in _X86_32_NORM_KIND)

#: Compact 1-byte mnemonic IDs for the fast x86-32 decoder so ``score_candidate``
#: can hand ``bytes`` to ``rapidfuzz.distance.LCSseq`` (~2x faster than ``list[str]``).
_X86_32_MNEM_LIST: tuple[str, ...] = tuple(
    dict.fromkeys(
        (
            *(m for m in _X86_32_OP_MNEM if m),
            *X86_32_JCC_MNEMS,
            *X86_32_GRP1_MNEMS,
            *_X86_32_GRP2_MNEMS,
            "call",
            "jmp",
            "cmp",
        )
    )
)
_X86_32_MNEM_TO_ID: dict[str, int] = {m: i for i, m in enumerate(_X86_32_MNEM_LIST)}
_X86_32_MNEM_BYTES_TO_ID: dict[bytes, int] = {
    m.encode("ascii"): i for i, m in enumerate(_X86_32_MNEM_LIST)
}
_X86_32_OP_MNEM_ID: tuple[int, ...] = tuple(
    _X86_32_MNEM_TO_ID[m] if m else 0 for m in _X86_32_OP_MNEM
)
_X86_32_JCC_ID: tuple[int, ...] = tuple(_X86_32_MNEM_TO_ID[m] for m in X86_32_JCC_MNEMS)
_X86_32_GRP1_ID: tuple[int, ...] = tuple(_X86_32_MNEM_TO_ID[m] for m in X86_32_GRP1_MNEMS)
_X86_32_GRP2_ID: tuple[int, ...] = tuple(_X86_32_MNEM_TO_ID[m] for m in _X86_32_GRP2_MNEMS)
_X86_32_CALL_ID: int = _X86_32_MNEM_TO_ID["call"]
_X86_32_JMP_ID: int = _X86_32_MNEM_TO_ID["jmp"]
_X86_32_CMP_ID: int = _X86_32_MNEM_TO_ID["cmp"]
_X86_32_RET_ID: int = _X86_32_MNEM_TO_ID["ret"]


def _normalize_and_mnems_x86_32(
    code: bytes,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
    *,
    _via_detail_pass: bool = False,
    _start: tuple[bytearray, list[str], int] | None = None,
) -> tuple[bytes, list[str]]:
    """Normalize relocatable fields AND collect mnemonics in ONE disassembly.

    The GA/flag-sweep hot path needs both (heuristic reloc scoring +
    mnemonic similarity) but disassembled the candidate twice: once with
    ``detail=True`` for normalization, once without for mnemonics.  The
    mnemonic list does not depend on the address base or detail mode, so a
    single pass serves both.

    Hot-path note: common unprefixed x86-32 instructions are decoded and
    normalized directly from raw bytes without crossing into Capstone's
    ctypes/Python decode loop; any unhandled opcode, prefix, or truncated
    encoding falls back to single-instruction ``disasm_lite`` +
    :func:`_zero_reloc_fields_raw` for identical semantics.

    ``_via_detail_pass``: when True, run the old two-pass Capstone reference
    so a caller can prove the fast decoder keeps the same bytes and mnemonics.
    """
    x86_32 = cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE
    if not x86_32:
        md = get_cs(cs_arch, cs_mode, detail=False)
        mnems = [mnem for _addr, _size, mnem, _op in md.disasm_lite(code, 0)]
        return _normalize_reloc_non_x86(code, cs_arch, cs_mode), mnems
    if _via_detail_pass:
        return _normalize_and_mnems_via_detail(code, cs_arch, cs_mode)

    code_len = len(code)
    if _start is not None:
        out, mnems, pos = _start
    else:
        out = bytearray(code)
        mnems = []
        pos = 0
    append_mnem = mnems.append
    pack_u32 = _PACK_U32_INTO
    fast_kind = _X86_32_FAST_NORM_KIND
    norm_kind = _X86_32_NORM_KIND
    op_mnem = _X86_32_OP_MNEM
    modrm_info = _X86_32_MODRM_INFO
    jcc_mnems = X86_32_JCC_MNEMS
    grp1_mnems = X86_32_GRP1_MNEMS
    grp2_mnems = _X86_32_GRP2_MNEMS
    md: capstone.Cs | None = None
    md_det: capstone.Cs | None = None

    # Fast loop: every handled instruction is <= 8 bytes, so skip per-instruction
    # bounds checks while at least 8 bytes remain.
    fast_end = code_len - 8
    while pos < fast_end:
        op0 = code[pos]
        kind = fast_kind[op0]

        if kind == 1:
            # Standard 1-byte ModR/M ALU / mov / lea / test instructions.
            modrm = code[pos + 1]
            mi = modrm_info[modrm]
            if mi > 0:
                if op0 == 0x8D and modrm >= 0xC0:  # lea reg, reg is invalid in x86
                    break
                append_mnem(op_mnem[op0])
                pos += mi
                continue
            append_mnem(op_mnem[op0])
            if mi == -6:
                if op0 in (0x8B, 0x89):
                    pack_u32(out, pos + 2, 0)
                else:
                    b3 = code[pos + 5]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 4] > 1
                                or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 4] < 0xFF)
                    ):
                        pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            if mi == 0:
                if (code[pos + 2] & 7) == 5:
                    b3 = code[pos + 6]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 5] > 1
                                or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 5] < 0xFF)
                    ):
                        pack_u32(out, pos + 3, 0)
                    pos += 7
                else:
                    pos += 3
                continue
            if mi == -7:
                b3 = code[pos + 5]
                if (
                    0 < b3 < 0xFF
                    or (
                        b3 == 0
                        and (
                            code[pos + 4] > 1
                            or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                        )
                    )
                    or (b3 == 0xFF and code[pos + 4] < 0xFF)
                ):
                    pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            # mod == 2, rm == 4: 7 bytes, disp32 at +3.
            b3 = code[pos + 6]
            if (
                0 < b3 < 0xFF
                or (
                    b3 == 0
                    and (
                        code[pos + 5] > 1
                        or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                    )
                )
                or (b3 == 0xFF and code[pos + 5] < 0xFF)
            ):
                pack_u32(out, pos + 3, 0)
            pos += 7
            continue
        if kind == 2:
            # 5-byte mov reg, imm32 or push imm32: zero imm32 iff u32 > 0x10000000.
            append_mnem(op_mnem[op0])
            b3 = code[pos + 4]
            if b3 > 0x10 or (b3 == 0x10 and (code[pos + 3] or code[pos + 2] or code[pos + 1])):
                pack_u32(out, pos + 1, 0)
            pos += 5
            continue
        if kind == 3:
            # 5-byte call/jmp rel32, mov al/eax [moffs32].
            append_mnem(op_mnem[op0])
            pack_u32(out, pos + 1, 0)
            pos += 5
            continue
        if kind == 4:
            # 0x83 ALU r/m32, imm8.
            modrm = code[pos + 1]
            mod = modrm >> 6
            if mod == 3:
                append_mnem(grp1_mnems[(modrm >> 3) & 7])
                pos += 3
                continue
            if mod == 1:
                append_mnem(grp1_mnems[(modrm >> 3) & 7])
                pos += 5 if (modrm & 7) == 4 else 4
                continue
            if modrm == 0x3D:
                append_mnem("cmp")
                pack_u32(out, pos + 2, 0)
                pos += 7
                continue
            break
        if kind == 5:
            # 1-byte instructions.
            append_mnem(op_mnem[op0])
            pos += 1
            continue
        if kind == 6:
            # 2-byte short branches & push imm8.
            append_mnem(op_mnem[op0])
            pos += 2
            continue
        if kind == 7:
            # 6-byte indirect call/jmp [abs32] (FF 15 / FF 25).
            op1 = code[pos + 1]
            if op1 == 0x15:
                append_mnem("call")
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            if op1 == 0x25:
                append_mnem("jmp")
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            break
        if kind == 8:
            # 6-byte near jcc (0F 8x rel32).
            op1 = code[pos + 1]
            if 0x80 <= op1 <= 0x8F:
                append_mnem(jcc_mnems[op1 - 0x80])
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            break
        if kind == 9:
            # 0xC0/0xC1 shift/rotate r/m, imm8 (Group 2); max length 8 bytes.
            modrm = code[pos + 1]
            mod = modrm >> 6
            if mod == 3:
                append_mnem(grp2_mnems[(modrm >> 3) & 7])
                pos += 3
                continue
            rm = modrm & 7
            if mod == 1:
                append_mnem(grp2_mnems[(modrm >> 3) & 7])
                pos += 5 if rm == 4 else 4
                continue
            if mod == 0:
                if rm == 5:
                    append_mnem(grp2_mnems[(modrm >> 3) & 7])
                    b3 = code[pos + 5]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 4] > 1
                                or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 4] < 0xFF)
                    ):
                        pack_u32(out, pos + 2, 0)
                    pos += 7
                    continue
                if rm == 4:
                    append_mnem(grp2_mnems[(modrm >> 3) & 7])
                    if (code[pos + 2] & 7) == 5:
                        b3 = code[pos + 6]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 5] > 1
                                    or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 5] < 0xFF)
                        ):
                            pack_u32(out, pos + 3, 0)
                        pos += 8
                    else:
                        pos += 4
                    continue
                append_mnem(grp2_mnems[(modrm >> 3) & 7])
                pos += 3
                continue
            # ModR/M mode 2 (32-bit displacement).
            append_mnem(grp2_mnems[(modrm >> 3) & 7])
            if rm == 4:
                b3 = code[pos + 6]
                if (
                    0 < b3 < 0xFF
                    or (
                        b3 == 0
                        and (
                            code[pos + 5] > 1
                            or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                        )
                    )
                    or (b3 == 0xFF and code[pos + 5] < 0xFF)
                ):
                    pack_u32(out, pos + 3, 0)
                pos += 8
            else:
                b3 = code[pos + 5]
                if (
                    0 < b3 < 0xFF
                    or (
                        b3 == 0
                        and (
                            code[pos + 4] > 1
                            or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                        )
                    )
                    or (b3 == 0xFF and code[pos + 4] < 0xFF)
                ):
                    pack_u32(out, pos + 2, 0)
                pos += 7
            continue
        if kind == 10:
            # 3-byte ret imm16 (0xC2).
            append_mnem("ret")
            pos += 3
            continue
        break

    # Safe tail / fallback loop with full bounds checks and Capstone fallback.
    while pos < code_len:
        op0 = code[pos]
        kind = norm_kind[op0]

        if kind == 2:
            if pos + 2 <= code_len:
                modrm = code[pos + 1]
                mi = modrm_info[modrm]
                if mi > 0:
                    if (op0 != 0x8D or modrm < 0xC0) and pos + mi <= code_len:
                        append_mnem(op_mnem[op0])
                        pos += mi
                        continue
                elif mi == -6:
                    if pos + 6 <= code_len:
                        append_mnem(op_mnem[op0])
                        if op0 in (0x8B, 0x89):
                            pack_u32(out, pos + 2, 0)
                        else:
                            b3 = code[pos + 5]
                            if (
                                0 < b3 < 0xFF
                                or (
                                    b3 == 0
                                    and (
                                        code[pos + 4] > 1
                                        or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                                    )
                                )
                                or (b3 == 0xFF and code[pos + 4] < 0xFF)
                            ):
                                pack_u32(out, pos + 2, 0)
                        pos += 6
                        continue
                elif mi == 0:
                    if pos + 3 <= code_len:
                        if (code[pos + 2] & 7) == 5:
                            if pos + 7 <= code_len:
                                append_mnem(op_mnem[op0])
                                b3 = code[pos + 6]
                                if (
                                    0 < b3 < 0xFF
                                    or (
                                        b3 == 0
                                        and (
                                            code[pos + 5] > 1
                                            or (
                                                code[pos + 5] == 1
                                                and (code[pos + 4] or code[pos + 3])
                                            )
                                        )
                                    )
                                    or (b3 == 0xFF and code[pos + 5] < 0xFF)
                                ):
                                    pack_u32(out, pos + 3, 0)
                                pos += 7
                                continue
                        else:
                            append_mnem(op_mnem[op0])
                            pos += 3
                            continue
                elif mi == -7:
                    if pos + 6 <= code_len:
                        append_mnem(op_mnem[op0])
                        b3 = code[pos + 5]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 4] > 1
                                    or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 4] < 0xFF)
                        ):
                            pack_u32(out, pos + 2, 0)
                        pos += 6
                        continue
                elif pos + 7 <= code_len:  # mi == -8
                    append_mnem(op_mnem[op0])
                    b3 = code[pos + 6]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 5] > 1
                                or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 5] < 0xFF)
                    ):
                        pack_u32(out, pos + 3, 0)
                    pos += 7
                    continue
        elif kind == 1:
            append_mnem(op_mnem[op0])
            pos += 1
            continue
        elif kind == 4:
            if pos + 5 <= code_len:
                append_mnem(op_mnem[op0])
                b3 = code[pos + 4]
                if b3 > 0x10 or (b3 == 0x10 and (code[pos + 3] or code[pos + 2] or code[pos + 1])):
                    pack_u32(out, pos + 1, 0)
                pos += 5
                continue
        elif kind == 5:
            if pos + 2 <= code_len:
                append_mnem(op_mnem[op0])
                pos += 2
                continue
        elif kind == 3:
            if pos + 5 <= code_len:
                append_mnem(op_mnem[op0])
                pack_u32(out, pos + 1, 0)
                pos += 5
                continue
        elif kind == 6:
            if pos + 2 <= code_len:
                modrm = code[pos + 1]
                mod = modrm >> 6
                if mod == 3 and pos + 3 <= code_len:
                    append_mnem(grp1_mnems[(modrm >> 3) & 7])
                    pos += 3
                    continue
                if mod == 1:
                    ilen = 5 if (modrm & 7) == 4 else 4
                    if pos + ilen <= code_len:
                        append_mnem(grp1_mnems[(modrm >> 3) & 7])
                        pos += ilen
                        continue
                if modrm == 0x3D and pos + 7 <= code_len:
                    append_mnem("cmp")
                    pack_u32(out, pos + 2, 0)
                    pos += 7
                    continue
        elif kind == 7:
            # 0xC0/0xC1 shift/rotate r/m, imm8 (Group 2).
            if pos + 2 <= code_len:
                modrm = code[pos + 1]
                mod = modrm >> 6
                rm = modrm & 7
                if mod == 3 and pos + 3 <= code_len:
                    append_mnem(grp2_mnems[(modrm >> 3) & 7])
                    pos += 3
                    continue
                if mod == 1:
                    ilen = 5 if rm == 4 else 4
                    if pos + ilen <= code_len:
                        append_mnem(grp2_mnems[(modrm >> 3) & 7])
                        pos += ilen
                        continue
                if mod == 0:
                    if rm == 5 and pos + 7 <= code_len:
                        append_mnem(grp2_mnems[(modrm >> 3) & 7])
                        b3 = code[pos + 5]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 4] > 1
                                    or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 4] < 0xFF)
                        ):
                            pack_u32(out, pos + 2, 0)
                        pos += 7
                        continue
                    if rm == 4:
                        if pos + 4 <= code_len:
                            if (code[pos + 2] & 7) == 5:
                                if pos + 8 <= code_len:
                                    append_mnem(grp2_mnems[(modrm >> 3) & 7])
                                    b3 = code[pos + 6]
                                    if (
                                        0 < b3 < 0xFF
                                        or (
                                            b3 == 0
                                            and (
                                                code[pos + 5] > 1
                                                or (
                                                    code[pos + 5] == 1
                                                    and (code[pos + 4] or code[pos + 3])
                                                )
                                            )
                                        )
                                        or (b3 == 0xFF and code[pos + 5] < 0xFF)
                                    ):
                                        pack_u32(out, pos + 3, 0)
                                    pos += 8
                                    continue
                            else:
                                append_mnem(grp2_mnems[(modrm >> 3) & 7])
                                pos += 4
                                continue
                    elif rm != 5 and pos + 3 <= code_len:
                        append_mnem(grp2_mnems[(modrm >> 3) & 7])
                        pos += 3
                        continue
                elif mod == 2:
                    if rm == 4:
                        if pos + 8 <= code_len:
                            append_mnem(grp2_mnems[(modrm >> 3) & 7])
                            b3 = code[pos + 6]
                            if (
                                0 < b3 < 0xFF
                                or (
                                    b3 == 0
                                    and (
                                        code[pos + 5] > 1
                                        or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                                    )
                                )
                                or (b3 == 0xFF and code[pos + 5] < 0xFF)
                            ):
                                pack_u32(out, pos + 3, 0)
                            pos += 8
                            continue
                    elif pos + 7 <= code_len:
                        append_mnem(grp2_mnems[(modrm >> 3) & 7])
                        b3 = code[pos + 5]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 4] > 1
                                    or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 4] < 0xFF)
                        ):
                            pack_u32(out, pos + 2, 0)
                        pos += 7
                        continue
        elif kind == 8:
            if pos + 3 <= code_len:
                append_mnem("ret")
                pos += 3
                continue
        elif kind == 9:
            if pos + 6 <= code_len:
                op1 = code[pos + 1]
                if 0x80 <= op1 <= 0x8F:
                    append_mnem(jcc_mnems[op1 - 0x80])
                    pack_u32(out, pos + 2, 0)
                    pos += 6
                    continue
        elif kind == 10 and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if op1 == 0x15:
                append_mnem("call")
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            if op1 == 0x25:
                append_mnem("jmp")
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue

        # Fallback: single-instruction Capstone disasm for prefixes, FPU, SSE, etc.
        insn_slice = code[pos : pos + X86_MAX_INSN_BYTES]
        iter_state = _get_x86_32_iter_state()
        if iter_state is not None:
            (
                disasm_iter,
                csh,
                c_code,
                c_size,
                c_addr,
                c_code_ref,
                c_size_ref,
                c_addr_ref,
                insn,
                insn_ref,
                md_det,
            ) = iter_state
            c_code.value = insn_slice
            c_size.value = len(insn_slice)
            c_addr.value = pos
            if not disasm_iter(csh, c_code_ref, c_size_ref, c_addr_ref, insn_ref):
                break
            size = insn.size
            append_mnem(insn.mnemonic.decode("ascii"))
            if size >= 5:
                _zero_reloc_fields_raw(pos, size, code[pos : pos + size], out, md_det)
            pos += size
            continue
        if md is None:
            md, md_det = _get_x86_32_cs_pair()
        decoded = next(md.disasm_lite(insn_slice, pos, count=1), None)
        if decoded is None:
            break
        addr, size, mnem, _op = decoded
        append_mnem(mnem)
        if size >= 5 and md_det is not None:
            _zero_reloc_fields_raw(addr, size, code[addr : addr + size], out, md_det)
        pos += size

    return bytes(out), mnems


def _mnems_to_ids(mnems: list[str] | tuple[str, ...]) -> bytes | None:
    """Encode a mnemonic sequence into compact 1-byte IDs, or ``None`` on an unknown mnemonic."""
    last = getattr(_cs_tls, "last_mnem_ids", None)
    if last is not None:
        last_mnems, last_ids = last
        if last_mnems == mnems:
            return last_ids
    try:
        ids = bytes(map(_X86_32_MNEM_TO_ID.__getitem__, mnems))
    except KeyError:
        return None
    _cs_tls.last_mnem_ids = (mnems if type(mnems) is tuple else list(mnems), ids)
    return ids


def _normalize_and_mnem_ids_x86_32(code: bytes) -> tuple[bytes | bytearray, bytes | list[str]]:
    """Single-pass x86-32 normalizer returning ``(norm_bytes, mnem_ids_or_list)``.

    Stays on compact 1-byte mnemonic IDs for ``rapidfuzz.distance.LCSseq`` and
    handles unhandled opcodes via single-instruction Capstone fallback in place
    so neither ``out`` nor decoded instructions are discarded on a fallback.
    Only widens to ``list[str]`` (resuming from ``pos``) when Capstone yields a
    mnemonic outside :data:`_X86_32_MNEM_TO_ID`.
    """
    code_len = len(code)
    out = bytearray(code)
    mnem_ids: list[int] = []
    append_id = mnem_ids.append
    pack_u32 = _PACK_U32_INTO
    fast_kind = _X86_32_FAST_NORM_KIND
    op_id = _X86_32_OP_MNEM_ID
    modrm_info = _X86_32_MODRM_INFO
    jcc_id = _X86_32_JCC_ID
    grp1_id = _X86_32_GRP1_ID
    grp2_id = _X86_32_GRP2_ID
    call_id = _X86_32_CALL_ID
    jmp_id = _X86_32_JMP_ID
    cmp_id = _X86_32_CMP_ID
    ret_id = _X86_32_RET_ID
    md: capstone.Cs | None = None
    md_det: capstone.Cs | None = None

    pos = 0
    fast_end = code_len - 8
    while True:
        while pos < fast_end:
            op0 = code[pos]
            kind = fast_kind[op0]

            if kind == 1:
                modrm = code[pos + 1]
                mi = modrm_info[modrm]
                if mi > 0:
                    if op0 == 0x8D and modrm >= 0xC0:
                        break
                    append_id(op_id[op0])
                    pos += mi
                    continue
                append_id(op_id[op0])
                if mi == -6:
                    if op0 in (0x8B, 0x89):
                        pack_u32(out, pos + 2, 0)
                    else:
                        b3 = code[pos + 5]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 4] > 1
                                    or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 4] < 0xFF)
                        ):
                            pack_u32(out, pos + 2, 0)
                    pos += 6
                    continue
                if mi == 0:
                    if (code[pos + 2] & 7) == 5:
                        b3 = code[pos + 6]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 5] > 1
                                    or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 5] < 0xFF)
                        ):
                            pack_u32(out, pos + 3, 0)
                        pos += 7
                    else:
                        pos += 3
                    continue
                if mi == -7:
                    b3 = code[pos + 5]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 4] > 1
                                or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 4] < 0xFF)
                    ):
                        pack_u32(out, pos + 2, 0)
                    pos += 6
                    continue
                b3 = code[pos + 6]
                if (
                    0 < b3 < 0xFF
                    or (
                        b3 == 0
                        and (
                            code[pos + 5] > 1
                            or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                        )
                    )
                    or (b3 == 0xFF and code[pos + 5] < 0xFF)
                ):
                    pack_u32(out, pos + 3, 0)
                pos += 7
                continue
            if kind == 2:
                append_id(op_id[op0])
                b3 = code[pos + 4]
                if b3 > 0x10 or (b3 == 0x10 and (code[pos + 3] or code[pos + 2] or code[pos + 1])):
                    pack_u32(out, pos + 1, 0)
                pos += 5
                continue
            if kind == 3:
                append_id(op_id[op0])
                pack_u32(out, pos + 1, 0)
                pos += 5
                continue
            if kind == 4:
                modrm = code[pos + 1]
                mod = modrm >> 6
                if mod == 3:
                    append_id(grp1_id[(modrm >> 3) & 7])
                    pos += 3
                    continue
                if mod == 1:
                    append_id(grp1_id[(modrm >> 3) & 7])
                    pos += 5 if (modrm & 7) == 4 else 4
                    continue
                if modrm == 0x3D:
                    append_id(cmp_id)
                    pack_u32(out, pos + 2, 0)
                    pos += 7
                    continue
                break
            if kind == 5:
                append_id(op_id[op0])
                pos += 1
                continue
            if kind == 6:
                append_id(op_id[op0])
                pos += 2
                continue
            if kind == 7:
                op1 = code[pos + 1]
                if op1 == 0x15:
                    append_id(call_id)
                    pack_u32(out, pos + 2, 0)
                    pos += 6
                    continue
                if op1 == 0x25:
                    append_id(jmp_id)
                    pack_u32(out, pos + 2, 0)
                    pos += 6
                    continue
                break
            if kind == 8:
                op1 = code[pos + 1]
                if 0x80 <= op1 <= 0x8F:
                    append_id(jcc_id[op1 - 0x80])
                    pack_u32(out, pos + 2, 0)
                    pos += 6
                    continue
                break
            if kind == 9:
                modrm = code[pos + 1]
                mod = modrm >> 6
                if mod == 3:
                    append_id(grp2_id[(modrm >> 3) & 7])
                    pos += 3
                    continue
                rm = modrm & 7
                if mod == 1:
                    append_id(grp2_id[(modrm >> 3) & 7])
                    pos += 5 if rm == 4 else 4
                    continue
                if mod == 0:
                    if rm == 5:
                        append_id(grp2_id[(modrm >> 3) & 7])
                        b3 = code[pos + 5]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 4] > 1
                                    or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 4] < 0xFF)
                        ):
                            pack_u32(out, pos + 2, 0)
                        pos += 7
                        continue
                    if rm == 4:
                        append_id(grp2_id[(modrm >> 3) & 7])
                        if (code[pos + 2] & 7) == 5:
                            b3 = code[pos + 6]
                            if (
                                0 < b3 < 0xFF
                                or (
                                    b3 == 0
                                    and (
                                        code[pos + 5] > 1
                                        or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                                    )
                                )
                                or (b3 == 0xFF and code[pos + 5] < 0xFF)
                            ):
                                pack_u32(out, pos + 3, 0)
                            pos += 8
                        else:
                            pos += 4
                        continue
                    append_id(grp2_id[(modrm >> 3) & 7])
                    pos += 3
                    continue
                append_id(grp2_id[(modrm >> 3) & 7])
                if rm == 4:
                    b3 = code[pos + 6]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 5] > 1
                                or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 5] < 0xFF)
                    ):
                        pack_u32(out, pos + 3, 0)
                    pos += 8
                else:
                    b3 = code[pos + 5]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 4] > 1
                                or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 4] < 0xFF)
                    ):
                        pack_u32(out, pos + 2, 0)
                    pos += 7
                continue
            if kind == 10:
                append_id(ret_id)
                pos += 3
                continue
            break

        if pos >= fast_end:
            break
        # Single-instruction Capstone fallback in place (stays in fast loop
        # and on compact mnemonic IDs when the mnemonic is known).
        iter_state = _get_x86_32_iter_state()
        if iter_state is not None:
            (
                disasm_iter,
                csh,
                c_code,
                c_size,
                c_addr,
                c_code_ref,
                c_size_ref,
                c_addr_ref,
                insn,
                insn_ref,
                md_det,
            ) = iter_state
            chunk = code[pos : pos + X86_MAX_INSN_BYTES]
            c_code.value = chunk
            c_size.value = len(chunk)
            c_addr.value = pos
            if not disasm_iter(csh, c_code_ref, c_size_ref, c_addr_ref, insn_ref):
                return out, bytes(mnem_ids)
            size = insn.size
            if size >= 5:
                _zero_reloc_fields_raw(pos, size, code[pos : pos + size], out, md_det)
            raw_mnem = insn.mnemonic
            mid = _X86_32_MNEM_BYTES_TO_ID.get(raw_mnem)
            if mid is None:
                id_to_mnem = _X86_32_MNEM_LIST
                mnems = [id_to_mnem[i] for i in mnem_ids]
                mnems.append(raw_mnem.decode("ascii"))
                return _normalize_and_mnems_x86_32(code, _start=(out, mnems, pos + size))
            append_id(mid)
            pos += size
            continue
        if md is None:
            md, md_det = _get_x86_32_cs_pair()
        assert md_det is not None
        decoded = next(md.disasm_lite(code[pos : pos + X86_MAX_INSN_BYTES], pos, count=1), None)
        if decoded is None:
            return out, bytes(mnem_ids)
        addr, size, mnem, _op = decoded
        if size >= 5:
            _zero_reloc_fields_raw(addr, size, code[addr : addr + size], out, md_det)
        mid = _X86_32_MNEM_TO_ID.get(mnem)
        if mid is None:
            id_to_mnem = _X86_32_MNEM_LIST
            mnems = [id_to_mnem[i] for i in mnem_ids]
            mnems.append(mnem)
            return _normalize_and_mnems_x86_32(code, _start=(out, mnems, pos + size))
        append_id(mid)
        pos += size

    # Safe tail loop for the final <= 8 bytes (no Capstone fallback here).
    while pos < code_len:
        op0 = code[pos]
        kind = fast_kind[op0]
        if kind == 5:
            append_id(op_id[op0])
            pos += 1
            continue
        if kind == 6 and pos + 2 <= code_len:
            append_id(op_id[op0])
            pos += 2
            continue
        if kind == 1 and pos + 2 <= code_len:
            modrm = code[pos + 1]
            mi = modrm_info[modrm]
            if mi > 0 and (op0 != 0x8D or modrm < 0xC0) and pos + mi <= code_len:
                append_id(op_id[op0])
                pos += mi
                continue
            if mi == -6 and pos + 6 <= code_len:
                append_id(op_id[op0])
                if op0 in (0x8B, 0x89):
                    pack_u32(out, pos + 2, 0)
                else:
                    b3 = code[pos + 5]
                    if (
                        0 < b3 < 0xFF
                        or (
                            b3 == 0
                            and (
                                code[pos + 4] > 1
                                or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                            )
                        )
                        or (b3 == 0xFF and code[pos + 4] < 0xFF)
                    ):
                        pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            if mi == 0 and pos + 3 <= code_len:
                if (code[pos + 2] & 7) == 5:
                    if pos + 7 <= code_len:
                        append_id(op_id[op0])
                        b3 = code[pos + 6]
                        if (
                            0 < b3 < 0xFF
                            or (
                                b3 == 0
                                and (
                                    code[pos + 5] > 1
                                    or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                                )
                            )
                            or (b3 == 0xFF and code[pos + 5] < 0xFF)
                        ):
                            pack_u32(out, pos + 3, 0)
                        pos += 7
                        continue
                else:
                    append_id(op_id[op0])
                    pos += 3
                    continue
            if mi == -7 and pos + 6 <= code_len:
                append_id(op_id[op0])
                b3 = code[pos + 5]
                if (
                    0 < b3 < 0xFF
                    or (
                        b3 == 0
                        and (
                            code[pos + 4] > 1
                            or (code[pos + 4] == 1 and (code[pos + 3] or code[pos + 2]))
                        )
                    )
                    or (b3 == 0xFF and code[pos + 4] < 0xFF)
                ):
                    pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            if mi == -8 and pos + 7 <= code_len:
                append_id(op_id[op0])
                b3 = code[pos + 6]
                if (
                    0 < b3 < 0xFF
                    or (
                        b3 == 0
                        and (
                            code[pos + 5] > 1
                            or (code[pos + 5] == 1 and (code[pos + 4] or code[pos + 3]))
                        )
                    )
                    or (b3 == 0xFF and code[pos + 5] < 0xFF)
                ):
                    pack_u32(out, pos + 3, 0)
                pos += 7
                continue
            id_to_mnem = _X86_32_MNEM_LIST
            return _normalize_and_mnems_x86_32(
                code, _start=(out, [id_to_mnem[i] for i in mnem_ids], pos)
            )
        if kind == 2 and pos + 5 <= code_len:
            append_id(op_id[op0])
            b3 = code[pos + 4]
            if b3 > 0x10 or (b3 == 0x10 and (code[pos + 3] or code[pos + 2] or code[pos + 1])):
                pack_u32(out, pos + 1, 0)
            pos += 5
            continue
        if kind == 3 and pos + 5 <= code_len:
            append_id(op_id[op0])
            pack_u32(out, pos + 1, 0)
            pos += 5
            continue
        if kind == 4 and pos + 3 <= code_len:
            modrm = code[pos + 1]
            mod = modrm >> 6
            if mod == 3:
                append_id(grp1_id[(modrm >> 3) & 7])
                pos += 3
                continue
            if mod == 1:
                step = 5 if (modrm & 7) == 4 else 4
                if pos + step <= code_len:
                    append_id(grp1_id[(modrm >> 3) & 7])
                    pos += step
                    continue
            if modrm == 0x3D and pos + 7 <= code_len:
                append_id(cmp_id)
                pack_u32(out, pos + 2, 0)
                pos += 7
                continue
            id_to_mnem = _X86_32_MNEM_LIST
            return _normalize_and_mnems_x86_32(
                code, _start=(out, [id_to_mnem[i] for i in mnem_ids], pos)
            )
        if kind == 7 and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if op1 == 0x15:
                append_id(call_id)
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            if op1 == 0x25:
                append_id(jmp_id)
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            id_to_mnem = _X86_32_MNEM_LIST
            return _normalize_and_mnems_x86_32(
                code, _start=(out, [id_to_mnem[i] for i in mnem_ids], pos)
            )
        if kind == 8 and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if 0x80 <= op1 <= 0x8F:
                append_id(jcc_id[op1 - 0x80])
                pack_u32(out, pos + 2, 0)
                pos += 6
                continue
            id_to_mnem = _X86_32_MNEM_LIST
            return _normalize_and_mnems_x86_32(
                code, _start=(out, [id_to_mnem[i] for i in mnem_ids], pos)
            )
        id_to_mnem = _X86_32_MNEM_LIST
        return _normalize_and_mnems_x86_32(
            code, _start=(out, [id_to_mnem[i] for i in mnem_ids], pos)
        )

    return out, bytes(mnem_ids)


def _mnems_x86_32(code: bytes) -> list[str]:
    """Decode x86-32 mnemonics without allocating a normalized copy.

    Used by :func:`score_candidate` when explicit ``reloc_offsets`` are
    provided on x86-32 so the GA/flag-sweep hot path avoids Capstone's ctypes
    ``disasm_lite`` loop on common opcodes.
    """
    code_len = len(code)
    mnems: list[str] = []
    append_mnem = mnems.append
    one_byte = X86_32_ONE_BYTE_MNEMS
    fast_modrm = X86_32_MODRM_MNEMS
    jcc_mnems = X86_32_JCC_MNEMS
    grp1_mnems = X86_32_GRP1_MNEMS
    md: capstone.Cs | None = None

    pos = 0
    while pos < code_len:
        op0 = code[pos]

        m1 = one_byte[op0]
        if m1 is not None:
            append_mnem(m1)
            pos += 1
            continue

        mm = fast_modrm[op0]
        if mm is not None and pos + 2 <= code_len:
            modrm = code[pos + 1]
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 3:
                if op0 != 0x8D:
                    append_mnem(mm)
                    pos += 2
                    continue
            elif mod == 1:
                ilen = 4 if rm == 4 else 3
                if pos + ilen <= code_len:
                    append_mnem(mm)
                    pos += ilen
                    continue
            elif mod == 0:
                if rm == 5:
                    if pos + 6 <= code_len:
                        append_mnem(mm)
                        pos += 6
                        continue
                elif rm == 4:
                    if pos + 3 <= code_len:
                        if (code[pos + 2] & 7) == 5:
                            if pos + 7 <= code_len:
                                append_mnem(mm)
                                pos += 7
                                continue
                        else:
                            append_mnem(mm)
                            pos += 3
                            continue
                else:
                    append_mnem(mm)
                    pos += 2
                    continue
            elif rm == 4:
                if pos + 7 <= code_len:
                    append_mnem(mm)
                    pos += 7
                    continue
            elif pos + 6 <= code_len:
                append_mnem(mm)
                pos += 6
                continue

        if pos + 5 <= code_len:
            if op0 == 0xE8:
                append_mnem("call")
                pos += 5
                continue
            if op0 == 0xE9:
                append_mnem("jmp")
                pos += 5
                continue
            if 0xB8 <= op0 <= 0xBF or 0xA0 <= op0 <= 0xA3:
                append_mnem("mov")
                pos += 5
                continue
            if op0 == 0x68:
                append_mnem("push")
                pos += 5
                continue

        if pos + 2 <= code_len:
            if 0x70 <= op0 <= 0x7F:
                append_mnem(jcc_mnems[op0 - 0x70])
                pos += 2
                continue
            if op0 == 0xEB:
                append_mnem("jmp")
                pos += 2
                continue
            if op0 == 0x6A:
                append_mnem("push")
                pos += 2
                continue

        if op0 == 0x83 and pos + 2 <= code_len:
            modrm = code[pos + 1]
            mod = modrm >> 6
            if mod == 3 and pos + 3 <= code_len:
                append_mnem(grp1_mnems[(modrm >> 3) & 7])
                pos += 3
                continue
            if mod == 1:
                ilen = 5 if (modrm & 7) == 4 else 4
                if pos + ilen <= code_len:
                    append_mnem(grp1_mnems[(modrm >> 3) & 7])
                    pos += ilen
                    continue
            if modrm == 0x3D and pos + 7 <= code_len:
                append_mnem("cmp")
                pos += 7
                continue

        if op0 in {0xC0, 0xC1} and pos + 2 <= code_len:
            modrm = code[pos + 1]
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 3 and pos + 3 <= code_len:
                append_mnem(_X86_32_GRP2_MNEMS[(modrm >> 3) & 7])
                pos += 3
                continue
            if mod == 1:
                ilen = 5 if rm == 4 else 4
                if pos + ilen <= code_len:
                    append_mnem(_X86_32_GRP2_MNEMS[(modrm >> 3) & 7])
                    pos += ilen
                    continue
            if mod == 0:
                if rm == 5 and pos + 7 <= code_len:
                    append_mnem(_X86_32_GRP2_MNEMS[(modrm >> 3) & 7])
                    pos += 7
                    continue
                if rm == 4:
                    if pos + 4 <= code_len:
                        ilen = 8 if (code[pos + 2] & 7) == 5 else 4
                        if pos + ilen <= code_len:
                            append_mnem(_X86_32_GRP2_MNEMS[(modrm >> 3) & 7])
                            pos += ilen
                            continue
                elif rm != 5 and pos + 3 <= code_len:
                    append_mnem(_X86_32_GRP2_MNEMS[(modrm >> 3) & 7])
                    pos += 3
                    continue
            elif mod == 2:
                ilen = 8 if rm == 4 else 7
                if pos + ilen <= code_len:
                    append_mnem(_X86_32_GRP2_MNEMS[(modrm >> 3) & 7])
                    pos += ilen
                    continue

        if op0 == 0xC2 and pos + 3 <= code_len:
            append_mnem("ret")
            pos += 3
            continue

        if op0 == 0x0F and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if 0x80 <= op1 <= 0x8F:
                append_mnem(jcc_mnems[op1 - 0x80])
                pos += 6
                continue

        if op0 == 0xFF and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if op1 == 0x15:
                append_mnem("call")
                pos += 6
                continue
            if op1 == 0x25:
                append_mnem("jmp")
                pos += 6
                continue

        if md is None:
            md = get_cs(_DEFAULT_CS_ARCH, _DEFAULT_CS_MODE, detail=False)
        decoded = next(md.disasm_lite(code[pos : pos + X86_MAX_INSN_BYTES], pos, count=1), None)
        if decoded is None:
            break
        append_mnem(decoded[2])
        pos += decoded[1]

    return mnems


#: x86 legacy prefixes, skipped to find the first real opcode byte (as
#: capstone's ``opcode[0]`` does). Includes LOCK/ICEBP (F0/F1): `f0 08 …` is
#: `lock or […], dl`; F0 as opcode dropped the displacement the detail path masks.
_PREFIX_BYTES: frozenset[int] = frozenset(
    (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF1, 0xF2, 0xF3)
)


def _opcode_index(insn_bytes: bytes) -> int:
    """Index of the first real opcode byte of *insn_bytes* (prefixes skipped)."""
    i = 0
    n = len(insn_bytes)
    while i < n and insn_bytes[i] in _PREFIX_BYTES:
        i += 1
    return i if i < n else 0


def _has_disp32(insn_bytes: bytes) -> bool:
    """Cheap superset test: whether this instruction could carry a 32-bit displacement.

    Mirrors the ModR/M/SIB conditions under which capstone reports
    ``disp_size == 4``: mod=10 (disp32), mod=00 with rm=101 (absolute disp32),
    or a SIB byte with mod=00 base=101 / mod=10.  A superset is safe — false
    positives only cost a redundant detail re-check.
    """
    n = len(insn_bytes)
    i = _opcode_index(insn_bytes)
    if i >= n:
        return False
    op0 = insn_bytes[i]
    if op0 == 0x0F and i + 1 < n:  # two-byte opcode (0F xx): modrm follows
        i += 1
    i += 1
    if i >= n:
        return False
    modrm = insn_bytes[i]
    mod, rm = modrm >> 6, modrm & 7
    if mod == 0b10:
        return True
    if mod == 0b00 and rm == 0b101:
        return True
    if rm == 0b100 and i + 1 < n:  # SIB byte follows
        base = insn_bytes[i + 1] & 7
        if mod == 0b00 and base == 0b101:
            return True
        if mod == 0b10:
            return True
    return False


def _zero_reloc_fields_raw(
    addr: int, size: int, b: bytes, out: bytearray, md_det: capstone.Cs
) -> None:
    """Non-detail variant of :func:`_zero_reloc_fields`.

    Takes plain ``(address, size, bytes)`` (from ``disasm_lite``) instead of a
    CsInsn — no detail attribute access — for the four common reloc patterns.
    Instructions that could carry a 32-bit displacement (the detail-only
    fallback) are re-disassembled with *md_det* and delegated to
    :func:`_zero_reloc_fields` — identical semantics, detail work limited to
    the rare cases.

    Payload indexes are relative to :func:`_opcode_index` (same contract as
    the detail path) so prefixed near ``jcc`` / ``push imm32`` / ``FF 15``
    zero the field rather than the opcode byte.
    """
    if size < 5:
        return  # no room for a 32-bit relocatable field
    n = len(b)
    opi = 0
    has_addr_override = False
    if b and b[0] in _PREFIX_BYTES:
        while opi < n and b[opi] in _PREFIX_BYTES:
            if b[opi] == 0x67:
                has_addr_override = True
            opi += 1
        if opi >= n:
            opi = 0
    op0 = b[opi] if n else 0
    after = opi + 1
    # _zero_reloc_common inlined verbatim (same semantics): on this
    # per-instruction GA path a call cost more than the branches it guards.
    if op0 in (0xE8, 0xE9, 0xA0, 0xA1, 0xA2, 0xA3):
        _zero_u32_at(out, addr, after)
        return
    if (op0 == 0x83 and after < n and b[after] == 0x3D) or (
        op0 == 0x0F and after < n and (b[after] & 0xF0) == 0x80
    ):
        if size >= after + 5:
            _zero_u32_at(out, addr, after + 1)
        return
    if op0 == 0x68 or 0xB8 <= op0 <= 0xBF:
        if after + 4 <= n and _UNPACK_U32(b, after)[0] > _PUSH_IMM_MIN:
            _zero_u32_at(out, addr, after)
        return
    if (
        size >= after + 5
        and after < n
        and (
            (op0 == 0xFF and b[after] in _FF_ABS32_MODRM)
            or (op0 in (0x8B, 0x89) and b[after] in _MOV_ABS32_MODRM)
        )
    ):
        _zero_u32_at(out, addr, after + 1)
        return

    # ModR/M(+SIB)+disp32 instructions (LEA, MOV, ALU) carry the signed disp32
    # at a fixed offset; reading it skips Capstone detail-mode marshaling.
    if size >= 6:
        if not has_addr_override and op0 in _STD_MODRM_DISP32_OPS and after < n:
            modrm = b[after]
            mod = modrm >> 6
            rm = modrm & 7
            disp_off = 0
            if mod == 2:
                disp_off = after + 2 if rm == 4 else after + 1
            elif mod == 0:
                if rm == 5:
                    disp_off = after + 1
                elif rm == 4 and after + 1 < n and (b[after + 1] & 7) == 5:
                    disp_off = after + 2
            if disp_off and disp_off + 4 <= n:
                disp = _UNPACK_I32(b, disp_off)[0]
                if disp > _DISP_ABS_MIN or disp < -_DISP_ABS_MIN:
                    _zero_u32_at(out, addr, disp_off)
            return

        # Rare SIB/disp32 fallback: needs detail attributes; re-disassemble just
        # this instruction and apply the original detail-based logic verbatim.
        if _has_disp32(b):
            for det in md_det.disasm(b, addr):
                _zero_reloc_fields(det, out)


#: Applied to the ModR/M byte: keeps mod, clears reg and rm.
_MODRM_OFFSET_MASK = 0xC0
#: Opcode classes whose register field lives in the opcode byte itself.
_OPCODE_MASK = 0xF8

#: Verify and flag sweeps re-mask the unchanged target per comparison, so each
#: instruction's ``(modrm_offset, opcode0)`` is cached by its raw bytes (detail
#: disassembly with per-``CsInsn`` ctypes marshaling took ~35 % of
#: ``diff_functions``), in LRU order, at most this many entries.
_REG_MASK_INSN_MAX = 4096
_register_mask_insns: OrderedDict[tuple[bytes, int, int], tuple[int, int]] = OrderedDict()
_register_mask_insns_lock = threading.Lock()
_DIFF_DISASM_CACHE_MAX = 64
_NORM_MNEMS_CACHE_MAX = 64


def _diff_full_cache() -> OrderedDict[
    tuple[bytes, int, int],
    tuple[
        list[tuple[int, int, str, str, bytes, str, str]],
        list[tuple[int, int, str, str, bytes]],
        dict[int, int],
        list[str],
    ],
]:
    cache = getattr(_cs_tls, "diff_full_cache", None)
    if cache is None:
        cache = OrderedDict()
        _cs_tls.diff_full_cache = cache
    return cache


def _diff_summary_cache() -> OrderedDict[
    bytes, tuple[list[tuple[int, int, str]], dict[int, int], list[str]]
]:
    cache = getattr(_cs_tls, "diff_summary_cache", None)
    if cache is None:
        cache = OrderedDict()
        _cs_tls.diff_summary_cache = cache
    return cache


def _norm_mnems_cache() -> OrderedDict[tuple[bytes, int, int], tuple[bytes, tuple[str, ...]]]:
    cache = getattr(_cs_tls, "norm_mnems_cache", None)
    if cache is None:
        cache = OrderedDict()
        _cs_tls.norm_mnems_cache = cache
    return cache


def _normalize_and_mnems_cached(
    code: bytes, cs_arch: int, cs_mode: int
) -> tuple[bytes, tuple[str, ...]]:
    """Cached wrapper around :func:`_normalize_and_mnems_x86_32` returning an immutable mnemonic tuple."""
    cache = _norm_mnems_cache()
    key = (code, cs_arch, cs_mode)
    hit = cache.get(key)
    if hit is not None:
        cache.move_to_end(key)
        return hit
    norm, mnems = _normalize_and_mnems_x86_32(code, cs_arch, cs_mode)
    entry = (norm, tuple(mnems))
    cache[key] = entry
    if len(cache) > _NORM_MNEMS_CACHE_MAX:
        cache.popitem(last=False)
    return entry


_ZERO_RELOC_INSN_MAX = 2048


def _zero_reloc_insn_cache() -> dict[tuple[bytes, int, int], bytes]:
    cache = getattr(_cs_tls, "zero_reloc_insn_cache", None)
    if cache is None:
        cache = {}
        _cs_tls.zero_reloc_insn_cache = cache
    return cache


def clear_register_mask_cache() -> None:
    """Drop every cached register-mask instruction entry (and thread-local diff/norm caches)."""
    with _register_mask_insns_lock:
        _register_mask_insns.clear()
    fc = getattr(_cs_tls, "diff_full_cache", None)
    if fc is not None:
        fc.clear()
    sc = getattr(_cs_tls, "diff_summary_cache", None)
    if sc is not None:
        sc.clear()
    nc = getattr(_cs_tls, "norm_mnems_cache", None)
    if nc is not None:
        nc.clear()
    zc = getattr(_cs_tls, "zero_reloc_insn_cache", None)
    if zc is not None:
        zc.clear()


def _register_mask_insn(raw: bytes, norm: bytes, cs_arch: int, cs_mode: int) -> bytes:
    """Mask register bits in one normalized instruction using its raw bytes."""
    if cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE and raw:
        b0 = raw[0]
        kind = _X86_32_REG_MASK_KIND[b0]
        if kind == 1:
            return norm
        if kind == 3:
            n_raw = len(raw)
            if n_raw >= 2 and not (b0 == 0x8D and raw[1] >= 0xC0):
                if len(norm) >= 2:
                    buf = bytearray(norm)
                    buf[1] &= _MODRM_OFFSET_MASK
                    return bytes(buf)
                return norm
        elif kind == 2:
            n_raw = len(raw)
            if (b0 < 0xB8 and n_raw == 1) or (b0 >= 0xB8 and n_raw == 5):
                if norm and norm[0] == b0:
                    buf = bytearray(norm)
                    buf[0] &= _OPCODE_MASK
                    return bytes(buf)
                return norm
    key = (raw, cs_arch, cs_mode)
    with _register_mask_insns_lock:
        hit = _register_mask_insns.get(key)
        if hit is not None:
            _register_mask_insns.move_to_end(key)
    if hit is None:
        md = get_cs(cs_arch, cs_mode, detail=True)
        insn = next(md.disasm(raw, 0, count=1), None)
        if insn is None or insn.size != len(raw):
            computed = (0, 0)
        else:
            op0 = insn.opcode[0] if insn.opcode else 0
            if not (
                (0x40 <= op0 <= 0x5F)  # inc/dec/push/pop reg
                or (0x90 <= op0 <= 0x97)  # xchg eax, reg
                or (0xB8 <= op0 <= 0xBF)  # mov reg, imm32
            ):
                op0 = 0
            computed = (insn.modrm_offset, op0)
        # Re-check under the lock: a peer worker may have filled this key
        # while we ran detail disasm; reuse that entry and promote it so a
        # duplicate insert at capacity does not churn an unrelated LRU victim.
        with _register_mask_insns_lock:
            hit = _register_mask_insns.get(key)
            if hit is not None:
                _register_mask_insns.move_to_end(key)
            else:
                hit = computed
                _register_mask_insns[key] = hit
                if len(_register_mask_insns) > _REG_MASK_INSN_MAX:
                    _register_mask_insns.popitem(last=False)
    modrm_offset, op0 = hit
    if not modrm_offset and not op0:
        return norm
    buf = bytearray(norm)
    if modrm_offset > 0 and modrm_offset < len(buf):
        buf[modrm_offset] &= _MODRM_OFFSET_MASK
    if op0:
        for i, byte in enumerate(buf):
            if byte == op0:
                buf[i] &= _OPCODE_MASK
                break
    return bytes(buf)


def _register_mask_equal(
    t_b: bytes,
    t_norm: bytes,
    c_b: bytes,
    c_norm: bytes,
    cs_arch: int,
    cs_mode: int,
) -> bool:
    """True when register-masked *t_norm* and *c_norm* match.

    Callers guarantee ``t_norm != c_norm`` and ``len(t_b) == len(c_b)``.
    Avoids ``bytearray``/``bytes`` allocations and the LRU lock on common x86-32
    instructions.
    """
    if cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE and t_b and c_b:
        tb0 = t_b[0]
        cb0 = c_b[0]
        tk = _X86_32_REG_MASK_KIND[tb0]
        ck = _X86_32_REG_MASK_KIND[cb0]
        tn_len = len(t_norm)
        cn_len = len(c_norm)
        t_raw_len = len(t_b)
        tk1 = tk == 1
        ck1 = ck == 1
        if tk1 and ck1:
            return False
        tk3 = tk == 3 and t_raw_len >= 2 and not (tb0 == 0x8D and t_b[1] >= 0xC0)
        ck3 = ck == 3 and t_raw_len >= 2 and not (cb0 == 0x8D and c_b[1] >= 0xC0)
        if tk3 and ck3:
            if tn_len >= 2 and cn_len >= 2:
                return (
                    t_norm[0] == c_norm[0]
                    and (t_norm[1] & _MODRM_OFFSET_MASK) == (c_norm[1] & _MODRM_OFFSET_MASK)
                    and t_norm[2:] == c_norm[2:]
                )
            return False
        tk2 = tk == 2 and ((tb0 < 0xB8 and t_raw_len == 1) or (tb0 >= 0xB8 and t_raw_len == 5))
        ck2 = ck == 2 and ((cb0 < 0xB8 and t_raw_len == 1) or (cb0 >= 0xB8 and t_raw_len == 5))
        if tk2 and ck2 and t_norm[0] == tb0 and c_norm[0] == cb0:
            return (tb0 & _OPCODE_MASK) == (cb0 & _OPCODE_MASK) and t_norm[1:] == c_norm[1:]
        if (tk1 or tk3) and (ck1 or ck3) and t_norm[0] != c_norm[0]:
            return False
    return _register_mask_insn(t_b, t_norm, cs_arch, cs_mode) == _register_mask_insn(
        c_b, c_norm, cs_arch, cs_mode
    )


def _opcode0_diff_is_structural(t_b: bytes, c_b: bytes) -> bool:
    """True when differing first bytes on x86-32 cannot match after reloc-zeroing or reg-masking."""
    tb0 = t_b[0]
    cb0 = c_b[0]
    t_len = len(t_b)
    c_len = len(c_b)
    tk = _X86_32_REG_MASK_KIND[tb0]
    ck = _X86_32_REG_MASK_KIND[cb0]
    if tk == 2:
        if not ((tb0 < 0xB8 and t_len == 1) or (tb0 >= 0xB8 and t_len == 5)):
            return False
    elif tk == 3:
        if t_len < 2 or (tb0 == 0x8D and t_b[1] >= 0xC0):
            return False
    elif tk != 1:
        return False
    if ck == 2:
        if not ((cb0 < 0xB8 and c_len == 1) or (cb0 >= 0xB8 and c_len == 5)):
            return False
    elif ck == 3:
        if c_len < 2 or (cb0 == 0x8D and c_b[1] >= 0xC0):
            return False
    elif ck != 1:
        return False
    if tk == 2 and ck == 2:
        return (tb0 & _OPCODE_MASK) != (cb0 & _OPCODE_MASK)
    return True


def _reloc_cover_spans(
    reloc_offsets: dict[int, str] | list[int],
    min_len: int,
    pointer_size: int,
    reloc_widths: dict[int, int] | None,
) -> list[tuple[int, int]]:
    """Half-open ``[start, end)`` byte spans a reloc covers inside ``[0, min_len)``.

    Shared by the numpy bool-mask and scalar set lanes in :func:`score_candidate`
    so a clip or width rule cannot diverge between them. Negative offsets are
    dropped; with *reloc_widths*, an offset at or past *min_len* is dropped
    before width lookup (same as the pre-span set path).
    """
    spans: list[tuple[int, int]] = []
    if reloc_widths:
        for ro in reloc_offsets:
            if ro < 0 or ro >= min_len:
                continue
            width = reloc_widths.get(ro, pointer_size)
            end = min(ro + width, min_len)
            if end > ro:
                spans.append((ro, end))
    else:
        for ro in reloc_offsets:
            if ro < 0:
                continue
            end = min(ro + pointer_size, min_len)
            if end > ro:
                spans.append((ro, end))
    return spans


def score_candidate(
    target_bytes: bytes,
    candidate_bytes: bytes,
    reloc_offsets: dict[int, str] | list[int] | None = None,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
    pointer_size: int = 4,
    reloc_widths: dict[int, int] | None = None,
    *,
    _pre_norm_target: bytes | None = None,
    _pre_target_mnems: list[str] | None = None,
    _identical_fast_path: bool = True,
    _mnemonic_equal_fast_path: bool = True,
) -> Score:
    """Score a candidate against the target bytes.

    Optional keyword-only args for hot-path callers (GA engine):
        _pre_norm_target: Pre-computed ``_normalize_and_mnems_x86_32(target_bytes)``
            normalized bytes, as returned by :func:`precompute_target`.
        _pre_target_mnems: Pre-computed mnemonic list from target disassembly.
        _identical_fast_path: When False, skip the byte-identical early return so
            tests can compare that shortcut against the full computation.
        _mnemonic_equal_fast_path: When False, skip the equal-mnemonic shortcut
            and always run ``_mnemonic_edits`` (tests only).
    """
    len_target = len(target_bytes)
    len_candidate = len(candidate_bytes)
    len_diff = abs(len_target - len_candidate)
    min_len = min(len_target, len_candidate)

    if max(len_target, len_candidate) == 0:
        # No work to score: total 0.0 would pass the exact-match gate
        # (``score < EXACT_SCORE_THRESHOLD``) over bytes never compared,
        # e.g. an empty candidate extraction, and the identical-bytes
        # fast path below returns exactly that. Refuse with the same
        # sys.float_info.max Score.total uses for corrupt totals, so no
        # gate accepts it. Legitimately empty functions are gated on
        # length by their callers, not by a perfect score here.
        return Score(
            length_diff=0,
            byte_score=sys.float_info.max,
            reloc_score=0.0,
            mnemonic_score=0.0,
            prologue_bonus=0.0,
        )

    # Exact-match fast path: identical bytes zero every metric but the
    # prologue bonus. Skipping disassembly and numpy compares pays off in
    # converged GA populations full of byte-identical copies.
    if _identical_fast_path and target_bytes == candidate_bytes:
        prologue_bonus = _PROLOGUE_BONUS if min_len >= _PROLOGUE_LEN else 0.0
        return Score(
            length_diff=0,
            byte_score=0.0,
            reloc_score=0.0,
            mnemonic_score=0.0,
            prologue_bonus=prologue_bonus,
        )

    reloc_active = reloc_offsets is not None and min_len > 0
    reloc_spans: list[tuple[int, int]] = []
    reloc_mask = None
    np = None
    if reloc_active:
        assert reloc_offsets is not None  # for type checkers
        # Shared probe (not a bare import): tests can force the scalar lane the
        # same way as span merge / ``ne_compare`` / coff reloc compares.
        np = numpy_module()
        spans = _reloc_cover_spans(reloc_offsets, min_len, pointer_size, reloc_widths)
        if np is not None:
            reloc_mask = np.zeros(min_len, dtype=bool)
            for start, end in spans:
                reloc_mask[start:end] = True
        else:
            reloc_spans = spans

    if min_len > 0:
        prologue_len = min(_PROLOGUE_LEN, min_len)
        if reloc_mask is not None and np is not None:
            t_arr = np.frombuffer(target_bytes, dtype=np.uint8, count=min_len)
            c_arr = np.frombuffer(candidate_bytes, dtype=np.uint8, count=min_len)
            diff_mask = t_arr != c_arr
            # In place: the unmasked form allocated a second full-size bool
            # array per reloc-bearing candidate on this hot lane.
            diff_mask &= ~reloc_mask
            prologue_diffs = int(np.count_nonzero(diff_mask[:prologue_len]))
            body_diffs = int(np.count_nonzero(diff_mask[prologue_len:]))
        else:
            # One C-speed XOR pass for the whole span (faster than numpy
            # frombuffer+count_nonzero for typical function sizes, and avoids
            # the numpy_module() lock on the heuristic path).
            if reloc_spans:
                t_masked = bytearray(target_bytes[:min_len])
                c_masked = bytearray(candidate_bytes[:min_len])
                for start, end in reloc_spans:
                    c_masked[start:end] = t_masked[start:end]
                xor = int.from_bytes(t_masked, "little") ^ int.from_bytes(c_masked, "little")
            else:
                t_slice = target_bytes if len_target == min_len else target_bytes[:min_len]
                c_slice = candidate_bytes if len_candidate == min_len else candidate_bytes[:min_len]
                xor = int.from_bytes(t_slice, "little") ^ int.from_bytes(c_slice, "little")
            xor_bytes = xor.to_bytes(min_len, "little")
            prologue_diffs = prologue_len - xor_bytes[:prologue_len].count(0)
            body_diffs = (min_len - prologue_len) - xor_bytes[prologue_len:].count(0)
        byte_score = float(prologue_diffs * _PROLOGUE_WEIGHT + body_diffs)
        byte_diff_count = prologue_diffs + body_diffs
    else:
        byte_score = 0.0
        byte_diff_count = 0

    # Missing bytes count as full mismatches (weight 1.0). Otherwise deleting
    # N bytes saves ~N×1000 in byte_score for N×3 via len_diff (333× cheaper
    # than fixing); with it deletion costs ~1003/byte vs ~1000 for wrong bytes.
    byte_score += float(len_diff)

    # Explicit fixups cover every differing byte. Unlinked inline pointer
    # tables may decode as unrelated opcodes; that mnemonic noise must not make
    # the GA or flag sweep reject an otherwise complete RELOC match.
    if reloc_offsets is not None and byte_diff_count == 0 and len_diff == 0:
        prologue_bonus = (
            _PROLOGUE_BONUS
            if min_len >= _PROLOGUE_LEN
            and target_bytes[:_PROLOGUE_LEN] == candidate_bytes[:_PROLOGUE_LEN]
            else 0.0
        )
        return Score(0, 0.0, 0.0, 0.0, prologue_bonus)

    x86_32 = cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE
    reloc_score = 0.0
    cand_mnems: list[str] | tuple[str, ...] | bytes | None = None
    target_mnems: list[str] | tuple[str, ...] | bytes | None = None
    if reloc_offsets is not None:
        if reloc_active:
            # Unmasked diffs were already counted above: reuse the count.
            reloc_score = float(byte_diff_count)
    else:
        # Heuristic normalization fallback, reusing a pre-computed target. One
        # detail disasm yields normalized bytes AND mnemonics for each side,
        # so neither candidate nor target is disassembled twice.
        norm_cand: bytes | bytearray
        if _pre_norm_target is not None:
            norm_target = _pre_norm_target
            if x86_32:
                norm_cand, cand_mnems = _normalize_and_mnem_ids_x86_32(candidate_bytes)
            else:
                norm_cand, cand_mnems = _normalize_and_mnems_x86_32(
                    candidate_bytes, cs_arch, cs_mode
                )
        else:
            norm_target, target_mnems = _normalize_and_mnems_cached(target_bytes, cs_arch, cs_mode)
            if x86_32:
                norm_cand, cand_mnems = _normalize_and_mnem_ids_x86_32(candidate_bytes)
            else:
                norm_cand, cand_mnems_list = _normalize_and_mnems_x86_32(
                    candidate_bytes, cs_arch, cs_mode
                )
                cand_mnems = tuple(cand_mnems_list)
        if min_len > 0:
            nt_slice = norm_target if len(norm_target) == min_len else norm_target[:min_len]
            nc_slice = norm_cand if len(norm_cand) == min_len else norm_cand[:min_len]
            reloc_score = float(
                min_len
                - (int.from_bytes(nt_slice, "little") ^ int.from_bytes(nc_slice, "little"))
                .to_bytes(min_len, "little")
                .count(0)
            )

    # Reuse mnemonics from pre-computed targets (GA hot path) or the reloc
    # fallback pass above. On x86-32 with explicit reloc_offsets, use the fast
    # pure-Python mnemonic decoder instead of Capstone's ctypes disasm_lite.
    if _pre_target_mnems is not None:
        target_mnems = _pre_target_mnems
    elif target_mnems is None:
        if x86_32:
            target_mnems = _mnems_x86_32(target_bytes)
        else:
            md = get_cs(cs_arch, cs_mode)
            target_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(target_bytes, 0x1000)]
    if cand_mnems is None:
        if x86_32:
            cand_mnems = _mnems_x86_32(candidate_bytes)
        else:
            md = get_cs(cs_arch, cs_mode)
            cand_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(candidate_bytes, 0x1000)]

    # If the candidate used compact 1-byte mnemonic IDs, encode target_mnems
    # to match so LCSseq runs on its ~2x faster bytes lane.
    if type(cand_mnems) is bytes and type(target_mnems) is not bytes:
        target_ids = _mnems_to_ids(target_mnems)
        if target_ids is not None:
            target_mnems = target_ids
        else:
            id_to_mnem = _X86_32_MNEM_LIST
            cand_mnems = [id_to_mnem[i] for i in cand_mnems]

    # Candidates that differ only in immediates often have identical mnemonics.
    if _mnemonic_equal_fast_path and target_mnems == cand_mnems:
        total_diffed = 0
        longest_run = len(target_mnems)
    else:
        total_diffed, longest_run = _mnemonic_edits(target_mnems, cand_mnems)

    total_insns = max(len(target_mnems), len(cand_mnems), 1)
    # No coverage multiplier: total_diffed already counts missing target
    # instructions (larger side of each gap). Multiplying by
    # min(cand,target)/len(target) made short candidates score *better*.

    continuity_bonus = (
        min(_CONTINUITY_CAP, longest_run * _CONTINUITY_PER_INSN)
        if longest_run > _CONTINUITY_MIN_RUN
        else 0.0
    )

    mnemonic_score = (total_diffed / total_insns) * 100.0 - continuity_bonus
    mnemonic_score = max(0.0, mnemonic_score)  # floor at 0

    prologue_bonus = 0.0
    if min_len >= _PROLOGUE_LEN and target_bytes[:_PROLOGUE_LEN] == candidate_bytes[:_PROLOGUE_LEN]:
        prologue_bonus = _PROLOGUE_BONUS

    return Score(
        length_diff=len_diff,
        byte_score=byte_score,
        reloc_score=reloc_score,
        mnemonic_score=mnemonic_score,
        prologue_bonus=prologue_bonus,
    )


def _mnemonic_edits(
    target: list[str] | tuple[str, ...] | bytes,
    candidate: list[str] | tuple[str, ...] | bytes,
) -> tuple[int, int]:
    """Count replaced instructions and the longest equal run of the LCS alignment."""
    end_a = end_b = total_diffed = longest_run = 0
    # The final zero-length block also counts any trailing replacement.
    for blk in LCSseq.editops(target, candidate).as_matching_blocks():
        a = blk.a
        b = blk.b
        size = blk.size
        da = a - end_a
        db = b - end_b
        if da > db:
            total_diffed += da
        else:
            total_diffed += db
        if size > longest_run:  # ruff: ignore[if-stmt-min-max]  # avoids builtins.max call overhead
            longest_run = size
        end_a = a + size
        end_b = b + size
    return total_diffed, longest_run


def precompute_target(
    target_bytes: bytes, cs_arch: int = _DEFAULT_CS_ARCH, cs_mode: int = _DEFAULT_CS_MODE
) -> tuple[bytes, list[str]]:
    """Pre-compute target normalization and mnemonics for GA hot path.

    Returns (norm_target, target_mnems) to pass as ``_pre_norm_target``
    and ``_pre_target_mnems`` to ``score_candidate()``.

    Delegates to :func:`_normalize_and_mnems_x86_32`: the old
    implementation normalized with a ``detail=True`` pass and then
    re-disassembled the same bytes via ``disasm_lite`` for the mnemonic
    list — two full disassemblies of the target per GA run.  The combined
    pass produces byte-identical normalization and the same mnemonics in
    one disassembly (verified against the old split pass).
    """
    return _normalize_and_mnems_x86_32(target_bytes, cs_arch, cs_mode)


def _common_prefix_len(a: bytes, b: bytes) -> int:
    """Length of the longest common byte prefix of *a* and *b* via O(log N) slice compares."""
    hi = min(len(a), len(b))
    if hi == 0 or a[0] != b[0]:
        return 0
    if a[:hi] == b[:hi]:
        return hi
    lo = 1
    while lo < hi:
        mid = (lo + hi + 1) >> 1
        if a[:mid] == b[:mid]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _common_suffix_len(a: bytes, b: bytes, prefix: int) -> int:
    """Length of the longest common byte suffix of *a* and *b* after *prefix*."""
    na = len(a)
    nb = len(b)
    max_s = min(na, nb) - prefix
    if max_s <= 0 or a[na - 1] != b[nb - 1]:
        return 0
    if a[na - max_s :] == b[nb - max_s :]:
        return max_s
    lo = 1
    hi = max_s
    while lo < hi:
        mid = (lo + hi + 1) >> 1
        if a[na - mid :] == b[nb - mid :]:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _disasm_and_norm_summary_x86_32(
    code: bytes,
    *,
    normalize: bool,
    start_pos: int = 0,
    resync_start: int = -1,
    resync_map: dict[int, int] | None = None,
) -> tuple[list[tuple[int, int, str]], bytes, int]:
    """Decode ``(addr, size, mnem)`` and optionally normalize reloc fields in one pass.

    Used by :func:`diff_functions` when ``summary_only=True`` on x86-32 so
    ``structural_similarity`` avoids Capstone's per-instruction ``op_str``
    decoding and ``_zero_reloc_fields_raw`` loop on common opcodes.  When
    *resync_map* is provided (mapping byte offset -> target instruction index
    for offsets ``>= resync_start``), decoding stops as soon as *pos* lands on
    a matching suffix boundary and returns that target index as the 3rd tuple
    element (``-1`` if no resync occurred).
    """
    code_len = len(code)
    out = bytearray(code) if normalize else None
    insns: list[tuple[int, int, str]] = []
    append = insns.append
    zero4 = _ZERO4
    norm_kind = _X86_32_NORM_KIND
    one_byte = X86_32_ONE_BYTE_MNEMS
    fast_modrm = X86_32_MODRM_MNEMS
    fixed_mnem = _X86_32_FIXED_MNEM
    jcc_mnems = X86_32_JCC_MNEMS
    grp1_mnems = X86_32_GRP1_MNEMS
    grp2_mnems = _X86_32_GRP2_MNEMS
    md: capstone.Cs | None = None
    md_det: capstone.Cs | None = None
    resync_get = resync_map.get if resync_map is not None else None

    pos = start_pos
    while pos < code_len:
        if resync_get is not None and pos >= resync_start:
            hit_idx = resync_get(pos)
            if hit_idx is not None:
                return insns, bytes(out) if out is not None else code, hit_idx
        op0 = code[pos]
        kind = norm_kind[op0]

        if kind == 2:
            if pos + 2 <= code_len:
                mm = fast_modrm[op0]
                assert mm is not None
                modrm = code[pos + 1]
                mod = modrm >> 6
                rm = modrm & 7
                if mod == 3:
                    if op0 != 0x8D:
                        append((pos, 2, mm))
                        pos += 2
                        continue
                elif mod == 1:
                    ilen = 4 if rm == 4 else 3
                    if pos + ilen <= code_len:
                        append((pos, ilen, mm))
                        pos += ilen
                        continue
                elif mod == 0:
                    if rm == 5:
                        if pos + 6 <= code_len:
                            append((pos, 6, mm))
                            if out is not None:
                                b3 = code[pos + 5]
                                b2 = code[pos + 4]
                                if (
                                    op0 in (0x8B, 0x89)
                                    or (
                                        b3 == 0
                                        and (
                                            b2 > 1 or (b2 == 1 and (code[pos + 3] or code[pos + 2]))
                                        )
                                    )
                                    or (b3 == 0xFF and b2 < 0xFF)
                                    or (0 < b3 < 0xFF)
                                ):
                                    out[pos + 2 : pos + 6] = zero4
                            pos += 6
                            continue
                    elif rm == 4:
                        if pos + 3 <= code_len:
                            if (code[pos + 2] & 7) == 5:
                                if pos + 7 <= code_len:
                                    append((pos, 7, mm))
                                    if out is not None:
                                        b3 = code[pos + 6]
                                        b2 = code[pos + 5]
                                        if (
                                            (
                                                b3 == 0
                                                and (
                                                    b2 > 1
                                                    or (
                                                        b2 == 1 and (code[pos + 4] or code[pos + 3])
                                                    )
                                                )
                                            )
                                            or (b3 == 0xFF and b2 < 0xFF)
                                            or (0 < b3 < 0xFF)
                                        ):
                                            out[pos + 3 : pos + 7] = zero4
                                    pos += 7
                                    continue
                            else:
                                append((pos, 3, mm))
                                pos += 3
                                continue
                    else:
                        append((pos, 2, mm))
                        pos += 2
                        continue
                elif rm == 4:
                    if pos + 7 <= code_len:
                        append((pos, 7, mm))
                        if out is not None:
                            b3 = code[pos + 6]
                            b2 = code[pos + 5]
                            if (
                                (
                                    b3 == 0
                                    and (b2 > 1 or (b2 == 1 and (code[pos + 4] or code[pos + 3])))
                                )
                                or (b3 == 0xFF and b2 < 0xFF)
                                or (0 < b3 < 0xFF)
                            ):
                                out[pos + 3 : pos + 7] = zero4
                        pos += 7
                        continue
                elif pos + 6 <= code_len:
                    append((pos, 6, mm))
                    if out is not None:
                        b3 = code[pos + 5]
                        b2 = code[pos + 4]
                        if (
                            (b3 == 0 and (b2 > 1 or (b2 == 1 and (code[pos + 3] or code[pos + 2]))))
                            or (b3 == 0xFF and b2 < 0xFF)
                            or (0 < b3 < 0xFF)
                        ):
                            out[pos + 2 : pos + 6] = zero4
                    pos += 6
                    continue
        elif kind == 1:
            m1 = one_byte[op0]
            assert m1 is not None
            append((pos, 1, m1))
            pos += 1
            continue
        elif kind == 4:
            if pos + 5 <= code_len:
                append((pos, 5, fixed_mnem[op0]))
                if out is not None:
                    b3 = code[pos + 4]
                    if b3 > 0x10 or (
                        b3 == 0x10 and (code[pos + 3] or code[pos + 2] or code[pos + 1])
                    ):
                        out[pos + 1 : pos + 5] = zero4
                pos += 5
                continue
        elif kind == 5:
            if pos + 2 <= code_len:
                append((pos, 2, fixed_mnem[op0]))
                pos += 2
                continue
        elif kind == 3:
            if pos + 5 <= code_len:
                append((pos, 5, fixed_mnem[op0]))
                if out is not None:
                    out[pos + 1 : pos + 5] = zero4
                pos += 5
                continue
        elif kind == 6:
            if pos + 2 <= code_len:
                modrm = code[pos + 1]
                mod = modrm >> 6
                if mod == 3 and pos + 3 <= code_len:
                    append((pos, 3, grp1_mnems[(modrm >> 3) & 7]))
                    pos += 3
                    continue
                if mod == 1:
                    ilen = 5 if (modrm & 7) == 4 else 4
                    if pos + ilen <= code_len:
                        append((pos, ilen, grp1_mnems[(modrm >> 3) & 7]))
                        pos += ilen
                        continue
                if modrm == 0x3D and pos + 7 <= code_len:
                    append((pos, 7, "cmp"))
                    if out is not None:
                        out[pos + 2 : pos + 6] = zero4
                    pos += 7
                    continue
        elif kind == 7:
            if pos + 2 <= code_len:
                modrm = code[pos + 1]
                mod = modrm >> 6
                rm = modrm & 7
                if mod == 3 and pos + 3 <= code_len:
                    append((pos, 3, grp2_mnems[(modrm >> 3) & 7]))
                    pos += 3
                    continue
                if mod == 1:
                    ilen = 5 if rm == 4 else 4
                    if pos + ilen <= code_len:
                        append((pos, ilen, grp2_mnems[(modrm >> 3) & 7]))
                        pos += ilen
                        continue
                if mod == 0:
                    if rm == 5 and pos + 7 <= code_len:
                        append((pos, 7, grp2_mnems[(modrm >> 3) & 7]))
                        if out is not None:
                            b3 = code[pos + 5]
                            b2 = code[pos + 4]
                            if (
                                (
                                    b3 == 0
                                    and (b2 > 1 or (b2 == 1 and (code[pos + 3] or code[pos + 2])))
                                )
                                or (b3 == 0xFF and b2 < 0xFF)
                                or (0 < b3 < 0xFF)
                            ):
                                out[pos + 2 : pos + 6] = zero4
                        pos += 7
                        continue
                    if rm == 4:
                        if pos + 4 <= code_len:
                            if (code[pos + 2] & 7) == 5:
                                if pos + 8 <= code_len:
                                    append((pos, 8, grp2_mnems[(modrm >> 3) & 7]))
                                    if out is not None:
                                        b3 = code[pos + 6]
                                        b2 = code[pos + 5]
                                        if (
                                            (
                                                b3 == 0
                                                and (
                                                    b2 > 1
                                                    or (
                                                        b2 == 1 and (code[pos + 4] or code[pos + 3])
                                                    )
                                                )
                                            )
                                            or (b3 == 0xFF and b2 < 0xFF)
                                            or (0 < b3 < 0xFF)
                                        ):
                                            out[pos + 3 : pos + 7] = zero4
                                    pos += 8
                                    continue
                            else:
                                append((pos, 4, grp2_mnems[(modrm >> 3) & 7]))
                                pos += 4
                                continue
                    elif rm != 5 and pos + 3 <= code_len:
                        append((pos, 3, grp2_mnems[(modrm >> 3) & 7]))
                        pos += 3
                        continue
                elif mod == 2:
                    if rm == 4:
                        if pos + 8 <= code_len:
                            append((pos, 8, grp2_mnems[(modrm >> 3) & 7]))
                            if out is not None:
                                b3 = code[pos + 6]
                                b2 = code[pos + 5]
                                if (
                                    (
                                        b3 == 0
                                        and (
                                            b2 > 1 or (b2 == 1 and (code[pos + 4] or code[pos + 3]))
                                        )
                                    )
                                    or (b3 == 0xFF and b2 < 0xFF)
                                    or (0 < b3 < 0xFF)
                                ):
                                    out[pos + 3 : pos + 7] = zero4
                            pos += 8
                            continue
                    elif pos + 7 <= code_len:
                        append((pos, 7, grp2_mnems[(modrm >> 3) & 7]))
                        if out is not None:
                            b3 = code[pos + 5]
                            b2 = code[pos + 4]
                            if (
                                (
                                    b3 == 0
                                    and (b2 > 1 or (b2 == 1 and (code[pos + 3] or code[pos + 2])))
                                )
                                or (b3 == 0xFF and b2 < 0xFF)
                                or (0 < b3 < 0xFF)
                            ):
                                out[pos + 2 : pos + 6] = zero4
                        pos += 7
                        continue
        elif kind == 8:
            if pos + 3 <= code_len:
                append((pos, 3, "ret"))
                pos += 3
                continue
        elif kind == 9:
            if pos + 6 <= code_len:
                op1 = code[pos + 1]
                if 0x80 <= op1 <= 0x8F:
                    append((pos, 6, jcc_mnems[op1 - 0x80]))
                    if out is not None:
                        out[pos + 2 : pos + 6] = zero4
                    pos += 6
                    continue
        elif kind == 10 and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if op1 == 0x15:
                append((pos, 6, "call"))
                if out is not None:
                    out[pos + 2 : pos + 6] = zero4
                pos += 6
                continue
            if op1 == 0x25:
                append((pos, 6, "jmp"))
                if out is not None:
                    out[pos + 2 : pos + 6] = zero4
                pos += 6
                continue

        if md is None:
            md = get_cs(_DEFAULT_CS_ARCH, _DEFAULT_CS_MODE, detail=False)
            if out is not None:
                md_det = get_cs(_DEFAULT_CS_ARCH, _DEFAULT_CS_MODE, detail=True)
        decoded = next(md.disasm_lite(code[pos : pos + X86_MAX_INSN_BYTES], pos, count=1), None)
        if decoded is None:
            break
        addr, size, mnem, _op = decoded
        append((addr, size, mnem))
        if out is not None and size >= 5 and md_det is not None:
            _zero_reloc_fields_raw(addr, size, code[addr : addr + size], out, md_det)
        pos += size

    return insns, bytes(out) if out is not None else code, -1


def _insn_addr_size_streams_differ(
    target_insns: list[tuple[Any, ...]],
    cand_insns: list[tuple[Any, ...]],
    *,
    _via_list_compare: bool = False,
) -> bool:
    """True when instruction ``(addr, size)`` streams disagree.

    The hot path length-checks first then zips; ``_via_list_compare`` forces
    the allocating ``[(a, s), …] != [(a, s), …]`` form so a caller can prove
    the zip keeps the same rewrite trigger after a decoder change.
    """
    if _via_list_compare:
        return [(a, s) for a, s, *_ in target_insns] != [(a, s) for a, s, *_ in cand_insns]
    if len(target_insns) != len(cand_insns):
        return True
    return any(
        (a, s) != (ca, cs)
        for (a, s, *_), (ca, cs, *_) in zip(target_insns, cand_insns, strict=True)
    )


def _zero_reloc_single_insn(
    b: bytes,
    cs_arch: int,
    cs_mode: int,
    md_det_box: list[capstone.Cs | None],
) -> bytes:
    """Zero relocatable 32-bit fields of a single x86-32 instruction on demand."""
    size = len(b)
    if size < 5:
        return b
    cache = _zero_reloc_insn_cache()
    key = (b, cs_arch, cs_mode)
    hit = cache.get(key)
    if hit is not None:
        return hit
    md_det = md_det_box[0]
    if md_det is None:
        md_det = get_cs(cs_arch, cs_mode, detail=True)
        md_det_box[0] = md_det
    buf = bytearray(b)
    _zero_reloc_fields_raw(0, size, b, buf, md_det)
    res = bytes(buf)
    if res == b:
        res = b
    if len(cache) >= _ZERO_RELOC_INSN_MAX:
        cache.clear()
    cache[key] = res
    return res


_Insns = list[tuple[int, int, str, str, bytes]]


def _print_at(
    rows: list[dict[str, Any]],
    md: capstone.Cs,
    va: int,
    target: tuple[bytes, _Insns],
    candidate: tuple[bytes, _Insns],
) -> None:
    """Give the text of *rows* the addresses of code at *va*; the rows were decoded at 0.

    Equal bytes keep equal text, also where the candidate has them at another offset.
    """
    for side, (code, insns) in (("target", target), ("candidate", candidate)):
        placed = {(a - va, s): (m, o) for a, s, m, o in md.disasm_lite(code, va)}
        for row, (address, size, _mnemonic, _operands, raw) in zip(rows, insns, strict=False):
            if row[side] is None:
                continue
            if side == "candidate" and row["target"] and row["target"]["bytes"] == raw.hex():
                row[side] = dict(row["target"])
                continue
            text = placed.get((address, size))
            if text is None:
                # The rows follow other boundaries than a sweep of the whole code.
                alone = next(md.disasm_lite(raw, va + address, count=1), None)
                if alone is None or alone[1] != size:
                    continue
                text = alone[2:]
            row[side] = {**row[side], "disasm": f"{text[0]} {text[1]}".rstrip()}


def diff_functions(
    target_bytes: bytes,
    candidate_bytes: bytes,
    reloc_offsets: dict[int, str] | list[int] | None = None,
    invalid_relocs: list[int] | None = None,
    mismatches_only: bool = False,
    register_aware: bool = False,
    as_dict: bool = False,
    summary_only: bool = False,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
    pointer_size: int = 4,
    reloc_widths: dict[int, int] | None = None,
    disassembler: Callable[[bytes], list[tuple[int, int, str, str, bytes]]] | None = None,
    va: int = 0,
) -> dict[str, Any] | None:
    r"""Diff target and candidate disassembly side-by-side.

    When ``as_dict`` is False (default), prints the diff to stdout and
    returns ``None``.  When ``as_dict`` is True, suppresses printing and
    returns a structured dict.  When ``summary_only`` is True (implies
    ``as_dict``), the per-instruction rows are skipped and the return dict
    carries only ``summary`` plus ``mnemonics`` — the fast path for callers
    that need just the counts (structural_similarity).

    Args:
        target_bytes: Ground-truth target bytes.
        candidate_bytes: Compiled candidate bytes.
        reloc_offsets: Optional list/dict of known relocation offsets.
        invalid_relocs: Optional list of invalid relocation offsets.
        mismatches_only: If True, only print lines with structural differences
            (``**`` markers). Equivalent to ``| grep '\\*\\*'`` but built-in.
        register_aware: Highlight register allocation differences (RR markers).
        as_dict: If True, return a structured dict instead of printing.
        summary_only: Skip per-instruction rows and return only ``summary``
            and ``mnemonics``; implies ``as_dict``.
        cs_arch: Capstone architecture (default x86).
        cs_mode: Capstone mode (default 32-bit).
        pointer_size: Pointer size in bytes (default 4).
        reloc_widths: Optional per-offset slot widths overriding *pointer_size*.
        disassembler: Optional callable ``(bytes) -> [(addr, size, mnemonic, op_str, raw_bytes)]``
            used instead of Capstone (for architectures Capstone cannot decode, such as Xtensa).
        va: The function's address, for the text of a branch on both sides. The comparison
            itself works on offsets. A *disassembler* prints its own addresses.

    Returns:
        A dict with diff data when ``as_dict`` is True, otherwise None.

    """
    as_dict = as_dict or summary_only
    x86_32 = disassembler is None and cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE

    if summary_only and x86_32:
        sc = _diff_summary_cache()
        t_summary_hit = sc.get(target_bytes)
        if t_summary_hit is not None:
            sc.move_to_end(target_bytes)
            t_summary, t_addr_map, t_mnems = t_summary_hit
        else:
            t_summary, _, _ = _disasm_and_norm_summary_x86_32(target_bytes, normalize=False)
            t_addr_map = {a: idx for idx, (a, _, _) in enumerate(t_summary)}
            t_mnems = [m for _, _, m in t_summary]
            sc[target_bytes] = (t_summary, t_addr_map, t_mnems)
            if len(sc) > _DIFF_DISASM_CACHE_MAX:
                sc.popitem(last=False)
        prefix = _common_prefix_len(target_bytes, candidate_bytes)
        prefix_insns = 0
        n_t = len(t_summary)
        while prefix_insns < n_t:
            t_a, t_s, _ = t_summary[prefix_insns]
            if t_a + t_s <= prefix:
                prefix_insns += 1
            else:
                break
        if prefix_insns < n_t:
            resume_off = t_summary[prefix_insns][0]
            stopped_in_prefix = False
        else:
            resume_off = (t_summary[-1][0] + t_summary[-1][1]) if n_t else 0
            stopped_in_prefix = resume_off < prefix
        resync_idx = -1
        if stopped_in_prefix or resume_off >= len(candidate_bytes):
            c_summary = t_summary[:prefix_insns]
        else:
            resync_start = -1
            resync_map: dict[int, int] | None = None
            if len(target_bytes) == len(candidate_bytes):
                suf = _common_suffix_len(target_bytes, candidate_bytes, prefix)
                if suf >= 8:
                    resync_start = len(target_bytes) - suf
                    resync_map = t_addr_map
            c_tail, _, resync_idx = _disasm_and_norm_summary_x86_32(
                candidate_bytes,
                normalize=False,
                start_pos=resume_off,
                resync_start=resync_start,
                resync_map=resync_map,
            )
            if resync_idx >= 0:
                c_summary = [*t_summary[:prefix_insns], *c_tail, *t_summary[resync_idx:]]
            elif prefix_insns:
                c_summary = [*t_summary[:prefix_insns], *c_tail]
            else:
                c_summary = c_tail
        norm_target: bytes | None = None
        norm_cand: bytes | None = None
        if reloc_offsets is not None:
            norm_target = normalize_with_reloc_offsets(
                target_bytes, reloc_offsets, pointer_size, reloc_widths
            )
            norm_cand = normalize_with_reloc_offsets(
                candidate_bytes, reloc_offsets, pointer_size, reloc_widths
            )
            if norm_target == norm_cand and _insn_addr_size_streams_differ(t_summary, c_summary):
                md = get_cs(cs_arch, cs_mode)
                c_summary = []
                for addr, size, _ in t_summary:
                    raw = candidate_bytes[addr : addr + size]
                    decoded = next(md.disasm_lite(raw, addr), None)
                    mnem = decoded[2] if (decoded is not None and decoded[1] == size) else "db"
                    c_summary.append((addr, size, mnem))
                prefix_insns = 0
                resync_idx = -1
        use_reg_mask = register_aware
        invalid_mask = _build_invalid_reloc_mask(
            target_bytes, invalid_relocs, pointer_size, reloc_widths
        )
        has_invalid = bool(invalid_mask)
        invalid_prefix = _invalid_prefix(invalid_mask) if has_invalid else []
        target_mnems = list(t_mnems)
        cand_mnems = [m for _, _, m in c_summary]
        n_c = len(c_summary)
        n_pair = min(n_t, n_c)
        exact_count = 0
        reloc_count = 0
        invalid_reloc_count = 0
        reg_count = 0
        mismatch_count = abs(n_t - n_c)
        start_i = 0
        end_i = n_pair
        if not has_invalid and prefix_insns:
            exact_count = prefix_insns
            start_i = prefix_insns
        if not has_invalid and n_t == n_c and start_i <= resync_idx < n_pair:
            exact_count += n_pair - resync_idx
            end_i = resync_idx
        md_det_box: list[capstone.Cs | None] = [None]
        has_explicit_norm = norm_target is not None and norm_cand is not None
        reg_mask_kind = _X86_32_REG_MASK_KIND
        modrm_mask = _MODRM_OFFSET_MASK
        op_mask = _OPCODE_MASK
        for i in range(start_i, end_i):
            t_a, t_s, _ = t_summary[i]
            c_a, c_s, _ = c_summary[i]
            if not has_explicit_norm:
                if t_s != c_s:
                    mismatch_count += 1
                    continue
                tb0 = target_bytes[t_a]
                cb0 = candidate_bytes[c_a]
                if tb0 != cb0:
                    if not use_reg_mask:
                        mismatch_count += 1
                        continue
                    tk = reg_mask_kind[tb0]
                    ck = reg_mask_kind[cb0]
                    if tk == 2:
                        t_ok = (tb0 < 0xB8 and t_s == 1) or (tb0 >= 0xB8 and t_s == 5)
                    elif tk == 3:
                        t_ok = t_s >= 2 and not (tb0 == 0x8D and target_bytes[t_a + 1] >= 0xC0)
                    else:
                        t_ok = tk == 1
                    if t_ok:
                        if ck == 2:
                            c_ok = (cb0 < 0xB8 and c_s == 1) or (cb0 >= 0xB8 and c_s == 5)
                        elif ck == 3:
                            c_ok = c_s >= 2 and not (
                                cb0 == 0x8D and candidate_bytes[c_a + 1] >= 0xC0
                            )
                        else:
                            c_ok = ck == 1
                        if c_ok and (tk != 2 or ck != 2 or (tb0 & op_mask) != (cb0 & op_mask)):
                            mismatch_count += 1
                            continue
                elif t_s < 5:
                    # Same opcode byte and length < 5 (no reloc fields possible):
                    # compare slices or inline ModR/M reg-masking directly.
                    t_end = t_a + t_s
                    if t_s == 1:
                        if has_invalid and invalid_prefix[t_end] > invalid_prefix[t_a]:
                            invalid_reloc_count += 1
                        else:
                            exact_count += 1
                        continue
                    t_b = target_bytes[t_a:t_end]
                    c_b = candidate_bytes[c_a : c_a + c_s]
                    if t_b == c_b:
                        if has_invalid and invalid_prefix[t_end] > invalid_prefix[t_a]:
                            invalid_reloc_count += 1
                        else:
                            exact_count += 1
                    elif use_reg_mask and (
                        (
                            reg_mask_kind[tb0] == 3
                            and not (tb0 == 0x8D and (t_b[1] >= 0xC0 or c_b[1] >= 0xC0))
                            and (t_b[1] & modrm_mask) == (c_b[1] & modrm_mask)
                            and (t_s == 2 or t_b[2:] == c_b[2:])
                        )
                        or _register_mask_equal(t_b, t_b, c_b, c_b, cs_arch, cs_mode)
                    ):
                        reg_count += 1
                    else:
                        mismatch_count += 1
                    continue
            t_end = t_a + t_s
            t_b = target_bytes[t_a:t_end]
            c_b = candidate_bytes[c_a : c_a + c_s]
            if t_b == c_b:
                if has_invalid and invalid_prefix[t_end] > invalid_prefix[t_a]:
                    invalid_reloc_count += 1
                else:
                    exact_count += 1
            else:
                if has_explicit_norm:
                    assert norm_target is not None and norm_cand is not None
                    t_norm = norm_target[t_a:t_end]
                    c_norm = norm_cand[c_a : c_a + c_s]
                else:
                    t_norm = (
                        _zero_reloc_single_insn(t_b, cs_arch, cs_mode, md_det_box)
                        if t_s >= 5
                        else t_b
                    )
                    c_norm = (
                        _zero_reloc_single_insn(c_b, cs_arch, cs_mode, md_det_box)
                        if c_s >= 5
                        else c_b
                    )
                if t_norm == c_norm and t_norm:
                    if has_invalid and invalid_prefix[t_end] > invalid_prefix[t_a]:
                        invalid_reloc_count += 1
                    else:
                        reloc_count += 1
                elif use_reg_mask and t_s == c_s and t_norm and c_norm:
                    if _register_mask_equal(t_b, t_norm, c_b, c_norm, cs_arch, cs_mode):
                        reg_count += 1
                    else:
                        mismatch_count += 1
                else:
                    mismatch_count += 1
        return {
            "target_size": len(target_bytes),
            "candidate_size": len(candidate_bytes),
            "summary": {
                "exact": exact_count,
                "reloc": reloc_count,
                "reg": reg_count,
                "structural": mismatch_count,
                "invalid": invalid_reloc_count,
                "total": max(n_t, n_c),
            },
            "mnemonics": {"target": target_mnems, "candidate": cand_mnems},
        }

    target_preformatted: list[tuple[int, int, str, str, bytes, str, str]] | None = None
    cached_t_mnems: list[str] | None = None
    prefix_insns = 0
    full_resync_idx = -1
    if disassembler is not None:
        target_insns = disassembler(target_bytes)
        cand_insns = disassembler(candidate_bytes)
        md = None
    else:
        md = get_cs(cs_arch, cs_mode)

        # Base 0 so addresses equal byte offsets in the diff output. Cache
        # target's lite disassembly + pre-formatted hex/disasm per thread
        # (cleared by clear_register_mask_cache) so sweeps against one target
        # avoid repeating identical Capstone + hex/string formatting work.
        fc = _diff_full_cache()
        fkey = (target_bytes, cs_arch, cs_mode)
        t_cached = fc.get(fkey)
        if t_cached is not None:
            fc.move_to_end(fkey)
            target_preformatted, target_insns, target_addr_map, cached_t_mnems = t_cached
        else:
            target_preformatted = [
                (
                    addr,
                    size,
                    mnem,
                    op,
                    raw := target_bytes[addr : addr + size],
                    raw.hex(),
                    f"{mnem} {op}" if op else mnem,
                )
                for addr, size, mnem, op in md.disasm_lite(target_bytes, 0)
            ]
            target_insns = [(a, s, m, o, b) for a, s, m, o, b, _, _ in target_preformatted]
            target_addr_map = {
                a: idx for idx, (a, _, _, _, _, _, _) in enumerate(target_preformatted)
            }
            cached_t_mnems = [m for _, _, m, _, _, _, _ in target_preformatted]
            fc[fkey] = (target_preformatted, target_insns, target_addr_map, cached_t_mnems)
            if len(fc) > _DIFF_DISASM_CACHE_MAX:
                fc.popitem(last=False)
        prefix = _common_prefix_len(target_bytes, candidate_bytes)
        n_t_i = len(target_preformatted)
        while prefix_insns < n_t_i:
            t_a, t_s, _, _, _, _, _ = target_preformatted[prefix_insns]
            if t_a + t_s <= prefix:
                prefix_insns += 1
            else:
                break
        if prefix_insns < n_t_i:
            resume_off = target_preformatted[prefix_insns][0]
            stopped_in_prefix = False
        else:
            resume_off = (target_preformatted[-1][0] + target_preformatted[-1][1]) if n_t_i else 0
            stopped_in_prefix = resume_off < prefix
        cand_len = len(candidate_bytes)
        if stopped_in_prefix or resume_off >= cand_len:
            cand_insns = target_insns[:prefix_insns]
        else:
            cand_insns = target_insns[:prefix_insns] if prefix_insns else []
            resync_start = -1
            if len(target_bytes) == cand_len:
                suf = _common_suffix_len(target_bytes, candidate_bytes, prefix)
                if suf >= 8:
                    resync_start = len(target_bytes) - suf
            cand_append = cand_insns.append
            addr_get = target_addr_map.get
            if x86_32:
                disasm_lite = md.disasm_lite
                pos = resume_off
                while pos < cand_len:
                    t_idx = addr_get(pos)
                    if t_idx is not None:
                        if resync_start >= 0 and pos >= resync_start:
                            full_resync_idx = t_idx
                            break
                        while t_idx < n_t_i:
                            entry = target_insns[t_idx]
                            t_a = entry[0]
                            t_s = entry[1]
                            t_end = t_a + t_s
                            if (
                                t_a != pos
                                or t_end > cand_len
                                or candidate_bytes[t_a:t_end] != entry[4]
                            ):
                                break
                            cand_append(entry)
                            pos = t_end
                            t_idx += 1
                            if resync_start >= 0 and pos >= resync_start:
                                hit_idx = addr_get(pos)
                                if hit_idx is not None:
                                    full_resync_idx = hit_idx
                                    break
                        if full_resync_idx >= 0 or pos >= cand_len:
                            break
                    decoded = next(
                        disasm_lite(candidate_bytes[pos : pos + X86_MAX_INSN_BYTES], pos, count=1),
                        None,
                    )
                    if decoded is None:
                        break
                    addr, size, mnem, op = decoded
                    cand_append((addr, size, mnem, op, candidate_bytes[addr : addr + size]))
                    pos = addr + size
                if full_resync_idx >= 0:
                    cand_insns.extend(target_insns[full_resync_idx:])
            else:
                resync_get = addr_get if resync_start >= 0 else None
                for addr, size, mnem, op in md.disasm_lite(
                    candidate_bytes[resume_off:], resume_off
                ):
                    if resync_get is not None and addr >= resync_start:
                        hit_idx = resync_get(addr)
                        if hit_idx is not None:
                            full_resync_idx = hit_idx
                            break
                    cand_append((addr, size, mnem, op, candidate_bytes[addr : addr + size]))
                if full_resync_idx >= 0:
                    cand_insns.extend(target_insns[full_resync_idx:])

    lazy_x86_norm = False
    if reloc_offsets is not None:
        norm_target = normalize_with_reloc_offsets(
            target_bytes, reloc_offsets, pointer_size, reloc_widths
        )
        norm_cand = normalize_with_reloc_offsets(
            candidate_bytes, reloc_offsets, pointer_size, reloc_widths
        )
    elif x86_32:
        lazy_x86_norm = True
        norm_target = target_bytes
        norm_cand = candidate_bytes
    else:
        norm_target = target_bytes
        norm_cand = candidate_bytes

    # With unresolved relocations, inline pointer tables decode at different
    # boundaries. Once buffers match outside explicit fixups, both views use
    # the reference boundaries over the candidate's raw bytes; a range that
    # cannot decode at that width shows as data, never an invented tail.
    if (
        md is not None
        and reloc_offsets is not None
        and norm_target == norm_cand
        and _insn_addr_size_streams_differ(
            target_preformatted if target_preformatted is not None else target_insns, cand_insns
        )
    ):
        ref_insns = target_preformatted if target_preformatted is not None else target_insns
        cand_insns = []
        for entry in ref_insns:
            addr, size = entry[0], entry[1]
            raw = candidate_bytes[addr : addr + size]
            decoded = next(md.disasm_lite(raw, addr), None)
            if decoded is not None and decoded[1] == size:
                mnem, op = decoded[2:]
            else:
                mnem, op = "db", raw.hex(" ")
            cand_insns.append((addr, size, mnem, op, raw))

    use_reg_mask = register_aware and md is not None and cs_arch == _DEFAULT_CS_ARCH

    # Precompute a boolean "invalid reloc" byte mask once instead of scanning
    # invalid_relocs per instruction (O(insns × invalid_relocs) → O(bytes)).
    invalid_mask = _build_invalid_reloc_mask(
        target_bytes, invalid_relocs, pointer_size, reloc_widths
    )
    has_invalid = bool(invalid_mask)
    invalid_prefix = _invalid_prefix(invalid_mask) if has_invalid else []

    # Both human and machine reports use the same instruction records.
    insn_data: list[dict[str, Any]] = []
    target_mnems: list[str]
    cand_mnems: list[str]
    exact_count = 0
    reloc_count = 0
    invalid_reloc_count = 0
    reg_count = 0
    mismatch_count = 0
    n_t_insns = len(target_preformatted) if target_preformatted is not None else len(target_insns)
    n_c_insns = len(cand_insns)
    max_insns = max(n_t_insns, n_c_insns)
    md_det_box_full: list[capstone.Cs | None] = [None]
    start_full_i = 0
    end_full_i = max_insns
    has_fast_suffix = False
    target_mnems = list(cached_t_mnems) if cached_t_mnems is not None else []
    cand_mnems = []
    if (
        not has_invalid
        and not summary_only
        and target_preformatted is not None
        and cached_t_mnems is not None
        and disassembler is None
        and not (reloc_offsets is not None and norm_target == norm_cand)
    ):
        if 0 < prefix_insns <= n_t_insns and prefix_insns <= n_c_insns:
            cand_mnems = cached_t_mnems[:prefix_insns]
            insn_data = [
                {
                    "index": i,
                    "match": "==",
                    "target": {"bytes": bh, "disasm": ds} if bh else None,
                    "candidate": {"bytes": bh, "disasm": ds} if bh else None,
                }
                for i, (_, _, _, _, _, bh, ds) in enumerate(target_preformatted[:prefix_insns])
            ]
            exact_count = prefix_insns
            start_full_i = prefix_insns
        if n_t_insns == n_c_insns and start_full_i <= full_resync_idx < max_insns:
            end_full_i = full_resync_idx
            has_fast_suffix = True
    insn_append = insn_data.append
    t_mnem_append = target_mnems.append
    c_mnem_append = cand_mnems.append
    t_mnems_ready = cached_t_mnems is not None
    for i in range(start_full_i, end_full_i):
        t_bytes_hex = ""
        t_disasm = ""
        t_a = t_s = 0
        t_b: bytes = b""
        has_t = i < n_t_insns
        if has_t:
            if target_preformatted is not None:
                t_a, t_s, t_m, t_o, t_b, t_bytes_hex, t_disasm = target_preformatted[i]
                if not t_mnems_ready:
                    t_mnem_append(t_m)
            else:
                t_a, t_s, t_m, t_o, t_b = target_insns[i]
                t_mnem_append(t_m)
                if not summary_only:
                    t_bytes_hex = t_b.hex()
                    t_disasm = f"{t_m} {t_o}" if t_o else t_m

        c_bytes_hex = ""
        c_disasm = ""
        match_char = "**"
        has_c = i < n_c_insns
        if has_c:
            c_a, c_s, c_m, c_o, c_b = cand_insns[i]
            c_mnem_append(c_m)
            if has_t:
                t_end = t_a + t_s
                if t_b is c_b or t_b == c_b:
                    if not summary_only:
                        c_bytes_hex = t_bytes_hex
                        c_disasm = t_disasm
                    is_invalid = has_invalid and invalid_prefix[t_end] > invalid_prefix[t_a]
                    if is_invalid:
                        match_char = "XX"
                        invalid_reloc_count += 1
                        mismatch_count += 1
                    else:
                        match_char = "=="
                        exact_count += 1
                else:
                    if not summary_only:
                        c_bytes_hex = c_b.hex()
                        c_disasm = f"{c_m} {c_o}" if c_o else c_m
                    if (
                        lazy_x86_norm
                        and t_b
                        and c_b
                        and t_b[0] != c_b[0]
                        and (
                            not use_reg_mask or t_s != c_s or _opcode0_diff_is_structural(t_b, c_b)
                        )
                    ):
                        mismatch_count += 1
                    else:
                        if lazy_x86_norm:
                            t_norm = (
                                _zero_reloc_single_insn(t_b, cs_arch, cs_mode, md_det_box_full)
                                if t_s >= 5
                                else t_b
                            )
                            c_norm = (
                                _zero_reloc_single_insn(c_b, cs_arch, cs_mode, md_det_box_full)
                                if c_s >= 5
                                else c_b
                            )
                        else:
                            t_norm = norm_target[t_a:t_end]
                            c_norm = norm_cand[c_a : c_a + c_s]
                        if t_norm == c_norm and t_norm:
                            is_invalid = has_invalid and invalid_prefix[t_end] > invalid_prefix[t_a]
                            if is_invalid:
                                match_char = "XX"
                                invalid_reloc_count += 1
                                mismatch_count += 1
                            else:
                                match_char = "~~"
                                reloc_count += 1
                        elif use_reg_mask and t_s == c_s and t_norm and c_norm:
                            if _register_mask_equal(t_b, t_norm, c_b, c_norm, cs_arch, cs_mode):
                                match_char = "RR"
                                reg_count += 1
                            else:
                                mismatch_count += 1
                        else:
                            mismatch_count += 1
            else:
                if not summary_only:
                    c_bytes_hex = c_b.hex()
                    c_disasm = f"{c_m} {c_o}" if c_o else c_m
                mismatch_count += 1
        else:
            mismatch_count += 1

        if summary_only:
            continue
        insn_append(
            {
                "index": i,
                "match": match_char,
                "target": {"bytes": t_bytes_hex, "disasm": t_disasm} if t_bytes_hex else None,
                "candidate": {"bytes": c_bytes_hex, "disasm": c_disasm} if c_bytes_hex else None,
            }
        )
    if has_fast_suffix and target_preformatted is not None and cached_t_mnems is not None:
        cand_mnems.extend(cached_t_mnems[end_full_i:])
        insn_data.extend(
            {
                "index": i,
                "match": "==",
                "target": {"bytes": bh, "disasm": ds} if bh else None,
                "candidate": {"bytes": bh, "disasm": ds} if bh else None,
            }
            for i, (_, _, _, _, _, bh, ds) in enumerate(
                target_preformatted[end_full_i:], end_full_i
            )
        )
        exact_count += max_insns - end_full_i
    if va and md is not None and not summary_only:
        _print_at(insn_data, md, va, (target_bytes, target_insns), (candidate_bytes, cand_insns))

    payload: dict[str, Any] = {
        "target_size": len(target_bytes),
        "candidate_size": len(candidate_bytes),
        "summary": {
            "exact": exact_count,
            "reloc": reloc_count,
            "reg": reg_count,
            "structural": mismatch_count,
            "invalid": invalid_reloc_count,
            "total": max_insns,
        },
    }
    if not summary_only:
        payload["instructions"] = insn_data
    payload["mnemonics"] = {"target": target_mnems, "candidate": cand_mnems}
    if as_dict:
        return payload
    print_diff_summary(payload, mismatches_only=mismatches_only, register_aware=register_aware)
    return None


def _diff_table(rows: list[tuple[str, str, str, str, str]], width: int) -> TerminalTable:
    """Both sides next to each other, or below each other where that is wider than *width*.

    Below each other, an instruction that is the same on both sides takes one line.
    """
    side_by_side = (
        "Target bytes",
        "Target disassembly",
        "Match",
        "Candidate bytes",
        "Candidate disassembly",
    )
    needed = sum(
        max(len(cell) for cell in column) for column in zip(side_by_side, *rows, strict=True)
    )
    table = TerminalTable()
    if needed + 2 * (len(side_by_side) - 1) <= width:
        for label in side_by_side:
            table.add_column(label, no_wrap=True)
        for row in rows:
            table.add_row(*map(Text, row))
        return table
    for label in ("Match", "Side", "Bytes", "Disassembly"):
        table.add_column(label, no_wrap=True)
    for target_bytes, target_text, match, candidate_bytes, candidate_text in rows:
        target, candidate = (target_bytes, target_text), (candidate_bytes, candidate_text)
        if target == candidate:
            table.add_row(*map(Text, (match, "", *target)))
            continue
        for side, cells in (("target", target), ("candidate", candidate)):
            if any(cells):
                table.add_row(*map(Text, (match, side, *cells)))
                match = ""
    return table


def print_diff_summary(
    summary: dict[str, Any],
    *,
    mismatches_only: bool = False,
    register_aware: bool = False,
    write: Callable[[str], None] = print,
    width: int | None = None,
    console: Console | None = None,
) -> None:
    """Render a ``diff_functions(..., as_dict=True)`` payload as the human table.

    Lets callers that need both shapes (e.g. ``rebrew diff`` prints the table
    and embeds the dict in ``--json``) disassemble once instead of calling
    ``diff_functions`` twice.  Every count comes from the payload, so a
    hand-built summary prints ``0`` for the keys it omits.

    *write* takes each rendered line and defaults to :func:`print`.  A CLI
    passes its stderr console there: the table is the human report, and stdout
    belongs to the machine documents (``--json``, ``--csv``), so
    ``rebrew diff f.c > out`` must not bury them.  With *console* the table goes
    straight to it, in its width and with the styled head of every other table.
    """
    s = summary["summary"]
    mismatch_count = s.get("structural", 0)
    reg_count = s.get("reg", 0)
    reloc_count = s.get("reloc", 0)
    exact_count = s.get("exact", 0)
    invalid_reloc_count = s.get("invalid", 0)
    write(
        f"Target {byte_size(summary.get('target_size', '?'))}, "
        f"candidate {byte_size(summary.get('candidate_size', '?'))}"
    )
    if mismatches_only:
        write("Only ** and XX rows: structural differences and invalid relocations")
    legend = {
        "==": "exact match",
        "~~": "relocation difference (acceptable)",
        "XX": "invalid relocation",
        "RR": "register encoding difference",
        "**": "structural difference",
    }
    seen: set[str] = set()
    rows: list[tuple[str, str, str, str, str]] = []
    for row in summary.get("instructions") or []:
        match = row.get("match")
        match_char = match if match in legend else "  "
        if mismatches_only and match_char not in ("**", "XX"):
            continue
        seen.add(match_char)
        t = row.get("target") or {}
        c = row.get("candidate") or {}
        rows.append(
            (
                t.get("bytes", ""),
                t.get("disasm") or "",
                match_char,
                c.get("bytes", ""),
                c.get("disasm") or "",
            )
        )

    if console is not None:
        console.print(_diff_table(rows, console.width))
    else:
        buffer = StringIO()
        plain = Console(file=buffer, width=width, color_system=None, highlight=False)
        plain.print(_diff_table(rows, plain.width))
        for line in buffer.getvalue().splitlines():
            write(line.rstrip())
    write("")
    if not mismatches_only:
        for mark, meaning in legend.items():
            if mark in seen or (mark == "RR" and register_aware):
                write(f"{mark}  {meaning}")
    counts = (
        (exact_count, "exact match"),
        (reloc_count, "relocation difference"),
        (reg_count, "register difference"),
        (mismatch_count, "structural difference"),
        (invalid_reloc_count, "invalid relocation"),
    )
    write(", ".join(counted(count, noun) for count, noun in counts if count) or "No instructions")


def structural_similarity(
    target_bytes: bytes,
    candidate_bytes: bytes,
    reloc_offsets: dict[int, str] | list[int] | None = None,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
    pointer_size: int = 4,
    reloc_widths: dict[int, int] | None = None,
    _summary: dict[str, Any] | None = None,
) -> StructuralSimilarity:
    """Compute structural similarity to distinguish flag-fixable vs structural diffs.

    Pass a display ``diff_functions(..., as_dict=True)`` result as *_summary*
    to skip the internal re-run — it carries the same ``summary`` counts plus
    ``mnemonics`` from its own pass.  (Private kwarg: the summary must come
    from the same byte pair; callers with only bytes omit it.)
    """
    summary = _summary
    if summary is None:
        summary = diff_functions(
            target_bytes,
            candidate_bytes,
            reloc_offsets,
            register_aware=True,
            as_dict=True,
            summary_only=True,
            cs_arch=cs_arch,
            cs_mode=cs_mode,
            pointer_size=pointer_size,
            reloc_widths=reloc_widths,
        )
    if summary is None:
        raise RuntimeError(
            "diff_functions(as_dict=True) returned None; indicates a bug in the scoring pipeline"
        )

    s = summary["summary"]
    total = s["total"]
    exact = s["exact"]
    reloc = s["reloc"]
    reg = s["reg"]
    structural = s["structural"]

    # Mnemonics come from the same pass (summary_only collects them): no
    # second disassembly of either side.
    mnemonic_map = summary.get("mnemonics") or {}
    target_mnems = mnemonic_map.get("target")
    cand_mnems = mnemonic_map.get("candidate")
    if target_mnems is None or cand_mnems is None:
        md = get_cs(cs_arch, cs_mode)
        target_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(target_bytes, 0)]
        cand_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(candidate_bytes, 0)]
    # autojunk=False as in the fitness walk: over 200 items the most common
    # opcodes become junk, falsely reporting mnemonic incompatibility.
    if target_mnems == cand_mnems:
        # Two empty decodes (both buffers empty or undecodable) agree
        # vacuously: mnemonic 1.0 + structural 0.0 below read as perfect
        # similarity over differing bytes that were never compared.
        mnemonic_ratio = 1.0 if target_mnems else 0.0
    else:
        mnemonic_ratio = Indel.normalized_similarity(target_mnems, cand_mnems)
    # No decoded instructions on either side: undecodable differing bytes
    # are fully structural, not 0.0.  Identical empty buffers stay 0.0.
    no_decode_differs = total <= 0 and target_bytes != candidate_bytes
    structural_ratio = 1.0 if no_decode_differs else (structural / total if total > 0 else 0.0)

    # Floored, never rounded (like every stored percent in rebrew):
    # round(9999/20000, 4) == 0.5 reads a below-cut share as at-cut
    # (contradicting flag_sensitive), and round(19999/20000, 4) == 1.0 claims
    # identical mnemonics for a one-instruction difference.
    mnemonic_stored = (
        mnemonic_ratio if mnemonic_ratio in (0.0, 1.0) else floor_places(mnemonic_ratio, 4)
    )
    structural_stored = (
        structural_ratio if structural_ratio in (0.0, 1.0) else floor_places(structural_ratio, 4)
    )

    # Decide on exact values, not stored ratios (0.80004 is stored as 0.8):
    # structural compares integer counts exactly, mnemonic the raw ratio,
    # matching presence.classify's exact-count rule.
    structural_below_cut = (
        total > 0
        and structural * _FLAG_SENSITIVE_STRUCTURAL.denominator
        < _FLAG_SENSITIVE_STRUCTURAL.numerator * total
    )
    # Sweep only when structure is close but not identical: register-only or
    # wildly different mnemonics won't be fixed by flags alone.
    flag_sensitive = (
        structural > 0
        and not s.get("invalid", 0)
        and structural_below_cut
        and mnemonic_ratio > _FLAG_SENSITIVE_MNEMONIC
    )

    return StructuralSimilarity(
        total_insns=total,
        exact=exact,
        reloc_only=reloc,
        register_only=reg,
        structural=structural,
        mnemonic_match_ratio=mnemonic_stored,
        structural_ratio=structural_stored,
        flag_sensitive=flag_sensitive,
    )


def _nasm_text(code: bytes, md: capstone.Cs) -> str:
    """Render *code* as NASM-ish assembly text, one instruction per line.

    Resembl's scoring core tokenizes *assembly text* (via a Pygments NASM
    lexer), so rebrew's byte buffers are rendered to text before scoring.
    Each capstone instruction becomes ``<mnemonic> <op_str>`` on its own
    line — the operand grammar capstone emits is close enough to NASM for
    the lexer to classify registers/immediates/labels correctly.
    """
    return "\n".join(f"{m} {o}".rstrip() for _a, _s, m, o in md.disasm_lite(code, 0))


def code_similarity(
    target_bytes: bytes,
    candidate_bytes: bytes,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
    *,
    _identical_fast_path: bool = True,
) -> float:
    """Structural similarity (0–100) between two function byte buffers.

    Delegates to the ``resembl`` scoring core: both buffers are disassembled
    and rendered to assembly text, whose tokens are normalized (registers →
    ``REG``, immediates → ``IMM``, memory sizes → ``MEM_SIZE``), shingled,
    and compared as a hybrid of weighted Jaccard (over shingles) and a
    text-level ratio, blended by ``score_hybrid(jaccard, ratio, 0.4)``.
    Normalization makes register and immediate substitutions comparable even
    when the raw bytes differ.

    Byte-identical inputs return 100.0 before importing the scorer. Otherwise
    the result is a float, with 100.0 representing identical normalized
    structure. Raise :class:`SimilarityUnavailable` if the optional Resembl
    scorer cannot be imported.

    ``_identical_fast_path``: when False, skip the byte-identical early return
    so tests can compare that shortcut against the full scorer path.
    """
    if _identical_fast_path and target_bytes == candidate_bytes:
        return 100.0
    try:
        # Lazy import: resembl's heavy_db loads only when this path runs.
        from rapidfuzz import fuzz
        from resembl.scoring import (
            code_tokenize,
            minhash_from_tokens,
            minhash_jaccard,
            minhash_pack,
            score_hybrid,
        )
    except ImportError as exc:
        raise SimilarityUnavailable(
            "code_similarity requires the optional 'resembl' dependency "
            "(uv sync --group similarity; needs ../resembl checked out)"
        ) from exc

    md = get_cs(cs_arch, cs_mode)
    text_a = _nasm_text(target_bytes, md)
    text_b = _nasm_text(candidate_bytes, md)
    if not text_a or not text_b:
        # One side has no instructions (empty/undecodable). Identical buffers
        # returned above, so these bytes differ: 100.0 would be wrong.
        return 0.0
    ma = minhash_from_tokens(code_tokenize(text_a))
    mb = minhash_from_tokens(code_tokenize(text_b))
    jaccard = minhash_jaccard(minhash_pack(ma), minhash_pack(mb))
    ratio = float(fuzz.ratio(text_a, text_b))
    # Unrounded: persisted (verify cache ``code_similarity``, coverage
    # ``similarity``); rounding lifted 94.96 to 95.0. Display formats it
    # (``Sim %`` is ``:.1f``), as in ``similarity_score``.
    return float(score_hybrid(float(jaccard), ratio, 0.4))
