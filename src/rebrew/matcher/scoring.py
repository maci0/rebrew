"""scoring.py – Binary comparison and scoring for GA matching.

Provides score_candidate() for computing match quality between target and
candidate function bytes, and diff_functions() for instruction-level diffs.
Uses capstone for x86 disassembly and numpy for vectorized byte comparison.
"""

import threading
from collections import OrderedDict
lazy from collections.abc import Callable
lazy from io import StringIO
lazy from typing import TYPE_CHECKING, Any

import capstone
lazy from rapidfuzz.distance import Indel, LCSseq
lazy from rich.console import Console
lazy from rich.text import Text

if TYPE_CHECKING:
    import numpy as np

from rebrew.errors import RebrewError
from rebrew.utils import BYTES_PER_MIB, floor_places
lazy from rebrew.utils import TerminalTable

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

#: ``flag_sensitive`` cuts: a structural ratio under this with a mnemonic
#: agreement above :data:`_FLAG_SENSITIVE_MNEMONIC` means compiler flags alone
#: may close the diff.  Decided on the exact counts / raw ratio, not the
#: 4-decimal stored ratio: the stored value is floored
#: (:func:`rebrew.utils.floor_places`), never rounded to nearest, so
#: ``9999/20000`` reads ``0.4999`` (below the cut, matching the sweep
#: decision) and ``19999/20000`` reads ``0.9999``, never a false ``1.0``
#: for sequences that differ.  The counts are in the record, so a
#: consumer can recompute the flag exactly; the stored ratio is display
#: only and must stay on the same side of every cut as the raw ratio.
_FLAG_SENSITIVE_STRUCTURAL = 0.5
_FLAG_SENSITIVE_MNEMONIC = 0.8


# Capstone ``Cs`` objects wrap a libcapstone handle whose internal state is
# mutated on every ``disasm`` call, so a single instance cannot be shared
# across threads safely.  ``score_candidate`` runs concurrently in
# ``flag_sweep`` / ``BinaryMatchingGA`` worker pools; per-thread caching keeps
# the construction-elision win without inviting handle-level races.  Other
# per-function disassembly sites (``rebrew.compare.similar.disasm_signature``) build a
# handle per function too and share this cache.
_cs_tls = threading.local()


def get_cs(cs_arch: int, cs_mode: int, *, detail: bool = False) -> capstone.Cs:
    """Return a per-thread cached Capstone disassembler instance.

    Each thread keeps its own dict keyed by (arch, mode, detail) so that
    repeated calls in the GA scoring hot path skip the ``capstone.Cs``
    constructor without sharing a mutable handle across workers.
    """
    cache: dict[tuple[int, int, bool], capstone.Cs] | None = getattr(_cs_tls, "cache", None)
    if cache is None:
        cache = {}
        _cs_tls.cache = cache
    key = (cs_arch, cs_mode, detail)
    md = cache.get(key)
    if md is None:
        md = capstone.Cs(cs_arch, cs_mode)
        md.detail = detail
        cache[key] = md
    return md


# ---------------------------------------------------------------------------
# Scoring weights — tuned empirically for MSVC6 x86 binary matching.
# ---------------------------------------------------------------------------
# Prologue bytes receive extra weight because matching the function entry
# point is a strong positive signal (calling convention, stack frame setup).
_PROLOGUE_LEN = 20  # first N bytes weighted as prologue
_PROLOGUE_WEIGHT = 3.0  # per-byte weight multiplier for prologue region
_PROLOGUE_BONUS = -100.0  # score reduction (improvement) when first 20 bytes match exactly

# Continuity bonus caps the reward for long matching mnemonic runs,
# preventing a single long match from overwhelming all other signals.
_CONTINUITY_CAP = 20.0  # maximum continuity bonus (points)
_CONTINUITY_PER_INSN = 0.5  # bonus per instruction in longest matching run
_CONTINUITY_MIN_RUN = 4  # a run must be LONGER than this to earn the bonus

# Magnitude thresholds for "this constant looks like a relocatable address".
# Image bases and absolute VAs sit well above these bounds, so an immediate
# or displacement past them is an address, not a small number the two sides
# merely spell differently.  The imm32 bound is deliberately far above any
# image base: at 0x10000000 the operand is unambiguously a VA, and a lower
# bound would misclassify ordinary large constants.
_PUSH_IMM_MIN = 0x10000000  # push imm32 / mov reg,imm32
_DISP_ABS_MIN = 0x10000  # |disp32| on a memory operand

# The final score is the weighted sum of the component scores, computed by
# ``Score.total``; the weights live in core.py beside that property.


def normalize_with_reloc_offsets(
    code: bytes,
    reloc_offsets: dict[int, str] | list[int] | None,
    pointer_size: int = 4,
    reloc_widths: dict[int, int] | None = None,
) -> bytes:
    """Zero relocation slots described by explicit relocation offsets.

    For each offset, zeros ``pointer_size`` consecutive bytes starting at
    that position (or the per-offset width from *reloc_widths* when given).
    When *reloc_offsets* is a dict, only the integer keys are used; the
    symbol-name values are ignored.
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
            out[start:end] = b"\x00" * (end - start)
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
    mask = [False] * len(code)
    for ro in invalid_relocs:
        # Capstone insn addresses are offsets into code; negative reloc offsets
        # are nonsensical for the mask and must not wrap via max(0, ro).
        if ro < 0:
            continue
        start = ro
        width = reloc_widths.get(ro, pointer_size) if reloc_widths else pointer_size
        end = min(ro + width, len(code))
        if start < end:
            for i in range(start, end):
                mask[i] = True
    return mask


#: ModR/M bytes selecting ``[abs32]`` (mod=00, r/m=101): FF /2 call, FF /4 jmp.
_FF_ABS32_MODRM = frozenset({0x15, 0x25})
#: ModR/M bytes selecting ``[abs32]`` for mov r32 <-> [abs32] (8B/89), any reg.
_MOV_ABS32_MODRM = frozenset({0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D})
#: Single-byte x86-32 opcodes with standard ModR/M(+SIB)+disp32 memory operands.
#: Handled directly without Capstone detail-mode re-disassembly unless a 0x67
#: address-size override prefix is present.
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
    if end <= len(out):
        out[pos:end] = _ZERO4
    elif pos < len(out):
        out[pos:] = b"\x00" * (len(out) - pos)


def _zero_reloc_common(
    addr: int, size: int, b: bytes, op0: int, after: int, out: bytearray
) -> bool:
    """Zero common 32-bit relocatable fields (call/jmp/mov abs32, cmp/jcc near, push imm32, indirect abs32).

    Returns True if a common pattern was matched and handled, False otherwise.
    """
    # call rel32 / jmp rel32 / MOV abs32 (A0-A3)
    if op0 in (0xE8, 0xE9, 0xA0, 0xA1, 0xA2, 0xA3):
        # The field starts after the opcode byte: with a legacy prefix
        # (66 A1 …) that is not offset 1, and zeroing from 1 also clobbered
        # the opcode itself.
        _zero_u32_at(out, addr, after)
        return True
    # cmp [abs32], imm8 / conditional jmp near (0F 8x rel32)
    if (op0 == 0x83 and after < len(b) and b[after] == 0x3D) or (
        op0 == 0x0F and after < len(b) and (b[after] & 0xF0) == 0x80
    ):
        # 83 3D: disp32 at after+1; 0F 8x: rel32 at after+1 (after the 0F secondary).
        if size >= after + 5:
            _zero_u32_at(out, addr, after + 1)
        return True
    # push imm32 (if it looks like an address)
    if op0 == 0x68 or 0xB8 <= op0 <= 0xBF:
        if after + 4 <= len(b):
            imm = int.from_bytes(b[after : after + 4], byteorder="little")
            if imm > _PUSH_IMM_MIN:
                _zero_u32_at(out, addr, after)
        return True
    # call/jmp dword ptr [abs32] (FF 15/25) or mov reg,[abs32] / mov [abs32],reg
    if (
        size >= after + 5
        and after < len(b)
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
    # Byte immediately after the (first) opcode byte — ModR/M or 0F secondary.
    after = opi + 1
    if _zero_reloc_common(addr, size, b, op0, after, out):
        return

    # General fallback: Any instruction with a 32-bit displacement that looks like an address (> _DISP_ABS_MIN)
    # Handles SIB+disp32, lea reg, [reg*scale + disp32], and other indirect addressing modes.
    # A 32-bit displacement needs at least 6 bytes (opcode + modrm + disp32), so
    # smaller instructions skip the detail attribute reads entirely.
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


def _normalize_and_mnems_x86_32(
    code: bytes,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
) -> tuple[bytes, list[str]]:
    """Normalize relocatable fields AND collect mnemonics in ONE disassembly.

    The GA/flag-sweep hot path needs both (heuristic reloc scoring +
    mnemonic similarity) but disassembled the candidate twice: once with
    ``detail=True`` for normalization, once without for mnemonics.  The
    mnemonic list does not depend on the address base or detail mode, so a
    single pass serves both.

    Hot-path note: detail mode builds per-instruction operand objects (the
    GA scores thousands of candidates), so the normalization here runs on a
    NON-detail disassembly using raw instruction bytes — the four opcode
    branches of :func:`_zero_reloc_fields` only need ``bytes``/``size``/
    ``address`` and an opcode byte that is cheaply recoverable from the raw
    bytes (legacy prefixes skipped).  Instructions that could carry a 32-bit
    displacement (the rare SIB/disp32 fallback, which needs detail
    attributes) are re-disassembled individually with a detail handle.
    ``disasm_lite`` yields plain tuples instead of CsInsn objects, skipping
    capstone's per-instruction ctypes marshaling entirely.
    """
    md = get_cs(cs_arch, cs_mode, detail=False)
    x86_32 = cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE
    if not x86_32:
        mnems = [mnem for _addr, _size, mnem, _op in md.disasm_lite(code, 0)]
        return _normalize_reloc_non_x86(code, cs_arch, cs_mode), mnems
    md_det = get_cs(cs_arch, cs_mode, detail=True)
    out = bytearray(code)
    out_len = len(out)
    mnems = []
    append_mnem = mnems.append
    prefixes = _PREFIX_BYTES
    zero4 = _ZERO4
    push_min = _PUSH_IMM_MIN
    ff_modrm = _FF_ABS32_MODRM
    mov_modrm = _MOV_ABS32_MODRM
    for addr, size, mnem, _op in md.disasm_lite(code, 0):
        append_mnem(mnem)
        if size < 5:
            continue
        op0 = code[addr]
        if op0 not in prefixes:
            if op0 in (0xE8, 0xE9, 0xA0, 0xA1, 0xA2, 0xA3):
                pos = addr + 1
                if pos + 4 <= out_len:
                    out[pos : pos + 4] = zero4
                elif pos < out_len:
                    out[pos:] = b"\x00" * (out_len - pos)
                continue
            if op0 == 0x68 or 0xB8 <= op0 <= 0xBF:
                pos = addr + 1
                if pos + 4 <= out_len and int.from_bytes(code[pos : pos + 4], "little") > push_min:
                    out[pos : pos + 4] = zero4
                continue
            if (op0 == 0x83 and code[addr + 1] == 0x3D) or (
                op0 == 0x0F and (code[addr + 1] & 0xF0) == 0x80
            ):
                if size >= 6:
                    pos = addr + 2
                    if pos + 4 <= out_len:
                        out[pos : pos + 4] = zero4
                    elif pos < out_len:
                        out[pos:] = b"\x00" * (out_len - pos)
                continue
            if size >= 6 and (
                (op0 == 0xFF and code[addr + 1] in ff_modrm)
                or (op0 in (0x8B, 0x89) and code[addr + 1] in mov_modrm)
            ):
                pos = addr + 2
                if pos + 4 <= out_len:
                    out[pos : pos + 4] = zero4
                elif pos < out_len:
                    out[pos:] = b"\x00" * (out_len - pos)
                continue
        _zero_reloc_fields_raw(addr, size, code[addr : addr + size], out, md_det)
    return bytes(out), mnems


#: x86 legacy prefixes — skipped to recover the first real opcode byte from
#: raw instruction bytes (capstone's ``opcode[0]`` skips them too).  LOCK/ICEBP
#: (F0/F1) belong here as well: `f0 08 …` is `lock or […], dl`, and treating F0
#: as the opcode dropped the displacement the detail path masks.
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
    while opi < n and b[opi] in _PREFIX_BYTES:
        if b[opi] == 0x67:
            has_addr_override = True
        opi += 1
    if opi >= n:
        opi = 0
    op0 = b[opi] if n else 0
    after = opi + 1
    # _zero_reloc_common inlined verbatim: this is the per-instruction GA
    # path (thousands of candidates), and a call per instruction cost more
    # than the branches it guards.  Semantics identical to the helper.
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
        if after + 4 <= n:
            imm = int.from_bytes(b[after : after + 4], byteorder="little")
            if imm > _PUSH_IMM_MIN:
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

    # Standard x86-32 ModR/M(+SIB)+disp32 instructions (e.g. LEA, MOV, ALU) carry
    # their 32-bit signed displacement at a fixed byte offset, avoiding Capstone
    # detail-mode ctypes marshaling on the hot path.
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
                disp = int.from_bytes(b[disp_off : disp_off + 4], "little", signed=True)
                if disp > _DISP_ABS_MIN or disp < -_DISP_ABS_MIN:
                    _zero_u32_at(out, addr, disp_off)
            return

        # Rare SIB/disp32 fallback — needs detail attributes; re-disassemble just
        # this instruction and apply the original detail-based logic verbatim.
        if _has_disp32(b):
            for det in md_det.disasm(b, addr):
                _zero_reloc_fields(det, out)


#: ``_register_mask_plan`` entries — the offset the ModR/M mask applies to, or
#: 0 for an instruction with no ModR/M byte.
_MODRM_OFFSET_MASK = 0xC0
#: Opcode classes whose register field lives in the opcode byte itself.
_OPCODE_MASK = 0xF8

#: Verify and flag sweeps change only the candidate but re-mask the target for each comparison.
#: Cache the mask plan by code bytes: detail-mode disassembly took ~35 % of ``diff_functions``,
#: with a capstone ctypes marshaling pass per ``CsInsn``. Repeated targets now need only a dict
#: lookup.
#:
#: Bound retained bytes as in ``rebrew.verify.hash._SOURCE_MEMO``. Each entry retains its
#: function body key plus a four-int tuple per instruction. Even 64 entries for large functions pinned
#: tens of megabytes until ``match batch`` exited.
_REG_MASK_PLAN_MAX_BYTES = 8 * BYTES_PER_MIB
#: Charged per retained plan entry on top of the code bytes: the four-tuple
#: plus the int objects capstone allocates for its fields.  An estimate, not a
#: measurement, but a flat one is enough to bound the heap.
_REG_MASK_PLAN_TUPLE_BYTES = 96
_register_mask_plans: OrderedDict[tuple[bytes, int, int], tuple[tuple[int, int, int, int], ...]] = (
    OrderedDict()
)
_register_mask_plans_bytes = 0
_register_mask_plans_lock = threading.Lock()
_REG_MASK_INSN_MAX = 4096
_register_mask_insns: OrderedDict[tuple[bytes, int, int], tuple[int, int]] = OrderedDict()


def clear_register_mask_plans() -> None:
    """Drop every retained mask plan and reset the byte budget."""
    global _register_mask_plans_bytes
    with _register_mask_plans_lock:
        _register_mask_plans.clear()
        _register_mask_plans_bytes = 0
        _register_mask_insns.clear()


def _register_mask_insn(raw: bytes, norm: bytes, cs_arch: int, cs_mode: int) -> bytes:
    """Mask register bits in one normalized instruction using its raw bytes."""
    key = (raw, cs_arch, cs_mode)
    with _register_mask_plans_lock:
        hit = _register_mask_insns.get(key)
        if hit is not None:
            _register_mask_insns.move_to_end(key)
    if hit is None:
        md = get_cs(cs_arch, cs_mode, detail=True)
        insn = next(md.disasm(raw, 0, count=1), None)
        if insn is None or insn.size != len(raw):
            hit = (0, 0)
        else:
            op0 = insn.opcode[0] if insn.opcode else 0
            if not (
                (0x40 <= op0 <= 0x5F)  # inc/dec/push/pop reg
                or (0x90 <= op0 <= 0x97)  # xchg eax, reg
                or (0xB8 <= op0 <= 0xBF)  # mov reg, imm32
            ):
                op0 = 0
            hit = (insn.modrm_offset, op0)
        with _register_mask_plans_lock:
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


def _register_mask_plan(
    code: bytes, cs_arch: int, cs_mode: int
) -> tuple[tuple[int, int, int, int], ...]:
    """Return the per-instruction register-mask sites for *code*.

    One ``(address, size, modrm_offset, opcode0)`` tuple per instruction, with
    ``modrm_offset`` 0 when the instruction has no ModR/M byte and ``opcode0``
    0 unless the opcode byte itself carries a register field.  The plan is the
    part of the mask that depends only on the bytes; the byte *value* scan it
    feeds happens in :func:`_apply_register_mask` against the caller's buffer,
    which may already be reloc-normalized.

    Memoized per ``(code, cs_arch, cs_mode)`` in LRU order, bounded by
    retained bytes; :func:`clear_register_mask_plans` empties it.
    """
    key = (code, cs_arch, cs_mode)
    with _register_mask_plans_lock:
        hit = _register_mask_plans.get(key)
        if hit is not None:
            _register_mask_plans.move_to_end(key)
            return hit

    md = get_cs(cs_arch, cs_mode, detail=True)
    plan: list[tuple[int, int, int, int]] = []
    for insn in md.disasm(code, 0):
        op0 = insn.opcode[0] if insn.opcode else 0
        if not (
            (0x40 <= op0 <= 0x5F)  # inc/dec/push/pop reg
            or (0x90 <= op0 <= 0x97)  # xchg eax, reg
            or (0xB8 <= op0 <= 0xBF)  # mov reg, imm32
        ):
            op0 = 0
        plan.append((insn.address, insn.size, insn.modrm_offset, op0))
    result = tuple(plan)

    global _register_mask_plans_bytes
    cost = len(code) + _REG_MASK_PLAN_TUPLE_BYTES * len(result)
    with _register_mask_plans_lock:
        stale = _register_mask_plans.pop(key, None)
        if stale is not None:
            _register_mask_plans_bytes -= len(stale[0]) + _REG_MASK_PLAN_TUPLE_BYTES * len(stale)
        _register_mask_plans[key] = result
        _register_mask_plans_bytes += cost
        # Keep the newest function for this sweep even if it alone exceeds the budget.
        while (
            _register_mask_plans_bytes > _REG_MASK_PLAN_MAX_BYTES and len(_register_mask_plans) > 1
        ):
            evicted_code, evicted = _register_mask_plans.popitem(last=False)
            _register_mask_plans_bytes -= len(evicted_code) + _REG_MASK_PLAN_TUPLE_BYTES * len(
                evicted
            )
    return result


def _apply_register_mask(
    code: bytes,
    buf: bytearray,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
) -> None:
    """Mask register encodings in *buf* (a copy of *code*) in place.

    reg (bits 3-5) and rm (bits 0-2) of the ModR/M byte are cleared (mod bits
    kept), and the opcode byte of inc/dec/push/pop-reg, xchg-reg, and
    mov-reg-imm32 instructions has its register field masked.  The opcode scan
    reads *buf*, not *code*, so a reloc-normalized buffer behaves exactly as it
    did before the plan was memoized.
    """
    for address, size, modrm_offset, op0 in _register_mask_plan(code, cs_arch, cs_mode):
        if modrm_offset > 0:
            offset = address + modrm_offset
            if offset < len(buf):
                buf[offset] &= _MODRM_OFFSET_MASK
        if op0:
            for i in range(size):
                if buf[address + i] == op0:
                    buf[address + i] &= _OPCODE_MASK
                    break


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
) -> Score:
    """Score a candidate against the target bytes.

    Optional keyword-only args for hot-path callers (GA engine):
        _pre_norm_target: Pre-computed ``_normalize_and_mnems_x86_32(target_bytes)``
            normalized bytes, as returned by :func:`precompute_target`.
        _pre_target_mnems: Pre-computed mnemonic list from target disassembly.
    """
    len_diff = abs(len(target_bytes) - len(candidate_bytes))
    min_len = min(len(target_bytes), len(candidate_bytes))

    # Exact-match fast path: identical bytes make every metric zero except the
    # prologue bonus (target[:N] == candidate[:N] trivially).  Skipping the
    # candidate disassembly and the numpy compares is a large win in converged
    # GA populations, where many members are byte-identical copies.
    if target_bytes == candidate_bytes:
        prologue_bonus = _PROLOGUE_BONUS if min_len >= _PROLOGUE_LEN else 0.0
        return Score(
            length_diff=0,
            byte_score=0.0,
            reloc_score=0.0,
            mnemonic_score=0.0,
            prologue_bonus=prologue_bonus,
        )

    import numpy as np  # Defer to save ~60 ms on non-GA startup.

    if min_len > 0:
        t_arr = np.frombuffer(target_bytes, dtype=np.uint8, count=min_len)
        c_arr = np.frombuffer(candidate_bytes, dtype=np.uint8, count=min_len)
        diff_mask = t_arr != c_arr
    else:
        diff_mask = np.array([], dtype=bool)

    # Relocation mask — a reloc'd call/jmp/ptr displacement is
    # linker-determined, not source-determined, so its bytes are not a
    # source-level mismatch.  Built once and applied to BOTH the byte and
    # reloc scores.  Without the byte_score exclusion every reloc-bearing
    # candidate sits at a floor of ~N reloc bytes, so the GA/flag-sweep
    # `exact: score < EXACT_SCORE_THRESHOLD` gate could never accept a RELOC match.
    reloc_mask: np.ndarray | None = None
    if reloc_offsets is not None and min_len > 0:
        reloc_mask = np.zeros(min_len, dtype=bool)
        # Vectorized span marking: every reloc covers [ro, ro + pointer_size),
        # so build one index array from all offsets at once instead of
        # slicing per offset in a Python loop.
        # Negative offsets are ignored everywhere else (a reloc before the
        # function start).  The `idx >= 0` filter below would otherwise keep the
        # in-range TAIL of their span (ro=-2, pointer_size=4 → indices
        # [-2,-1,0,1] → 0,1 survive) and mask bytes no reloc covers.
        offsets = np.asarray([ro for ro in list(reloc_offsets) if ro >= 0], dtype=np.int64)
        if offsets.size:
            if reloc_widths:
                valid = offsets[offsets < min_len]
                if valid.size:
                    widths = np.asarray(
                        [reloc_widths.get(int(ro), pointer_size) for ro in valid], dtype=np.int64
                    )
                    max_w = int(widths.max())
                    spans = np.arange(max_w)[None, :]
                    idx = (valid[:, None] + spans)[spans < widths[:, None]].ravel()
                    idx = idx[(idx >= 0) & (idx < min_len)]
                else:
                    idx = valid
            else:
                idx = (offsets[:, None] + np.arange(pointer_size)).ravel()
                idx = idx[(idx >= 0) & (idx < min_len)]
            if idx.size:
                reloc_mask[idx] = True

    if min_len > 0:
        byte_diff = diff_mask & ~reloc_mask if reloc_mask is not None else diff_mask
        prologue_len = min(_PROLOGUE_LEN, min_len)
        prologue_diffs = np.count_nonzero(byte_diff[:prologue_len])
        body_diffs = np.count_nonzero(byte_diff[prologue_len:])
        byte_score = float(prologue_diffs * _PROLOGUE_WEIGHT + body_diffs)
        byte_diff_count = int(prologue_diffs + body_diffs)
    else:
        byte_score = 0.0
        byte_diff_count = 0

    # Penalize missing bytes as full mismatches (weight 1.0 each).
    # Without this, deleting N bytes saves ~N×1000 in byte_score but only
    # costs N×3 via len_diff — making deletion 333× cheaper than fixing
    # wrong bytes.  Adding len_diff here makes deletion cost ~1003 per byte,
    # on par with having wrong bytes (~1000 per byte).
    byte_score += float(len_diff)

    # Explicit fixups account for every differing byte. Inline pointer tables
    # may decode as unrelated opcodes before linking; that mnemonic noise must
    # not make the GA or flag sweep reject an otherwise complete RELOC match.
    if reloc_offsets is not None and byte_diff_count == 0 and len_diff == 0:
        prologue_bonus = (
            _PROLOGUE_BONUS
            if min_len >= _PROLOGUE_LEN
            and target_bytes[:_PROLOGUE_LEN] == candidate_bytes[:_PROLOGUE_LEN]
            else 0.0
        )
        return Score(0, 0.0, 0.0, 0.0, prologue_bonus)

    reloc_score = 0.0
    cand_mnems: list[str] | None = None
    target_mnems: list[str] | None = None
    if reloc_offsets is not None:
        if min_len > 0 and reloc_mask is not None:
            # byte_diff (diff_mask & ~reloc_mask) was already counted above —
            # reuse the count instead of recomputing the boolean AND per candidate.
            reloc_score = float(byte_diff_count)
    else:
        # Fallback to heuristic normalization — reuse pre-computed target if
        # available.  The merged detail disasm yields BOTH the normalized
        # bytes and the mnemonic list, replacing the previous two candidate
        # disassemblies (detail normalize + plain mnemonics) — and the target
        # mnemonic list is carried here too, so no second target disasm.
        if _pre_norm_target is not None:
            norm_target = _pre_norm_target
            norm_cand, cand_mnems = _normalize_and_mnems_x86_32(candidate_bytes, cs_arch, cs_mode)
        else:
            norm_target, target_mnems = _normalize_and_mnems_x86_32(target_bytes, cs_arch, cs_mode)
            norm_cand, cand_mnems = _normalize_and_mnems_x86_32(candidate_bytes, cs_arch, cs_mode)
        if min_len > 0:
            nt_arr = np.frombuffer(norm_target, dtype=np.uint8, count=min_len)
            nc_arr = np.frombuffer(norm_cand, dtype=np.uint8, count=min_len)
            reloc_score = float(np.count_nonzero(nt_arr != nc_arr))

    md = get_cs(cs_arch, cs_mode)
    # Reuse pre-computed target mnemonics if available (GA hot path); the
    # candidate mnemonics may already exist from the merged reloc-fallback
    # disassembly above, and the target mnemonics from the same pass.
    # ``disasm_lite`` returns (addr, size, mnemonic, op_str) tuples instead of
    # CsInsn objects — identical output at ~2.7x the speed (no per-instruction
    # ctypes objects), which matters here: the GA scores thousands of
    # candidates per run and this disasm dominates the call.
    target_mnems = (
        _pre_target_mnems
        if _pre_target_mnems is not None
        else target_mnems
        if target_mnems is not None
        else [m for (_a, _s, m, _o) in md.disasm_lite(target_bytes, 0x1000)]
    )
    if cand_mnems is None:
        cand_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(candidate_bytes, 0x1000)]

    # Candidates that differ only in immediates often have identical mnemonics.
    if target_mnems == cand_mnems:
        total_diffed = 0
        longest_run = len(target_mnems)
    else:
        total_diffed, longest_run = _mnemonic_edits(target_mnems, cand_mnems)

    total_insns = max(len(target_mnems), len(cand_mnems), 1)
    # NOTE: no coverage multiplier here.  total_diffed already counts every
    # missing target instruction in the larger side of each alignment gap,
    # so shortfall is penalized directly.  Multiplying by coverage
    # min(cand,target)/len(target) made a short candidate's ratio *smaller*
    # (better) — the opposite of the intended penalty.

    # Continuity bonus: reward long matching runs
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


def _mnemonic_edits(target: list[str], candidate: list[str]) -> tuple[int, int]:
    """Count replaced instructions and the longest equal run of the LCS alignment."""
    end_a = end_b = total_diffed = longest_run = 0
    # The final zero-length block also counts any trailing replacement.
    for a, b, size in LCSseq.opcodes(target, candidate).as_matching_blocks():
        total_diffed += max(a - end_a, b - end_b)
        longest_run = max(longest_run, size)
        end_a, end_b = a + size, b + size
    return total_diffed, longest_run


def precompute_target(
    target_bytes: bytes,
    cs_arch: int = _DEFAULT_CS_ARCH,
    cs_mode: int = _DEFAULT_CS_MODE,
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

    Returns:
        A dict with diff data when ``as_dict`` is True, otherwise None.

    """
    as_dict = as_dict or summary_only
    md = get_cs(cs_arch, cs_mode)

    # Disassemble at base 0 so instruction addresses equal byte offsets
    # in the human-readable diff output. Shape discipline: the lists
    # ALWAYS hold 5-tuples downstream. Lite tuples serve the rows — the row
    # loop touches no detail attributes, so ctypes materialization of full
    # CsInsn objects is avoided.
    target_insns = [
        (addr, size, mnem, op, target_bytes[addr : addr + size])
        for addr, size, mnem, op in md.disasm_lite(target_bytes, 0)
    ]
    cand_insns = [
        (addr, size, mnem, op, candidate_bytes[addr : addr + size])
        for addr, size, mnem, op in md.disasm_lite(candidate_bytes, 0)
    ]

    if reloc_offsets is not None:
        norm_target = normalize_with_reloc_offsets(
            target_bytes, reloc_offsets, pointer_size, reloc_widths
        )
        norm_cand = normalize_with_reloc_offsets(
            candidate_bytes, reloc_offsets, pointer_size, reloc_widths
        )
    elif cs_arch == _DEFAULT_CS_ARCH and cs_mode == _DEFAULT_CS_MODE:
        norm_target_buf = bytearray(target_bytes)
        norm_cand_buf = bytearray(candidate_bytes)
        # Cached detail handle for the rare SIB/disp32 fallback in the raw
        # zeroing (only actually disassembles when such an instruction appears).
        _md_det_fallback = get_cs(cs_arch, cs_mode, detail=True)
        for addr, size, _mnem, _op, b in target_insns:
            _zero_reloc_fields_raw(addr, size, b, norm_target_buf, _md_det_fallback)
        for addr, size, _mnem, _op, b in cand_insns:
            _zero_reloc_fields_raw(addr, size, b, norm_cand_buf, _md_det_fallback)
        norm_target = bytes(norm_target_buf)
        norm_cand = bytes(norm_cand_buf)
    else:
        norm_target = target_bytes
        norm_cand = candidate_bytes

    # Inline pointer tables decode into different instruction boundaries when
    # the object holds unresolved relocations. Once the complete buffers match
    # outside explicit fixups, use the reference boundaries for both views.
    # Keep the candidate's raw bytes; a range that cannot decode at that width
    # is displayed as data rather than inventing a missing instruction tail.
    if (
        reloc_offsets is not None
        and norm_target == norm_cand
        and [(a, s) for a, s, *_ in target_insns] != [(a, s) for a, s, *_ in cand_insns]
    ):
        cand_insns = []
        for addr, size, _mnem, _op, _raw in target_insns:
            raw = candidate_bytes[addr : addr + size]
            decoded = next(md.disasm_lite(raw, addr), None)
            if decoded is not None and decoded[1] == size:
                mnem, op = decoded[2:]
            else:
                mnem, op = "db", raw.hex(" ")
            cand_insns.append((addr, size, mnem, op, raw))

    use_reg_mask = register_aware and cs_arch == _DEFAULT_CS_ARCH

    # Precompute a boolean "invalid reloc" byte mask once instead of scanning
    # invalid_relocs per instruction (O(insns × invalid_relocs) → O(bytes)).
    invalid_mask = _build_invalid_reloc_mask(
        target_bytes, invalid_relocs, pointer_size, reloc_widths
    )

    # Both human and machine reports use the same instruction records.
    insn_data: list[dict[str, Any]] = []
    target_mnems: list[str] = []
    cand_mnems: list[str] = []
    exact_count = 0
    reloc_count = 0
    invalid_reloc_count = 0
    reg_count = 0
    mismatch_count = 0
    max_insns = max(len(target_insns), len(cand_insns))
    for i in range(max_insns):
        t_bytes_hex = ""
        t_disasm = ""
        if i < len(target_insns):
            _, _, t_m, t_o, t_b = target_insns[i]
            target_mnems.append(t_m)
            if not summary_only:
                t_bytes_hex = t_b.hex()
                t_disasm = f"{t_m} {t_o}".strip()

        c_bytes_hex = ""
        c_disasm = ""
        match_char = "  "
        if i < len(cand_insns):
            c_a, c_s, c_m, c_o, c_b = cand_insns[i]
            cand_mnems.append(c_m)
            if not summary_only:
                c_bytes_hex = c_b.hex()
                c_disasm = f"{c_m} {c_o}".strip()

            if i < len(target_insns):
                t_a, t_s, _, _, t_b = target_insns[i]
                if t_b == c_b:
                    is_invalid = bool(invalid_mask) and any(invalid_mask[t_a : t_a + t_s])
                    match_char = "XX" if is_invalid else "=="
                else:
                    t_norm = norm_target[t_a : t_a + t_s]
                    c_norm = norm_cand[c_a : c_a + c_s]
                    if t_norm == c_norm and t_norm:
                        # O(1) via the precomputed invalid-reloc mask.
                        is_invalid = bool(invalid_mask) and any(invalid_mask[t_a : t_a + t_s])
                        match_char = "XX" if is_invalid else "~~"
                    elif use_reg_mask and t_s == c_s and t_norm and c_norm:
                        t_reg = _register_mask_insn(t_b, t_norm, cs_arch, cs_mode)
                        c_reg = _register_mask_insn(c_b, c_norm, cs_arch, cs_mode)
                        match_char = "RR" if t_reg == c_reg else "**"
                    else:
                        match_char = "**"

        # Classify unpaired instructions (one side exhausted) as structural diffs
        if match_char == "  " and (i < len(target_insns) or i < len(cand_insns)):
            match_char = "**"

        if match_char == "==":
            exact_count += 1
        elif match_char == "~~":
            reloc_count += 1
        elif match_char == "XX":
            invalid_reloc_count += 1
            mismatch_count += 1
        elif match_char == "RR":
            reg_count += 1
        elif match_char == "**":
            mismatch_count += 1

        if summary_only:
            continue
        insn_data.append(
            {
                "index": i,
                "match": match_char.strip() or None,
                "target": {"bytes": t_bytes_hex, "disasm": t_disasm} if t_bytes_hex else None,
                "candidate": {"bytes": c_bytes_hex, "disasm": c_disasm} if c_bytes_hex else None,
            }
        )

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


def print_diff_summary(
    summary: dict[str, Any],
    *,
    mismatches_only: bool = False,
    register_aware: bool = False,
    write: Callable[[str], None] = print,
    width: int | None = None,
) -> None:
    """Render a ``diff_functions(..., as_dict=True)`` payload as the human table.

    Lets callers that need both shapes (e.g. ``rebrew diff`` prints the table
    and embeds the dict in ``--json``) disassemble once instead of calling
    ``diff_functions`` twice.  Every count comes from the payload, so a
    hand-built summary prints ``0`` for the keys it omits.

    *write* takes each rendered line and defaults to :func:`print`.  A CLI
    passes its stderr console there: the table is the human report, and stdout
    belongs to the machine documents (``--json``, ``--csv``), so
    ``rebrew diff f.c > out`` must not bury them.
    """
    s = summary["summary"]
    mismatch_count = s.get("structural", 0)
    reg_count = s.get("reg", 0)
    reloc_count = s.get("reloc", 0)
    exact_count = s.get("exact", 0)
    invalid_reloc_count = s.get("invalid", 0)
    write(
        f"\nTarget ({summary.get('target_size', '?')}B) vs Candidate ({summary.get('candidate_size', '?')}B)"
    )
    if mismatches_only:
        write("Showing ** and XX lines only (structural and invalid-relocation mismatches)")
    table = TerminalTable(pad_edge=False)
    for label in (
        "Target bytes",
        "Target disassembly",
        "MS",
        "Candidate bytes",
        "Candidate disassembly",
    ):
        table.add_column(label, no_wrap=True)
    for row in summary.get("instructions") or []:
        match = row.get("match")
        match_char = match if match in ("==", "~~", "XX", "RR", "**") else "  "
        if mismatches_only and match_char not in ("**", "XX"):
            continue
        t = row.get("target") or {}
        c = row.get("candidate") or {}
        table.add_row(
            Text(t.get("bytes", "")),
            Text(t.get("disasm") or ""),
            Text(match_char),
            Text(c.get("bytes", "")),
            Text(c.get("disasm") or ""),
        )

    buffer = StringIO()
    terminal = Console(file=buffer, width=width, color_system=None, highlight=False)
    terminal.print(table)
    for line in buffer.getvalue().splitlines():
        write(line.rstrip())
    if not mismatches_only:
        write("== : exact match")
        write("~~ : relocation difference (acceptable)")
        if register_aware:
            write("RR : register encoding difference")
        write("** : structural difference")
    write(
        f"Summary: {mismatch_count} structural diff(s), "
        f"{reg_count} register diff(s), "
        f"{reloc_count} reloc diff(s), {invalid_reloc_count} invalid reloc(s), "
        f"{exact_count} exact match(es)"
    )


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
            "diff_functions(as_dict=True) returned None — indicates a bug in the scoring pipeline"
        )

    s = summary["summary"]
    total = s["total"]
    exact = s["exact"]
    reloc = s["reloc"]
    reg = s["reg"]
    structural = s["structural"]

    # Mnemonics come from the same pass (summary_only collects them) — no
    # second disassembly of either side.
    mnemonic_map = summary.get("mnemonics") or {}
    target_mnems = mnemonic_map.get("target")
    cand_mnems = mnemonic_map.get("candidate")
    if not target_mnems or not cand_mnems:
        md = get_cs(cs_arch, cs_mode)
        target_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(target_bytes, 0)]
        cand_mnems = [m for (_a, _s, m, _o) in md.disasm_lite(candidate_bytes, 0)]
    # autojunk=False for the same reason as the fitness walk: a mnemonic stream
    # over 200 items marks its most common opcodes as junk, and the ratio then
    # reports the sweep as not mnemonic-compatible when it is.
    if target_mnems == cand_mnems:
        mnemonic_ratio = 1.0
    else:
        mnemonic_ratio = Indel.normalized_similarity(target_mnems, cand_mnems)
    structural_ratio = structural / total if total > 0 else 0.0

    # Floored, never rounded to nearest: round(9999/20000, 4) == 0.5 reads
    # a below-cut structural share as at-cut (contradicting flag_sensitive
    # below), and round(19999/20000, 4) == 1.0 claims identical mnemonics
    # for sequences differing in one instruction. Flooring keeps the
    # stored ratio on the same side of the 0.5/0.8/1.0 cuts as the raw
    # ratio, like every other stored percent in rebrew.
    mnemonic_stored = floor_places(mnemonic_ratio, 4)
    structural_stored = floor_places(structural_ratio, 4)

    # Decide on the exact values, not the stored ratios (defense in
    # depth: even floored, the stored 4dp value loses the exact count):
    # Structural is exact integer counts (structural/total < 1/2  <=>
    # 2*structural < total); the mnemonic leg uses the raw ratio,
    # matching presence.classify's exact-count rule.
    structural_below_cut = total > 0 and 2 * structural < total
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
) -> float:
    """Structural similarity (0–100) between two function byte buffers.

    Delegates to the ``resembl`` scoring core: both buffers are disassembled
    and rendered to assembly text, whose tokens are normalized (registers →
    ``REG``, immediates → ``IMM``, memory sizes → ``MEM_SIZE``), shingled,
    and compared as a hybrid of weighted Jaccard (over shingles) and a
    text-level ratio — exactly this project's customary
    ``score_hybrid(jaccard, ratio)`` blend.  Normalization makes register and immediate substitutions comparable even
    when the raw bytes differ.

    Byte-identical inputs return 100.0 before importing the scorer. Otherwise
    the result is a float, with 100.0 representing identical normalized
    structure. Raise :class:`SimilarityUnavailable` if the optional Resembl
    scorer cannot be imported.
    """
    if target_bytes == candidate_bytes:
        return 100.0
    try:
        # Lazy import: the heavy_db surface of resembl stays unloaded unless
        # this scoring path actually runs, so plain rebrew uses (and tests
        # that don't exercise similarity) never pay for it.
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
        # One side has no instructions (empty/undecodable), so there is nothing
        # to compare structurally.  The byte-equality fast path above already
        # returned for two identical buffers, so reaching here with both sides
        # empty means the bytes differ: 100.0 would be a perfect score for two
        # unrelated buffers.
        return 0.0
    ma = minhash_from_tokens(code_tokenize(text_a))
    mb = minhash_from_tokens(code_tokenize(text_b))
    jaccard = minhash_jaccard(minhash_pack(ma), minhash_pack(mb))
    ratio = float(fuzz.ratio(text_a, text_b))
    # Unrounded: the score is persisted (verify cache ``code_similarity``, the
    # coverage document's ``similarity``), and rounding here lifted 94.96 to
    # 95.0 before anything downstream ever saw it.  Display formats it
    # (``Sim %`` is ``:.1f``), the same discipline ``similarity_score`` keeps.
    return float(score_hybrid(float(jaccard), ratio, 0.4))
