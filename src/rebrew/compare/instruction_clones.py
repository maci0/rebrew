"""instruction_clones: exact duplicate structure over instruction streams.

This module adds exactly the two things a resemblance score cannot report
about code the project already disassembles:

- **Common runs** (:func:`find_common_runs`): the maximal common runs of
  normalized instructions *inside* two functions, each reported as
  ``(left_va, right_va, length)`` with the matched instruction text, so a
  reader sees which part of one function corresponds to which part of
  another.  A score says the two are alike; this says where.
- **Identical groups** (:func:`cluster_units`): functions whose normalized
  instruction sequence is identical, grouped largest first.  This is what
  makes "these forty functions are the same thunk" visible.

It is **not a second similarity engine**.  Similarity ranking is
``rebrew similarity function`` (this target, mnemonic histogram) and the sibling
`resembl` project, whose MinHash + LSH index over a persisted cross-project
corpus answers fragment queries that are "a small fragment of a larger
function" and already keys every snippet by the SHA256 of its normalized
code, so identical functions collide there.  rebrew consumes resembl's
scoring core through the optional ``similarity`` dependency group
(``rebrew.matcher.scoring.code_similarity``).  Everything here is the
opposite case: in-process, exact, one target, no index, no persistence.
Cross-project duplicate detection, near-duplicate clustering, or a fragment
query against a snippet library belongs on resembl; growing an index or a
MinHash inside rebrew would be a second answer to that question.

Normalization
-------------
Keys are built from the diff path's register stripping
(:func:`rebrew.binary.analysis.normalize_operand_registers`) plus immediate masking, so two
thunks that differ only in the address they jump to land in one cluster.

resembl's ``string_normalize``/``code_tokenize`` normalize too, but they are
not reused here.  Two reasons: resembl is an optional dependency group
(``pyproject.toml [dependency-groups].similarity``), and a required import
would turn ``rebrew similarity function --cluster`` into a feature that fails on a plain
install; and they produce one flat token stream for a whole snippet, with no
instruction boundaries, which cannot yield the ``(left_va, right_va)``
offsets :func:`find_common_runs` exists to report.

Cost
----
Sub-matching is quadratic in the two functions' instruction counts, which is
why it is a per-pair operation (``rebrew similarity function <VA> --other <VA>``) and why
:data:`MAX_SUBMATCH_INSTRUCTIONS` refuses a pair of very large functions
instead of grinding through it.  Clustering fingerprints every function once
(linear in total instructions) and stops after :data:`MAX_CLUSTER_CANDIDATES`
functions, reporting how many it skipped rather than truncating silently.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from functools import lru_cache
lazy import difflib
lazy import hashlib
lazy import heapq
lazy import os
lazy from typing import Any

from rebrew.binary.analysis import (
    DEFAULT_CS_ARCH,
    DEFAULT_CS_MODE,
    capstone_handle,
    cs_iter_state,
    normalize_operand_registers,
    resolve_capstone,
)
lazy from rebrew.binary.analysis import normalized_operands as normalized_operands
lazy from rebrew.formats.binary_loader import X86_MAX_INSN_BYTES
lazy from rebrew.matcher.scoring import X86_32_GRP1_MNEMS, X86_32_JCC_MNEMS
lazy from rebrew.utils import try_parse_int

#: Shortest common instruction run reported by sub-function matching.  A run
#: of fewer instructions is noise: a shared prologue of two or three
#: instructions (``push ebp``/``mov ebp, esp``) says nothing.
MIN_RUN_INSTRUCTIONS = 4

#: Largest instruction count either side of a sub-match pair may have.
#: The LCS alignment is quadratic in the two lengths; a pair of
#: 20k-instruction functions would take minutes, so it is refused.
MAX_SUBMATCH_INSTRUCTIONS = 5000

#: Largest number of functions a corpus cluster pass fingerprints.  Beyond it
#: the pass stops and reports the skipped count.
MAX_CLUSTER_CANDIDATES = 4000

#: Immediates and displacements normalised away before comparison: a thunk
#: that jumps to 0x1000 and one that jumps to 0x2000 are the same thunk.
#: Optional leading sign collapses Capstone ``-1`` / ``+0x10`` to ``IMM``
#: (same key the hand decoder writes for signed imm8), not ``-IMM``.
_IMMEDIATE_RE = re.compile(r"(?=[+\d-])[+-]?(?:0x[0-9a-fA-F]+|\d+)\b")
# The earlier integer parse accepted a base prefix on the digits as well.
_SOLE_HEX_RE = re.compile(r"[+-]?0x(?:0[xX])?[0-9a-fA-F]+")


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NormalizedInsn:
    """One instruction as readable ``text`` and comparison-normalized ``key``."""

    va: int
    size: int
    text: str
    key: str


@dataclass(frozen=True, slots=True)
class MatchRun:
    """Maximal common run of normalized instructions (``length`` meets the requested minimum)."""

    left_va: int
    right_va: int
    length: int
    instructions: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class FunctionUnit:
    """A function's normalized instruction stream (``size`` from the catalog)."""

    va: int
    size: int
    name: str
    instructions: list[NormalizedInsn]


@dataclass(frozen=True, slots=True)
class DuplicateCluster:
    """Functions whose normalized instruction sequence is identical."""

    signature: str
    members: list[int]
    size: int
    instruction_count: int
    names: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


_REG32: tuple[str, ...] = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
_MODRM_REG_RM_OPS: dict[int, tuple[str, bool]] = {
    # opcode -> (mnemonic, reg_is_dst)
    0x01: ("add", False),
    0x03: ("add", True),
    0x09: ("or", False),
    0x0B: ("or", True),
    0x21: ("and", False),
    0x23: ("and", True),
    0x29: ("sub", False),
    0x2B: ("sub", True),
    0x31: ("xor", False),
    0x33: ("xor", True),
    0x39: ("cmp", False),
    0x3B: ("cmp", True),
    0x85: ("test", False),
    0x89: ("mov", False),
    0x8B: ("mov", True),
}

# Register-direct ModR/M forms have only 64 operand pairs per opcode.
_MODRM_REGISTER_TEXT = {
    opcode: (
        f"{mnemonic} R, R",
        tuple(
            f"{mnemonic} {reg}, {rm}" if reg_is_dst else f"{mnemonic} {rm}, {reg}"
            for reg in _REG32
            for rm in _REG32
        ),
    )
    for opcode, (mnemonic, reg_is_dst) in _MODRM_REG_RM_OPS.items()
}

_UNPACK_I32 = struct.Struct("<i").unpack_from
_UNPACK_U32 = struct.Struct("<I").unpack_from
_UNPACK_U16 = struct.Struct("<H").unpack_from


def _build_one_byte_table() -> tuple[tuple[str, str] | None, ...]:
    tbl: list[tuple[str, str] | None] = [None] * 256
    for i, r in enumerate(_REG32):
        tbl[0x40 + i] = (f"inc {r}", "inc R")
        tbl[0x48 + i] = (f"dec {r}", "dec R")
        tbl[0x50 + i] = (f"push {r}", "push R")
        tbl[0x58 + i] = (f"pop {r}", "pop R")
    tbl[0x90] = ("nop", "nop")
    tbl[0xC3] = ("ret", "ret")
    tbl[0xC9] = ("leave", "leave")
    tbl[0xCC] = ("int3", "int3")
    return tuple(tbl)


_ONE_BYTE_INSN: tuple[tuple[str, str] | None, ...] = _build_one_byte_table()


def _fmt_cs_signed_imm8(val: int) -> str:
    """Format a signed 8-bit immediate exactly as Capstone x86 Intel syntax does."""
    if val >= 0:
        return str(val) if val < 10 else f"0x{val:x}"
    aval = -val
    return f"-{aval}" if aval < 10 else f"-0x{aval:x}"


#: Unsigned byte -> Capstone signed imm8 text (avoids branching + formatting per hit).
_IMM8_SIGNED_STR: tuple[str, ...] = tuple(
    _fmt_cs_signed_imm8(b - 256 if b >= 0x80 else b) for b in range(256)
)

#: Unsigned byte -> (suffix_txt, suffix_key) for ``[reg + disp8]`` / ``[reg - disp8]``.
_DISP8_MEM_SUFFIX: tuple[tuple[str, str], ...] = tuple(
    ("", "")
    if b == 0
    else (f" + {b if b < 10 else f'0x{b:x}'}", " + IMM")
    if b < 0x80
    else (f" - {(256 - b) if (256 - b) < 10 else f'0x{256 - b:x}'}", " - IMM")
    for b in range(256)
)


@lru_cache(maxsize=4096)
def normalize_operands(op_str: str) -> str:
    """Operand text with registers and immediates replaced by placeholders.

    Registers are masked by the diff path's own stripper (``eax``/``ebx`` →
    ``R``); immediates and displacements collapse to ``IMM``.  The result is
    the comparison key's operand part: it is identical for two instructions
    that differ only in register allocation or in the address they name.
    """
    if not op_str:
        return ""
    # Sole immediate (optional sign): Capstone jump/call targets and signed
    # imm forms. Keep this ahead of the register stripper.
    if _SOLE_HEX_RE.fullmatch(op_str):
        return "IMM"
    return _IMMEDIATE_RE.sub("IMM", normalize_operand_registers(op_str))


def _x86_32_normalized_instructions(code: bytes, va: int, md: Any) -> list[NormalizedInsn]:
    """Fast-path x86-32 disassembler+normalizer with single-instruction Capstone fallback."""
    code_len = len(code)
    out: list[NormalizedInsn] = []
    append = out.append
    insn_cls = NormalizedInsn
    reg32 = _REG32
    one_byte = _ONE_BYTE_INSN
    imm8_str = _IMM8_SIGNED_STR
    disp8_suffix = _DISP8_MEM_SUFFIX
    jcc_mnems = X86_32_JCC_MNEMS
    grp1_mnems = X86_32_GRP1_MNEMS
    modrm_ops = _MODRM_REG_RM_OPS
    modrm_register_text = _MODRM_REGISTER_TEXT
    unpack_i32 = _UNPACK_I32
    unpack_u32 = _UNPACK_U32
    unpack_u16 = _UNPACK_U16
    norm_ops = normalize_operands
    iter_state: Any = False
    csh: Any = None
    pos = 0
    while pos < code_len:
        op0 = code[pos]
        cur_va = va + pos
        # 1-byte push/pop/inc/dec reg, nop, ret, leave, int3
        one = one_byte[op0]
        if one is not None:
            append(insn_cls(cur_va, 1, one[0], one[1]))
            pos += 1
            continue

        # Common ModR/M ALU + mov + test
        spec = modrm_ops.get(op0)
        if spec is not None and pos + 2 <= code_len:
            modrm = code[pos + 1]
            mod = modrm >> 6
            if mod == 3:
                key, texts = modrm_register_text[op0]
                append(insn_cls(cur_va, 2, texts[modrm & 0x3F], key))
                pos += 2
                continue
            mnem, reg_is_dst = spec
            reg_r = reg32[(modrm >> 3) & 7]
            rm = modrm & 7
            if mod == 0:
                if rm not in (4, 5):
                    rm_r = reg32[rm]
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                2,
                                f"{mnem} {reg_r}, dword ptr [{rm_r}]",
                                f"{mnem} R, dword ptr [R]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                2,
                                f"{mnem} dword ptr [{rm_r}], {reg_r}",
                                f"{mnem} dword ptr [R], R",
                            )
                        )
                    pos += 2
                    continue
                if rm == 4 and pos + 3 <= code_len and code[pos + 2] == 0x24:
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                3,
                                f"{mnem} {reg_r}, dword ptr [esp]",
                                f"{mnem} R, dword ptr [R]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                3,
                                f"{mnem} dword ptr [esp], {reg_r}",
                                f"{mnem} dword ptr [R], R",
                            )
                        )
                    pos += 3
                    continue
                if rm == 5 and pos + 6 <= code_len:
                    d32 = unpack_u32(code, pos + 2)[0]
                    d_str = str(d32) if d32 < 10 else f"0x{d32:x}"
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                6,
                                f"{mnem} {reg_r}, dword ptr [{d_str}]",
                                f"{mnem} R, dword ptr [IMM]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                6,
                                f"{mnem} dword ptr [{d_str}], {reg_r}",
                                f"{mnem} dword ptr [IMM], R",
                            )
                        )
                    pos += 6
                    continue
            elif mod == 1:
                if rm != 4 and pos + 3 <= code_len:
                    rm_r = reg32[rm]
                    suf_txt, suf_key = disp8_suffix[code[pos + 2]]
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                3,
                                f"{mnem} {reg_r}, dword ptr [{rm_r}{suf_txt}]",
                                f"{mnem} R, dword ptr [R{suf_key}]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                3,
                                f"{mnem} dword ptr [{rm_r}{suf_txt}], {reg_r}",
                                f"{mnem} dword ptr [R{suf_key}], R",
                            )
                        )
                    pos += 3
                    continue
                if rm == 4 and pos + 4 <= code_len and code[pos + 2] == 0x24:
                    suf_txt, suf_key = disp8_suffix[code[pos + 3]]
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                4,
                                f"{mnem} {reg_r}, dword ptr [esp{suf_txt}]",
                                f"{mnem} R, dword ptr [R{suf_key}]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                4,
                                f"{mnem} dword ptr [esp{suf_txt}], {reg_r}",
                                f"{mnem} dword ptr [R{suf_key}], R",
                            )
                        )
                    pos += 4
                    continue
            elif mod == 2:
                if rm != 4 and pos + 6 <= code_len:
                    rm_r = reg32[rm]
                    sd32 = unpack_i32(code, pos + 2)[0]
                    if sd32 == 0:
                        suf_txt = ""
                        suf_key = ""
                    elif sd32 > 0:
                        suf_txt = f" + {sd32 if sd32 < 10 else f'0x{sd32:x}'}"
                        suf_key = " + IMM"
                    else:
                        ad = -sd32
                        suf_txt = f" - {ad if ad < 10 else f'0x{ad:x}'}"
                        suf_key = " - IMM"
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                6,
                                f"{mnem} {reg_r}, dword ptr [{rm_r}{suf_txt}]",
                                f"{mnem} R, dword ptr [R{suf_key}]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                6,
                                f"{mnem} dword ptr [{rm_r}{suf_txt}], {reg_r}",
                                f"{mnem} dword ptr [R{suf_key}], R",
                            )
                        )
                    pos += 6
                    continue
                if rm == 4 and pos + 7 <= code_len and code[pos + 2] == 0x24:
                    sd32 = unpack_i32(code, pos + 3)[0]
                    if sd32 == 0:
                        suf_txt = ""
                        suf_key = ""
                    elif sd32 > 0:
                        suf_txt = f" + {sd32 if sd32 < 10 else f'0x{sd32:x}'}"
                        suf_key = " + IMM"
                    else:
                        ad = -sd32
                        suf_txt = f" - {ad if ad < 10 else f'0x{ad:x}'}"
                        suf_key = " - IMM"
                    if reg_is_dst:
                        append(
                            insn_cls(
                                cur_va,
                                7,
                                f"{mnem} {reg_r}, dword ptr [esp{suf_txt}]",
                                f"{mnem} R, dword ptr [R{suf_key}]",
                            )
                        )
                    else:
                        append(
                            insn_cls(
                                cur_va,
                                7,
                                f"{mnem} dword ptr [esp{suf_txt}], {reg_r}",
                                f"{mnem} dword ptr [R{suf_key}], R",
                            )
                        )
                    pos += 7
                    continue

        # mov r32, imm32 (B8..BF)
        if 0xB8 <= op0 <= 0xBF and pos + 5 <= code_len:
            imm32 = unpack_u32(code, pos + 1)[0]
            imm_txt = str(imm32) if imm32 < 10 else f"0x{imm32:x}"
            append(insn_cls(cur_va, 5, f"mov {reg32[op0 - 0xB8]}, {imm_txt}", "mov R, IMM"))
            pos += 5
            continue

        # push imm8 (6A) / push imm32 (68)
        if op0 == 0x6A and pos + 2 <= code_len:
            append(insn_cls(cur_va, 2, f"push {imm8_str[code[pos + 1]]}", "push IMM"))
            pos += 2
            continue
        if op0 == 0x68 and pos + 5 <= code_len:
            imm32 = unpack_u32(code, pos + 1)[0]
            imm_txt = str(imm32) if imm32 < 10 else f"0x{imm32:x}"
            append(insn_cls(cur_va, 5, f"push {imm_txt}", "push IMM"))
            pos += 5
            continue

        # 0x83 ALU reg, imm8 (mod == 3)
        if op0 == 0x83 and pos + 3 <= code_len:
            modrm = code[pos + 1]
            if (modrm >> 6) == 3:
                mnem = grp1_mnems[(modrm >> 3) & 7]
                rm_r = reg32[modrm & 7]
                append(
                    insn_cls(
                        cur_va, 3, f"{mnem} {rm_r}, {imm8_str[code[pos + 2]]}", f"{mnem} R, IMM"
                    )
                )
                pos += 3
                continue

        # 0x8D lea r32, [reg + disp8] / [esp + disp8]
        if op0 == 0x8D and pos + 3 <= code_len:
            modrm = code[pos + 1]
            if (modrm >> 6) == 1:
                reg_r = reg32[(modrm >> 3) & 7]
                rm = modrm & 7
                if rm != 4:
                    suf_txt, suf_key = disp8_suffix[code[pos + 2]]
                    append(
                        insn_cls(
                            cur_va,
                            3,
                            f"lea {reg_r}, [{reg32[rm]}{suf_txt}]",
                            f"lea R, [R{suf_key}]",
                        )
                    )
                    pos += 3
                    continue
                if pos + 4 <= code_len and code[pos + 2] == 0x24:
                    suf_txt, suf_key = disp8_suffix[code[pos + 3]]
                    append(
                        insn_cls(
                            cur_va,
                            4,
                            f"lea {reg_r}, [esp{suf_txt}]",
                            f"lea R, [R{suf_key}]",
                        )
                    )
                    pos += 4
                    continue

        # ret imm16 (C2)
        if op0 == 0xC2 and pos + 3 <= code_len:
            imm16 = unpack_u16(code, pos + 1)[0]
            imm_txt = str(imm16) if imm16 < 10 else f"0x{imm16:x}"
            append(insn_cls(cur_va, 3, f"ret {imm_txt}", "ret IMM"))
            pos += 3
            continue

        # Common 0xFF forms: call [disp32], push [reg + d8], push [esp + d8]
        if op0 == 0xFF and pos + 2 <= code_len:
            modrm = code[pos + 1]
            if modrm == 0x15 and pos + 6 <= code_len:
                d32 = unpack_u32(code, pos + 2)[0]
                d_str = str(d32) if d32 < 10 else f"0x{d32:x}"
                append(insn_cls(cur_va, 6, f"call dword ptr [{d_str}]", "call dword ptr [IMM]"))
                pos += 6
                continue
            if (modrm & 0xF8) == 0x70:
                rm = modrm & 7
                if rm != 4 and pos + 3 <= code_len:
                    suf_txt, suf_key = disp8_suffix[code[pos + 2]]
                    append(
                        insn_cls(
                            cur_va,
                            3,
                            f"push dword ptr [{reg32[rm]}{suf_txt}]",
                            f"push dword ptr [R{suf_key}]",
                        )
                    )
                    pos += 3
                    continue
                if rm == 4 and pos + 4 <= code_len and code[pos + 2] == 0x24:
                    suf_txt, suf_key = disp8_suffix[code[pos + 3]]
                    append(
                        insn_cls(
                            cur_va,
                            4,
                            f"push dword ptr [esp{suf_txt}]",
                            f"push dword ptr [R{suf_key}]",
                        )
                    )
                    pos += 4
                    continue

        # Short branches (jcc rel8, jmp rel8)
        if pos + 2 <= code_len:
            if 0x70 <= op0 <= 0x7F:
                rel = code[pos + 1]
                if rel >= 0x80:
                    rel -= 256
                target = (cur_va + 2 + rel) & 0xFFFFFFFF
                t_str = str(target) if target < 10 else f"0x{target:x}"
                jm = jcc_mnems[op0 - 0x70]
                append(insn_cls(cur_va, 2, f"{jm} {t_str}", f"{jm} IMM"))
                pos += 2
                continue
            if op0 == 0xEB:
                rel = code[pos + 1]
                if rel >= 0x80:
                    rel -= 256
                target = (cur_va + 2 + rel) & 0xFFFFFFFF
                t_str = str(target) if target < 10 else f"0x{target:x}"
                append(insn_cls(cur_va, 2, f"jmp {t_str}", "jmp IMM"))
                pos += 2
                continue

        # Near call / jmp rel32
        if pos + 5 <= code_len and op0 in (0xE8, 0xE9):
            rel32 = unpack_i32(code, pos + 1)[0]
            target = (cur_va + 5 + rel32) & 0xFFFFFFFF
            t_str = str(target) if target < 10 else f"0x{target:x}"
            mnem = "call" if op0 == 0xE8 else "jmp"
            append(insn_cls(cur_va, 5, f"{mnem} {t_str}", f"{mnem} IMM"))
            pos += 5
            continue

        # Near jcc rel32
        if op0 == 0x0F and pos + 6 <= code_len:
            op1 = code[pos + 1]
            if 0x80 <= op1 <= 0x8F:
                rel32 = unpack_i32(code, pos + 2)[0]
                target = (cur_va + 6 + rel32) & 0xFFFFFFFF
                t_str = str(target) if target < 10 else f"0x{target:x}"
                jm = jcc_mnems[op1 - 0x80]
                append(insn_cls(cur_va, 6, f"{jm} {t_str}", f"{jm} IMM"))
                pos += 6
                continue

        if iter_state is False:
            csh = getattr(md, "csh", None)
            iter_state = cs_iter_state() if csh is not None else None
        if iter_state is not None:
            (
                disasm_iter,
                c_code,
                c_size,
                c_addr,
                c_code_ref,
                c_size_ref,
                c_addr_ref,
                insn,
                insn_ref,
            ) = iter_state
            insn_slice = code[pos : pos + X86_MAX_INSN_BYTES]
            c_code.value = insn_slice
            c_size.value = len(insn_slice)
            c_addr.value = cur_va
            if not disasm_iter(csh, c_code_ref, c_size_ref, c_addr_ref, insn_ref):
                break
            address = insn.address
            size = insn.size
            mnemonic = insn.mnemonic.decode("ascii")
            op_str = insn.op_str.decode("ascii")
        else:
            decoded = next(
                md.disasm_lite(code[pos : pos + X86_MAX_INSN_BYTES], cur_va, count=1), None
            )
            if decoded is None:
                break
            address, size, mnemonic, op_str = decoded
        if op_str:
            append(
                insn_cls(address, size, f"{mnemonic} {op_str}", f"{mnemonic} {norm_ops(op_str)}")
            )
        else:
            append(insn_cls(address, size, mnemonic, mnemonic))
        pos += size
    return out


_DEFAULT_ARCH_MODE: tuple[int, int] | None = None


def _resolve_normalizer(
    cs_arch: int | str, cs_mode: int | str, *, via_full_capstone: bool = False
) -> tuple[Any, bool]:
    """Resolve Capstone handle and whether the x86-32 fast decoder applies."""
    global _DEFAULT_ARCH_MODE
    if _DEFAULT_ARCH_MODE is None:
        _DEFAULT_ARCH_MODE = (resolve_capstone(DEFAULT_CS_ARCH), resolve_capstone(DEFAULT_CS_MODE))
    arch = _DEFAULT_ARCH_MODE[0] if cs_arch == DEFAULT_CS_ARCH else resolve_capstone(cs_arch)
    mode = _DEFAULT_ARCH_MODE[1] if cs_mode == DEFAULT_CS_MODE else resolve_capstone(cs_mode)
    md = capstone_handle(arch, mode)
    use_fast = not via_full_capstone and (arch, mode) == _DEFAULT_ARCH_MODE
    return md, use_fast


def _normalize_with_handle(code: bytes, va: int, md: Any, use_fast: bool) -> list[NormalizedInsn]:
    if not code:
        return []
    if use_fast:
        return _x86_32_normalized_instructions(code, va, md)
    norm_ops = normalize_operands
    insn_cls = NormalizedInsn
    return [
        insn_cls(
            address,
            size,
            f"{mnemonic} {op_str}" if op_str else mnemonic,
            f"{mnemonic} {norm_ops(op_str)}" if op_str else mnemonic,
        )
        for address, size, mnemonic, op_str in md.disasm_lite(code, va)
    ]


def normalized_instructions(
    code: bytes,
    va: int,
    cs_arch: int | str = DEFAULT_CS_ARCH,
    cs_mode: int | str = DEFAULT_CS_MODE,
    *,
    _via_full_capstone: bool = False,
) -> list[NormalizedInsn]:
    """Disassemble *code* at *va* into normalized instructions.

    ``_via_full_capstone``: when True, skip the x86-32 hand decoder so a
    caller can prove that path keeps Capstone's text, sizes and keys.
    """
    if not code:
        return []
    md, use_fast = _resolve_normalizer(cs_arch, cs_mode, via_full_capstone=_via_full_capstone)
    return _normalize_with_handle(code, va, md, use_fast)


if __debug__ and os.environ.get("REBREW_SELFCHECK") == "1":

    def _check_x86_32_fast_normalize_matches_capstone() -> None:
        # Hand decoder claims Capstone text/keys; opt-in via REBREW_SELFCHECK=1
        # so importing the CLI tree never eagerly loads capstone.
        cases = (
            b"",
            bytes.fromhex("558bec83ec04c9c3"),  # prologue + leave/ret
            bytes.fromhex("5051c3"),  # push/push/ret
            bytes.fromhex("4048c3"),  # inc/dec/ret
            bytes.fromhex("e800000000c3"),  # call rel32
            bytes.fromhex("e900000000c3"),  # jmp rel32
            bytes.fromhex("eb00c3"),  # jmp rel8
            bytes.fromhex("7400c3"),  # je rel8
            bytes.fromhex("0f8400000000c3"),  # je rel32
            bytes.fromhex("83c001c3"),  # add eax, 1
            bytes.fromhex("83e8ffc3"),  # sub eax, -1
            bytes.fromhex("8b4508c3"),  # mov eax, [ebp+8]
            bytes.fromhex("8b45f8c3"),  # mov eax, [ebp-8]
            bytes.fromhex("8b442404894424fc"),  # mov [esp+4] / [esp-4]
            bytes.fromhex("8b0424890424"),  # mov [esp]
            bytes.fromhex("8b0510204000890509000000"),  # mov [disp32]
            bytes.fromhex("8b85000100008b8424f0feffff"),  # mov [ebp+d32] / [esp-d32]
            bytes.fromhex("8d45f08d442404"),  # lea [ebp-0x10] / [esp+4]
            bytes.fromhex("6a006aff6810204000"),  # push imm8 / push imm32
            bytes.fromhex("b801000000bfffffffffc20800cc"),  # mov r32,imm32 / ret 8 / int3
            bytes.fromhex("ff1500204000ff7508ff7424fc"),  # call [disp32] / push [ebp/esp+d8]
            bytes.fromhex("8901c3"),  # mov [ecx], eax
            bytes.fromhex("85c0c3"),  # test eax, eax
            bytes.fromhex("01c1c3"),  # add ecx, eax
            b"\x90\x90\xc3",
        )
        for code in cases:
            fast = normalized_instructions(code, 0x1000)
            slow = normalized_instructions(code, 0x1000, _via_full_capstone=True)
            if fast != slow:
                raise AssertionError(
                    f"x86-32 fast normalize diverged from Capstone reference for "
                    f"{code.hex()}: fast={fast!r} capstone={slow!r}"
                )

    _check_x86_32_fast_normalize_matches_capstone()


# ---------------------------------------------------------------------------
# Sub-function matching
# ---------------------------------------------------------------------------


def _complete_match_offset(shorter: list[str], longer: list[str]) -> int:
    """Find the earliest full occurrence in long streams, or a shared prefix."""
    width = len(shorter)
    if shorter == longer[:width]:
        return 0
    if width < 256:
        return -1
    extra = len(longer) - width
    if extra <= 8:
        # A small wrapper leaves only a few possible starts. Compare slices
        # at those offsets without encoding either stream.
        first = shorter[0]
        for offset in range(1, extra + 1):
            if longer[offset] == first and shorter == longer[offset : offset + width]:
                return offset
        return -1
    # One character per distinct key gives str.find instruction boundaries
    # and preserves exact key equality, even when keys contain delimiters.
    symbols = {key: chr(i) for i, key in enumerate(set(longer))}
    try:
        needle = "".join(map(symbols.__getitem__, shorter))
    except KeyError:
        return -1
    haystack = "".join(map(symbols.__getitem__, longer))
    return haystack.find(needle)


def _matching_blocks(
    left_keys: list[str], right_keys: list[str], min_run: int
) -> list[tuple[int, int, int]]:
    """Find ordered qualifying blocks using SequenceMatcher's tie-breaking."""
    matcher = difflib.SequenceMatcher(None, left_keys, right_keys, autojunk=False)
    if min_run <= 1:
        return list(matcher.get_matching_blocks())
    blocks: list[tuple[int, int, int]] = []
    pending = [(0, len(left_keys), 0, len(right_keys))]
    while pending:
        left_start, left_end, right_start, right_end = pending.pop()
        if left_end - left_start < min_run or right_end - right_start < min_run:
            continue
        a, b, size = matcher.find_longest_match(left_start, left_end, right_start, right_end)
        if size < min_run:
            continue
        blocks.append((a, b, size))
        pending.append((left_start, a, right_start, b))
        pending.append((a + size, left_end, b + size, right_end))
    # With junk filtering disabled, each chosen block is already maximal:
    # an adjacent block would have extended it in its original search range.
    blocks.sort()
    return blocks


def find_common_runs(
    left: list[NormalizedInsn], right: list[NormalizedInsn], min_run: int = MIN_RUN_INSTRUCTIONS
) -> list[MatchRun]:
    """Ordered runs of matching normalized instructions between two streams.

    ``difflib`` matching blocks of normalized keys: the longest common run
    first, then recursively on each side of it. An LCS alignment does not fit
    here, as it splits a contiguous run to gain scattered single matches. Only
    blocks of at least *min_run* instructions are reported. When no block
    qualifies, the result is empty.

    Raises:
        ValueError: either side exceeds :data:`MAX_SUBMATCH_INSTRUCTIONS`.

    """
    if len(left) > MAX_SUBMATCH_INSTRUCTIONS or len(right) > MAX_SUBMATCH_INSTRUCTIONS:
        raise ValueError(
            f"sub-match refuses {len(left)}x{len(right)} instructions "
            f"(cap {MAX_SUBMATCH_INSTRUCTIONS} per function): the match is quadratic, "
            "split the function or lower the scope"
        )
    if not left or not right or len(left) < min_run or len(right) < min_run:
        return []

    left_keys = [insn.key for insn in left]
    right_keys = [insn.key for insn in right]
    width = min(len(left_keys), len(right_keys))
    if len(left_keys) < len(right_keys):
        left_start, right_start = 0, _complete_match_offset(left_keys, right_keys)
    elif len(left_keys) > len(right_keys):
        left_start, right_start = _complete_match_offset(right_keys, left_keys), 0
    else:
        left_start, right_start = (0 if left_keys == right_keys else -1), 0

    # A match covering one stream is necessarily maximal. Keep the earliest
    # occurrence and the terminal empty block that difflib reports.
    if left_start >= 0 and right_start >= 0:
        blocks = [(left_start, right_start, width), (len(left), len(right), 0)]
    else:
        # A qualifying run contains a shared window no longer than the
        # requested minimum. Cap the window to bound the cost of screening
        # long streams before quadratic alignment.
        window = min(min_run, 8)
        if width >= 256 and window >= 3 and left_keys[:window] != right_keys[:window]:
            offsets = range(window)
            left_windows = set(zip(*(left_keys[i:] for i in offsets), strict=False))
            if left_windows.isdisjoint(zip(*(right_keys[i:] for i in offsets), strict=False)):
                return []
        blocks = _matching_blocks(left_keys, right_keys, min_run)
    runs: list[MatchRun] = []
    for a, b, size in blocks:
        if size < min_run:
            continue
        chunk = left[a : a + size]
        runs.append(
            MatchRun(
                left_va=chunk[0].va,
                right_va=right[b].va,
                length=size,
                instructions=[insn.text for insn in chunk],
            )
        )
    return runs


# ---------------------------------------------------------------------------
# Corpus clustering
# ---------------------------------------------------------------------------


def cluster_units(units: list[FunctionUnit], min_size: int = 2) -> list[DuplicateCluster]:
    """Group *units* whose normalized instruction sequence is identical.

    Groups smaller than *min_size* are dropped; the rest are ordered by size
    (largest first) then by lowest member VA, so the output is deterministic.
    Raises :class:`ValueError` when *min_size* is below 2.
    """
    if min_size < 2:
        raise ValueError(f"min_size must be at least 2, got {min_size}")
    # Bucket by instruction count first: a unit whose length is shared by fewer
    # than ``min_size`` units can never form a cluster, avoiding string joins
    # and SHA-256 digests on unique-length functions.
    by_len: dict[int, list[FunctionUnit]] = {}
    for unit in units:
        n_insns = len(unit.instructions)
        if n_insns:
            bucket = by_len.get(n_insns)
            if bucket is None:
                by_len[n_insns] = [unit]
            else:
                bucket.append(unit)

    clusters: list[DuplicateCluster] = []
    sha256 = hashlib.sha256
    for n_insns, bucket in by_len.items():
        if len(bucket) < min_size:
            continue
        by_payload: dict[str, list[FunctionUnit]] = {}
        for unit in bucket:
            payload = "\n".join([insn.key for insn in unit.instructions])
            members = by_payload.get(payload)
            if members is None:
                by_payload[payload] = [unit]
            else:
                members.append(unit)
        for payload, members in by_payload.items():
            if len(members) < min_size:
                continue
            signature = sha256(payload.encode("utf-8", errors="surrogateescape")).hexdigest()[:16]
            members.sort(key=lambda u: u.va)
            clusters.append(
                DuplicateCluster(
                    signature=signature,
                    members=[u.va for u in members],
                    size=len(members),
                    instruction_count=n_insns,
                    names=[u.name for u in members],
                )
            )
    clusters.sort(key=lambda c: (-c.size, c.members[0]))
    return clusters


# ---------------------------------------------------------------------------
# Target-binary loading
# ---------------------------------------------------------------------------


def _cs_pair(cfg: Any) -> tuple[int | str, int | str]:
    return (
        getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH),
        getattr(cfg, "capstone_mode", DEFAULT_CS_MODE),
    )


def _registry(cfg: Any) -> dict[int, Any]:
    from rebrew.catalog import build_function_registry, cached_function_list

    return build_function_registry(cached_function_list(cfg), cfg, cfg.target_binary)


def function_units(cfg: Any, vas: Any) -> dict[int, FunctionUnit | None]:
    """Normalized units for each VA in *vas*, keyed by VA (``None`` = unavailable).

    One registry build and one batched byte read serve every VA.
    """
    registry = _registry(cfg)
    cs_arch, cs_mode = _cs_pair(cfg)
    wanted: list[int] = []
    seen: set[int] = set()
    for va in vas:
        if va not in seen:
            seen.add(va)
            wanted.append(va)
    rows: list[tuple[int, int, str]] = []
    result: dict[int, FunctionUnit | None] = dict.fromkeys(wanted)
    for va in wanted:
        entry = registry.get(va)
        if entry is None:
            continue
        size = try_parse_int(entry.get("canonical_size", 0)) or 0
        if size <= 0:
            continue
        rows.append((va, size, str(entry.get("list_name") or "")))
    if rows:
        from rebrew.formats.binary_loader import extract_bytes_many

        codes = extract_bytes_many(cfg.target_binary, [(va, size) for va, size, _name in rows])
        if normalized_instructions is _ORIG_NORMALIZED_INSTRUCTIONS:
            md, use_fast = _resolve_normalizer(cs_arch, cs_mode)
            for (va, size, name), code in zip(rows, codes, strict=True):
                if code:
                    result[va] = FunctionUnit(
                        va=va,
                        size=size,
                        name=name,
                        instructions=_normalize_with_handle(code, va, md, use_fast),
                    )
        else:
            for (va, size, name), code in zip(rows, codes, strict=True):
                if code:
                    result[va] = FunctionUnit(
                        va=va,
                        size=size,
                        name=name,
                        instructions=normalized_instructions(code, va, cs_arch, cs_mode),
                    )
    return result


def _select_eligible_by_va(
    candidates: list[tuple[int, int, str]],
    limit: int,
    *,
    _via_full_sort: bool = False,
) -> tuple[list[tuple[int, int, str]], int]:
    """Keep the lowest-*limit* VAs from *candidates*; report how many were cut.

    The hot path uses ``heapq.nsmallest`` so a registry larger than *limit*
    does not pay a full ``sorted`` of every eligible row. ``_via_full_sort``
    forces the ``sorted(...)[:limit]`` reference so a caller can prove the
    heap selection keeps the same rows (and order) after a change.
    """
    if limit <= 0:
        return [], len(candidates)
    if len(candidates) <= limit:
        return sorted(candidates, key=lambda row: row[0]), 0
    skipped = len(candidates) - limit
    if _via_full_sort:
        return sorted(candidates, key=lambda row: row[0])[:limit], skipped
    return heapq.nsmallest(limit, candidates, key=lambda row: row[0]), skipped


if __debug__:

    def _check_eligible_va_selection_matches_full_sort() -> None:
        rows = [(va, 16, f"f{va:x}") for va in (0x5000, 0x1000, 0x3000, 0x2000, 0x4000)]
        for limit in (0, 1, 2, 5, 9):
            fast, fast_skipped = _select_eligible_by_va(rows, limit)
            slow, slow_skipped = _select_eligible_by_va(rows, limit, _via_full_sort=True)
            if fast != slow or fast_skipped != slow_skipped:
                raise AssertionError(
                    f"eligible VA selection diverged from sorted reference at limit={limit}: "
                    f"fast={fast!r} slow={slow!r} skipped=({fast_skipped}, {slow_skipped})"
                )

    _check_eligible_va_selection_matches_full_sort()


def load_function_units(
    cfg: Any, limit: int = MAX_CLUSTER_CANDIDATES
) -> tuple[list[FunctionUnit], int]:
    """Normalized units for the target binary's functions.

    Returns ``(units, skipped)`` where *skipped* counts every eligible
    function left out of *units*: those cut by *limit* plus those whose
    bytes came back empty from the batch read (truncated file, wrong size).
    Both are reported rather than silently dropped, so a reader of
    ``total_functions``/``duplicate_functions`` can tell a complete
    inventory from one built over fewer cases than it claims.
    """
    registry = _registry(cfg)
    cs_arch, cs_mode = _cs_pair(cfg)
    # Collect the eligible functions first, then read their bytes in one
    # batch: per-function extract_raw_bytes re-resolved and re-scanned the
    # section table for every function in the pass.
    #
    # Filter without sorting the whole registry, then take the lowest-*limit*
    # VAs: a full ``sorted(registry)`` then truncating paid O(n log n) even
    # when only ``MAX_CLUSTER_CANDIDATES`` (4000) units are kept.
    candidates: list[tuple[int, int, str]] = []
    for va, entry in registry.items():
        if entry.get("is_thunk"):
            continue
        size = try_parse_int(entry.get("canonical_size", 0)) or 0
        if size <= 0:
            continue
        candidates.append((va, size, str(entry.get("list_name") or "")))
    eligible, skipped = _select_eligible_by_va(candidates, limit)
    from rebrew.formats.binary_loader import extract_bytes_many

    codes = extract_bytes_many(cfg.target_binary, [(va, size) for va, size, _name in eligible])
    units: list[FunctionUnit] = []
    unreadable = 0
    if normalized_instructions is _ORIG_NORMALIZED_INSTRUCTIONS:
        md, use_fast = _resolve_normalizer(cs_arch, cs_mode)
        for (va, size, name), code in zip(eligible, codes, strict=True):
            if not code:
                unreadable += 1
                continue
            units.append(
                FunctionUnit(
                    va=va,
                    size=size,
                    name=name,
                    instructions=_normalize_with_handle(code, va, md, use_fast),
                )
            )
    else:
        for (va, size, name), code in zip(eligible, codes, strict=True):
            if not code:
                unreadable += 1
                continue
            units.append(
                FunctionUnit(
                    va=va,
                    size=size,
                    name=name,
                    instructions=normalized_instructions(code, va, cs_arch, cs_mode),
                )
            )
    return units, skipped + unreadable


_ORIG_NORMALIZED_INSTRUCTIONS = normalized_instructions
