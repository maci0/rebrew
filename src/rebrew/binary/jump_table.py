"""jump_table.py — recognise a jump-table switch dispatch in decoded x86.

Shared by ``rebrew binary switches`` (``rebrew.binary.switch``) and the CFG view
(``rebrew.binary.cfg_ged``): the dispatch ``jmp`` operand form and the bounds check
before it.  Works on capstone instructions; reads no bytes.
"""

from __future__ import annotations

import re
lazy import logging
lazy from collections.abc import Callable
lazy from typing import Any

lazy from capstone.x86 import X86_OP_IMM, X86_OP_REG

lazy from rebrew.utils import parse_int_literal

#: Cap on table entries read, beyond the bounds check, so a misread data
#: region cannot become a giant table.
MAX_TABLE_ENTRIES = 256

#: Instructions searched back from a dispatch ``jmp`` for its bounds check.
BOUND_WINDOW = 8

#: ``jmp dword ptr [edx*4 + 0x12345678]`` (capstone puts the scaled index
#: first); 64-bit: ``qword ptr [reg*8 + addr]``. 16-bit has no SIB:
#: ``word ptr [base + addr]``, index doubled by ``add reg,reg``/``shl reg,1``.
#: Capstone prints absolute addresses in the high half as a subtraction
#: (``[edx*4 - 0x7edcba99]`` for table ``0x81234567``); both signs are
#: accepted and folded to an unsigned absolute VA.
_INDIRECT_JMP_RE = re.compile(
    r"(dword|qword) ptr \[([a-z0-9]++)\s*+\*\s*+([48])\s*+([+-])\s*+0x([0-9a-fA-F]++)\]"
)
_INDIRECT_JMP_BASE_RE = re.compile(r"word ptr \[([a-z]++)\s*+([+-])\s*+0x([0-9a-fA-F]++)\]")

#: Bounds-check immediate (``cmp ecx, 0xb``), decimal or hex; a register supplies no bound.
_CMP_IMM_RE = re.compile(r"(?<![a-z0-9])([a-z0-9]++),\s*+(0x[0-9a-fA-F]++|\d++)\s*+$")

#: Index mask as bounds check (MSVC memcpy/memmove byte-tail dispatch:
#: ``and reg, N; jmp [reg*scale + table]``). Any register name matches
#: (``and rax, 3`` too); it is checked against the table index afterwards.
_MASK_RE = re.compile(r"^([a-z0-9]++),\s*+(?:0x)?([0-9a-fA-F]++)$")


#: After ``cmp reg, N``, ``jb`` (taken to dispatch) or ``jae`` (taken away)
#: leaves ``reg < N``, max index ``N - 1``; ``ja``/``jbe`` leave ``reg <= N``.
_BELOW_GUARDS = frozenset({"jb", "jc", "jnae", "jae", "jnb", "jnc"})


def _is_index_mask(value: int) -> bool:
    """True when *value* is a power-of-two-minus-1 (1, 3, 7, 15, ...).

    A register index mask bounds a jump-table index; a non-mask ``and reg, N``
    (e.g. a flag test like ``and eax, 0x40``) must not be read as a bound.
    """
    return value >= 1 and (value & (value + 1)) == 0


def _absolute_disp(sign: str, hex_digits: str, width_bits: int) -> int:
    """Unsigned absolute VA from Capstone's ``+ 0x…`` / ``- 0x…`` displacement text.

    High-half absolutes (``0x81234567``) are printed as a subtraction of a
    positive magnitude; fold that back with a wrap of *width_bits*.
    """
    magnitude = int(hex_digits, 16)
    mask = (1 << width_bits) - 1
    return (-magnitude if sign == "-" else magnitude) & mask


def dispatch_operand(op_str: str, entry_width: int) -> tuple[str | None, int] | None:
    """``(index register, table VA)`` of a jump-table ``jmp`` operand, else ``None``.

    *entry_width* is the target's table entry size: the scaled form must use
    it as its scale, and the base-only 16-bit form is accepted only at 2.
    """
    m = _INDIRECT_JMP_RE.search(op_str)
    if m is not None:
        if int(m.group(3)) != entry_width:
            return None  # scale does not match the target arch
        # Scaled forms encode a 32-bit absolute even on x86-64 (disp32).
        table_va = _absolute_disp(m.group(4), m.group(5), 32)
        return None if table_va == 0 else (m.group(2), table_va)
    if entry_width == 2:
        b = _INDIRECT_JMP_BASE_RE.search(op_str)
        if b is not None:
            table_va = _absolute_disp(b.group(2), b.group(3), 16)
            return None if table_va == 0 else (b.group(1), table_va)
    return None


def dispatch_operand_insn(insn: Any, entry_width: int) -> tuple[str | None, int] | None:
    """``(index register, table VA)`` of a jump-table ``jmp`` via Capstone detail."""
    from capstone.x86 import X86_OP_MEM, X86_REG_INVALID

    ops = getattr(insn, "operands", None)
    if not ops or len(ops) != 1 or ops[0].type != X86_OP_MEM:
        return dispatch_operand(insn.op_str, entry_width)
    op = ops[0]
    mem = op.mem
    if op.size != entry_width:
        return None
    # Capstone exposes disp as signed. Absolute table VAs in the high half
    # (e.g. 0x81234567) arrive negative; keep the low 32 bits (disp32 on
    # both i386 and the usual x64 scaled form) or 16 bits for NE.
    if entry_width in (4, 8):
        table_va = int(mem.disp) & 0xFFFFFFFF
        if table_va == 0:
            return None
        if (
            mem.base == X86_REG_INVALID
            and mem.index != X86_REG_INVALID
            and mem.scale == entry_width
        ):
            return str(insn.reg_name(mem.index)), table_va
        return None
    if entry_width == 2 and mem.base != X86_REG_INVALID and mem.index == X86_REG_INVALID:
        table_va = int(mem.disp) & 0xFFFF
        return None if table_va == 0 else (str(insn.reg_name(mem.base)), table_va)
    return None


def _insn_operands(insn: Any) -> Any | None:
    """``insn.operands`` or ``None`` when Capstone detail operands are unreadable.

    ``disasm_lite`` instructions raise ``CsError`` on ``.operands`` (detail
    off); the text fallbacks consume those, so probing them per window
    instruction was pure overhead (a logged exception per probe). The
    ``CS_ERR_DETAIL`` code (10) is the detail-off carrier and returns
    ``None`` silently; any other failure keeps the debug log.
    """
    try:
        ops = insn.operands
    except Exception as exc:
        if getattr(exc, "code", None) == 10:
            return None
        logging.getLogger(__name__).debug(
            "capstone operands unreadable for insn at %s; dispatch unrecognized",
            getattr(insn, "address", "?"),
            exc_info=True,
        )
        return None
    if ops is None:
        return None
    return ops


def _insn_reg_imm(insn: Any) -> tuple[str, int] | None:
    """``(reg_name, imm)`` from Capstone detail operands when available."""
    ops = _insn_operands(insn)
    if ops is None:
        return None
    if len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_IMM:
        return str(insn.reg_name(ops[0].reg)), int(ops[1].imm)
    return None


def _insn_reg_reg(insn: Any) -> tuple[str, str] | None:
    """``(dst_reg, src_reg)`` from Capstone detail operands when available."""
    ops = _insn_operands(insn)
    if ops is None:
        return None

    if len(ops) == 2 and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_REG:
        return str(insn.reg_name(ops[0].reg)), str(insn.reg_name(ops[1].reg))
    return None


def _parse_hex(s: str) -> int:
    return int(s, 16)


def _reg_imm_or_regex(
    insn: Any, pattern: re.Pattern[str], parse_val: Callable[[str], int], *, search: bool = False
) -> tuple[str, int] | None:
    pair = _insn_reg_imm(insn)
    if pair is not None:
        return pair
    m = pattern.search(insn.op_str) if search else pattern.match(insn.op_str)
    if m is None:
        return None
    try:
        return m.group(1), parse_val(m.group(2))
    except ValueError:
        return None


def index_bound(window: list[Any], index_reg: str | None) -> int | None:
    """Highest switch index the instructions in *window* allow, else ``None``.

    Uses Capstone ``detail=True`` operands when populated, falling back to
    text parsing for ``disasm_lite``/mock instructions.
    """
    copies = _index_source_regs(window, index_reg)
    for k in range(len(window) - 1, -1, -1):
        prev = window[k]
        mnemonic = prev.mnemonic
        if mnemonic == "cmp":
            pair = _reg_imm_or_regex(prev, _CMP_IMM_RE, parse_int_literal, search=True)
            if pair is None or pair[0] not in copies:
                continue
            value = pair[1]
            if 0 <= value <= 0xFFFF:
                below = k + 1 < len(window) and window[k + 1].mnemonic in _BELOW_GUARDS
                if below and value == 0:
                    continue
                return value - 1 if below else value
        elif mnemonic == "and":
            pair = _reg_imm_or_regex(prev, _MASK_RE, _parse_hex)
            if pair is not None and pair[0] == index_reg and _is_index_mask(pair[1]):
                return pair[1]
    return None


_MOV_REG_RE = re.compile(r"^([a-z0-9]+),\s*([a-z0-9]+)$")


def _index_source_regs(window: list[Any], index_reg: str | None) -> set[str]:
    """Registers that may hold the switch index at the dispatch."""
    if not index_reg:
        return set()
    sources = {index_reg}
    for prev in reversed(window):
        if prev.mnemonic != "mov":
            continue
        pair = _insn_reg_reg(prev)
        if pair is not None:
            dst, src = pair
        else:
            m = _MOV_REG_RE.match(prev.op_str)
            if m is None:
                continue
            dst, src = m.group(1), m.group(2)
        if dst in sources:
            sources.add(src)
    return sources
