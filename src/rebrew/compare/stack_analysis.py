"""stack_analysis.py — compare the stack frame of a compiled function against the target.

Derive both frames from disassembly of the target bytes and compiled object.
This supports x86 16-, 32-, and 64-bit code, including MSVC 6.0 without its PDB.

Compared:

- ``frame_size``   - peak tracked depth in linear disassembly (ESP across push/pop/sub/add/
  ``lea esp``/enter/pushad)
- ``frame_pointer`` — ebp-frame (``push ebp; mov ebp,esp``) vs esp-based
  (frame-pointer omission, ``/Oy``)
- ``ret_popping``  — ``__stdcall``/``__thiscall`` ``ret N`` vs ``__cdecl``
- ``slots``        — the set of ``[ebp±N]``/``[bp±N]`` displacements
  referenced (local-variable layout)

A frame delta suggests experiments with frame-pointer omission (``/Oy``),
locals, ``/Gs`` stack probes and calling convention when tuning library code.
Source and control-flow differences can also produce the same delta.

The library half of the ``rebrew diagnose stack`` command: deriving a frame from
disassembly and diffing two frames is pure analysis, with no Typer app and no
console output, so ``rebrew.compare.near_analysis`` and the command both import it.
``rebrew.compare.stack_cmp`` owns the CLI.
"""

from __future__ import annotations

import functools
lazy import logging
lazy from typing import Any

lazy import capstone  # module-level: analyze_frame is a hot path (near-diag calls it per pair)

lazy from rebrew.binary.analysis import capstone_handle
lazy from rebrew.utils import parse_int_literal

#: Frame and stack register by the bytes of a stack word.
_FRAME_REGS: dict[int, tuple[str, str]] = {2: ("bp", "sp"), 4: ("ebp", "esp"), 8: ("rbp", "rsp")}
_BP_NAMES: frozenset[str] = frozenset(("bp", "ebp", "rbp"))
_FP_MOV_OPS: frozenset[str] = frozenset(("ebp, esp", "bp, sp", "rbp, rsp"))
_SP_PREFIXES: tuple[str, ...] = ("esp, ", "sp, ", "rsp, ")
_PUSH_ALL_OPS: frozenset[str] = frozenset(("pushad", "pusha", "pushal", "pushaw"))
_POP_ALL_OPS: frozenset[str] = frozenset(("popad", "popa", "popal", "popaw"))
_PUSH_16_OPS: frozenset[str] = frozenset(("pusha", "pushaw"))
_POP_16_OPS: frozenset[str] = frozenset(("popa", "popaw"))


@functools.lru_cache(maxsize=2048)
def _parse_bp_slot_fast(op_str: str) -> tuple[bool, int | None]:
    """Parse a single ``[ebp/bp/rbp +/- imm]`` displacement from *op_str*.

    Returns ``(handled, disp)``: when *handled* is True, *disp* is the signed
    non-zero displacement (or ``None`` if disp is 0); when *handled* is False,
    the caller should fall back to Capstone detail decoding.
    """
    lb = op_str.find("[")
    if lb < 0 or op_str.find("[", lb + 1) >= 0:
        return False, None
    rb = op_str.find("]", lb + 1)
    if rb < 0:
        return False, None
    inner = op_str[lb + 1 : rb]
    if inner in _BP_NAMES:
        return True, None
    if inner.startswith(("ebp + ", "ebp - ", "rbp + ", "rbp - ")):
        sign = 1 if inner[4] == "+" else -1
        tail = inner[6:]
    elif inner.startswith(("bp + ", "bp - ")):
        sign = 1 if inner[3] == "+" else -1
        tail = inner[5:]
    else:
        return False, None
    if " " in tail or "+" in tail or "-" in tail or "*" in tail:
        return False, None
    try:
        # parse_int_literal: Capstone prints decimal and 0x-hex; bare
        # int(tail, 0) raises on a leading-zero decimal and accepts underscores.
        disp = sign * parse_int_literal(tail)
    except ValueError:
        return False, None
    return True, disp if disp != 0 else None


def stack_word_size(cs_mode: int) -> int:
    """Bytes of a stack word in capstone mode *cs_mode*."""
    return 8 if cs_mode == capstone.CS_MODE_64 else 4 if cs_mode == capstone.CS_MODE_32 else 2


def analyze_frame(
    code: bytes,
    va: int,
    cs_mode: int,
    *,
    insns: Any = None,
) -> dict[str, Any]:
    """Derive the x86 stack frame of *code* from disassembly.

    Tracks ESP across explicit stack operations (push/pop/pushad/sub/add/
    ``lea esp``/enter) — ``call`` is deliberately not tracked because its
    return pops the pushed address, netting zero.  Returns:

    - ``frame_size``: peak tracked depth in linear disassembly, in bytes
      (0 when no stack allocation is tracked); this does not follow control flow
    - ``frame_pointer``: True when an ebp/bp frame is established
      (``push ebp; mov ebp, esp`` or ``enter N, 0``)
    - ``ret_popping``: the ``ret N`` argument-pop count (0 = plain ``ret``)
    - ``slots``: sorted distinct ``[ebp±N]``/``[bp±N]`` displacements
      (negative = local below the frame pointer)

    Returns an empty frame when disassembly fails.

    When *insns* is provided (a sequence of :class:`~rebrew.binary.analysis.Insn`
    records for *code* at *va*), reuse it instead of running ``disasm_lite`` again.
    """
    word = stack_word_size(cs_mode)
    md_det: Any = None
    # Lazily resolved capstone detail constants, set on first detail decode.
    sp_regs: frozenset[int] | None = None
    bp_regs: frozenset[int] | None = None
    x86_op_imm = x86_op_mem = x86_op_reg = 0

    def _detail_insn(addr: int, size: int) -> Any:
        nonlocal md_det, sp_regs, bp_regs, x86_op_imm, x86_op_mem, x86_op_reg
        if md_det is None:
            from capstone.x86 import (
                X86_OP_IMM,
                X86_OP_MEM,
                X86_OP_REG,
                X86_REG_BP,
                X86_REG_EBP,
                X86_REG_ESP,
                X86_REG_RBP,
                X86_REG_RSP,
                X86_REG_SP,
            )

            md_det = capstone_handle(capstone.CS_ARCH_X86, cs_mode, detail=True)
            sp_regs = frozenset((X86_REG_SP, X86_REG_ESP, X86_REG_RSP))
            bp_regs = frozenset((X86_REG_BP, X86_REG_EBP, X86_REG_RBP))
            x86_op_imm, x86_op_mem, x86_op_reg = X86_OP_IMM, X86_OP_MEM, X86_OP_REG
        off = addr - va
        return next(md_det.disasm(code[off : off + size], addr, count=1), None)

    esp = 0
    min_esp = 0
    frame_pointer = False
    ret_popping = 0
    slots: set[int] = set()
    slots_add = slots.add
    prev_push_bp = False
    code_find = code.find
    bp_names = _BP_NAMES
    fp_mov_ops = _FP_MOV_OPS
    sp_prefixes = _SP_PREFIXES
    push_all_ops = _PUSH_ALL_OPS
    pop_all_ops = _POP_ALL_OPS
    parse_bp_slot = _parse_bp_slot_fast

    try:
        if insns is not None:
            _iter: Any = insns
            _from_insns = True
        else:
            # Per-thread handle: near-diag runs analyze_frame from GA/match worker
            # threads, and a shared ``Cs`` races on its libcapstone handle.
            md_lite = capstone_handle(capstone.CS_ARCH_X86, cs_mode, detail=False)
            _iter = md_lite.disasm_lite(code, va)
            _from_insns = False
        for _item in _iter:
            if _from_insns:
                addr = _item.va
                size = _item.size
                mnem = _item.mnemonic
                op_str = _item.op_str
            else:
                addr, size, mnem, op_str = _item
            if not frame_pointer and prev_push_bp and mnem == "mov" and op_str in fp_mov_ops:
                frame_pointer = True
            prev_push_bp = mnem == "push" and op_str in bp_names

            detail_insn: Any = None
            if mnem in ("push", "pop"):
                off = addr - va
                # Fast path when no 0x66 operand-size override prefix is present
                # in the instruction bytes (overwhelming majority of push/pop).
                if code_find(0x66, off, off + min(size, 4)) < 0:
                    stack_word = word
                else:
                    detail_insn = _detail_insn(addr, size)
                    stack_word = word
                    if detail_insn is not None:
                        if 0x66 in detail_insn.prefix:
                            stack_word = 4 if word == 2 else 2
                        if word == 8 and detail_insn.rex & 8:
                            stack_word = 8
                esp += -stack_word if mnem == "push" else stack_word
            elif mnem in push_all_ops:
                esp -= 16 if mnem in _PUSH_16_OPS else 32
            elif mnem in pop_all_ops:
                esp += 16 if mnem in _POP_16_OPS else 32
            elif mnem in ("sub", "add") and op_str.startswith(sp_prefixes):
                rhs = op_str.split(", ", 1)[1]
                try:
                    imm = parse_int_literal(rhs)
                    esp += -imm if mnem == "sub" else imm
                except ValueError:
                    detail_insn = _detail_insn(addr, size)
                    if detail_insn is not None and sp_regs is not None:
                        ops = detail_insn.operands
                        if (
                            len(ops) >= 2
                            and ops[0].type == x86_op_reg
                            and ops[0].reg in sp_regs
                            and ops[1].type == x86_op_imm
                        ):
                            esp += -int(ops[1].imm) if mnem == "sub" else int(ops[1].imm)
            elif mnem == "lea" and op_str.startswith(sp_prefixes):
                detail_insn = _detail_insn(addr, size)
                if detail_insn is not None and sp_regs is not None:
                    ops = detail_insn.operands
                    if (
                        len(ops) >= 2
                        and ops[0].type == x86_op_reg
                        and ops[0].reg in sp_regs
                        and ops[1].type == x86_op_mem
                        and ops[1].mem.base in sp_regs
                    ):
                        esp += int(ops[1].mem.disp)
            elif mnem == "enter":
                detail_insn = _detail_insn(addr, size)
                if detail_insn is not None:
                    ops = detail_insn.operands
                    if len(ops) >= 2:
                        stack_word = word
                        if 0x66 in detail_insn.prefix:
                            stack_word = 4 if word == 2 else 2
                        if word == 8 and detail_insn.rex & 8:
                            stack_word = 8
                        ent_size = int(ops[0].imm)
                        nesting = int(ops[1].imm) & 31
                        esp -= stack_word * (nesting + 1) + ent_size
                        frame_pointer = True
            elif mnem == "ret" and op_str:
                try:
                    ret_popping = parse_int_literal(op_str)
                except ValueError:
                    detail_insn = _detail_insn(addr, size)
                    if detail_insn is not None:
                        ops = detail_insn.operands
                        if ops and ops[0].type == x86_op_imm:
                            ret_popping = int(ops[0].imm)

            if "[" in op_str and "bp" in op_str:
                handled, disp = parse_bp_slot(op_str)
                if handled:
                    if disp is not None:
                        slots_add(disp)
                else:
                    if detail_insn is None:
                        detail_insn = _detail_insn(addr, size)
                    if detail_insn is not None and bp_regs is not None:
                        for op in detail_insn.operands:
                            if (
                                op.type == x86_op_mem
                                and op.mem.base in bp_regs
                                and op.mem.disp != 0
                            ):
                                slots_add(int(op.mem.disp))

            min_esp = min(min_esp, esp)
    except Exception:  # degenerate input yields an empty frame
        logging.getLogger(__name__).debug(
            "disassembly failed for %d bytes at 0x%x; frame is empty", len(code), va, exc_info=True
        )

    return {
        "frame_size": -min_esp,
        "frame_pointer": frame_pointer,
        "ret_popping": ret_popping,
        "slots": sorted(slots),
    }


def frame_base(frame: dict[str, Any], *, posix_style: bool = False, word: int = 4) -> str:
    """The register a frame is addressed from, with the MSVC flag that omits the frame pointer.

    *word* is the size of a stack word; MSVC has ``/Oy`` for 32-bit code only.
    """
    frame_reg, stack_reg = _FRAME_REGS[word]
    if frame["frame_pointer"]:
        return f"{frame_reg} frame"
    return f"{stack_reg}-based" if posix_style or word == 8 else f"{stack_reg}-based (/Oy)"


def compare_frames(
    target: dict[str, Any], compiled: dict[str, Any], *, posix_style: bool = False, word: int = 4
) -> dict[str, Any]:
    """Compare two :func:`analyze_frame` results into a verdict + hints.

    Frame size / pointer / ret-popping are always compared; the ``[ebp±N]``
    slot layout only when BOTH sides use a frame pointer (an esp-based side
    has no comparable displacement set). Hints suggest CFLAGS experiments;
    they do not establish the cause of a difference. *posix_style* leaves out
    the MSVC flags, which the compiler of the project does not have. *word* is
    the size of a stack word and picks the register names.
    """
    diffs: list[str] = []
    hints: list[str] = []

    if target["frame_size"] != compiled["frame_size"]:
        diffs.append(
            f"frame size: target 0x{target['frame_size']:x} vs compiled "
            f"0x{compiled['frame_size']:x}"
        )
        hints.append(
            "local layout differs: another optimization level, or a missing/extra local"
            if posix_style
            else "local layout differs: /O1 vs /O2, a missing/extra local, or a /Gs stack probe"
        )
    if target["frame_pointer"] != compiled["frame_pointer"]:
        t_side = frame_base(target, posix_style=posix_style, word=word)
        c_side = frame_base(compiled, posix_style=posix_style, word=word)
        diffs.append(f"frame pointer: target {t_side} vs compiled {c_side}")
        flag = "" if posix_style or word == 8 else "; /Oy on one side only"
        hints.append(f"frame-pointer omission mismatch{flag}")
    if target["ret_popping"] != compiled["ret_popping"]:
        diffs.append(
            f"ret-popping: target {target['ret_popping']} vs compiled {compiled['ret_popping']}"
        )
        hints.append(
            "calling-convention mismatch; __stdcall/__thiscall vs __cdecl "
            "(ret N pops N bytes of arguments)"
        )

    if target["frame_pointer"] and compiled["frame_pointer"]:
        t_slots, c_slots = set(target["slots"]), set(compiled["slots"])
        only_t = sorted(t_slots - c_slots)
        only_c = sorted(c_slots - t_slots)
        if only_t or only_c:
            diffs.append(
                f"stack slots: target-only {', '.join(map(hex, only_t)) or 'none'}, "
                f"compiled-only {', '.join(map(hex, only_c)) or 'none'}"
            )
            if not any("local layout" in h for h in hints):
                hints.append(
                    f"different [{_FRAME_REGS[word][0]}±N] slots; the C declares a different "
                    "local-variable layout than the original"
                )

    return {
        "frame_match": not diffs,
        "diffs": diffs,
        "hints": hints,
        "slots": {"target": target["slots"], "compiled": compiled["slots"]},
    }
