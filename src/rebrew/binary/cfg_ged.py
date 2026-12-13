"""Compare the structure of target and candidate control-flow graphs.

The score ranges from 0 to 100. It averages two similarities:

- Nodes: greedily match blocks by mnemonic-histogram cosine similarity,
  weighting each match by instruction count.
- Edges: compute the Jaccard similarity of intra-function edges after
  mapping the matched blocks.

Blocks start at the first instruction, after a terminating instruction,
and at direct jump targets. This complements the mnemonic histogram in
``rebrew.matcher.scoring.structural_similarity``. Without a decodable block
on either side, all similarity scores are zero.

``build_cfg_view`` exposes the same segmentation for rendering: absolute
block VAs, byte spans, first/last instruction text, edge kinds and back-edge flags,
capped at ``MAX_CFG_BLOCKS_PER_FUNCTION`` (consumed by ``rebrew binary asm show
--format cfg``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import NamedTuple
lazy import math
lazy from collections.abc import Callable, Mapping
lazy from typing import Any

import capstone

from rebrew.formats.binary_loader import X86_COND_JUMPS as _X86_COND_JUMPS
lazy from rebrew.binary.analysis import Insn, capstone_handle, instruction_text
lazy from rebrew.binary.jump_table import (
    BOUND_WINDOW,
    MAX_TABLE_ENTRIES,
    dispatch_operand,
    index_bound,
)
lazy from rebrew.utils import floor_pct, numpy_module

#: A cosine this close to 1.0 is float noise from identical histograms
#: (a few ulp: ``8 * eps``). An absolute 1e-12 snap instead credited a
#: one-instruction swap in a million-instruction block (true cosine
#: 1 - 5e-13) as a perfect 100.0 node match.
_COSINE_ONE_EPS = 8 * 2.220446049250313e-16

#: Terminators that end a basic block.
_BLOCK_END_MNEMONICS = frozenset(
    {"jmp", "ret", "retf", "iret", "hlt", "int3", "ud2", "jecxz", "jcxz"}
)
#: Conditional jumps (fallthrough + target edges).
_COND_JUMPS = (_X86_COND_JUMPS - {"jrcxz"}) | {"loop", "loope", "loopne"}
# Direct jumps only: op_str is a bare ``0x<addr>``; an indirect operand
# (``dword ptr [0x<addr>]``, ``eax``) must not become a direct edge.
# ``_jump_target_off`` checks the shape (prefix + ASCII-alnum hex tail)
# without running this regex per jump.

#: Edge kinds, read from the source block's last instruction.  A conditional
#: jump gives a ``taken`` edge to its target and a ``not_taken`` edge to the
#: next instruction; a ``jmp``, or a block that ends only because the next
#: instruction is a jump target, gives one ``unconditional`` edge.  In the
#: render view a resolved 32-bit jump-table ``jmp`` gives one ``switch`` edge
#: per distinct case target; other indirect jumps give no edge.
EDGE_TAKEN = "taken"
EDGE_NOT_TAKEN = "not_taken"
EDGE_UNCONDITIONAL = "unconditional"
EDGE_SWITCH = "switch"

#: Jump-table entry size, and the dispatch's index scale, on 32-bit x86.
_TABLE_ENTRY_WIDTH = 4
#: Width of an i386 DIR32 relocation field (a 32-bit absolute address).
_DIR32_BYTES = 4
#: Decode passes that re-find tables after skipping the ones already found
#: (a table can hide a later dispatch behind bytes capstone cannot decode).
_MAX_DECODE_PASSES = 4
#: MSVC's two-level switch loads the address-table slot from a byte index
#: table: ``mov cl, byte ptr [eax + idx]`` or ``movzx ecx, byte ptr [eax + idx]``.
_BYTE_INDEX_RE = re.compile(r"^([a-z]+), byte ptr \[([a-z]+) \+ 0x([0-9a-f]+)\]$")
_FULL_REG = {"al": "eax", "bl": "ebx", "cl": "ecx", "dl": "edx"}
#: Listing mnemonics of a jump-table address entry, a byte index-table entry,
#: and a stretch of bytes that decodes as no instruction.
TABLE_ADDRESS_MNEMONIC = "dd"
TABLE_INDEX_MNEMONIC = "db"
UNDECODED_MNEMONIC = "db"
#: Instructions that name the index register first without writing it.
_COMPARES = frozenset({"cmp", "test"})
#: ``jb`` and its aliases: taken when a ``sub`` borrowed (the index went negative).
_BORROW_JUMPS = frozenset({"jb", "jc", "jnae"})
#: ``sub ecx, 4``: the decrement before a borrow jump to a negative-index dispatch.
_SUB_IMM_RE = re.compile(r"^([a-z0-9]+),\s*(0x[0-9a-fA-F]+|\d+)$")

#: Reads ``size`` image bytes at a VA (fewer, or none, when unmapped).
type ImageReader = Callable[[int, int], bytes]

#: Cap on blocks ``build_cfg_view`` returns per function, so a malformed
#: extent stays renderable. The payload carries the true count and the cap.
MAX_CFG_BLOCKS_PER_FUNCTION = 512


#: Fast x86-32 1-byte opcode -> Capstone mnemonic table (256 entries, None = not 1-byte fast path).
_X86_1B_MNEM: tuple[str | None, ...] = tuple(
    "inc"
    if 0x40 <= b <= 0x47
    else "dec"
    if 0x48 <= b <= 0x4F
    else "push"
    if 0x50 <= b <= 0x57
    else "pop"
    if 0x58 <= b <= 0x5F
    else "nop"
    if b == 0x90
    else "ret"
    if b == 0xC3
    else "leave"
    if b == 0xC9
    else "int3"
    if b == 0xCC
    else None
    for b in range(256)
)

#: Fast x86-32 1-byte terminator flags (subset of _X86_1B_MNEM that end a basic block).
_X86_1B_TERM: frozenset[int] = frozenset({0xC3, 0xCC})

#: Fast x86-32 conditional jump mnemonics for opcodes 0x70..0x7F and 0x0F 0x80..0x8F (Capstone spelling).
_X86_JCC_REL8: tuple[str, ...] = (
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

#: Fast x86-32 2-byte register-to-register opcodes (ModRM >= 0xC0).
_X86_REG_REG_MNEM: tuple[str | None, ...] = tuple(
    {
        0x01: "add",
        0x03: "add",
        0x09: "or",
        0x0B: "or",
        0x21: "and",
        0x23: "and",
        0x29: "sub",
        0x2B: "sub",
        0x31: "xor",
        0x33: "xor",
        0x39: "cmp",
        0x3B: "cmp",
        0x85: "test",
        0x89: "mov",
        0x8B: "mov",
    }.get(b)
    for b in range(256)
)

#: Fast x86-32 Group 1 (0x83 /reg, ModRM >= 0xC0, imm8) mnemonics by /reg field.
_X86_GRP1_MNEM: tuple[str, ...] = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")


def _parse_direct_target_off(op: str, va: int) -> int | None:
    """Parse a Capstone bare ``0x<hex>`` jump target into an offset from *va*."""
    if len(op) > 2 and op[0] == "0" and op[1] == "x":
        tail = op[2:]
        if tail.isascii() and tail.isalnum():
            try:
                return int(tail, 16) - va
            except ValueError:
                return None
    return None


def _build_cfg_fast(
    code: bytes,
    va: int,
    cs_mode: int,
    cs_arch: int,
) -> tuple[list[tuple[int, int, list[str]]], list[tuple[int, int]]]:
    """Direct basic-block and deduplicated-edge segmentation for ``build_cfg`` / ``cfg_similarity``.

    For x86-32, decodes common 1-5 byte opcodes in a single pass while recording
    leaders and direct jump targets directly, falling back to Capstone
    ``disasm_lite`` on unrecognized opcodes (switching to a bulk call if
    fallback opcodes cluster).
    """
    n = len(code)
    if not n:
        return [], []
    cond_jumps = _COND_JUMPS
    end_mnems = _BLOCK_END_MNEMONICS
    offs: list[int] = []
    mnems: list[str] = []
    offs_append = offs.append
    mnems_append = mnems.append
    leaders: set[int] = {0}
    leaders_add = leaders.add
    # (insn_index, target_offset_from_va) for direct jumps/jcc.
    pending_jumps: list[tuple[int, int]] = []
    pending_append = pending_jumps.append

    if cs_arch == capstone.CS_ARCH_X86 and cs_mode == capstone.CS_MODE_32:
        one_byte = _X86_1B_MNEM
        one_term = _X86_1B_TERM
        reg_reg = _X86_REG_REG_MNEM
        jcc_table = _X86_JCC_REL8
        grp1 = _X86_GRP1_MNEM
        md: Any = None
        mv = memoryview(code)
        pos = 0
        idx = 0
        consecutive_fallbacks = 0
        while pos < n:
            b0 = code[pos]
            m1 = one_byte[b0]
            if m1 is not None:
                offs_append(pos)
                mnems_append(m1)
                idx += 1
                if b0 in one_term:
                    leaders_add(idx)
                pos += 1
                consecutive_fallbacks = 0
                continue
            m2 = reg_reg[b0]
            if m2 is not None and pos + 2 <= n and code[pos + 1] >= 0xC0:
                offs_append(pos)
                mnems_append(m2)
                idx += 1
                pos += 2
                consecutive_fallbacks = 0
                continue
            if 0x70 <= b0 <= 0x7F and pos + 2 <= n:
                rel8 = code[pos + 1]
                offs_append(pos)
                mnems_append(jcc_table[b0 - 0x70])
                target_va = (va + pos + 2 + (rel8 if rel8 < 128 else rel8 - 256)) & 0xFFFFFFFF
                if target_va >= 10:
                    pending_append((idx, target_va - va))
                idx += 1
                leaders_add(idx)
                pos += 2
                consecutive_fallbacks = 0
                continue
            if b0 == 0xEB and pos + 2 <= n:
                rel8 = code[pos + 1]
                offs_append(pos)
                mnems_append("jmp")
                target_va = (va + pos + 2 + (rel8 if rel8 < 128 else rel8 - 256)) & 0xFFFFFFFF
                if target_va >= 10:
                    pending_append((idx, target_va - va))
                idx += 1
                leaders_add(idx)
                pos += 2
                consecutive_fallbacks = 0
                continue
            if b0 == 0x83 and pos + 3 <= n and code[pos + 1] >= 0xC0:
                offs_append(pos)
                mnems_append(grp1[(code[pos + 1] >> 3) & 7])
                idx += 1
                pos += 3
                consecutive_fallbacks = 0
                continue
            if b0 == 0x6A and pos + 2 <= n:
                offs_append(pos)
                mnems_append("push")
                idx += 1
                pos += 2
                consecutive_fallbacks = 0
                continue
            if (b0 == 0x68 or 0xB8 <= b0 <= 0xBF) and pos + 5 <= n:
                offs_append(pos)
                mnems_append("push" if b0 == 0x68 else "mov")
                idx += 1
                pos += 5
                consecutive_fallbacks = 0
                continue
            if b0 == 0xC2 and pos + 3 <= n:
                offs_append(pos)
                mnems_append("ret")
                idx += 1
                leaders_add(idx)
                pos += 3
                consecutive_fallbacks = 0
                continue
            if b0 == 0xE8 and pos + 5 <= n:
                offs_append(pos)
                mnems_append("call")
                idx += 1
                pos += 5
                consecutive_fallbacks = 0
                continue
            if b0 == 0xE9 and pos + 5 <= n:
                offs_append(pos)
                mnems_append("jmp")
                target_va = (
                    va + pos + 5 + int.from_bytes(mv[pos + 1 : pos + 5], "little", signed=True)
                ) & 0xFFFFFFFF
                if target_va >= 10:
                    pending_append((idx, target_va - va))
                idx += 1
                leaders_add(idx)
                pos += 5
                consecutive_fallbacks = 0
                continue
            if b0 == 0x0F and pos + 6 <= n and 0x80 <= code[pos + 1] <= 0x8F:
                offs_append(pos)
                mnems_append(jcc_table[code[pos + 1] - 0x80])
                target_va = (
                    va + pos + 6 + int.from_bytes(mv[pos + 2 : pos + 6], "little", signed=True)
                ) & 0xFFFFFFFF
                if target_va >= 10:
                    pending_append((idx, target_va - va))
                idx += 1
                leaders_add(idx)
                pos += 6
                consecutive_fallbacks = 0
                continue

            if md is None:
                md = capstone_handle(cs_arch, cs_mode)
            consecutive_fallbacks += 1
            if consecutive_fallbacks >= 4:
                for addr, _sz, mnem, op in md.disasm_lite(mv[pos:], va + pos):
                    offs_append(addr - va)
                    mnems_append(mnem)
                    if mnem in cond_jumps or mnem == "jmp":
                        tgt = _parse_direct_target_off(op, va)
                        if tgt is not None:
                            pending_append((idx, tgt))
                        idx += 1
                        leaders_add(idx)
                    else:
                        idx += 1
                        if mnem in end_mnems:
                            leaders_add(idx)
                break
            hit = next(md.disasm_lite(mv[pos : min(pos + 16, n)], va + pos, count=1), None)
            if hit is None:
                break
            addr, sz, mnem, op = hit
            offs_append(addr - va)
            mnems_append(mnem)
            if mnem in cond_jumps or mnem == "jmp":
                tgt = _parse_direct_target_off(op, va)
                if tgt is not None:
                    pending_append((idx, tgt))
                idx += 1
                leaders_add(idx)
            else:
                idx += 1
                if mnem in end_mnems:
                    leaders_add(idx)
            pos = addr - va + sz
    else:
        md = capstone_handle(cs_arch, cs_mode)
        idx = 0
        for addr, _sz, mnem, op in md.disasm_lite(code, va):
            offs_append(addr - va)
            mnems_append(mnem)
            if mnem in cond_jumps or mnem == "jmp":
                tgt = _parse_direct_target_off(op, va)
                if tgt is not None:
                    pending_append((idx, tgt))
                idx += 1
                leaders_add(idx)
            else:
                idx += 1
                if mnem in end_mnems:
                    leaders_add(idx)

    n_insns = len(offs)
    if not n_insns:
        return [], []
    jump_targets: dict[int, int] = {}
    if pending_jumps:
        index_of_offset = {off: i for i, off in enumerate(offs)}
        get_idx = index_of_offset.get
        for j_idx, tgt_off in pending_jumps:
            target_idx = get_idx(tgt_off)
            if target_idx is not None:
                leaders_add(target_idx)
                jump_targets[j_idx] = target_idx
    leaders.discard(n_insns)
    starts = sorted(leaders)
    n_blocks = len(starts)
    ends = [*starts[1:], n_insns]
    blocks = [(offs[s], e - s, mnems[s:e]) for s, e in zip(starts, ends, strict=True)]
    block_of_index = {s: bi for bi, s in enumerate(starts)}
    edges: list[tuple[int, int]] = []
    edges_append = edges.append
    jt_get = jump_targets.get
    last_block = n_blocks - 1
    for bi in range(n_blocks):
        last_i = ends[bi] - 1
        last_mnem = mnems[last_i]
        conditional = last_mnem in cond_jumps
        if conditional or last_mnem == "jmp":
            target = jt_get(last_i)
            tgt_blk = -1
            if target is not None:
                tgt_blk = block_of_index[target]
                edges_append((bi, tgt_blk))
            if conditional and bi < last_block and tgt_blk != bi + 1:
                edges_append((bi, bi + 1))
        elif last_mnem not in end_mnems and bi < last_block:
            edges_append((bi, bi + 1))
    return blocks, edges


def build_cfg(
    code: bytes,
    va: int = 0,
    cs_mode: int = capstone.CS_MODE_32,
    cs_arch: int = capstone.CS_ARCH_X86,
) -> dict[str, Any]:
    """Segment *code* into a basic-block CFG.

    Returns ``{"blocks": [(start_off, insn_count, mnemonics)], "edges":
    [(from_idx, to_idx), ...]}`` — each pair once, whatever its kinds;
    intra-function only (calls are treated as
    plain instructions; their callees are not in this CFG).  *start_off* is
    the byte offset into *code* (address - va).  For the absolute-VA render
    view of the same segmentation, see :func:`build_cfg_view`.
    """
    blocks, edges = _build_cfg_fast(code, va, cs_mode, cs_arch)
    return {"blocks": blocks, "edges": edges}


def build_cfg_view(
    code: bytes,
    va: int,
    cs_mode: int = capstone.CS_MODE_32,
    read_image: ImageReader | None = None,
    *,
    cs_arch: int = capstone.CS_ARCH_X86,
) -> dict[str, Any]:
    """Render-facing view of one function's CFG: absolute VAs and labels.

    Returns ``{"blocks": [{"va", "size", "instruction_count", "first",
    "last"}], "edges": [{"from", "to", "back_edge", "kind"}], "block_count",
    "block_total", "block_cap", "truncated", "note"}``.

    *va* is the function's start (the same VA :func:`build_cfg` takes) and
    every address here is absolute (``va + byte offset``).  ``size`` is the
    block's byte span; ``first``/``last`` are ``"mnemonic operands"`` text of
    its first and last instruction (equal for a one-instruction block).  An
    edge's ``to`` is always a block start: a jump into the middle of an
    instruction, or out of *code*, gives no edge.  ``kind`` is one of
    ``EDGE_TAKEN``/``EDGE_NOT_TAKEN``/``EDGE_UNCONDITIONAL``/``EDGE_SWITCH``;
    a conditional jump to the next instruction gives two edges between the
    same blocks, one per kind.  An edge is ``back_edge`` when it targets a
    block at or before its source (blocks are in address order, so a
    self-loop counts).

    In 32-bit mode a ``jmp dword ptr [reg*4 + table]`` gets one
    ``EDGE_SWITCH`` edge per distinct case target, in table order, and each
    target starts a block.  The table holds ``N + 1`` entries when a ``cmp
    reg, N`` on the index precedes the ``jmp``, ``N`` when ``jb``/``jae``
    tests it (else up to ``rebrew.binary.jump_table.MAX_TABLE_ENTRIES``).  MSVC
    memcpy/memmove index below the table base: after ``neg reg`` the slots
    run from ``-(N - 1)`` to 0, and a dispatch reached only by ``sub reg, K;
    jb`` reads slots ``-K`` to -1.  An entry outside the function
    (``va`` to ``va + len(code)``) gives no edge; without a bound it ends the
    table, with one the walk goes on, as ``rebrew binary switches`` does: MSVC's
    memcpy byte-tail tables (``and eax, 3`` bound) leave slot 0 unused, its
    bytes overlapping the previous ``jmp``.  Only the span from the first to
    the last valid entry is data.  MSVC's two-level form (``mov cl, byte
    ptr [eax + idx]`` before the ``jmp``) sizes the address table from the
    ``N + 1`` bytes of the index table (no guard: the address table is
    walked unbounded).  Table bytes come from *code* when it holds them,
    else from *read_image* (``(va, size) -> bytes``); an address table read
    short ends early, an index table read short leaves its address table
    unbounded, and an unreadable table gives no edge.  Tables
    inside *code* are data: their bytes start no block.  :func:`build_cfg`
    (the similarity score) decodes linearly and resolves no table.

    ``blocks`` is capped at ``MAX_CFG_BLOCKS_PER_FUNCTION``;
    ``block_total``/``block_cap``/``truncated`` state the true count, and
    edges with an endpoint past the cap are dropped so the returned graph
    stays self-consistent.  Undecodable input yields empty ``blocks`` with
    ``note`` set, never an exception.
    """
    blocks, edges = _segment_blocks(
        code, va, cs_mode, switches=True, read_image=read_image, cs_arch=cs_arch
    )
    total = len(blocks)
    kept = blocks[:MAX_CFG_BLOCKS_PER_FUNCTION]
    n_kept = len(kept)
    return {
        "blocks": [
            {
                "va": va + b["start"],
                "size": b["byte_size"],
                "instruction_count": b["insn_count"],
                "first": b["first"],
                "last": b["last"],
            }
            for b in kept
        ],
        "edges": [
            {
                "from": va + blocks[a]["start"],
                "to": va + blocks[b]["start"],
                "back_edge": b <= a,
                "kind": kind,
            }
            for a, b, kind in edges
            if a < n_kept and b < n_kept
        ],
        "block_count": n_kept,
        "block_total": total,
        "block_cap": MAX_CFG_BLOCKS_PER_FUNCTION,
        "truncated": total > n_kept,
        "note": None if kept else "no decodable instructions",
    }


def _segment_blocks(
    code: bytes,
    va: int,
    cs_mode: int,
    *,
    switches: bool = False,
    read_image: ImageReader | None = None,
    cs_arch: int = capstone.CS_ARCH_X86,
    render_text: bool = True,
) -> tuple[list[dict[str, Any]], list[tuple[int, int, str]]]:
    """Segment *code* into basic blocks and intra-function ``(from, to, kind)`` edges.

    The single segmenter behind :func:`build_cfg` (offset/index view) and
    :func:`build_cfg_view` (absolute-VA view).  Block records carry the byte
    offset into *code*, the byte span, the instruction count, the mnemonic
    list, first/last instruction text, and the start instruction index.
    Edges are unique per ``(from, to, kind)``.  With *switches* (32-bit mode
    only) jump tables are resolved as :func:`build_cfg_view` describes.
    *render_text=False* (the similarity path) leaves first/last empty.
    """
    insns: list[Any]
    if switches and cs_arch == capstone.CS_ARCH_X86:
        layout = jump_table_layout(code, va, cs_mode, read_image)
        insns, tables = layout.insns, layout.tables
    else:
        insns = decode(capstone_handle(cs_arch, cs_mode), code, va)
        tables = {}
    n_insns = len(insns)
    if not n_insns:
        return [], []
    # Decoded fields are (address, size, mnemonic, op_str), indexed below.
    index_of_offset: dict[int, int] = {insn[0] - va: i for i, insn in enumerate(insns)}

    # Leaders: the first instruction, the one after each terminator or
    # conditional jump or a skipped table, and each direct jump or case
    # target that starts an instruction.  Resolving a target to the block
    # merely containing it put a loop head's edge on its pre-header.
    leaders: set[int] = {0}
    jump_targets: dict[int, int] = {}
    end_mnems = _BLOCK_END_MNEMONICS
    cond_jumps = _COND_JUMPS
    last_idx = n_insns - 1
    for i, insn in enumerate(insns):
        mnem = insn[2]
        if mnem in cond_jumps or mnem == "jmp":
            leaders.add(i + 1)
            op = insn[3]
            if len(op) > 2 and op[0] == "0" and op[1] == "x":
                tail = op[2:]
                if tail.isascii() and tail.isalnum():
                    try:
                        target_idx = index_of_offset.get(int(tail, 16) - va)
                    except ValueError:
                        target_idx = None
                    if target_idx is not None:
                        leaders.add(target_idx)
                        jump_targets[i] = target_idx
        elif mnem in end_mnems or (i < last_idx and insn[0] + insn[1] != insns[i + 1][0]):
            leaders.add(i + 1)
    if tables:
        for case_vas in tables.values():
            for t in case_vas:
                case_idx = index_of_offset.get(t - va)
                if case_idx is not None:
                    leaders.add(case_idx)
    leaders.discard(n_insns)
    starts = sorted(leaders)
    ends = [*starts[1:], n_insns]
    if render_text:
        blocks = [_seal(insns[s:e], va, s) for s, e in zip(starts, ends, strict=True)]
    else:
        blocks = [
            {
                "start": insns[s][0] - va,
                "byte_size": insns[e - 1][0] + insns[e - 1][1] - insns[s][0],
                "insn_count": e - s,
                "mnems": [insns[k][2] for k in range(s, e)],
                "first": "",
                "last": "",
                "start_idx": s,
            }
            for s, e in zip(starts, ends, strict=True)
        ]
    block_of_index = {s: idx for idx, s in enumerate(starts)}

    edges: list[tuple[int, int, str]] = []
    edge_set: set[tuple[int, int, str]] = set()
    for idx, end in enumerate(ends):
        last_i = end - 1
        last = insns[last_i]
        has_next = end < n_insns and last[0] + last[1] == insns[end][0]
        last_mnem = last[2]
        conditional = last_mnem in cond_jumps
        if conditional or last_mnem == "jmp":
            target = jump_targets.get(last_i)
            if target is not None:
                edge = (
                    idx,
                    block_of_index[target],
                    EDGE_TAKEN if conditional else EDGE_UNCONDITIONAL,
                )
                if edge not in edge_set:
                    edge_set.add(edge)
                    edges.append(edge)
            if conditional and has_next:
                edge = (idx, idx + 1, EDGE_NOT_TAKEN)
                if edge not in edge_set:
                    edge_set.add(edge)
                    edges.append(edge)
            if tables:
                for case_va in tables.get(last[0], ()):
                    case = index_of_offset.get(case_va - va)
                    if case is not None:
                        edge = (idx, block_of_index[case], EDGE_SWITCH)
                        if edge not in edge_set:
                            edge_set.add(edge)
                            edges.append(edge)
        elif last_mnem not in end_mnems and has_next:
            # The next instruction is a jump target: plain flow into its block.
            edge = (idx, idx + 1, EDGE_UNCONDITIONAL)
            if edge not in edge_set:
                edge_set.add(edge)
                edges.append(edge)

    return blocks, edges


def _flows_into(insn: Any, nxt: Any) -> bool:
    """True when *nxt* starts where *insn* ends (no skipped table between)."""
    return insn.address + insn.size == nxt.address


@dataclass(frozen=True, slots=True)
class TableEntry:
    """One jump-table entry whose bytes lie inside the decoded code.

    ``width`` is 4 for an address-table entry (``value``
    is the case target VA) or 1 for a byte of MSVC's two-level index table
    (``value`` is the address-table slot).  ``first`` marks an entry that
    starts a table.
    """

    va: int
    width: int
    value: int
    first: bool


@dataclass(frozen=True, slots=True)
class TableLayout:
    """One function's code split into instructions and jump-table data.

    ``insns`` are :class:`Decoded` instructions in address order, decoded around the
    table bytes; ``tables`` maps each resolved dispatch ``jmp`` VA to its
    distinct case target VAs in table order; ``entries`` are the table
    entries inside the code, in address order, never overlapping an
    instruction or each other.  Bytes covered by neither (an undecodable
    stretch) belong to no instruction and no entry.
    """

    insns: list[Decoded]
    tables: dict[int, list[int]]
    entries: list[TableEntry]


def jump_table_layout(
    code: bytes, va: int, cs_mode: int, read_image: ImageReader | None = None
) -> TableLayout:
    """Decode *code* at *va*, reading the 32-bit jump tables it holds as data.

    The rules are :func:`build_cfg_view`'s; every listing of the function
    renders ``entries`` as data and ``insns`` as code, so the CFG, the
    listings and the instruction diff agree on which bytes are code.  Other
    modes resolve no table: ``insns`` is the linear decode.
    """
    md = capstone_handle(capstone.CS_ARCH_X86, cs_mode)
    insns = decode(md, code, va)
    if cs_mode != capstone.CS_MODE_32:
        return TableLayout(insns, {}, [])
    # Re-decode around the tables found so far until the set settles:
    # table bytes decoded as code can fake or hide a dispatch.
    skip: list[tuple[int, int]] = []
    tables, entries = _jump_tables(insns, code, va, read_image)
    if not entries:
        return TableLayout(insns, tables, entries)
    for _ in range(_MAX_DECODE_PASSES):
        data = _entry_ranges(entries, va)
        if data == skip:
            break
        skip = data
        insns = _decode_around(md, code, va, skip)
        tables, entries = _jump_tables(insns, code, va, read_image)
    # A set that has not settled keeps only the entries the decode skipped.
    skipped = {off for start, end in skip for off in range(start, end)}
    entries = [e for e in entries if all(e.va - va + k in skipped for k in range(e.width))]
    return TableLayout(insns, tables, entries)


class Listing(NamedTuple):
    """A function's listing rows (see :func:`listing_items`)."""

    rows: list[Insn]
    #: VAs of the rows that are jump-table entries.
    table_entries: frozenset[int]
    #: VAs of the rows that start a jump table.
    table_starts: frozenset[int]
    #: VAs of the rows holding bytes that decode as no instruction.
    undecoded: frozenset[int]


def listing_items(
    code: bytes,
    va: int,
    cs_arch: str | int,
    cs_mode: str | int,
    read_image: ImageReader | None = None,
    resolved: bytes | None = None,
) -> Listing:
    """*code* as listing rows in address order.

    Every byte is in one row: an instruction, a jump-table entry
    (``TABLE_ADDRESS_MNEMONIC`` with the case target, or
    ``TABLE_INDEX_MNEMONIC`` with the address-table slot, as a ``0x`` number)
    or an undecodable stretch (``UNDECODED_MNEMONIC``, its bytes as
    space-separated hex).  32-bit x86 reads the tables
    :func:`jump_table_layout` resolves; any other ISA decodes linearly.
    *resolved* is *code* with its self-references applied (a compiled
    object's relocations to its own labels, :func:`apply_self_relocations`):
    the tables and the instructions' operands are read from it, and rows keep
    *code*'s bytes.
    """
    from rebrew.binary.analysis import disasm_insns, resolve_capstone

    arch, mode = resolve_capstone(cs_arch), resolve_capstone(cs_mode)
    rows: list[Insn]
    entries: frozenset[int] = frozenset()
    starts: frozenset[int] = frozenset()
    if arch == capstone.CS_ARCH_X86 and mode == capstone.CS_MODE_32:
        layout = jump_table_layout(code if resolved is None else resolved, va, mode, read_image)
        rows = [
            Insn(
                i[0],
                i[1],
                i[2],
                i[3],
                code[i[0] - va : i[0] - va + i[1]],
            )
            for i in layout.insns
        ]
        if layout.entries:
            rows.extend(
                Insn(
                    e.va,
                    e.width,
                    TABLE_ADDRESS_MNEMONIC
                    if e.width == _TABLE_ENTRY_WIDTH
                    else TABLE_INDEX_MNEMONIC,
                    f"0x{e.value:x}",
                    code[e.va - va : e.va - va + e.width],
                )
                for e in layout.entries
            )
            rows.sort(key=lambda row: row.va)
            entries = frozenset(e.va for e in layout.entries)
            starts = frozenset(e.va for e in layout.entries if e.first)
    else:
        rows = disasm_insns(code, va, arch, mode)
    out: list[Insn] = []
    out_append = out.append
    undecoded: set[int] = set()
    pos = va
    for row in rows:
        rva = row.va
        if rva > pos:
            gap = code[pos - va : rva - va]
            out_append(Insn(pos, len(gap), UNDECODED_MNEMONIC, gap.hex(" "), gap))
            undecoded.add(pos)
        if row.size:
            out_append(row)
        pos = max(pos, rva + row.size)
    end_va = va + len(code)
    if end_va > pos:
        gap = code[pos - va : end_va - va]
        out_append(Insn(pos, len(gap), UNDECODED_MNEMONIC, gap.hex(" "), gap))
        undecoded.add(pos)
    return Listing(out, entries, starts, frozenset(undecoded))


def table_label(va: int) -> str:
    """The listing label of the jump table at *va*."""
    return f"jump_table_{va:08X}"


def apply_self_relocations(code: bytes, va: int, self_relocations: Mapping[int, int]) -> bytes:
    """*code* linked at *va* as far as its references to its own section go.

    *self_relocations* maps the offset of a 32-bit absolute relocation field
    (i386 DIR32) to the offset from *va* of the symbol it names
    (``CompareResult.self_relocations``, ``gen_flirt_pat.ObjectFunction``);
    each field, which holds the addend, becomes that symbol's address plus the
    addend.  A field past the end of *code* is left out.
    """
    out = bytearray(code)
    for at, target in self_relocations.items():
        if 0 <= at <= len(out) - _DIR32_BYTES:
            field = out[at : at + _DIR32_BYTES]
            address = (va + target + int.from_bytes(field, "little")) % (1 << 8 * _DIR32_BYTES)
            out[at : at + _DIR32_BYTES] = address.to_bytes(_DIR32_BYTES, "little")
    return bytes(out)


class Decoded(NamedTuple):
    """One instruction as the table rules, the blocks and the listings read it."""

    address: int
    size: int
    mnemonic: str
    op_str: str


_DECODED_NEW = tuple.__new__


def decode(md: Any, code: bytes, va: int) -> list[Decoded]:
    """*code* decoded at *va* up to its first undecodable byte.

    ``disasm_lite`` yields the fields of ``disasm`` with detail off without
    building a ``CsInsn`` per instruction.
    """
    decoded_new = _DECODED_NEW
    return [decoded_new(Decoded, insn) for insn in md.disasm_lite(code, va)]


def _decode_around(md: Any, code: bytes, va: int, skip: list[tuple[int, int]]) -> list[Decoded]:
    """Decode *code* except the sorted, disjoint byte-offset ranges in *skip*.

    Each stretch between two ranges decodes on its own, up to its first
    undecodable byte.
    """
    insns: list[Decoded] = []
    append = insns.extend
    pos = 0
    for start, end in skip:
        if start > pos:
            append(decode(md, code[pos:start], va + pos))
        pos = max(pos, end)
    if len(code) > pos:
        append(decode(md, code[pos:], va + pos))
    return insns


def _jump_tables(
    insns: list[Any], code: bytes, va: int, read_image: ImageReader | None
) -> tuple[dict[int, list[int]], list[TableEntry]]:
    """Resolve the 32-bit jump-table dispatches among *insns*.

    Returns the distinct case target VAs per dispatch ``jmp`` VA, in table
    order, and the table entries (address and byte index) inside *code*.
    The rules are :func:`build_cfg_view`'s.
    """

    end_va = va + len(code)
    tables: dict[int, list[int]] = {}
    entries: list[TableEntry] = []
    # One read per distinct table: many dispatches through one table share its targets and add
    # its entries once, so memory grows with the tables, not the dispatches.
    resolved: dict[tuple[int, int, bool], list[int]] = {}
    index_tables: dict[tuple[int, int], bytes] = {}
    # Positions of the borrow jumps by target, so each dispatch looks up its own rather than
    # scanning the range: the caller sets the range, and the dispatches in it.
    borrow_jumps: dict[int | None, list[int]] = {}
    for j, jcc in enumerate(insns):
        if j and jcc.mnemonic in _BORROW_JUMPS:
            borrow_jumps.setdefault(_jump_target_off(jcc, 0), []).append(j)
    for i, insn in enumerate(insns):
        if insn.mnemonic != "jmp":
            continue
        operand = dispatch_operand(insn.op_str, _TABLE_ENTRY_WIDTH)
        if operand is None:
            continue
        index_reg, table_va = operand
        window = insns[max(0, i - BOUND_WINDOW) : i]
        slots = _negative_slots(insns, i, window, index_reg, borrow_jumps)
        bound: int | None
        if slots is not None:
            first_slot, bound = slots
        else:
            first_slot, bound = 0, index_bound(window, index_reg)
            byte_index = _byte_index_table(window, index_reg)
            if byte_index is not None:
                # The guard bounds the case value, and the index table's bytes
                # bound the address-table slot.
                base_reg, index_va = byte_index
                case_max = index_bound(window, base_reg)
                bound = None
                if case_max is not None:
                    index_key = (index_va, case_max)
                    index_bytes = index_tables.get(index_key)
                    if index_bytes is None:
                        index_bytes = _table_bytes(code, va, read_image, index_va, case_max + 1)
                        index_tables[index_key] = index_bytes
                        if len(index_bytes) == case_max + 1:
                            entries.extend(
                                TableEntry(index_va + k, 1, slot, k == 0)
                                for k, slot in enumerate(index_bytes)
                            )
                    if len(index_bytes) == case_max + 1:
                        bound = max(index_bytes)
        count = (
            MAX_TABLE_ENTRIES if bound is None else min(bound - first_slot + 1, MAX_TABLE_ENTRIES)
        )
        start_va = table_va + first_slot * _TABLE_ENTRY_WIDTH
        key = (start_va, count, bound is None)
        known = resolved.get(key)
        if known is not None:
            if known:
                tables[insn.address] = known
            continue
        raw = _table_bytes(code, va, read_image, start_va, count * _TABLE_ENTRY_WIDTH)
        targets: list[int] = []
        slot_vas: list[int] = []
        values: dict[int, int] = {}
        for off in range(0, len(raw) - _TABLE_ENTRY_WIDTH + 1, _TABLE_ENTRY_WIDTH):
            target = int.from_bytes(raw[off : off + _TABLE_ENTRY_WIDTH], "little")
            values[start_va + off] = target
            if va <= target < end_va:
                targets.append(target)
                slot_vas.append(start_va + off)
            elif bound is None:
                break
        resolved[key] = list(dict.fromkeys(targets))
        if targets:
            tables[insn.address] = resolved[key]
            entries.extend(
                TableEntry(at, _TABLE_ENTRY_WIDTH, values[at], at == slot_vas[0])
                for at in range(slot_vas[0], slot_vas[-1] + 1, _TABLE_ENTRY_WIDTH)
            )
    return tables, _inside(entries, va, end_va)


def _negative_slots(
    insns: list[Any],
    i: int,
    window: list[Any],
    index_reg: str | None,
    borrow_jumps: Mapping[int | None, list[int]],
) -> tuple[int, int] | None:
    """``(first, last)`` table slot of a dispatch whose index is negative, else ``None``.

    MSVC's memcpy and memmove index two tables below their base.  After
    ``cmp ecx, N`` and ``neg ecx`` the index runs from ``-top`` to 0 (``top``
    is :func:`index_bound`'s).  A dispatch no instruction falls into, reached
    by ``sub ecx, K`` then ``jb dispatch``, runs from ``-K`` to -1.
    *borrow_jumps* holds the positions in *insns* of the borrow jumps to each target.
    """
    if not index_reg:
        return None
    for k in range(len(window) - 1, -1, -1):
        prev = window[k]
        if prev.mnemonic in _COMPARES or prev.op_str.split(",")[0].strip() != index_reg:
            continue
        if prev.mnemonic == "neg":
            top = index_bound(window[:k], index_reg)
            return None if top is None else (-top, 0)
        break
    dispatch = insns[i]
    if (
        i > 0
        and _flows_into(insns[i - 1], dispatch)
        and insns[i - 1].mnemonic not in _BLOCK_END_MNEMONICS
    ):
        return None
    for j in borrow_jumps.get(dispatch.address, ()):
        sub = insns[j - 1]
        m = _SUB_IMM_RE.match(sub.op_str)
        if sub.mnemonic == "sub" and m is not None and m.group(1) == index_reg:
            k = int(m.group(2), 0)
            if 0 < k <= MAX_TABLE_ENTRIES:
                return -k, -1
    return None


def _inside(entries: list[TableEntry], va: int, end_va: int) -> list[TableEntry]:
    """Disjoint entries wholly inside ``va..end_va``, in address order.

    Tables sharing entries (memcpy's negative-index dispatch reads a table
    another dispatch indexes forward) give each entry once; an entry that
    overlaps an earlier one is dropped.
    """
    first_at: dict[int, bool] = {}
    by_va: dict[int, TableEntry] = {}
    for e in entries:
        if va <= e.va and e.va + e.width <= end_va:
            by_va.setdefault(e.va, e)
            first_at[e.va] = first_at.get(e.va, False) or e.first
    out: list[TableEntry] = []
    for at in sorted(by_va):
        e = by_va[at]
        if out and at < out[-1].va + out[-1].width:
            continue
        out.append(TableEntry(e.va, e.width, e.value, first_at[at]))
    return out


def _entry_ranges(entries: list[TableEntry], va: int) -> list[tuple[int, int]]:
    """The byte-offset ranges *entries* occupy, sorted and merged."""
    merged: list[tuple[int, int]] = []
    for e in entries:
        start, end = e.va - va, e.va - va + e.width
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _byte_index_table(window: list[Any], index_reg: str | None) -> tuple[str, int] | None:
    """``(case register, index table VA)`` when the nearest write to
    *index_reg* in *window* is a byte load ``[reg + table]``, else ``None``."""
    for prev in reversed(window):
        m = _BYTE_INDEX_RE.match(prev.op_str)
        if (
            prev.mnemonic in ("mov", "movzx")
            and m is not None
            and _FULL_REG.get(m.group(1), m.group(1)) == index_reg
        ):
            return m.group(2), int(m.group(3), 16)
    return None


def _table_bytes(code: bytes, va: int, read_image: ImageReader | None, at: int, size: int) -> bytes:
    """Up to *size* bytes at VA *at*: from *code* when it holds them all, else
    from *read_image*, else what *code* holds from *at* on (possibly none)."""
    off = at - va
    in_code = code[off : off + size] if 0 <= off < len(code) else b""
    if len(in_code) == size or read_image is None:
        return in_code
    return read_image(at, size)[:size]


def _seal(cur: list[Any], base_va: int, start_idx: int) -> dict[str, Any]:
    """Seal a block: start byte offset (into the code buffer), byte span,
    instruction count, mnemonic list, first/last instruction text, and the
    start instruction index."""
    first, last = cur[0], cur[-1]
    return {
        "start": first.address - base_va,
        "byte_size": last.address + last.size - first.address,
        "insn_count": len(cur),
        "mnems": [insn.mnemonic for insn in cur],
        "first": instruction_text(first),
        "last": instruction_text(last),
        "start_idx": start_idx,
    }


def _jump_target_off(insn: Any, base_va: int) -> int | None:
    """Byte offset (into the code buffer) of a direct jump's target, else ``None``.

    Direct jumps are the bare ``0x<addr>`` operand; anything else (indirect
    ``dword ptr [0x<addr>]``, registers, ``0X…``) is not a direct edge.  The
    prefix/conversion check matches the anchored ``^0x<hex>$`` shape
    exactly without a match object per jump.
    """
    op = insn.op_str
    if len(op) > 2 and op[0] == "0" and op[1] == "x":
        tail = op[2:]
        if tail.isascii() and tail.isalnum():
            try:
                return int(tail, 16) - base_va
            except ValueError:
                return None
    return None


def _block_hists(blocks: list[tuple[int, int, list[str]]]) -> list[tuple[dict[str, int], float]]:
    out: list[tuple[dict[str, int], float]] = []
    for _, _, mnems in blocks:
        h: dict[str, int] = {}
        for m in mnems:
            h[m] = h.get(m, 0) + 1
        out.append((h, math.sqrt(sum(v * v for v in h.values()))))
    return out


_SQRT2 = 1.4142135623730951


def _group_unique_hists(
    blocks: list[tuple[int, int, list[str]]],
    *,
    collect_group_of: bool = True,
    collect_members: bool = True,
) -> tuple[list[int], list[tuple[dict[str, int], float]], list[list[int]]]:
    """Deduplicate blocks with identical mnemonic histograms, preserving ascending indices."""
    key_to_group: dict[Any, int] = {}
    group_of: list[int] = []
    unique_hists: list[tuple[dict[str, int], float]] = []
    group_members: list[list[int]] = []
    get_group = key_to_group.get
    group_of_append = group_of.append
    unique_append = unique_hists.append
    members_append = group_members.append
    sqrt = math.sqrt
    sqrt2 = _SQRT2
    for idx, (_, _, mnems) in enumerate(blocks):
        n_m = len(mnems)
        if n_m == 2:
            m0, m1 = mnems[0], mnems[1]
            key: Any = (m0, m1) if m0 <= m1 else (m1, m0)
            gid = get_group(key)
            if gid is None:
                gid = len(unique_hists)
                key_to_group[key] = gid
                unique_append(({m0: 2}, 2.0) if m0 == m1 else ({m0: 1, m1: 1}, sqrt2))
                if collect_members:
                    members_append([idx])
            elif collect_members:
                group_members[gid].append(idx)
        elif n_m == 1:
            m0 = mnems[0]
            gid = get_group(m0)
            if gid is None:
                gid = len(unique_hists)
                key_to_group[m0] = gid
                unique_append(({m0: 1}, 1.0))
                if collect_members:
                    members_append([idx])
            elif collect_members:
                group_members[gid].append(idx)
        else:
            h: dict[str, int] = {}
            h_get = h.get
            for m in mnems:
                h[m] = h_get(m, 0) + 1
            key = frozenset(h.items())
            gid = get_group(key)
            if gid is None:
                gid = len(unique_hists)
                key_to_group[key] = gid
                unique_append((h, sqrt(sum(v * v for v in h.values()))))
                if collect_members:
                    members_append([idx])
            elif collect_members:
                group_members[gid].append(idx)
        if collect_group_of:
            group_of_append(gid)
    return group_of, unique_hists, group_members


def cfg_similarity(
    target_code: bytes,
    candidate_code: bytes,
    va: int = 0,
    cs_mode: int = capstone.CS_MODE_32,
    *,
    cs_arch: int = capstone.CS_ARCH_X86,
) -> dict[str, float]:
    """CFG structural similarity (0-100) between two functions' byte streams.

    Returns ``{"node_sim", "edge_sim", "overall", "target_blocks",
    "candidate_blocks", "matched_blocks"}``.  Degenerate inputs (either side
    empty/undecodable) return all-zero scores.
    """
    t = build_cfg(target_code, va, cs_mode, cs_arch=cs_arch)
    c = build_cfg(candidate_code, va, cs_mode, cs_arch=cs_arch)
    tb, cb, te, ce = t["blocks"], c["blocks"], t["edges"], c["edges"]

    if not tb or not cb:
        return {
            "node_sim": 0.0,
            "edge_sim": 0.0,
            "overall": 0.0,
            "target_blocks": len(tb),
            "candidate_blocks": len(cb),
            "matched_blocks": 0,
        }

    n_t = len(tb)
    n_c = len(cb)
    sizes_t = [s for _, s, _ in tb]
    order_t = sorted(range(n_t), key=sizes_t.__getitem__, reverse=True)
    total_weights = sum(sizes_t)
    score_weight = 0.0

    # Deduplicate identical block histograms: many basic blocks share the same
    # mnemonic multiset (e.g. compare+branch, inc+dec), shrinking the cosine
    # matrix from N_t x N_c to U_t x U_c while preserving exact greedy scores
    # and smallest-candidate-index tie-breaking.
    t_group_of, t_unique, _ = _group_unique_hists(tb, collect_group_of=True, collect_members=False)
    _, c_unique, c_members = _group_unique_hists(cb, collect_group_of=False, collect_members=True)
    u_t = len(t_unique)
    u_c = len(c_unique)

    # Small unique-group grids: pure-Python dict cosine avoids NumPy array
    # allocations and BLAS dispatch overhead per call.
    np = None if (u_t * u_c <= 256) else numpy_module()
    if np is None:
        # Compute U_t x U_c cosines once; each candidate group yields its
        # smallest remaining candidate index in ascending order.
        sim_rows: list[list[float]] = []
        one_cut = 1.0 - _COSINE_ONE_EPS
        for th, tn in t_unique:
            if not tn:
                sim_rows.append([0.0] * u_c)
                continue
            srow: list[float] = []
            for ch, cn in c_unique:
                if not cn:
                    srow.append(0.0)
                    continue
                small, large = (th, ch) if len(th) <= len(ch) else (ch, th)
                dot = sum(v * lv for k, v in small.items() if (lv := large.get(k)))
                if dot:
                    sc = min(dot / (tn * cn), 1.0)
                    if sc > one_cut:
                        sc = 1.0
                    srow.append(sc)
                else:
                    srow.append(0.0)
            sim_rows.append(srow)

        c_pos = [0] * u_c
        c_len = [len(m) for m in c_members]
        next_ci = [m[0] for m in c_members]
        # Per target group ut, pre-sort candidate groups with positive score descending.
        # When the top available group has a strictly higher score than the next available
        # group (the common case), matching is O(1) without scanning all active groups.
        ranked_ucs: list[list[int]] = []
        for ut in range(u_t):
            srow = sim_rows[ut]
            pos_ucs = [uc for uc in range(u_c) if srow[uc] > 0.0]
            pos_ucs.sort(key=srow.__getitem__, reverse=True)
            ranked_ucs.append(pos_ucs)
        rank_ptr = [0] * u_t
        to_float = float
        match_arr = [-1] * n_t
        matched_count = 0
        for ti in order_t:
            ut = t_group_of[ti]
            ranked = ranked_ucs[ut]
            p = rank_ptr[ut]
            n_ranked = len(ranked)
            while p < n_ranked and c_pos[ranked[p]] >= c_len[ranked[p]]:
                p += 1
            rank_ptr[ut] = p
            if p >= n_ranked:
                continue
            srow = sim_rows[ut]
            best_uc = ranked[p]
            best_score = srow[best_uc]
            # Check any tied candidate groups with the exact same score for smallest next_ci.
            q = p + 1
            if q < n_ranked and srow[ranked[q]] == best_score:
                best_c = next_ci[best_uc]
                while q < n_ranked and srow[ranked[q]] == best_score:
                    uc2 = ranked[q]
                    if c_pos[uc2] < c_len[uc2]:
                        ci2 = next_ci[uc2]
                        if ci2 < best_c:
                            best_uc = uc2
                            best_c = ci2
                    q += 1
            else:
                best_c = next_ci[best_uc]
            match_arr[ti] = best_c
            score_weight += to_float(best_score) * sizes_t[ti]
            matched_count += 1
            if matched_count == n_c:
                break
            nxt = c_pos[best_uc] + 1
            c_pos[best_uc] = nxt
            if nxt < c_len[best_uc]:
                next_ci[best_uc] = c_members[best_uc][nxt]
    else:
        vocab: dict[str, int] = {}
        vocab_get = vocab.get
        for th, _ in t_unique:
            for m in th:
                if vocab_get(m) is None:
                    vocab[m] = len(vocab)
        for ch, _ in c_unique:
            for m in ch:
                if vocab_get(m) is None:
                    vocab[m] = len(vocab)
        dim = len(vocab)
        if dim == 0:
            sim_mat = np.zeros((u_t, u_c), dtype=np.float64)
        else:
            mt = np.zeros((u_t, dim), dtype=np.float64)
            mc = np.zeros((u_c, dim), dtype=np.float64)
            mt_mv = memoryview(mt.ravel())
            mc_mv = memoryview(mc.ravel())
            vocab_idx = vocab.__getitem__
            base = 0
            for th, _ in t_unique:
                for m, cnt in th.items():
                    mt_mv[base + vocab_idx(m)] = float(cnt)
                base += dim
            base = 0
            for ch, _ in c_unique:
                for m, cnt in ch.items():
                    mc_mv[base + vocab_idx(m)] = float(cnt)
                base += dim
            nt = np.linalg.norm(mt, axis=1)
            nc = np.linalg.norm(mc, axis=1)
            sim_mat = mt @ mc.T
            denom = np.outer(nt, nc)
            np.divide(sim_mat, denom, out=sim_mat, where=denom > 0)
            sim_mat[~(denom > 0)] = 0.0
            np.clip(sim_mat, 0.0, 1.0, out=sim_mat)
            sim_mat[sim_mat > 1.0 - _COSINE_ONE_EPS] = 1.0

        avail = np.ones(u_c, dtype=np.float64)
        row = np.empty(u_c, dtype=np.float64)
        c_pos = [0] * u_c
        c_len = [len(m) for m in c_members]
        next_ci = [m[0] for m in c_members]
        order_shifted = False
        match_arr = [-1] * n_t
        matched_count = 0
        for ti in order_t:
            ut = t_group_of[ti]
            np.multiply(sim_mat[ut], avail, out=row)
            best_uc = int(row.argmax())
            best_score = float(row[best_uc])
            if best_score > 0.0:
                if order_shifted:
                    tied = np.flatnonzero(row == best_score)
                    if tied.size > 1:
                        best_uc = int(min(tied.tolist(), key=next_ci.__getitem__))
                best_c = next_ci[best_uc]
                match_arr[ti] = best_c
                score_weight += best_score * sizes_t[ti]
                matched_count += 1
                if matched_count == n_c:
                    break
                nxt = c_pos[best_uc] + 1
                c_pos[best_uc] = nxt
                if nxt == c_len[best_uc]:
                    avail[best_uc] = 0.0
                else:
                    next_ci[best_uc] = c_members[best_uc][nxt]
                    order_shifted = True

    node_sim = score_weight / total_weights if total_weights else 0.0

    # Edge similarity: Jaccard over mapped edges.  A target edge (a,b) matches
    # a candidate edge (c,d) when a→c and b→d are both matched pairs.
    ce_set = set(ce)
    if matched_count == n_t:
        edge_matches = sum(1 for a, b in te if (match_arr[a], match_arr[b]) in ce_set)
    else:
        edge_matches = sum(
            1
            for a, b in te
            if (ma := match_arr[a]) >= 0 and (mb := match_arr[b]) >= 0 and (ma, mb) in ce_set
        )
    edge_union = len(te) + len(ce) - edge_matches
    edge_sim = edge_matches / edge_union if edge_union else 1.0  # both empty = identical flow

    # Floored like every other percent in rebrew (floor_pct): rounding to
    # nearest reads an imperfect match as 100.0 (999999/1000000 -> 100.0).
    # The average is taken on the shortest-repr decimals of the two lanes,
    # not in binary float: ``0.5 * 1.0 + 0.5 * (9 / 25)`` is
    # 0.6799999999999999 in float and floors to 67.9, while the exact
    # average of the named shares (1.0 and 0.36) is 0.68 -> 68.0.
    from decimal import Decimal
    from fractions import Fraction

    def _overall_units() -> int:
        if not (math.isfinite(node_sim) and math.isfinite(edge_sim)):
            return 0
        exact = (Fraction(Decimal(repr(node_sim))) + Fraction(Decimal(repr(edge_sim)))) / 2
        if exact < 0:
            return 0
        if exact > 1:
            exact = Fraction(1)
        scaled = exact * 1000
        return scaled.numerator // scaled.denominator

    return {
        "node_sim": floor_pct(node_sim, 1.0, 1) if math.isfinite(node_sim) else 0.0,
        "edge_sim": floor_pct(edge_sim, 1.0, 1) if math.isfinite(edge_sim) else 0.0,
        "overall": _overall_units() / 10,
        "target_blocks": len(tb),
        "candidate_blocks": len(cb),
        "matched_blocks": matched_count,
    }
