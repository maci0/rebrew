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

import math
import re
from dataclasses import dataclass
from typing import NamedTuple
lazy from collections.abc import Callable, Mapping
lazy from typing import Any

import capstone

lazy from rebrew.binary.analysis import Insn, capstone_handle, instruction_text
lazy from rebrew.binary.jump_table import (
    BOUND_WINDOW,
    MAX_TABLE_ENTRIES,
    dispatch_operand,
    index_bound,
)
lazy from rebrew.utils import floor_pct

#: Terminators that end a basic block.
_BLOCK_END_MNEMONICS = frozenset(
    {"jmp", "ret", "retf", "iret", "hlt", "int3", "ud2", "jecxz", "jcxz"}
)
#: Conditional jumps (fallthrough + target edges).
_COND_JUMPS = frozenset(
    {
        "ja",
        "jae",
        "jb",
        "jbe",
        "jc",
        "je",
        "jg",
        "jge",
        "jl",
        "jle",
        "jna",
        "jnae",
        "jnb",
        "jnbe",
        "jnc",
        "jne",
        "jng",
        "jnge",
        "jnl",
        "jnle",
        "jno",
        "jnp",
        "jns",
        "jnz",
        "jo",
        "jp",
        "jpe",
        "jpo",
        "js",
        "jz",
        "jecxz",
        "jcxz",
        "loop",
        "loope",
        "loopne",
    }
)
# Direct jumps only: op_str is a bare ``0x<addr>``.  An indirect jump's
# ``dword ptr [0x<addr>]`` or ``eax`` operand must not become a direct edge.
# ``_jump_target_off`` checks that shape directly (prefix + ASCII-alnum
# tail, converted as hex) rather than matching this regex per jump.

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

#: Cap on the blocks ``build_cfg_view`` returns for one function: a renderable
#: graph, not an unbounded dump of a malformed extent.  The payload carries
#: the true count and this cap.
MAX_CFG_BLOCKS_PER_FUNCTION = 512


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
    blocks, edges = _segment_blocks(code, va, cs_mode, cs_arch=cs_arch, render_text=False)
    return {
        "blocks": [(b["start"], b["insn_count"], b["mnems"]) for b in blocks],
        "edges": list(dict.fromkeys((a, b) for a, b, _ in edges)),
    }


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
    kept_idx = set(range(len(kept)))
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
            if a in kept_idx and b in kept_idx
        ],
        "block_count": len(kept),
        "block_total": total,
        "block_cap": MAX_CFG_BLOCKS_PER_FUNCTION,
        "truncated": total > len(kept),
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
    return bool(insn.address + insn.size == nxt.address)


@dataclass(frozen=True)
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


@dataclass(frozen=True)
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
                i.address,
                i.size,
                i.mnemonic,
                i.op_str,
                code[i.address - va : i.address - va + i.size],
            )
            for i in layout.insns
        ]
        rows += [
            Insn(
                e.va,
                e.width,
                TABLE_ADDRESS_MNEMONIC if e.width == _TABLE_ENTRY_WIDTH else TABLE_INDEX_MNEMONIC,
                f"0x{e.value:x}",
                code[e.va - va : e.va - va + e.width],
            )
            for e in layout.entries
        ]
        rows.sort(key=lambda row: row.va)
        entries = frozenset(e.va for e in layout.entries)
        starts = frozenset(e.va for e in layout.entries if e.first)
    else:
        rows = disasm_insns(code, va, arch, mode)
    out: list[Insn] = []
    undecoded: set[int] = set()
    pos = va
    for row in [*rows, Insn(va + len(code), 0, "", "", b"")]:
        if row.va > pos:
            gap = code[pos - va : row.va - va]
            out.append(Insn(pos, len(gap), UNDECODED_MNEMONIC, gap.hex(" "), gap))
            undecoded.add(pos)
        if row.size:
            out.append(row)
        pos = max(pos, row.va + row.size)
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


def decode(md: Any, code: bytes, va: int) -> list[Decoded]:
    """*code* decoded at *va* up to its first undecodable byte.

    ``disasm_lite`` yields the fields of ``disasm`` with detail off without
    building a ``CsInsn`` per instruction.
    """
    return list(map(Decoded._make, md.disasm_lite(code, va)))


def _decode_around(md: Any, code: bytes, va: int, skip: list[tuple[int, int]]) -> list[Decoded]:
    """Decode *code* except the sorted, disjoint byte-offset ranges in *skip*.

    Each stretch between two ranges decodes on its own, up to its first
    undecodable byte.
    """
    insns: list[Decoded] = []
    pos = 0
    for start, end in [*skip, (len(code), len(code))]:
        if start > pos:
            insns.extend(decode(md, code[pos:start], va + pos))
        pos = max(pos, end)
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


def _seal(
    cur: list[Any], base_va: int, start_idx: int, *, render_text: bool = True
) -> dict[str, Any]:
    """Seal a block: start byte offset (into the code buffer), byte span,
    instruction count, mnemonic list, first/last instruction text, and the
    start instruction index.  *render_text* is False on the similarity path,
    which discards first/last: formatting them per block was pure overhead
    there (512 blocks × 2 ``instruction_text`` calls per compared function)."""
    first, last = cur[0], cur[-1]
    return {
        "start": first.address - base_va,
        "byte_size": last.address + last.size - first.address,
        "insn_count": len(cur),
        "mnems": [insn.mnemonic for insn in cur],
        "first": instruction_text(first) if render_text else "",
        "last": instruction_text(last) if render_text else "",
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


def _add_edge(
    edges: list[tuple[int, int, str]],
    edge_set: set[tuple[int, int, str]],
    edge: tuple[int, int, str],
) -> None:
    """Append *edge* to *edges* unless it is already there.

    *edge_set* mirrors *edges* for membership; scanning the list itself made a
    self-jump chain quadratic in the block count (a run of ``jmp $`` is one
    block and one edge per 2 bytes, so a 32 KiB extent spent seconds).
    """
    if edge not in edge_set:
        edge_set.add(edge)
        edges.append(edge)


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
    total_weights = sum(sizes_t)
    match_map: dict[int, int] = {}
    score_weight = 0.0

    # Small CFGs (common in near-match diagnostics): pure-Python dict cosine
    # avoids 5+ NumPy array allocations and BLAS dispatch overhead per call.
    if n_t <= 16 and n_c <= 16:
        t_hists: list[tuple[dict[str, int], float]] = []
        for _, _, mnems in tb:
            h: dict[str, int] = {}
            for m in mnems:
                h[m] = h.get(m, 0) + 1
            t_hists.append((h, math.sqrt(sum(v * v for v in h.values()))))
        c_hists: list[tuple[dict[str, int], float]] = []
        for _, _, mnems in cb:
            h = {}
            for m in mnems:
                h[m] = h.get(m, 0) + 1
            c_hists.append((h, math.sqrt(sum(v * v for v in h.values()))))
        used_c = [False] * n_c
        for ti in sorted(range(n_t), key=lambda i: -sizes_t[i]):
            th, tn = t_hists[ti]
            if not tn:
                continue
            best_c = -1
            best_score = 0.0
            for ci in range(n_c):
                if used_c[ci]:
                    continue
                ch, cn = c_hists[ci]
                if not cn:
                    continue
                dot = 0
                if len(th) <= len(ch):
                    for k, v in th.items():
                        cv = ch.get(k)
                        if cv:
                            dot += v * cv
                else:
                    for k, v in ch.items():
                        tv = th.get(k)
                        if tv:
                            dot += v * tv
                if dot:
                    sc = min(dot / (tn * cn), 1.0)
                    # Snap a cosine a few ulp below 1.0 (identical
                    # histograms whose sqrt norms do not multiply back
                    # exactly) to 1.0: floor_pct floors exact values
                    # now, so 0.9999999999999999 read 99.9.
                    if sc > 1.0 - 1e-12:
                        sc = 1.0
                    if sc > best_score:
                        best_score = sc
                        best_c = ci
            if best_c >= 0:
                match_map[ti] = best_c
                score_weight += best_score * sizes_t[ti]
                used_c[best_c] = True
                if len(match_map) == n_c:
                    break
    else:
        # Greedy best-match blocks by mnemonic-multiset cosine (vectorized via numpy),
        # weighted by instruction count.
        import numpy as np

        vocab: dict[str, int] = {}
        t_flat: list[int] = []
        c_flat: list[int] = []
        # First assign vocab IDs and collect (row, col) pairs in Python lists so
        # numpy builds the histogram matrices in two C-level bincount calls instead
        # of millions of Python->numpy scalar index updates.
        t_rows: list[int] = []
        t_cols: list[int] = []
        for row_i, (_, _, mnems) in enumerate(tb):
            for m in mnems:
                col = vocab.get(m)
                if col is None:
                    col = len(vocab)
                    vocab[m] = col
                t_rows.append(row_i)
                t_cols.append(col)
        c_rows: list[int] = []
        c_cols: list[int] = []
        for row_i, (_, _, mnems) in enumerate(cb):
            for m in mnems:
                col = vocab.get(m)
                if col is None:
                    col = len(vocab)
                    vocab[m] = col
                c_rows.append(row_i)
                c_cols.append(col)
        dim = len(vocab)
        if dim == 0:
            sim_mat = np.zeros((n_t, n_c), dtype=np.float64)
        else:
            t_flat = [r * dim + c_idx for r, c_idx in zip(t_rows, t_cols, strict=True)]
            c_flat = [r * dim + c_idx for r, c_idx in zip(c_rows, c_cols, strict=True)]
            mt = np.bincount(t_flat, minlength=n_t * dim).reshape(n_t, dim).astype(np.float64)
            mc = np.bincount(c_flat, minlength=n_c * dim).reshape(n_c, dim).astype(np.float64)
            # Cosine from the un-normalised histograms, divided once like
            # the scalar lane: pre-normalising each row and letting BLAS
            # reassociate the dot moved some cosines by 1 ulp, which flips
            # a near-tie in the greedy match below and with it the edge map.
            nt = np.linalg.norm(mt, axis=1)
            nc = np.linalg.norm(mc, axis=1)
            sim_mat = mt @ mc.T
            denom = np.outer(nt, nc)
            np.divide(sim_mat, denom, out=sim_mat, where=denom > 0)
            sim_mat[~(denom > 0)] = 0.0
            np.clip(sim_mat, 0.0, 1.0, out=sim_mat)
            # Same few-ulp snap to 1.0 as the scalar lane.
            sim_mat[sim_mat > 1.0 - 1e-12] = 1.0

        # 1D contiguous mask avoids strided sim_mat[:, best_c] = 0.0 column writes.
        avail = np.ones(n_c, dtype=np.float64)
        # Order target blocks by size (largest first) for a stable greedy.
        for ti in sorted(range(n_t), key=lambda i: -sizes_t[i]):
            row = sim_mat[ti] * avail
            best_c = int(row.argmax())
            best_score = float(row[best_c])
            if best_score > 0.0:
                match_map[ti] = best_c
                score_weight += best_score * sizes_t[ti]
                if len(match_map) == n_c:
                    break
                # Zero scores cannot win. argmax keeps the first candidate on ties.
                avail[best_c] = 0.0

    node_sim = score_weight / total_weights if total_weights else 0.0

    # Edge similarity: Jaccard over mapped edges.  A target edge (a,b) matches
    # a candidate edge (c,d) when a→c and b→d are both matched pairs.
    edge_matches = 0
    ce_set = set(ce)
    for a, b in te:
        if a in match_map and b in match_map:
            ce_cand = match_map[b]
            if (match_map[a], ce_cand) in ce_set:
                edge_matches += 1
    edge_union = len(te) + len(ce) - edge_matches
    edge_sim = edge_matches / edge_union if edge_union else 1.0  # both empty = identical flow

    # Floored like every other percent in rebrew (floor_pct): rounding to
    # nearest reads an imperfect match as 100.0 (999999/1000000 -> 100.0).
    overall_sim = 0.5 * node_sim + 0.5 * edge_sim
    return {
        "node_sim": floor_pct(node_sim, 1.0, 1) if math.isfinite(node_sim) else 0.0,
        "edge_sim": floor_pct(edge_sim, 1.0, 1) if math.isfinite(edge_sim) else 0.0,
        "overall": floor_pct(overall_sim, 1.0, 1) if math.isfinite(overall_sim) else 0.0,
        "target_blocks": len(tb),
        "candidate_blocks": len(cb),
        "matched_blocks": len(match_map),
    }
