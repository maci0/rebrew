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


#: Fast x86-32 opcode dispatch kind table (256 entries).
#: 0=fallback, 1=1B non-term, 2=1B term, 3=2B reg-reg (ModRM>=0xC0),
#: 4=2B jcc rel8, 5=2B jmp rel8, 6=3B grp1 (0x83 ModRM>=0xC0),
#: 7=2B push imm8, 8=5B push/mov/call, 9=3B ret imm16, 10=5B jmp rel32,
#: 11=6B 0x0F jcc rel32.
_X86_FAST_KIND: tuple[int, ...] = tuple(
    1
    if (0x40 <= b <= 0x5F or b in (0x90, 0xC9))
    else 2
    if b in (0xC3, 0xCC)
    else 3
    if b
    in (
        0x00,
        0x01,
        0x02,
        0x03,
        0x08,
        0x09,
        0x0A,
        0x0B,
        0x20,
        0x21,
        0x22,
        0x23,
        0x28,
        0x29,
        0x2A,
        0x2B,
        0x30,
        0x31,
        0x32,
        0x33,
        0x38,
        0x39,
        0x3A,
        0x3B,
        0x84,
        0x85,
        0x88,
        0x89,
        0x8A,
        0x8B,
    )
    else 4
    if 0x70 <= b <= 0x7F
    else 5
    if b == 0xEB
    else 6
    if b == 0x83
    else 7
    if b == 0x6A
    else 8
    if (b in (0x68, 0xE8) or 0xB8 <= b <= 0xBF)
    else 9
    if b == 0xC2
    else 10
    if b == 0xE9
    else 11
    if b == 0x0F
    else 0
    for b in range(256)
)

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

#: Fast x86-32 single-lookup mnemonic table (256 entries, "" for group/0x0F/fallback).
_X86_FAST_MNEM: tuple[str, ...] = tuple(
    "inc"
    if 0x40 <= b <= 0x47
    else "dec"
    if 0x48 <= b <= 0x4F
    else "push"
    if (0x50 <= b <= 0x57 or b in (0x68, 0x6A))
    else "pop"
    if 0x58 <= b <= 0x5F
    else "nop"
    if b == 0x90
    else "ret"
    if b in (0xC2, 0xC3)
    else "leave"
    if b == 0xC9
    else "int3"
    if b == 0xCC
    else "jmp"
    if b in (0xEB, 0xE9)
    else "call"
    if b == 0xE8
    else "mov"
    if 0xB8 <= b <= 0xBF
    else _X86_JCC_REL8[b - 0x70]
    if 0x70 <= b <= 0x7F
    else {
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
    }.get(b, "")
    for b in range(256)
)

#: Fast x86-32 Group 1 (0x83 /reg, ModRM >= 0xC0, imm8) mnemonics by /reg field.
_X86_GRP1_MNEM: tuple[str, ...] = ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")

#: Signed 8-bit displacement lookup table (0..255 -> -128..127).
_REL8_SIGNED: tuple[int, ...] = tuple(b if b < 128 else b - 256 for b in range(256))
_BUILTIN_FLOAT = float

#: C-regex matching contiguous fast-path x86-32 basic-block chunks (no capture groups).
_X86_NON_TERM_PAT = (
    rb"(?:[\x40-\x5f\x90\xc9]"
    rb"|[\x00-\x03\x08-\x0b\x20-\x23\x28-\x2b\x30-\x33\x38-\x3b\x84\x85\x88-\x8b][\xc0-\xff]"
    rb"|\x6a."
    rb"|\x83[\xc0-\xff]."
    rb"|[\x68\xe8\xb8-\xbf]....)"
)
_X86_TERM_PAT = (
    rb"(?:[\xc3\xcc]"
    rb"|[\x70-\x7f\xeb]."
    rb"|\xc2.."
    rb"|\xe9...."
    rb"|\x0f[\x80-\x8f]....)"
)
_X86_CHUNK_RE = re.compile(
    _X86_NON_TERM_PAT + rb"*" + _X86_TERM_PAT + rb"|" + _X86_NON_TERM_PAT + rb"+\Z",
    re.DOTALL,
)
#: General 2-byte non-terminating x86-32 payload for closed ``jcc +2`` super-chunks.
_X86_NT2_PAT = (
    rb"(?:[\x40-\x5f\x90\xc9]{2}"
    rb"|[\x00-\x03\x08-\x0b\x20-\x23\x28-\x2b\x30-\x33\x38-\x3b\x84\x85\x88-\x8b][\xc0-\xff]"
    rb"|\x6a.)"
)
_X86_SUPER_CHUNK_RE = re.compile(
    _X86_NON_TERM_PAT + rb"*[\x70-\x7f]\x02" + _X86_NT2_PAT + rb"|" + _X86_CHUNK_RE.pattern,
    re.DOTALL,
)
#: C-regex collapsing consecutive identical fast-path x86-32 super-chunks into one match.
#: Possessive quantifiers avoid re-scanning ``_X86_NON_TERM_PAT`` across disjoint alternatives.
_X86_SUPER_RUN_RE = re.compile(
    rb"("
    + _X86_NON_TERM_PAT
    + rb"*+(?:[\x70-\x7f]\x02"
    + _X86_NT2_PAT
    + rb"|"
    + _X86_TERM_PAT
    + rb"))\1*|"
    + _X86_NON_TERM_PAT
    + rb"++\Z",
    re.DOTALL,
)

#: Bounded cache of pure chunk geometry: ``chunk_bytes -> (clen, rel_target, tkind, bounds)``.
_CHUNK_INFO_CACHE: dict[bytes, tuple[int, int | None, int, frozenset[int]]] = {}
_CHUNK_INFO_CACHE_MAX = 4096

#: Bounded cache of super-chunk geometry: ``chunk -> (clen, rel_target, tkind, bounds, split_off)``.
#: When ``split_off > 0``, *chunk* is a verified closed ``jcc +2`` diamond whose
#: first block is ``chunk[:split_off]`` and whose 2-byte fallthrough block is ``chunk[split_off:]``.
_SUPER_INFO_CACHE: dict[bytes, tuple[int, int | None, int, frozenset[int], int]] = {}
_SUPER_INFO_CACHE_MAX = 4096

#: Bounded cache of pure block histograms: ``raw_blk -> (icnt, hkey, (hist, norm))``.
_BLK_HIST_CACHE: dict[bytes, tuple[int, Any, tuple[dict[str, int], float]]] = {}
_BLK_HIST_CACHE_MAX = 4096

#: Bounded cache of identity index lists for O(1) C-speed equality checks.
_IDENTITY_LIST_CACHE: dict[int, list[int]] = {}
_IDENTITY_LIST_CACHE_MAX = 64

#: Packed-int edge bit shift (``(src << _EDGE_SHIFT) | dst``) for O(1) tuple-free edge lookup.
_EDGE_SHIFT = 20
_EDGE_MAX_BLOCKS = 1 << _EDGE_SHIFT


class _PackedEdgeRuns:
    """Deferred packed edge collection keeping contiguous ``jcc +2`` diamond runs unexpanded.

    Each entry ``(start, count)`` in ``runs`` represents ``count`` consecutive interior
    diamonds at ``bi = start, start + 2, ..., start + 2 * (count - 1)``, contributing
    ``(bi, bi + 1)``, ``(bi, bi + 2)``, and ``(bi + 1, bi + 2)``.  All diamond runs are
    strictly ascending, non-overlapping, and disjoint from ``singles``.
    """

    __slots__ = ("_expanded", "runs", "singles", "total_len")

    def __init__(
        self,
        singles: list[int],
        runs: list[tuple[int, int]],
        total_len: int,
    ) -> None:
        self.singles = singles
        self.runs = runs
        self.total_len = total_len
        self._expanded: list[int] | None = None

    def __len__(self) -> int:
        return self.total_len

    def expand(self) -> list[int]:
        """Materialize all packed ``(src << _EDGE_SHIFT) | dst`` ints once."""
        out = self._expanded
        if out is not None:
            return out
        out = list(self.singles)
        extend = out.extend
        shift = _EDGE_SHIFT
        edge_step = (2 << shift) | 2
        one_shift = 1 << shift
        for bi_start, run_k in self.runs:
            base_e = (bi_start << shift) | bi_start
            span_e = run_k * edge_step
            extend(range(base_e + 1, base_e + 1 + span_e, edge_step))
            extend(range(base_e + 2, base_e + 2 + span_e, edge_step))
            extend(range(base_e + one_shift + 2, base_e + one_shift + 2 + span_e, edge_step))
        self._expanded = out
        return out


def _edge_in_diamond_runs(e: int, runs: list[tuple[int, int]]) -> bool:
    """Return True if packed edge *e* belongs to any diamond run in sorted *runs*."""
    shift = _EDGE_SHIFT
    src = e >> shift
    dst = e & ((1 << shift) - 1)
    diff = dst - src
    if diff not in {1, 2}:
        return False
    for rs, rk in runs:
        if src < rs:
            return False
        if src < rs + (rk << 1):
            return diff == 1 or ((src & 1) == (rs & 1))
    return False


def _count_identity_edge_matches_runs(te: _PackedEdgeRuns, ce: _PackedEdgeRuns) -> int:
    """Exact identity-mapping edge intersection count without expanding diamond runs."""
    t_runs = te.runs
    c_runs = ce.runs
    matched = 0
    i = 0
    j = 0
    nt = len(t_runs)
    nc = len(c_runs)
    while i < nt and j < nc:
        ts, tk = t_runs[i]
        cs, ck = c_runs[j]
        te_end = ts + (tk << 1)
        ce_end = cs + (ck << 1)
        lo = max(cs, ts)
        hi = min(ce_end, te_end)
        if lo < hi:
            # Step-1 edges (x, x + 1) exist for every x in [s, end).
            matched += hi - lo
            # Step-2 skip edges (x, x + 2) exist only when both runs share parity.
            if (ts & 1) == (cs & 1):
                matched += (hi - lo) >> 1
        if te_end <= ce_end:
            i += 1
        else:
            j += 1
    t_singles = te.singles
    c_singles = ce.singles
    if t_singles and c_runs:
        for e in t_singles:
            if _edge_in_diamond_runs(e, c_runs):
                matched += 1
    if c_singles and t_runs:
        for e in c_singles:
            if _edge_in_diamond_runs(e, t_runs):
                matched += 1
    if t_singles and c_singles:
        if len(t_singles) <= len(c_singles):
            c_set = set(c_singles)
            for e in t_singles:
                if e in c_set:
                    matched += 1
        else:
            t_set = set(t_singles)
            for e in c_singles:
                if e in t_set:
                    matched += 1
    return matched


def _count_mapped_edge_matches_runs(
    te: _PackedEdgeRuns,
    ce: _PackedEdgeRuns,
    match_arr: list[int],
    all_matched: bool,
) -> int:
    """Exact mapped edge intersection count without expanding diamond runs into full sets."""
    t_runs = te.runs
    c_runs = ce.runs
    t_singles = te.singles
    c_singles = ce.singles
    c_singles_set: set[int] = set(c_singles)
    has_cs = bool(c_singles_set)
    shift = _EDGE_SHIFT
    mask = (1 << shift) - 1
    n_cr = len(c_runs)
    matched = 0

    if n_cr == 2:
        r0s, r0k = c_runs[0]
        r0e = r0s + (r0k << 1)
        r0p = r0s & 1
        r1s, r1k = c_runs[1]
        r1e = r1s + (r1k << 1)
        r1p = r1s & 1
        for ts, tk in t_runs:
            te_end = ts + (tk << 1)
            ma = match_arr[ts]
            for bi in range(ts, te_end, 2):
                mb = match_arr[bi + 1]
                mc = match_arr[bi + 2]
                if ma >= 0:
                    if mb == ma + 1:
                        if (
                            r0s <= ma < r0e
                            or r1s <= ma < r1e
                            or (has_cs and ((ma << shift) | mb) in c_singles_set)
                        ):
                            matched += 1
                    elif has_cs and mb >= 0 and ((ma << shift) | mb) in c_singles_set:
                        matched += 1
                    if mc == ma + 2:
                        if (
                            (r0s <= ma < r0e and (ma & 1) == r0p)
                            or (r1s <= ma < r1e and (ma & 1) == r1p)
                            or (has_cs and ((ma << shift) | mc) in c_singles_set)
                        ):
                            matched += 1
                    elif has_cs and mc >= 0 and ((ma << shift) | mc) in c_singles_set:
                        matched += 1
                if mb >= 0:
                    if mc == mb + 1:
                        if (
                            r0s <= mb < r0e
                            or r1s <= mb < r1e
                            or (has_cs and ((mb << shift) | mc) in c_singles_set)
                        ):
                            matched += 1
                    elif has_cs and mc >= 0 and ((mb << shift) | mc) in c_singles_set:
                        matched += 1
                ma = mc
        for e in t_singles:
            ma = match_arr[e >> shift]
            if ma >= 0:
                mb = match_arr[e & mask]
                if mb >= 0:
                    diff = mb - ma
                    if (
                        (diff == 1 and (r0s <= ma < r0e or r1s <= ma < r1e))
                        or (
                            diff == 2
                            and (
                                (r0s <= ma < r0e and (ma & 1) == r0p)
                                or (r1s <= ma < r1e and (ma & 1) == r1p)
                            )
                        )
                        or (has_cs and ((ma << shift) | mb) in c_singles_set)
                    ):
                        matched += 1
        return matched

    if n_cr == 1:
        r0s, r0k = c_runs[0]
        r0e = r0s + (r0k << 1)
        r0p = r0s & 1
        for ts, tk in t_runs:
            te_end = ts + (tk << 1)
            ma = match_arr[ts]
            for bi in range(ts, te_end, 2):
                mb = match_arr[bi + 1]
                mc = match_arr[bi + 2]
                if ma >= 0:
                    if mb == ma + 1:
                        if r0s <= ma < r0e or (has_cs and ((ma << shift) | mb) in c_singles_set):
                            matched += 1
                    elif has_cs and mb >= 0 and ((ma << shift) | mb) in c_singles_set:
                        matched += 1
                    if mc == ma + 2:
                        if (r0s <= ma < r0e and (ma & 1) == r0p) or (
                            has_cs and ((ma << shift) | mc) in c_singles_set
                        ):
                            matched += 1
                    elif has_cs and mc >= 0 and ((ma << shift) | mc) in c_singles_set:
                        matched += 1
                if mb >= 0:
                    if mc == mb + 1:
                        if r0s <= mb < r0e or (has_cs and ((mb << shift) | mc) in c_singles_set):
                            matched += 1
                    elif has_cs and mc >= 0 and ((mb << shift) | mc) in c_singles_set:
                        matched += 1
                ma = mc
        for e in t_singles:
            ma = match_arr[e >> shift]
            if ma >= 0:
                mb = match_arr[e & mask]
                if mb >= 0:
                    diff = mb - ma
                    if (
                        (diff == 1 and r0s <= ma < r0e)
                        or (diff == 2 and r0s <= ma < r0e and (ma & 1) == r0p)
                        or (has_cs and ((ma << shift) | mb) in c_singles_set)
                    ):
                        matched += 1
        return matched

    # General fallback for >= 3 candidate diamond runs: expand and use O(1) hash lookup.
    te_exp = te.expand()
    ce_lookup = set(ce.expand())
    if all_matched:
        for e in te_exp:
            if ((match_arr[e >> shift] << shift) | match_arr[e & mask]) in ce_lookup:
                matched += 1
    else:
        for e in te_exp:
            ma = match_arr[e >> shift]
            if ma >= 0:
                mb = match_arr[e & mask]
                if mb >= 0 and ((ma << shift) | mb) in ce_lookup:
                    matched += 1
    return matched


def _chunk_info_x86_32(chunk: bytes) -> tuple[int, int | None, int, frozenset[int]]:
    """Decode length, relative jump target, terminator kind, and interior boundaries of *chunk*."""
    hit = _CHUNK_INFO_CACHE.get(chunk)
    if hit is not None:
        return hit
    fast_kind = _X86_FAST_KIND
    clen = len(chunk)
    p = 0
    bounds: list[int] = []
    last_p = 0
    while p < clen:
        if p:
            bounds.append(p)
        last_p = p
        k = fast_kind[chunk[p]]
        if k in {1, 2}:
            p += 1
        elif k in {3, 4, 5, 7}:
            p += 2
        elif k in {6, 9}:
            p += 3
        elif k in {8, 10}:
            p += 5
        else:
            p += 6
    tb0 = chunk[last_p]
    tk_last = fast_kind[tb0]
    rel_target: int | None
    if tk_last == 4:
        rel_target = _REL8_SIGNED[chunk[last_p + 1]]
        tkind = 1
    elif tk_last == 5:
        rel_target = _REL8_SIGNED[chunk[last_p + 1]]
        tkind = 2
    elif tk_last == 10:
        rel_target = int.from_bytes(chunk[last_p + 1 : last_p + 5], "little", signed=True)
        tkind = 2
    elif tk_last == 11:
        rel_target = int.from_bytes(chunk[last_p + 2 : last_p + 6], "little", signed=True)
        tkind = 1
    elif tk_last in {2, 9}:
        rel_target = None
        tkind = 3
    else:
        rel_target = None
        tkind = 0
    info = (clen, rel_target, tkind, frozenset(bounds))
    if len(_CHUNK_INFO_CACHE) >= _CHUNK_INFO_CACHE_MAX:
        _CHUNK_INFO_CACHE.clear()
    _CHUNK_INFO_CACHE[chunk] = info
    return info


def _super_chunk_info_x86_32(
    chunk: bytes,
) -> tuple[int, int | None, int, frozenset[int], int]:
    """Decode super-chunk geometry, returning ``split_off > 0`` for verified ``jcc +2`` diamonds."""
    hit = _SUPER_INFO_CACHE.get(chunk)
    if hit is not None:
        return hit
    fast_kind = _X86_FAST_KIND
    clen = len(chunk)
    p = 0
    split_off = 0
    while p < clen:
        k = fast_kind[chunk[p]]
        if k == 4 and p + 4 == clen and chunk[p + 1] == 2:
            # Verify the trailing 2 bytes are non-terminating instructions.
            k2 = fast_kind[chunk[p + 2]]
            if (k2 == 1 and fast_kind[chunk[p + 3]] == 1) or k2 in {3, 7}:
                split_off = p + 2
                break
        if k in {1, 2}:
            p += 1
        elif k in {3, 4, 5, 7}:
            p += 2
        elif k in {6, 9}:
            p += 3
        elif k in {8, 10}:
            p += 5
        else:
            p += 6
    if split_off:
        sinfo: tuple[int, int | None, int, frozenset[int], int] = (
            clen,
            None,
            0,
            frozenset(),
            split_off,
        )
    else:
        clen_i, rt_i, tk_i, bnds_i = _chunk_info_x86_32(chunk)
        sinfo = (clen_i, rt_i, tk_i, bnds_i, 0)
    if len(_SUPER_INFO_CACHE) >= _SUPER_INFO_CACHE_MAX:
        _SUPER_INFO_CACHE.clear()
    _SUPER_INFO_CACHE[chunk] = sinfo
    return sinfo


def _decode_fast_slice(chunk: bytes) -> list[str]:
    """Decode fast-path x86-32 bytes (validated by ``_X86_CHUNK_RE``) to mnemonics."""
    fast_kind = _X86_FAST_KIND
    fast_mnem = _X86_FAST_MNEM
    grp1 = _X86_GRP1_MNEM
    jcc_table = _X86_JCC_REL8
    out: list[str] = []
    append = out.append
    n = len(chunk)
    pos = 0
    while pos < n:
        b0 = chunk[pos]
        kind = fast_kind[b0]
        if kind in {1, 2}:
            append(fast_mnem[b0])
            pos += 1
        elif kind in {3, 4, 5, 7}:
            append(fast_mnem[b0])
            pos += 2
        elif kind == 6:
            append(grp1[(chunk[pos + 1] >> 3) & 7])
            pos += 3
        elif kind == 9:
            append("ret")
            pos += 3
        elif kind in {8, 10}:
            append(fast_mnem[b0])
            pos += 5
        else:  # kind == 11 (0F 8x rel32)
            append(jcc_table[chunk[pos + 1] - 0x80])
            pos += 6
    return out


def _blk_hist_x86_32(raw_blk: bytes) -> tuple[int, Any, tuple[dict[str, int], float]]:
    """Decode and hash a fast-path x86-32 block slice with bounded memoization."""
    hit = _BLK_HIST_CACHE.get(raw_blk)
    if hit is not None:
        return hit
    mnems = _decode_fast_slice(raw_blk)
    icnt = len(mnems)
    if icnt == 2:
        m0, m1 = mnems[0], mnems[1]
        hkey: Any = (m0, m1) if m0 <= m1 else (m1, m0)
        pair: tuple[dict[str, int], float] = (
            ({m0: 2}, 2.0) if m0 == m1 else ({m0: 1, m1: 1}, _SQRT2)
        )
    elif icnt == 1:
        m0 = mnems[0]
        hkey = m0
        pair = ({m0: 1}, 1.0)
    else:
        h: dict[str, int] = {}
        for m in mnems:
            h[m] = h.get(m, 0) + 1
        hkey = frozenset(h.items())
        pair = (h, math.sqrt(sum(v * v for v in h.values())))
    entry = (icnt, hkey, pair)
    if len(_BLK_HIST_CACHE) >= _BLK_HIST_CACHE_MAX:
        _BLK_HIST_CACHE.clear()
    _BLK_HIST_CACHE[raw_blk] = entry
    return entry


def _segment_fast_x86_32_sim(
    code: bytes,
    va: int,
    *,
    collect_group_of: bool,
    collect_members: bool,
    collect_sizes: bool,
    want_edge_set: bool = False,
) -> (
    tuple[
        int,
        int,
        list[int],
        list[tuple[dict[str, int], float]],
        list[list[int]],
        list[int],
        Any,
    ]
    | None
):
    """Regex-chunked x86-32 segmentation + histogram grouping for ``cfg_similarity``.

    Returns ``(n_blocks, total_insns, group_of, unique_hists, group_members, sizes, edges)``
    when all bytes in *code* are fast-path x86-32 instructions, or ``None`` to fall back
    to :func:`_segment_fast`.  When *want_edge_set* is True and the block count fits in
    ``_EDGE_MAX_BLOCKS``, *edges* is a ``set[int]`` of packed ``(src << _EDGE_SHIFT) | dst``
    entries; otherwise in the single-pass lane it may be a deduplicated ``list[int]`` of
    packed entries, or ``list[tuple[int, int]]`` in the fallback.
    """
    n = len(code)
    if n < 64:
        return None
    cinfo_get = _CHUNK_INFO_CACHE.get
    sinfo_get = _SUPER_INFO_CACHE.get
    bhist_get = _BLK_HIST_CACHE.get

    # Single-pass fast path for va == 0 with non-overlapping forward jumps:
    # avoids building raw_chunks, target_list, block_of_off, and jump_blocks.
    if va == 0 and (
        (collect_members and not collect_group_of and (want_edge_set or collect_sizes))
        or (collect_group_of and collect_sizes and not collect_members)
    ):
        super_iter = _X86_SUPER_RUN_RE.finditer(code)
        shift = _EDGE_SHIFT
        blk_cache_1: dict[bytes, tuple[int, int]] = {}
        blk_get_1 = blk_cache_1.get
        split_cache_1: dict[tuple[bytes, int], tuple[int, int, int, int]] = {}
        split_get_1 = split_cache_1.get
        key_to_grp_1: dict[Any, int] = {}
        unique_1: list[tuple[dict[str, int], float]] = []
        unique_app_1 = unique_1.append

        if collect_members:
            members_1: list[list[int]] = []
            members_app_1 = members_1.append
            member_appends_1: list[Callable[[int], None]] = []
            mapp_app_1 = member_appends_1.append
            group_sizes_1: list[int] = []
            gs_app_1 = group_sizes_1.append
            edge_list_1: list[int] = []
            el_app_1 = edge_list_1.append
            edge_runs_1: list[tuple[int, int]] = []
            er_app_1 = edge_runs_1.append
            run_edges_1 = 0

            def _reg_cand(raw_blk: bytes) -> tuple[int, int]:
                c = blk_get_1(raw_blk)
                if c is not None:
                    return c
                bentry = bhist_get(raw_blk)
                if bentry is None:
                    bentry = _blk_hist_x86_32(raw_blk)
                icnt, hkey, pair = bentry
                g_opt = key_to_grp_1.get(hkey)
                if g_opt is None:
                    gid = len(unique_1)
                    key_to_grp_1[hkey] = gid
                    unique_app_1(pair)
                    mlst: list[int] = []
                    members_app_1(mlst)
                    mapp_app_1(mlst.append)
                    if collect_sizes:
                        gs_app_1(icnt)
                else:
                    gid = g_opt
                res = (icnt, gid)
                blk_cache_1[raw_blk] = res
                return res

            pos1 = 0
            bi1 = 0
            total1 = 0
            last_c = b""
            prev_c = b""
            clen1 = 0
            rt1: int | None = None
            tk1 = 0
            bnds1: frozenset[int] = frozenset()
            soff1 = 0
            pclen1 = 0
            prt1: int | None = None
            ptk1 = 0
            pbnds1: frozenset[int] = frozenset()
            psoff1 = 0
            last_dc = b""
            d_ic = 0
            d_gm1: Any = None
            d_gm2: Any = None
            d_m1: list[int] = []
            d_m2: list[int] = []
            last_uc = b""
            prev_uc = b""
            last_ic = 0
            prev_ic = 0
            last_gm_app: Any = None
            prev_gm_app: Any = None
            last_sc = b""
            last_sr = -1
            sic1 = sg1 = sic2 = sg2 = 0
            gm1_app: Any = None
            gm2_app: Any = None
            p_bi = -1
            p_off = -1
            p_tk = 0
            carry = b""
            ok_1pass = True

            for m_sc in super_iter:
                base_ch = m_sc.group(1)
                if base_ch is None:
                    base_ch = m_sc.group(0)
                    run_rem = 1
                else:
                    run_rem = (m_sc.end() - m_sc.start()) // len(base_ch)
                while run_rem > 0:
                    if carry:
                        ch = carry + base_ch
                        carry = b""
                        rep_n = 1
                        run_rem -= 1
                    else:
                        ch = base_ch
                        rep_n = run_rem
                        run_rem = 0
                    if ch != last_c:
                        if ch == prev_c:
                            last_c, prev_c = prev_c, last_c
                            clen1, pclen1 = pclen1, clen1
                            rt1, prt1 = prt1, rt1
                            tk1, ptk1 = ptk1, tk1
                            bnds1, pbnds1 = pbnds1, bnds1
                            soff1, psoff1 = psoff1, soff1
                        else:
                            sinfo1 = sinfo_get(ch)
                            if sinfo1 is None:
                                sinfo1 = _super_chunk_info_x86_32(ch)
                            prev_c = last_c
                            pclen1, prt1, ptk1, pbnds1, psoff1 = (
                                clen1,
                                rt1,
                                tk1,
                                bnds1,
                                soff1,
                            )
                            clen1, rt1, tk1, bnds1, soff1 = sinfo1
                            last_c = ch
                    end1 = pos1 + clen1
                    if soff1:
                        if end1 < 10:
                            if p_bi >= 0 or end1 >= n:
                                ok_1pass = False
                                break
                            h0, g0 = _reg_cand(ch[:soff1])
                            member_appends_1[g0](bi1)
                            el_app_1((bi1 << shift) | (bi1 + 1))
                            total1 += h0
                            bi1 += 1
                            pos1 += soff1
                            carry = ch[soff1:]
                            if rep_n > 1:
                                run_rem += rep_n - 1
                            continue
                        if p_bi >= 0:
                            if p_off < end1:
                                rel1 = p_off - pos1
                                if rel1 == 0:
                                    el_app_1((p_bi << shift) | bi1)
                                elif rel1 == soff1:
                                    el_app_1((p_bi << shift) | (bi1 + 1))
                                    if p_tk == 1:
                                        el_app_1((p_bi << shift) | bi1)
                                elif rel1 < soff1 and rel1 not in _chunk_info_x86_32(ch[:soff1])[3]:
                                    if p_tk == 1:
                                        el_app_1((p_bi << shift) | bi1)
                                else:
                                    ok_1pass = False
                                    break
                                p_bi = -1
                            else:
                                ok_1pass = False
                                break
                        if ch != last_dc:
                            sk = (ch, soff1)
                            sc = split_get_1(sk)
                            if sc is None:
                                sic1, sg1 = _reg_cand(ch[:soff1])
                                sic2, sg2 = _reg_cand(ch[soff1:])
                                sc = (sic1, sg1, sic2, sg2)
                                split_cache_1[sk] = sc
                            else:
                                sic1, sg1, sic2, sg2 = sc
                            d_ic = sic1 + sic2
                            d_gm1 = member_appends_1[sg1]
                            d_gm2 = member_appends_1[sg2]
                            d_m1 = members_1[sg1]
                            d_m2 = members_1[sg2]
                            last_dc = ch
                        end_all = pos1 + rep_n * clen1
                        run_k = rep_n - 1 if end_all >= n else rep_n
                        if run_k > 1:
                            b_end = bi1 + (run_k << 1)
                            d_m1.extend(range(bi1, b_end, 2))
                            d_m2.extend(range(bi1 + 1, b_end, 2))
                            er_app_1((bi1, run_k))
                            run_edges_1 += run_k * 3
                            total1 += d_ic * run_k
                            bi1 = b_end
                            pos1 += run_k * clen1
                            if end_all >= n:
                                d_gm1(bi1)
                                d_gm2(bi1 + 1)
                                el_app_1((bi1 << shift) | (bi1 + 1))
                                total1 += d_ic
                                bi1 += 2
                                pos1 = end_all
                            continue
                        if rep_n == 1:
                            if end1 < n:
                                nxt_b = bi1 + 2
                                d_gm1(bi1)
                                d_gm2(bi1 + 1)
                                el_app_1((bi1 << shift) | (bi1 + 1))
                                el_app_1((bi1 << shift) | nxt_b)
                                el_app_1(((bi1 + 1) << shift) | nxt_b)
                            else:
                                d_gm1(bi1)
                                d_gm2(bi1 + 1)
                                el_app_1((bi1 << shift) | (bi1 + 1))
                            total1 += d_ic
                            bi1 += 2
                            pos1 = end1
                            continue
                        # rep_n == 2 and end_all >= n: one interior diamond + one terminal diamond
                        nxt_b = bi1 + 2
                        d_gm1(bi1)
                        d_gm2(bi1 + 1)
                        el_app_1((bi1 << shift) | (bi1 + 1))
                        el_app_1((bi1 << shift) | nxt_b)
                        el_app_1(((bi1 + 1) << shift) | nxt_b)
                        d_gm1(nxt_b)
                        d_gm2(nxt_b + 1)
                        el_app_1((nxt_b << shift) | (nxt_b + 1))
                        total1 += d_ic << 1
                        bi1 += 4
                        pos1 = end_all
                        continue
                    # Non-diamond chunk: process rep_n times.
                    if rt1 is not None and rt1 < 0:
                        ok_1pass = False
                        break
                    for _ in range(rep_n):
                        end1 = pos1 + clen1
                        if p_bi >= 0 and p_off < end1:
                            rel1 = p_off - pos1
                            if rel1 == 0:
                                el_app_1((p_bi << shift) | bi1)
                                p_bi = -1
                            elif rel1 in bnds1:
                                if ch != last_sc or rel1 != last_sr:
                                    sk = (ch, rel1)
                                    sc = split_get_1(sk)
                                    if sc is None:
                                        sic1, sg1 = _reg_cand(ch[:rel1])
                                        sic2, sg2 = _reg_cand(ch[rel1:])
                                        sc = (sic1, sg1, sic2, sg2)
                                        split_cache_1[sk] = sc
                                    else:
                                        sic1, sg1, sic2, sg2 = sc
                                    last_sc = ch
                                    last_sr = rel1
                                    gm1_app = member_appends_1[sg1]
                                    gm2_app = member_appends_1[sg2]
                                el_app_1((p_bi << shift) | (bi1 + 1))
                                if p_tk == 1:
                                    el_app_1((p_bi << shift) | bi1)
                                p_bi = -1
                                el_app_1((bi1 << shift) | (bi1 + 1))
                                gm1_app(bi1)
                                gm2_app(bi1 + 1)
                                total1 += sic1 + sic2
                                last_bi = bi1 + 1
                                bi1 += 2
                                if tk1:
                                    if tk1 != 3:
                                        if rt1 is not None:
                                            tgt = end1 + rt1
                                            if 10 <= tgt < n:
                                                p_bi = last_bi
                                                p_off = tgt
                                                p_tk = tk1
                                            elif tk1 == 1 and end1 < n:
                                                el_app_1((last_bi << shift) | bi1)
                                        elif tk1 == 1 and end1 < n:
                                            el_app_1((last_bi << shift) | bi1)
                                elif end1 < n:
                                    el_app_1((last_bi << shift) | bi1)
                                pos1 = end1
                                continue
                            else:
                                if p_tk == 1:
                                    el_app_1((p_bi << shift) | bi1)
                                p_bi = -1

                        if ch != last_uc:
                            if ch == prev_uc:
                                last_uc, prev_uc = prev_uc, last_uc
                                last_ic, prev_ic = prev_ic, last_ic
                                last_gm_app, prev_gm_app = prev_gm_app, last_gm_app
                            else:
                                c_hit = blk_get_1(ch)
                                if c_hit is None:
                                    c_hit = _reg_cand(ch)
                                prev_uc, prev_ic, prev_gm_app = last_uc, last_ic, last_gm_app
                                last_ic, last_g = c_hit
                                last_gm_app = member_appends_1[last_g]
                                last_uc = ch
                        last_gm_app(bi1)
                        total1 += last_ic
                        last_bi = bi1
                        bi1 += 1
                        if tk1:
                            if tk1 != 3:
                                if rt1 is not None:
                                    tgt = end1 + rt1
                                    if 10 <= tgt < n:
                                        if p_bi >= 0:
                                            ok_1pass = False
                                            break
                                        p_bi = last_bi
                                        p_off = tgt
                                        p_tk = tk1
                                    elif tk1 == 1 and end1 < n:
                                        el_app_1((last_bi << shift) | bi1)
                                elif tk1 == 1 and end1 < n:
                                    el_app_1((last_bi << shift) | bi1)
                        elif end1 < n:
                            el_app_1((last_bi << shift) | bi1)
                        pos1 = end1
                    if not ok_1pass:
                        break
                if not ok_1pass:
                    break

            if ok_1pass and p_bi < 0:
                if pos1 != n or bi1 >= _EDGE_MAX_BLOCKS:
                    return None
                edges_out_1: Any = (
                    _PackedEdgeRuns(edge_list_1, edge_runs_1, len(edge_list_1) + run_edges_1)
                    if edge_runs_1
                    else edge_list_1
                )
                return bi1, total1, [], unique_1, members_1, group_sizes_1, edges_out_1
        else:
            group_of_1: list[int] = []
            sizes_1: list[int] = []
            edge_list_1 = []
            el_app_1 = edge_list_1.append
            go_app_1 = group_of_1.append
            sz_app_1 = sizes_1.append
            edge_runs_1 = []
            er_app_1 = edge_runs_1.append
            run_edges_1 = 0

            def _reg_tgt(raw_blk: bytes) -> tuple[int, int]:
                c = blk_get_1(raw_blk)
                if c is not None:
                    return c
                bentry = bhist_get(raw_blk)
                if bentry is None:
                    bentry = _blk_hist_x86_32(raw_blk)
                icnt, hkey, pair = bentry
                g_opt = key_to_grp_1.get(hkey)
                if g_opt is None:
                    gid = len(unique_1)
                    key_to_grp_1[hkey] = gid
                    unique_app_1(pair)
                else:
                    gid = g_opt
                res = (icnt, gid)
                blk_cache_1[raw_blk] = res
                return res

            pos1 = 0
            bi1 = 0
            total1 = 0
            last_c = b""
            prev_c = b""
            clen1 = 0
            rt1 = None
            tk1 = 0
            bnds1 = frozenset()
            soff1 = 0
            pclen1 = 0
            prt1 = None
            ptk1 = 0
            pbnds1 = frozenset()
            psoff1 = 0
            last_dc = b""
            d_ic1 = d_g1 = d_ic2 = d_g2 = d_sum = 0
            last_uc = b""
            prev_uc = b""
            last_ic = 0
            prev_ic = 0
            last_g = -1
            prev_g = -1
            last_sc = b""
            last_sr = -1
            sic1 = sg1 = sic2 = sg2 = 0
            p_bi = -1
            p_off = -1
            p_tk = 0
            carry = b""
            ok_1pass = True

            go_extend = group_of_1.extend
            sz_extend = sizes_1.extend
            d_gs: tuple[int, int] = (0, 0)
            d_szs: tuple[int, int] = (0, 0)
            for m_sc in super_iter:
                base_ch = m_sc.group(1)
                if base_ch is None:
                    base_ch = m_sc.group(0)
                    run_rem = 1
                else:
                    run_rem = (m_sc.end() - m_sc.start()) // len(base_ch)
                while run_rem > 0:
                    if carry:
                        ch = carry + base_ch
                        carry = b""
                        rep_n = 1
                        run_rem -= 1
                    else:
                        ch = base_ch
                        rep_n = run_rem
                        run_rem = 0
                    if ch != last_c:
                        if ch == prev_c:
                            last_c, prev_c = prev_c, last_c
                            clen1, pclen1 = pclen1, clen1
                            rt1, prt1 = prt1, rt1
                            tk1, ptk1 = ptk1, tk1
                            bnds1, pbnds1 = pbnds1, bnds1
                            soff1, psoff1 = psoff1, soff1
                        else:
                            sinfo1 = sinfo_get(ch)
                            if sinfo1 is None:
                                sinfo1 = _super_chunk_info_x86_32(ch)
                            prev_c = last_c
                            pclen1, prt1, ptk1, pbnds1, psoff1 = (
                                clen1,
                                rt1,
                                tk1,
                                bnds1,
                                soff1,
                            )
                            clen1, rt1, tk1, bnds1, soff1 = sinfo1
                            last_c = ch
                    end1 = pos1 + clen1
                    if soff1:
                        if end1 < 10:
                            if p_bi >= 0 or end1 >= n:
                                ok_1pass = False
                                break
                            h0, g0 = _reg_tgt(ch[:soff1])
                            go_app_1(g0)
                            sz_app_1(h0)
                            el_app_1((bi1 << shift) | (bi1 + 1))
                            total1 += h0
                            bi1 += 1
                            pos1 += soff1
                            carry = ch[soff1:]
                            if rep_n > 1:
                                run_rem += rep_n - 1
                            continue
                        if p_bi >= 0:
                            if p_off < end1:
                                rel1 = p_off - pos1
                                if rel1 == 0:
                                    el_app_1((p_bi << shift) | bi1)
                                elif rel1 == soff1:
                                    el_app_1((p_bi << shift) | (bi1 + 1))
                                    if p_tk == 1:
                                        el_app_1((p_bi << shift) | bi1)
                                elif rel1 < soff1 and rel1 not in _chunk_info_x86_32(ch[:soff1])[3]:
                                    if p_tk == 1:
                                        el_app_1((p_bi << shift) | bi1)
                                else:
                                    ok_1pass = False
                                    break
                                p_bi = -1
                            else:
                                ok_1pass = False
                                break
                        if ch != last_dc:
                            sk = (ch, soff1)
                            sc = split_get_1(sk)
                            if sc is None:
                                d_ic1, d_g1 = _reg_tgt(ch[:soff1])
                                d_ic2, d_g2 = _reg_tgt(ch[soff1:])
                                sc = (d_ic1, d_g1, d_ic2, d_g2)
                                split_cache_1[sk] = sc
                            else:
                                d_ic1, d_g1, d_ic2, d_g2 = sc
                            d_sum = d_ic1 + d_ic2
                            d_gs = (d_g1, d_g2)
                            d_szs = (d_ic1, d_ic2)
                            last_dc = ch
                        end_all = pos1 + rep_n * clen1
                        run_k = rep_n - 1 if end_all >= n else rep_n
                        if run_k > 1:
                            b_end = bi1 + (run_k << 1)
                            go_extend(d_gs * run_k)
                            sz_extend(d_szs * run_k)
                            er_app_1((bi1, run_k))
                            run_edges_1 += run_k * 3
                            total1 += d_sum * run_k
                            bi1 = b_end
                            pos1 += run_k * clen1
                            if end_all >= n:
                                go_app_1(d_g1)
                                go_app_1(d_g2)
                                sz_app_1(d_ic1)
                                sz_app_1(d_ic2)
                                el_app_1((bi1 << shift) | (bi1 + 1))
                                total1 += d_sum
                                bi1 += 2
                                pos1 = end_all
                            continue
                        if rep_n == 1:
                            if end1 < n:
                                nxt_b = bi1 + 2
                                go_app_1(d_g1)
                                go_app_1(d_g2)
                                sz_app_1(d_ic1)
                                sz_app_1(d_ic2)
                                el_app_1((bi1 << shift) | (bi1 + 1))
                                el_app_1((bi1 << shift) | nxt_b)
                                el_app_1(((bi1 + 1) << shift) | nxt_b)
                            else:
                                go_app_1(d_g1)
                                go_app_1(d_g2)
                                sz_app_1(d_ic1)
                                sz_app_1(d_ic2)
                                el_app_1((bi1 << shift) | (bi1 + 1))
                            total1 += d_sum
                            bi1 += 2
                            pos1 = end1
                            continue
                        nxt_b = bi1 + 2
                        go_app_1(d_g1)
                        go_app_1(d_g2)
                        go_app_1(d_g1)
                        go_app_1(d_g2)
                        sz_app_1(d_ic1)
                        sz_app_1(d_ic2)
                        sz_app_1(d_ic1)
                        sz_app_1(d_ic2)
                        el_app_1((bi1 << shift) | (bi1 + 1))
                        el_app_1((bi1 << shift) | nxt_b)
                        el_app_1(((bi1 + 1) << shift) | nxt_b)
                        el_app_1((nxt_b << shift) | (nxt_b + 1))
                        total1 += d_sum << 1
                        bi1 += 4
                        pos1 = end_all
                        continue
                    if rt1 is not None and rt1 < 0:
                        ok_1pass = False
                        break
                    for _ in range(rep_n):
                        end1 = pos1 + clen1
                        if p_bi >= 0 and p_off < end1:
                            rel1 = p_off - pos1
                            if rel1 == 0:
                                el_app_1((p_bi << shift) | bi1)
                                p_bi = -1
                            elif rel1 in bnds1:
                                if ch != last_sc or rel1 != last_sr:
                                    sk = (ch, rel1)
                                    sc = split_get_1(sk)
                                    if sc is None:
                                        sic1, sg1 = _reg_tgt(ch[:rel1])
                                        sic2, sg2 = _reg_tgt(ch[rel1:])
                                        sc = (sic1, sg1, sic2, sg2)
                                        split_cache_1[sk] = sc
                                    else:
                                        sic1, sg1, sic2, sg2 = sc
                                    last_sc = ch
                                    last_sr = rel1
                                el_app_1((p_bi << shift) | (bi1 + 1))
                                if p_tk == 1:
                                    el_app_1((p_bi << shift) | bi1)
                                p_bi = -1
                                el_app_1((bi1 << shift) | (bi1 + 1))
                                go_app_1(sg1)
                                go_app_1(sg2)
                                sz_app_1(sic1)
                                sz_app_1(sic2)
                                total1 += sic1 + sic2
                                last_bi = bi1 + 1
                                bi1 += 2
                                if tk1:
                                    if tk1 != 3:
                                        if rt1 is not None:
                                            tgt = end1 + rt1
                                            if 10 <= tgt < n:
                                                p_bi = last_bi
                                                p_off = tgt
                                                p_tk = tk1
                                            elif tk1 == 1 and end1 < n:
                                                el_app_1((last_bi << shift) | bi1)
                                        elif tk1 == 1 and end1 < n:
                                            el_app_1((last_bi << shift) | bi1)
                                elif end1 < n:
                                    el_app_1((last_bi << shift) | bi1)
                                pos1 = end1
                                continue
                            else:
                                if p_tk == 1:
                                    el_app_1((p_bi << shift) | bi1)
                                p_bi = -1

                        if ch != last_uc:
                            if ch == prev_uc:
                                last_uc, prev_uc = prev_uc, last_uc
                                last_ic, prev_ic = prev_ic, last_ic
                                last_g, prev_g = prev_g, last_g
                            else:
                                c_hit = blk_get_1(ch)
                                if c_hit is None:
                                    c_hit = _reg_tgt(ch)
                                prev_uc, prev_ic, prev_g = last_uc, last_ic, last_g
                                last_ic, last_g = c_hit
                                last_uc = ch
                        go_app_1(last_g)
                        sz_app_1(last_ic)
                        total1 += last_ic
                        last_bi = bi1
                        bi1 += 1
                        if tk1:
                            if tk1 != 3:
                                if rt1 is not None:
                                    tgt = end1 + rt1
                                    if 10 <= tgt < n:
                                        if p_bi >= 0:
                                            ok_1pass = False
                                            break
                                        p_bi = last_bi
                                        p_off = tgt
                                        p_tk = tk1
                                    elif tk1 == 1 and end1 < n:
                                        el_app_1((last_bi << shift) | bi1)
                                elif tk1 == 1 and end1 < n:
                                    el_app_1((last_bi << shift) | bi1)
                        elif end1 < n:
                            el_app_1((last_bi << shift) | bi1)
                        pos1 = end1
                    if not ok_1pass:
                        break
                if not ok_1pass:
                    break

            if ok_1pass and p_bi < 0:
                if pos1 != n or bi1 >= _EDGE_MAX_BLOCKS:
                    return None
                edges_out_1 = (
                    _PackedEdgeRuns(edge_list_1, edge_runs_1, len(edge_list_1) + run_edges_1)
                    if edge_runs_1
                    else edge_list_1
                )
                return bi1, total1, group_of_1, unique_1, [], sizes_1, edges_out_1

    chunks = _X86_CHUNK_RE.findall(code)
    raw_chunks: list[tuple[int, int, bytes, int | None, int, frozenset[int]]] = []
    raw_append = raw_chunks.append
    target_list: list[int] = []
    tlist_append = target_list.append
    last_tgt = -1
    targets_sorted = True
    pos = 0
    last_ch1 = b""
    clen = 0
    rel_target: int | None = None
    tkind = 0
    bounds: frozenset[int] = frozenset()
    va_zero = va == 0
    for ch in chunks:
        if ch != last_ch1:
            info = cinfo_get(ch)
            if info is None:
                info = _chunk_info_x86_32(ch)
            clen, rel_target, tkind, bounds = info
            last_ch1 = ch
        end_pos = pos + clen
        if rel_target is not None:
            if va_zero:
                tva = end_pos + rel_target
                if tva < 0:
                    tva &= 0xFFFFFFFF
                if 10 <= tva < n:
                    t_off: int | None = tva
                    if tva > last_tgt:
                        tlist_append(tva)
                        last_tgt = tva
                    elif tva < last_tgt:
                        targets_sorted = False
                        tlist_append(tva)
                else:
                    t_off = tva if tva >= 10 else None
            else:
                tva = (va + end_pos + rel_target) & 0xFFFFFFFF
                t_off = (tva - va) if tva >= 10 else None
                if t_off is not None and 0 <= t_off < n:
                    if t_off > last_tgt:
                        tlist_append(t_off)
                        last_tgt = t_off
                    elif t_off < last_tgt:
                        targets_sorted = False
                        tlist_append(t_off)
        else:
            t_off = None
        raw_append((pos, end_pos, ch, t_off, tkind, bounds))
        pos = end_pos

    if pos != n:
        return None

    sorted_targets = target_list if targets_sorted else sorted(set(target_list))
    n_targets = len(sorted_targets)
    tp = 0

    blk_cache: dict[bytes, tuple[int, int]] = {}
    blk_cache_get = blk_cache.get
    split_cache: dict[tuple[bytes, int], tuple[int, int, int, int]] = {}
    split_cache_get = split_cache.get
    key_to_group: dict[Any, int] = {}
    unique_hists: list[tuple[dict[str, int], float]] = []
    group_of: list[int] = []
    group_members: list[list[int]] = []
    sizes: list[int] = []
    block_of_off: dict[int, int] = {}
    jump_blocks: list[tuple[int, int | None, int]] = []

    jump_append = jump_blocks.append
    total_insns = 0
    bi = 0

    def _register_slice(raw_blk: bytes) -> tuple[int, int]:
        cached = blk_cache_get(raw_blk)
        if cached is not None:
            return cached
        bentry = bhist_get(raw_blk)
        if bentry is None:
            bentry = _blk_hist_x86_32(raw_blk)
        icnt, hkey, pair = bentry
        gid_opt = key_to_group.get(hkey)
        if gid_opt is None:
            gid = len(unique_hists)
            key_to_group[hkey] = gid
            unique_hists.append(pair)
            if collect_members:
                group_members.append([])
        else:
            gid = gid_opt
        res = (icnt, gid)
        blk_cache[raw_blk] = res
        return res

    last_s_ch = b""
    last_s_rel = -1
    ic1 = g1 = ic2 = g2 = 0

    if collect_members and not collect_group_of and not collect_sizes and want_edge_set:
        # Specialized candidate lane: populates group_members + packed-int edge_set directly.
        shift = _EDGE_SHIFT
        edge_set: set[int] = set()
        es_add = edge_set.add
        gm1_append: Any = None
        gm2_append: Any = None
        pending_bi = -1
        pending_t_off: int | None = None
        pending_tkind = 0
        for c_start, c_end, ch, t_off, tkind, bounds in raw_chunks:
            while tp < n_targets and sorted_targets[tp] < c_start:
                tp += 1
            start_is_tgt = tp < n_targets and sorted_targets[tp] == c_start
            if start_is_tgt:
                tp += 1
            if tp < n_targets and sorted_targets[tp] < c_end:
                rel1 = sorted_targets[tp] - c_start
                tp += 1
                if (tp >= n_targets or sorted_targets[tp] >= c_end) and rel1 in bounds:
                    if ch != last_s_ch or rel1 != last_s_rel:
                        skey = (ch, rel1)
                        scached = split_cache_get(skey)
                        if scached is None:
                            ic1, g1 = _register_slice(ch[:rel1])
                            ic2, g2 = _register_slice(ch[rel1:])
                            scached = (ic1, g1, ic2, g2)
                            split_cache[skey] = scached
                        else:
                            ic1, g1, ic2, g2 = scached
                        last_s_ch = ch
                        last_s_rel = rel1
                        gm1_append = group_members[g1].append
                        gm2_append = group_members[g2].append
                    resolved_rel1 = False
                    if pending_bi >= 0:
                        if pending_t_off == c_start + rel1:
                            es_add((pending_bi << shift) | (bi + 1))
                            if pending_tkind == 1:
                                es_add((pending_bi << shift) | bi)
                            resolved_rel1 = True
                        elif pending_t_off == c_start:
                            es_add((pending_bi << shift) | bi)
                        else:
                            jump_append((pending_bi, pending_t_off, pending_tkind))
                        pending_bi = -1
                    if start_is_tgt:
                        block_of_off[c_start] = bi
                    es_add((bi << shift) | (bi + 1))
                    gm1_append(bi)
                    bi += 1
                    if not (targets_sorted and resolved_rel1):
                        block_of_off[c_start + rel1] = bi
                    if tkind in {1, 2} and t_off is not None:
                        pending_bi = bi
                        pending_t_off = t_off
                        pending_tkind = tkind
                    elif tkind in {0, 1, 2}:
                        jump_append((bi, t_off, tkind))
                    gm2_append(bi)
                    total_insns += ic1 + ic2
                    bi += 1
                    continue
                if pending_bi >= 0:
                    jump_append((pending_bi, pending_t_off, pending_tkind))
                    pending_bi = -1
                prev_rel = 0
                if rel1 in bounds:
                    sub = ch[:rel1]
                    if start_is_tgt:
                        block_of_off[c_start] = bi
                        start_is_tgt = False
                    es_add((bi << shift) | (bi + 1))
                    cached = blk_cache_get(sub)
                    if cached is None:
                        cached = _register_slice(sub)
                    icnt, gid = cached
                    group_members[gid].append(bi)
                    total_insns += icnt
                    bi += 1
                    prev_rel = rel1
                while tp < n_targets and sorted_targets[tp] < c_end:
                    rel = sorted_targets[tp] - c_start
                    tp += 1
                    if rel in bounds:
                        sub = ch[prev_rel:rel]
                        if prev_rel or start_is_tgt:
                            block_of_off[c_start + prev_rel] = bi
                            start_is_tgt = False
                        es_add((bi << shift) | (bi + 1))
                        cached = blk_cache_get(sub)
                        if cached is None:
                            cached = _register_slice(sub)
                        icnt, gid = cached
                        group_members[gid].append(bi)
                        total_insns += icnt
                        bi += 1
                        prev_rel = rel
                if prev_rel:
                    ch = ch[prev_rel:]
                    c_start += prev_rel
                    start_is_tgt = True
            elif pending_bi >= 0:
                if pending_t_off == c_start:
                    es_add((pending_bi << shift) | bi)
                else:
                    jump_append((pending_bi, pending_t_off, pending_tkind))
                pending_bi = -1
            if start_is_tgt:
                block_of_off[c_start] = bi
            if tkind in {1, 2} and t_off is not None:
                pending_bi = bi
                pending_t_off = t_off
                pending_tkind = tkind
            elif tkind in {0, 1, 2}:
                jump_append((bi, t_off, tkind))
            cached = blk_cache_get(ch)
            if cached is None:
                cached = _register_slice(ch)
            icnt, gid = cached
            group_members[gid].append(bi)
            total_insns += icnt
            bi += 1

        if pending_bi >= 0:
            jump_append((pending_bi, pending_t_off, pending_tkind))
        n_blocks = bi
        last_block = n_blocks - 1
        bo_get = block_of_off.get
        if n_blocks < _EDGE_MAX_BLOCKS:
            for b_idx, t_off, tkind in jump_blocks:
                if tkind == 1:
                    tgt_blk = -1
                    if t_off is not None:
                        tb_opt = bo_get(t_off)
                        if tb_opt is not None:
                            tgt_blk = tb_opt
                            es_add((b_idx << shift) | tgt_blk)
                    if b_idx < last_block and tgt_blk != b_idx + 1:
                        es_add((b_idx << shift) | (b_idx + 1))
                elif tkind == 2:
                    if t_off is not None:
                        tb_opt = bo_get(t_off)
                        if tb_opt is not None:
                            es_add((b_idx << shift) | tb_opt)
                elif b_idx < last_block:
                    es_add((b_idx << shift) | (b_idx + 1))
            return n_blocks, total_insns, group_of, unique_hists, group_members, sizes, edge_set
        return None

    # Specialized target lane (collect_group_of=True, collect_sizes=True, collect_members=False).
    group_of_append = group_of.append
    sizes_append = sizes.append
    shift = _EDGE_SHIFT
    t_edge_set: set[int] = set()
    ts_add = t_edge_set.add
    pending_bi = -1
    pending_t_off = None
    pending_tkind = 0
    for c_start, c_end, ch, t_off, tkind, bounds in raw_chunks:
        while tp < n_targets and sorted_targets[tp] < c_start:
            tp += 1
        start_is_tgt = tp < n_targets and sorted_targets[tp] == c_start
        if start_is_tgt:
            tp += 1
        if tp < n_targets and sorted_targets[tp] < c_end:
            rel1 = sorted_targets[tp] - c_start
            tp += 1
            if (tp >= n_targets or sorted_targets[tp] >= c_end) and rel1 in bounds:
                if ch != last_s_ch or rel1 != last_s_rel:
                    skey = (ch, rel1)
                    scached = split_cache_get(skey)
                    if scached is None:
                        ic1, g1 = _register_slice(ch[:rel1])
                        ic2, g2 = _register_slice(ch[rel1:])
                        scached = (ic1, g1, ic2, g2)
                        split_cache[skey] = scached
                    else:
                        ic1, g1, ic2, g2 = scached
                    last_s_ch = ch
                    last_s_rel = rel1
                resolved_rel1 = False
                if pending_bi >= 0:
                    if pending_t_off == c_start + rel1:
                        ts_add((pending_bi << shift) | (bi + 1))
                        if pending_tkind == 1:
                            ts_add((pending_bi << shift) | bi)
                        resolved_rel1 = True
                    elif pending_t_off == c_start:
                        ts_add((pending_bi << shift) | bi)
                    else:
                        jump_append((pending_bi, pending_t_off, pending_tkind))
                    pending_bi = -1
                if start_is_tgt:
                    block_of_off[c_start] = bi
                ts_add((bi << shift) | (bi + 1))
                group_of_append(g1)
                sizes_append(ic1)
                bi += 1
                if not (targets_sorted and resolved_rel1):
                    block_of_off[c_start + rel1] = bi
                if tkind in {1, 2} and t_off is not None:
                    pending_bi = bi
                    pending_t_off = t_off
                    pending_tkind = tkind
                elif tkind in {0, 1, 2}:
                    jump_append((bi, t_off, tkind))
                group_of_append(g2)
                sizes_append(ic2)
                total_insns += ic1 + ic2
                bi += 1
                continue
            if pending_bi >= 0:
                jump_append((pending_bi, pending_t_off, pending_tkind))
                pending_bi = -1
            prev_rel = 0
            if rel1 in bounds:
                sub = ch[:rel1]
                if start_is_tgt:
                    block_of_off[c_start] = bi
                    start_is_tgt = False
                ts_add((bi << shift) | (bi + 1))
                cached = blk_cache_get(sub)
                if cached is None:
                    cached = _register_slice(sub)
                icnt, gid = cached
                group_of_append(gid)
                sizes_append(icnt)
                total_insns += icnt
                bi += 1
                prev_rel = rel1
            while tp < n_targets and sorted_targets[tp] < c_end:
                rel = sorted_targets[tp] - c_start
                tp += 1
                if rel in bounds:
                    sub = ch[prev_rel:rel]
                    if prev_rel or start_is_tgt:
                        block_of_off[c_start + prev_rel] = bi
                        start_is_tgt = False
                    ts_add((bi << shift) | (bi + 1))
                    cached = blk_cache_get(sub)
                    if cached is None:
                        cached = _register_slice(sub)
                    icnt, gid = cached
                    group_of_append(gid)
                    sizes_append(icnt)
                    total_insns += icnt
                    bi += 1
                    prev_rel = rel
            if prev_rel:
                ch = ch[prev_rel:]
                c_start += prev_rel
                start_is_tgt = True
        elif pending_bi >= 0:
            if pending_t_off == c_start:
                ts_add((pending_bi << shift) | bi)
            else:
                jump_append((pending_bi, pending_t_off, pending_tkind))
            pending_bi = -1
        if start_is_tgt:
            block_of_off[c_start] = bi
        if tkind in {1, 2} and t_off is not None:
            pending_bi = bi
            pending_t_off = t_off
            pending_tkind = tkind
        elif tkind in {0, 1, 2}:
            jump_append((bi, t_off, tkind))
        cached = blk_cache_get(ch)
        if cached is None:
            cached = _register_slice(ch)
        icnt, gid = cached
        group_of_append(gid)
        sizes_append(icnt)
        total_insns += icnt
        bi += 1

    if pending_bi >= 0:
        jump_append((pending_bi, pending_t_off, pending_tkind))
    n_blocks = bi
    if n_blocks >= _EDGE_MAX_BLOCKS:
        return None
    last_block = n_blocks - 1
    bo_get = block_of_off.get
    for b_idx, t_off, tkind in jump_blocks:
        if tkind == 1:
            tgt_blk = -1
            if t_off is not None:
                tb_opt = bo_get(t_off)
                if tb_opt is not None:
                    tgt_blk = tb_opt
                    ts_add((b_idx << shift) | tgt_blk)
            if b_idx < last_block and tgt_blk != b_idx + 1:
                ts_add((b_idx << shift) | (b_idx + 1))
        elif tkind == 2:
            if t_off is not None:
                tb_opt = bo_get(t_off)
                if tb_opt is not None:
                    ts_add((b_idx << shift) | tb_opt)
        elif b_idx < last_block:
            ts_add((b_idx << shift) | (b_idx + 1))
    return n_blocks, total_insns, group_of, unique_hists, group_members, sizes, t_edge_set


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


def _segment_fast(
    code: bytes,
    va: int,
    cs_mode: int,
    cs_arch: int,
) -> tuple[list[int], list[str], list[int], list[int], list[tuple[int, int]]]:
    """Direct basic-block and deduplicated-edge segmentation for ``build_cfg`` / ``cfg_similarity``.

    Returns ``(offs, mnems, starts, ends, edges)`` without materializing per-block
    mnemonic slices so ``cfg_similarity`` can aggregate histograms directly over
    ``mnems[s:e]`` ranges.
    """
    n = len(code)
    if not n:
        return [], [], [], [], []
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
        fast_kind = _X86_FAST_KIND
        fast_mnem = _X86_FAST_MNEM
        jcc_table = _X86_JCC_REL8
        grp1 = _X86_GRP1_MNEM
        md: Any = None
        mv: memoryview | None = None
        pos = 0
        idx = 0
        consecutive_fallbacks = 0
        while pos < n:
            b0 = code[pos]
            kind = fast_kind[b0]
            if kind == 1:
                offs_append(pos)
                mnems_append(fast_mnem[b0])
                idx += 1
                pos += 1
                consecutive_fallbacks = 0
                continue
            if kind == 3:
                if pos + 2 <= n and code[pos + 1] >= 0xC0:
                    offs_append(pos)
                    mnems_append(fast_mnem[b0])
                    idx += 1
                    pos += 2
                    consecutive_fallbacks = 0
                    continue
            elif kind == 4:
                if pos + 2 <= n:
                    rel8 = code[pos + 1]
                    offs_append(pos)
                    mnems_append(fast_mnem[b0])
                    target_va = (va + pos + 2 + (rel8 if rel8 < 128 else rel8 - 256)) & 0xFFFFFFFF
                    if target_va >= 10:
                        pending_append((idx, target_va - va))
                    idx += 1
                    leaders_add(idx)
                    pos += 2
                    consecutive_fallbacks = 0
                    continue
            elif kind == 2:
                offs_append(pos)
                mnems_append(fast_mnem[b0])
                idx += 1
                leaders_add(idx)
                pos += 1
                consecutive_fallbacks = 0
                continue
            elif kind == 6:
                if pos + 3 <= n and code[pos + 1] >= 0xC0:
                    offs_append(pos)
                    mnems_append(grp1[(code[pos + 1] >> 3) & 7])
                    idx += 1
                    pos += 3
                    consecutive_fallbacks = 0
                    continue
            elif kind == 8:
                if pos + 5 <= n:
                    offs_append(pos)
                    mnems_append(fast_mnem[b0])
                    idx += 1
                    pos += 5
                    consecutive_fallbacks = 0
                    continue
            elif kind == 5:
                if pos + 2 <= n:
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
            elif kind == 7:
                if pos + 2 <= n:
                    offs_append(pos)
                    mnems_append("push")
                    idx += 1
                    pos += 2
                    consecutive_fallbacks = 0
                    continue
            elif kind == 9:
                if pos + 3 <= n:
                    offs_append(pos)
                    mnems_append("ret")
                    idx += 1
                    leaders_add(idx)
                    pos += 3
                    consecutive_fallbacks = 0
                    continue
            elif kind == 10:
                if pos + 5 <= n:
                    offs_append(pos)
                    mnems_append("jmp")
                    if mv is None:
                        mv = memoryview(code)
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
            elif kind == 11 and pos + 6 <= n and 0x80 <= code[pos + 1] <= 0x8F:
                offs_append(pos)
                mnems_append(jcc_table[code[pos + 1] - 0x80])
                if mv is None:
                    mv = memoryview(code)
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
            if mv is None:
                mv = memoryview(code)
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
        return [], [], [], [], []
    jump_targets: dict[int, int] = {}
    if pending_jumps:
        index_of_offset = dict(zip(offs, range(n_insns), strict=True))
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
    block_of_index = dict(zip(starts, range(n_blocks), strict=True))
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
    return offs, mnems, starts, ends, edges


def _segment_from_insns(
    insns: Any,
    va: int,
) -> tuple[list[int], list[str], list[int], list[int], list[tuple[int, int]]]:
    """Direct basic-block and edge segmentation from pre-disassembled ``Insn`` records.

    Matches :func:`_segment_fast` semantics without calling Capstone.
    """
    n_insns = len(insns)
    if not n_insns:
        return [], [], [], [], []
    cond_jumps = _COND_JUMPS
    end_mnems = _BLOCK_END_MNEMONICS
    offs: list[int] = []
    mnems: list[str] = []
    offs_append = offs.append
    mnems_append = mnems.append
    leaders: set[int] = {0}
    leaders_add = leaders.add
    pending_jumps: list[tuple[int, int]] = []
    pending_append = pending_jumps.append
    for idx, insn in enumerate(insns):
        mnem = insn.mnemonic
        offs_append(insn.va - va)
        mnems_append(mnem)
        if mnem in cond_jumps or mnem == "jmp":
            tgt = _parse_direct_target_off(insn.op_str, va)
            if tgt is not None:
                pending_append((idx, tgt))
            leaders_add(idx + 1)
        elif mnem in end_mnems:
            leaders_add(idx + 1)
    jump_targets: dict[int, int] = {}
    if pending_jumps:
        index_of_offset = dict(zip(offs, range(n_insns), strict=True))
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
    block_of_index = dict(zip(starts, range(n_blocks), strict=True))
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
    return offs, mnems, starts, ends, edges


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
    offs, mnems, starts, ends, edges = _segment_fast(code, va, cs_mode, cs_arch)
    blocks = [(offs[s], e - s, mnems[s:e]) for s, e in zip(starts, ends, strict=True)]
    return {"blocks": blocks, "edges": edges}


_DEFAULT_BUILD_CFG = build_cfg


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
    # Indexed indirect jumps use the x86 FF opcode, including prefixed forms.
    # Without it, no decoded instruction can address a jump table.
    if cs_mode != capstone.CS_MODE_32 or b"\xff" not in code:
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

    dispatches = [
        (i, insn, operand)
        for i, insn in enumerate(insns)
        if insn.mnemonic == "jmp"
        and (operand := dispatch_operand(insn.op_str, _TABLE_ENTRY_WIDTH)) is not None
    ]
    if not dispatches:
        return {}, []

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
    for i, insn, (index_reg, table_va) in dispatches:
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


_SQRT2 = 1.4142135623730951


def _group_unique_hists_ranges(
    starts: list[int],
    ends: list[int],
    mnems: list[str],
    *,
    collect_group_of: bool = True,
    collect_members: bool = True,
    collect_sizes: bool = False,
) -> tuple[list[int], list[tuple[dict[str, int], float]], list[list[int]], list[int]]:
    """Deduplicate blocks over ``mnems[s:e]`` ranges without slicing per-block lists."""
    key_to_group: dict[Any, int] = {}
    group_of: list[int] = []
    unique_hists: list[tuple[dict[str, int], float]] = []
    group_members: list[list[int]] = []
    sizes: list[int] = []
    get_group = key_to_group.get
    group_of_append = group_of.append
    unique_append = unique_hists.append
    members_append = group_members.append
    sizes_append = sizes.append
    sqrt = math.sqrt
    sqrt2 = _SQRT2
    for idx, (s, e) in enumerate(zip(starts, ends, strict=True)):
        n_m = e - s
        if collect_sizes:
            sizes_append(n_m)
        if n_m == 2:
            m0 = mnems[s]
            m1 = mnems[s + 1]
            pair_key = (m0, m1)
            gid = get_group(pair_key)
            if gid is None:
                rev_key = (m1, m0)
                gid = get_group(rev_key)
                if gid is None:
                    gid = len(unique_hists)
                    key_to_group[pair_key] = gid
                    if m0 != m1:
                        key_to_group[rev_key] = gid
                        unique_append(({m0: 1, m1: 1}, sqrt2))
                    else:
                        unique_append(({m0: 2}, 2.0))
                    if collect_members:
                        members_append([idx])
                else:
                    key_to_group[pair_key] = gid
                    if collect_members:
                        group_members[gid].append(idx)
            elif collect_members:
                group_members[gid].append(idx)
        elif n_m == 1:
            m0 = mnems[s]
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
            for k in range(s, e):
                m = mnems[k]
                h[m] = h_get(m, 0) + 1
            key: Any = frozenset(h.items())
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
    return group_of, unique_hists, group_members, sizes


def cfg_similarity(
    target_code: bytes,
    candidate_code: bytes,
    va: int = 0,
    cs_mode: int = capstone.CS_MODE_32,
    *,
    cs_arch: int = capstone.CS_ARCH_X86,
    target_insns: Any = None,
    candidate_insns: Any = None,
) -> dict[str, float]:
    """CFG structural similarity (0-100) between two functions' byte streams.

    Returns ``{"node_sim", "edge_sim", "overall", "target_blocks",
    "candidate_blocks", "matched_blocks"}``.  Degenerate inputs (either side
    empty/undecodable) return all-zero scores.

    When *target_insns* and/or *candidate_insns* are provided (sequences of
    :class:`~rebrew.binary.analysis.Insn` records for the corresponding byte
    streams at *va*), reuse them instead of re-disassembling with Capstone.
    """
    t_members_pre: list[list[int]] = []
    if build_cfg is not _DEFAULT_BUILD_CFG:
        t = build_cfg(target_code, va, cs_mode, cs_arch=cs_arch)
        c = build_cfg(candidate_code, va, cs_mode, cs_arch=cs_arch)
        tb, cb, te, ce = t["blocks"], c["blocks"], t["edges"], c["edges"]
        n_t = len(tb)
        n_c = len(cb)
        if not n_t or not n_c:
            return {
                "node_sim": 0.0,
                "edge_sim": 0.0,
                "overall": 0.0,
                "target_blocks": n_t,
                "candidate_blocks": n_c,
                "matched_blocks": 0,
            }
        sizes_t = [s for _, s, _ in tb]
        total_weights = sum(sizes_t)
        t_mnems_flat: list[str] = []
        t_starts_m: list[int] = []
        t_ends_m: list[int] = []
        for _, _, mlist in tb:
            t_starts_m.append(len(t_mnems_flat))
            t_mnems_flat.extend(mlist)
            t_ends_m.append(len(t_mnems_flat))
        c_mnems_flat: list[str] = []
        c_starts_m: list[int] = []
        c_ends_m: list[int] = []
        for _, _, mlist in cb:
            c_starts_m.append(len(c_mnems_flat))
            c_mnems_flat.extend(mlist)
            c_ends_m.append(len(c_mnems_flat))
        t_group_of, t_unique, _, _ = _group_unique_hists_ranges(
            t_starts_m,
            t_ends_m,
            t_mnems_flat,
            collect_group_of=True,
            collect_members=False,
            collect_sizes=False,
        )
        _, c_unique, c_members, _ = _group_unique_hists_ranges(
            c_starts_m,
            c_ends_m,
            c_mnems_flat,
            collect_group_of=False,
            collect_members=True,
            collect_sizes=False,
        )
    else:
        # Single-block, zero-edge fast path when both pre-disassembled streams
        # share identical mnemonics and contain no internal branches/terminators.
        if target_insns is not None and candidate_insns is not None:
            n_ti = len(target_insns)
            if n_ti and n_ti == len(candidate_insns):
                cond_jumps = _COND_JUMPS
                end_mnems = _BLOCK_END_MNEMONICS
                all_same_single = True
                last_idx = n_ti - 1
                for i in range(n_ti):
                    tm = target_insns[i].mnemonic
                    if tm != candidate_insns[i].mnemonic:
                        all_same_single = False
                        break
                    if tm in cond_jumps or tm == "jmp" or (i < last_idx and tm in end_mnems):
                        all_same_single = False
                        break
                if all_same_single:
                    return {
                        "node_sim": 100.0,
                        "edge_sim": 100.0,
                        "overall": 100.0,
                        "target_blocks": 1,
                        "candidate_blocks": 1,
                        "matched_blocks": 1,
                    }
        use_fast_x86 = cs_arch == capstone.CS_ARCH_X86 and cs_mode == capstone.CS_MODE_32
        t_fast = (
            _segment_fast_x86_32_sim(
                target_code,
                va,
                collect_group_of=(va != 0),
                collect_members=(va == 0),
                collect_sizes=True,
            )
            if use_fast_x86 and target_insns is None
            else None
        )
        if t_fast is not None:
            n_t, total_weights, t_group_of, t_unique, t_members_pre, sizes_t, te = t_fast
        else:
            _, t_mnems, t_starts, t_ends, te = (
                _segment_from_insns(target_insns, va)
                if target_insns is not None
                else _segment_fast(target_code, va, cs_mode, cs_arch)
            )
            n_t = len(t_starts)
            if not n_t:
                return {
                    "node_sim": 0.0,
                    "edge_sim": 0.0,
                    "overall": 0.0,
                    "target_blocks": 0,
                    "candidate_blocks": len(
                        _segment_from_insns(candidate_insns, va)[2]
                        if candidate_insns is not None
                        else _segment_fast(candidate_code, va, cs_mode, cs_arch)[2]
                    ),
                    "matched_blocks": 0,
                }
            t_group_of, t_unique, _, sizes_t = _group_unique_hists_ranges(
                t_starts,
                t_ends,
                t_mnems,
                collect_group_of=True,
                collect_members=False,
                collect_sizes=True,
            )
            total_weights = len(t_mnems)

        c_fast = (
            _segment_fast_x86_32_sim(
                candidate_code,
                va,
                collect_group_of=False,
                collect_members=True,
                collect_sizes=False,
                want_edge_set=True,
            )
            if use_fast_x86 and candidate_insns is None
            else None
        )
        if c_fast is not None:
            n_c, _, _, c_unique, c_members, _, ce = c_fast
        else:
            _, c_mnems, c_starts, c_ends, ce = (
                _segment_from_insns(candidate_insns, va)
                if candidate_insns is not None
                else _segment_fast(candidate_code, va, cs_mode, cs_arch)
            )
            n_c = len(c_starts)
            if not n_c:
                return {
                    "node_sim": 0.0,
                    "edge_sim": 0.0,
                    "overall": 0.0,
                    "target_blocks": n_t,
                    "candidate_blocks": 0,
                    "matched_blocks": 0,
                }
            _, c_unique, c_members, _ = _group_unique_hists_ranges(
                c_starts,
                c_ends,
                c_mnems,
                collect_group_of=False,
                collect_members=True,
                collect_sizes=False,
            )

        if not n_t or not n_c:
            return {
                "node_sim": 0.0,
                "edge_sim": 0.0,
                "overall": 0.0,
                "target_blocks": n_t,
                "candidate_blocks": n_c,
                "matched_blocks": 0,
            }

    score_weight = 0.0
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
            srow_app = srow.append
            len_th = len(th)
            if len_th == 1:
                k0, v0 = next(iter(th.items()))
                for ch, cn in c_unique:
                    if not cn:
                        srow_app(0.0)
                        continue
                    lv = ch.get(k0)
                    if lv:
                        sc = (v0 * lv) / (tn * cn)
                        if sc > one_cut:
                            sc = 1.0
                        srow_app(sc)
                    else:
                        srow_app(0.0)
            elif len_th == 2:
                it_th = iter(th.items())
                k0, v0 = next(it_th)
                k1, v1 = next(it_th)
                for ch, cn in c_unique:
                    if not cn:
                        srow_app(0.0)
                        continue
                    lv0 = ch.get(k0)
                    lv1 = ch.get(k1)
                    dot = (v0 * lv0 if lv0 else 0) + (v1 * lv1 if lv1 else 0)
                    if dot:
                        sc = dot / (tn * cn)
                        if sc > one_cut:
                            sc = 1.0
                        srow_app(sc)
                    else:
                        srow_app(0.0)
            else:
                for ch, cn in c_unique:
                    if not cn:
                        srow_app(0.0)
                        continue
                    small, large = (th, ch) if len_th <= len(ch) else (ch, th)
                    dot = sum(v * lv for k, v in small.items() if (lv := large.get(k)))
                    if dot:
                        sc = min(dot / (tn * cn), 1.0)
                        if sc > one_cut:
                            sc = 1.0
                        srow_app(sc)
                    else:
                        srow_app(0.0)
            sim_rows.append(srow)

        c_pos = [0] * u_c
        c_len = [len(m) for m in c_members]
        # Per target group ut, pre-sort candidate groups with positive score descending.
        # When the top available group has a strictly higher score than the next available
        # group (the common case), matching is O(1) without scanning all active groups.
        ranked_ucs: list[list[int]] = []
        ranked_len: list[int] = []
        has_ties = False
        top_untied = True
        for ut in range(u_t):
            srow = sim_rows[ut]
            pos_ucs = [uc for uc in range(u_c) if srow[uc] > 0.0]
            pos_ucs.sort(key=srow.__getitem__, reverse=True)
            ranked_ucs.append(pos_ucs)
            ranked_len.append(len(pos_ucs))
            if len(pos_ucs) > 1 and srow[pos_ucs[0]] == srow[pos_ucs[1]]:
                top_untied = False
                has_ties = True
            elif not has_ties:
                for k in range(1, len(pos_ucs) - 1):
                    if srow[pos_ucs[k]] == srow[pos_ucs[k + 1]]:
                        has_ties = True
                        break
        to_float = float
        use_to_float = to_float is not _BUILTIN_FLOAT
        match_arr = [-1] * n_t
        match_is_identity = False
        matched_count = 0
        # Fast path when every target group has a distinct strictly-top candidate
        # group with enough members: avoids order_t sorting and per-block rank scans.
        one_to_one = False
        top_uc: list[int] = []
        top_score: list[float] = []
        top_list: list[list[int]] = []
        t_members: list[list[int]] = t_members_pre
        if top_untied and not use_to_float and u_t <= u_c:
            top_uc = [r[0] if r else -1 for r in ranked_ucs]
            if all(uc >= 0 for uc in top_uc) and len(set(top_uc)) == u_t:
                if not t_members:
                    t_members = [[] for _ in range(u_t)]
                    for ti, ut in enumerate(t_group_of):
                        t_members[ut].append(ti)
                if all(len(t_members[ut]) <= c_len[top_uc[ut]] for ut in range(u_t)):
                    one_to_one = True
                    all_id = True
                    for ut in range(u_t):
                        t_ms = t_members[ut]
                        if not t_ms:
                            continue
                        uc_best = top_uc[ut]
                        c_ms = c_members[uc_best]
                        n_tms = len(t_ms)
                        if all_id and (
                            t_ms == c_ms if len(c_ms) == n_tms else t_ms == c_ms[:n_tms]
                        ):
                            pass
                        else:
                            all_id = False
                        ut_size = (
                            sizes_t[ut]
                            if len(sizes_t) == u_t and not t_group_of
                            else sizes_t[t_ms[0]]
                        )
                        score_weight += sim_rows[ut][uc_best] * (n_tms * ut_size)
                        matched_count += n_tms
                    if all_id and matched_count == n_t:
                        match_is_identity = True
                    else:
                        for ut in range(u_t):
                            t_ms = t_members[ut]
                            if not t_ms:
                                continue
                            c_ms = c_members[top_uc[ut]]
                            for ti, ci in zip(t_ms, c_ms, strict=False):
                                match_arr[ti] = ci
        if not one_to_one:
            rank_ptr = [0] * u_t
            if not has_ties and not use_to_float and t_members:
                # Group-bucketed matching: process target groups by descending block size.
                # All blocks in the same group have identical size; a bucket with one group
                # (or disjoint unexhausted top candidates) assigns in bulk without per-block
                # sorting or rank scans.
                if not top_uc:
                    top_uc = [r[0] if r else -1 for r in ranked_ucs]
                t_grp_sizes = [sum(th.values()) for th, _ in t_unique]
                buckets: dict[int, list[int]] = {}
                for ut in range(u_t):
                    if t_members[ut]:
                        sz = t_grp_sizes[ut]
                        b = buckets.get(sz)
                        if b is None:
                            buckets[sz] = [ut]
                        else:
                            b.append(ut)
                t_more_than_c = n_t > n_c
                for sz in sorted(buckets, reverse=True):
                    if t_more_than_c and matched_count == n_c:
                        break
                    uts = buckets[sz]
                    if len(uts) == 1:
                        ut = uts[0]
                        t_ms = t_members[ut]
                        t_i = 0
                        t_n = len(t_ms)
                        ranked = ranked_ucs[ut]
                        n_r = ranked_len[ut]
                        p = rank_ptr[ut]
                        srow = sim_rows[ut]
                        while t_i < t_n and p < n_r:
                            best_uc = ranked[p]
                            cur = c_pos[best_uc]
                            avail = c_len[best_uc] - cur
                            if avail <= 0:
                                p += 1
                                continue
                            rem = t_n - t_i
                            take = min(rem, avail)
                            c_ms = c_members[best_uc]
                            for ti, ci in zip(
                                t_ms[t_i : t_i + take],
                                c_ms[cur : cur + take],
                                strict=False,
                            ):
                                match_arr[ti] = ci
                            c_pos[best_uc] = cur + take
                            score_weight += srow[best_uc] * (take * sz)
                            matched_count += take
                            t_i += take
                            if t_more_than_c and matched_count == n_c:
                                break
                            if take == avail:
                                p += 1
                        rank_ptr[ut] = p
                    else:
                        # Check if all groups in this size bucket map cleanly to disjoint top_ucs.
                        seen_uc: set[int] = set()
                        disjoint_ucs = True
                        disjoint_fit = True
                        cutoff_ti = n_t
                        for ut in uts:
                            uc0 = top_uc[ut]
                            if uc0 < 0 or uc0 in seen_uc:
                                disjoint_ucs = False
                                disjoint_fit = False
                                break
                            seen_uc.add(uc0)
                            avail0 = c_len[uc0] - c_pos[uc0]
                            if avail0 < len(t_members[ut]):
                                disjoint_fit = False
                                if avail0 <= 0:
                                    t0 = t_members[ut][0]
                                    cutoff_ti = min(cutoff_ti, t0)
                                else:
                                    t0 = t_members[ut][avail0]
                                    cutoff_ti = min(cutoff_ti, t0)
                        if disjoint_fit:
                            for ut in uts:
                                t_ms = t_members[ut]
                                uc0 = top_uc[ut]
                                cur = c_pos[uc0]
                                take = len(t_ms)
                                c_ms = c_members[uc0]
                                for ti, ci in zip(
                                    t_ms,
                                    c_ms[cur : cur + take],
                                    strict=False,
                                ):
                                    match_arr[ti] = ci
                                c_pos[uc0] = cur + take
                                score_weight += sim_rows[ut][uc0] * (take * sz)
                                matched_count += take
                        else:
                            # Peel the uncontended prefix strictly before cutoff_ti in bulk;
                            # only the remaining tail enters the sorted interleaved loop.
                            pairs_b: list[tuple[int, int]] = []
                            if disjoint_ucs and cutoff_ti > 0:
                                from bisect import bisect_left

                                for ut in uts:
                                    t_ms = t_members[ut]
                                    k_pre = bisect_left(t_ms, cutoff_ti)
                                    if k_pre:
                                        uc0 = top_uc[ut]
                                        cur = c_pos[uc0]
                                        c_ms = c_members[uc0]
                                        for ti, ci in zip(
                                            t_ms[:k_pre],
                                            c_ms[cur : cur + k_pre],
                                            strict=False,
                                        ):
                                            match_arr[ti] = ci
                                        c_pos[uc0] = cur + k_pre
                                        score_weight += sim_rows[ut][uc0] * (k_pre * sz)
                                        matched_count += k_pre
                                    for ti in t_ms[k_pre:]:
                                        pairs_b.append((ti, ut))
                            else:
                                for ut in uts:
                                    for ti in t_members[ut]:
                                        pairs_b.append((ti, ut))
                            pairs_b.sort()
                            for ti, ut in pairs_b:
                                best_uc = top_uc[ut]
                                if best_uc < 0:
                                    continue
                                cur = c_pos[best_uc]
                                if cur >= c_len[best_uc]:
                                    ranked = ranked_ucs[ut]
                                    p = rank_ptr[ut] + 1
                                    n_r = ranked_len[ut]
                                    while p < n_r and c_pos[ranked[p]] >= c_len[ranked[p]]:
                                        p += 1
                                    rank_ptr[ut] = p
                                    if p >= n_r:
                                        top_uc[ut] = -1
                                        continue
                                    best_uc = ranked[p]
                                    top_uc[ut] = best_uc
                                    cur = c_pos[best_uc]
                                match_arr[ti] = c_members[best_uc][cur]
                                c_pos[best_uc] = cur + 1
                                score_weight += sim_rows[ut][best_uc] * sz
                                matched_count += 1
                                if t_more_than_c and matched_count == n_c:
                                    break
            else:
                if not t_group_of:
                    t_group_of = [0] * n_t
                    for g_idx, ms in enumerate(t_members):
                        for ti in ms:
                            t_group_of[ti] = g_idx
                if len(sizes_t) != n_t:
                    t_grp_sizes = [sum(th.values()) for th, _ in t_unique]
                    sizes_t = [t_grp_sizes[ut] for ut in t_group_of]
                order_t: Any = (
                    range(n_t)
                    if min(sizes_t) == max(sizes_t)
                    else sorted(range(n_t), key=sizes_t.__getitem__, reverse=True)
                )
                if not has_ties and not use_to_float:
                    if not top_uc:
                        top_uc = [r[0] if r else -1 for r in ranked_ucs]
                    top_score = [
                        sim_rows[ut][r[0]] if r else 0.0 for ut, r in enumerate(ranked_ucs)
                    ]
                    top_list = [c_members[uc] if uc >= 0 else [] for uc in top_uc]
                    t_more_than_c = n_t > n_c
                    for ti in order_t:
                        ut = t_group_of[ti]
                        best_uc = top_uc[ut]
                        if best_uc < 0:
                            continue
                        cur = c_pos[best_uc]
                        if cur >= c_len[best_uc]:
                            ranked = ranked_ucs[ut]
                            p = rank_ptr[ut] + 1
                            n_ranked = ranked_len[ut]
                            while p < n_ranked and c_pos[ranked[p]] >= c_len[ranked[p]]:
                                p += 1
                            rank_ptr[ut] = p
                            if p >= n_ranked:
                                top_uc[ut] = -1
                                continue
                            best_uc = ranked[p]
                            top_uc[ut] = best_uc
                            top_score[ut] = sim_rows[ut][best_uc]
                            top_list[ut] = c_members[best_uc]
                            cur = c_pos[best_uc]
                        match_arr[ti] = top_list[ut][cur]
                        c_pos[best_uc] = cur + 1
                        score_weight += top_score[ut] * sizes_t[ti]
                        matched_count += 1
                        if t_more_than_c and matched_count == n_c:
                            break
                else:
                    next_ci = [m[0] for m in c_members]
                    for ti in order_t:
                        ut = t_group_of[ti]
                        ranked = ranked_ucs[ut]
                        p = rank_ptr[ut]
                        n_ranked = ranked_len[ut]
                        while p < n_ranked and c_pos[ranked[p]] >= c_len[ranked[p]]:
                            p += 1
                        rank_ptr[ut] = p
                        if p >= n_ranked:
                            continue
                        srow = sim_rows[ut]
                        best_uc = ranked[p]
                        best_score = srow[best_uc]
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
                        score_weight += (
                            to_float(best_score) if use_to_float else best_score
                        ) * sizes_t[ti]
                        matched_count += 1
                        if matched_count == n_c:
                            break
                        nxt = c_pos[best_uc] + 1
                        c_pos[best_uc] = nxt
                        if nxt < c_len[best_uc]:
                            next_ci[best_uc] = c_members[best_uc][nxt]
    else:
        if not t_group_of:
            t_group_of = [0] * n_t
            for g_idx, ms in enumerate(t_members_pre):
                for ti in ms:
                    t_group_of[ti] = g_idx
        if len(sizes_t) != n_t:
            t_grp_sizes = [sum(th.values()) for th, _ in t_unique]
            sizes_t = [t_grp_sizes[ut] for ut in t_group_of]
        order_t = (
            range(n_t)
            if min(sizes_t) == max(sizes_t)
            else sorted(range(n_t), key=sizes_t.__getitem__, reverse=True)
        )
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
        match_is_identity = False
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
    edge_matches = 0
    shift = _EDGE_SHIFT
    mask = (1 << shift) - 1
    te_is_runs = isinstance(te, _PackedEdgeRuns)
    ce_is_runs = isinstance(ce, _PackedEdgeRuns)
    if te_is_runs and ce_is_runs:
        if match_is_identity:
            is_identity = True
        else:
            is_identity = False
            if matched_count == n_t and match_arr[0] == 0 and match_arr[n_t - 1] == n_t - 1:
                id_list = _IDENTITY_LIST_CACHE.get(n_t)
                if id_list is None:
                    id_list = list(range(n_t))
                    if len(_IDENTITY_LIST_CACHE) >= _IDENTITY_LIST_CACHE_MAX:
                        _IDENTITY_LIST_CACHE.clear()
                    _IDENTITY_LIST_CACHE[n_t] = id_list
                is_identity = match_arr == id_list
        if is_identity:
            edge_matches = _count_identity_edge_matches_runs(te, ce)
        else:
            edge_matches = _count_mapped_edge_matches_runs(te, ce, match_arr, matched_count == n_t)
        edge_union = len(te) + len(ce) - edge_matches
        edge_sim = edge_matches / edge_union if edge_union else 1.0  # both empty = identical flow
    else:
        if match_is_identity:
            id_list = _IDENTITY_LIST_CACHE.get(n_t)
            if id_list is None:
                id_list = list(range(n_t))
                if len(_IDENTITY_LIST_CACHE) >= _IDENTITY_LIST_CACHE_MAX:
                    _IDENTITY_LIST_CACHE.clear()
                _IDENTITY_LIST_CACHE[n_t] = id_list
            match_arr = id_list
        if te_is_runs:
            te = te.expand()
        if ce_is_runs:
            ce = ce.expand()
        te_is_set = isinstance(te, set)
        ce_is_set = isinstance(ce, set)
        te_is_packed = te_is_set or (bool(te) and type(te[0]) is int)
        ce_is_packed = ce_is_set or (bool(ce) and type(ce[0]) is int)
        if te_is_packed and ce_is_packed:
            te_packed: Any = te
            is_identity = False
            if matched_count == n_t and match_arr[0] == 0 and match_arr[n_t - 1] == n_t - 1:
                id_list = _IDENTITY_LIST_CACHE.get(n_t)
                if id_list is None:
                    id_list = list(range(n_t))
                    if len(_IDENTITY_LIST_CACHE) >= _IDENTITY_LIST_CACHE_MAX:
                        _IDENTITY_LIST_CACHE.clear()
                    _IDENTITY_LIST_CACHE[n_t] = id_list
                is_identity = match_arr == id_list
            if is_identity:
                if not te_is_set and not ce_is_set and te == ce:
                    edge_matches = len(te)
                elif te_is_set and ce_is_set:
                    edge_matches = len(te & ce)
                elif ce_is_set:
                    edge_matches = len(ce) - len(ce.difference(te))
                else:
                    ce_set = set(ce)
                    edge_matches = len(ce_set) - len(ce_set.difference(te))
            else:
                ce_lookup = ce if ce_is_set else set(ce)
                if matched_count == n_t:
                    for e in te_packed:
                        if ((match_arr[e >> shift] << shift) | match_arr[e & mask]) in ce_lookup:
                            edge_matches += 1
                else:
                    for e in te_packed:
                        ma = match_arr[e >> shift]
                        if ma >= 0:
                            mb = match_arr[e & mask]
                            if mb >= 0 and ((ma << shift) | mb) in ce_lookup:
                                edge_matches += 1
        elif te_is_packed:
            te_packed_2: Any = te
            ce_set = set(ce)
            if matched_count == n_t:
                for e in te_packed_2:
                    if (match_arr[e >> shift], match_arr[e & mask]) in ce_set:
                        edge_matches += 1
            else:
                for e in te_packed_2:
                    ma = match_arr[e >> shift]
                    if ma >= 0:
                        mb = match_arr[e & mask]
                        if mb >= 0 and (ma, mb) in ce_set:
                            edge_matches += 1
        elif ce_is_packed:
            ce_lookup = ce if ce_is_set else set(ce)
            if matched_count == n_t:
                for a, b in te:
                    if ((match_arr[a] << shift) | match_arr[b]) in ce_lookup:
                        edge_matches += 1
            else:
                for a, b in te:
                    ma = match_arr[a]
                    if ma >= 0:
                        mb = match_arr[b]
                        if mb >= 0 and ((ma << shift) | mb) in ce_lookup:
                            edge_matches += 1
        else:
            ce_set = set(ce)
            if matched_count == n_t:
                for a, b in te:
                    if (match_arr[a], match_arr[b]) in ce_set:
                        edge_matches += 1
            else:
                for a, b in te:
                    ma = match_arr[a]
                    if ma >= 0:
                        mb = match_arr[b]
                        if mb >= 0 and (ma, mb) in ce_set:
                            edge_matches += 1
        edge_union = len(te) + len(ce) - edge_matches
        edge_sim = edge_matches / edge_union if edge_union else 1.0  # both empty = identical flow

    # Floored like every other percent in rebrew (floor_pct): rounding to
    # nearest reads an imperfect match as 100.0 (999999/1000000 -> 100.0).
    # The average is taken on the shortest-repr decimals of the two lanes,
    # not in binary float: ``0.5 * 1.0 + 0.5 * (9 / 25)`` is
    # 0.6799999999999999 in float and floors to 67.9, while the exact
    # average of the named shares (1.0 and 0.36) is 0.68 -> 68.0.
    isfinite = math.isfinite
    node_fin = isfinite(node_sim)
    edge_fin = isfinite(edge_sim)
    if node_fin:
        if node_sim >= 1.0:
            node_pct = 100.0
        elif node_sim <= 0.0:
            node_pct = 0.0
        else:
            node_scaled = node_sim * 1000.0
            if 0.0 < node_scaled < 1000.0 and abs(node_scaled - round(node_scaled)) > 1e-9:
                node_pct = math.floor(node_scaled) / 10
            else:
                node_pct = floor_pct(node_sim, 1.0, 1)
    else:
        node_pct = 0.0
    if edge_fin:
        if edge_sim >= 1.0:
            edge_pct = 100.0
        elif edge_sim <= 0.0:
            edge_pct = 0.0
        else:
            edge_scaled = edge_sim * 1000.0
            if 0.0 < edge_scaled < 1000.0 and abs(edge_scaled - round(edge_scaled)) > 1e-9:
                edge_pct = math.floor(edge_scaled) / 10
            else:
                edge_pct = floor_pct(edge_sim, 1.0, 1)
    else:
        edge_pct = 0.0

    if not (node_fin and edge_fin):
        overall = 0.0
    elif node_sim >= 1.0 and edge_sim >= 1.0:
        overall = 100.0
    elif node_sim <= 0.0 and edge_sim <= 0.0:
        overall = 0.0
    else:
        avg_scaled = (node_sim + edge_sim) * 500.0
        if 0.0 < avg_scaled < 1000.0 and abs(avg_scaled - round(avg_scaled)) > 1e-9:
            overall = math.floor(avg_scaled) / 10
        else:
            from decimal import Decimal
            from fractions import Fraction

            exact = (Fraction(Decimal(repr(node_sim))) + Fraction(Decimal(repr(edge_sim)))) / 2
            if exact <= 0:
                overall = 0.0
            elif exact >= 1:
                overall = 100.0
            else:
                scaled = exact * 1000
                overall = (scaled.numerator // scaled.denominator) / 10

    return {
        "node_sim": node_pct,
        "edge_sim": edge_pct,
        "overall": overall,
        "target_blocks": n_t,
        "candidate_blocks": n_c,
        "matched_blocks": matched_count,
    }
