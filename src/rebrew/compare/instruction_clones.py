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
(:func:`rebrew.binary.analysis.normalized_operands`) plus immediate masking, so two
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
from dataclasses import dataclass, field
from functools import lru_cache
lazy import difflib
lazy import hashlib
lazy import heapq
lazy from types import SimpleNamespace
lazy from typing import Any

from rebrew.binary.analysis import (
    DEFAULT_CS_ARCH,
    DEFAULT_CS_MODE,
    capstone_handle,
    normalized_operands,
    resolve_capstone,
)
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
_IMMEDIATE_RE = re.compile(r"[+-]?(?:0x[0-9a-fA-F]+|\d+)\b")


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


def _fmt_cs_signed_imm8(val: int) -> str:
    """Format a signed 8-bit immediate exactly as Capstone x86 Intel syntax does."""
    if val >= 0:
        return str(val) if val < 10 else f"0x{val:x}"
    aval = -val
    return f"-{aval}" if aval < 10 else f"-0x{aval:x}"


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
    sole = op_str[1:] if op_str[0] in "+-" else op_str
    if (
        len(sole) > 2
        and sole[0] == "0"
        and sole[1] == "x"
        and " " not in op_str
        and "," not in op_str
    ):
        tail = sole[2:]
        if tail.isascii() and tail.isalnum():
            try:
                int(tail, 16)
                return "IMM"
            except ValueError:
                pass
    return _IMMEDIATE_RE.sub("IMM", normalized_operands(SimpleNamespace(op_str=op_str)))


def _x86_32_normalized_instructions(code: bytes, va: int, md: Any) -> list[NormalizedInsn]:
    """Fast-path x86-32 disassembler+normalizer with single-instruction Capstone fallback."""
    code_len = len(code)
    out: list[NormalizedInsn] = []
    append = out.append
    insn_cls = NormalizedInsn
    reg32 = _REG32
    jcc_mnems = X86_32_JCC_MNEMS
    grp1_mnems = X86_32_GRP1_MNEMS
    modrm_ops = _MODRM_REG_RM_OPS
    norm_ops = normalize_operands
    pos = 0
    while pos < code_len:
        op0 = code[pos]
        cur_va = va + pos
        # 1-byte push/pop/inc/dec reg, nop, ret, leave
        if 0x50 <= op0 <= 0x57:
            append(insn_cls(cur_va, 1, f"push {reg32[op0 - 0x50]}", "push R"))
            pos += 1
            continue
        if 0x58 <= op0 <= 0x5F:
            append(insn_cls(cur_va, 1, f"pop {reg32[op0 - 0x58]}", "pop R"))
            pos += 1
            continue
        if 0x40 <= op0 <= 0x47:
            append(insn_cls(cur_va, 1, f"inc {reg32[op0 - 0x40]}", "inc R"))
            pos += 1
            continue
        if 0x48 <= op0 <= 0x4F:
            append(insn_cls(cur_va, 1, f"dec {reg32[op0 - 0x48]}", "dec R"))
            pos += 1
            continue
        if op0 == 0xC3:
            append(insn_cls(cur_va, 1, "ret", "ret"))
            pos += 1
            continue
        if op0 == 0x90:
            append(insn_cls(cur_va, 1, "nop", "nop"))
            pos += 1
            continue
        if op0 == 0xC9:
            append(insn_cls(cur_va, 1, "leave", "leave"))
            pos += 1
            continue

        # Common ModR/M ALU + mov + test (mod == 3, mod == 0 no-SIB/no-disp32, mod == 1 no-SIB)
        spec = modrm_ops.get(op0)
        if spec is not None and pos + 2 <= code_len:
            mnem, reg_is_dst = spec
            modrm = code[pos + 1]
            mod = modrm >> 6
            reg_r = reg32[(modrm >> 3) & 7]
            rm = modrm & 7
            if mod == 3:
                rm_r = reg32[rm]
                if reg_is_dst:
                    append(insn_cls(cur_va, 2, f"{mnem} {reg_r}, {rm_r}", f"{mnem} R, R"))
                else:
                    append(insn_cls(cur_va, 2, f"{mnem} {rm_r}, {reg_r}", f"{mnem} R, R"))
                pos += 2
                continue
            if mod == 0 and rm not in (4, 5):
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
            if mod == 1 and rm != 4 and pos + 3 <= code_len:
                rm_r = reg32[rm]
                d8 = code[pos + 2]
                if d8 == 0:
                    mem_txt = f"dword ptr [{rm_r}]"
                    mem_key = "dword ptr [R]"
                elif d8 < 0x80:
                    d_str = str(d8) if d8 < 10 else f"0x{d8:x}"
                    mem_txt = f"dword ptr [{rm_r} + {d_str}]"
                    mem_key = "dword ptr [R + IMM]"
                else:
                    ad = 256 - d8
                    d_str = str(ad) if ad < 10 else f"0x{ad:x}"
                    mem_txt = f"dword ptr [{rm_r} - {d_str}]"
                    mem_key = "dword ptr [R - IMM]"
                if reg_is_dst:
                    append(
                        insn_cls(cur_va, 3, f"{mnem} {reg_r}, {mem_txt}", f"{mnem} R, {mem_key}")
                    )
                else:
                    append(
                        insn_cls(cur_va, 3, f"{mnem} {mem_txt}, {reg_r}", f"{mnem} {mem_key}, R")
                    )
                pos += 3
                continue

        # 0x83 ALU reg, imm8 (mod == 3)
        if op0 == 0x83 and pos + 3 <= code_len:
            modrm = code[pos + 1]
            if (modrm >> 6) == 3:
                mnem = grp1_mnems[(modrm >> 3) & 7]
                rm_r = reg32[modrm & 7]
                imm = code[pos + 2]
                if imm >= 0x80:
                    imm -= 256
                imm_txt = _fmt_cs_signed_imm8(imm)
                append(insn_cls(cur_va, 3, f"{mnem} {rm_r}, {imm_txt}", f"{mnem} R, IMM"))
                pos += 3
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
            rel32 = int.from_bytes(code[pos + 1 : pos + 5], "little", signed=True)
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
                rel32 = int.from_bytes(code[pos + 2 : pos + 6], "little", signed=True)
                target = (cur_va + 6 + rel32) & 0xFFFFFFFF
                t_str = str(target) if target < 10 else f"0x{target:x}"
                jm = jcc_mnems[op1 - 0x80]
                append(insn_cls(cur_va, 6, f"{jm} {t_str}", f"{jm} IMM"))
                pos += 6
                continue

        decoded = next(md.disasm_lite(code[pos : pos + 15], cur_va, count=1), None)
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
    arch = resolve_capstone(cs_arch)
    mode = resolve_capstone(cs_mode)
    md = capstone_handle(arch, mode)
    if (
        not _via_full_capstone
        and arch == resolve_capstone(DEFAULT_CS_ARCH)
        and mode == resolve_capstone(DEFAULT_CS_MODE)
    ):
        return _x86_32_normalized_instructions(code, va, md)
    return [
        NormalizedInsn(
            va=address,
            size=size,
            text=f"{mnemonic} {op_str}" if op_str else mnemonic,
            key=f"{mnemonic} {normalize_operands(op_str)}" if op_str else mnemonic,
        )
        for address, size, mnemonic, op_str in md.disasm_lite(code, va)
    ]


if __debug__:

    def _check_x86_32_fast_normalize_matches_capstone() -> None:
        # Hand decoder claims Capstone text/keys; re-check on every import so a
        # Capstone, flag or decoder change cannot silently diverge.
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
            bytes.fromhex("8901c3"),  # mov [ecx], eax
            bytes.fromhex("85c0c3"),  # test eax, eax
            bytes.fromhex("01c1c3"),  # add ecx, eax
            bytes.fromhex("b801000000c3"),  # mov eax, 1 (Capstone fallback)
            bytes.fromhex("ff1500004000c3"),  # call [abs32] (Capstone fallback)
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
    if not left or not right:
        return []

    matcher = difflib.SequenceMatcher(
        None,
        [insn.key for insn in left],
        [insn.key for insn in right],
        autojunk=False,
    )
    runs: list[MatchRun] = []
    for a, b, size in matcher.get_matching_blocks():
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


def _sequence_signature(instructions: list[NormalizedInsn]) -> str:
    """Digest of an instruction stream's normalization (identity key)."""
    # Generator: clustering fingerprints every unit; a list copy was pure alloc.
    payload = "\n".join(insn.key for insn in instructions)
    return hashlib.sha256(payload.encode("utf-8", errors="surrogateescape")).hexdigest()[:16]


def cluster_units(units: list[FunctionUnit], min_size: int = 2) -> list[DuplicateCluster]:
    """Group *units* whose normalized instruction sequence is identical.

    Groups smaller than *min_size* are dropped; the rest are ordered by size
    (largest first) then by lowest member VA, so the output is deterministic.
    Raises :class:`ValueError` when *min_size* is below 2.
    """
    if min_size < 2:
        raise ValueError(f"min_size must be at least 2, got {min_size}")
    groups: dict[str, list[FunctionUnit]] = {}
    for unit in units:
        if not unit.instructions:
            continue
        groups.setdefault(_sequence_signature(unit.instructions), []).append(unit)

    clusters: list[DuplicateCluster] = []
    for signature, members in groups.items():
        if len(members) < min_size:
            continue
        members.sort(key=lambda u: u.va)
        clusters.append(
            DuplicateCluster(
                signature=signature,
                members=[u.va for u in members],
                size=len(members),
                instruction_count=len(members[0].instructions),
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


def _unit_for(
    cfg: Any, va: int, size: int, name: str, cs_arch: Any, cs_mode: Any
) -> FunctionUnit | None:
    from rebrew.formats.binary_loader import extract_raw_bytes

    if size <= 0:
        return None
    code = extract_raw_bytes(cfg.target_binary, va, size)
    if not code:
        return None
    return FunctionUnit(
        va=va,
        size=size,
        name=name,
        instructions=normalized_instructions(code, va, cs_arch, cs_mode),
    )


def _registry(cfg: Any) -> dict[int, Any]:
    from rebrew.catalog import build_function_registry, cached_function_list

    return build_function_registry(cached_function_list(cfg), cfg, cfg.target_binary)


def function_unit(
    cfg: Any, va: int, size: int | None = None, name: str = ""
) -> FunctionUnit | None:
    """Normalized unit for the function at *va*, or ``None`` when unavailable."""
    if size is None:
        entry = _registry(cfg).get(va)
        if entry is None:
            return None
        size = try_parse_int(entry.get("canonical_size", 0)) or 0
        name = name or str(entry.get("list_name") or "")
    cs_arch, cs_mode = _cs_pair(cfg)
    return _unit_for(cfg, va, size, name, cs_arch, cs_mode)


def function_units(cfg: Any, vas: Any) -> dict[int, FunctionUnit | None]:
    """Normalized units for each VA in *vas*, keyed by VA (``None`` = unavailable).

    One registry build and one batched byte read serve every VA, instead of
    a registry rebuild plus a per-VA load for each :func:`function_unit` call.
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
