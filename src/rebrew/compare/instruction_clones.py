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
lazy import hashlib
lazy from types import SimpleNamespace
lazy from typing import Any

from rebrew.binary.analysis import (
    DEFAULT_CS_ARCH,
    DEFAULT_CS_MODE,
    capstone_handle,
    normalized_operands,
    resolve_capstone,
)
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
_IMMEDIATE_RE = re.compile(r"\b(?:0x[0-9a-fA-F]+|\d+)\b")


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NormalizedInsn:
    """One instruction in both its readable and its comparison form.

    Attributes:
        va: Instruction address.
        size: Encoded length in bytes.
        text: Disassembly as ``"mnemonic op_str"``.
        key: Normalized comparison key (registers and immediates masked).
    """

    va: int
    size: int
    text: str
    key: str


@dataclass(frozen=True, slots=True)
class MatchRun:
    """A maximal common run of normalized instructions.

    Attributes:
        left_va: Address of the run's first instruction in the left function.
        right_va: Same for the right function.
        length: Instruction count (always >= the requested minimum).
        instructions: The matched instruction text, left side, in order.
    """

    left_va: int
    right_va: int
    length: int
    instructions: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class FunctionUnit:
    """A function's normalized instruction stream.

    Attributes:
        va: Function start VA.
        size: Function byte size from the catalog.
        name: Catalog name (``list_name``), may be empty.
        instructions: Normalized instructions in address order.
    """

    va: int
    size: int
    name: str
    instructions: list[NormalizedInsn]


@dataclass(frozen=True, slots=True)
class DuplicateCluster:
    """Functions whose normalized instruction sequence is identical.

    Attributes:
        signature: Hex digest of the shared instruction sequence.
        members: Function VAs in the group, ascending.
        size: Member count (the group's size).
        instruction_count: Length of the shared sequence.
        names: Catalog names, parallel to ``members``.
    """

    signature: str
    members: list[int]
    size: int
    instruction_count: int
    names: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------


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
    return _IMMEDIATE_RE.sub("IMM", normalized_operands(SimpleNamespace(op_str=op_str)))


def normalized_instructions(
    code: bytes,
    va: int,
    cs_arch: int | str = DEFAULT_CS_ARCH,
    cs_mode: int | str = DEFAULT_CS_MODE,
) -> list[NormalizedInsn]:
    """Disassemble *code* at *va* into normalized instructions."""
    md = capstone_handle(resolve_capstone(cs_arch), resolve_capstone(cs_mode))
    return [
        NormalizedInsn(
            va=address,
            size=size,
            text=f"{mnemonic} {op_str}" if op_str else mnemonic,
            key=f"{mnemonic} {normalize_operands(op_str)}" if op_str else mnemonic,
        )
        for address, size, mnemonic, op_str in md.disasm_lite(code, va)
    ]


# ---------------------------------------------------------------------------
# Sub-function matching
# ---------------------------------------------------------------------------


def find_common_runs(
    left: list[NormalizedInsn],
    right: list[NormalizedInsn],
    min_run: int = MIN_RUN_INSTRUCTIONS,
) -> list[MatchRun]:
    """Ordered runs of matching normalized instructions between two streams.

    rapidfuzz ``LCSseq`` opcodes (difflib-shaped) select contiguous matching
    blocks of normalized keys. Only blocks of at least *min_run* instructions
    are reported. When no block qualifies, the result is empty.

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

    from rapidfuzz.distance import LCSseq

    runs: list[MatchRun] = []
    for a, b, size in LCSseq.opcodes(
        [insn.key for insn in left],
        [insn.key for insn in right],
    ).as_matching_blocks():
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

    return build_function_registry(
        cached_function_list(cfg),
        cfg,
        cfg.target_binary,
    )


def function_unit(
    cfg: Any,
    va: int,
    size: int | None = None,
    name: str = "",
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


def load_function_units(
    cfg: Any,
    limit: int = MAX_CLUSTER_CANDIDATES,
) -> tuple[list[FunctionUnit], int]:
    """Normalized units for the target binary's functions.

    Returns ``(units, skipped)`` where *skipped* is the number of eligible
    functions left out because *limit* was reached: an honest count, not a
    silent truncation.
    """
    registry = _registry(cfg)
    cs_arch, cs_mode = _cs_pair(cfg)
    # Collect the eligible functions first, then read their bytes in one
    # batch: per-function extract_raw_bytes re-resolved and re-scanned the
    # section table for every function in the pass.
    eligible: list[tuple[int, int, str]] = []
    skipped = 0
    for va, entry in sorted(registry.items()):
        if entry.get("is_thunk"):
            continue
        size = try_parse_int(entry.get("canonical_size", 0)) or 0
        if size <= 0:
            continue
        if len(eligible) >= limit:
            skipped += 1
            continue
        eligible.append((va, size, str(entry.get("list_name") or "")))
    from rebrew.formats.binary_loader import extract_bytes_many

    codes = extract_bytes_many(cfg.target_binary, [(va, size) for va, size, _name in eligible])
    units: list[FunctionUnit] = []
    for (va, size, name), code in zip(eligible, codes, strict=True):
        if not code:
            continue
        units.append(
            FunctionUnit(
                va=va,
                size=size,
                name=name,
                instructions=normalized_instructions(code, va, cs_arch, cs_mode),
            )
        )
    return units, skipped
