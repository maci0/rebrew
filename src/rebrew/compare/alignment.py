"""Instruction alignment shared by comparison reports and statement search."""

from __future__ import annotations

import math
import re
import threading
from difflib import Match, SequenceMatcher
from typing import Any, Protocol, override
lazy from collections.abc import Callable, Iterable, Mapping, Sequence

lazy import capstone
lazy from rapidfuzz.distance import LCSseq

lazy from rebrew.compiler.compile import CompareResult
lazy from rebrew.config import ProjectConfig

_ADDRESS_RE = re.compile(r"0x[0-9a-f]{6,}")
_SHORT_ADDEND_RE = re.compile(r"\[0x[0-9a-f]{1,5}\]")
#: Serializes the class-level ``AlignedMatcher.last_visits`` mirror so
#: concurrent aligners (verify ``-j``, climb workers) do not tear the publish.
_LAST_VISITS_LOCK = threading.Lock()
#: Written over each 32-bit x86 relocation field of the candidate before alignment.
#: The object holds the addend there (an unresolved data reference reads as an
#: immediate 0) where the target holds the resolved address, which
#: :func:`normalize_instruction` folds to ``g``; the placeholder folds the same
#: way, matching the byte verdict, which masks these fields.
_RELOCATION_PLACEHOLDER = (0x10000000).to_bytes(4, "little")


class _DisasmInsn(Protocol):
    @property
    def mnemonic(self) -> str: ...

    @property
    def op_str(self) -> str: ...


def normalize_instruction(insn: _DisasmInsn) -> str:
    """Instruction text as the alignment compares it.

    Address-sized immediates fold to ``g``, and the operands an object
    carries for a relocation — a bare ``[0]`` or a short addend — fold
    onto ``g`` too, because the target side has the resolved address
    there.  guild-rebrew's ``scripts/seqdiff.py:norm`` applies the same
    folds; without them the aligner paired 624 of the target's
    instructions where the sequence diff pairs 740.
    """
    op_str = insn.op_str
    if not op_str:
        return insn.mnemonic.strip()
    if "0x" not in op_str and "[0]" not in op_str:
        return f"{insn.mnemonic} {op_str}".strip()
    text = f"{insn.mnemonic} {op_str}"
    if "0x" in op_str:
        text = _ADDRESS_RE.sub("g", text)
    if "[0]" in text:
        text = text.replace("[0]", "[g]")
    if "[0x" in text:
        text = _SHORT_ADDEND_RE.sub("[g]", text)
    return text.strip()


def _disassemble(cfg: ProjectConfig, code: bytes, section_va: int) -> list[Any]:
    """Instructions of *code* at *section_va* for the selected target's architecture."""
    if getattr(cfg, "arch", "") == "xtensa":
        from rebrew.compiler.xtensa import disassemble_xtensa

        return list(disassemble_xtensa(cfg, code, section_va))

    # Imported here, not at module scope, so a test that swaps the disassembler
    # on rebrew.binary.analysis is seen by the call that follows.
    from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE, disasm_insns

    return list(
        disasm_insns(
            code,
            section_va,
            getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH),
            getattr(cfg, "capstone_mode", DEFAULT_CS_MODE),
        )
    )


def instruction_texts(cfg: ProjectConfig, target_bytes: bytes, section_va: int) -> list[str]:
    """The target's normalized instruction texts, built once per climb.

    Climb caches the target side across candidate swaps. Architecture and
    mode come from the selected target for both sides of every comparison.
    """
    return [normalize_instruction(i) for i in _disassemble(cfg, target_bytes, section_va)]


class AlignedMatcher(SequenceMatcher[str]):
    """``SequenceMatcher(autojunk=False)`` backed by ``rapidfuzz.distance.LCSseq``.

    difflib keeps every copy of a repeated opcode in its index and walks that
    list from every copy on the other side.  On a stream of ``mov`` that is
    quadratic.  ``LCSseq.opcodes`` computes an optimal LCS alignment in C++
    bit-parallel time, feeding its ``equal`` runs into ``SequenceMatcher`` so
    ``get_opcodes()`` / ``ratio()`` / ``quick_ratio()`` keep the standard
    interface.  ``last_visits`` records ``len(a) + len(b)`` as the
    load-independent work count on the instance (and mirrors it onto the
    class under a lock so a single-threaded climb bench can still read
    ``AlignedMatcher.last_visits`` without racing concurrent aligners).
    Junk and ``autojunk`` fall back to difflib; the climb scorer uses neither.
    On that fallback lane ``last_visits`` is ``len(a) + len(b)`` too — never
    ``0`` — so a bench summing the counter cannot read fallback work as free
    (difflib itself is quadratic in repeated tokens; the counter still
    understates it, but it no longer hides it).

    The stdlib stub omits the instance attributes ``__init__`` sets, so they are
    declared here and assigned again after ``super().__init__``.
    """

    last_visits: int = 0
    a: Sequence[str]
    b: Sequence[str]
    isjunk: Callable[[str], bool] | None
    autojunk: bool
    matching_blocks: list[Match] | None

    @override
    def __init__(
        self,
        isjunk: Callable[[str], bool] | None = None,
        a: Sequence[str] = "",
        b: Sequence[str] = "",
        autojunk: bool = True,
    ) -> None:
        if isjunk is None and not autojunk:
            # Skip difflib's O(|b|) __chain_b index build: get_matching_blocks()
            # uses rapidfuzz LCSseq directly when neither isjunk nor autojunk is set.
            super().__init__(None, "", "", False)
        else:
            super().__init__(isjunk, a, b, autojunk)
        self.a = a
        self.b = b
        self.isjunk = isjunk
        self.autojunk = autojunk
        self.matching_blocks = None
        self.last_visits = 0

    @override
    def get_matching_blocks(self) -> list[Match]:
        """Equal blocks via LCSseq, cached; stdlib fallback when junk filtering applies.

        Returns a copy: the cached list is shared state, and a caller
        mutating the returned list would corrupt every later read on this
        (potentially worker-shared) aligner.
        """
        if self.matching_blocks is not None:
            return list(self.matching_blocks)
        if self.isjunk is not None or self.autojunk:
            # Fallback lane still did the work: publish the same
            # load-independent count (len(a)+len(b)) instead of leaving 0,
            # which a bench summing visits would read as free.
            visits = len(self.a) + len(self.b)
            self.last_visits = visits
            with _LAST_VISITS_LOCK:
                type(self).last_visits = visits
            return list(super().get_matching_blocks())
        blocks = [
            Match(op.src_start, op.dest_start, op.src_end - op.src_start)
            for op in LCSseq.opcodes(self.a, self.b)
            if op.tag == "equal"
        ]
        blocks.append(Match(len(self.a), len(self.b), 0))
        self.matching_blocks = blocks
        visits = len(self.a) + len(self.b)
        self.last_visits = visits
        # Class mirror is a process-wide "last aligner" counter for the climb
        # bench; serialize so concurrent ``-j N`` workers do not tear the int
        # publish under free-threading.
        with _LAST_VISITS_LOCK:
            type(self).last_visits = visits
        return list(blocks)

    @override
    def get_opcodes(self) -> list[tuple[Any, ...]]:
        """Difflib opcodes as a copy, so callers cannot mutate the cached list."""
        return list(super().get_opcodes())


def floored_dice_percent(matched_blocks: int, total_symbols: int) -> float:
    """``200 * matched_blocks / total_symbols`` floored to 6dp in integers.

    The percent-scale form of the Dice coefficient (``2 * matches /
    (len(a) + len(b))``) that the gated scores share: the float product
    ``100 * ratio()`` can sit 1 ulp below an exact decimal score
    (57.5 reads as 57.49999999999999) and floor below a gate its exact
    score meets. Returns 0.0 when either side is empty.
    """
    if total_symbols <= 0 or matched_blocks <= 0:
        return 0.0
    return (200_000_000 * matched_blocks // total_symbols) / 1_000_000


def align_texts(target: list[str], candidate: list[str]) -> dict[str, int | float]:
    """Count normalized matching instructions and non-equal alignment hunks."""
    n_t = len(target)
    n_c = len(candidate)
    total = n_t + n_c
    if candidate == target:
        return {
            "aligned_pairs": n_t,
            "target_instructions": n_t,
            "candidate_instructions": n_c,
            "hunks": 0,
            "similarity": 1.0 if total else 0.0,
        }
    pairs = 0
    hunks = 0
    i = 0
    j = 0
    for op in LCSseq.opcodes(candidate, target):
        if op.tag == "equal":
            ai = op.src_start
            bj = op.dest_start
            if i < ai or j < bj:
                hunks += 1
            pairs += op.src_end - ai
            i = op.src_end
            j = op.dest_end
    if i < n_c or j < n_t:
        hunks += 1
    # Unit-interval ratio floored to 6dp in integers (like ``record_alignment``'s
    # percent): ``2 * pairs / total`` as a float can round a just-below-1 share
    # (19999/20000) up to 1.0 while an instruction still differs.
    similarity = (2_000_000 * pairs // total) / 1_000_000 if total else 0.0
    return {
        "aligned_pairs": pairs,
        "target_instructions": n_t,
        "candidate_instructions": n_c,
        "hunks": hunks,
        "similarity": similarity,
    }


def measure_alignment(
    cfg: ProjectConfig, target: bytes, candidate: bytes, section_va: int
) -> dict[str, int | float]:
    """Measure full compiled bytes without changing byte comparison semantics.

    Returned ``similarity`` is the unit-interval ratio (0–1). Callers that need
    the 0–100 percent scale used by ``CompareResult.similarity`` and metadata
    (``rebrew test`` / ``rebrew verify``) use :func:`record_alignment` instead;
    ``rebrew diff --json`` keeps this unit-interval field.
    """
    return align_texts(
        instruction_texts(cfg, target, section_va), instruction_texts(cfg, candidate, section_va)
    )


def _is_x86_32(cfg: ProjectConfig) -> bool:
    """True when the selected target decodes as 32-bit x86 Capstone."""
    from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE, resolve_capstone

    return (
        getattr(cfg, "arch", "") != "xtensa"
        and resolve_capstone(getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH)) == capstone.CS_ARCH_X86
        and resolve_capstone(getattr(cfg, "capstone_mode", DEFAULT_CS_MODE)) == capstone.CS_MODE_32
    )


def _fold_relocation_fields(cfg: ProjectConfig, code: bytes, offsets: Iterable[int]) -> bytes:
    """*code* with each 32-bit x86 relocation field at *offsets* set to the placeholder."""
    fields = [off for off in offsets if off >= 0 and off + 4 <= len(code)]
    if not fields or not _is_x86_32(cfg):
        return code
    patched = bytearray(code)
    for off in fields:
        patched[off : off + 4] = _RELOCATION_PLACEHOLDER
    return bytes(patched)


def record_alignment(
    cfg: ProjectConfig,
    result: CompareResult,
    target: bytes,
    section_va: int,
    evidence: dict[str, Any] | None = None,
) -> None:
    """Attach alignment, percent-scale ``similarity`` and graded scores to one compiled result.

    Sets ``result.alignment`` to :func:`align_texts`' unit-interval metrics,
    then sets ``result.similarity`` (and optional *evidence* ``similarity``)
    to that ratio × 100 floored to six decimals — the scale test/verify JSON
    and function-row metadata store. ``result.graded_similarity``,
    ``result.cfg_similarity`` and ``result.graded`` come from
    :func:`grade_instructions` and :func:`cfg_similarity`; they never enter
    *evidence*, so stored verification is unchanged.
    """
    if result.obj_bytes is None:
        return
    raw = result.full_obj_bytes if result.full_obj_bytes is not None else result.obj_bytes
    candidate = _fold_relocation_fields(cfg, raw, result.reloc_symbols)
    try:
        target_insns = _disassemble(cfg, target, section_va)
        candidate_insns = _disassemble(cfg, candidate, section_va)
    except capstone.CsError, ValueError, NotImplementedError:
        return
    result.alignment = align_texts(
        [normalize_instruction(i) for i in target_insns],
        [normalize_instruction(i) for i in candidate_insns],
    )
    # Floored to 6dp in integers, like every gated score: the raw float
    # product can round a just-below-100 share (19999/20000 pairs) up to
    # a stored 100.0 while an instruction still differs.
    _pairs = int(result.alignment["aligned_pairs"])
    _total = int(result.alignment["target_instructions"]) + int(
        result.alignment["candidate_instructions"]
    )
    result.similarity = floored_dice_percent(_pairs, _total)
    if evidence is not None:
        evidence.update(result.alignment)
        evidence["similarity"] = result.similarity
    graded = _graded_scores(
        cfg,
        target_insns,
        candidate_insns,
        target,
        len(candidate),
        section_va,
        result.reloc_symbols,
        result.reloc_referents,
    )
    result.graded_similarity = graded.pop("graded_similarity")
    result.cfg_similarity = graded.pop("cfg_similarity")
    result.graded = graded["graded"]


def measure_graded(
    cfg: ProjectConfig,
    target: bytes,
    candidate: bytes,
    section_va: int,
    reloc_symbols: Mapping[int, str],
    referents: Mapping[int, tuple[str, int]],
) -> dict[str, Any]:
    """``graded_similarity``, ``cfg_similarity`` and ``graded`` counts for a raw object body.

    *candidate* holds the object's relocation addends; fields named in
    *reloc_symbols* are folded as :func:`record_alignment` folds them.
    Used by ``rebrew diff --json``, which keeps the unfolded alignment.
    """
    folded = _fold_relocation_fields(cfg, candidate, reloc_symbols)
    return _graded_scores(
        cfg,
        _disassemble(cfg, target, section_va),
        _disassemble(cfg, folded, section_va),
        target,
        len(folded),
        section_va,
        reloc_symbols,
        referents,
    )


def measure_alignment_and_graded(
    cfg: ProjectConfig,
    target: bytes,
    candidate: bytes,
    section_va: int,
    reloc_symbols: Mapping[int, str],
    referents: Mapping[int, tuple[str, int]],
) -> dict[str, Any]:
    """Compute alignment and graded scores while sharing target disassembly."""
    target_insns = _disassemble(cfg, target, section_va)
    candidate_insns = _disassemble(cfg, candidate, section_va)
    scores: dict[str, Any] = align_texts(
        [normalize_instruction(i) for i in target_insns],
        [normalize_instruction(i) for i in candidate_insns],
    )
    folded = _fold_relocation_fields(cfg, candidate, reloc_symbols)
    folded_insns = (
        candidate_insns
        if folded is candidate or folded == candidate
        else _disassemble(cfg, folded, section_va)
    )
    scores.update(
        _graded_scores(
            cfg,
            target_insns,
            folded_insns,
            target,
            len(folded),
            section_va,
            reloc_symbols,
            referents,
        )
    )
    return scores


def _graded_scores(
    cfg: ProjectConfig,
    target_insns: Sequence[Any],
    candidate_insns: Sequence[Any],
    target: bytes,
    candidate_len: int,
    section_va: int,
    reloc_symbols: Mapping[int, str],
    referents: Mapping[int, tuple[str, int]],
) -> dict[str, Any]:
    """Graded and control-flow scores; relocation referents and CFG apply to 32-bit x86 only."""
    x86 = _is_x86_32(cfg)
    graded = grade_instructions(
        target_insns,
        candidate_insns,
        target,
        section_va,
        {off: ref for off, ref in referents.items() if off in reloc_symbols} if x86 else {},
        unresolved=[off for off in reloc_symbols if off not in referents] if x86 else [],
        x86=x86,
    )
    return {
        "graded_similarity": graded.pop("graded_similarity"),
        "cfg_similarity": cfg_similarity(
            target_insns, candidate_insns, section_va, len(target), candidate_len
        )
        if x86
        else None,
        "graded": graded,
    }


# ---------------------------------------------------------------------------
# Graded similarity
# ---------------------------------------------------------------------------

#: Pair weight in quarters for each level: L0 identical, L1 registers folded,
#: L2 registers, immediates, displacements and memory sizes folded, L3 mnemonic.
GRADED_WEIGHTS: tuple[float, ...] = (1.0, 0.75, 0.5, 0.25)
_QUARTERS = (4, 3, 2, 1)
_X86_REGISTER_RE = re.compile(
    r"\bst\(\d\)|\b(?:[re]?[abcd]x|[abcd][lh]|[re]?(?:si|di|bp|sp|ip)|(?:si|di|bp|sp)l"
    r"|r(?:[89]|1[0-5])[dwb]?|[cdefgs]s|st|[xyz]?mm\d+|[cd]r\d+)\b"
)
#: Approximate non-x86 register spellings (ARM, MIPS, PowerPC, SH, Xtensa).
_GENERIC_REGISTER_RE = re.compile(
    r"\$\w+|\b(?:[rwxvqdsfa]\d+|sp|lr|pc|fp|ip|sb|sl|ra|gp|zero|t\d|k\d)\b"
)
#: A signed or unsigned number, or the ``g`` an address folds to.
_NUMBER_RE = re.compile(r"(?:[-+]\s*)?\b(?:0x[0-9a-f]+|\d+|g)\b")
_MEM_SIZE_RE = re.compile(r"\b(?:byte|word|dword|fword|qword|tbyte|xmmword|ymmword|zmmword)\b")


def _levels(l0: str, register_re: re.Pattern[str]) -> tuple[str, str, str, str]:
    """Comparison keys of one instruction from L0 (exact) to L3 (mnemonic only).

    L1 folds register names to ``REG``; L2 also folds immediates, displacements
    (with their sign) and folded addresses to ``IMM`` and memory sizes to
    ``MEM_SIZE``, after resembl's lexer normalization.
    """
    mnemonic, _, operands = l0.partition(" ")
    folded = register_re.sub("REG", operands)
    l1 = f"{mnemonic} {folded}"
    # The sign goes with the number: ``[ebp - 8]`` and ``[ebp + 0x10]`` share a shape.
    folded = _MEM_SIZE_RE.sub("MEM_SIZE", _NUMBER_RE.sub("IMM", folded))
    return l0, l1, f"{mnemonic} {folded}", mnemonic


def _graded_keys(
    target: Sequence[str], candidate: Sequence[str], register_re: re.Pattern[str]
) -> tuple[list[tuple[str, str, str, str]], list[tuple[str, str, str, str]]]:
    """Share normalized levels within a comparison, with bounded storage."""
    memo: dict[str, tuple[str, str, str, str]] = {}

    def keys_for(text: str) -> tuple[str, str, str, str]:
        if (keys := memo.get(text)) is None:
            keys = _levels(text, register_re)
            if len(memo) < 4096:
                memo[text] = keys
        return keys

    return [keys_for(text) for text in target], [keys_for(text) for text in candidate]


def _insn_va(insn: Any) -> int:
    va = getattr(insn, "va", None)
    return int(insn.address if va is None else va)


def _hierarchical_pairs(
    t_keys: Sequence[tuple[str, ...]], c_keys: Sequence[tuple[str, ...]]
) -> list[tuple[int, int, int]]:
    """Order-preserving ``(target, candidate, level)`` pairs.

    An LCS of L0 keys anchors the alignment; each unequal hunk between
    anchors is aligned again with an LCS of the next level's keys, down to
    L3. Every LCS runs in rapidfuzz's bit-parallel C++.
    """
    pairs: list[tuple[int, int, int]] = []
    pending = [(0, len(t_keys), 0, len(c_keys), 0)]
    while pending:
        t_lo, t_hi, c_lo, c_hi, level = pending.pop()
        if t_lo >= t_hi or c_lo >= c_hi or level >= len(_QUARTERS):
            continue
        a = [t_keys[k][level] for k in range(t_lo, t_hi)]
        b = [c_keys[k][level] for k in range(c_lo, c_hi)]
        i, j = t_lo, c_lo
        for op in LCSseq.opcodes(a, b):
            if op.tag != "equal":
                continue
            pending.append((i, t_lo + op.src_start, j, c_lo + op.dest_start, level + 1))
            for k in range(op.src_end - op.src_start):
                pairs.append((t_lo + op.src_start + k, c_lo + op.dest_start + k, level))
            i, j = t_lo + op.src_end, c_lo + op.dest_end
        pending.append((i, t_hi, j, c_hi, level + 1))
    pairs.sort()
    return pairs


def _native_referent(kind: str, target: bytes, field_off: int, field_va: int) -> int | None:
    """The VA a native 32-bit x86 field references, or ``None`` past the window."""
    if field_off < 0 or field_off + 4 > len(target):
        return None
    value = int.from_bytes(target[field_off : field_off + 4], "little")
    if kind == "rel32":
        return (field_va + 4 + value) & 0xFFFFFFFF
    return value


def grade_instructions(
    target_insns: Sequence[Any],
    candidate_insns: Sequence[Any],
    target: bytes,
    section_va: int,
    referents: Mapping[int, tuple[str, int]],
    *,
    unresolved: Iterable[int] = (),
    x86: bool = True,
) -> dict[str, Any]:
    """Byte-weighted graded similarity of two decoded instruction streams.

    Each aligned pair (see :func:`_hierarchical_pairs`) weighs
    :data:`GRADED_WEIGHTS` ``[level]``: the deepest level at which the two
    instructions are equal. A pair whose candidate relocation field resolves
    (*referents*, keyed by candidate byte offset) to a VA other than the
    native field at the same instruction offset weighs 0 at every level.
    A field is compared only when both instructions have the same length;
    otherwise, and for *unresolved* field offsets, the operand keeps the
    folded comparison and counts as unresolved.

    ``graded_similarity = 100 * 2 * Σ weight * (len_t + len_c) / 2 /
    (target_bytes + candidate_bytes)`` over decoded bytes, floored to 6dp
    in integers. Equal streams with agreeing relocations give exactly 100.0;
    two empty streams give 0.0.
    """
    register_re = _X86_REGISTER_RE if x86 else _GENERIC_REGISTER_RE
    target_text = [normalize_instruction(insn) for insn in target_insns]
    candidate_text = [normalize_instruction(insn) for insn in candidate_insns]
    t_total = sum(int(i.size) for i in target_insns)
    c_total = sum(int(i.size) for i in candidate_insns)
    unresolved_offsets = set(unresolved)
    if not referents and not unresolved_offsets and target_text == candidate_text:
        return {
            "graded_similarity": 100.0 if t_total + c_total else 0.0,
            "level_pairs": [len(target_text), 0, 0, 0],
            "symbol_conflicts": 0,
            "resolved_operands": 0,
            "unresolved_operands": 0,
        }

    t_keys, c_keys = _graded_keys(target_text, candidate_text, register_re)
    pairs = _hierarchical_pairs(t_keys, c_keys)
    levels = [0, 0, 0, 0]
    resolved_operands = conflicts = unresolved_operands = 0
    weighted = 0
    for ti, ci, level in pairs:
        # A later LCS may pair instructions that also agree at an earlier level.
        for earlier in range(level):
            if t_keys[ti][earlier] == c_keys[ci][earlier]:
                level = earlier
                break
        t_insn = target_insns[ti]
        c_insn = candidate_insns[ci]
        t_size = int(t_insn.size)
        c_size = int(c_insn.size)
        conflict = False
        if referents or unresolved_offsets:
            c_off = _insn_va(c_insn) - section_va
            t_off = _insn_va(t_insn) - section_va
            for off in range(c_off, c_off + c_size - 3):
                if off in unresolved_offsets:
                    unresolved_operands += 1
                    continue
                ref = referents.get(off) if referents else None
                if ref is None:
                    continue
                kind, va = ref
                native = (
                    _native_referent(
                        kind, target, t_off + off - c_off, section_va + t_off + off - c_off
                    )
                    if t_size == c_size
                    else None
                )
                if native is None:
                    unresolved_operands += 1
                elif native == va:
                    resolved_operands += 1
                else:
                    conflicts += 1
                    conflict = True
        if conflict:
            continue
        levels[level] += 1
        weighted += _QUARTERS[level] * (t_size + c_size)
    denominator = 4 * (t_total + c_total)
    score = (100_000_000 * weighted // denominator) / 1_000_000 if denominator else 0.0
    return {
        "graded_similarity": score,
        "level_pairs": levels,
        "symbol_conflicts": conflicts,
        "resolved_operands": resolved_operands,
        "unresolved_operands": unresolved_operands,
    }


# ---------------------------------------------------------------------------
# Control-flow shape
# ---------------------------------------------------------------------------

_X86_RETURNS = frozenset({"ret", "retn", "retf", "iret", "iretd"})
_HEX_TARGET_RE = re.compile(r"0x[0-9a-f]+\Z")


def _x86_blocks(insns: Sequence[Any], section_va: int, length: int) -> tuple[list[int], int]:
    """Basic-block byte sizes and edge count of one decoded x86 function.

    Blocks start at the first instruction, at in-function branch targets
    that begin an instruction, and after every ``j*``/``loop*`` branch or
    return. ``jmp`` and returns end without fallthrough; a branch whose
    target is outside the function or indirect adds no target edge.
    """
    if not insns:
        return [], 0
    starts = {_insn_va(i) for i in insns}
    end_va = section_va + length

    def branch_target(insn: Any) -> int | None:
        op = insn.op_str.strip()
        if _HEX_TARGET_RE.match(op) is None:
            return None
        target = int(op, 16)
        return target if section_va <= target < end_va and target in starts else None

    def is_branch(mnemonic: str) -> bool:
        return mnemonic.startswith(("j", "loop"))

    leaders = {_insn_va(insns[0])}
    for idx, insn in enumerate(insns):
        mnemonic = insn.mnemonic.strip()
        if is_branch(mnemonic) or mnemonic in _X86_RETURNS:
            if idx + 1 < len(insns):
                leaders.add(_insn_va(insns[idx + 1]))
            target = branch_target(insn) if is_branch(mnemonic) else None
            if target is not None:
                leaders.add(target)
    block_of: dict[int, int] = {}
    sizes: list[int] = []
    lasts: list[Any] = []
    for insn in insns:
        va = _insn_va(insn)
        if va in leaders:
            sizes.append(0)
            lasts.append(None)
        block_of[va] = len(sizes) - 1
        sizes[-1] += int(insn.size)
        lasts[-1] = insn
    edges = 0
    for idx, last in enumerate(lasts):
        mnemonic = last.mnemonic.strip()
        if mnemonic in _X86_RETURNS:
            continue
        successors: set[int] = set()
        if is_branch(mnemonic):
            target = branch_target(last)
            if target is not None:
                successors.add(block_of[target])
        if mnemonic != "jmp" and idx + 1 < len(lasts):
            successors.add(idx + 1)
        edges += len(successors)
    return sizes, edges


def _min_max_ratio(a: int, b: int) -> float:
    if a == b:
        return 1.0
    return min(a, b) / max(a, b) if a and b else 0.0


def cfg_similarity(
    target_insns: Sequence[Any],
    candidate_insns: Sequence[Any],
    section_va: int,
    target_len: int,
    candidate_len: int,
) -> float:
    """Basic-block shape similarity (0–100) of two decoded x86 functions.

    The mean of the block-count min/max ratio, the edge-count min/max ratio
    and the cosine similarity of the block byte-size histograms, after
    resembl's ``cfg_similarity`` (which counts instructions per block).
    Floored to 6dp; 0.0 when either side decodes nothing. A diagnostic,
    not part of ``graded_similarity``.
    """
    t_sizes, t_edges = _x86_blocks(target_insns, section_va, target_len)
    c_sizes, c_edges = _x86_blocks(candidate_insns, section_va, candidate_len)
    if not t_sizes or not c_sizes:
        return 0.0
    t_hist: dict[int, int] = {}
    for size in t_sizes:
        t_hist[size] = t_hist.get(size, 0) + 1
    c_hist: dict[int, int] = {}
    for size in c_sizes:
        c_hist[size] = c_hist.get(size, 0) + 1
    if t_hist == c_hist:
        cosine = 1.0
    else:
        dot = sum(n * c_hist.get(size, 0) for size, n in t_hist.items())
        norm = math.sqrt(sum(n * n for n in t_hist.values()) * sum(n * n for n in c_hist.values()))
        cosine = min(1.0, dot / norm)
    parts = (_min_max_ratio(len(t_sizes), len(c_sizes)), _min_max_ratio(t_edges, c_edges), cosine)
    if parts == (1.0, 1.0, 1.0):
        return 100.0
    return math.floor(sum(parts) / 3 * 100_000_000) / 1_000_000
