"""Instruction alignment shared by comparison reports and statement search."""

from __future__ import annotations

import re
import threading
from difflib import Match, SequenceMatcher
from typing import Any, Protocol, override
lazy from collections.abc import Callable, Iterable, Sequence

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


def instruction_texts(cfg: ProjectConfig, target_bytes: bytes, section_va: int) -> list[str]:
    """The target's normalized instruction texts, built once per climb.

    Climb caches the target side across candidate swaps. Architecture and
    mode come from the selected target for both sides of every comparison.
    """
    if getattr(cfg, "arch", "") == "xtensa":
        from rebrew.compiler.xtensa import disassemble_xtensa

        insns = disassemble_xtensa(cfg, target_bytes, section_va)
        return [normalize_instruction(i) for i in insns]

    # Imported here, not at module scope, so a test that swaps the disassembler
    # on rebrew.binary.analysis is seen by the call that follows.
    from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE, disasm_insns

    insns = disasm_insns(
        target_bytes,
        section_va,
        getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH),
        getattr(cfg, "capstone_mode", DEFAULT_CS_MODE),
    )
    return [normalize_instruction(i) for i in insns]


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


def _fold_relocation_fields(cfg: ProjectConfig, code: bytes, offsets: Iterable[int]) -> bytes:
    """*code* with each 32-bit x86 relocation field at *offsets* set to the placeholder."""
    from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE, resolve_capstone

    fields = [off for off in offsets if off >= 0 and off + 4 <= len(code)]
    if (
        not fields
        or getattr(cfg, "arch", "") == "xtensa"
        or resolve_capstone(getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH)) != capstone.CS_ARCH_X86
        or resolve_capstone(getattr(cfg, "capstone_mode", DEFAULT_CS_MODE)) != capstone.CS_MODE_32
    ):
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
    """Attach alignment and percent-scale ``similarity`` to one compiled result.

    Sets ``result.alignment`` to :func:`measure_alignment`'s unit-interval
    metrics, then sets ``result.similarity`` (and optional *evidence*
    ``similarity``) to that ratio × 100 floored to six decimals — the scale
    test/verify JSON and function-row metadata store.
    """
    if result.obj_bytes is None:
        return
    candidate = result.full_obj_bytes if result.full_obj_bytes is not None else result.obj_bytes
    candidate = _fold_relocation_fields(cfg, candidate, result.reloc_symbols)
    try:
        result.alignment = measure_alignment(cfg, target, candidate, section_va)
    except capstone.CsError, ValueError, NotImplementedError:
        return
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
