"""near_analysis.py — classify WHY a NEAR_MATCHING function does not match.

Aligns a compiled function against its target bytes and classifies each
mismatching instruction span into a category of compiler choice:

- ``register``      — same instruction, different register allocation
- ``encoding``      — same instruction, same registers, different opcode
                      bytes (e.g. ``mov reg,reg`` as ``89 /r`` vs ``8b /r``)
- ``equivalent``    — semantically equivalent instruction selection (lea/add,
                      movzx/and, xor-zeroing, ...)
- ``reloc``         — span masked by COFF relocations that validated against
                      the target's name→VA catalog (same check as test/verify)
- ``structural``    — genuinely different instruction layout/blocking
- ``match``         — identical bytes

The verdict maps the dominant category to a suggested next step
(e.g. "register allocation — likely solvable via C-level tweaks").

The library half of the ``rebrew diagnose near`` command: it holds no Typer app
and writes nothing to a console, so the GA engine, ``probe`` and the command
itself all import it.  ``rebrew.compare.near_diag`` owns the CLI.
"""

from __future__ import annotations

import logging
import re
lazy import bisect
lazy from typing import Any

lazy import capstone  # module-level: per-call `import capstone` was ~half of analyze() time

from rebrew.binary.analysis import (
    DEFAULT_CS_ARCH,
    DEFAULT_CS_MODE,
    Insn,
    capstone_handle,
    disasm_insns,
    instruction_text,
    normalized_operands,
    resolve_capstone,
)
lazy from rebrew.binary.cfg_ged import cfg_similarity
lazy from rebrew.compare.pinned_diff import SequenceMatcherWithPins
lazy from rebrew.compare.stack_analysis import analyze_frame, compare_frames, stack_word_size
lazy from rebrew.matching.semantics import is_effective_match
lazy from rebrew.utils import agree, counted, floor_pct, truncate_text

_EMPTY_RELOCS: set[int] = set()
_DEFAULT_ARCH_MODE: tuple[int, int] | None = None

# Jump-equivalence checks — adapted from reccmp (isledecomp/reccmp, MIT
# License) ``compare/asm/fixes.py``: a flipped ``cmp`` operand order paired
# with the mirrored conditional jump, which register normalization does not
# catch.  Such spans are classified as ``equivalent`` instead of
# ``structural``.
#: Jump-mnemonic pairs compatible with a swapped cmp operand order.
ALLOWED_JUMP_SWAPS: frozenset[tuple[str, str]] = frozenset(
    {
        ("ja", "jb"),
        ("jae", "jbe"),
        ("jb", "ja"),
        ("jbe", "jae"),
        ("jg", "jl"),
        ("jge", "jle"),
        ("jl", "jg"),
        ("jle", "jge"),
        ("je", "je"),
        ("jne", "jne"),
    }
)


def jump_swap_ok(a: str, b: str) -> bool:
    """True when a, b are both jumps compatible with a swapped cmp operand order."""
    (jmp_a, *_) = a.partition(" ")
    (jmp_b, *_) = b.partition(" ")
    return (jmp_a.lower(), jmp_b.lower()) in ALLOWED_JUMP_SWAPS


logger = logging.getLogger(__name__)


# Mnemonic families treated as semantically equivalent instruction selection.
_EQUIV_FAMILIES: dict[str, tuple[str, ...]] = {
    "mov": ("mov", "lea"),
    "lea": ("mov", "lea", "add"),
    "add": ("add", "lea", "inc"),
    "inc": ("add", "inc"),
    "sub": ("sub", "dec"),
    "dec": ("sub", "dec"),
    "movzx": ("movzx", "and"),
    "and": ("movzx", "and"),
    "xor": ("xor", "mov"),
    "test": ("test", "cmp"),
    "cmp": ("test", "cmp"),
    "je": ("je", "jz"),
    "jz": ("je", "jz"),
    "jne": ("jne", "jnz"),
    "jnz": ("jne", "jnz"),
}


def _is_x86_16_or_32(cs_arch: str | int, cs_mode: str | int) -> bool:
    """True when (arch, mode) are the x86 16/32-bit disassembly modes.

    Capstone mode values are arch-scoped (``CS_MODE_32 == CS_MODE_MIPS32 ==
    CS_MODE_PPC32 == 4``, ``CS_MODE_16 == CS_MODE_SH2 == 2``), so a mode-only
    check admits mips32/ppc32/sh2 and the x86-only frame/CFG analyzers would
    then disassemble those bytes as x86.
    """
    try:
        arch = resolve_capstone(cs_arch)
        mode = resolve_capstone(cs_mode)
    except AttributeError, TypeError, ValueError:
        return False
    return arch == capstone.CS_ARCH_X86 and mode in (capstone.CS_MODE_16, capstone.CS_MODE_32)


def classify_pair(target: Insn, compiled: Insn) -> str:
    """Classify one aligned (target, compiled) instruction pair."""
    if target.raw == compiled.raw:
        return "match"
    # Mirrored conditional jump with the same displacement — the compiler
    # flipped the cmp operand order (reccmp's jump-swap equivalence).  Must
    # be checked before the same-mnemonic branch: ja/jb differ by mnemonic.
    # Capstone mnemonics carry no space, so the mnemonic pair alone decides
    # (``jump_swap_ok`` keeps the text form for direct callers/tests).
    t_mnem = target.mnemonic
    c_mnem = compiled.mnemonic
    same_ops = target.op_str == compiled.op_str
    if same_ops and (
        (t_mnem, c_mnem) in ALLOWED_JUMP_SWAPS
        or (
            not (t_mnem.islower() and c_mnem.islower())
            and (t_mnem.lower(), c_mnem.lower()) in ALLOWED_JUMP_SWAPS
        )
    ):
        return "equivalent"
    if t_mnem == c_mnem:
        if same_ops:
            # Identical disassembly, different bytes → the same instruction
            # re-encoded with a different opcode form (mov reg,reg as 89 /r
            # vs 8b /r, add reg,reg as 01 /r vs 03 /r).  Not register churn —
            # register allocation is untouched.
            return "encoding"
        if normalized_operands(target) == normalized_operands(compiled):
            return "register"
        return "structural"
    if c_mnem in _EQUIV_FAMILIES.get(t_mnem, (t_mnem,)):
        return "equivalent"
    return "structural"


def _monotonic_pins(pins: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """Drop crossing anchors, keeping *pins* strictly increasing on both sides.

    An instruction-reorder hunk (same instructions, different order) makes
    byte-identical anchors cross.  ``SequenceMatcherWithPins`` slices its
    islands by pin order and rejects crossing pins, so the reorder span
    would abort the whole diagnosis.  Dropping the crossing anchors leaves
    the remaining islands valid and diffable; the matcher's monotonicity
    guard keeps protecting direct callers.
    """
    mono: list[tuple[int, int]] = []
    last_a = last_b = -1
    for ai, bi in pins:
        if ai > last_a and bi > last_b:
            mono.append((ai, bi))
            last_a, last_b = ai, bi
    return mono


def _auto_pins(target_insns: list[Insn], compiled_insns: list[Insn]) -> list[tuple[int, int]]:
    """Anchor pairs for the pinned diff: byte-identical instructions whose
    raw encoding is unique on BOTH sides — reliable landmarks a register or
    encoding churn elsewhere cannot have produced."""
    t_pos: dict[bytes, int] = {}
    for idx, insn in enumerate(target_insns):
        raw = insn.raw
        if raw in t_pos:
            t_pos[raw] = -1
        else:
            t_pos[raw] = idx
    c_pos: dict[bytes, int] = {}
    t_get = t_pos.get
    for idx, insn in enumerate(compiled_insns):
        raw = insn.raw
        t_idx = t_get(raw, -1)
        if t_idx < 0:
            continue
        if raw in c_pos:
            c_pos[raw] = -1
        else:
            c_pos[raw] = idx
    pins = [(t_pos[raw], c_idx) for raw, c_idx in c_pos.items() if c_idx >= 0]
    return _monotonic_pins(pins)


def align_and_classify(
    target_insns: list[Insn],
    compiled_insns: list[Insn],
    reloc_offsets: set[int],
    *,
    mismatch_sites: dict[str, int] | None = None,
) -> tuple[dict[str, int], dict[str, Any] | None]:
    """Align both instruction streams and classify every byte.

    The mnemonic LCS only decides *pairing*; every aligned pair is then
    classified individually (identical bytes → match, same mnemonic with
    different registers → register, semantic-family swap → equivalent,
    mirrored conditional jump → equivalent, anything else → structural).
    Unique byte-identical instructions pin the alignment
    (:class:`~rebrew.compare.pinned_diff.SequenceMatcherWithPins`), so structural
    churn in one island cannot scramble later blocks.  A pair whose compiled
    instruction covers one of *reloc_offsets* (offsets into the compiled
    bytes) counts its target bytes as ``reloc``.  Unpaired target
    instructions (insertion/deletion) count as structural.

    Returns ``(byte_counts, first_mismatch)`` — *first_mismatch* is the
    earliest non-match (dtk ``dol diff``-style decisive diagnosis): the
    ``offset`` of the first differing instruction with its ``category`` and
    the target/compiled text, or ``None`` when everything matches.
    """
    base = target_insns[0].va if target_insns else (compiled_insns[0].va if compiled_insns else 0)
    # ``_auto_pins`` yields (target index, compiled index). The matcher reads
    # the first component as an index into ``a``, which is the compiled stream.
    raw_pins = _auto_pins(target_insns, compiled_insns)
    byte_counts: dict[str, int] = {
        "match": 0,
        "register": 0,
        "encoding": 0,
        "equivalent": 0,
        "reloc": 0,
        "structural": 0,
    }
    first_mismatch: dict[str, Any] | None = None

    def _note(category: str, target: Insn | None, compiled: Insn | None) -> None:
        nonlocal first_mismatch
        if first_mismatch is None:
            insn = target or compiled
            assert insn is not None
            first_mismatch = {
                "offset": insn.va,
                "category": category,
                "target": instruction_text(target) if target else "",
                "compiled": instruction_text(compiled) if compiled else "",
            }
            if mismatch_sites is not None:
                if target:
                    mismatch_sites["target"] = target.va
                if compiled:
                    mismatch_sites["compiled"] = compiled.va

    has_relocs = bool(reloc_offsets)
    sorted_reloc_offsets = sorted(reloc_offsets) if has_relocs else []
    n_relocs = len(sorted_reloc_offsets)
    bisect_left = bisect.bisect_left
    n_t = len(target_insns)
    # Identity fast path: when both streams have equal length, identical
    # mnemonics, and every unique-raw pin sits at the same index on both sides,
    # SequenceMatcherWithPins always yields the single identity block.
    if (
        n_t == len(compiled_insns)
        and all(ti == ci for ti, ci in raw_pins)
        and all(t.mnemonic == c.mnemonic for t, c in zip(target_insns, compiled_insns, strict=True))
    ):
        for step in range(n_t):
            t = target_insns[step]
            c = compiled_insns[step]
            if has_relocs:
                off = c.va - base
                r_idx = bisect_left(sorted_reloc_offsets, off)
                is_reloc = r_idx < n_relocs and sorted_reloc_offsets[r_idx] < off + c.size
            else:
                is_reloc = False
            if is_reloc:
                byte_counts["reloc"] += t.size
            elif t.raw == c.raw:
                byte_counts["match"] += t.size
            else:
                cat = classify_pair(t, c)
                byte_counts[cat] += t.size
                if cat != "match":
                    _note(cat, t, c)
            if t.raw == c.raw and t.op_str != c.op_str:
                _note("register", t, c)
        return byte_counts, first_mismatch

    pinned_lines = [(ci, ti) for ti, ci in raw_pins]
    matcher = SequenceMatcherWithPins(
        a=[i.mnemonic for i in compiled_insns],
        b=[i.mnemonic for i in target_insns],
        pinned_lines=pinned_lines,
    )
    for op in matcher.get_opcodes():
        a0, a1, b0, b1 = op.a_start, op.a_end, op.b_start, op.b_end
        c_len = a1 - a0
        t_len = b1 - b0
        if t_len == c_len and t_len:
            for step in range(t_len):
                t = target_insns[b0 + step]
                c = compiled_insns[a0 + step]
                if has_relocs:
                    off = c.va - base
                    r_idx = bisect_left(sorted_reloc_offsets, off)
                    is_reloc = r_idx < n_relocs and sorted_reloc_offsets[r_idx] < off + c.size
                else:
                    is_reloc = False
                if is_reloc:
                    byte_counts["reloc"] += t.size
                elif t.raw == c.raw:
                    byte_counts["match"] += t.size
                else:
                    cat = classify_pair(t, c)
                    byte_counts[cat] += t.size
                    if cat != "match":
                        _note(cat, t, c)
                if t.raw == c.raw and t.op_str != c.op_str:
                    # Register aliases can change operand width while retaining
                    # the same encoding (for example EAX versus AX on an
                    # accumulator load). Keep byte counts intact, but report the
                    # decoded operand difference as the decisive mismatch.
                    _note("register", t, c)
        elif t_len or c_len:
            # Insertion/deletion: the longer side's extra bytes are structural.
            if t_len > c_len:
                _note("structural", target_insns[b0], None)
                byte_counts["structural"] += sum(target_insns[i].size for i in range(b0, b1))
            else:
                _note("structural", None, compiled_insns[a0])
                byte_counts["structural"] += sum(compiled_insns[i].size for i in range(a0, a1))

    return byte_counts, first_mismatch


#: Suggested next steps by category. Keep them at module scope so the symptom
#: catalog (:func:`catalog_markdown`) can render it alongside the mutations.
_VERDICT_SUGGESTIONS: dict[str, str] = {
    "register": "Register allocation differs; try reordering expressions, "
    "swapping loop counters, or splitting/merging statements.",
    "encoding": "Encoding choice differs: same instructions, same registers, "
    "different opcode bytes. Byte-identity needs the original compiler "
    "version's encodings.",
    "equivalent": "Instruction selection differs; try alternative C constructs "
    "(e.g. pointer arithmetic vs indexing, cast-based masking).",
    "reloc": "Difference is confined to relocation sites; the match is RELOC-level.",
    "structural": "Control flow / block layout differs; try restructuring loops "
    "or if/else; may need a compiler-pattern workaround.",
}
#: Follow the suggestion where ``rebrew prove`` can run: it models the x86-32 ABI.
_PROOF_SUGGESTIONS: dict[str, str] = {
    "register": " Register gaps are usually PROVEN-able: run 'rebrew prove' to establish "
    "semantic equivalence without byte changes.",
    "encoding": " 'rebrew prove' can establish PROVEN equivalence.",
}


def _verdict(counts: dict[str, int], raw_total: int, *, provable: bool = True) -> tuple[str, str]:
    """Map byte-count distribution to a verdict (label, suggestion).

    *provable* adds ``rebrew prove`` to the suggestions it can settle.
    """
    if raw_total <= 0:
        # Zero decoded instructions is not a match: differing undecodable
        # bytes (or two empty buffers) classify nothing, so MATCH here
        # suppressed the BLOCKER write in near-diag and read as byte-identical
        # over work never compared.  Call out the empty comparison instead.
        return "NO INSTRUCTIONS", "No instructions to compare."
    non_match = raw_total - counts.get("match", 0)
    if non_match <= 0:
        return "MATCH", "Bytes are identical."
    # ENCODING-ONLY, the strictest near-match class: identical disassembly,
    # different opcode bytes. No C tweak changes encoding; only the exact
    # compiler version (or PROVEN) closes it. Effective/encoding-only verdicts
    # override the dominant-category logic below (shared classifier in
    # rebrew.matching.semantics).
    encoding = counts.get("encoding", 0)
    structural = counts.get("structural", 0)
    equivalent = counts.get("equivalent", 0)
    register = counts.get("register", 0)
    if structural == 0 and equivalent == 0 and register == 0 and encoding > 0:
        return (
            "ENCODING-ONLY (same instructions, different opcode bytes)",
            (
                "Every differing byte is the same instruction re-encoded with "
                "a different opcode form; the meaning is the same, the "
                "bytes are not. Byte-identity needs the original compiler "
                "version's encodings."
            )
            + (_PROOF_SUGGESTIONS["encoding"] if provable else ""),
        )
    # Verify shares this classification. Encoding-only deltas are handled above.
    if is_effective_match(structural=structural, register=register, equivalent=equivalent):
        return (
            "EFFECTIVE (matches modulo register allocation)",
            (
                "Register-allocation differences remain. "
                + ("Run 'rebrew prove' for PROVEN, or try" if provable else "Try")
                + " reordering expressions or swapping loop counters for byte identity."
            ),
        )
    dominant = max(
        ("register", "equivalent", "reloc", "structural", "encoding"),
        key=lambda k: counts.get(k, 0),
    )
    # Exact floored share: ``:.0f`` rounds 199/200 to "100%" while one
    # byte still differs elsewhere, and 1/200 to "0%" for the dominant byte.
    share_pct = floor_pct(counts.get(dominant, 0), non_match, 0)
    suggestions = _VERDICT_SUGGESTIONS
    label = f"{dominant.upper()} ({share_pct:.0f}% of delta)"
    suggestion = suggestions[dominant] + (_PROOF_SUGGESTIONS.get(dominant, "") if provable else "")
    # RELOC-dominant is "RELOC-level" only with no real bytes left (invalid
    # relocs surface as structural after DIR32/REL32 validation).
    # Equivalent/register/encoding bytes are real deltas (test/verify say
    # NEAR_MATCHING, or SIZE_MISMATCH), so never claim RELOC-level with any of them.
    if dominant == "reloc" and non_match > counts["reloc"]:
        # Name the unit: counts are INSTRUCTION-GRANULAR (a differing
        # instruction adds its whole size), so they differ from `rebrew test`'s
        # byte delta either way (guild-rebrew: 56 vs 28, 13 vs 15). See
        # guild-rebrew docs/msvc6-c-shapes.md section 108 (sibling repo, not
        # in this tree's docs/).
        suggestion = (
            "The largest part of the delta sits at relocation sites, but "
            f"{counted(non_match - counts['reloc'], 'real byte')} "
            f"{agree(non_match - counts['reloc'], 'differs', 'differ')} too, so this is not a "
            "RELOC match. Inspect the structural spans: a wrong call target or global address "
            "is likely. The count takes whole instructions; 'rebrew test' counts single bytes."
        )
    # Mention a significant secondary category: structural churn with
    # register noise needs a different fix than structural churn alone.
    secondary = max(
        (k for k in counts if k not in (dominant, "match")), key=lambda k: counts[k], default=None
    )
    # Exact integer cross-multiply: float division can round a share just
    # below 1/4 up to 0.25 at huge counts, claiming a secondary hint.
    if secondary is not None and non_match > 0 and 4 * counts[secondary] >= non_match:
        hint = re.split(r"[;:]", suggestions[secondary], maxsplit=1)[0].strip()
        if hint:
            hint = hint[0].lower() + hint[1:]
        suggestion = f"{suggestion} Also: {hint}."
    return label, suggestion


#: Blocker category → the GA mutation operators most likely to fix it.
#: Advisory only — the GA still explores the whole operator set; this tells
#: a human (or an agent) where to start.  Every category except ``reloc``
#: and ``encoding`` (deliberately empty: RELOC-level and compiler-version
#: artifacts) has at least one suggestion (enforced by test).
MUTATION_SUGGESTIONS: dict[str, list[str]] = {
    "register": [
        "mut_reorder_register_vars",
        "mut_swap_register_keywords",
        "mut_add_register_keyword",
        "mut_toggle_volatile",
        "mut_hoist_repeated_deref",
        "mut_inject_dummy_var",
        "mut_inject_dummy_array",
        "mut_scope_variable",
        "mut_reorder_declarations",
        "mut_swap_adjacent_stmts",
    ],
    "equivalent": [
        "mut_array_to_ptr_arith",
        "mut_ptr_arith_to_array",
        "mut_change_array_index_order",
        "mut_struct_vs_ptr_access",
        "mut_add_cast",
        "mut_remove_cast",
        "mut_toggle_signedness",
        "mut_if_false_to_bitand",
        "mut_fold_constant_add",
        "mut_unfold_constant_add",
        "mut_combine_ptr_arith",
        "mut_decouple_index_math",
    ],
    "structural": [
        "mut_swap_if_else",
        "mut_guard_clause",
        "mut_hoist_return",
        "mut_sink_return",
        "mut_return_to_goto",
        "mut_while_to_dowhile",
        "mut_dowhile_to_while",
        "mut_for_to_while",
        "mut_while_to_for",
        "mut_invert_loop_direction",
        "mut_duplicate_loop_body",
        "mut_hoist_common_tail",
        "mut_sink_common_tail",
        "mut_invert_if_else",
        "mut_if_to_ternary",
        "mut_ternary_to_if",
    ],
    # RELOC-level deltas are already masked by relocations — no mutation helps.
    "reloc": [],
    # Encoding-only deltas are a compiler-version artifact no C mutation
    # changes; only PROVEN or the exact original toolchain closes them.
    "encoding": [],
}


def mutation_suggestions(dominant_category: str) -> list[str]:
    """The GA operators most likely to fix *dominant_category* (advisory)."""
    return list(MUTATION_SUGGESTIONS.get(dominant_category, []))


def catalog_markdown() -> str:
    """Render the diagnose near symptom index (Kuna-style) as Markdown.

    Maps each verdict category to a suggested next step and the GA mutation
    operators most likely to help. Generated from the same registry the verdict
    logic uses, so it cannot drift.
    """
    parts = [
        "# Symptoms of a near match",
        (
            "`rebrew diagnose near` names one of these categories: what differs in most of the "
            "bytes that do not match. The mutations are the GA operators most likely to close "
            "the gap."
        ),
    ]
    for category in ("register", "encoding", "equivalent", "structural", "reloc"):
        # The terminal has no code spans, so the registry quotes a command.
        text = _VERDICT_SUGGESTIONS[category] + _PROOF_SUGGESTIONS.get(category, "")
        text = text.replace("'rebrew prove'", "`rebrew prove`")
        parts += [f"## `{category}`", text]
        if ops := mutation_suggestions(category):
            parts += ["Mutations:", "\n".join(f"- `{op}`" for op in ops)]
        else:
            parts.append("No mutation helps.")
    parts += [
        "## `effective`",
        (
            "Same instructions, different registers; the bytes differ. Run `rebrew prove` for "
            "PROVEN, or try the mutations of `register`."
        ),
        "## `match`",
        "Bytes are identical.",
    ]
    return "\n\n".join(parts) + "\n"


def first_sentence(text: str) -> str:
    """The first sentence of *text*; the periods of "e.g. indexing" end none."""
    return re.split(r"(?<=\.)(?<!e\.g\.)(?<!i\.e\.)\s+", text, maxsplit=1)[0]


def blocker_text(result: dict[str, Any]) -> str:
    """The BLOCKER metadata text for a non-MATCH verdict.

    ``NEAR_MATCHING: <verdict>: <suggestion>`` — with the top GA mutation
    operators inserted between them when present: the mutations are the
    first steps to try, so they outrank the rest of the suggestion
    when the 200-char budget runs out (the full suggestion stays visible in
    the diagnose near live output).
    """
    verdict = result.get("verdict", "")
    suggestion = result.get("suggestion", "")
    mutations = result.get("mutations") or []
    text = f"NEAR_MATCHING: {verdict}"
    if mutations:
        text += "; try: " + ", ".join(mutations[:5])
    if suggestion:
        if len(text) + len(suggestion) + 2 <= 200:
            text += f": {suggestion}"
        else:
            # Only the suggestion's first sentence survives a tight budget.
            head = first_sentence(suggestion)
            if len(text) + len(head) + 2 <= 200:
                text += f": {head}"
    return truncate_text(text, 200)


def analyze(
    target_bytes: bytes,
    compiled_bytes: bytes,
    reloc_offsets: set[int] | None,
    va: int,
    cs_arch: str | int = DEFAULT_CS_ARCH,
    cs_mode: str | int = DEFAULT_CS_MODE,
    *,
    explain_defs: bool = False,
) -> dict[str, Any]:
    """Full classification of a NEAR_MATCHING pair.

    *reloc_offsets* is the set of VALIDATED relocation sites (offsets that
    survived the same DIR32/REL32 address check as ``rebrew test``).
    """
    global _DEFAULT_ARCH_MODE
    if cs_arch == DEFAULT_CS_ARCH and cs_mode == DEFAULT_CS_MODE:
        dm = _DEFAULT_ARCH_MODE
        if dm is None:
            dm = (resolve_capstone(DEFAULT_CS_ARCH), resolve_capstone(DEFAULT_CS_MODE))
            _DEFAULT_ARCH_MODE = dm
        arch_int: str | int = dm[0]
        mode_int: str | int = dm[1]
        is_x86_16_32 = True
        md = capstone_handle(dm[0], dm[1])
        target_insns = [
            Insn(a, s, m, o, target_bytes[a - va : a - va + s])
            for a, s, m, o in md.disasm_lite(target_bytes, va)
        ]
        compiled_insns = [
            Insn(a, s, m, o, compiled_bytes[a - va : a - va + s])
            for a, s, m, o in md.disasm_lite(compiled_bytes, va)
        ]
    else:
        try:
            arch_int = resolve_capstone(cs_arch)
            mode_int = resolve_capstone(cs_mode)
        except AttributeError, TypeError, ValueError:
            arch_int = cs_arch
            mode_int = cs_mode
        if isinstance(arch_int, int) and isinstance(mode_int, int):
            md = capstone_handle(arch_int, mode_int)
            target_insns = [
                Insn(a, s, m, o, target_bytes[a - va : a - va + s])
                for a, s, m, o in md.disasm_lite(target_bytes, va)
            ]
            compiled_insns = [
                Insn(a, s, m, o, compiled_bytes[a - va : a - va + s])
                for a, s, m, o in md.disasm_lite(compiled_bytes, va)
            ]
            is_x86_16_32 = arch_int == capstone.CS_ARCH_X86 and mode_int in (
                capstone.CS_MODE_16,
                capstone.CS_MODE_32,
            )
        else:
            target_insns = disasm_insns(target_bytes, va, arch_int, mode_int)
            compiled_insns = disasm_insns(compiled_bytes, va, arch_int, mode_int)
            is_x86_16_32 = False
    reloc_set = set(reloc_offsets) if reloc_offsets else _EMPTY_RELOCS
    sites: dict[str, int] | None = {} if explain_defs else None
    counts, first_mismatch = align_and_classify(
        target_insns, compiled_insns, reloc_set, mismatch_sites=sites
    )
    raw_total = sum(counts.values())
    provable = arch_int == capstone.CS_ARCH_X86 and mode_int == capstone.CS_MODE_32
    label, suggestion = _verdict(counts, raw_total, provable=provable)
    # ``raw_total`` is reported and stays 0 when nothing disassembles; the
    # percent denominator is separate so the divide guard is never reported
    # (sharing it made a zero-instruction pair report ``bytes: 1``).
    denom = raw_total or 1
    dominant = label.split(" (")[0].lower() if label != "MATCH" else "match"
    if dominant == "effective":
        # EFFECTIVE means register allocation: suggest the register category's
        # mutations (reordering expressions, swapping loop counters).
        dominant = "register"
    elif dominant == "encoding-only":
        # ENCODING-ONLY has no fixable mutation list (compiler-version
        # artifact) — the category's empty list is the answer.
        dominant = "encoding"
    mutations = mutation_suggestions(dominant)
    # Add operators for a significant secondary category (>=15% of the delta,
    # e.g. register under STRUCTURAL), which a dominant-only list misses.
    non_match = raw_total - counts["match"]
    if non_match > 0:
        secondary = max(
            (k for k in counts if k not in (dominant, "match", "reloc")),
            key=lambda k: counts[k],
            default=None,
        )
        # Exact integer cross-multiply (100 * n >= 15 * non_match): a
        # float ratio rounds a just-below 15% share up to 0.15 at scale.
        if secondary and 100 * counts[secondary] >= 15 * non_match:
            for op in mutation_suggestions(secondary):
                if op not in mutations:
                    mutations.append(op)
    result: dict[str, Any] = {
        "va": f"0x{va:08x}",
        "target_insns": len(target_insns),
        "compiled_insns": len(compiled_insns),
        "bytes": raw_total,
        "categories": {
            k: {
                "bytes": v,
                "percent": (
                    0.0
                    if v <= 0
                    else ((1000 * v) // denom) / 10.0
                    if type(v) is int and type(denom) is int and denom > 0
                    else floor_pct(v, denom)
                ),
            }
            for k, v in counts.items()
        },
        "verdict": label,
        "suggestion": suggestion,
        "mutations": mutations,
        "first_mismatch": first_mismatch,
        "frame": _frame_comparison(
            target_bytes,
            compiled_bytes,
            va,
            arch_int,
            mode_int,
            target_insns=target_insns,
            compiled_insns=compiled_insns,
            is_x86=is_x86_16_32,
        ),
        "cfg": _cfg_score(
            target_bytes,
            compiled_bytes,
            va,
            mode_int,
            arch_int,
            target_insns=target_insns,
            compiled_insns=compiled_insns,
            is_x86=is_x86_16_32,
        ),
    }
    if sites is not None:
        from rebrew.compare.reaching_defs import explain_mismatch

        result["reaching_definitions"] = explain_mismatch(
            target_bytes, compiled_bytes, va, arch_int, mode_int, sites
        )
    return result


def _cfg_score(
    target_bytes: bytes,
    compiled_bytes: bytes,
    va: int,
    cs_mode: str | int,
    cs_arch: str | int = DEFAULT_CS_ARCH,
    *,
    target_insns: list[Insn] | None = None,
    compiled_insns: list[Insn] | None = None,
    is_x86: bool | None = None,
) -> dict[str, Any] | None:
    """CFG structural similarity (cfg_ged) for the pair — best-effort.

    A control-flow-aware complement to the byte classification: identical
    structure with different registers scores high, a loop-vs-linear flow
    mismatch scores low.  ``None`` for non-x86 modes or when disassembly
    fails — never raises.
    """
    try:
        if is_x86 is None:
            is_x86 = _is_x86_16_or_32(cs_arch, cs_mode)
        if not is_x86:
            return None
        mode = cs_mode if isinstance(cs_mode, int) else resolve_capstone(cs_mode)
        return cfg_similarity(
            target_bytes,
            compiled_bytes,
            va,
            mode,
            target_insns=target_insns,
            candidate_insns=compiled_insns,
        )
    except Exception:  # cfg info is best-effort
        logger.debug("CFG similarity failed at 0x%08x", va, exc_info=True)
        return None


def _frame_comparison(
    target_bytes: bytes,
    compiled_bytes: bytes,
    va: int,
    cs_arch: str | int,
    cs_mode: str | int,
    *,
    target_insns: list[Insn] | None = None,
    compiled_insns: list[Insn] | None = None,
    is_x86: bool | None = None,
) -> dict[str, Any] | None:
    """Stack-frame comparison (``rebrew diagnose stack``) for the pair — best-effort.

    Derived from disassembly on both sides (no PDB).  A frame delta is a
    per-function flag symptom (/Oy, /O1 vs /O2, /Gs, calling convention) and
    complements the register/structural byte classification.  ``None`` for
    non-x86 modes or when disassembly fails — never raises.
    """
    try:
        if is_x86 is None:
            is_x86 = _is_x86_16_or_32(cs_arch, cs_mode)
        if not is_x86:
            return None
        mode = cs_mode if isinstance(cs_mode, int) else resolve_capstone(cs_mode)
        return compare_frames(
            analyze_frame(target_bytes, va, mode, insns=target_insns),
            analyze_frame(compiled_bytes, va, mode, insns=compiled_insns),
            word=stack_word_size(mode),
        )
    except Exception:  # frame info is best-effort
        logger.debug("frame comparison failed at 0x%08x", va, exc_info=True)
        return None
