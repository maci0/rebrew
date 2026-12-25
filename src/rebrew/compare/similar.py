"""Binary similarity search — rank functions by structural similarity.

Finds functions in the target binary that are structurally similar to a query
function: same opcode mix, similar call/branch density.  Useful for
prioritising which STUBs to tackle next — structurally similar functions are
likely to share the same optimisation approach (and often the same source).

Pure local analysis: capstone for disassembly, numpy for the histogram cosine.
No external service.
"""

from __future__ import annotations

lazy import math
lazy from collections.abc import Iterator
lazy from functools import partial
lazy from typing import Any

import typer
lazy import capstone

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    parse_va,
    require_config,
    require_non_negative,
    require_positive_size,
)
from rebrew.compare.instruction_clones import (
    MIN_RUN_INSTRUCTIONS,
    cluster_units,
    find_common_runs,
    function_units,
    load_function_units,
)
lazy from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE, cs_iter_state
lazy from rebrew.config import ProjectConfig
lazy from rebrew.formats.binary_loader import X86_MAX_INSN_BYTES
lazy from rebrew.matcher.scoring import (
    X86_32_GRP1_MNEMS,
    X86_32_JCC_MNEMS,
    X86_32_MODRM_MNEMS,
    X86_32_ONE_BYTE_MNEMS,
    get_cs,
)
lazy from rebrew.utils import TerminalTable, floor_places, try_parse_int, untrusted_ident

#: Smallest duplicate group ``rebrew similarity function --cluster`` reports.
MIN_CLUSTER_SIZE = 2

#: A cosine this close to 1.0 is float noise from identical histograms
#: (``sqrt(2)*sqrt(2)`` is 2.000...4, so ``2/norms`` lands a few ulp below
#: 1.0). Snap like ``binary.cfg_ged``: without it, identical signatures
#: score 99.999999 and a just-below-cut pair cannot be told from dust by
#: flooring alone. An absolute 1e-12 snap would credit a one-instruction
#: swap in a million-instruction body (true cosine 1 - 5e-13) as perfect.
_COSINE_ONE_EPS = 8 * 2.220446049250313e-16

#: x86-32 group 2 (shift/rotate) mnemonics indexed by ModRM reg field (reg 6 falls back to Capstone).
_X86_32_GRP2_MNEMS: tuple[str | None, ...] = (
    "rol",
    "ror",
    "rcl",
    "rcr",
    "shl",
    "shr",
    None,
    "sar",
)
#: x86-32 group 3 (F6/F7) mnemonics for reg 2..7 (reg 0 = test+imm, reg 1 falls back to Capstone).
_X86_32_GRP3_UNARY: tuple[str | None, ...] = (
    None,
    None,
    "not",
    "neg",
    "mul",
    "imul",
    "div",
    "idiv",
)
#: Single-byte accumulator-immediate opcodes: 0x04..0x3C step 8 (imm8) and 0x05..0x3D step 8 (imm32).
_X86_32_IMM2_MNEMS: tuple[str | None, ...] = tuple(
    "mov"
    if 0xB0 <= op <= 0xB7
    else "test"
    if op == 0xA8
    else "jmp"
    if op == 0xEB
    else "push"
    if op == 0x6A
    else ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")[op >> 3]
    if op <= 0x3C and (op & 7) == 4
    else None
    for op in range(256)
)
_X86_32_IMM5_MNEMS: tuple[str | None, ...] = tuple(
    "call"
    if op == 0xE8
    else "jmp"
    if op == 0xE9
    else "mov"
    if (0xB8 <= op <= 0xBF or 0xA0 <= op <= 0xA3)
    else "push"
    if op == 0x68
    else "test"
    if op == 0xA9
    else ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp")[op >> 3]
    if op <= 0x3D and (op & 7) == 5
    else None
    for op in range(256)
)


def _modrm_len_32(code: bytes, modrm_pos: int, code_len: int) -> int:
    """Byte length of x86-32 ModRM + optional SIB + optional displacement, or -1 if truncated."""
    modrm = code[modrm_pos]
    mod = modrm >> 6
    if mod == 3:
        return 1
    rm = modrm & 7
    if mod == 1:
        return 3 if rm == 4 else 2
    if mod == 0:
        if rm == 5:
            return 5
        if rm == 4:
            if modrm_pos + 1 >= code_len:
                return -1
            return 6 if (code[modrm_pos + 1] & 7) == 5 else 2
        return 1
    return 6 if rm == 4 else 5


def _x86_32_histogram(code: bytes, va: int, md: Any) -> dict[str, int]:
    """Build a mnemonic histogram for x86-32 *code* with Capstone fallback for rare ops."""
    code_len = len(code)
    mnemonics: dict[str, int] = {}
    mnem_get = mnemonics.get
    one_byte = X86_32_ONE_BYTE_MNEMS
    fast_modrm = X86_32_MODRM_MNEMS
    jcc_mnems = X86_32_JCC_MNEMS
    grp1_mnems = X86_32_GRP1_MNEMS
    grp2_mnems = _X86_32_GRP2_MNEMS
    grp3_unary = _X86_32_GRP3_UNARY
    imm2_mnems = _X86_32_IMM2_MNEMS
    imm5_mnems = _X86_32_IMM5_MNEMS
    mv: memoryview | None = None
    iter_state: Any = False
    csh: Any = None
    pos = 0
    while pos < code_len:
        op0 = code[pos]
        m1 = one_byte[op0]
        if m1 is not None:
            mnemonics[m1] = mnem_get(m1, 0) + 1
            pos += 1
            continue
        mm = fast_modrm[op0]
        if mm is not None and pos + 2 <= code_len:
            modrm = code[pos + 1]
            mod = modrm >> 6
            rm = modrm & 7
            if mod == 3:
                if op0 != 0x8D:
                    mnemonics[mm] = mnem_get(mm, 0) + 1
                    pos += 2
                    continue
            elif mod == 1:
                ilen = 4 if rm == 4 else 3
                if pos + ilen <= code_len:
                    mnemonics[mm] = mnem_get(mm, 0) + 1
                    pos += ilen
                    continue
            elif mod == 0:
                if rm == 5:
                    if pos + 6 <= code_len:
                        mnemonics[mm] = mnem_get(mm, 0) + 1
                        pos += 6
                        continue
                elif rm == 4:
                    if pos + 3 <= code_len:
                        ilen = 7 if (code[pos + 2] & 7) == 5 else 3
                        if pos + ilen <= code_len:
                            mnemonics[mm] = mnem_get(mm, 0) + 1
                            pos += ilen
                            continue
                else:
                    mnemonics[mm] = mnem_get(mm, 0) + 1
                    pos += 2
                    continue
            else:
                ilen = 7 if rm == 4 else 6
                if pos + ilen <= code_len:
                    mnemonics[mm] = mnem_get(mm, 0) + 1
                    pos += ilen
                    continue
        m5 = imm5_mnems[op0]
        if m5 is not None and pos + 5 <= code_len:
            mnemonics[m5] = mnem_get(m5, 0) + 1
            pos += 5
            continue
        m2 = imm2_mnems[op0]
        if m2 is not None and pos + 2 <= code_len:
            mnemonics[m2] = mnem_get(m2, 0) + 1
            pos += 2
            continue
        if 0x70 <= op0 <= 0x7F and pos + 2 <= code_len:
            jm = jcc_mnems[op0 - 0x70]
            mnemonics[jm] = mnem_get(jm, 0) + 1
            pos += 2
            continue
        if op0 == 0xC2 and pos + 3 <= code_len:
            mnemonics["ret"] = mnem_get("ret", 0) + 1
            pos += 3
            continue
        if op0 in (0x80, 0x81, 0x83) and pos + 2 <= code_len:
            mlen = _modrm_len_32(code, pos + 1, code_len)
            imm_len = 4 if op0 == 0x81 else 1
            if mlen > 0 and pos + 1 + mlen + imm_len <= code_len:
                gm = grp1_mnems[(code[pos + 1] >> 3) & 7]
                mnemonics[gm] = mnem_get(gm, 0) + 1
                pos += 1 + mlen + imm_len
                continue
        if op0 in (0xC6, 0xC7) and pos + 2 <= code_len and ((code[pos + 1] >> 3) & 7) == 0:
            mlen = _modrm_len_32(code, pos + 1, code_len)
            imm_len = 4 if op0 == 0xC7 else 1
            if mlen > 0 and pos + 1 + mlen + imm_len <= code_len:
                mnemonics["mov"] = mnem_get("mov", 0) + 1
                pos += 1 + mlen + imm_len
                continue
        if op0 in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3) and pos + 2 <= code_len:
            g2 = grp2_mnems[(code[pos + 1] >> 3) & 7]
            if g2 is not None:
                mlen = _modrm_len_32(code, pos + 1, code_len)
                imm_len = 1 if op0 <= 0xC1 else 0
                if mlen > 0 and pos + 1 + mlen + imm_len <= code_len:
                    mnemonics[g2] = mnem_get(g2, 0) + 1
                    pos += 1 + mlen + imm_len
                    continue
        if op0 in (0xF6, 0xF7) and pos + 2 <= code_len:
            reg = (code[pos + 1] >> 3) & 7
            if reg == 0:
                mlen = _modrm_len_32(code, pos + 1, code_len)
                imm_len = 4 if op0 == 0xF7 else 1
                if mlen > 0 and pos + 1 + mlen + imm_len <= code_len:
                    mnemonics["test"] = mnem_get("test", 0) + 1
                    pos += 1 + mlen + imm_len
                    continue
            else:
                g3 = grp3_unary[reg]
                if g3 is not None:
                    mlen = _modrm_len_32(code, pos + 1, code_len)
                    if mlen > 0 and pos + 1 + mlen <= code_len:
                        mnemonics[g3] = mnem_get(g3, 0) + 1
                        pos += 1 + mlen
                        continue
        if op0 == 0x0F and pos + 3 <= code_len:
            op1 = code[pos + 1]
            if 0x80 <= op1 <= 0x8F and pos + 6 <= code_len:
                jm = jcc_mnems[op1 - 0x80]
                mnemonics[jm] = mnem_get(jm, 0) + 1
                pos += 6
                continue
            if op1 in (0xB6, 0xB7, 0xBE, 0xBF, 0xAF):
                mlen = _modrm_len_32(code, pos + 2, code_len)
                if mlen > 0 and pos + 2 + mlen <= code_len:
                    mn = (
                        "movzx"
                        if op1 in (0xB6, 0xB7)
                        else ("movsx" if op1 in (0xBE, 0xBF) else "imul")
                    )
                    mnemonics[mn] = mnem_get(mn, 0) + 1
                    pos += 2 + mlen
                    continue
        if op0 == 0x2E and pos + 3 <= code_len and code[pos + 1] == 0x8D:
            modrm = code[pos + 2]
            if (modrm >> 6) != 3:
                mlen = _modrm_len_32(code, pos + 2, code_len)
                if mlen > 0 and pos + 2 + mlen <= code_len:
                    mnemonics["lea"] = mnem_get("lea", 0) + 1
                    pos += 2 + mlen
                    continue
        if op0 == 0x66 and pos + 2 <= code_len:
            op1 = code[pos + 1]
            if op1 == 0x90:
                mnemonics["nop"] = mnem_get("nop", 0) + 1
                pos += 2
                continue
            if op1 in (0x81, 0x83) and pos + 3 <= code_len:
                mlen = _modrm_len_32(code, pos + 2, code_len)
                imm_len = 2 if op1 == 0x81 else 1
                if mlen > 0 and pos + 2 + mlen + imm_len <= code_len:
                    gm = grp1_mnems[(code[pos + 2] >> 3) & 7]
                    mnemonics[gm] = mnem_get(gm, 0) + 1
                    pos += 2 + mlen + imm_len
                    continue
            if op1 == 0x85 and pos + 3 <= code_len:
                mlen = _modrm_len_32(code, pos + 2, code_len)
                if mlen > 0 and pos + 2 + mlen <= code_len:
                    mnemonics["test"] = mnem_get("test", 0) + 1
                    pos += 2 + mlen
                    continue
        if op0 == 0xFF and pos + 2 <= code_len:
            reg = (code[pos + 1] >> 3) & 7
            ff_mnem = (
                "inc"
                if reg == 0
                else "dec"
                if reg == 1
                else "call"
                if reg == 2
                else "jmp"
                if reg == 4
                else "push"
                if reg == 6
                else None
            )
            if ff_mnem is not None:
                mlen = _modrm_len_32(code, pos + 1, code_len)
                if mlen > 0 and pos + 1 + mlen <= code_len:
                    mnemonics[ff_mnem] = mnem_get(ff_mnem, 0) + 1
                    pos += 1 + mlen
                    continue
        if op0 == 0xDD and pos + 2 <= code_len:
            modrm = code[pos + 1]
            if 0xD8 <= modrm <= 0xDF:
                mnemonics["fstp"] = mnem_get("fstp", 0) + 1
                pos += 2
                continue
            if (modrm >> 6) != 3:
                reg = (modrm >> 3) & 7
                if reg in {0, 3}:
                    mlen = _modrm_len_32(code, pos + 1, code_len)
                    if mlen > 0 and pos + 1 + mlen <= code_len:
                        mn = "fld" if reg == 0 else "fstp"
                        mnemonics[mn] = mnem_get(mn, 0) + 1
                        pos += 1 + mlen
                        continue
        if iter_state is False:
            csh = getattr(md, "csh", None)
            iter_state = cs_iter_state() if csh is not None else None
        if iter_state is not None:
            (
                disasm_iter,
                c_code,
                c_size,
                c_addr,
                c_code_ref,
                c_size_ref,
                c_addr_ref,
                insn,
                insn_ref,
            ) = iter_state
            insn_slice = code[pos : pos + X86_MAX_INSN_BYTES]
            c_code.value = insn_slice
            c_size.value = len(insn_slice)
            c_addr.value = va + pos
            if not disasm_iter(csh, c_code_ref, c_size_ref, c_addr_ref, insn_ref):
                break
            mnemonic = insn.mnemonic.decode("ascii")
            mnemonics[mnemonic] = mnem_get(mnemonic, 0) + 1
            pos += insn.size
            continue
        if mv is None:
            mv = memoryview(code)
        decoded = next(md.disasm_lite(mv[pos : pos + X86_MAX_INSN_BYTES], va + pos, count=1), None)
        if decoded is None:
            break
        _, size, mnemonic, _ = decoded
        mnemonics[mnemonic] = mnem_get(mnemonic, 0) + 1
        pos += size
    return mnemonics


def _disasm_signature_resolved(
    code: bytes, va: int, arch: int, mode: int, md: Any
) -> dict[str, Any] | None:
    if not code:
        return None
    if arch == capstone.CS_ARCH_X86 and mode == capstone.CS_MODE_32:
        mnemonics = _x86_32_histogram(code, va, md)
    else:
        mnemonics = {}
        mnem_get = mnemonics.get
        for _, _, mnemonic, _ in md.disasm_lite(code, va):
            mnemonics[mnemonic] = mnem_get(mnemonic, 0) + 1
    if not mnemonics:
        return None
    calls = 0
    branches = 0
    for mnemonic, count in mnemonics.items():
        if mnemonic:
            m0 = mnemonic[0]
            if m0 == "j":
                branches += count
            elif m0 == "c" and mnemonic.startswith("call"):
                calls += count
    return {"histogram": mnemonics, "calls": calls, "branches": branches, "size": len(code)}


def disasm_signature(
    code: bytes, va: int, cs_arch: int | str, cs_mode: int | str
) -> dict[str, Any] | None:
    """Disassemble *code* and build a structural signature.

    Signature: mnemonic histogram, call/branch counts and the byte length.
    The length is part of the signature so :func:`similarity_score` can
    penalise a size difference on its own: without it a 40-byte function
    whose opcode mix sits inside a 400-byte function scored in the high 90s
    against it (the source importer then offered that one source for dozens of
    unrelated destinations).  Returns ``None`` when nothing disassembles
    (empty or undecodable input).
    """
    if not code:
        return None
    arch = cs_arch if isinstance(cs_arch, int) else int(getattr(capstone, cs_arch))
    mode = cs_mode if isinstance(cs_mode, int) else int(getattr(capstone, cs_mode))
    return _disasm_signature_resolved(code, va, arch, mode, get_cs(arch, mode))


def clean_count(value: Any) -> float:
    """One signature count as a finite float > 0, or 0.0 when it is not.

    Single reading shared by the scalar lane here and the vectorised
    ``score_matrix`` in binary similarity: bools, non-finite floats and
    negative counts read as zero, and a huge int past float range
    saturates to 0.0 instead of raising ``OverflowError``.
    """
    if isinstance(value, bool):
        return 0.0
    try:
        cleaned = float(value)
    except OverflowError, TypeError, ValueError:
        return 0.0
    return cleaned if math.isfinite(cleaned) and cleaned > 0 else 0.0


# Ints below this convert to float exactly enough for a cosine ratio and
# well below float64 overflow (~1.8e308); past it, ``clean_count`` decides.
MAX_SAFE_INT = 1 << 1000
#: Ints below this cannot overflow float64 when squared and summed over a histogram.
_FAST_COSINE_INT_CAP = 1 << 100


def _clean_histogram(hist: dict[str, int]) -> dict[str, float]:
    """Positive counts of *hist* as floats, via :func:`clean_count`.

    Plain ints inside the exact-float window keep the ``float(v)`` fast
    path; every other value (huge int, float, non-numeric) goes through
    ``clean_count`` so the scalar lane cleans exactly like ``score_matrix``.
    """
    clean: dict[str, float] = {}
    for m, v in hist.items():
        if type(v) is int:
            if 0 < v < MAX_SAFE_INT:
                clean[m] = float(v)
            elif v > 0:
                c = clean_count(v)
                if c > 0:
                    clean[m] = c
        elif (c := clean_count(v)) > 0:
            clean[m] = c
    return clean


def _cosine(hist_a: dict[str, int], hist_b: dict[str, int]) -> float:
    """Cosine similarity between two mnemonic histograms (0.0-1.0).

    Scalar lane for the single-pair caller (``similarity_score``): building
    a 1x1 numpy score matrix per call cost ~60us vs ~4us here (measured),
    and callers score one candidate at a time in loops. Batch callers keep
    the vectorised ``score_matrix`` path in :func:`similarity_scores`.
    Counts are read via :func:`clean_count`, matching ``score_matrix``'s
    cleaning, its per-row max scale (which cancels in the cosine and keeps
    huge counts finite), and its zero-norm -> 0.0 rule.
    """
    if not hist_a or not hist_b:
        return 0.0
    # Fast path: plain positive ints below 2**100 (every real disassembly
    # histogram) avoid allocating two cleaned dicts and per-element scaling.
    int_type = int
    cap = _FAST_COSINE_INT_CAP
    fast = True
    norm_sq_a = 0
    for v in hist_a.values():
        if type(v) is int_type and 0 < v < cap:
            norm_sq_a += v * v
        else:
            fast = False
            break
    if fast:
        norm_sq_b = 0
        for v in hist_b.values():
            if type(v) is int_type and 0 < v < cap:
                norm_sq_b += v * v
            else:
                fast = False
                break
        if fast:
            dot_i = 0
            if len(hist_a) <= len(hist_b):
                b_get = hist_b.get
                for m, va in hist_a.items():
                    vb = b_get(m)
                    if vb is not None:
                        dot_i += va * vb
            else:
                a_get = hist_a.get
                for m, vb in hist_b.items():
                    va = a_get(m)
                    if va is not None:
                        dot_i += va * vb
            if dot_i <= 0:
                return 0.0
            cosine = dot_i / (math.sqrt(norm_sq_a) * math.sqrt(norm_sq_b))
            if cosine > 1.0 - _COSINE_ONE_EPS:
                return 1.0
            return cosine

    clean_a = _clean_histogram(hist_a)
    if not clean_a:
        return 0.0
    clean_b = _clean_histogram(hist_b)
    if not clean_b:
        return 0.0
    # Scale by each side's max like score_matrix: an unscaled 1e308 count
    # overflows the dot/norm to inf, where the vectorised path reads 1.0
    # for identical histograms. The scale cancels in the cosine.
    scale_a = max(clean_a.values())
    scale_b = max(clean_b.values())
    if len(clean_a) <= len(clean_b):
        dot = sum(
            (va / scale_a) * (vb / scale_b)
            for m, va in clean_a.items()
            if (vb := clean_b.get(m)) is not None
        )
    else:
        dot = sum(
            (vb / scale_b) * (va / scale_a)
            for m, vb in clean_b.items()
            if (va := clean_a.get(m)) is not None
        )
    if not dot > 0.0:
        return 0.0
    norm_a = math.sqrt(sum((c / scale_a) ** 2 for c in clean_a.values()))
    norm_b = math.sqrt(sum((c / scale_b) ** 2 for c in clean_b.values()))
    if not (norm_a > 0.0 and norm_b > 0.0):
        return 0.0
    cosine = min(1.0, max(0.0, dot / (norm_a * norm_b)))
    # Identical histograms: norms are sqrt of a sum of squares, so the
    # quotient sits a few ulp below 1.0; snap before weighting so a perfect
    # match stays 100.0 after flooring (see ``_COSINE_ONE_EPS``).
    if cosine > 1.0 - _COSINE_ONE_EPS:
        return 1.0
    return cosine


def _unscale_cosine(scaled: float) -> float:
    raw = scaled / 60.0
    if not math.isfinite(raw):
        return 0.0
    return min(1.0, max(0.0, raw))


#: Ints outside ``(-n, n)`` are not all exact as float64. The int fast path
#: keeps exact ratios there (see ``test_ratio_unequal_huge_counts_do_not_read_as_equal``);
#: ``clean_count`` / ``score_matrix`` collapse some unequal pairs to 1.0. The
#: ``__debug__`` parity check below only covers the exact-float window.
_RATIO_EXACT_INT = 1 << 53


def _ratio(a: Any, b: Any, *, _via_clean_count: bool = False) -> float:
    """1.0 when equal (including both zero), min/max otherwise, 0.0 when exactly one side is zero.

    A negative count is not a count: treating it as zero keeps the term
    in 0-1, where min/max of opposite-signed operands is negative and
    of two negatives exceeds 1 (e.g. -2/-10 = 5.0).  A non-finite side
    (NaN/inf from a corrupt signature) reads as zero for the same reason:
    ``max(NaN, 0)`` is order-dependent and ``min(NaN, b) / max(NaN, b)``
    is NaN, which then poisoned the score, its ``--min-score`` gate
    (``NaN >= m`` is always False) and its JSON output (``NaN`` is not
    valid JSON).

    ``_via_clean_count`` forces the ``clean_count`` lane so a caller can prove
    the plain-int fast path keeps the same answers inside the exact-float
    window (``_RATIO_EXACT_INT``).
    """
    # Fast path for plain-int counts (every real signature): ``type(v) is
    # int`` excludes ``bool`` by design; other inputs fall through below so
    # float/NaN/huge-int semantics are unchanged.
    if not _via_clean_count and type(a) is int and type(b) is int:
        a = max(a, 0)
        b = max(b, 0)
        if a == b:
            return 1.0
        if a == 0 or b == 0:
            return 0.0
        try:
            ratio = a / b if a < b else b / a
        except OverflowError:
            return 0.0
        # Past 2**53 unequal counts can divide to 1.0 ((2**54 - 1) / 2**54);
        # 1.0 means equal, so cap just below it.
        return math.nextafter(1.0, 0.0) if ratio >= 1.0 else ratio

    # ``clean_count``: non-numeric counts (string/None) read as zero instead
    # of raising TypeError from ``max``; numeric strings count.
    a_f, b_f = clean_count(a), clean_count(b)
    if a_f == b_f:
        return 1.0
    if a_f == 0 or b_f == 0:
        return 0.0
    try:
        ratio = min(a_f, b_f) / max(a_f, b_f)
    except OverflowError:
        # Huge ints past float range: the smaller share is ~0.
        return 0.0
    # Same cap as the int lane: unequal sides dividing to 1.0 read as
    # the equal-counts term this function reserves 1.0 for.
    return math.nextafter(1.0, 0.0) if ratio >= 1.0 else ratio


if __debug__:

    def _check_ratio_int_fast_path_matches_clean() -> None:
        # Exact-float window only: past ``_RATIO_EXACT_INT`` the int lane keeps
        # distinct ratios the clean_count float lane collapses (pinned by
        # ``test_ratio_unequal_huge_counts_do_not_read_as_equal``).
        cases = (
            (0, 0),
            (1, 1),
            (2, 4),
            (4, 2),
            (-1, 5),
            (5, -1),
            (-2, -10),
            (0, 3),
            (3, 0),
            (_RATIO_EXACT_INT - 1, _RATIO_EXACT_INT - 2),
            (True, True),  # bool is not the int fast path
            (1, 2.0),
        )
        for a, b in cases:
            fast = _ratio(a, b)
            slow = _ratio(a, b, _via_clean_count=True)
            if fast != slow:
                raise AssertionError(
                    f"ratio int fast path diverged from clean_count reference "
                    f"for a={a!r} b={b!r}: fast={fast!r} slow={slow!r}"
                )

    _check_ratio_int_fast_path_matches_clean()


def _is_empty_signature(sig: dict[str, Any]) -> bool:
    """True when the signature decoded no instructions (no work compared).

    Real signatures carry a positive ``size`` and a non-empty histogram;
    ``disasm_signature`` returns ``None`` for empty/undecodable bytes, so
    an empty dict here only arrives from a direct or corrupt caller.
    """
    return _size_or_zero(sig.get("size")) == 0 and not sig.get("histogram")


def similarity_score(
    sig_a: dict[str, Any] | None,
    sig_b: dict[str, Any] | None,
    size_a: int | None = None,
    size_b: int | None = None,
) -> float:
    """Structural similarity of two signatures as a 0-100 score.

    Weights: 50% mnemonic-histogram cosine, 15% call-count agreement,
    15% branch-count agreement, 20% size agreement (a 10B thunk must not
    score ~100 against a 1000B function with the same opcode mix).  An
    explicit *size_a*/*size_b* wins; otherwise the signature's own ``size``
    (its byte length) is used, so the gate applies even when the caller has
    no size to hand. If either resolved size is unavailable or zero, use
    60% histogram, 20% call count, and 20% branch count.

    The score keeps six decimals, floored: callers gate on it
    (``--min-score``, ``rebrew source import-related``'s 95.0 default),
    and rounding to nearest — at one decimal, or at six — let a
    just-below-95 score through as 95.0.  Display rounds it, not this value.
    """
    if sig_a is None or sig_b is None:
        return 0.0
    # Empty signatures (size 0 / no histogram) carry no compared work:
    # _ratio(0, 0) == 1.0 credited their call/branch terms in full, so an
    # empty-vs-code pair scored 40.0 and empty-vs-empty read as related.
    # Callers normally drop empty decodes (``disasm_signature`` returns
    # None) before scoring; refuse here too so a direct caller cannot.
    if _is_empty_signature(sig_a) or _is_empty_signature(sig_b):
        return 0.0
    return _weighted_score(
        sig_a, sig_b, _cosine(sig_a["histogram"], sig_b["histogram"]), size_a, size_b
    )


def _positive_finite_size(value: Any) -> bool:
    """True when *value* names a positive byte count usable in a ratio.

    ``math.isfinite`` coerces to float, so a huge int (past float range)
    raised ``OverflowError`` before the size term could be skipped; the
    comparison alone stays exact for ints, and floats check finiteness.
    Bools and non-numbers read as unknown, like a missing size.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return value > 0


def _size_or_zero(value: Any) -> int:
    # Negative or fractional sizes read as unknown (size term off): a negative
    # would score outside 0-100, and truncating 99.9 to 99 invents agreement.
    # _positive_finite_size rejects inf/nan and bool.
    if not _positive_finite_size(value):
        return 0
    # Past 2**53 a float cannot name every integer (``int(float(2**60 + 1))``
    # invents ``2**60``), like ``utils.try_parse_int``; the float size would
    # otherwise enter ``_ratio`` as a count nobody wrote.
    if isinstance(value, float) and (not value.is_integer() or abs(value) > 2**53):
        return 0
    return max(0, int(value))


def _weighted_score(
    sig_a: dict[str, Any],
    sig_b: dict[str, Any],
    cosine: float,
    size_a: int | None = None,
    size_b: int | None = None,
) -> float:
    size_a = _size_or_zero(sig_a.get("size") if size_a is None else size_a)
    size_b = _size_or_zero(sig_b.get("size") if size_b is None else size_b)
    # Callers pass _unscale_cosine output (0-1, finite); clamp anyway so a
    # direct caller cannot inject NaN (breaks --min-score and JSON) or exceed 100.
    hist = (min(1.0, max(0.0, cosine)) if math.isfinite(cosine) else 0.0) * 100.0
    calls = _ratio(sig_a["calls"], sig_b["calls"]) * 100.0
    branches = _ratio(sig_a["branches"], sig_b["branches"]) * 100.0
    # ``floor_places`` floors the shortest-repr decimal to 6 places (like
    # every gated percent in rebrew) and reads non-finite/non-numeric as 0.0.
    if size_a and size_b:
        size = _ratio(size_a, size_b) * 100.0
        return floor_places(0.5 * hist + 0.15 * calls + 0.15 * branches + 0.2 * size, 6)
    return floor_places(0.6 * hist + 0.2 * calls + 0.2 * branches, 6)


def similarity_scores(query: dict[str, Any], candidates: list[dict[str, Any]]) -> Iterator[float]:
    """Yield the scalar similarity score per candidate, computing cosines in batches of up to 256."""
    if not candidates:
        return
    if query is None or _is_empty_signature(query):
        for _ in candidates:
            yield 0.0
        return

    from rebrew.binary.similarity import score_matrix

    query_row = [{"histogram": query["histogram"], "calls": 0, "branches": 0}]
    for start in range(0, len(candidates), 256):
        batch = candidates[start : start + 256]
        if any(sig is None for sig in batch):
            yield from (similarity_score(query, sig) for sig in batch)
            continue
        scaled = score_matrix(
            query_row,
            [{"histogram": sig["histogram"], "calls": 1, "branches": 1} for sig in batch],
        )[0]
        for sig, value in zip(batch, scaled, strict=True):
            if _is_empty_signature(sig):
                yield 0.0
            else:
                yield _weighted_score(query, sig, _unscale_cosine(float(value)))


def find_similar(
    cfg: ProjectConfig,
    query_va: int,
    size: int | None = None,
    top: int = 10,
    min_score: float = 0.0,
) -> list[dict[str, Any]]:
    """Rank functions in the target binary by similarity to *query_va*.

    Function set and sizes come from the catalog registry (function list +
    Ghidra structure JSON); bytes are extracted from the target binary and
    compared structurally.  Returns the top *top* results (excluding the query
    itself), each as ``{va, size, name, score}``.
    """
    # ``score >= NaN`` is always False, so a NaN cut silently reported no
    # similar functions instead of asking for a real threshold. Scores live
    # in [0, 100]; finiteness is the load-bearing half (inf/negative cuts
    # only rename the outcome), out-of-range finite cuts stay accepted.
    if isinstance(min_score, bool) or not isinstance(min_score, (int, float)):
        raise ValueError(f"min_score must be a finite number, got {min_score!r}")
    try:
        _finite = math.isfinite(min_score)
    except OverflowError:
        _finite = False
    if not _finite:
        raise ValueError(f"min_score must be a finite number, got {min_score!r}")

    from rebrew.binary.similarity import score_matrix, signature_facts, signature_key
    from rebrew.catalog import build_function_registry, cached_function_list
    from rebrew.formats.binary_loader import extract_bytes_at_va, load_binary

    cs_arch = getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH)
    cs_mode = getattr(cfg, "capstone_mode", DEFAULT_CS_MODE)
    stock_disasm = (
        getattr(disasm_signature, "__module__", "") == __name__
        and getattr(disasm_signature, "__qualname__", "") == "disasm_signature"
    )
    resolved_arch = 0
    resolved_mode = 0
    md: Any = None
    if stock_disasm:
        resolved_arch = cs_arch if isinstance(cs_arch, int) else int(getattr(capstone, cs_arch))
        resolved_mode = cs_mode if isinstance(cs_mode, int) else int(getattr(capstone, cs_mode))
        md = get_cs(resolved_arch, resolved_mode)

    funcs = cached_function_list(cfg)
    registry = build_function_registry(funcs, cfg, cfg.target_binary)

    entry = registry.get(query_va)
    if entry is None:
        raise ValueError(f"No function found at VA 0x{query_va:08x}")
    raw_query_size = size if size is not None else entry.get("canonical_size", 0)
    query_size = (
        raw_query_size if type(raw_query_size) is int else (try_parse_int(raw_query_size) or 0)
    )
    if query_size < 0:
        raise ValueError("Requested size must be non-negative")
    if not query_size:
        return []
    from rebrew.formats.binary_loader import MAX_BINARY_SIZE
    from rebrew.formats.binary_model import BinaryInfo, section_at_va

    image = None
    use_section_cache = False
    cached_sec_va = 0
    cached_sec_end = -1
    cached_sec_file_offset = 0
    cached_sec_raw_size = 0
    cached_img_data: bytes = b""
    cached_img_len = 0
    facts = signature_facts(cfg.target_binary)

    def signature(va: int, extent: int) -> dict[str, Any] | None:
        nonlocal \
            image, \
            use_section_cache, \
            cached_sec_va, \
            cached_sec_end, \
            cached_sec_file_offset, \
            cached_sec_raw_size, \
            cached_img_data, \
            cached_img_len
        if extent < 0:
            raise ValueError("Requested size must be non-negative")
        if image is None:
            image = load_binary(cfg.target_binary)
            if isinstance(image, BinaryInfo):
                use_section_cache = True
                cached_img_data = image.data
                cached_img_len = len(cached_img_data)
        if not use_section_cache:
            code = extract_bytes_at_va(image, va, extent, trim_padding=False) or b""
        elif extent == 0:
            code = b""
        elif cached_sec_va <= va < cached_sec_end and extent <= MAX_BINARY_SIZE:
            offset = va - cached_sec_va
            avail = cached_sec_raw_size - offset
            if avail <= 0:
                code = b""
            else:
                file_pos = cached_sec_file_offset + offset
                max_read = min(avail, extent)
                if file_pos < 0 or file_pos + max_read > cached_img_len:
                    code = b""
                else:
                    code = cached_img_data[file_pos : file_pos + max_read]
        else:
            sec = section_at_va(image, va)
            if sec is not None and extent <= MAX_BINARY_SIZE:
                cached_sec_va = sec.va
                mapped = sec.size or sec.raw_size
                cached_sec_end = sec.va + mapped
                cached_sec_file_offset = sec.file_offset
                cached_sec_raw_size = sec.raw_size
                offset = va - cached_sec_va
                avail = cached_sec_raw_size - offset
                if avail <= 0:
                    code = b""
                else:
                    file_pos = cached_sec_file_offset + offset
                    max_read = min(avail, extent)
                    if file_pos < 0 or file_pos + max_read > cached_img_len:
                        code = b""
                    else:
                        code = cached_img_data[file_pos : file_pos + max_read]
            else:
                code = extract_bytes_at_va(image, va, extent, trim_padding=False) or b""
        if stock_disasm:
            return facts.get(
                signature_key(code, va, cs_arch, cs_mode),
                partial(_disasm_signature_resolved, code, va, resolved_arch, resolved_mode, md),
            )
        return disasm_signature(code, va, cs_arch, cs_mode)

    query_sig = signature(query_va, query_size)
    if query_sig is None:
        return []

    candidates: list[tuple[int, int, str, dict[str, Any]]] = []
    # Size contributes 20.0 * min(q, c) / max(q, c) while all other terms sum to
    # at most 80.0 (see ``_weighted_score``: 50 hist + 15 calls + 15 branches);
    # when min_score > 80.0, candidates outside the feasible size
    # ratio band cannot possibly qualify and skip Capstone disassembly entirely.
    # Precompute exact integer bounds [min_cand_size, max_cand_size] in Decimal
    # once so the per-candidate check is two integer comparisons.
    min_cand_size = 1
    max_cand_size: int | None = None
    if query_size > 0 and isinstance(min_score, (int, float)) and not isinstance(min_score, bool):
        from decimal import Decimal
        from fractions import Fraction

        try:
            if math.isfinite(min_score) and min_score > 80.0:
                need = Fraction(Decimal(repr(float(min_score)))) - 80
                if need > 0:
                    if need > 20:
                        return []
                    min_cand_size = math.ceil(need * query_size / 20)
                    max_cand_size = int((20 * query_size) // need)
        except OverflowError, ValueError:
            pass

    int_type = int
    for va, cand in registry.items():
        if va == query_va:
            continue
        raw_sz = cand.get("canonical_size", 0)
        cand_size = raw_sz if type(raw_sz) is int_type else (try_parse_int(raw_sz) or 0)
        if cand_size < min_cand_size or (max_cand_size is not None and cand_size > max_cand_size):
            continue
        sig = signature(va, cand_size)
        if sig is None:
            continue
        name = cand.get("list_name") or ""
        candidates.append((va, cand_size, name, sig))
    facts.save()

    if not candidates:
        return []

    # Compute all candidate histogram cosines in one vectorised matrix call
    # (calls/branches 0 vs 1 zeros the count terms so score_matrix yields 60 * cos).
    cos_row = score_matrix(
        [{"histogram": query_sig["histogram"], "calls": 0, "branches": 0}],
        [{"histogram": sig["histogram"], "calls": 1, "branches": 1} for _, _, _, sig in candidates],
    )[0]

    q_calls = query_sig["calls"]
    q_branches = query_sig["branches"]
    q_ints_ok = (
        type(q_calls) is int_type
        and type(q_branches) is int_type
        and type(query_size) is int_type
        and query_size > 0
        and q_calls >= 0
        and q_branches >= 0
        and q_calls < _RATIO_EXACT_INT
        and q_branches < _RATIO_EXACT_INT
        and query_size < _RATIO_EXACT_INT
    )
    math_floor = math.floor
    math_isfinite = math.isfinite
    results: list[dict[str, Any]] = []
    for (va, cand_size, name, sig), cos_scaled in zip(candidates, cos_row, strict=True):
        c_calls = sig["calls"]
        c_branches = sig["branches"]
        if (
            q_ints_ok
            and type(c_calls) is int_type
            and type(c_branches) is int_type
            and type(cand_size) is int_type
            and cand_size > 0
            and 0 <= c_calls < _RATIO_EXACT_INT
            and 0 <= c_branches < _RATIO_EXACT_INT
            and cand_size < _RATIO_EXACT_INT
        ):
            raw_cos = float(cos_scaled) / 60.0
            if not math_isfinite(raw_cos) or raw_cos <= 0.0:
                hist = 0.0
            elif raw_cos >= 1.0:
                hist = 100.0
            else:
                hist = raw_cos * 100.0
            if q_calls == c_calls:
                calls_s = 100.0
            elif q_calls == 0 or c_calls == 0:
                calls_s = 0.0
            else:
                calls_s = (q_calls / c_calls if q_calls < c_calls else c_calls / q_calls) * 100.0
            if q_branches == c_branches:
                branches_s = 100.0
            elif q_branches == 0 or c_branches == 0:
                branches_s = 0.0
            else:
                branches_s = (
                    q_branches / c_branches if q_branches < c_branches else c_branches / q_branches
                ) * 100.0
            if query_size == cand_size:
                size_s = 100.0
            else:
                size_s = (
                    query_size / cand_size if query_size < cand_size else cand_size / query_size
                ) * 100.0
            raw_score = 0.5 * hist + 0.15 * calls_s + 0.15 * branches_s + 0.2 * size_s
            scaled = raw_score * 1_000_000.0
            floored = math_floor(scaled)
            frac = scaled - floored
            if 1e-5 < frac < 0.99999:
                score = floored / 1_000_000.0 if floored else 0.0
            else:
                score = floor_places(raw_score, 6)
        else:
            score = _weighted_score(
                query_sig, sig, _unscale_cosine(float(cos_scaled)), query_size, cand_size
            )
        if score >= min_score:
            results.append({"va": f"0x{va:08x}", "size": cand_size, "name": name, "score": score})

    if top <= 0:
        return []
    if len(results) <= top:
        results.sort(key=lambda r: r["score"], reverse=True)
        return results
    import heapq

    return heapq.nlargest(top, results, key=lambda r: r["score"])


def submatch_report(
    cfg: ProjectConfig, left_va: int, right_va: int, min_run: int
) -> dict[str, Any]:
    """Common instruction runs between the functions at *left_va* and *right_va*.

    Returns ``{left_va, right_va, left_name, right_name, min_run,
    left_instructions, right_instructions, runs}``; ``runs`` is empty when
    the two functions share no run of at least *min_run* instructions.
    """
    units = function_units(cfg, (left_va, right_va))
    left = units[left_va]
    if left is None:
        raise ValueError(f"No function found at VA 0x{left_va:08x}")
    right = units[right_va]
    if right is None:
        raise ValueError(f"No function found at VA 0x{right_va:08x}")

    runs = find_common_runs(left.instructions, right.instructions, min_run=min_run)
    return {
        "left_va": f"0x{left_va:08x}",
        "right_va": f"0x{right_va:08x}",
        "left_name": left.name,
        "right_name": right.name,
        "left_instructions": len(left.instructions),
        "right_instructions": len(right.instructions),
        "min_run": min_run,
        "runs": [
            {
                "left_va": f"0x{run.left_va:08x}",
                "right_va": f"0x{run.right_va:08x}",
                "length": run.length,
                "instructions": run.instructions,
            }
            for run in runs
        ],
    }


def cluster_report(
    cfg: ProjectConfig, min_size: int, query_va: int | None = None
) -> dict[str, Any]:
    """Groups of functions with identical normalized instruction sequences.

    The query function's own group (when *query_va* is given) is marked by
    ``query_group`` so a caller of ``rebrew similarity function <VA> --cluster`` can see
    which of the identical functions it asked about.
    """
    units, skipped = load_function_units(cfg)
    clusters = cluster_units(units, min_size=min_size)

    size_by_va = {u.va: u.size for u in units}

    groups: list[dict[str, Any]] = []
    query_group: int | None = None
    for index, cluster in enumerate(clusters):
        if query_va is not None and query_va in cluster.members:
            query_group = index
        groups.append(
            {
                "size": cluster.size,
                "signature": cluster.signature,
                "instructions": cluster.instruction_count,
                "members": [
                    {"va": f"0x{va:08x}", "name": name, "size": size_by_va[va]}
                    for va, name in zip(cluster.members, cluster.names, strict=True)
                ],
            }
        )

    return {
        "total_functions": len(units),
        "skipped": skipped,
        "min_size": min_size,
        "duplicate_groups": len(groups),
        "duplicate_functions": sum(g["size"] for g in groups),
        "query_group": query_group,
        "clusters": groups,
    }


app = typer.Typer(
    help="Find structurally similar functions in the target binary.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew similarity function 0x10001000  # Top 10 structural matches\n\n"
        "  # Raise the bar\n"
        "  rebrew similarity function 0x10001000 --limit 5 --min-score 50\n\n"
        "  # Common instruction runs\n"
        "  rebrew similarity function 0x10001000 --submatch --other 0x10002000\n\n"
        "  rebrew similarity function --cluster  # Groups of identical functions\n\n"
        "  rebrew similarity function 0x10001000 --json  # Machine-readable output\n\n"
        "[dim]Scores: 0-100 blend of mnemonic histogram (50%), call count (15%), branch count (15%), size agreement (20%). If either size is unavailable or zero, the first three weights are 60%, 20%, and 20%. Use it to find which STUBs likely share the same source and optimization approach as a solved function.[/dim]\n\n"
        "[bold]Similar or identical?[/bold]\n\n"
        "Ranking similarity is what this command does by default, and what the sibling `resembl` project does across a persisted corpus (MinHash + LSH, fragment queries, cross-project duplicates).  --submatch and --cluster report structure instead, and answer the two questions a resemblance score cannot: --submatch names WHERE inside two functions the common instructions are (offsets + text), --cluster names WHICH functions of one target are identical after normalization.  In-process, exact, one target, no index: for cross-project or near-duplicate work use resembl."
    ),
)


@app.callback(invoke_without_command=True)
def main(
    va: str | None = typer.Argument(
        None, help="Query function VA in hex (e.g. 0x10001000); omitted with --cluster"
    ),
    size: int | None = typer.Option(
        None, "--size", help="Query function size in bytes (defaults to catalog size)"
    ),
    top: int = typer.Option(10, "--limit", help="Number of results to show (0 = none)"),
    min_score: float = typer.Option(
        0.0, "--min-score", help="Minimum similarity score (0-100) to include"
    ),
    submatch: bool = typer.Option(
        False,
        "--submatch",
        help=(
            "Report WHERE two functions correspond (common instruction runs, with offsets and "
            "text) instead of ranking their similarity"
        ),
    ),
    other: str | None = typer.Option(
        None, "--other", help="Second function VA for --submatch (e.g. 0x10002000)"
    ),
    min_run: int = typer.Option(
        MIN_RUN_INSTRUCTIONS, "--min-run", help="Shortest common instruction run --submatch reports"
    ),
    cluster: bool = typer.Option(
        False,
        "--cluster",
        help=(
            "Group the functions of THIS target whose normalized instruction sequence is "
            "identical (exact duplicates; cross-project or near-duplicate clustering is the "
            "resembl project's job)"
        ),
    ),
    min_cluster_size: int = typer.Option(
        MIN_CLUSTER_SIZE, "--min-cluster-size", help="Smallest group --cluster reports"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Find functions structurally similar to the one at VA."""
    # Reject a non-finite cut here, as a usage error, in every mode: in
    # ranking mode ``find_similar`` raised it only after the config load
    # (kind="failure"), and in --cluster/--submatch modes it was silently
    # ignored entirely, so `--min-score nan --cluster` succeeded.
    _min_score = option_default(min_score, 0.0)
    if isinstance(_min_score, bool) or not isinstance(_min_score, (int, float)):
        error_exit(
            f"--min-score must be a finite number, got {_min_score!r}",
            json_mode=json_output,
            kind="usage",
        )
    try:
        _finite = math.isfinite(_min_score)
    except OverflowError:
        _finite = False
    if not _finite:
        error_exit(
            f"--min-score must be a finite number, got {_min_score!r}",
            json_mode=json_output,
            kind="usage",
        )
    min_score = float(_min_score)
    top = require_non_negative(option_default(top, 10), "--limit", json_mode=json_output)
    if size is not None:
        # A negative size reaches `f.read(-N)` (the rest of the file) and the
        # size-agreement ratio, which then reports a score outside 0-100.
        size = require_positive_size(size, json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    query_va = parse_va(va, json_mode=json_output) if va is not None else None

    if cluster:
        if min_cluster_size < MIN_CLUSTER_SIZE:
            error_exit(
                f"--min-cluster-size must be at least {MIN_CLUSTER_SIZE}, got {min_cluster_size}",
                json_mode=json_output,
                kind="usage",
            )
        try:
            report = cluster_report(cfg, min_cluster_size, query_va=query_va)
        except ValueError as e:
            error_exit(str(e), json_mode=json_output)
        if json_output:
            json_print(report)
            return
        _print_clusters(report)
        return

    if query_va is None:
        error_exit(
            "Provide a query VA, or use --cluster to group identical functions",
            json_mode=json_output,
        )

    if submatch:
        if other is None:
            error_exit("--submatch needs --other <VA>", json_mode=json_output)
        if min_run < 1:
            # LCS alignment ends every match list with a zero-length block; a
            # run of 0 instructions would report it and crash on its first item.
            error_exit(
                f"--min-run must be at least 1, got {min_run}", json_mode=json_output, kind="usage"
            )
        other_va = parse_va(other, json_mode=json_output)
        try:
            report = submatch_report(cfg, query_va, other_va, min_run)
        except ValueError as e:
            error_exit(str(e), json_mode=json_output)
        if json_output:
            json_print(report)
            return
        _print_submatch(report)
        return

    try:
        results = find_similar(cfg, query_va, size=size, top=top, min_score=min_score)
    except ValueError as e:
        error_exit(str(e), json_mode=json_output)

    if json_output:
        json_print({"query_va": va, "results": results})
        return

    if not results:
        console.print("[yellow]No similar functions found.[/yellow]")
        return

    table = TerminalTable(title=f"Functions similar to {untrusted_ident(va)}", show_header=True)
    table.add_column("Rank", justify="right")
    table.add_column("VA")
    table.add_column("Score", justify="right")
    table.add_column("Size", justify="right")
    table.add_column("Name")
    for i, r in enumerate(results, 1):
        table.add_row(
            # Scores are 6dp-floored upstream; floor again at display
            # precision so 94.999999 does not read as the >=95 bucket.
            str(i),
            r["va"],
            f"{floor_places(r['score'], 1):.1f}",
            str(r["size"]),
            untrusted_ident(r["name"]),
        )
    console.print(table)


def _print_submatch(report: dict[str, Any]) -> None:
    """Render a submatch report as a table of common runs."""
    runs = report["runs"]
    console.print(
        f"\n[bold]Common instruction runs[/bold]  "
        f"{report['left_va']} ({report['left_instructions']} insns) vs "
        f"{report['right_va']} ({report['right_instructions']} insns), "
        f"min run {report['min_run']}\n"
    )
    if not runs:
        console.print("[yellow]No common run at or above the minimum length.[/yellow]")
        return
    table = TerminalTable(show_header=True, header_style="bold")
    table.add_column("Left")
    table.add_column("Right")
    table.add_column("Insns", justify="right")
    table.add_column("Matched")
    for run in runs:
        preview = " ; ".join(run["instructions"][:3])
        if run["length"] > 3:
            preview += " ; ..."
        table.add_row(run["left_va"], run["right_va"], str(run["length"]), untrusted_ident(preview))
    console.print(table)


def _print_clusters(report: dict[str, Any]) -> None:
    """Render a duplicate-cluster report, largest group first."""
    console.print(
        f"\n[bold]Identical instruction sequences[/bold]  "
        f"({report['duplicate_functions']} of {report['total_functions']} functions "
        f"in {report['duplicate_groups']} group(s), min size {report['min_size']})\n"
    )
    if report["skipped"]:
        console.print(f"[yellow]{report['skipped']} function(s) beyond the scan limit[/yellow]")
    if not report["clusters"]:
        console.print("[yellow]No duplicate groups found.[/yellow]")
        return
    table = TerminalTable(show_header=True, header_style="bold")
    table.add_column("Group", justify="right")
    table.add_column("Size", justify="right")
    table.add_column("Insns", justify="right")
    table.add_column("Signature", style="dim")
    table.add_column("Representative")
    for index, group in enumerate(report["clusters"]):
        first = group["members"][0]
        table.add_row(
            str(index),
            str(group["size"]),
            str(group["instructions"]),
            untrusted_ident(group["signature"]),
            f"{first['va']} {untrusted_ident(first['name'])}".strip(),
        )
    console.print(table)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
