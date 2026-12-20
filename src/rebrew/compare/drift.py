"""Localise byte drift between compiled and reference code from branch targets.

A pair of branches at the same offset and with the same encoded length
measures byte drift when their targets differ. Each pair gives a window
``[lo, hi)`` with the signed byte difference, without decoding the contents
of that window to compute the difference.

Two refinements make this worth having as a command rather than a one-off
script, both learned from real misreadings:

* **Backward jumps invert.**  For ``target < jump`` the measured span is
  ``[target, jump)`` and the sign flips: our backward target sitting two bytes
  *earlier* than the reference's means the code between them *grew* by two.
  Getting this wrong reports a negative-width window, which is the tell.

* **Nested windows subtract.**  A window strictly inside another accounts for
  part of the outer window's drift, so the remainder belongs to the region the
  inner one does not cover -- and that remainder can have the opposite sign.
  This is the only way to see a region with no branch pair of its own: on one
  function every measured window was negative while the object was size-exact,
  and subtracting a -19 inner window from its -10 outer one exposed a +9
  surplus that no direct measurement reported.

A negative window is evidence, not a defect: it says the compiled code is
*shorter* there than the reference, which constrains what any change to an
opposing window can achieve.  Read both signs before attributing a cause.
"""

from __future__ import annotations

from dataclasses import dataclass, field
lazy from typing import Any

lazy from rebrew.utils import parse_int_literal

__all__ = ["DerivedRegion", "DriftWindow", "branch_targets", "derive_regions", "drift_windows"]


@dataclass(frozen=True, slots=True)
class DriftWindow:
    """A span whose byte drift is known from a single branch pair.

    Attributes:
        lo: Inclusive start of the measured span.
        hi: Exclusive end of the measured span.
        drift: Signed byte count; positive means the compiled code is *longer*
            than the reference across ``[lo, hi)``.
        jump: Offset of the branch instruction the window was measured from.
        ref_target: The reference's branch target.
        our_target: The compiled code's branch target.
        backward: ``True`` when the branch jumps backwards, in which case the
            span runs from the target to the jump and the raw target delta was
            negated.

    """

    lo: int
    hi: int
    drift: int
    jump: int
    ref_target: int
    our_target: int
    backward: bool = False

    @property
    def width(self) -> int:
        """Byte width of the measured span."""
        return self.hi - self.lo


@dataclass(frozen=True, slots=True)
class DerivedRegion:
    """Drift attributed to the part of a window an inner window does not cover.

    Carries the pair it was derived from so a reader can check the arithmetic
    rather than trusting the result.
    """

    outer: DriftWindow
    inner: DriftWindow
    drift: int = field(compare=True)


def branch_targets(code: bytes, md: Any) -> dict[int, tuple[int, int]]:
    """Map branch offset to ``(instruction_size, target_offset)``.

    Only intra-function jumps are collected.  ``call`` is excluded because in an
    unlinked object its displacement is an unresolved relocation, so its
    "target" is noise rather than a layout signal; a jump leaving the function
    body is excluded for the same reason -- it is a tail call, not a measurement
    of this function's layout.

    Args:
        code: The function's bytes, starting at offset 0.
        md: A capstone ``Cs`` instance for the target arch (x86 branch mnemonics).

    """
    out: dict[int, tuple[int, int]] = {}
    has_detail = bool(getattr(md, "detail", False))
    code_len = len(code)

    def _parse_direct(mnemonic: str, op_str: str) -> int | None:
        if not mnemonic.startswith("j"):
            return None
        text = op_str.strip()
        if text.startswith(("0x", "0X")):
            try:
                return int(text, 16)
            except ValueError:
                return None
        try:
            return parse_int_literal(text)
        except ValueError:
            return None  # indirect (register/memory) branch: no static target

    if not has_detail and hasattr(md, "disasm_lite"):
        for address, size, mnemonic, op_str in md.disasm_lite(code, 0):
            if mnemonic.startswith("j"):
                target = _parse_direct(mnemonic, op_str)
                if target is not None and 0 <= target < code_len:
                    out[address] = (size, target)
        return out
    from capstone import CS_GRP_JUMP
    from capstone.x86 import X86_OP_IMM

    grp_jump = CS_GRP_JUMP
    op_imm = X86_OP_IMM
    for insn in md.disasm(code, 0):
        if has_detail:
            if not insn.group(grp_jump):
                continue
            ops = insn.operands
            if not ops or ops[0].type != op_imm:
                continue
            target = int(ops[0].imm)
        else:
            if not insn.mnemonic.startswith("j"):
                continue
            parsed = _parse_direct(insn.mnemonic, insn.op_str)
            if parsed is None:
                continue
            target = parsed
        if 0 <= target < code_len:
            out[insn.address] = (insn.size, target)
    return out


def drift_windows(ref_code: bytes, our_code: bytes, md: Any) -> list[DriftWindow]:
    """Measure drift windows between reference and compiled code.

    A branch contributes a window only when it appears at the same offset in
    both streams with the same encoded length and a different target.
    Matching lengths let the target difference measure drift between the
    branch and its destination.

    Returns windows sorted by start offset, then by width.
    """
    ref_br = branch_targets(ref_code, md)
    our_br = branch_targets(our_code, md)

    windows: list[DriftWindow] = []
    for addr in sorted(ref_br.keys() & our_br.keys()):
        ref_size, ref_target = ref_br[addr]
        our_size, our_target = our_br[addr]
        if ref_size != our_size or ref_target == our_target:
            continue
        delta = our_target - ref_target
        if ref_target >= addr:
            lo, hi, drift, backward = addr, ref_target, delta, False
        else:
            # Backward branch: the span runs target -> jump and the sign flips.
            lo, hi, drift, backward = ref_target, addr, -delta, True
        windows.append(
            DriftWindow(
                lo=lo,
                hi=hi,
                drift=drift,
                jump=addr,
                ref_target=ref_target,
                our_target=our_target,
                backward=backward,
            )
        )
    windows.sort(key=lambda w: (w.lo, w.width))
    return windows


def derive_regions(windows: list[DriftWindow]) -> list[DerivedRegion]:
    """Subtract nested windows to expose regions with no branch pair of their own.

    For each outer window one strictly-contained inner window is reported, so a
    single region is not claimed several times over.  The one chosen is the
    *widest* qualifying inner window, because the remainder describes the part
    of the outer window the inner does not cover: a wider inner leaves a
    narrower, better-localised remainder, which is the useful statement.

    Selecting the *narrowest* inner instead is a subtle trap -- every choice
    yields an arithmetically true remainder, but about a different region, so
    the wrong rule silently reports a correct number answering a question
    nobody asked.  On one real function the narrowest inner gave "-8 outside a
    33-byte window" while the widest gave "+9 outside a 64-byte window": both
    true, only the second localising the surplus that mattered.

    Pairs whose remainder is zero are dropped: they say the inner window
    accounts for all of the outer one's drift, which is a consistency check
    rather than a finding.
    """
    # Contained windows start at or after outer.lo: sort by lo and bisect
    # instead of an O(n^2) scan; check inner.hi <= outer.hi per candidate.
    # Widest-inner ties go to the first in input order, carried as the index
    # because the lo-sorted scan reorders them and tied inners can differ in
    # drift.
    from bisect import bisect_left

    if len(windows) < 2:
        return []
    ordered = sorted(
        ((w.lo, w.hi, w.hi - w.lo, w.drift, idx, w) for idx, w in enumerate(windows)),
        key=lambda row: row[0],
    )
    los = [row[0] for row in ordered]
    n_ord = len(ordered)
    best: dict[tuple[int, int], tuple[DriftWindow, DriftWindow, int, int]] = {}
    for outer in windows:
        o_lo = outer.lo
        o_hi = outer.hi
        o_width = o_hi - o_lo
        o_drift = outer.drift
        key = (o_lo, o_hi)
        prev = best.get(key)
        best_width = prev[2] if prev is not None else -1
        best_index = prev[3] if prev is not None else -1
        for j in range(bisect_left(los, o_lo), n_ord):
            i_lo, i_hi, i_width, i_drift, index, inner = ordered[j]
            if i_lo > o_hi:
                break
            if i_hi > o_hi or i_width >= o_width:
                continue
            if i_width < best_width or (i_width == best_width and index >= best_index):
                continue
            if o_drift == i_drift:
                continue
            best_width = i_width
            best_index = index
            prev = (outer, inner, i_width, index)
        if prev is not None:
            best[key] = prev

    return [
        DerivedRegion(outer=outer, inner=inner, drift=outer.drift - inner.drift)
        for outer, inner, _w, _index in (best[k] for k in sorted(best))
    ]
