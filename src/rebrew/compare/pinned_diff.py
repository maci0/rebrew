"""pinned_diff.py — SequenceMatcher with known line pins.

Adapted from reccmp (isledecomp/reccmp, MIT License)
``compare/pinned_sequences.py``.

Finds the differences between two string sequences where some
associations (pins) between the lines are known.  The result format is
compatible with ``difflib.SequenceMatcher`` opcodes: each pin splits the
streams into independent islands that are diffed separately, so one big
mismatch in the middle cannot scramble the alignment of the surrounding
known-good spans.

Near-match analysis uses byte-identical instructions as pins. Each pin keeps
a structural difference in one block from shifting the alignment of later blocks.
"""

from __future__ import annotations

from dataclasses import dataclass
lazy import itertools
lazy from collections.abc import Iterable, Sequence


@dataclass(slots=True)
class DiffOpcode:
    """A difflib opcode with index ranges into both inputs."""

    tag: str
    a_start: int
    a_end: int
    b_start: int
    b_end: int


class SequenceMatcherWithPins:
    """difflib-compatible matcher seeded with known (a_index, b_index) pins.

    Pins must be monotonically non-decreasing on both sides and index into
    ``a`` and ``b``.  An out-of-range pin raises :class:`ValueError` instead
    of being silently dropped: a dropped pin widens an island and can
    misalign later blocks, so the caller hears about it rather than reading
    a verdict built on a pin it never kept.  Each consecutive pin pair
    bounds an island diffed with rapidfuzz ``LCSseq`` opcodes, in difflib
    shape.
    """

    def __init__(
        self, a: Sequence[str], b: Sequence[str], pinned_lines: Iterable[tuple[int, int]]
    ) -> None:
        self.a = list(a)
        self.b = list(b)
        pinned_list = list(pinned_lines)
        # Hoisted bounds: ``len`` + ``range`` construction per pin was pure
        # alloc on a per-pin loop (pins scale with matched-line count).
        len_a, len_b = len(self.a), len(self.b)
        for ai, bi in pinned_list:
            if not (0 <= ai < len_a) or not (0 <= bi < len_b):
                raise ValueError(f"Pin ({ai}, {bi}) is out of range for a={len_a} b={len_b} lines")
        valid_pins = iter(pinned_list)
        # Anchor the stream ends so pairwise() covers every island.
        pins = list(itertools.chain([(0, 0)], valid_pins, [(len(self.a), len(self.b))]))

        from rapidfuzz.distance import LCSseq

        self._opcodes: list[DiffOpcode] = []
        for (a0, b0), (a1, b1) in itertools.pairwise(pins):
            if a0 > a1 or b0 > b1:
                raise ValueError(f"Pins are not monotonous: {pinned_lines}")
            a_block = self.a[a0:a1]
            b_block = self.b[b0:b1]
            i = j = 0
            for mb in LCSseq.opcodes(a_block, b_block).as_matching_blocks():
                ai, bj, size = mb.a, mb.b, mb.size
                if i < ai and j < bj:
                    self._opcodes.append(DiffOpcode("replace", a0 + i, a0 + ai, b0 + j, b0 + bj))
                elif i < ai:
                    self._opcodes.append(DiffOpcode("delete", a0 + i, a0 + ai, b0 + j, b0 + bj))
                elif j < bj:
                    self._opcodes.append(DiffOpcode("insert", a0 + i, a0 + ai, b0 + j, b0 + bj))
                i, j = ai + size, bj + size
                if size:
                    self._opcodes.append(DiffOpcode("equal", a0 + ai, a0 + i, b0 + bj, b0 + j))

    def get_opcodes(self) -> list[DiffOpcode]:
        """The pin-partitioned opcodes (difflib-compatible shape).

        A copy: callers must not mutate the matcher's cached list, which
        other workers reading this shared matcher would then see torn.
        """
        return list(self._opcodes)
