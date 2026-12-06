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
lazy import difflib
lazy import itertools
lazy from collections.abc import Iterable, Sequence


@dataclass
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
    ``a`` and ``b``.  Invalid pins (out of range) are silently dropped, as
    in reccmp.  Each consecutive pin pair bounds an island that is diffed
    with a plain ``difflib.SequenceMatcher``.
    """

    def __init__(
        self,
        a: Sequence[str],
        b: Sequence[str],
        pinned_lines: Iterable[tuple[int, int]],
    ) -> None:
        self.a = list(a)
        self.b = list(b)
        valid_pins = (
            (ai, bi)
            for ai, bi in pinned_lines
            if ai in range(len(self.a)) and bi in range(len(self.b))
        )
        # Anchor the stream ends so pairwise() covers every island.
        pins = list(itertools.chain([(0, 0)], valid_pins, [(len(self.a), len(self.b))]))

        self._opcodes: list[DiffOpcode] = []
        for (a0, b0), (a1, b1) in itertools.pairwise(pins):
            if a0 > a1 or b0 > b1:
                raise ValueError(f"Pins are not monotonous: {pinned_lines}")
            a_block = self.a[a0:a1]
            b_block = self.b[b0:b1]
            diff = difflib.SequenceMatcher(None, a_block, b_block, autojunk=False)
            for tag, ia0, ia1, ib0, ib1 in diff.get_opcodes():
                self._opcodes.append(
                    DiffOpcode(
                        tag,
                        a0 + ia0,
                        a0 + ia1,
                        b0 + ib0,
                        b0 + ib1,
                    )
                )

    def get_opcodes(self) -> list[DiffOpcode]:
        """The pin-partitioned opcodes (difflib-compatible shape)."""
        return self._opcodes
