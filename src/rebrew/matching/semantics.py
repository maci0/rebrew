"""Shared effective-match classification.

The rule requires at least one register delta and zero structural or
instruction-selection deltas. Verify and near analysis share this predicate.
"""

from __future__ import annotations

#: Explanation appended to verify messages.
EFFECTIVE_MATCH_NOTE = (
    "effective match modulo register allocation. Byte differences remain. "
    "Run 'rebrew prove' for PROVEN or adjust register allocation in C to match the bytes."
)


def is_effective_match(
    *,
    structural: int = 0,
    register: int = 0,
    equivalent: int = 0,
) -> bool:
    """True when the delta is pure register allocation.

    Callers count bytes (or diff rows) per category; anything structural or
    instruction-selection-flavored (`equivalent`) disqualifies the pair.
    """
    return structural == 0 and equivalent == 0 and register > 0
