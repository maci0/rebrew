"""Shared effective-match classification.

The rule requires at least one register delta and zero structural or
instruction-selection deltas. Verify and near analysis share this predicate.
"""

from __future__ import annotations

#: Shared explanation appended to verify messages and diagnose-near suggestions.
EFFECTIVE_MATCH_NOTE = (
    "effective match: differs only in register allocation — not "
    "byte-identical; reccmp counts this as 100% (run 'rebrew prove' for "
    "PROVEN, or register-nudging C tweaks for byte-identity)"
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
