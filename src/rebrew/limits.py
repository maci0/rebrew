"""limits.py — shared bounds: the "no delta measured" sentinel and the splat offset bound.

A leaf module, so callers that only recognise an unset value (the batch parsers
and drivers in ``rebrew.matching.batch`` / ``rebrew.matching.run`` compare a
stub's delta against :data:`NO_DELTA`) need not import command modules.
"""

from __future__ import annotations

#: "No byte delta measured" sentinel carried by a STUB, a PROVEN function, or
#: a NEAR_MATCHING with no ``blocker_delta``.  Callers omit it from terminal and
#: JSON output instead of printing ``Δ9999B``; a ``max_delta`` filter treats it
#: as over threshold.  Negative so no real non-negative ``blocker_delta``
#: (validated non-negative at the metadata boundary) collides with it.
NO_DELTA = -1

#: Largest splat config offset or address: int64 (holds every PE32/PE32+ offset
#: and VA; the backend's field width).  ``rebrew.buildsys.splat_config`` refuses
#: larger; the ``rebrew.ops.replies`` schema states it.
SPLAT_MAX_INT = (1 << 63) - 1
