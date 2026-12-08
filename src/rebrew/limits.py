"""limits.py — shared bounds: the "no delta measured" sentinel and the splat offset bound.

They live here so a module that only needs to recognise an unset value does not
have to import the tool that offers the bound.  The batch parsers and drivers in
``rebrew.matching.batch`` / ``rebrew.matching.run`` compare a stub's delta
against :data:`NO_DELTA`.  Keeping the constants in a leaf module lets those
callers stay out of the command modules.
"""

from __future__ import annotations

#: "No byte delta measured" sentinel carried by a STUB, a PROVEN function, or
#: a NEAR_MATCHING with no ``blocker_delta``.  Callers compare against it to
#: omit a meaningless delta from terminal and JSON output rather than print
#: ``Δ9999B``; a ``max_delta`` filter also treats it as over threshold.
NO_DELTA = 9999

#: The largest offset or address a splat config may give: int64, which holds every
#: PE32 and PE32+ offset and VA and is the width of the backend's fields.  The
#: parser (``rebrew.buildsys.splat_config``) refuses a larger one and the
#: ``rebrew.ops.replies`` schema states it.
SPLAT_MAX_INT = (1 << 63) - 1
