"""limits.py — shared bounds: the "no bound measured" sentinels of size and delta filtering, and the splat offset bound.

Both live here so a module that only needs to recognise an unset value does not
have to import the tool that offers the bound.  ``rebrew.skeleton`` and
``rebrew.matching.cli`` expose ``--max-size``; the batch parsers and drivers in
``rebrew.matching.batch`` / ``rebrew.matching.run`` compare a stub's size and delta
against these sentinels.  Keeping the constants in a leaf module lets those
callers stay out of the command modules.

The two numbers match by accident, not by meaning: one is a function extent in
bytes and the other is a byte delta.  They are separate constants so a change
to one bound cannot silently move the other.
"""

from __future__ import annotations

#: "No upper bound" for the ``--max-size`` family of filters.  Deliberately
#: well above any real function extent, so ``size <= max_size`` is always true
#: when the option is left at its default; callers that need to recognize
#: "unset" compare against this instead of hardcoding the number.
NO_MAX_SIZE = 9999

#: "No byte delta measured" sentinel carried by a STUB, a PROVEN function, or
#: a NEAR_MATCHING with no ``blocker_delta``.  Callers compare against it to
#: omit a meaningless delta from terminal and JSON output rather than print
#: ``Δ9999B``; a ``max_delta`` filter also treats it as over threshold.
NO_DELTA = 9999

#: The largest offset or address a splat config may give: int64, which holds every
#: PE32 and PE32+ offset and VA and is the width of the backend's fields.  The
#: parser (``rebrew.buildsys.splat_config``) refuses a larger one and the
#: ``rebrew.splat_parse`` reply schema states it.
SPLAT_MAX_INT = (1 << 63) - 1
