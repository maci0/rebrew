"""Closed vocabulary of report content kinds used in publication policies."""

from typing import Literal, get_args  # module statement: definition-time use

#: Each site file states its kinds where generated
#: (:func:`rebrew.coverage.report.generate_report`), as do its sidecars.
#: ``none`` stands alone.
SiteDataKind = Literal[
    "call_graph",
    "cross_references",
    "decompilation",
    "ai_derived",
    "member_identities",
    "none",
]

#: Every :data:`SiteDataKind`, for a consumer that validates a manifest.
SITE_DATA_KINDS: tuple[SiteDataKind, ...] = get_args(SiteDataKind)
