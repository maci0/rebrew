"""Closed vocabulary of report content kinds used in publication policies."""

from typing import Literal, get_args  # module statement: definition-time use

#: Closed vocabulary of report content kinds used in publication policies.
#: Each file the site writes states its kinds where it is generated
#: (:func:`rebrew.coverage.report.generate_report`); its sidecars carry the same.
#: ``none`` stands alone: the file carries none of the others.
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
