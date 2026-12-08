"""Function status vocabulary shared by the coverage consumers.

Owns the canonical STATUS sets so :mod:`rebrew.workspace` stays free of the
metadata writers.  Import from here (or :mod:`rebrew.workspace`).  Reportal's
portal status set is a superset: it also carries ``MATCHED``, the aggregate display label, so
portal statuses are not interchangeable with :data:`KNOWN_STATUSES`.
"""

from __future__ import annotations

import functools
from collections import Counter
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any
lazy from collections.abc import Mapping, Sequence


@dataclass(frozen=True)
class TrustedVerification:
    """A backend-authenticated verdict for one retained source and extent."""

    source: str
    va: int
    size: int
    status: str
    match_count: int = 0


@dataclass(frozen=True)
class TrustedCoverage:
    """Per-invocation verdicts; caller validates custody before constructing this."""

    records: tuple[TrustedVerification, ...]
    _by_va: Mapping[int, TrustedVerification] = field(init=False, repr=False, compare=False)
    _roots: dict[Path, Path] = field(init=False, repr=False, compare=False, default_factory=dict)

    def __post_init__(self) -> None:
        records = {record.va: record for record in self.records}
        if len(records) != len(self.records):
            raise ValueError("duplicate trusted verification address")
        object.__setattr__(self, "_by_va", MappingProxyType(records))

    def verdict(self, root: Path, source: Path, va: int) -> TrustedVerification | None:
        """Return the trusted verdict for *va* only when *source* under *root* is its bound source."""
        record = self._by_va.get(va)
        if record is None:
            return None
        # One resolution per root for this invocation: a report asks per binding.
        resolved_root = self._roots.get(root)
        if resolved_root is None:
            resolved_root = self._roots.setdefault(root, root.resolve())
        from rebrew.utils import resolved_path

        source = resolved_path(source)
        if not source.is_relative_to(resolved_root):
            return None
        name = source.relative_to(resolved_root).as_posix()
        return record if record.source == name else None

    def bind(self, cfg: Any, entries: list[Any], funcs: Sequence[Mapping[str, Any]]) -> list[Any]:
        """Return *entries* with trusted statuses/sizes bound, or raise if binding is ambiguous or unbound."""
        from rebrew.utils import resolved_path

        inventory = {int(item["va"]): int(item["size"]) for item in funcs}
        records = self._by_va
        counts = Counter(entry.va for entry in entries if not entry.is_data and entry.va in records)
        if any(counts[va] != 1 for va in records):
            raise ValueError("ambiguous trusted verification binding")
        for record in self.records:
            # Canonicalize first: a worker verdict may arrive as a persisted
            # spelling (lower-case / the NEAR_MATCH alias) that every other
            # read folds, so it must not be rejected here for its spelling.
            status = canonical_status(record.status) if type(record.status) is str else ""
            if (
                (status not in PARTIAL_COMPARISON_STATUSES and status not in MATCHED_STATUSES)
                or type(record.va) is not int
                or type(record.size) is not int
                or type(record.match_count) is not int
                or record.size <= 0
                or inventory.get(record.va) != record.size
                or not 0 <= record.match_count <= record.size
                or (status in MATCHED_STATUSES and record.match_count != record.size)
                # A partial verdict with no differing byte is a byte match
                # mislabelled, as in comparison_verdict_valid and
                # canonical_verification_records (both also bound obj_size,
                # which this record does not carry).
                or (status == "STUB" and record.match_count == record.size)
                or (status == "NEAR_MATCHING" and record.match_count == record.size)
            ):
                raise ValueError("unsupported or unbound trusted verification")
        bound: set[int] = set()
        result = []
        root = Path(cfg.root).resolve()
        reversed_dir = Path(cfg.reversed_dir)
        for entry in entries:
            if not entry.is_data and entry.va not in inventory:
                continue
            rec = records.get(entry.va)
            matched = False
            if rec is not None and not entry.is_data:
                source = resolved_path(reversed_dir / entry.filepath)
                matched = (
                    source.is_relative_to(root)
                    and source.relative_to(root).as_posix() == rec.source
                )
            if matched:
                if entry.va in bound:
                    raise ValueError("ambiguous trusted verification binding")
                bound.add(entry.va)
            result.append(
                replace(
                    entry,
                    status=canonical_status(rec.status)
                    if (matched and rec is not None)
                    else "UNKNOWN",
                    size=rec.size
                    if (matched and rec is not None)
                    else max(inventory.get(entry.va, 0), 0),
                    kind="FUNCTION" if entry.kind == "LIBRARY" else entry.kind,
                )
            )
        if bound != records.keys():
            raise ValueError("trusted verification has no unique source binding")
        return result


#: Legacy / hand-edited spellings normalized by :func:`canonical_status`.
#: Single owner for the alias so the writer, the status overlay and the
#: catalog grid cannot drift apart on which spellings they accept.
STATUS_ALIASES: dict[str, str] = {
    "NEAR_MATCH": "NEAR_MATCHING",
}


@functools.lru_cache(maxsize=512)
def canonical_status(status: str) -> str:
    """Return *status* in its canonical (upper-case, trimmed) spelling.

    Memoized: whole-project passes canonicalize the same handful of status
    spellings once per function row (``effective_status`` alone does it
    twice per row), and the fold is pure.  512 entries cover every status
    vocabulary plus hand-edited spellings a project plausibly holds; the
    bound keeps arbitrary strings from growing the cache without limit.
    """
    folded = status.strip().upper()
    return STATUS_ALIASES.get(folded, folded)


KNOWN_STATUSES: frozenset[str] = frozenset(
    {
        # User classification (annotation / user edits).
        "STUB",
        "EXACT",
        "RELOC",
        "PROVEN",
        "NEAR_MATCHING",
        "SKIP",
        # Machine outcomes persisted by `rebrew test` / `rebrew verify`
        # (they pass CompareResult.status straight to update_source_status,
        # so the validation gate must accept the same vocabulary).
        # INVALID_VA is a persisted annotation-problem verdict (verify_entry
        # emits it below the arch-aware VA floor); INTERNAL_ERROR is
        # deliberately absent — verify never persists tooling crashes.
        "SIZE_MISMATCH",
        "COMPILE_ERROR",
        "EXTRACT_ERROR",
        "MISSING_SIZE",
        "MISSING_FILE",
        "INVALID_VA",
    }
)

#: Statuses a stored function row may hold: ``KNOWN_STATUSES`` plus ``UNKNOWN``,
#: what a catalog row with no STATUS gets.  The writer's insert-time sanitizer
#: and the dashboard status filter read this, so a value the document can hold
#: can never be rejected as unknown by a reader of that same document.
#: The name keeps its database-era spelling because three modules import it by
#: name; a rename is a public-surface change and not worth one.
COVERAGE_DB_STATUSES: frozenset[str] = frozenset({*KNOWN_STATUSES, "UNKNOWN"})

# Statuses whose compiled bytes equal the target (RELOC after relocation
# masking), in canonical display order.  PROVEN is semantic equivalence
# with differing bytes and is deliberately absent.
MATCHED_STATUSES: tuple[str, ...] = ("EXACT", "RELOC")

# Statuses that record work a reverser would lose: a byte match, or a PROVEN
# result (no byte match, but only a new prove run restores it).  Callers that
# protect earned work — orphan pruning, size-fix partitions, lint E017, the
# proof queue — read this instead of re-spelling ``("EXACT", "RELOC",
# "PROVEN")`` at each site.
EARNED_STATUSES: tuple[str, ...] = (*MATCHED_STATUSES, "PROVEN")

# Transient tool failures (compile/extract error, missing source, unaddressable VA) establish no
# byte regression. Never overwrite :data:`EARNED_STATUSES`: a missing compiler cannot invalidate
# a match. Report failures over STUB, NEAR_MATCHING, or empty status.
#
# Treat cached INTERNAL_ERROR the same way. It records a tooling crash in verify results but
# verify never persists it as function status. Report NOT_RUN when service unavailability
# exhausts retries or the deadline leaves no time to run a remote compile. Persist nothing for
# NOT_RUN.
INFRASTRUCTURE_STATUSES: tuple[str, ...] = (
    "COMPILE_ERROR",
    "EXTRACT_ERROR",
    "MISSING_FILE",
    "INVALID_VA",
    "INTERNAL_ERROR",
    "NOT_RUN",
)

# Machine verdicts that only mean "this stub has no real body yet": a
# documented STUB keeps its classification instead of being demoted to one of
# these.  Both the writer's promotion policy
# (``metadata.functions.should_promote_status``) and the status overlay
# (``status.effective_status``) read this, so the two cannot disagree about
# which verdicts count as a placeholder.
STUB_PLACEHOLDER_STATUSES: tuple[str, ...] = ("SIZE_MISMATCH", "MISSING_SIZE")

# Statuses of a function that has a real body whose bytes do not match yet.
# A blocker-documented STUB joins them case by case: it is parked at a wall,
# not unwritten.  ``rebrew prove`` (the entry gate and the batch candidate
# scan) and ``rebrew diagnose near --fix-blocker`` (the classification target
# scan) all read this, so a status added to one and not the other cannot
# leave the two tools disagreeing about which functions are worth work.
NEAR_MATCH_CANDIDATE_STATUSES: tuple[str, ...] = ("NEAR_MATCHING", "SIZE_MISMATCH")

# Statuses whose match percentage is a real fuzzy measure rather than 0 or
# 100: NEAR_MATCHING is a measured partial match, PROVEN is a measured
# equivalence.  ``rebrew coverage report`` (per-unit fuzzy code) and ``rebrew todo``
# (delta fallback when no verify row exists) read this; a byte match is
# :data:`MATCHED_STATUSES` and is excluded.
FUZZY_STATUSES: tuple[str, ...] = ("NEAR_MATCHING", "PROVEN")


#: Comparison statuses that report a partial byte comparison of a real body.
PARTIAL_COMPARISON_STATUSES: tuple[str, ...] = ("NEAR_MATCHING", "STUB", "SIZE_MISMATCH")


@functools.lru_cache(maxsize=4096)
def effective_status(ann_status: str, cached: str | None) -> str:
    """Status reported for a function: *ann_status* overlaid by the verify-cache
    verdict *cached* (``None`` when uncached), both canonicalized.

    Memoized over the (annotation, cached) pair: whole-project passes
    (todo/status/coverage) ask for the same few dozen pairs per run, once
    per function row, and the overlay is pure.

    Metadata PROVEN and SKIP win: ``rebrew prove`` compiles after any cached
    verdict (the next verify/test replaces PROVEN), and SKIP is user parking.
    An earned metadata status (EXACT/RELOC/PROVEN) also wins over a cached
    tooling failure (:data:`INFRASTRUCTURE_STATUSES`, MISSING_SIZE): the
    failure says the tool could not compare, not that the match stopped
    holding — the same guard ``should_promote_status`` applies to the
    persisted status, so a report never disagrees with the store about
    whether earned work stands.  A cached spelling outside every known
    vocabulary (a hand-edited typo, ``UNKNOWN`` included) is not a verdict:
    it is dropped in favour of the annotation, mirroring
    ``data_status_bucket``'s read path, so a typo can neither masquerade as
    a status nor erase an earned one.  Metadata STUB wins over the cache's
    SIZE_MISMATCH/MISSING_SIZE/STUB (a stub's size mismatch is expected);
    every other cached verdict wins.  A sourced function without either
    status defaults to STUB.
    """
    ann = canonical_status(ann_status or "")
    # A non-string cached value (hand-edited cache) is not a verdict, and
    # neither is a spelling outside the known vocabularies.
    cache = (
        canonical_status(cached) if cached and isinstance(cached, str) and cached.strip() else None
    )
    if cache is not None and cache not in KNOWN_STATUSES and cache not in INFRASTRUCTURE_STATUSES:
        cache = None
    if ann not in KNOWN_STATUSES and ann not in INFRASTRUCTURE_STATUSES:
        ann = ""
    if ann in ("PROVEN", "SKIP"):
        return ann
    if (
        ann == "STUB"
        and cache is not None
        and (cache == "STUB" or cache in STUB_PLACEHOLDER_STATUSES)
    ):
        return ann
    if ann in EARNED_STATUSES and cache in (*INFRASTRUCTURE_STATUSES, "MISSING_SIZE"):
        return ann
    return cache or ann or "STUB"


def _count(result: Mapping[str, Any], key: str) -> int | None:
    value = result.get(key)
    return value if type(value) is int and value >= 0 else None


def comparison_verdict_valid(result: Mapping[str, Any], source: str, va: int, size: int) -> bool:
    """Whether one ``rebrew test --json`` comparison is a complete verdict.

    It must name *source*, *va* and *size*, carry every count, and the counts must
    agree with its status. A full byte match covers all *size* bytes. EXACT
    requires zero relocations and RELOC requires at least one. A partial
    comparison can include relocations. A tooling failure is no verdict.
    """
    status = result.get("status")
    counts = [_count(result, key) for key in ("match_count", "total", "obj_size", "reloc_count")]
    mismatches = result.get("mismatches")
    raw_va = result.get("va")
    try:
        address = int(raw_va, 0) if isinstance(raw_va, str) else None
    except ValueError:
        address = None
    if (
        result.get("source") != source
        or result.get("size") != size
        or size <= 0
        or address != va
        or not isinstance(mismatches, list)
        or None in counts
    ):
        return False
    matches, total, obj_size, relocs = (int(count or 0) for count in counts)
    if total <= 0 or matches > total:
        return False
    if status in MATCHED_STATUSES:
        return (
            total == matches == obj_size == size
            and (relocs > 0) == (status == "RELOC")
            and not mismatches
        )
    if status not in PARTIAL_COMPARISON_STATUSES:
        return False
    compared = min(size, obj_size)
    if total != max(size, obj_size) or matches > compared or len(mismatches) > compared:
        return False
    if status == "SIZE_MISMATCH":
        return obj_size != size
    if status == "NEAR_MATCHING":
        return obj_size == size and matches < size
    return matches < size
