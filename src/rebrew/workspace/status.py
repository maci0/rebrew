"""Function status vocabulary shared by the coverage consumers.

Owns the canonical STATUS sets so :mod:`rebrew.workspace` stays free of the
metadata writers.  Import from here (or :mod:`rebrew.workspace`).  Reportal's
portal status set is a superset: it also carries ``MATCHED``, the aggregate display label, so
portal statuses are not interchangeable with :data:`KNOWN_STATUSES`.
"""

from __future__ import annotations

import functools
from dataclasses import dataclass, field, replace
from pathlib import Path
lazy from collections import Counter
lazy from collections.abc import Mapping, Sequence
lazy from types import MappingProxyType
lazy from typing import Any

lazy from rebrew.utils import parse_int_literal, resolved_path


@dataclass(frozen=True, slots=True)
class TrustedVerification:
    """A backend-authenticated verdict for one retained source and extent."""

    source: str
    va: int
    size: int
    status: str
    match_count: int = 0


def _trusted_binding_ambiguous(
    counts: Counter[int],
    records: Mapping[int, Any],
    *,
    _via_per_va_lookup: bool = False,
) -> bool:
    """True when every trusted VA is not bound exactly once in *counts*.

    The hot path uses ``len(counts)`` plus the value walk so unbound trusted
    rows do not pay a default-0 ``Counter`` lookup each. ``_via_per_va_lookup``
    rebuilds the prior ``any(counts[va] != 1 for va in records)`` check so a
    caller can prove the length form keeps the same verdict.
    """
    if _via_per_va_lookup:
        return any(counts[va] != 1 for va in records)
    return len(counts) != len(records) or any(n != 1 for n in counts.values())


if __debug__:

    def _check_trusted_binding_ambiguous_matches_per_va_lookup() -> None:
        # counts keys are always a subset of records (bind filters that way).
        cases: tuple[tuple[dict[int, int], tuple[int, ...]], ...] = (
            ({}, ()),
            ({0x1000: 1}, (0x1000,)),
            ({0x1000: 1, 0x2000: 1}, (0x1000, 0x2000)),
            ({0x1000: 2}, (0x1000,)),  # duplicate
            ({0x1000: 1}, (0x1000, 0x2000)),  # missing
            ({0x1000: 0}, (0x1000,)),  # unbound counted as zero
            ({0x1000: 1, 0x2000: 3}, (0x1000, 0x2000)),
        )
        for count_map, record_vas in cases:
            # Counter(mapping) keeps the given counts, including explicit zeros.
            counts = Counter(count_map)
            records = {va: object() for va in record_vas}
            fast = _trusted_binding_ambiguous(counts, records)
            slow = _trusted_binding_ambiguous(counts, records, _via_per_va_lookup=True)
            if fast != slow:
                raise AssertionError(
                    f"trusted binding ambiguity diverged from per-VA reference "
                    f"for counts={dict(counts)!r} records={record_vas!r}: "
                    f"fast={fast} slow={slow}"
                )

    _check_trusted_binding_ambiguous_matches_per_va_lookup()


@dataclass(frozen=True, slots=True)
class TrustedCoverage:
    """Per-invocation verdicts; caller validates custody before constructing this."""

    records: tuple[TrustedVerification, ...]
    _by_va: Mapping[int, TrustedVerification] = field(init=False, repr=False, compare=False)
    _roots: dict[str, Path] = field(init=False, repr=False, compare=False, default_factory=dict)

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
        root_key = str(root)
        resolved_root = self._roots.get(root_key)
        if resolved_root is None:
            resolved_root = self._roots.setdefault(root_key, resolved_path(root))
        # A parent symlink can change while the final file's stat stays the same,
        # so this stays a fresh resolve: resolved_path keys on the final file's
        # lstat and would keep serving the pre-retarget spelling.
        source = source.resolve()
        if not source.is_relative_to(resolved_root):
            return None
        name = source.relative_to(resolved_root).as_posix()
        return record if record.source == name else None

    def bind(self, cfg: Any, entries: list[Any], funcs: Sequence[Mapping[str, Any]]) -> list[Any]:
        """Return *entries* with trusted statuses/sizes bound, or raise if binding is ambiguous or unbound."""
        # type() rejects bool/float: isinstance(True, int) is true and
        # int(12.9) would truncate a corrupt inventory size onto the wrong span.
        inventory: dict[int, int] = {}
        for item in funcs:
            va, size = item["va"], item["size"]
            if type(va) is not int or type(size) is not int or va < 0 or size < 0:
                raise ValueError("unsupported or unbound trusted verification")
            inventory[va] = size
        records = self._by_va
        counts = Counter(entry.va for entry in entries if not entry.is_data and entry.va in records)
        # Every trusted VA must appear exactly once: missing keys make
        # ``len(counts) < len(records)``; duplicates make some count > 1.
        # Walking ``records`` with ``counts[va]`` paid a default-0 lookup per
        # unbound trusted row.
        if _trusted_binding_ambiguous(counts, records):
            raise ValueError("ambiguous trusted verification binding")
        for record in self.records:
            # Canonicalize first: a worker verdict may use a persisted spelling
            # (lower-case, NEAR_MATCH alias) that every other read folds.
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
                # A partial verdict with no differing byte is a mislabelled byte
                # match, as in comparison_verdict_valid and
                # canonical_verification_records (which also bound obj_size,
                # absent from this record).
                or (status == "STUB" and record.match_count == record.size)
                or (status == "NEAR_MATCHING" and record.match_count == record.size)
            ):
                raise ValueError("unsupported or unbound trusted verification")
        bound: set[int] = set()
        result = []
        root = resolved_path(Path(cfg.root))
        reversed_dir = Path(cfg.reversed_dir)
        # Many entries share one filepath: resolve each distinct path once
        # (memoized resolver) instead of a syscall walk per function row.
        resolved_by_filepath: dict[str, Path] = {}
        for entry in entries:
            if not entry.is_data and entry.va not in inventory:
                continue
            rec = records.get(entry.va)
            matched = False
            if rec is not None and not entry.is_data:
                source = resolved_by_filepath.get(entry.filepath)
                if source is None:
                    source = resolved_by_filepath[entry.filepath] = resolved_path(
                        reversed_dir / entry.filepath
                    )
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


#: Legacy/hand-edited spellings normalized by :func:`canonical_status`; single
#: owner so the writer, status overlay and catalog grid accept the same spellings.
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
        # Machine outcomes persisted by `rebrew test`/`rebrew verify` (they pass
        # CompareResult.status straight to update_source_status, so validation
        # accepts the same vocabulary). INVALID_VA is a persisted annotation
        # verdict (verify_entry emits it below the arch-aware VA floor);
        # INTERNAL_ERROR is absent: verify never persists tooling crashes.
        "SIZE_MISMATCH",
        "COMPILE_ERROR",
        "EXTRACT_ERROR",
        "MISSING_SIZE",
        "MISSING_FILE",
        "INVALID_VA",
    }
)

#: Statuses a stored function row may hold: ``KNOWN_STATUSES`` plus ``UNKNOWN``
#: (catalog rows with no STATUS). The writer's insert-time sanitizer and the
#: dashboard status filter share it, so no storable value reads as unknown.
#: Database-era name kept: three modules import it.
COVERAGE_DB_STATUSES: frozenset[str] = frozenset({*KNOWN_STATUSES, "UNKNOWN"})

# Statuses whose compiled bytes equal the target (RELOC after relocation
# masking), in display order. PROVEN (semantic equivalence, differing bytes)
# is absent.
MATCHED_STATUSES: tuple[str, ...] = ("EXACT", "RELOC")

# Statuses recording work a reverser would lose: a byte match, or PROVEN (only
# a new prove run restores it). Earned-work guards (orphan pruning, size-fix
# partitions, lint E017, proof queue) read this instead of re-spelling
# ``("EXACT", "RELOC", "PROVEN")``.
EARNED_STATUSES: tuple[str, ...] = (*MATCHED_STATUSES, "PROVEN")

# Infrastructure outcomes establish no byte regression. Never overwrite
# :data:`EARNED_STATUSES`: a missing compiler or a rejected compile cannot
# invalidate a match. Report these over STUB, NEAR_MATCHING, or empty status.
#
# ``INTERNAL_ERROR`` records a tooling crash in verify results; verify never
# persists it as function status. ``NOT_RUN`` is a compile that never reached a
# compiler verdict (remote outage, withdrawn/missing compiler, local runtime
# that never ran); persist nothing for it.
INFRASTRUCTURE_STATUSES: tuple[str, ...] = (
    "COMPILE_ERROR",
    "EXTRACT_ERROR",
    "MISSING_FILE",
    "INVALID_VA",
    "INTERNAL_ERROR",
    "NOT_RUN",
)

#: Membership index for the earned-work guard: tooling failures plus
#: ``MISSING_SIZE``. Built once so :func:`effective_status` (and any sibling
#: that used to spell ``(*INFRASTRUCTURE_STATUSES, "MISSING_SIZE")``) does not
#: allocate a fresh tuple on every overlay.
INFRASTRUCTURE_OR_MISSING_SIZE: frozenset[str] = frozenset(
    (*INFRASTRUCTURE_STATUSES, "MISSING_SIZE")
)


def _cache_is_infrastructure_or_missing(cache: str, *, _via_tuple: bool = False) -> bool:
    """Whether *cache* is a tooling failure or ``MISSING_SIZE``.

    The hot path uses :data:`INFRASTRUCTURE_OR_MISSING_SIZE`. ``_via_tuple``
    rebuilds ``(*INFRASTRUCTURE_STATUSES, "MISSING_SIZE")`` so a caller can
    prove the frozenset keeps the same membership after a status-table change.
    """
    if _via_tuple:
        return cache in (*INFRASTRUCTURE_STATUSES, "MISSING_SIZE")
    return cache in INFRASTRUCTURE_OR_MISSING_SIZE


if __debug__:

    def _check_infrastructure_or_missing_membership() -> None:
        probes = (
            *INFRASTRUCTURE_STATUSES,
            "MISSING_SIZE",
            *EARNED_STATUSES,
            "STUB",
            "NEAR_MATCHING",
            "SIZE_MISMATCH",
            "SKIP",
            "",
            "BOGUS",
        )
        for status in probes:
            fast = _cache_is_infrastructure_or_missing(status)
            slow = _cache_is_infrastructure_or_missing(status, _via_tuple=True)
            if fast != slow:
                raise AssertionError(
                    f"INFRASTRUCTURE_OR_MISSING_SIZE diverged from tuple reference "
                    f"for {status!r}: frozenset={fast} tuple={slow}"
                )

    _check_infrastructure_or_missing_membership()


# Machine verdicts meaning only "this stub has no real body yet"; a documented
# STUB is not demoted to one. Shared by the writer's promotion policy
# (``metadata.functions.should_promote_status``) and the status overlay
# (``status.effective_status``) so they agree on placeholders.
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
    if ann in EARNED_STATUSES and cache is not None and _cache_is_infrastructure_or_missing(cache):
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
    # parse_int_literal (hex): bare int(raw, 0) accepts underscores
    # ("0x401_000" -> 0x401000) and non-ASCII digits ("١٢" -> 12), so a
    # corrupt or hand-edited comparison row could validate against the
    # wrong address spelling. Comparison JSON always emits 0x-hex VAs.
    try:
        address = parse_int_literal(raw_va, base=16) if isinstance(raw_va, str) else None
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
