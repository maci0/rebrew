"""recommend.py — deterministic project advice: TU layout + hygiene + next steps.

Aggregates cheap deterministic signals into one read-only command (each lane
reuses the module that owns the check, never reimplements it):

* **TU layout** (``merge``/``split``/``move``): :mod:`rebrew.cu_map`
  clusters vs current source files.
* **link-order**: sources not in VA order in ``CMakeLists.txt``
  (:mod:`rebrew.buildsys.link_order`).
* **orphans**: metadata blocks with no source binding
  (:mod:`rebrew.orphans`, prunable subset only).
* **lint-fixable**: ``rebrew lint --fix`` would change files (W029 redundant
  cflags, W016 backfillable SECTION).
* **shared-twins**: per-target twin copies collapsible via
  ``rebrew source merge --shared`` (:mod:`rebrew.source.merge` normalization).
* **next-action**: highest-impact item from :mod:`rebrew.todo` (pointer only,
  so ``recommend`` never duplicates the todo ranking logic).
* **flag-split**: one file holds functions with divergent per-function
  CFLAGS/TOOLCHAIN — one TU compiles with one flag set, so split by flags.
* **fix-sizes**: functions with no SIZE annotation — ``verify --fix-sizes``
  backfills from the binary.
* **lint-errors**: E-code findings need human fixes (``rebrew lint`` shows).
* **foreign-sources**: files carrying no binding for this target are excluded
  from the build (:func:`rebrew.source.selection.collect_target_sources`).

``--apply`` executes only the safe mechanical fixes (``lint --fix``,
``build link-order --apply``, ``orphans prune`` of the prunable subset,
``merge --shared`` twins). TU merge/split/move stay advisory — they change
build semantics and need a human.
"""

from __future__ import annotations

import logging
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
lazy from collections.abc import Generator, Sequence
lazy from functools import partial
lazy from pathlib import Path
lazy from typing import Any, Literal

import typer

from rebrew.cli import (
    EXIT_ERROR,
    TargetOption,
    console,
    error_exit,
    json_print,
    option_default,
    page_truncated,
    page_window,
    print_truncated_if,
    require_config,
    select_output_fields,
)
lazy from rebrew.c_syntax.parser import function_definition_spans
lazy from rebrew.config import ProjectConfig
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.utils import (
    TerminalTable,
    counted,
    floor_places,
    last_change_ns,
    read_source_text,
    rel_display_path,
    untrusted_ident,
)
lazy from rebrew.workspace.names import is_placeholder_name
lazy from rebrew.workspace.status import EARNED_STATUSES

log = logging.getLogger(__name__)


def _confidence_hundredths(value: float) -> int:
    """Floor a TU confidence to integer hundredths (0.01 units).

    Non-finite and non-numeric values read as 0. Comparison stays in
    integers so float dust at a ``--min-confidence`` threshold cannot flip
    the gate the way ``0.57 < 0.57`` can after a ``/ 100`` round-trip.
    """
    import math
    from decimal import Decimal
    from fractions import Fraction

    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    if isinstance(value, float) and not math.isfinite(value):
        return 0
    try:
        if value <= 0:
            return 0
        if value >= 1:
            return 100
    except OverflowError, TypeError:
        return 0
    scaled = Fraction(Decimal(repr(floor_places(value, 2)))) * 100
    return max(0, min(100, scaled.numerator // scaled.denominator))


def _meets_min_confidence(confidence: float, minimum: float) -> bool:
    """True when *confidence* clears *minimum* in integer hundredths.

    ``confidence < float('nan')`` is always false, so a NaN threshold used
    to admit every cluster into layout advice while ``confidence >= nan``
    counted none for the merge-sweep hint. Non-finite thresholds read as
    0.0 (default: admit everything).
    """
    return _confidence_hundredths(confidence) >= _confidence_hundredths(minimum)


#: Symbol inside a W021 message (``global '<name>' is also annotated in ...``).
_W021_SYMBOL_RE = re.compile(r"global '([^']+)'")

#: VA token inside a W028 message.
_W028_VA_RE = re.compile(r"0x[0-9a-fA-F]+")

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew recommend\n\n"
    "  rebrew recommend --category hygiene --json\n\n"
    "  rebrew recommend --offset 20 --limit 10 --json\n\n"
    "  rebrew recommend --apply --dry-run  # Show what --apply would change\n"
)


app = typer.Typer(
    help="List problems in source layout and metadata, each with a command to run.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

#: Lanes ``--apply`` may execute.  Mechanical and revertible (lint --fix,
#: build link-order --apply, orphans prune of the prunable subset, merge
#: --shared of identical bodies).  TU merge/split/move change build
#: semantics and stay advisory.
APPLYABLE = frozenset({"link-order", "orphans", "lint-fixable", "shared-twins"})

#: ``--apply --dry-run`` prefixes this onto a recommendation's command.  It is
#: rebrew's own markup, so the table escapes the command body behind it and
#: leaves the tag styled.
_DRY_RUN_TAG = "[dry-run] "


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class Recommendation:
    """One advisory action."""

    kind: str  # lane name: "merge" | "split" | "move" | "link-order" | ...
    cluster_id: int
    confidence: float
    functions: list[int]
    files: list[str]
    evidence: list[str] = field(default_factory=list)
    command: str = ""
    applyable: bool = False

    def to_dict(self, names: dict[int, str] | None = None) -> dict[str, Any]:
        """Serialize for JSON output."""
        label = names or {}
        return {
            "kind": self.kind,
            "cluster_id": self.cluster_id,
            # Floored/clamped like the gate: a NaN/inf confidence (corrupt
            # cluster row) would raise in json_print (allow_nan=False) and
            # print verbatim in the table; 0.8499 must not display as 0.85,
            # the threshold the gate just rejected it against.
            "confidence": _confidence_hundredths(self.confidence) / 100,
            "functions": [
                {"va": f"0x{va:08x}", "name": label.get(va, "")} for va in self.functions
            ],
            "files": self.files,
            "evidence": self.evidence,
            "command": self.command,
            "applyable": self.applyable,
        }


def _rec(
    kind: str,
    evidence: list[str],
    command: str,
    *,
    cluster_id: int = -1,
    confidence: float = 1.0,
    functions: list[int] | None = None,
    files: list[str] | None = None,
    applyable: bool = False,
) -> Recommendation:
    return Recommendation(
        kind=kind,
        cluster_id=cluster_id,
        confidence=confidence,
        functions=[] if functions is None else functions,
        files=[] if files is None else files,
        evidence=evidence,
        command=command,
        applyable=applyable,
    )


def _preview_items(items: Sequence[str]) -> str:
    shown = ", ".join(items[:5])
    return f"{shown} and {len(items) - 5} more" if len(items) > 5 else shown


# ---------------------------------------------------------------------------
# TU layout lane (pure core)
# ---------------------------------------------------------------------------


def recommend_layout(
    clusters: list[Any],
    va_to_file: dict[int, str],
    *,
    min_confidence: float = 0.0,
) -> list[Recommendation]:
    """Diff binary clusters against source layout.

    Args:
        clusters: :class:`rebrew.cu_map.TUCluster` list (only
            ``cluster_id`` / ``functions`` / ``confidence`` / ``evidence``
            are read).
        va_to_file: ``{function VA: reversed_dir-relative source path}``.
        min_confidence: skip clusters below this confidence.

    Returns:
        Recommendations ordered by (kind, cluster_id): merges first, then
        moves, then splits — merges fix the most layout at once.

    """
    recs: list[Recommendation] = []
    for cluster in clusters:
        if not _meets_min_confidence(cluster.confidence, min_confidence):
            continue
        vas = [va for va in cluster.functions if va in va_to_file]
        if len(vas) < 2:
            continue
        files = sorted({va_to_file[va] for va in vas})
        if len(files) == 1:
            continue
        counts: dict[str, int] = {}
        for va in vas:
            counts[va_to_file[va]] = counts.get(va_to_file[va], 0) + 1
        if len(files) >= 3 or min(counts.values()) >= 2:
            out = str(Path(files[0]).parent / f"merged_tu{cluster.cluster_id}.c")
            recs.append(
                _rec(
                    "merge",
                    list(cluster.evidence),
                    f"rebrew source merge {' '.join(files)} --output {out} --consolidate",
                    cluster_id=cluster.cluster_id,
                    confidence=cluster.confidence,
                    functions=sorted(vas),
                    files=files,
                )
            )
            continue
        # One file holds the bulk, one stray function lives elsewhere.
        odd = min(counts, key=lambda f: counts[f])
        majority = max(counts, key=lambda f: counts[f])
        strays = sorted(va for va in vas if va_to_file[va] == odd)
        recs.append(
            _rec(
                "move",
                [*cluster.evidence, f"{odd} holds {len(strays)} of {len(vas)}"],
                "; ".join(f"move 0x{va:08x} block from {odd} to {majority}" for va in strays),
                cluster_id=cluster.cluster_id,
                confidence=cluster.confidence,
                functions=strays,
                files=files,
            )
        )
    # Split: one file spans 2+ clusters (computed over merge/move survivors
    # so a file already told to merge is not also told to split).
    merged_files = {f for r in recs if r.kind == "merge" for f in r.files}
    file_clusters: dict[str, set[int]] = {}
    for cluster in clusters:
        for va in cluster.functions:
            name = va_to_file.get(va)
            if name and name not in merged_files:
                file_clusters.setdefault(name, set()).add(cluster.cluster_id)
    for name, cids in sorted(file_clusters.items()):
        if len(cids) > 1:
            recs.append(
                _rec(
                    "split",
                    [f"spans clusters {', '.join(map(str, sorted(cids)))}"],
                    f"rebrew source split {name}",
                    cluster_id=min(cids),
                    confidence=0.0,
                    files=[name],
                )
            )
    order = {"merge": 0, "move": 1, "split": 2}
    recs.sort(key=lambda r: (order[r.kind], r.cluster_id))
    return recs


def flag_conflicts(
    recs: list[Recommendation],
    va_flags: dict[int, str],
) -> list[Recommendation]:
    """Annotate merge recs whose members carry divergent per-function CFLAGS.

    A TU compiles with one flag set, so a merge across flag sets needs the
    flags reconciled first — the annotation names the blocker instead of
    emitting a merge that cannot compile.
    """
    for rec in recs:
        if rec.kind != "merge":
            continue
        flags = {va_flags.get(va, "") for va in rec.functions}
        if len(flags) > 1:
            rec.evidence.append(
                f"divergent CFLAGS {', '.join(map(repr, sorted(flags)))}: reconcile first"
            )
            rec.command = ""
    return recs


# ---------------------------------------------------------------------------
# Hygiene lanes (pure cores over precomputed inputs)
# ---------------------------------------------------------------------------


def recommend_link_order(
    current: list[str],
    ordered: list[str],
) -> Recommendation | None:
    """Advise ``rebrew build link-order --apply`` when CMake order drifts.

    Both lists are the CMake SOURCES entries in current vs VA-sorted order.
    """
    if current == ordered:
        return None
    return _rec(
        "link-order",
        [f"{counted(len(current), 'source')} out of VA order"],
        "rebrew build link-order --apply",
        applyable=True,
    )


def recommend_orphans(
    prunable: list[dict[str, Any]],
) -> Recommendation | None:
    """Advise ``rebrew orphans prune`` for the prunable subset.

    Takes :func:`rebrew.orphans.split_prunable` output (matched STATUS held
    back), so earned STATUS is never at risk.
    """
    if not prunable:
        return None
    return _rec(
        "orphans",
        [f"{len(prunable)} orphaned metadata blocks (earned held back)"],
        "rebrew orphans prune",
        applyable=True,
    )


#: Lint codes ``rebrew lint --fix`` resolves mechanically (redundant cflags,
#: backfillable SECTION).  Everything else needs a human edit, so it stays out
#: of this lane.
FIXABLE_LINT = frozenset({"W029", "W016"})


def recommend_lint_fixable(
    warnings: list[tuple[str, str]],
) -> Recommendation | None:
    """Advise ``rebrew lint --fix`` when fixable codes fire.

    *warnings* are ``(file, code)`` pairs aggregated over the batch.
    """
    fixable_rows = [(f, c) for f, c in warnings if c in FIXABLE_LINT]
    if not fixable_rows:
        return None
    fixable = sorted({f"{f}: {c}" for f, c in fixable_rows})
    return _rec(
        "lint-fixable",
        [f"{counted(len(fixable), 'fixable finding')} ({', '.join(sorted(FIXABLE_LINT))})"],
        "rebrew lint --fix",
        files=sorted({f for f, _ in fixable_rows}),
        applyable=True,
    )


def recommend_shared_twins(
    groups: list[list[str]],
) -> list[Recommendation]:
    """Advise ``rebrew source merge --shared`` per twin group.

    Each group holds files with identical function bodies.
    """
    recs = []
    for i, files in enumerate(groups):
        ordered = sorted(files)
        recs.append(
            _rec(
                "shared-twins",
                ["identical bodies across per-target copies"],
                f"rebrew source merge {' '.join(ordered)} --output <shared> --shared",
                cluster_id=i,
                files=ordered,
                applyable=True,
            )
        )
    return recs


def recommend_next_action(
    command: str,
    description: str,
) -> Recommendation | None:
    """Pointer to the highest-impact todo item (no duplicate ranking logic)."""
    if not command:
        return None
    return _rec("next-action", [description], command)


def recommend_merge_sweep_hint(
    unmatched_clusters: int,
) -> Recommendation | None:
    """Point at ``match partitions --dry-run`` when TU partitions are unproven."""
    if unmatched_clusters <= 1:
        return None
    return _rec(
        "merge-sweep",
        [f"{unmatched_clusters} clusters without a proven partition"],
        "rebrew match partitions --dry-run",
    )


def recommend_flag_split(
    va_to_file: dict[int, str],
    va_to_flags: dict[int, tuple[str, str]],
) -> list[Recommendation]:
    """Advise splitting files whose functions need different flag sets.

    One TU compiles with one toolchain/flag set.  A file mixing ``/O1`` and
    ``/O2`` (or two toolchains) cannot match both functions at once — split
    it so each TU is flag-homogeneous.  Only functions with an explicit
    per-function override participate; project defaults are uniform by
    definition.
    """
    by_file: dict[str, dict[tuple[str, str], list[int]]] = {}
    for va, flags in va_to_flags.items():
        name = va_to_file.get(va)
        if name is None:
            continue
        by_file.setdefault(name, {}).setdefault(flags, []).append(va)
    recs = []
    for name, groups in sorted(by_file.items()):
        if len(groups) <= 1:
            continue
        parts = sorted(f"{tc or '*'} {fl or '*'}: {len(v)}" for (tc, fl), v in groups.items())
        recs.append(
            _rec(
                "flag-split",
                [f"mixed flag sets: {'; '.join(parts)}"],
                f"rebrew source split {name}",
                functions=sorted(va for vs in groups.values() for va in vs),
                files=[name],
            )
        )
    return recs


def recommend_fix_sizes(
    va_to_size: dict[int, int],
) -> Recommendation | None:
    """Advise ``verify --fix-sizes`` when functions lack SIZE annotations."""
    missing = sorted(va for va, size in va_to_size.items() if size <= 0)
    if not missing:
        return None
    shown = _preview_items([f"0x{va:08x}" for va in missing])
    return _rec(
        "fix-sizes",
        [f"{counted(len(missing), 'function')} without SIZE ({shown})"],
        "rebrew verify --fix-sizes",
        functions=missing,
    )


def recommend_lint_errors(
    errors: list[tuple[str, str, str]],
) -> list[Recommendation]:
    """Surface lint E-codes as human-fix items (one rec per file).

    *errors* are ``(file, code, message)`` triples; ``rebrew lint`` owns the
    full text, so the rec points there instead of duplicating it.
    """
    by_file: dict[str, list[str]] = {}
    for name, code, _msg in errors:
        by_file.setdefault(name, []).append(code)
    return [
        _rec(
            "lint-errors",
            [f"{counted(len(codes), 'error')}: {', '.join(sorted(set(codes)))}"],
            f"rebrew lint {name}",
            files=[name],
        )
        for name, codes in sorted(by_file.items())
    ]


def recommend_foreign_sources(
    foreign: list[str],
    target_module_name: str,
) -> Recommendation | None:
    """Note files excluded from this target's build (no binding for it)."""
    if not foreign:
        return None
    return _rec(
        "foreign-sources",
        [f"{counted(len(foreign), 'file')} outside the build: no {target_module_name} binding"],
        "rebrew build cmake-sources --json",
        files=sorted(foreign),
    )


def recommend_cluster_fill(
    clusters: list[Any],
    va_to_file: dict[int, str],
    registry_vas: set[int],
    *,
    min_confidence: float = 0.0,
) -> list[Recommendation]:
    """Advise skeletoning unreversed functions that sit inside a TU cluster.

    A cluster whose members are half-reversed is one object file: the missing
    VAs belong in the same TU as their reversed neighbors, and
    ``skeleton --append`` targets the neighbor file directly.  Only VAs in
    the function inventory participate (no phantom work).
    """
    recs = []
    for cluster in clusters:
        if not _meets_min_confidence(cluster.confidence, min_confidence):
            continue
        have = sorted(va for va in cluster.functions if va in va_to_file)
        missing = sorted(
            va for va in cluster.functions if va not in va_to_file and va in registry_vas
        )
        if len(have) < 1 or not missing:
            continue
        neighbor = va_to_file[have[0]]
        shown = _preview_items([f"0x{va:08x}" for va in missing])
        recs.append(
            _rec(
                "cluster-fill",
                [f"{len(missing)} unreversed in cluster ({shown})", *list(cluster.evidence)],
                "; ".join(f"rebrew skeleton 0x{va:08x} --append {neighbor}" for va in missing[:3])
                + ("; …" if len(missing) > 3 else ""),
                cluster_id=cluster.cluster_id,
                confidence=cluster.confidence,
                functions=missing,
                files=[neighbor],
            )
        )
    return recs


def recommend_matched_orphans(
    orphans: list[dict[str, Any]],
) -> list[Recommendation]:
    """Flag earned orphans (:data:`rebrew.workspace.status.EARNED_STATUSES`) with no source binding.

    The ``orphans`` lane prunes the safe subset; these are held back because
    deleting them destroys matched work.  The fix is repairing a source binding,
    never pruning — so they surface here as human-fix items.
    """
    matched = [o for o in orphans if o.get("status") in EARNED_STATUSES]
    return [
        _rec(
            "matched-orphans",
            [f"{o.get('module')} {o.get('va')} claims {o.get('status')} with no binding"],
            f"repair source binding for {o.get('module')} {o.get('va')} (never --include-matched)",
        )
        for o in matched
    ]


def recommend_data_drift(
    drift: list[tuple[str, int, str]],
) -> Recommendation | None:
    """Advise ``verify --data`` when data symbols drift from reference bytes.

    *drift* are ``(module, va, name)`` triples with STATUS DRIFT.
    """
    if not drift:
        return None
    shown = _preview_items([name for _, _, name in drift])
    return _rec(
        "data-drift",
        [f"{counted(len(drift), 'data symbol')} at another address ({shown})"],
        "rebrew verify --data",
        functions=[va for _, va, _ in drift],
    )


def recommend_stub_sort(
    stub_vas: list[int],
    covered: set[int],
) -> Recommendation | None:
    """Advise ``document-unmatched`` when unannotated inventory functions remain."""
    missing = sorted(va for va in stub_vas if va not in covered)
    if not missing:
        return None
    return _rec(
        "stub-sort",
        [f"{counted(len(missing), 'inventory function')} without annotations"],
        "rebrew source document-unmatched --json",
        functions=missing[:10],
    )


def recommend_build_check(
    drift: list[dict[str, str]],
) -> Recommendation | None:
    """Advise re-running configure when build/ flags drift from CMake."""
    if not drift:
        return None
    first = ", ".join(
        f"{Path(d.get('obj', '').replace(chr(92), '/')).name}:{d.get('flag', '')}"
        for d in drift[:3]
    )
    return _rec(
        "build-check",
        [f"{counted(len(drift), 'unrecorded flag token')} in build.make (first: {first})"],
        "rebrew build check",
    )


#: Verify-cache statuses that name the next mechanical step (mirrors the
#: todo lanes that consume the same cache).  Matched/NEAR/pre-verify states
#: stay out: todo already ranks that work.
_VERIFY_FAILURE_COMMANDS = {
    "COMPILE_ERROR": "rebrew test 0x{va:08x}",
    "EXTRACT_ERROR": "rebrew test 0x{va:08x}",
    "MISSING_SIZE": "rebrew verify --fix-sizes",
}


def recommend_verify_failures(
    entries: dict[str, Any],
) -> list[Recommendation]:
    """Surface actionable verify-cache failures (one rec per VA).

    *entries* maps ``0x%08x`` VA keys to objects with a ``status`` attr
    (the normalized :func:`rebrew.todo.load_verify_entries` shape, with
    todo's target guard already applied by the caller).
    """
    recs = []
    for key, entry in sorted(entries.items()):
        status = str(getattr(entry, "status", "") or "")
        template = _VERIFY_FAILURE_COMMANDS.get(status)
        if template is None:
            continue
        try:
            va = int(key, 16)
        except ValueError:
            continue
        recs.append(
            _rec(
                "verify-failures",
                [f"verify status {status}"],
                template.format(va=va),
                functions=[va],
            )
        )
    return recs


def recommend_missing_externs(
    extern_refs: list[tuple[str, str]],
    known_names: set[str],
) -> list[Recommendation]:
    """Advise implementing extern callees nothing defines yet.

    *extern_refs* are ``(caller_file, callee)`` pairs from
    :func:`rebrew.c_syntax.parser.find_extern_function_names`; *known_names* holds
    defined symbol spellings. A raw ``hook@@12`` covers a call to ``hook``,
    and ``__foo`` covers ``_foo`` rather than ``foo``.
    One rec per missing callee, callers listed as evidence.
    """
    known = set(known_names)
    for name in known_names:
        bare = c_name_from_symbol(name)
        known.add(bare)
        if bare:
            known.add(f"_{bare}")
    by_callee: dict[str, set[str]] = {}
    for caller, callee in extern_refs:
        if callee in known or c_name_from_symbol(callee) in known:
            continue
        by_callee.setdefault(callee, set()).add(caller)
    return [
        _rec(
            "missing-externs",
            [f"declared by {counted(len(callers), 'file')}: {', '.join(sorted(callers)[:3])}"],
            f"rebrew skeleton <va> --name {callee}",
        )
        for callee, callers in sorted(by_callee.items())
    ]


def recommend_default_names(
    named: list[tuple[int, str]],
) -> list[Recommendation]:
    """Advise renaming functions still carrying decompiler default names."""
    hits = sorted(va for va, name in named if is_placeholder_name(name))
    if not hits:
        return []
    return [
        _rec(
            "default-names",
            [f"{counted(len(hits), 'function')} with default names"],
            "; ".join(f"rebrew source rename 0x{va:08x} <name>" for va in hits[:3])
            + ("; …" if len(hits) > 3 else ""),
            functions=hits[:10],
        )
    ]


def recommend_stale_cache(
    cache_mtime_ns: int,
    newest_source_mtime_ns: int,
) -> Recommendation | None:
    """Advise ``rebrew verify`` when sources are newer than the verify cache."""
    if newest_source_mtime_ns <= cache_mtime_ns:
        return None
    return _rec("stale-cache", ["sources changed since the last verify run"], "rebrew verify")


def recommend_duplicate_globals(
    warnings: list[tuple[str, str]],
) -> list[Recommendation]:
    """Surface W021 duplicate-global collisions (one rec per symbol).

    *warnings* are ``(file, symbol)`` pairs aggregated over the batch lint
    pass — the second annotator of a symbol fires W021 there, so the pair
    carries the colliding files.
    """
    by_symbol: dict[str, set[str]] = {}
    for name, symbol in warnings:
        by_symbol.setdefault(symbol, set()).add(name)
    return [
        _rec(
            "duplicate-globals",
            [f"global '{symbol}' annotated in {len(files)} files"],
            f"keep one definition of {symbol}, extern elsewhere",
            files=sorted(files),
        )
        for symbol, files in sorted(by_symbol.items())
        if len(files) > 1
    ]


def recommend_stale_addresses(
    warnings: list[tuple[str, str]],
) -> list[Recommendation]:
    """Surface W028 stale addresses (VA matches no function start).

    *warnings* are ``(file, va)`` pairs; the fix is re-annotate or refresh
    the function list, per the lint hint.
    """
    by_file: dict[str, set[str]] = {}
    for name, va in warnings:
        by_file.setdefault(name, set()).add(va)
    return [
        _rec(
            "stale-addresses",
            [f"{counted(len(vas), 'stale address')}: {_preview_items(sorted(vas))}"],
            f"rebrew lint {name}",
            files=[name],
        )
        for name, vas in sorted(by_file.items())
    ]


def recommend_start_data(
    unchecked: list[tuple[str, int, str]],
) -> Recommendation | None:
    """Advise ``verify --data`` for never-verified data symbols.

    *unchecked* are ``(module, va, name)`` triples with STATUS UNCHECKED or
    absent (mirrors the todo start-data lane, aggregated to one rec).
    """
    if not unchecked:
        return None
    shown = _preview_items([name for _, _, name in unchecked])
    return _rec(
        "start-data",
        [f"{counted(len(unchecked), 'data symbol')} never verified ({shown})"],
        "rebrew verify --data",
        functions=[va for _, va, _ in unchecked[:10]],
    )


def recommend_backfill_blockers(
    stubs_without_blocker: int,
) -> Recommendation | None:
    """Advise ``document-unmatched --backfill-blockers`` for bare STUBs."""
    if stubs_without_blocker <= 0:
        return None
    return _rec(
        "backfill-blockers",
        [f"{stubs_without_blocker} STUBs without BLOCKER text"],
        "rebrew source document-unmatched --backfill-blockers",
    )


# ---------------------------------------------------------------------------
# Loaders (I/O edge)
# ---------------------------------------------------------------------------


def load_layout(
    cfg: ProjectConfig,
    sources: Sequence[Path] | None = None,
) -> tuple[
    dict[int, str],
    dict[int, str],
    dict[int, str],
    dict[int, tuple[str, str]],
    dict[int, int],
    dict[tuple[str, int], dict[str, Any]],
    dict[tuple[str, int], dict[str, Any]],
    list[tuple[Path, Sequence[Any]]],
]:
    """Return ``(va_to_file, va_to_name, va_to_flags, va_to_flagsets, va_to_size, data, functions, source_bindings)``.

    *sources* is the target's already-discovered source list; the walk runs
    only when a caller has none.  *data*, *functions*, and *source_bindings*
    are the read-only snapshots the walk already loaded, so hygiene lanes can
    reuse them without a second store parse or binding walk.
    """
    from rebrew.config import target_module
    from rebrew.metadata.bindings import iter_source_bindings

    if sources is None:
        sources = iter_sources(cfg.reversed_dir, cfg)
    va_to_file: dict[int, str] = {}
    names: dict[int, str] = {}
    flags: dict[int, str] = {}
    flagsets: dict[int, tuple[str, str]] = {}
    sizes: dict[int, int] = {}
    source_bindings: list[tuple[Path, Sequence[Any]]] = []
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata

    # Read the store once per walk and batch-resolve bindings across all sources.
    metadata_dir = cfg.metadata_dir
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    data_entries = load_data_metadata(metadata_dir, deepcopy=False)
    target = target_module(cfg)
    project_root = getattr(cfg, "root", None)
    for cfile, bindings in iter_source_bindings(
        list(sources),
        target=target,
        metadata_dir=metadata_dir,
        project_root=project_root,
        function_entries=function_entries,
        include_evidence=False,
    ):
        source_bindings.append((cfile, bindings))
        rel = rel_display_path(cfile, cfg.reversed_dir)
        stem = cfile.stem
        for entry in bindings:
            if entry.is_data:
                continue
            va = entry.va
            va_to_file[va] = rel
            names[va] = entry.symbol or stem
            if entry.cflags:
                flags[va] = entry.cflags
            if entry.cflags or entry.toolchain:
                flagsets[va] = (entry.toolchain, entry.cflags)
            sizes[va] = entry.size
    return (
        va_to_file,
        names,
        flags,
        flagsets,
        sizes,
        data_entries,
        function_entries,
        source_bindings,
    )


@contextmanager
def _lane(name: str) -> Generator[None]:
    """Isolate one hygiene lane: its failure drops only its recommendations.

    Logged at WARNING so a broken lane (bad input, renamed helper) is visible
    instead of silently producing no advice forever.
    """
    try:
        yield
    except Exception:
        log.warning("recommend: the %s check failed, its advice is left out", name, exc_info=True)


def _collect_hygiene(
    cfg: ProjectConfig,
    covered: set[int] | None = None,
    names: dict[int, str] | None = None,
    *,
    sources: Sequence[Path] | None = None,
    scanned: Sequence[Path] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    source_bindings: Sequence[tuple[Path, Sequence[Any]]] | None = None,
) -> list[Recommendation]:
    """Run the cheap hygiene lanes; a failing lane logs a warning and adds nothing.

    *sources* is the target's already-discovered source list and *scanned* the
    unfiltered walk it came from. Every lane reads the same tree, so the walk
    runs once instead of once per lane.  *data_entries*, *function_entries*,
    and *source_bindings* are optional read-only snapshots (from
    :func:`load_layout`) so lint, data-status, and todo do not re-parse the
    stores or re-walk bindings.
    """

    if sources is None:
        sources = iter_sources(cfg.reversed_dir, cfg, scanned=scanned)
    recs: list[Recommendation] = []
    names = names or {}
    #: Prefer the caller's snapshot; lint fills this when it has to load.
    shared_data_metadata: dict[tuple[str, int], dict[str, Any]] | None = data_entries
    #: Prefer the caller's slim function snapshot; lint loads slim when absent.
    shared_function_metadata: dict[tuple[str, int], dict[str, Any]] | None = function_entries

    def _source_text(cfile: Path) -> str | None:
        # read_source_text memoizes on stat identity with a byte-bounded
        # LRU, so twins and missing-externs share bodies across lanes
        # without retaining every source for the whole walk.
        try:
            text, _ = read_source_text(cfile)
        except OSError:
            return None
        return text

    with _lane("link-order"):
        from rebrew.buildsys.link_order import find_sources_block, normalize_listed, order_sources
        from rebrew.source.discovery import fold_suffix, source_exts
        from rebrew.utils import resolved_path

        cmake = cfg.root / "CMakeLists.txt"
        if cmake.is_file():
            text, _ = read_source_text(cmake)
            exts = {fold_suffix(ext) for ext in source_exts(cfg)}
            block = find_sources_block(text, exts)
            if block is not None:
                ordered, _ = order_sources(list(sources), target_module_name=cfg.module)
                # resolved_path memoizes on lstat identity; Path.resolve()
                # re-walks every component per source (thousands per project).
                resolved_root = resolved_path(cfg.root)
                keys: dict[int, str] = {}
                by_key: dict[str, str] = {}
                for i, p in enumerate(ordered):
                    key = str(resolved_path(p)) if p.is_absolute() else str(resolved_root / p.name)
                    keys[i] = key
                    by_key[key] = rel_display_path(p, cfg.root) if p.is_absolute() else p.name
                current = normalize_listed(cfg.root, block.managed, by_key)
                want = [by_key.get(keys[i], p.name) for i, p in enumerate(ordered)]
                listed = set(block.managed) | set(current)
                want = [w for w in want if w in listed]
                rec = recommend_link_order(current, want)
                if rec:
                    recs.append(rec)

    with _lane("orphans"):
        from rebrew.orphans import OrphanInventoryError, find_orphans, orphan_dicts, split_prunable

        fn, data = find_orphans(
            cfg,
            scanned=scanned,
            fn_entries=shared_function_metadata,
            data_entries=shared_data_metadata,
        )
        try:
            rec = recommend_orphans(split_prunable(cfg, fn, data))
        except OrphanInventoryError:
            rec = None  # no inventory: prune refuses, so no prune advice
        if rec:
            recs.append(rec)
        recs.extend(recommend_matched_orphans(orphan_dicts(cfg, fn, data)))

    with _lane("lint"):
        from rebrew.lint import build_function_index, lint_file
        from rebrew.metadata.binding_history import historical_source_files
        from rebrew.metadata.data import data_file_index, load_data_metadata
        from rebrew.metadata.functions import load_metadata
        from rebrew.metadata.source_provenance import load_source_files, load_source_provenance
        from rebrew.utils import resolved_path

        # The batch form of this lane reads both stores once. Done per file it
        # deep-copies the whole data table and re-resolves every retirement
        # path for each source, which is O(files × store size). Prefer the
        # slim snapshot load_layout already paid for (same as batch lint).
        metadata_dir = cfg.metadata_dir
        resolved_meta = resolved_path(metadata_dir)
        if shared_function_metadata is None:
            shared_function_metadata = load_metadata(metadata_dir, deepcopy=False, slim=True)
        preloaded_metadata = shared_function_metadata
        if shared_data_metadata is None:
            shared_data_metadata = load_data_metadata(metadata_dir, deepcopy=False)
        preloaded_data_metadata = shared_data_metadata
        preloaded_data_index = data_file_index(
            metadata_dir, copy=False, data_entries=preloaded_data_metadata
        )
        historical_sources = {
            path
            for row in preloaded_metadata.values()
            if row.get("binding_history", []) != []
            for path in historical_source_files(row, metadata_dir, cfg.root)
        }
        function_index = build_function_index(cfg)
        source_files = frozenset(record.file for record in load_source_files(metadata_dir))
        preloaded_provenance: dict[str, list[Any]] = {}
        try:
            for prov in load_source_provenance(metadata_dir):
                preloaded_provenance.setdefault(prov.file, []).append(prov)
        except OSError, ValueError:
            preloaded_provenance = {}
        address_syntax_cache: dict[Path, Any] = {}
        warnings: list[tuple[str, str]] = []
        lint_errors: list[tuple[str, str, str]] = []
        dup_globals: list[tuple[str, str]] = []
        stale: list[tuple[str, str]] = []
        seen_vas: dict[Any, str] = {}
        seen_globals: dict[str, tuple[str, int, bool]] = {}
        for cfile in sources:
            res = lint_file(
                cfile,
                cfg,
                seen_vas=seen_vas,
                seen_globals=seen_globals,
                preloaded_metadata=preloaded_metadata,
                preloaded_data_metadata=preloaded_data_metadata,
                preloaded_data_index=preloaded_data_index,
                preloaded_historical_sources=historical_sources,
                preloaded_source_files=source_files,
                preloaded_provenance=preloaded_provenance,
                metadata_directory=metadata_dir,
                resolved_metadata_dir=resolved_meta,
                address_syntax_cache=address_syntax_cache,
                function_index=function_index,
            )
            if res.warnings or res.errors:
                cfile_str = str(cfile)
                for _, code, msg in res.warnings:
                    warnings.append((cfile_str, code))
                    if code == "W021":
                        m = _W021_SYMBOL_RE.search(msg)
                        if m:
                            dup_globals.append((cfile_str, m.group(1)))
                    elif code == "W028":
                        m = _W028_VA_RE.search(msg)
                        if m:
                            stale.append((cfile_str, m.group(0)))
                for _line, code, msg in res.errors:
                    lint_errors.append((cfile_str, code, msg))
        rec = recommend_lint_fixable(warnings)
        if rec:
            recs.append(rec)
        recs.extend(recommend_lint_errors(lint_errors))
        recs.extend(recommend_duplicate_globals(dup_globals))
        recs.extend(recommend_stale_addresses(stale))

    with _lane("shared-twins"):
        from rebrew.fact_cache import FactCache

        bodies: dict[str, list[str]] = {}
        with FactCache(cfg.root, "function-spans") as facts:
            for cfile in sources:
                text = _source_text(cfile)
                if text is None:
                    continue
                source = text.encode("utf-8", errors="surrogateescape")
                definitions = facts.get(source, partial(function_definition_spans, text))
                if len(definitions) != 1:
                    continue
                _name, start_byte, end_byte = definitions[0]
                body = source[start_byte:end_byte].decode("utf-8", errors="surrogateescape")
                bodies.setdefault(body.strip(), []).append(str(cfile))
        twins = [sorted(v) for v in bodies.values() if len(v) > 1]
        recs.extend(recommend_shared_twins(twins))

    with _lane("data-status"):
        from rebrew.metadata.data import load_data_metadata, module_visible_in_scope, target_scope

        data_doc = shared_data_metadata
        if data_doc is None:
            data_doc = load_data_metadata(cfg.metadata_dir, deepcopy=False)
        scope = target_scope(cfg)
        visibility: dict[str, bool] = {}
        visible_get = visibility.get
        drift: list[tuple[str, int, str]] = []
        unchecked: list[tuple[str, int, str]] = []
        for (module, va), fields in data_doc.items():
            visible = visible_get(module)
            if visible is None:
                visible = module_visible_in_scope(module, scope)
                visibility[module] = visible
            if visible:
                verdict = str(fields.get("status") or "").upper()
                if verdict == "DRIFT":
                    drift.append((module, va, str(fields.get("name") or f"DAT_{va:08x}")))
                elif verdict in ("", "UNCHECKED"):
                    unchecked.append((module, va, str(fields.get("name") or f"DAT_{va:08x}")))
        rec = recommend_data_drift(drift)
        if rec:
            recs.append(rec)
        start = recommend_start_data(unchecked)
        if start:
            recs.append(start)

    with _lane("build-check"):
        from rebrew.buildsys.check import check as build_check

        result = build_check()
        if result.get("status") == "drift":
            rec = recommend_build_check(result.get("drift", []))
            if rec:
                recs.append(rec)

    with _lane("verify-failures"):
        from rebrew.todo import load_verify_entries

        recs.extend(recommend_verify_failures(load_verify_entries(cfg)))

    with _lane("stale-cache"):
        from rebrew.verify.cache import cache_path_for

        cache_path = cache_path_for(cfg, for_read=True)
        try:
            cache_mtime_ns = cache_path.stat().st_mtime_ns
        except OSError:
            cache_mtime_ns = 0
        newest_ns = 0
        for cfile in sources:
            try:
                newest_ns = max(newest_ns, last_change_ns(cfile.stat()))
            except OSError:
                continue
        rec = recommend_stale_cache(cache_mtime_ns, newest_ns)
        if rec:
            recs.append(rec)

    with _lane("missing-externs"):
        from rebrew.c_syntax.parser import find_extern_function_names
        from rebrew.todo import (
            begin_extern_cache,
            extern_cache_dir,
            extern_cache_remember,
            extern_path_key,
            extern_source_stamp,
            flush_extern_cache,
        )
        from rebrew.utils import is_racy_stat

        refs: list[tuple[str, str]] = []
        # ``recommend_missing_externs`` expands the C name. Stripping every
        # underscore here treated ``__foo`` as ``foo``.
        known = set(names.values())
        # Same ``.rebrew/extern-names.json`` + process memo as todo/depgraph:
        # a cold recommend over thousands of sources otherwise re-reads and
        # re-parses every file that those commands already stamped.
        cache = begin_extern_cache(extern_cache_dir(cfg))
        with cache["lock"]:
            files_snapshot = dict(cache["files"])
        for cfile in sources:
            rel = rel_display_path(cfile, cfg.reversed_dir)
            key = extern_path_key(cfile)
            entry = files_snapshot.get(key)
            stamp = extern_source_stamp(cfile)
            if (
                stamp is not None
                and entry is not None
                and entry["stamp"] == stamp
                and not is_racy_stat(stamp[0])
            ):
                callees = entry["names"]
            else:
                text = _source_text(cfile)
                if text is None:
                    continue
                callees = find_extern_function_names(text) if "extern" in text else []
                if stamp is not None:
                    extern_cache_remember(cache, cfile, stamp, callees)
            for callee in callees:
                refs.append((rel, callee))
        flush_extern_cache(cache)
        recs.extend(recommend_missing_externs(refs, known))

    with _lane("default-names"):
        recs.extend(recommend_default_names([(va, n) for va, n in names.items()]))

    with _lane("todo"):
        from rebrew.naming import load_data
        from rebrew.todo import collect_all

        ghidra_funcs, existing, covered_vas = load_data(
            cfg,
            tree=scanned,
            metadata=shared_function_metadata,
            source_bindings=source_bindings,
        )
        if covered is None:
            covered = set(covered_vas)
        from rebrew.catalog import cached_function_list

        funcs = cached_function_list(cfg)
        # type() rejects bool: isinstance(True, int) / int(True) would rank VA 1.
        stub = recommend_stub_sort([va for f in funcs if type(va := f["va"]) is int], covered)
        if stub:
            recs.append(stub)
        bare = sum(
            1
            for info in existing.values()
            if info.get("status") == "STUB" and not info.get("blocker")
        )
        backfill = recommend_backfill_blockers(bare)
        if backfill:
            recs.append(backfill)
        items = collect_all(cfg, ghidra_funcs, existing, covered_vas, scanned=scanned)
        actionable = [i for i in items if i.command and i.category != "documented"]
        if actionable:
            top = actionable[0]
            rec = recommend_next_action(top.command, f"{top.category}: {top.description}")
            if rec:
                recs.append(rec)

    with _lane("foreign-sources"):
        from rebrew.config import target_module
        from rebrew.source.selection import collect_target_sources

        target_module_name = target_module(cfg) or cfg.target_name
        _own, foreign = collect_target_sources(cfg, target_module_name, sources=sources)
        rels = []
        for p in foreign:
            try:
                rels.append(p.relative_to(cfg.root).as_posix())
            except ValueError:
                rels.append(rel_display_path(p, cfg.reversed_dir))
        rec = recommend_foreign_sources(rels, target_module_name)
        if rec:
            recs.append(rec)

    return recs


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_KIND_TO_LANE = {
    "merge": "tu",
    "split": "tu",
    "move": "tu",
    "flag-split": "tu",
    "fix-sizes": "tu",
    "cluster-fill": "tu",
    "link-order": "hygiene",
    "orphans": "hygiene",
    "matched-orphans": "hygiene",
    "lint-fixable": "hygiene",
    "lint-errors": "hygiene",
    "shared-twins": "hygiene",
    "foreign-sources": "hygiene",
    "data-drift": "hygiene",
    "start-data": "hygiene",
    "duplicate-globals": "hygiene",
    "stale-addresses": "hygiene",
    "build-check": "hygiene",
    "stale-cache": "hygiene",
    "backfill-blockers": "next",
    "verify-failures": "next",
    "missing-externs": "next",
    "default-names": "next",
    "stub-sort": "next",
    "next-action": "next",
    "merge-sweep": "next",
}


@app.callback(invoke_without_command=True)
def main(
    category: Literal["tu", "hygiene", "next"] | None = typer.Option(
        None, "--category", "-c", help="Filter lanes: tu, hygiene, next", metavar="CATEGORY"
    ),
    min_confidence: float = typer.Option(
        0.0, "--min-confidence", help="Skip TU clusters below this confidence"
    ),
    apply: bool = typer.Option(
        False, "--apply", help="Auto-fix safe lanes (lint, link-order, orphans, twins)"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum recommendations to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many recommendations before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """List problems in source layout and metadata, each with a command to run."""
    # Reject a non-finite/confidence-out-of-range cut here, as a usage
    # error: ``_confidence_hundredths`` maps nan/inf silently to 0, so
    # `--min-confidence nan` admitted every cluster instead of refusing
    # the value the user typed (the library helper stays total for
    # corrupt in-memory confidences).
    import math as _math

    min_confidence = option_default(min_confidence, 0.0)
    try:
        _conf_ok = (
            not isinstance(min_confidence, bool)
            and isinstance(min_confidence, (int, float))
            and _math.isfinite(float(min_confidence))
            and 0.0 <= float(min_confidence) <= 1.0
        )
    except OverflowError, ValueError:
        _conf_ok = False
    if not _conf_ok:
        error_exit(
            f"--min-confidence must be a finite number in [0, 1], got {min_confidence!r}",
            json_mode=json_output,
            kind="usage",
        )
    min_confidence = float(min_confidence)
    cfg = require_config(target=target, json_mode=json_output)
    selected = select_output_fields(
        fields,
        (
            "kind",
            "cluster_id",
            "confidence",
            "command",
            "files",
            "functions",
            "evidence",
            "applyable",
        ),
        json_mode=json_output,
    )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    bin_path = cfg.target_binary
    if not bin_path.exists():
        error_exit(f"Target binary not found: {bin_path}", json_mode=json_output)

    from rebrew.catalog import build_function_registry, cached_function_list
    from rebrew.cu_map import cluster_functions
    from rebrew.formats.binary_loader import load_binary
    from rebrew.source.discovery import scan_files

    funcs = cached_function_list(cfg)
    if not funcs:
        error_exit(
            "No function inventory (needed here); run 'rebrew intake' first",
            json_mode=json_output,
        )
    info = load_binary(bin_path)
    registry = build_function_registry(funcs, cfg, bin_path=bin_path)
    clusters = cluster_functions(registry, info, cfg)

    tree = scan_files(cfg.reversed_dir)
    sources = iter_sources(cfg.reversed_dir, cfg, scanned=tree)
    (
        va_to_file,
        names,
        va_flags,
        va_flagsets,
        va_sizes,
        data_doc,
        function_doc,
        source_bindings,
    ) = load_layout(cfg, sources)
    recs = flag_conflicts(
        recommend_layout(clusters, va_to_file, min_confidence=min_confidence), va_flags
    )
    recs.extend(recommend_flag_split(va_to_file, va_flagsets))
    fix_sizes = recommend_fix_sizes(va_sizes)
    if fix_sizes:
        recs.append(fix_sizes)
    recs.extend(
        recommend_cluster_fill(clusters, va_to_file, set(registry), min_confidence=min_confidence)
    )
    recs.extend(
        _collect_hygiene(
            cfg,
            set(va_to_file),
            names,
            sources=sources,
            scanned=tree,
            data_entries=data_doc,
            function_entries=function_doc,
            source_bindings=source_bindings,
        )
    )
    unmatched = sum(
        1
        for c in clusters
        if any(va in va_to_file for va in c.functions)
        and _meets_min_confidence(c.confidence, min_confidence)
    )
    hint = recommend_merge_sweep_hint(max(0, unmatched - 1))
    if hint:
        recs.append(hint)

    if category:
        wanted = category.lower()
        recs = [r for r in recs if _KIND_TO_LANE.get(r.kind) == wanted]

    if apply and not dry_run:
        _apply_safe(cfg, recs, json_output)
        return
    if apply and dry_run:
        for rec in recs:
            if rec.applyable:
                rec.command = _DRY_RUN_TAG + rec.command

    if not json_output:
        recs.sort(key=_table_rank)
    total = len(recs)
    paged = recs[offset_val:]
    if limit_val is not None:
        paged = paged[:limit_val]
    truncated = page_truncated(total, offset_val, len(paged))

    if json_output:
        json_print(
            {
                "count": total,
                "offset": offset_val,
                "limit": limit_val,
                "truncated": truncated,
                "recommendations": (
                    [
                        {key: row[key] for key in selected if key in row}
                        for row in (r.to_dict(names) for r in paged)
                    ]
                    if selected
                    else [r.to_dict(names) for r in paged]
                ),
            }
        )
        return

    if total == 0:
        console.print("Nothing to recommend: layout and hygiene look clean.")
        return
    print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
    table = TerminalTable()
    table.add_column("Kind")
    table.add_column("Detail")
    table.add_column("Confidence", justify="right")
    table.add_column("Command")
    for rec in paged:
        command = rec.command or "-"
        if command.startswith(_DRY_RUN_TAG):
            command = _DRY_RUN_TAG + untrusted_ident(command[len(_DRY_RUN_TAG) :])
        else:
            command = untrusted_ident(command)
        confidence = f"{_confidence_hundredths(rec.confidence) / 100:.2f}"
        table.add_row(rec.kind, _detail_text(rec), confidence, command)
    console.print(table)


def _table_rank(rec: Recommendation) -> tuple[bool, int]:
    """Errors before advice, then the higher confidence first."""
    return rec.kind not in ("lint-errors", "verify-failures"), -_confidence_hundredths(
        rec.confidence
    )


def _detail_text(rec: Recommendation) -> str:
    """The files, the functions of a merge or a move, and the evidence of *rec*.

    The command of a merge names its files, so the detail has their number only.
    """
    lines = [", ".join(untrusted_ident(f) for f in rec.files)] if rec.files else []
    if rec.kind == "merge":
        lines = [f"{counted(len(rec.functions), 'function')} in {counted(len(rec.files), 'file')}"]
    if rec.kind in ("merge", "move") and rec.functions:
        first, last = min(rec.functions), max(rec.functions)
        lines.append(f"0x{first:08x}" + (f" to 0x{last:08x}" if last != first else ""))
        if rec.kind == "merge":
            lines = [", ".join(lines)]
    if rec.evidence:
        evidence = "; ".join(untrusted_ident(e) for e in rec.evidence)
        lines.append(f"[dim]{evidence}[/dim]" if lines else evidence)
    return "\n".join(lines) or "-"


def _child_exit_code(result: Any) -> int:
    """Exit status of one ``--apply`` child, or ``EXIT_ERROR`` when it is missing."""
    code = getattr(result, "exit_code", None)
    if not isinstance(code, int):
        return EXIT_ERROR
    if code == 0 and getattr(result, "exception", None) is not None:
        return EXIT_ERROR
    return code


def _new_twins_path(shared_dir: Path, stem: str, inputs: Sequence[Path] = ()) -> Path:
    """``<stem>_twins.c`` in *shared_dir*, numbered past any existing file of that name.

    A replayed ``--apply`` (retry after a lost response, job restart) finds
    the twins file the first apply wrote: when it already defines the same
    bodies as *inputs* (the shared merge's normalized bodies, read through
    the same span view the twins lane uses), reuse it — ``source merge
    --force`` then rewrites identical bytes into the same file instead of
    minting ``<stem>_twins_2.c`` on every rerun.  An existing file whose
    bodies differ is an unrelated group or a hand edit: never reuse it,
    number past it as before.  ``inputs`` empty keeps the numbering rule.
    """
    bodies: set[bytes] = set()
    if inputs:
        for path in inputs:
            bodies.update(_definition_bodies(path) or ())
    candidate = shared_dir / f"{stem}_twins.c"
    n = 2
    while candidate.exists():
        if bodies and _definition_bodies(candidate) == bodies:
            return candidate
        candidate = shared_dir / f"{stem}_twins_{n}.c"
        n += 1
        if n > 1000:
            raise ValueError(f"no free twins path for {stem!r} in {shared_dir} after 1000 tries")
    return candidate


def _definition_bodies(path: Path) -> set[bytes] | None:
    """Return stripped function-definition byte bodies in *path*, or ``None`` on OSError."""
    try:
        text, _ = read_source_text(path)
    except OSError:
        return None
    encoded = text.encode("utf-8", errors="surrogateescape")
    return {encoded[start:end].strip() for _name, start, end in function_definition_spans(text)}


def _apply_safe(cfg: ProjectConfig, recs: list[Recommendation], json_mode: bool) -> None:
    """Execute applyable lanes via their owning commands' helpers.

    A non-zero child is a failure, not an applied fix. ``source merge`` is
    already authorized by ``--apply``, so it gets ``--force`` and does not
    wait on an empty stdin for the merge confirmation.
    """
    from typer.testing import CliRunner

    from rebrew.app.main import app as umbrella

    applied: list[str] = []
    failed: list[str] = []
    worst = 0
    runner = CliRunner()
    target_args = ["--target", cfg.target_name] if cfg.target_name else []
    for rec in recs:
        if not rec.applyable or rec.kind not in APPLYABLE:
            continue
        if rec.kind == "lint-fixable":
            args = ["lint", "--fix", *target_args]
            label = "lint --fix"
        elif rec.kind == "link-order":
            args = ["build", "link-order", "--apply", *target_args]
            label = "build link-order --apply"
        elif rec.kind == "orphans":
            args = ["orphans", "prune", *target_args]
            label = "orphans prune"
        elif rec.kind == "shared-twins":
            shared_dir = getattr(cfg, "shared_dir", None)
            if shared_dir is None or not rec.files:
                failed.append("source merge (shared sources disabled: no project shared_dir)")
                worst = max(worst, EXIT_ERROR)
                continue
            out = _new_twins_path(
                cfg.root / shared_dir,
                Path(rec.files[0]).stem,
                [Path(name) for name in rec.files],
            )
            # --force only skips the confirmation: out is new, or the twins
            # file this same group's earlier apply wrote (replay convergence).
            args = ["source", "merge", *rec.files, "-o", str(out), "--shared", "--force"]
            label = f"rebrew {' '.join(args)}"
        else:
            continue
        result = runner.invoke(umbrella, args)
        code = _child_exit_code(result)
        record = f"{label} ({code})"
        if code == 0:
            applied.append(record)
            continue
        failed.append(record)
        worst = max(worst, code)
    if json_mode:
        payload: dict[str, Any] = {"applied": applied}
        if failed:
            payload["failed"] = failed
        json_print(payload)
    elif failed:
        if applied:
            console.print(
                f"Applied {counted(len(applied), 'fix')}: "
                + ", ".join(untrusted_ident(a) for a in applied)
            )
        console.print(
            f"Failed {counted(len(failed), 'fix')}: "
            + ", ".join(untrusted_ident(a) for a in failed)
        )
    else:
        console.print(
            f"Applied {counted(len(applied), 'fix')}: "
            + ", ".join(untrusted_ident(a) for a in applied)
        )
    if failed:
        raise typer.Exit(code=worst)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
