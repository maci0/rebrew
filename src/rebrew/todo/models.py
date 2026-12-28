"""Data models, category constants, ROI scoring, extern cache, and verify-cache loading for todo."""

import logging
import threading
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any
lazy import json
lazy import math
lazy from collections.abc import Sequence
lazy from pathlib import Path

lazy from rebrew.utils import (
    counted,
    floor_places,
    is_racy_stat,
    posix_child,
    read_json_text,
    rel_display_path,
    source_stamp,
)

extern_source_stamp = source_stamp

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig
    from rebrew.verify.cache import VerifyCacheEntry

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Category constants
# ---------------------------------------------------------------------------

CAT_SETUP = "setup"
CAT_COMPILE_ERROR = "compile-error"
CAT_EXTRACT_ERROR = "extract-error"
CAT_FIX_DELTA = "fix-delta"
CAT_IMPROVE_MATCH = "improve-match"
CAT_START_FUNCTION = "start-function"
CAT_MISSING_ANNOTATION = "missing-annotation"
CAT_IDENTIFY_LIBRARY = "identify-library"
CAT_RUN_PROVER = "run-prover"
CAT_DOCUMENTED = "documented"
# Byte-exact via a generated naked skeleton (`source = "naked"`): reproduced,
# NOT decompiled: it stays on the list until the real C body matches.
CAT_NAKED = "naked-reconstruction"
# Data symbol whose built bytes differ from the reference (`verify --data`
# wrote STATUS DRIFT in rebrew-data.toml).
CAT_DATA_DRIFT = "data-drift"
# Data symbol never verified (STATUS UNCHECKED or absent in rebrew-data.toml).
CAT_START_DATA = "start-data"
# RELOC match: byte-identical only with relocations masked. Closing it needs EXACT.
CAT_EXACT_ONLY = "exact-only"
# Span whose bytes in the shipped image a postlink fixer rewrote, so they are
# not what the toolchain emitted.  Needs a configured `raw_link` to detect.
CAT_POSTLINK = "postlink-mangled"

# Symbolic execution over hundreds of mismatched bytes times out. Caps the
# estimated byte delta of measured (verify-cached) candidates; unmeasured ones
# stay eligible.
PROVE_MAX_DIFF_BYTES = 8

#: Largest function the angr prover is offered: a multi-kilobyte body times out
#: however few bytes differ. Unrelated to ``calculate_roi``'s size bands, which
#: rank effort, not feasibility.
PROVE_MAX_FUNC_BYTES = 500

#: Blocker substrings that mark an unmatched row as a documented *non-target* (intake /
#: document-unmatched write these for IAT import thunks). Never suggested
#: as fix-delta quick-wins or flag-sweep targets.
NON_TARGET_MARKERS = ("not a decomp target",)

DATA_CATEGORIES = frozenset({CAT_DATA_DRIFT, CAT_START_DATA})

# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


_OBJECT_NEW = object.__new__


@dataclass(slots=True)
class TodoItem:
    """A single prioritized action item."""

    category: str
    roi_score: float
    va: int
    name: str
    size: int
    filename: str
    description: str
    command: str
    byte_delta: int | None = None
    difficulty: int = 0
    status: str = ""
    match_percent: float | None = None
    mutations: list[str] = field(default_factory=list)
    blocker: str = ""
    impact_bytes: int = 0
    affected_functions: int = 0

    def __copy__(self) -> TodoItem:
        """Fast shallow copy bypassing ``__reduce_ex__`` + ``setattr``."""
        obj = _OBJECT_NEW(type(self))
        obj.category = self.category
        obj.roi_score = self.roi_score
        obj.va = self.va
        obj.name = self.name
        obj.size = self.size
        obj.filename = self.filename
        obj.description = self.description
        obj.command = self.command
        obj.byte_delta = self.byte_delta
        obj.difficulty = self.difficulty
        obj.status = self.status
        obj.match_percent = self.match_percent
        obj.mutations = self.mutations
        obj.blocker = self.blocker
        obj.impact_bytes = self.impact_bytes
        obj.affected_functions = self.affected_functions
        return obj

    def to_dict(self) -> dict[str, Any]:
        """Serialize for JSON output."""
        # A hand-edited cache can pass match_percent=nan/inf through
        # VerifyCacheEntry.from_dict; emit 0.0 (unmeasured), since
        # json_print(allow_nan=False) rejects NaN and ranking reads it as
        # perfect. Same for roi_score (non-finite must not reach JSON).
        # Compare before isfinite so a huge int saturates, then floor to
        # 1dp: ``round(1.05, 1)`` is 1.1 and ``round(89.95, 1)`` is 90.0,
        # lifting a below-cut display value onto the next tenth.
        if isinstance(self.roi_score, bool) or (
            isinstance(self.roi_score, float) and not math.isfinite(self.roi_score)
        ):
            roi_score = 0.0
        elif isinstance(self.roi_score, int) and not isinstance(self.roi_score, bool):
            roi_score = (
                float(self.roi_score)
                if -(10**308) < self.roi_score < 10**308
                else (math.inf if self.roi_score > 0 else -math.inf if self.roi_score < 0 else 0.0)
            )
            roi_score = floor_places(roi_score, 1) if math.isfinite(roi_score) else 0.0
        else:
            try:
                roi_score = (
                    floor_places(self.roi_score, 1) if math.isfinite(self.roi_score) else 0.0
                )
            except OverflowError, TypeError:
                roi_score = 0.0
        d: dict[str, Any] = {
            "category": self.category,
            "roi_score": roi_score,
            "va": f"0x{self.va:08x}",
            "name": self.name,
            "size": self.size,
            "filename": self.filename,
            "description": self.description,
            "command": self.command,
            "impact_bytes": self.impact_bytes,
            "affected_functions": self.affected_functions,
        }
        if self.byte_delta is not None:
            d["byte_delta"] = self.byte_delta
        if self.difficulty:
            d["difficulty"] = self.difficulty
        if self.status:
            d["status"] = self.status
        if self.match_percent is not None:
            # Same huge-int guard as roi_score: isfinite(huge int) raises.
            mp = self.match_percent
            if isinstance(mp, bool) or (isinstance(mp, float) and not math.isfinite(mp)):
                d["match_percent"] = 0.0
            elif isinstance(mp, int):
                d["match_percent"] = float(mp) if -(10**308) < mp < 10**308 else 0.0
            else:
                try:
                    d["match_percent"] = mp if math.isfinite(mp) else 0.0
                except OverflowError, TypeError:
                    d["match_percent"] = 0.0
        if self.mutations:
            d["mutations"] = self.mutations
        if self.blocker:
            d["blocker"] = self.blocker
        return d


#: Item fields accepted by ``--fields``. Optional fields may be absent from a row.
TODO_FIELDS = tuple(TodoItem.__dataclass_fields__)


def coverage_counts(
    status_counts: dict[str, int],
) -> tuple[int, int, int, int, int]:
    """Return ``(exact, reloc, proven, matching, stub)`` from *status_counts*."""
    return (
        status_counts.get("EXACT", 0),
        status_counts.get("RELOC", 0),
        status_counts.get("PROVEN", 0),
        status_counts.get("NEAR_MATCHING", 0),
        status_counts.get("STUB", 0),
    )


def coverage_json_payload(
    *,
    total_funcs: int,
    covered: int,
    exact: int,
    reloc: int,
    proven: int,
    matching: int,
    stub: int,
    documented: int,
    pct: float,
    byte_coverage_pct: float | None,
    status_counts: dict[str, int],
    total_items: int,
    display_items: list[TodoItem],
    truncated: bool,
    offset: int,
    count: int,
    selected_fields: list[str] | None,
    summary_items: list[TodoItem] | None = None,
) -> dict[str, Any]:
    """Build the ``rebrew todo --json`` envelope shared by the CLI and the fast path."""
    cat_summary: dict[str, int] = {}
    for item in summary_items or display_items:
        cat_summary[item.category] = cat_summary.get(item.category, 0) + 1
    return {
        "coverage": {
            "ghidra_funcs": total_funcs,
            "covered": covered,
            "exact": exact,
            "reloc": reloc,
            "proven": proven,
            "matching": matching,
            "stub": stub,
            "documented": documented,
            "pct_matched": pct,
            "byte_coverage_pct": byte_coverage_pct,
            "statuses": status_counts,
        },
        "total_items": total_items,
        "total": total_items,
        "count": len(display_items),
        "offset": offset,
        "limit": count,
        "truncated": truncated,
        "summary": cat_summary,
        "items": select_item_fields(display_items, selected_fields),
    }


def select_item_fields(items: list[TodoItem], selected: list[str] | None) -> list[dict[str, Any]]:
    """Project JSON rows without changing pagination or envelope metadata.

    ``to_dict`` omits unset optional fields, but an explicit ``--fields``
    selection must still emit every requested key (``None``/``0``/``""``/``[]``
    as appropriate) so consumers see a stable schema.
    """
    rows = [item.to_dict() for item in items]
    if selected is None:
        return rows
    defaults: dict[str, Any] = {
        "category": "",
        "roi_score": 0.0,
        "va": "0x00000000",
        "name": "",
        "size": 0,
        "filename": "",
        "description": "",
        "command": "",
        "byte_delta": None,
        "difficulty": 0,
        "status": "",
        "match_percent": None,
        "mutations": [],
        "blocker": "",
        "impact_bytes": 0,
        "affected_functions": 0,
    }
    projected: list[dict[str, Any]] = []
    for row in rows:
        out: dict[str, Any] = {}
        for name in selected:
            if name in row:
                out[name] = row[name]
            elif name in defaults:
                default = defaults[name]
                out[name] = list(default) if isinstance(default, list) else default
        projected.append(out)
    return projected


def item_domain(item: TodoItem) -> str:
    """``data`` or ``code``. The two do not replace each other at one address."""
    if item.category in DATA_CATEGORIES:
        return "data"
    return "code"


# ---------------------------------------------------------------------------
# Unified Continuous Scoring & Impact Ranking
# ---------------------------------------------------------------------------


def comparable_roi(score: Any) -> float:
    """ROI value safe for ``>`` / sort keys: non-finite and non-numeric read as 0.0.

    ``NaN > x`` is always false, so a bare ``item.roi_score > prev.roi_score``
    same-VA dedup keeps a NaN row forever when a later finite 50.0 arrives
    (``50.0 > nan`` is false). Ranking with ``-roi_score`` is equally
    input-order-dependent for NaN. Map non-finite/huge/non-numeric scores to
    0.0 (unmeasured), matching :meth:`TodoItem.to_dict`.
    """
    if type(score) is float:
        return score if math.isfinite(score) else 0.0
    if type(score) is bool:
        return 0.0
    if type(score) is int:
        # Past float range reads as unmeasured (0.0), like to_dict: saturating
        # to 1e308 would rank a corrupt huge-int row first while it displays 0.0.
        return float(score) if -(10**308) < score < 10**308 else 0.0
    try:
        return float(score) if math.isfinite(score) else 0.0
    except OverflowError, TypeError:
        return 0.0


_DEFINITION_CATS = frozenset(
    {CAT_COMPILE_ERROR, CAT_IMPROVE_MATCH, CAT_FIX_DELTA, CAT_RUN_PROVER, CAT_NAKED}
)
_TIER_BY_CAT = {
    CAT_SETUP: 0,
    CAT_EXACT_ONLY: 2,
    CAT_POSTLINK: 2,
    CAT_DOCUMENTED: 3,
}


def calculate_roi(size: int, match_pct: float | None, delta: int | None) -> float:
    """Estimate effort for breaking ties between equally sized work scopes.

    User Workflow Heuristic: Higher match percentage is often HARDER to finish
    because it implies fighting the compiler (register allocation, instruction scheduling).
    Therefore, rewrite tasks (low match) win effort ties over near-match tasks,
    unless the near-match task has a small, actionable byte delta.
    """
    # Clamp to 0-100: above 100 (corrupt row) makes the base score negative,
    # ranking it easier than a fresh function. Non-finite reads as 0.0
    # (max/min with NaN is order-dependent). Compare before isfinite so a
    # huge int clamps instead of overflowing.
    if type(match_pct) is float:
        if not math.isfinite(match_pct) or match_pct <= 0.0:
            mp = 0.0
        elif match_pct >= 100.0:
            mp = 100.0
        else:
            mp = match_pct
    elif match_pct is None or type(match_pct) is bool:
        mp = 0.0
    elif type(match_pct) is int:
        mp = 0.0 if match_pct <= 0 else 100.0 if match_pct >= 100 else float(match_pct)
    elif isinstance(match_pct, bool) or (
        isinstance(match_pct, float) and not math.isfinite(match_pct)
    ):
        mp = 0.0
    else:
        try:
            if match_pct <= 0:
                mp = 0.0
            elif match_pct >= 100:
                mp = 100.0
            else:
                mp = float(match_pct)
        except OverflowError, TypeError:
            mp = 0.0

    base_score = 65.0 - (mp * 0.4)
    modifier = 0.0

    # A negative delta is corrupt input (byte deltas are magnitudes), not a
    # 0-byte quick win. Only a real int counts: ``True`` read as 1 byte and
    # ``2.9`` as a <=4 quick win, and a str delta crashed the ranking with
    # TypeError instead of reading as unmeasured like every other corrupt row.
    if type(delta) is int and delta >= 0:
        if delta <= 4:
            modifier += 25.0
        elif delta <= 20:
            modifier += 15.0
        elif mp >= 90.0:
            modifier -= 15.0
    elif mp >= 90.0:
        modifier -= 15.0

    # Size bands need a known non-negative extent. A negative or non-int
    # size (hand-edited metadata, ``True`` as int) used to hit ``size < 50``
    # and pick up the tiny-function +15, ranking above a real 200-byte body.
    # Size 0 stays in the tiny band: collectors use it for unknown-extent
    # inventory rows that already ranked that way.
    if type(size) is int and size >= 0:
        if size < 50:
            modifier += 15.0
        elif size < 150:
            modifier += 10.0
        elif size < 300:
            modifier += 5.0
        elif size > 1000:
            modifier -= 15.0
        elif size > 500:
            modifier -= 5.0

    final_score = base_score + modifier
    if final_score > 89.0:
        return 89.0
    if final_score < 1.0:
        return 1.0
    return final_score


def rank_by_impact(items: list[TodoItem]) -> list[TodoItem]:
    """Rank unfinished scope first and collapse shared translation-unit errors."""
    data_cats = DATA_CATEGORIES
    definitions = _DEFINITION_CATS
    cat_compile_error = CAT_COMPILE_ERROR
    cat_setup = CAT_SETUP
    files: dict[str, list[TodoItem]] = {}
    errors: dict[str, list[TodoItem]] = {}
    files_get = files.get
    errors_get = errors.get
    for item in items:
        # Same corrupt-size rule as calculate_roi: bool True is an int
        # subclass (max(0, True) == True → impact 1), and a float size
        # would leave a non-int impact_bytes in JSON. Only a real
        # non-negative int extent counts.
        size = item.size
        item.impact_bytes = size if type(size) is int and size > 0 else 0
        cat = item.category
        if cat in definitions:
            item.affected_functions = 1
            fn = item.filename
            if fn:
                bucket = files_get(fn)
                if bucket is None:
                    files[fn] = [item]
                else:
                    bucket.append(item)
                if cat == cat_compile_error:
                    ebucket = errors_get(fn)
                    if ebucket is None:
                        errors[fn] = [item]
                    else:
                        ebucket.append(item)
        else:
            item.affected_functions = 1 if (cat not in data_cats and cat != cat_setup) else 0
    suppressed: set[int] = set()
    suppressed_add = suppressed.add
    for filename, failures in errors.items():
        affected = files[filename]
        if len(failures) == 1:
            first = failures[0]
        else:
            first = failures[0]
            first_va = first.va
            for cand in failures[1:]:
                cva = cand.va
                if cva < first_va:
                    first = cand
                    first_va = cva
            for item in failures:
                if item is not first:
                    suppressed_add(id(item))
        n_affected = len(affected)
        if n_affected == 1:
            s = affected[0].size
            first.impact_bytes = s if type(s) is int and s > 0 else 0
        else:
            spans: list[tuple[int, int]] = []
            spans_append = spans.append
            prev_va = 0
            is_sorted = True
            for a in affected:
                s = a.size
                if type(s) is int and s > 0:
                    va = a.va
                    if spans and va < prev_va:
                        is_sorted = False
                    prev_va = va
                    spans_append((va, va + s))
            n_spans = len(spans)
            if n_spans == 0:
                first.impact_bytes = 0
            elif n_spans == 1:
                lo, hi = spans[0]
                first.impact_bytes = hi - lo
            elif n_spans == 2:
                a_lo, a_hi = spans[0]
                b_lo, b_hi = spans[1]
                if a_lo > b_lo:
                    a_lo, a_hi, b_lo, b_hi = b_lo, b_hi, a_lo, a_hi
                if b_lo <= a_hi:
                    first.impact_bytes = max(a_hi, b_hi) - a_lo
                else:
                    first.impact_bytes = (a_hi - a_lo) + (b_hi - b_lo)
            elif n_spans >= 512:
                from rebrew.utils import merged_span_bytes

                first.impact_bytes = merged_span_bytes(spans)
            else:
                if not is_sorted:
                    spans.sort()
                current_start, current_end = spans[0]
                total = 0
                for start, end in spans[1:]:
                    if start <= current_end:
                        current_end = max(current_end, end)
                    else:
                        total += current_end - current_start
                        current_start, current_end = start, end
                first.impact_bytes = total + (current_end - current_start)
        first.affected_functions = n_affected
        if n_affected > 1:
            first.description = (
                f"{first.description}: {n_affected} unfinished functions in {filename}"
            )

    tier_get = _TIER_BY_CAT.get
    comp_roi = comparable_roi

    def order_in_tier(item: TodoItem) -> tuple[int, float, int]:
        roi = item.roi_score
        # comparable_roi: NaN/-inf/huge must not make -roi_score order-dependent.
        return (
            -item.impact_bytes,
            -(roi if (type(roi) is float and -1e308 <= roi <= 1e308) else comp_roi(roi)),
            item.va,
        )

    t0: list[TodoItem] = []
    t1: list[TodoItem] = []
    t2: list[TodoItem] = []
    t3: list[TodoItem] = []
    t0_add = t0.append
    t1_add = t1.append
    t2_add = t2.append
    t3_add = t3.append
    for item in items:
        cat = item.category
        if suppressed and cat == cat_compile_error and id(item) in suppressed:
            continue
        tier = tier_get(cat, 1)
        if tier == 1:
            t1_add(item)
        elif tier == 2:
            t2_add(item)
        elif tier == 3:
            t3_add(item)
        else:
            t0_add(item)
    if len(t0) > 1:
        t0.sort(key=order_in_tier)
    if len(t1) > 1:
        t1.sort(key=order_in_tier)
    if len(t2) > 1:
        t2.sort(key=order_in_tier)
    if len(t3) > 1:
        t3.sort(key=order_in_tier)
    t0.extend(t1)
    t0.extend(t2)
    t0.extend(t3)
    return t0


# ---------------------------------------------------------------------------
# Caller hints & extern-names cache
# ---------------------------------------------------------------------------

# Process-local extern names. The JSON file is the next process's cache.
# Bounded: one entry holds every source in a project, so a long-lived process
# that visits many roots must not retain each project's source names until exit.
EXTERN_CACHE: dict[str, dict[str, Any]] = {}
EXTERN_CACHE_MAX = 8
#: Hard cap on merge retries in :func:`flush_extern_cache` and
#: :func:`_merge_evicted_extern_cache`. Each retry means a concurrent
#: remember landed or a live record was evicted mid-merge; without a cap
#: a continuously-remembering peer keeps the flusher looping forever
#: (and holding its caller). Past the cap the flush gives up leaving
#: ``dirty`` set, so the next flush retries the remaining names.
EXTERN_FLUSH_MAX_ATTEMPTS = 8
#: Guarded: the bounded insert is a multi-step next(iter)+pop on the shared
#: dict, and batch callers can materialize stubs from more than one thread.
EXTERN_CACHE_LOCK = threading.Lock()
#: Bump when the parser or the recorded name shape changes.  The per-file
#: stat only says the source did not change; it says nothing about the code
#: that produced the names, so a deploy must not reuse older semantics.
EXTERN_CACHE_VERSION = 2


def extern_path_key(path: Path) -> str:
    """Return a canonical string key for *path* without needless resolves."""
    # The source walk yields real absolute paths, so only a relative spelling
    # (or a symlinked config root) needs the component walk.
    text = str(path)
    if text.startswith("/") or path.is_absolute():
        return text
    try:
        return str(path.resolve())
    except OSError:
        return text


def display_path(path: Path, base: Path, base_text: str) -> str:
    """``rel_display_path`` without a path walk for a plain descendant."""
    # base_text is the reversed root plus a trailing separator, and the
    # walk yields host paths.  posix_child slices either spelling; a path
    # with "." or a doubled separator still needs the full walk.
    root = base_text[:-1] if base_text.endswith(("/", "\\")) else base_text
    relative = posix_child(str(path), root)
    if relative and "//" not in relative and "/./" not in relative:
        return relative
    return rel_display_path(path, base)


def extern_cache_dir(cfg: ProjectConfig) -> Path:
    """Directory holding ``.rebrew/extern-names.json`` for *cfg*."""
    directory = getattr(cfg, "metadata_dir", None) or cfg.reversed_dir
    return Path(directory)


def extern_entry(raw: object) -> dict[str, Any] | None:
    """Validate one persisted extern-names cache record."""
    if not isinstance(raw, dict):
        return None
    stamp = raw.get("stamp")
    names = raw.get("names")
    if (
        type(stamp) is not list
        or len(stamp) != 4
        or type(stamp[0]) is not int
        or type(stamp[1]) is not int
        or type(stamp[2]) is not int
        or type(stamp[3]) is not int
        or type(names) is not list
    ):
        return None
    for name in names:
        if type(name) is not str:
            return None
    return raw if len(raw) == 2 else {"stamp": stamp, "names": names}


def begin_extern_cache(directory: Path) -> dict[str, Any]:
    """Load or return the process-local extern-names cache record for *directory*."""
    key = extern_path_key(directory)
    with EXTERN_CACHE_LOCK:
        cached = EXTERN_CACHE.get(key)
    if cached is not None:
        return cached
    files: dict[str, dict[str, Any]] = {}
    cache_path = directory / ".rebrew" / "extern-names.json"
    try:
        loads = json.loads
        if (
            getattr(loads, "__module__", "") == "json"
            and getattr(loads, "__qualname__", "") == "loads"
        ):
            import msgspec

            raw_bytes = cache_path.read_bytes()
            if raw_bytes.startswith(b"\xef\xbb\xbf"):
                raw_bytes = raw_bytes[3:]
            payload = msgspec.json.decode(raw_bytes)
        else:
            payload = loads(read_json_text(cache_path))
    except (OSError, ValueError, TypeError) as exc:
        if cache_path.exists():
            logging.getLogger(__name__).warning(
                "Ignoring unreadable extern-names cache %s: %s", cache_path, exc
            )
        payload = None
    if isinstance(payload, dict) and payload.get("version") == EXTERN_CACHE_VERSION:
        stored_files = payload.get("files")
        if isinstance(stored_files, dict):
            for path_key, raw in stored_files.items():
                parsed = extern_entry(raw)
                if isinstance(path_key, str) and parsed is not None:
                    files[path_key] = parsed
    # One lock per record: batch callers share it while a scan mutates its file
    # map and a flush serializes it. The outer dict lock guards only the
    # bounded insert and re-check: a caller that missed the first lookup must
    # not publish its own record over the map a peer is filling, or both
    # scans flush different partial maps.
    record: dict[str, Any] = {
        "dir": directory,
        "files": files,
        "dirty": False,
        # Set when the bounded map drops this record while a caller still
        # holds it: that caller's later flush must merge into the live
        # record (or write alone) instead of republishing a stale whole
        # file over a peer that replaced this slot.
        "evicted": False,
        "lock": threading.Lock(),
    }
    with EXTERN_CACHE_LOCK:
        existing = EXTERN_CACHE.get(key)
        if existing is not None:
            return existing
        # Persist a dirty victim before dropping it: a peer begin for that
        # root otherwise reloads a disk image that never saw its remembers,
        # and the holder's later flush can lose to that empty republish.
        # Record lock nests under EXTERN_CACHE_LOCK (flush/remember take only
        # the record lock), so this cannot invert with those paths.
        # Drop under the record lock after a clean flush: releasing first
        # lets a concurrent remember dirty the victim again, and the
        # delete would then discard those names. If the flush fails (disk
        # full, permissions), keep the dirty victim rather than dropping
        # remembers that never reached the file. Mark ``evicted`` before
        # the delete so a holder that remembers after the flush merges on
        # its own flush instead of overwriting the replacement's file.
        while len(EXTERN_CACHE) >= EXTERN_CACHE_MAX:
            victim_key = next(iter(EXTERN_CACHE))
            victim = EXTERN_CACHE[victim_key]
            with victim["lock"]:
                _flush_extern_cache_locked(victim)
                if victim.get("dirty"):
                    break
                victim["evicted"] = True
                del EXTERN_CACHE[victim_key]
        EXTERN_CACHE[key] = record
    return record


def extern_cache_remember(
    cache: dict[str, Any], path: Path, stamp: list[int], names: list[str]
) -> None:
    """Record one source's extern names under the record lock."""
    # While the mtime is racily fresh a same-size rewrite can share this
    # stamp (coarse tick, restored mtime), so neither serving nor storing
    # the entry is safe; the next scan re-reads until the file ages out.
    # Same rule as ``read_source_text`` and the headers fingerprint.
    if is_racy_stat(stamp[0]):
        return
    key = extern_path_key(path)
    with cache["lock"]:
        cache["files"][key] = {"stamp": stamp, "names": names}
        cache["dirty"] = True


def _write_extern_files(directory: Path, files: dict[str, dict[str, Any]]) -> bool:
    """Atomically write *files* to ``directory``'s extern-names sidecar.

    Returns True when the write landed; False when the filesystem refused it.
    """
    from rebrew.utils import atomic_write_text

    cache_path = Path(directory) / ".rebrew" / "extern-names.json"
    try:
        atomic_write_text(
            cache_path,
            json.dumps(
                {"version": EXTERN_CACHE_VERSION, "files": files},
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )
    except OSError as exc:
        log.debug("extern names cache write skipped for %s: %s", cache_path, exc)
        return False
    return True


def _flush_extern_cache_locked(cache: dict[str, Any]) -> None:
    """Write *cache* when dirty. Caller holds ``cache["lock"]``."""
    if not cache.get("dirty"):
        return
    if _write_extern_files(Path(cache["dir"]), cache["files"]):
        cache["dirty"] = False


def _merge_evicted_extern_cache(
    cache: dict[str, Any], files_snap: dict[str, dict[str, Any]]
) -> bool:
    """Publish an evicted record's dirty names into the live map entry or disk.

    Caller must not hold ``cache["lock"]`` or :data:`EXTERN_CACHE_LOCK`: the
    live record's lock nests under the map lock on the eviction path, so
    this only takes the live record lock after releasing the map lookup.
    Returns True when the snapshot reached disk or a live record's flush.
    """
    key = extern_path_key(Path(cache["dir"]))
    # Bounded: each retry means the live record found was itself evicted
    # before its lock was taken. A churn of evictions under a bounded map
    # (EXTERN_CACHE_MAX small) must not keep this merge looping forever;
    # past the cap fall back to writing the orphan's snapshot alone.
    for _attempt in range(EXTERN_FLUSH_MAX_ATTEMPTS):
        with EXTERN_CACHE_LOCK:
            live = EXTERN_CACHE.get(key)
        if live is None:
            # No replacement: this orphan is the last word for the root.
            return _write_extern_files(Path(cache["dir"]), files_snap)
        if live is cache:
            # Eviction raced a re-insert of the same object; write in place.
            with cache["lock"]:
                cache["files"].update(files_snap)
                cache["dirty"] = True
                cache["evicted"] = False
                _flush_extern_cache_locked(cache)
                return not cache.get("dirty")
        with live["lock"]:
            if live.get("evicted"):
                # The record we found was dropped before we locked it; look
                # again for a newer live entry (or none).
                continue
            live["files"].update(files_snap)
            live["dirty"] = True
            _flush_extern_cache_locked(live)
            return not live.get("dirty")
    # Every live record found was evicted mid-merge: write the orphan's
    # snapshot alone rather than looping (see EXTERN_FLUSH_MAX_ATTEMPTS).
    return _write_extern_files(Path(cache["dir"]), files_snap)


def flush_extern_cache(cache: dict[str, Any]) -> None:
    """Write extern names for the next process. A failure leaves the counts.

    Snapshot and write share the record lock so a remember that lands during
    the write cannot be marked clean without reaching the file. An evicted
    record (bounded map dropped it while a caller still held it) merges into
    the live replacement instead of rewriting the sidecar from a stale map.
    A remember that lands between the snap and the merge is picked up by
    another merge pass before this returns, up to
    :data:`EXTERN_FLUSH_MAX_ATTEMPTS` passes; past that the record stays
    dirty for the next flush instead of looping under a remember stream.
    """
    for _attempt in range(EXTERN_FLUSH_MAX_ATTEMPTS):
        with cache["lock"]:
            if not cache.get("dirty"):
                return
            if not cache.get("evicted"):
                _flush_extern_cache_locked(cache)
                return
            files_snap = {
                path_key: {"stamp": list(entry["stamp"]), "names": list(entry["names"])}
                for path_key, entry in cache["files"].items()
            }
        if not _merge_evicted_extern_cache(cache, files_snap):
            return
        with cache["lock"]:
            # A remember that landed after the snap left newer names: loop
            # and merge again. Clear only when the snap still names the
            # whole map.
            if len(cache["files"]) != len(files_snap):
                continue
            newer = False
            for path_key, entry in files_snap.items():
                current = cache["files"].get(path_key)
                if (
                    current is None
                    or current["stamp"] != entry["stamp"]
                    or current["names"] != entry["names"]
                ):
                    newer = True
                    break
            if newer:
                continue
            cache["dirty"] = False
            return
    # Attempts exhausted with newer remembers still landing: leave the
    # record dirty (set by those remembers) for the next flush.
    return


def caller_counts(
    cfg: ProjectConfig,
    matched_files: set[str] | None = None,
    *,
    scanned: Sequence[Path] | None = None,
) -> dict[str, int]:
    """Count unresolved callers per callee name from extern declarations.

    Scans reversed sources for ``extern`` function declarations: each file
    whose own function is still unmatched counts as one unresolved caller
    of every extern callee it declares.  Best-effort (unparseable files
    skipped); returns ``{callee name: caller count}``.

    *matched_files* (relative paths, from the metadata store) are skipped: a
    caller that is already byte-matched no longer needs its callees
    implemented, so it must not add an effort bonus or a reference hint.
    The skip happens after the name lookup, so a matched file still fills
    the cache. Unchanged sources reuse ``.rebrew/extern-names.json``. A
    source that does not contain ``extern`` is stored empty and is not parsed.
    """
    import os

    from rebrew.source.discovery import iter_source_strs
    from rebrew.utils import read_source_text

    find_extern_function_names: Any = None
    counts: dict[str, int] = {}
    try:
        file_strs = iter_source_strs(cfg.reversed_dir, cfg, scanned=scanned)
    except OSError:
        return counts
    cache = begin_extern_cache(extern_cache_dir(cfg))
    with cache["lock"]:
        files_snapshot = dict(cache["files"])
    base = Path(cfg.reversed_dir)
    base_root = os.fspath(base).rstrip("/\\")
    base_prefix = f"{base_root}/" if (os.sep == "/" and base_root) else ""
    base_prefix_len = len(base_prefix)
    snapshot_get = files_snapshot.get
    is_posix = os.sep == "/"
    os_stat = os.stat
    counts_get = counts.get

    def _rel(path_str: str) -> str:
        return (
            path_str[base_prefix_len:]
            if (base_prefix and path_str.startswith(base_prefix) and "\\" not in path_str)
            else display_path(Path(path_str), base, base_root)
        )

    for path_str in file_strs:
        key = (
            path_str if (is_posix and path_str.startswith("/")) else extern_path_key(Path(path_str))
        )
        entry = snapshot_get(key)
        if matched_files and entry is not None and _rel(path_str) in matched_files:
            continue
        try:
            st = os_stat(path_str)
            stamp: list[int] | None = [st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns]
        except OSError:
            stamp = None
        if (
            stamp is not None
            and entry is not None
            and entry["stamp"] == stamp
            # Wall age alone certifies a fresh file after a forward
            # clock step; only the monotonic-anchored check decides.
            and not is_racy_stat(stamp[0])
        ):
            names = entry["names"]
        else:
            path = Path(path_str)
            try:
                text = read_source_text(path)[0]
            except OSError as exc:
                # Its externs contribute no call counts, which would misrank the
                # work list.  Say which file was dropped.
                log.warning("skipping unreadable source %s: %s", path, exc)
                continue
            if "extern" not in text:
                names = []
            else:
                if find_extern_function_names is None:
                    from rebrew.c_syntax.parser import (
                        find_extern_function_names as _find_extern_function_names,
                    )

                    find_extern_function_names = _find_extern_function_names
                names = find_extern_function_names(text)
            if stamp is not None:
                extern_cache_remember(cache, path, stamp, names)
        if not names:
            continue
        if matched_files and entry is None and _rel(path_str) in matched_files:
            continue
        for callee in names:
            counts[callee] = counts_get(callee, 0) + 1
    flush_extern_cache(cache)
    return counts


def caller_count(name: str, caller_counts_map: dict[str, int] | None) -> int:
    """Declaration count for *name* and its ``_`` alias, or 0 with no map."""
    if not caller_counts_map:
        return 0
    return caller_counts_map.get(name, 0) + caller_counts_map.get("_" + name, 0)


def caller_boost(name: str, caller_counts_map: dict[str, int] | None) -> float:
    """Effort tie-break bonus for unfinished-source declaration hints."""
    # Integer compare before scaling: 5 callers already hit the 15.0 cap.
    # ``5.0 * callers`` raises OverflowError on a huge-int count.
    return caller_boost_for_count(caller_count(name, caller_counts_map))


def caller_suffix(
    desc: str, name: str, caller_counts_map: dict[str, int] | None, *, callers: int | None = None
) -> str:
    """Report declaration hints without claiming proven blocked callers."""
    if callers is None:
        callers = caller_count(name, caller_counts_map)
    if callers <= 0:
        return desc
    return f"{desc}, declared by {counted(callers, 'unfinished source file')}"


def caller_boost_for_count(callers: int) -> float:
    """Effort tie-break bonus for an already-resolved declaration count."""
    # Bool is an int subclass: ``True`` used to fall through ``float(True)``
    # and grant a +5.0 boost. Non-integral floats (``2.5``) invented a
    # fractional bonus; negatives (``-2.0``) subtracted from ROI. Coerce
    # only integral values, then use the same bands as a real count.
    if isinstance(callers, bool):
        return 0.0
    if not isinstance(callers, int):
        from rebrew.utils import try_parse_int

        parsed = try_parse_int(callers)
        if parsed is None:
            return 0.0
        callers = parsed
    if callers <= 0:
        return 0.0
    return 15.0 if callers >= 3 else 5.0 * callers


# ---------------------------------------------------------------------------
# Verify cache loading
# ---------------------------------------------------------------------------


def load_verify_entries(cfg: ProjectConfig) -> dict[str, VerifyCacheEntry]:
    """Load compatible verify cache entries keyed by canonical VA.

    Return an empty mapping if the cache is missing, unreadable, or fails
    the shared identity check used by status and verify.
    """
    from rebrew.verify.cache import load_verify_cache_raw

    # Read-only here (entries are rebuilt as dataclasses below), so share
    # the memoized document instead of deep-cloning the whole cache.
    raw = load_verify_cache_raw(cfg, isolate=False)
    if raw is None:
        return {}
    try:
        from rebrew.verify.cache import VerifyCache

        data = VerifyCache.from_dict(raw)
    except (ValueError, AttributeError, ImportError, TypeError) as exc:
        # An unreadable cache is not the same verdict as an empty one: every
        # category below is derived from these entries, so returning {} here
        # makes "your cache does not parse" print as "nothing to do".
        log.warning(
            "verify cache at %s is unreadable (%s: %s); todo is reporting against an empty cache",
            cfg.reversed_dir,
            type(exc).__name__,
            exc,
        )
        return {}
    # Shared identity guard (version, target, compiler config, binary). A local
    # copy once accepted caches the compile path rejects: another target's
    # entries became phantom quick-wins, and stale-compiler-config caches kept
    # driving categories after `rebrew verify` stopped serving them.
    from rebrew.verify.cache import cache_identity_matches

    if not cache_identity_matches(raw, cfg):
        return {}
    # Re-key canonically: a cached "0x1000" must become "0x00001000". Consumers
    # look up `f"0x{va:08x}"` (`collect_active_functions` normalizes with
    # `canonical_va_key`); an unnormalized key reached the coverage header but
    # missed category/delta selection and the prove queue.
    from rebrew.metadata.document import canonical_va_key

    normalized: dict[str, VerifyCacheEntry] = {}
    for key, entry in data.entries.items():
        va = canonical_va_key(key)
        normalized[f"0x{va:08x}" if isinstance(va, int) else str(key)] = entry
    return normalized


__all__ = [
    "CAT_COMPILE_ERROR",
    "CAT_DATA_DRIFT",
    "CAT_DOCUMENTED",
    "CAT_EXACT_ONLY",
    "CAT_EXTRACT_ERROR",
    "CAT_FIX_DELTA",
    "CAT_IDENTIFY_LIBRARY",
    "CAT_IMPROVE_MATCH",
    "CAT_MISSING_ANNOTATION",
    "CAT_NAKED",
    "CAT_POSTLINK",
    "CAT_RUN_PROVER",
    "CAT_SETUP",
    "CAT_START_DATA",
    "CAT_START_FUNCTION",
    "DATA_CATEGORIES",
    "EXTERN_CACHE",
    "EXTERN_CACHE_LOCK",
    "EXTERN_CACHE_MAX",
    "EXTERN_CACHE_VERSION",
    "NON_TARGET_MARKERS",
    "PROVE_MAX_DIFF_BYTES",
    "PROVE_MAX_FUNC_BYTES",
    "TODO_FIELDS",
    "TodoItem",
    "begin_extern_cache",
    "calculate_roi",
    "caller_boost",
    "caller_boost_for_count",
    "caller_count",
    "caller_counts",
    "caller_suffix",
    "comparable_roi",
    "coverage_counts",
    "coverage_json_payload",
    "display_path",
    "extern_cache_dir",
    "extern_cache_remember",
    "extern_entry",
    "extern_path_key",
    "extern_source_stamp",
    "flush_extern_cache",
    "item_domain",
    "load_verify_entries",
    "rank_by_impact",
    "select_item_fields",
]
