"""Shared coverage normalizers, catalog inputs and stored comparison imports.

There is no database. Live views and optional portable exports reuse these
normalizers and the same immutable schema in coverage.toml. Output directories
are explicit export arguments; project configuration contains no coverage path.
"""

import logging
lazy import json
lazy import math
lazy import unicodedata
lazy from collections.abc import Mapping
lazy from operator import itemgetter
lazy from pathlib import Path
lazy from types import SimpleNamespace
lazy from typing import Any

from rebrew.metadata.data import (
    DATA_STATUS_DISPLACED,
    DATA_STATUS_DRIFT,
    DATA_STATUS_EXACT,
    DATA_STATUS_UNCHECKED,
    DATA_STATUS_VERIFIED,
)
from rebrew.workspace.status import COVERAGE_DB_STATUSES, KNOWN_STATUSES
lazy from rebrew.cli import (
    error_exit,
    json_print,
)
lazy from rebrew.config import load_config
lazy from rebrew.utils import console, counted, parse_int_literal, plural

log = logging.getLogger(__name__)

#: Allowed ``functions.status`` values: ``KNOWN_STATUSES`` plus ``UNKNOWN`` (a
#: catalog row without STATUS). The TOML writer applies this set to every row.
FUNCTION_DB_STATUSES: frozenset[str] = COVERAGE_DB_STATUSES

#: Allowed ``globals.status`` values: empty (no verdict yet) plus the
#: data-metadata verdicts, from the constants ``metadata.data`` and the grid
#: emit so the writers cannot drift.
GLOBAL_DB_STATUSES: frozenset[str] = frozenset(
    {
        "",
        DATA_STATUS_EXACT,
        DATA_STATUS_VERIFIED,
        DATA_STATUS_DISPLACED,
        DATA_STATUS_DRIFT,
        DATA_STATUS_UNCHECKED,
    }
)


#: Newest status-change rows kept per target on rebuild. The dashboard pages
#: the newest 100 (max 5000), so 10k keeps 2+ full pages while bounding growth.
HISTORY_RETENTION = 10_000

#: Fallback for a section row whose ``unitBytes``/``columns`` is missing or
#: non-positive.
DEFAULT_GRID_GEOMETRY = 64

#: Retain the signed 64-bit range for normalized coverage fields.
_SQLITE_INT_MAX = 2**63 - 1
_SQLITE_INT_MIN = -(2**63)


def _coerce_int(value: Any) -> int | None:
    """Parse an integer from JSON-ish input, or ``None`` when *value* is unusable.

    Rejected: ``bool`` (``True`` would land as ``1``); non-finite floats
    (``int(inf)`` raises, and ``max(0, min(1, nan))`` → ``1`` invents a delta);
    non-integral floats (``int()`` truncates ``12.9`` to ``12``, ``-1.5`` to
    ``0`` after clamping); integral floats past ``2**53`` (a float cannot
    name every integer there, so ``int(float(2**60 + 1))`` invents
    ``2**60`` — same guard as ``utils.try_parse_int``); values outside
    signed 64-bit; underscore and non-ASCII digit strings (``int()`` reads
    ``1_0`` as ten), matching :func:`rebrew.utils.parse_int_literal` so a
    string has one meaning.
    """
    if value is None:
        return None
    vtype = type(value)
    if vtype is int:
        return value if _SQLITE_INT_MIN <= value <= _SQLITE_INT_MAX else None
    if vtype is bool or isinstance(value, bool):
        return None
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer() or abs(value) > 2**53:
            return None
        parsed = int(value)
    elif isinstance(value, str):
        s = value.strip()
        if not s or "_" in s or not s.isascii():
            return None
        try:
            parsed = parse_int_literal(s)
        except ValueError:
            return None
    else:
        return None
    return parsed if _SQLITE_INT_MIN <= parsed <= _SQLITE_INT_MAX else None


def parse_int(value: Any, default: int = 0) -> int:
    """Parse an integer from JSON-ish input, returning *default* on invalid values."""
    parsed = _coerce_int(value)
    return default if parsed is None else parsed


def clamp_nonneg_int(value: Any) -> int | None:
    """Return a non-negative int, or ``None`` when *value* is absent/unusable."""
    parsed = _coerce_int(value)
    if parsed is None:
        return None
    return max(parsed, 0)


def positive_int_or(value: Any, default: int) -> int:
    """Return *value* when it is a positive ``int``, else *default*.

    Rejects ``bool`` (``True`` would pass as a 1-byte grid cell) and values
    past the 64-bit ceiling, like :func:`parse_int`.
    """
    if type(value) is int:
        return value if 0 < value <= _SQLITE_INT_MAX else default
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= _SQLITE_INT_MAX:
        return default
    return value


def _as_finite_float(value: Any) -> float | None:
    """Read a finite float from a coverage value, or None on invalid input.

    Reject booleans and non-finite values before any score is clamped.
    """
    if value is None:
        return None
    vtype = type(value)
    if vtype is float:
        return value if math.isfinite(value) else None
    if vtype is int:
        try:
            return float(value)
        except OverflowError:
            return None
    if vtype is bool or isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        try:
            return float(value)
        except OverflowError:
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "_" in text or not text.isascii():
        return None
    try:
        parsed = float(text)
    except ValueError:
        return None
    return parsed if math.isfinite(parsed) else None


def clamp_unit_interval(value: Any) -> float | None:
    """Return a float in ``[0.0, 1.0]``, or ``None`` when *value* is absent/unusable.

    Out-of-range finite values are clipped (writer sanitization for catalog
    rows). Readers of stored documents that must refuse a percent-scale
    hand-edit use :func:`strict_unit_interval` instead.
    """
    parsed = _as_finite_float(value)
    if parsed is None:
        return None
    if parsed < 0.0:
        return 0.0
    return min(parsed, 1.0)


def strict_unit_interval(value: Any) -> float | None:
    """Return a float in ``[0.0, 1.0]``, or ``None`` when absent or out of range.

    Unlike :func:`clamp_unit_interval`, values outside the interval are
    refused rather than clipped: a hand-edited coverage document with
    ``similarity = 85.5`` (percent scale) must not read as a perfect ``1.0``.
    """
    parsed = _as_finite_float(value)
    if parsed is None or parsed < 0.0 or parsed > 1.0:
        return None
    return parsed


def _clamp_verify_similarity(value: Any) -> float | None:
    """Normalize verify-cache similarity into the document's ``[0.0, 1.0]`` field.

    ``rebrew verify`` stores ``code_similarity`` as 0–100 percent (``Sim %``);
    the document (``docs/COVERAGE_DOCUMENT.md``) uses the unit interval. Always
    divide by 100: the verify-cache import path is always percent-scale, and
    passing ``[0, 1]`` through read ``1.0`` (1%) as perfect. Rejects
    non-finite and ``> 100``; negatives clamp to ``0.0``.
    """
    parsed = _as_finite_float(value)
    if parsed is None or parsed > 100.0:
        return None
    if parsed <= 0.0:
        return 0.0
    scaled = parsed / 100.0
    return min(scaled, 1.0)


def _clamp_effective_match(value: Any) -> int | None:
    """Return ``0``, ``1``, or ``None`` for the effective-match flag column."""
    if value is None:
        return None
    vtype = type(value)
    if vtype is bool:
        return int(value)
    if vtype is int:
        return value if value in (0, 1) else None
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value if value in (0, 1) else None
    if isinstance(value, float) and value in (0.0, 1.0):
        return int(value)
    if isinstance(value, str):
        s = value.strip()
        if s in ("0", "1"):
            return int(s)
    return None


#: Cell states catalog/grid.py emits. Function cells use
#: ``item["status"].lower()``, so every ``KNOWN_STATUSES`` value (including
#: ``extract_error`` / ``invalid_va``) is derived lowercased; gap/label states
#: and data-metadata verdicts are unioned in. ``near_match`` aliases
#: ``near_matching``.
_GAP_AND_DATA_CELL_STATES: frozenset[str] = frozenset(
    {
        "near_match",
        "unknown",
        "none",
        "padding",
        "data",
        "thunk",
        DATA_STATUS_EXACT.lower(),
        DATA_STATUS_VERIFIED.lower(),
        DATA_STATUS_DISPLACED.lower(),
        DATA_STATUS_DRIFT.lower(),
        DATA_STATUS_UNCHECKED.lower(),
    }
)
KNOWN_CELL_STATES: frozenset[str] = (
    frozenset(s.lower() for s in KNOWN_STATUSES) | _GAP_AND_DATA_CELL_STATES
)


#: Positional cell row returned by the normalizer:
#: ``(target, section_name, start, end, span, state, functions_json, label, parent)``.
_CellRow = tuple[str, str, int, int, int, str, str, str | None, str | None]


def _canonical_cell_state(value: Any) -> str | None:
    """Return the known cell state *value* names, or ``None`` if it names none.

    Case and surrounding whitespace are normalized, so a hand-edited
    ``"EXACT"`` or ``"Stub"`` names a known state; readers such as
    ``section_cell_stats`` and the per-section byte summary compare lower-case
    literals and would otherwise count it as nothing.
    """
    state = str(value or "none").strip().casefold()
    return state if state in KNOWN_CELL_STATES else None


def normalize_cell_row(target_name: str, sec_name: str, cell: dict[str, Any]) -> _CellRow:
    """Normalize one cell row from generated coverage data."""
    if len(cell) == 5:
        try:
            raw_start = cell["start"]
            raw_end = cell["end"]
            raw_span = cell["span"]
            raw_state = cell["state"]
            functions = cell["functions"]
        except KeyError:
            pass
        else:
            if (
                type(raw_start) is int
                and raw_start >= 0
                and type(raw_end) is int
                and raw_end >= raw_start
                and type(raw_span) is int
                and raw_span >= 1
                and type(raw_state) is str
                and raw_state in KNOWN_CELL_STATES
                and type(functions) is list
            ):
                if not functions:
                    funcs_json = "[]"
                elif len(functions) == 1 and type(functions[0]) is int:
                    funcs_json = f"[{functions[0]}]"
                elif all(type(fn_id) is int for fn_id in functions):
                    funcs_json = f"[{', '.join(map(str, functions))}]"
                else:
                    funcs_json = json.dumps(functions)
                return (
                    target_name,
                    sec_name,
                    raw_start,
                    raw_end,
                    raw_span,
                    raw_state,
                    funcs_json,
                    None,
                    None,
                )
    cell_get = cell.get
    raw_start = cell_get("start")
    start = (
        raw_start if type(raw_start) is int and raw_start >= 0 else max(parse_int(raw_start, 0), 0)
    )
    raw_end = cell_get("end")
    end = (
        raw_end
        if type(raw_end) is int and raw_end >= start
        else max(parse_int(raw_end, start), start)
    )
    raw_span = cell_get("span")
    span = raw_span if type(raw_span) is int and raw_span >= 1 else max(parse_int(raw_span, 1), 1)
    raw_state = cell_get("state")
    if type(raw_state) is str and raw_state in KNOWN_CELL_STATES:
        state: str | None = raw_state
    else:
        state = _canonical_cell_state(raw_state)
    if state is None:
        log.warning(
            "build_db: cell state %r not in known set, coercing to "
            "'unknown' (check the generator or hand-edited JSON); known: %s",
            raw_state,
            ", ".join(sorted(KNOWN_CELL_STATES)),
        )
        state = "unknown"
    functions = cell_get("functions")
    if not functions or (type(functions) is not list and not isinstance(functions, list)):
        funcs_json = "[]"
    elif len(functions) == 1 and type(functions[0]) is int:
        funcs_json = f"[{functions[0]}]"
    elif all(type(fn_id) is int for fn_id in functions):
        funcs_json = f"[{', '.join(map(str, functions))}]"
    else:
        funcs_json = json.dumps(functions)
    label = cell_get("label")
    parent_function = cell_get("parent_function")
    return (
        target_name,
        sec_name,
        start,
        end,
        span,
        state,
        funcs_json,
        (label if type(label) is str else str(label)) if label is not None else None,
        (parent_function if type(parent_function) is str else str(parent_function))
        if parent_function is not None
        else None,
    )


def dedupe_cell_rows(
    rows: list[_CellRow],
    *,
    target_name: str,
    sec_name: str,
) -> list[_CellRow]:
    """Keep the last cell at each normalized start, in ascending start order."""
    if len(rows) < 2:
        return rows
    # Common path: generated grids emit cells in strictly ascending start order
    # with no duplicates. Verify in one pass without allocating a dict or sorting.
    it = iter(rows)
    prev = next(it)[2]
    ordered = True
    for row in it:
        cur = row[2]
        if cur <= prev:
            ordered = False
            break
        prev = cur
    if ordered:
        return rows
    by_start = {row[2]: row for row in rows}
    dropped = len(rows) - len(by_start)
    if dropped:
        log.warning(
            "build_db: %s %s: dropped %s sharing the "
            "same start after normalization (UNIQUE target/section/start); "
            "last wins",
            target_name,
            sec_name,
            counted(dropped, "duplicate cell row"),
        )
    return sorted(by_start.values(), key=itemgetter(2))


def dedupe_by_va(
    rows: list[tuple[Any, ...]], *, target_name: str, table: str
) -> list[tuple[Any, ...]]:
    """Keep the last row at each normalized VA, stored at index 1."""
    by_va = {row[1]: row for row in rows}
    dropped = len(rows) - len(by_va)
    if dropped:
        log.warning(
            "build_db: %s: dropped %d duplicate %s sharing a VA (PRIMARY KEY target/va); last wins",
            target_name,
            dropped,
            f"{table} {plural(dropped, 'row')}",
        )
    return list(by_va.values())


def load_coverage_datasets(
    root_dir: Path,
    *,
    target: str | None,
    json_output: bool,
) -> list[tuple[str, dict[str, Any]]]:
    """Build the catalog input for every target to write.

    Generated in-process by :func:`rebrew.catalog.pipeline.build_catalog_data`
    with no snapshot file, so a document never describes an older tree.
    """
    from rebrew.catalog.pipeline import build_catalog_data

    base_cfg = load_config(root_dir)
    targets = [target] if target else (base_cfg.all_targets or [base_cfg.target_name])
    # Generate each target once, in first-seen order.
    if len(set(targets)) != len(targets):
        log.warning(
            "build_db: duplicate targets in all_targets: %s; building each once",
            ", ".join(sorted(set(targets))),
        )
        targets = list(dict.fromkeys(targets))
    datasets: list[tuple[str, dict[str, Any]]] = []
    for tgt in targets:
        try:
            tgt_cfg = load_config(root_dir, target=tgt)
        except (FileNotFoundError, KeyError, ValueError, TypeError) as exc:
            error_exit(f"Config error for target {tgt!r}: {exc}", json_mode=json_output)
        console.print(f"Processing {tgt}...")
        datasets.append(
            (
                tgt if tgt.isascii() else unicodedata.normalize("NFC", tgt),
                build_catalog_data(tgt_cfg)["data"],
            )
        )
    return datasets


def write_coverage(
    root_dir: Path,
    output_dir: Path,
    *,
    target: str | None,
    json_output: bool,
) -> list[Path]:
    """Write every target's document and report the result.  Returns the paths.

    The output directory is created first because the writer ``os.replace``s
    a sibling temp file.
    """
    from rebrew.coverage.toml import write_coverage_toml

    written = write_coverage_toml(root_dir, output_dir, target=target, json_output=json_output)
    # coverage.toml derives each dataset's filename from its target name.
    targets = [path.stem.removeprefix("coverage-") for path in written]
    if json_output:
        json_print(
            {"coverage_files": [str(path) for path in written], "targets_processed": targets}
        )
    else:
        for path in written:
            console.print(f"Wrote {path}")
    return written


def _verify_cache_belongs_to_project(
    root_dir: Path, target_name: str, raw: dict[str, Any], *, cfg: Any = None
) -> bool:
    """Whether a raw verify-cache document holds this project's current verdicts.

    Delegates to :mod:`rebrew.verify.cache`'s identity predicate, so imported
    rows match what ``rebrew verify`` and ``rebrew status`` serve. Without a
    project config, falls back to the target-and-version check.
    """
    from rebrew.verify.cache import CACHE_VERSION, cache_identity_matches

    if not (root_dir / "rebrew-project.toml").exists():
        return raw.get("target") == target_name and raw.get("version") == CACHE_VERSION
    return cache_identity_matches(
        raw, cfg if cfg is not None else load_config(root_dir, target=target_name)
    )


def import_verify_rows(
    root_dir: Path,
    target_name: str,
    previous_measured: Mapping[int, tuple[Any, ...]],
    now_iso: str,
    *,
    cfg: Any = None,
) -> list[tuple[Any, ...]] | None:
    """Rows for ``verify_results``, or ``None`` when the cache says nothing about this target.

    The verify cache supplies byte/diff measurements; current canonical function
    receipts supply similarity (even without the cache) and supersede its score.

    The three-state answer is the contract:

    * ``None``: no, unreadable, or foreign (target/compiler config) cache, a
      non-table ``entries``, or every row unusable. The caller keeps its rows.
    * ``[]``: our cache with an empty ``entries`` table; the caller prunes.
    * otherwise the rows ``(target, va, verified_at, byte_delta, diff_lines,
      similarity, reg_delta, effective_match)``.

    *previous_measured* maps VA to ``(five measurement fields, measured stamp)``
    from :func:`rebrew.coverage.toml.previous_measurements`. *now_iso* is the
    fallback stamp when the cache file's mtime is unreadable.
    """
    from rebrew.verify.cache import cache_path_for, load_verify_cache_raw

    if cfg is None:
        cfg = (
            load_config(root_dir, target=target_name)
            if (root_dir / "rebrew-project.toml").exists()
            else SimpleNamespace(root=root_dir, target_name=target_name)
        )
    from rebrew.config import target_module
    from rebrew.metadata.functions import load_metadata
    from rebrew.verify.hash import similarity_checker

    durable: dict[int, dict[str, Any]] = {}
    if hasattr(cfg, "metadata_dir"):
        target_mod = target_module(cfg)
        for (module, va), metadata_row in load_metadata(
            cfg.metadata_dir, deepcopy=False, omit_history=True
        ).items():
            if module == target_mod and "similarity" in metadata_row:
                durable[va] = metadata_row
    cache_path = cache_path_for(cfg, for_read=True)
    # Read-only here (rows are built below; the similarity merge copies its
    # own dicts), so share the memoized document instead of deep-cloning
    # the whole cache on every coverage poll.
    raw = load_verify_cache_raw(cfg, isolate=False)
    entries = None
    if isinstance(raw, dict) and _verify_cache_belongs_to_project(
        root_dir, target_name, raw, cfg=cfg
    ):
        entries = raw.get("entries")
    if not isinstance(entries, dict):
        if not durable:
            return None
        entries = {}
    elif durable:
        entries = dict(entries)
    if durable:
        keys_by_va: dict[int, Any] = {}
        for key, item in entries.items():
            if isinstance(item, dict):
                raw_va = item.get("va", key)
                if type(raw_va) is int:
                    keys_by_va[raw_va] = key
                else:
                    try:
                        keys_by_va[parse_int_literal(str(raw_va))] = key
                    except TypeError, ValueError:
                        continue
        check_similarity = similarity_checker(cfg)
        for va, metadata_row in durable.items():
            score = check_similarity(metadata_row)
            cache_key = keys_by_va.get(va)
            if cache_key is not None:
                entries[cache_key] = {**entries[cache_key], "similarity": score}
            elif score is not None:
                entries[str(va)] = {
                    "va": va,
                    "similarity": score,
                    "measured_at": metadata_row["verification"].get("measured_at", now_iso),
                }

    # verified_at is the cache file's mtime (last update).
    verified_at = now_iso
    try:
        from rebrew.metadata.document import utc_from_epoch_ns

        verified_at = utc_from_epoch_ns(cache_path.stat().st_mtime_ns).isoformat()
    except OSError as exc:
        # Falling back to now() would stamp a stale cache as just verified;
        # warn so the row's verified_at is not read as measured now.
        log.warning("verify cache mtime unreadable for %s (%s); using read time", cache_path, exc)

    rows: list[tuple[Any, ...]] = []
    append_row = rows.append
    for va_key, item in entries.items():
        if not isinstance(item, dict):
            continue
        # parse_int_literal, not parse_int: a negative VA clamps to 0 below
        # (parse_int would drop the row); a float VA is rejected as non-numeric.
        raw_va = item.get("va", va_key)
        if type(raw_va) is int:
            va_int = raw_va
        else:
            try:
                va_int = parse_int_literal(str(raw_va))
            except (ValueError, TypeError) as exc:
                # Warn: the whole-wipe guard below does not cover one dropped row.
                log.warning(
                    "build_db: verify cache entry %r has an unusable va (%s); "
                    "its verdict is dropped from the coverage document",
                    va_key,
                    exc,
                )
                continue
        item_get = item.get
        append_row(
            (
                target_name,
                max(va_int, 0),
                item_get("measured_at", verified_at),
                clamp_nonneg_int(item_get("delta")),
                clamp_nonneg_int(item_get("diff_lines")),
                _clamp_verify_similarity(item_get("similarity")),
                clamp_nonneg_int(item_get("reg_delta")),
                _clamp_effective_match(item_get("effective_match")),
            )
        )
    if not rows:
        # Entries with no parseable VA mean nothing is known: return None so
        # one corrupt cache cannot make the caller prune a target's rows.
        return [] if not entries else None
    # The cache mtime moves on every verify run; an unchanged verdict keeps its
    # first measured time, so only changed or new verdicts get the new stamp.
    if previous_measured:
        prev_get = previous_measured.get
        for index, row in enumerate(rows):
            known = prev_get(row[1])
            if known is not None and tuple(known[0]) == row[3:]:
                rows[index] = (row[0], row[1], str(known[1]), *row[3:])
    return rows
