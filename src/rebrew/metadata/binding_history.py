"""Reviewed source-identity changes without discarding native comparison evidence."""

from __future__ import annotations

import threading
from functools import lru_cache
lazy import stat as stat_mod
lazy from collections.abc import Iterable
lazy from datetime import UTC, datetime
lazy from pathlib import Path
lazy from typing import Any

from rebrew.metadata.functions import (
    FUNCTION_IDENTITY_FIELDS,
    METADATA_FIELDS,
    METADATA_FILENAME,
    identity_file,
    invalidate_metadata_cache_for,
    resolve_metadata_dir,
    stamp_provenance,
    validate_identity_file,
    validate_provenance_table,
)
lazy from rebrew.metadata.document import (
    UTC_ISO_FAST_MATCH as _UTC_ISO_FAST_MATCH,
)
lazy from rebrew.metadata.document import (
    build_metadata_key_index,
    load_metadata_for_write,
    parse_stamp,
    resolve_metadata_key,
    stamp_format,
    stamp_now,
)
lazy from rebrew.metadata.lazydoc import peek
lazy from rebrew.metadata.storage import input_digest, metadata_store, metadata_write_lock
lazy from rebrew.utils import (
    clone_plain,
    is_safe_c_ident,
    preset_module_key,
    resolved_path,
    within_char_limit,
)

# History stores only the claim and its measurement, never another copy of history.
_PREVIOUS_FIELDS = frozenset(FUNCTION_IDENTITY_FIELDS) | {
    "status",
    "similarity",
    "size",
    "cflags",
    "toolchain",
    "verification",
    "blocker",
    "blocker_delta",
}
_EVENT_KEYS = frozenset(
    {"action", "reason", "changed_at", "previous", "replacement", "counterpart_va"}
)
_EVENT_ACTIONS = frozenset({"retire", "rebind"})
_REPLACEMENT_FIELDS = frozenset(FUNCTION_IDENTITY_FIELDS)


@lru_cache(maxsize=4096)
def _validate_identity_file_cached(value: str) -> str:
    return validate_identity_file(value)


def _check_event(event: dict[str, Any], *, normalize: bool) -> dict[str, Any]:
    if not isinstance(event, dict) or event.keys() != _EVENT_KEYS:
        raise ValueError("invalid source binding history event")
    if event["action"] not in _EVENT_ACTIONS:
        raise ValueError("invalid source binding history action")
    reason = event["reason"]
    if not isinstance(reason, str) or not reason.strip() or not within_char_limit(reason, 2000):
        raise ValueError("binding reason must contain 1 to 2,000 characters")
    changed_at = event["changed_at"]
    if not isinstance(changed_at, str):
        raise ValueError("binding history changed_at requires a timezone")
    if _UTC_ISO_FAST_MATCH(changed_at) is None:
        stamp = parse_stamp(changed_at, field="binding history changed_at")
        # Normalize to UTC like status_history, so lexicographic ordering of
        # changed_at is chronological and Z/+02:00 spellings of one instant
        # don't sort as different times.
        if normalize:
            event = {**event, "changed_at": stamp.astimezone(UTC).isoformat()}
    previous, replacement = event["previous"], event["replacement"]
    if not isinstance(previous, dict) or not (previous.keys() <= _PREVIOUS_FIELDS):
        raise ValueError("invalid previous binding claim")
    if "verification" in previous:
        validate_provenance_table("verification", previous["verification"])
    if not isinstance(replacement, dict) or not (replacement.keys() <= _REPLACEMENT_FIELDS):
        raise ValueError("invalid replacement binding claim")
    for claim in (previous, replacement):
        if not claim:
            continue
        for key in FUNCTION_IDENTITY_FIELDS:
            if key in claim and type(claim[key]) is not str and not isinstance(claim[key], str):
                raise ValueError(f"binding history {key} must be a string")
        claim_file = claim.get("file")
        if claim_file:
            _validate_identity_file_cached(claim_file)
    counterpart = event["counterpart_va"]
    if (
        not (
            type(counterpart) is int
            or (isinstance(counterpart, int) and not isinstance(counterpart, bool))
        )
        or counterpart < 0
    ):
        raise ValueError("binding history counterpart_va must be non-negative")
    return event


def validate_binding_history(value: Any) -> list[dict[str, Any]]:
    """Validate complete events; generic metadata edits cannot write this field."""
    if not isinstance(value, list):
        raise ValueError("binding_history must be an array")
    checked: list[dict[str, Any]] = [_check_event(event, normalize=True) for event in value]
    cloned: list[dict[str, Any]] = clone_plain(checked)
    return cloned


def _resolved_root(resolved_roots: dict[Path, Path], root: Path) -> Path:
    hit = resolved_roots.get(root)
    if hit is None:
        hit = resolved_path(root)
        resolved_roots[root] = hit
    return hit


def _resolve_validated_rel(
    resolved_root: Path, rel: str, dir_cache: dict[tuple[Path, str], Path]
) -> Path:
    """Resolve *resolved_root / rel* (validated relative POSIX path) caching parent dirs.

    Retired files often no longer exist on disk; ``resolved_path`` falls back to
    ``Path.resolve()`` (unmemoized multi-component ``lstat`` walk) on ``ENOENT``.
    Caching each parent directory once avoids re-walking ancestor components.
    """
    parent_rel, sep, name = rel.rpartition("/")
    if sep:
        key = (resolved_root, parent_rel)
        parent = dir_cache.get(key)
        if parent is None:
            parent = _resolve_validated_rel(resolved_root, parent_rel, dir_cache)
            dir_cache[key] = parent
    else:
        parent = resolved_root
    candidate = parent / name
    try:
        lst = candidate.lstat()
    except FileNotFoundError:
        return candidate
    except OSError:
        return resolved_path(candidate)
    if not stat_mod.S_ISLNK(lst.st_mode):
        return candidate
    return resolved_path(candidate)


def retired_binding(entry: dict[str, Any], validated: list[dict[str, Any]] | None = None) -> bool:
    """Whether the last explicit identity change retired this native row.

    *validated* lets a caller that already validated *entry*'s history reuse
    it instead of re-validating the same events.
    """
    history = validated if validated is not None else validated_history(entry)
    return bool(history) and history[-1]["action"] == "retire"


_RETIRED_KEYS: dict[int, frozenset[tuple[str, int]]] = {}
_RETIRED_KEYS_OWNER: dict[int, dict[tuple[str, int], dict[str, Any]]] = {}
_RETIRED_KEYS_MAX = 4
_RETIRED_KEYS_LOCK = threading.Lock()


def retired_keys(entries: dict[tuple[str, int], dict[str, Any]]) -> frozenset[tuple[str, int]]:
    """Keys of rows in *entries* whose last explicit identity change retired the row.

    Cached per store object identity (owner-pinned, bounded) so repeated
    whole-tree scans do not re-validate every row's ``binding_history``.
    """
    ident = id(entries)
    with _RETIRED_KEYS_LOCK:
        if _RETIRED_KEYS_OWNER.get(ident) is entries:
            cached = _RETIRED_KEYS.get(ident)
            if cached is not None:
                return cached
    retired = frozenset(
        key for key, row in entries.items() if row.get("binding_history") and retired_binding(row)
    )
    with _RETIRED_KEYS_LOCK:
        if _RETIRED_KEYS_OWNER.get(ident) is entries:
            cached = _RETIRED_KEYS.get(ident)
            if cached is not None:
                return cached
        if ident not in _RETIRED_KEYS and len(_RETIRED_KEYS) >= _RETIRED_KEYS_MAX:
            oldest = next(iter(_RETIRED_KEYS))
            _RETIRED_KEYS.pop(oldest, None)
            _RETIRED_KEYS_OWNER.pop(oldest, None)
        _RETIRED_KEYS[ident] = retired
        _RETIRED_KEYS_OWNER[ident] = entries
    return retired


def historical_source_files(
    entry: dict[str, Any], metadata_dir: Path, project_root: Path
) -> set[Path]:
    """Former source claims in reviewed events; active bindings still take priority."""
    history = validated_history(entry)
    if not history:
        return set()
    paths: set[Path] = set()
    res_meta: Path | None = None
    res_proj: Path | None = None
    dir_cache: dict[tuple[Path, str], Path] = {}
    for event in history:
        claim = event["previous"]
        claim_file = claim.get("file")
        if claim_file:
            rel = _validate_identity_file_cached(claim_file)
            if claim.get("kind") == "LIBRARY":
                if res_proj is None:
                    res_proj = resolved_path(project_root)
                root = res_proj
            else:
                if res_meta is None:
                    res_meta = resolved_path(metadata_dir)
                root = res_meta
            paths.add(_resolve_validated_rel(root, rel, dir_cache))
    return paths


def historical_source_paths(
    entries: dict[tuple[str, int], dict[str, Any]], metadata_dir: Path, project_root: Path
) -> set[Path]:
    """Resolved retired paths for a whole store, validated once per row with history.

    Batch callers build this set once instead of calling
    :func:`historical_source_files` per row per source file, which would
    repeat O(files x history rows) validations and one ``Path.resolve()``
    per event. The contents match the per-file calls. Paths are resolved
    on every call; the validated claims are memoized per store object.
    """
    raw_pairs = _historical_claims(entries)
    if not raw_pairs:
        return set()
    res_meta = resolved_path(metadata_dir)
    res_proj = resolved_path(project_root)
    dir_cache: dict[tuple[Path, str], Path] = {}
    return {
        _resolve_validated_rel(res_proj if is_lib else res_meta, rel, dir_cache)
        for is_lib, rel in raw_pairs
    }


def _historical_claims(
    entries: dict[tuple[str, int], dict[str, Any]],
) -> frozenset[tuple[bool, str]]:
    """Validated ``(is_library, relative file)`` retired claims of *entries*.

    Memoized per store (``verify --all-targets`` asks once per target) and
    reused while every row's ``binding_history`` value and its events are
    the same objects; the memo pins them, so an identity cannot be reused.
    An event edited in place keeps the claims read before the edit.
    """
    histories = [
        row["binding_history"]
        for row in entries.values()
        if "binding_history" in row and row["binding_history"] != []
    ]
    events = tuple(event for history in histories if type(history) is list for event in history)
    key = id(entries)
    with _HISTORICAL_CLAIMS_LOCK:
        cached = _HISTORICAL_CLAIMS.get(key)
    if (
        cached is not None
        and cached[0] is entries
        and len(cached[1]) == len(histories)
        and len(cached[2]) == len(events)
        and all(a is b for a, b in zip(cached[1], histories, strict=True))
        and all(a is b for a, b in zip(cached[2], events, strict=True))
    ):
        return cached[3]
    raw_pairs: set[tuple[bool, str]] = set()
    for row in entries.values():
        if "binding_history" not in row or row["binding_history"] == []:
            continue
        for event in validated_history(row):
            claim = event["previous"]
            claim_file = claim.get("file")
            if claim_file:
                raw_pairs.add(
                    (claim.get("kind") == "LIBRARY", _validate_identity_file_cached(claim_file))
                )
    claims = frozenset(raw_pairs)
    with _HISTORICAL_CLAIMS_LOCK:
        if len(_HISTORICAL_CLAIMS) >= _RETIRED_CLAIMS_MAX:
            _HISTORICAL_CLAIMS.clear()
        _HISTORICAL_CLAIMS[key] = (entries, tuple(histories), events, claims)
    return claims


#: Per-store retired-claim index, keyed by (store identity, roots), and
#: the store itself pinned so a freed dict's ``id`` is never reused as a
#: live key (same shape as ``DATA_SECTION_NAMES`` in lint).  The index
#: holds ``previous`` claims as resolved ``(path, name)`` pairs plus each
#: row's current ``(path, name)``, so one pass serves every file in a
#: batch, so the per-name predicate validates each row's history and
#: resolves each retired path once.  Capped like the
#: sibling memos: past the cap both dicts clear, so a long-lived process
#: over many stores does not pin them forever.
_RetiredIndex = tuple[
    dict[str, list[tuple[Path | None, str | None, Path]]],
    list[tuple[Path | None, str | None, Path]],
]
_RETIRED_CLAIMS: dict[tuple[int, str, str], _RetiredIndex] = {}
_RETIRED_CLAIMS_OWNER: dict[tuple[int, str, str], dict[tuple[str, int], dict[str, Any]]] = {}
_RETIRED_CLAIMS_MAX = 4
_RETIRED_CLAIMS_LOCK = threading.Lock()
#: :func:`_historical_claims` results with the store, history values and
#: events they were read from, capped like the index above.
_HISTORICAL_CLAIMS: dict[
    int,
    tuple[
        dict[tuple[str, int], dict[str, Any]],
        tuple[Any, ...],
        tuple[Any, ...],
        frozenset[tuple[bool, str]],
    ],
] = {}
_HISTORICAL_CLAIMS_LOCK = threading.Lock()


def _resolve_claim_path(
    is_lib: bool,
    raw_file: str,
    res_meta: Path,
    res_proj: Path,
    dir_cache: dict[tuple[Path, str], Path],
    path_cache: dict[tuple[bool, str], Path],
    *,
    validated: bool = False,
) -> Path:
    cache_key = (is_lib, raw_file)
    hit = path_cache.get(cache_key)
    if hit is not None:
        return hit
    root = res_proj if is_lib else res_meta
    if validated:
        rel = _validate_identity_file_cached(raw_file)
        resolved = _resolve_validated_rel(root, rel, dir_cache)
    else:
        try:
            rel = _validate_identity_file_cached(raw_file)
        except ValueError:
            resolved = resolved_path(root / raw_file)
        else:
            resolved = _resolve_validated_rel(root, rel, dir_cache)
    path_cache[cache_key] = resolved
    return resolved


def _retired_claims(
    entries: dict[tuple[str, int], dict[str, Any]], metadata_dir: Path, project_root: Path
) -> _RetiredIndex:
    """Validated retired claims for *entries*, indexed by retired name.

    Returns ``(by_name, nameless)`` where each item is
    ``(current_path, current_name, previous_path)``.  Malformed history
    raises on build, exactly as the per-call predicate raised on first
    use; a store mutated in place afterwards keeps the index built from
    its earlier contents, as the sibling ``DATA_SECTION_NAMES`` memo does.
    """
    key = (id(entries), str(metadata_dir), str(project_root))
    with _RETIRED_CLAIMS_LOCK:
        # Owner hit and the cap-clear below are one check-then-act over
        # both dicts, as in DATA_SECTION_NAMES: a concurrent clear loses
        # the entry and the caller rebuilds instead of KeyErroring.
        if _RETIRED_CLAIMS_OWNER.get(key) is entries:
            cached = _RETIRED_CLAIMS.get(key)
            if cached is not None:
                return cached
    by_name: dict[str, list[tuple[Path | None, str | None, Path]]] = {}
    nameless: list[tuple[Path | None, str | None, Path]] = []
    res_meta: Path | None = None
    res_proj: Path | None = None
    dir_cache: dict[tuple[Path, str], Path] = {}
    path_cache: dict[tuple[bool, str], Path] = {}
    for entry in entries.values():
        if not entry.get("binding_history"):
            continue
        if res_meta is None:
            res_meta = resolved_path(metadata_dir)
            res_proj = resolved_path(project_root)
        assert res_proj is not None
        current_file = str(entry.get("file") or "")
        current_path = (
            _resolve_claim_path(
                entry.get("kind") == "LIBRARY",
                current_file,
                res_meta,
                res_proj,
                dir_cache,
                path_cache,
            )
            if current_file
            else None
        )
        current_name = entry.get("name") if current_file else None
        for event in validated_history(entry):
            previous = event["previous"]
            previous_file = str(previous.get("file") or "")
            if not previous_file:
                continue
            prev_path = _resolve_claim_path(
                previous.get("kind") == "LIBRARY",
                previous_file,
                res_meta,
                res_proj,
                dir_cache,
                path_cache,
                validated=True,
            )
            claim = (current_path, current_name, prev_path)
            previous_name = previous.get("name")
            if previous_name in (None, ""):
                nameless.append(claim)
            else:
                bucket = by_name.get(previous_name)
                if bucket is None:
                    by_name[previous_name] = [claim]
                else:
                    bucket.append(claim)
    index: _RetiredIndex = (by_name, nameless)
    with _RETIRED_CLAIMS_LOCK:
        if _RETIRED_CLAIMS_OWNER.get(key) is entries:
            cached = _RETIRED_CLAIMS.get(key)
            if cached is not None:
                return cached
        if key not in _RETIRED_CLAIMS and len(_RETIRED_CLAIMS) >= _RETIRED_CLAIMS_MAX:
            oldest = next(iter(_RETIRED_CLAIMS))
            _RETIRED_CLAIMS.pop(oldest, None)
            _RETIRED_CLAIMS_OWNER.pop(oldest, None)
        _RETIRED_CLAIMS[key] = index
        _RETIRED_CLAIMS_OWNER[key] = entries
    return index


def retired_names_elsewhere(
    entries: dict[tuple[str, int], dict[str, Any]],
    metadata_dir: Path,
    project_root: Path,
    filepath: Path,
    names: Iterable[str],
) -> set[str]:
    """Subset of *names* retired from a different file, in O(|names|) lookups.

    :func:`retired_source_elsewhere` answers one name at a time and
    re-validates every row's history per call, so asking for each
    definition in a file cost O(definitions x rows) validations plus a
    ``Path.resolve()`` per event.  This is the same predicate batched over
    the cached name index: a previous claim with no name counts for any
    name, and a row whose current claim is *filepath* under the queried
    name counts for none — including its nameless claims, as in the
    per-name guard.
    """
    queried = set(names)
    found: set[str] = set()
    if not queried:
        return found
    resolved = resolved_path(filepath)
    by_name, nameless = _retired_claims(entries, metadata_dir, project_root)
    for current_path, current_name, previous_path in nameless:
        if previous_path == resolved:
            continue
        excluded = current_name if current_path == resolved else None
        if excluded is None:
            return queried
        found.update(queried - {excluded})
        if found == queried:
            return found
    remaining = queried - found if found else queried
    for name in remaining:
        claims = by_name.get(name)
        if not claims:
            continue
        for current_path, current_name, previous_path in claims:
            if previous_path == resolved:
                continue
            if current_path == resolved and current_name == name:
                continue
            found.add(name)
            break
    return found


def validated_history(entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Validated events for *entry* without the full deepcopy on the hot path.

    :func:`validate_binding_history` deepcopies every event (including
    ``verification`` tables).  Read-only predicates need only ``previous``
    claims and the last action, and a whole-tree binding scan asked up to
    four times per anchor.  This runs the validator's checks on the raw
    events and returns them as-is (callers must not mutate); any malformed
    event raises exactly as the validator would.
    """
    value = entry.get("binding_history", [])
    if not isinstance(value, list):
        raise ValueError("binding_history must be an array")
    for event in value:
        _check_event(event, normalize=False)
    return value


def _matches_retired_source(
    entry: dict[str, Any],
    name: str,
    filepath: Path,
    metadata_dir: Path,
    project_root: Path,
    *,
    validated: list[dict[str, Any]] | None,
    same_file: bool,
) -> bool:
    if not entry.get("binding_history"):
        return False
    path = resolved_path(filepath)
    # Resolve each root once: per-event resolve() re-walks the same parents
    # for every history event (and every anchor sharing this entry).
    resolved_roots: dict[Path, Path] = {}
    current_file = str(entry.get("file") or "")
    if (
        current_file
        and entry.get("name") == name
        and resolved_path(
            _resolved_root(
                resolved_roots, project_root if entry.get("kind") == "LIBRARY" else metadata_dir
            )
            / current_file
        )
        == path
    ):
        return False
    for event in validated if validated is not None else validated_history(entry):
        previous = event["previous"]
        if previous.get("name") not in (None, "", name):
            continue
        previous_file = str(previous.get("file") or "")
        if not previous_file:
            continue
        root = project_root if previous.get("kind") == "LIBRARY" else metadata_dir
        previous_path = resolved_path(_resolved_root(resolved_roots, root) / previous_file)
        if (previous_path == path) == same_file:
            return True
    return False


def historical_source_anchor(
    entry: dict[str, Any],
    filepath: Path,
    name: str,
    metadata_dir: Path,
    project_root: Path,
    *,
    validated: list[dict[str, Any]] | None = None,
) -> bool:
    """Whether a reviewed change explicitly retired this file/name's old address anchor.

    *validated* lets a caller that already validated *entry*'s history reuse
    it instead of re-validating the same events per anchor.
    """
    return _matches_retired_source(
        entry, name, filepath, metadata_dir, project_root, validated=validated, same_file=True
    )


def retired_source_elsewhere(
    entry: dict[str, Any],
    name: str,
    filepath: Path,
    metadata_dir: Path,
    project_root: Path,
    *,
    validated: list[dict[str, Any]] | None = None,
) -> bool:
    """Whether a reviewed change retired this definition name from another file.

    A source file left behind by a moved or replaced claim is reviewable
    history, not an unbound definition. The path check in
    :func:`historical_source_anchor` only recognises the file sitting where the
    retired claim lived, so a reorganised tree reports every leftover as a
    fresh missing binding.

    *validated* lets a caller that already validated *entry*'s history reuse
    it instead of re-validating the same events per anchor.
    """
    return _matches_retired_source(
        entry, name, filepath, metadata_dir, project_root, validated=validated, same_file=False
    )


def _validate_change(
    module: str,
    va: int,
    reason: str,
    identity: dict[str, str] | None,
    counterpart_va: int | None,
) -> None:
    """Reject a malformed change before any store is read."""
    if not module or not isinstance(va, int) or isinstance(va, bool) or va < 0:
        raise ValueError("source binding changes require a module and non-negative VA")
    if not isinstance(reason, str) or not reason.strip() or not within_char_limit(reason, 2000):
        raise ValueError("binding reason must contain 1 to 2,000 characters")
    if counterpart_va is not None and (
        not isinstance(counterpart_va, int)
        or isinstance(counterpart_va, bool)
        or counterpart_va <= 0
        or identity is not None
        or counterpart_va == va
    ):
        raise ValueError("a distinct positive counterpart can only accompany retirement")
    if identity is None:
        return
    if set(identity) != set(FUNCTION_IDENTITY_FIELDS):
        raise ValueError("rebind requires file, symbol, name and kind")
    if any(not isinstance(value, str) or not value for value in identity.values()):
        raise ValueError("replacement identity fields must be non-empty strings")
    validate_identity_file(identity["file"])
    if not is_safe_c_ident(identity["name"]):
        raise ValueError("replacement name must be a C identifier")
    if identity["kind"] not in {"FUNCTION", "STUB", "LIBRARY"}:
        raise ValueError("replacement must bind a function")


def _normalise_identity(
    identity: dict[str, str], *, directory: Path, project_root: Path
) -> dict[str, str]:
    root = project_root if identity["kind"] == "LIBRARY" else directory
    return {
        **identity,
        "file": validate_identity_file(identity_file((root / identity["file"]).resolve(), root)),
    }


_ModuleOwnerIndex = tuple[
    dict[str, list[tuple[str, int, str]]],
    dict[str, list[tuple[str, int, str]]],
]


def _get_module_owner_index(
    doc: Any,
    key_index: dict[tuple[str, int], str],
    module: str,
    module_key: str,
    owner_indexes: dict[str, _ModuleOwnerIndex],
) -> _ModuleOwnerIndex:
    """Build or reuse a ``(by_name, by_symbol)`` index for *module_key* via ``peek``."""
    cached = owner_indexes.get(module_key)
    if cached is not None:
        return cached
    by_name: dict[str, list[tuple[str, int, str]]] = {}
    by_symbol: dict[str, list[tuple[str, int, str]]] = {}
    for (other_module, other_va), other_key in key_index.items():
        if other_module != module and preset_module_key(other_module) != module_key:
            continue
        other = peek(doc, other_key)
        if not other.get("file"):
            continue
        item = (other_module, other_va, other_key)
        other_name = other.get("name")
        if other_name:
            bucket = by_name.get(other_name)
            if bucket is None:
                by_name[other_name] = [item]
            else:
                bucket.append(item)
        other_sym = other.get("symbol")
        if other_sym:
            bucket = by_symbol.get(other_sym)
            if bucket is None:
                by_symbol[other_sym] = [item]
            else:
                bucket.append(item)
    built = (by_name, by_symbol)
    owner_indexes[module_key] = built
    return built


def _apply_change(
    doc: Any,
    directory: Path,
    project_root: Path,
    module: str,
    va: int,
    *,
    reason: str,
    identity: dict[str, str] | None,
    counterpart_va: int | None,
    now: datetime | None,
    retired: dict[Any, bool],
    native_size: int | None = None,
    key_index: dict[tuple[str, int], str] | None = None,
    owner_indexes: dict[str, _ModuleOwnerIndex] | None = None,
    res_meta: Path | None = None,
    res_proj: Path | None = None,
    dir_cache: dict[tuple[Path, str], Path] | None = None,
) -> dict[str, Any] | None:
    """Apply one validated change to an open metadata document.

    Returns ``None`` when the change is already in effect (a retirement whose
    last event already retired the row, or identity already bound), so a
    replayed apply — a retry after a lost response, a crash-restart of the
    same reviewed change — converges instead of appending a duplicate event.
    """
    if key_index is None:
        key_index = build_metadata_key_index(doc)
    key = resolve_metadata_key(doc, module, va, index=key_index)
    if key not in doc:
        raise ValueError(f"no native metadata row for {module}.0x{va:x}")
    entry = doc[key]
    history = validate_binding_history(entry.get("binding_history", []))
    if native_size is not None and entry.get("size") not in (None, 0, native_size):
        raise ValueError("native inventory extent conflicts with stored size")
    if identity is None and not entry.get("file"):
        if history and history[-1]["action"] == "retire":
            return None
        raise ValueError("native row has no current source binding to retire")
    if identity is not None and all(entry.get(k) == v for k, v in identity.items()):
        if history and history[-1]["action"] == "rebind":
            return None
        raise ValueError("replacement is already the current source binding")
    if counterpart_va is not None:
        other_key = resolve_metadata_key(doc, module, counterpart_va, index=key_index)
        counterpart = doc.get(other_key, {})
        if other_key not in retired and counterpart.get("file"):
            retired[other_key] = retired_binding(counterpart)
        if not counterpart.get("file") or retired[other_key]:
            raise ValueError("counterpart must have a current source binding in this target")
    module_key = preset_module_key(module)
    if identity is not None:
        if res_meta is None:
            res_meta = resolved_path(directory)
        if res_proj is None:
            res_proj = resolved_path(project_root)
        if dir_cache is None:
            dir_cache = {}
        replacement_root = res_proj if identity["kind"] == "LIBRARY" else res_meta
        replacement_path = _resolve_validated_rel(replacement_root, identity["file"], dir_cache)
        id_name = identity["name"]
        id_symbol = identity["symbol"]
        if owner_indexes is not None:
            by_name, by_symbol = _get_module_owner_index(
                doc, key_index, module, module_key, owner_indexes
            )
            candidates: list[tuple[str, int, str]] = []
            seen_keys: set[str] = set()
            for bucket in (by_name.get(id_name), by_symbol.get(id_symbol)):
                if not bucket:
                    continue
                for cand in bucket:
                    if cand[1] != va and cand[2] not in seen_keys:
                        seen_keys.add(cand[2])
                        candidates.append(cand)
            for other_module, other_va, other_key in candidates:
                other = peek(doc, other_key)
                if not other.get("file") or (
                    other.get("name") != id_name and other.get("symbol") != id_symbol
                ):
                    continue
                if other_key not in retired:
                    retired[other_key] = retired_binding(other)
                if retired[other_key]:
                    continue
                other_root = res_proj if other.get("kind") == "LIBRARY" else res_meta
                other_path = _resolve_validated_rel(
                    other_root, _validate_identity_file_cached(str(other["file"])), dir_cache
                )
                if other_path == replacement_path:
                    raise ValueError(
                        f"replacement definition/symbol already belongs to {other_module}.0x{other_va:x}"
                    )
        else:
            for (other_module, other_va), other_key in key_index.items():
                # Same raw spelling as *module* already matches *module_key*; fold
                # only when the spelling differs (whole-doc rebinds used to fold
                # every other row's module even when it was identical).
                if other_va == va or (
                    other_module != module and preset_module_key(other_module) != module_key
                ):
                    continue
                # peek reads the other rows without tomlkit-parsing each one; the cheap
                # name and symbol test runs before the history and path checks.
                other = peek(doc, other_key)
                if not other.get("file") or (
                    other.get("name") != id_name and other.get("symbol") != id_symbol
                ):
                    continue
                if other_key not in retired:
                    retired[other_key] = retired_binding(other)
                if retired[other_key]:
                    continue
                other_root = res_proj if other.get("kind") == "LIBRARY" else res_meta
                other_path = _resolve_validated_rel(
                    other_root, _validate_identity_file_cached(str(other["file"])), dir_cache
                )
                if other_path == replacement_path:
                    raise ValueError(
                        f"replacement definition/symbol already belongs to {other_module}.0x{other_va:x}"
                    )
    previous = {k: clone_plain(value) for k, value in entry.items() if k in _PREVIOUS_FIELDS}
    event = {
        "action": "retire" if identity is None else "rebind",
        "reason": reason.strip(),
        "changed_at": stamp_now(now),
        "previous": previous,
        "replacement": identity or {},
        "counterpart_va": counterpart_va or 0,
    }
    checked_event: dict[str, Any] = clone_plain(_check_event(event, normalize=True))
    entry["binding_history"] = [*history, checked_event]
    if native_size is not None and not entry.get("size"):
        entry["size"] = native_size
    for field in (*FUNCTION_IDENTITY_FIELDS, "status", "similarity", "blocker", "blocker_delta"):
        entry.pop(field, None)
    if identity is not None:
        entry.update(identity)
        if owner_indexes is not None and module_key in owner_indexes:
            by_name, by_symbol = owner_indexes[module_key]
            item = (module, va, key)
            by_name.setdefault(identity["name"], []).append(item)
            by_symbol.setdefault(identity["symbol"], []).append(item)
    stamp_provenance(entry, "rehome", now=now)
    retired[key] = identity is None
    return event


def _validate_digest(expected_digest: str | None) -> None:
    if expected_digest is not None and (
        len(expected_digest) != 64 or any(c not in "0123456789abcdef" for c in expected_digest)
    ):
        raise ValueError("expected digest must be a lowercase SHA-256 hex digest")


def _binding_fields() -> frozenset[str]:
    return METADATA_FIELDS | {key.upper() for key in FUNCTION_IDENTITY_FIELDS}


def _resolve_project_root(directory: Path, project_root: Path | None) -> Path:
    if project_root is not None:
        return project_root
    from rebrew.workspace.config import walk_up_to_root

    return walk_up_to_root(directory) or directory


def _load_binding_doc(
    path: Path,
    fields: frozenset[str],
    expected_digest: str | None,
    expected_inputs: dict[Path, str] | None,
    *,
    allow_absent_input: bool = False,
) -> tuple[Any, str | None]:
    for input_path, expected in (expected_inputs or {}).items():
        actual = (
            (input_digest(input_path) if input_path.is_file() else "")
            if allow_absent_input
            else input_digest(input_path)
        )
        if actual != expected:
            raise ValueError(f"binding review input changed: {input_path}")
    before = metadata_store(path).snapshot()
    digest = metadata_store(path).digest()
    if expected_digest is not None and digest != expected_digest:
        raise ValueError("function metadata changed since preview; review a new preview")
    doc = load_metadata_for_write(path, "function metadata", known_fields=fields)
    if metadata_store(path).snapshot() != before:
        raise ValueError("function metadata changed while reading; retry")
    return doc, digest


def _already_applied_record(
    module: str,
    va: int,
    reason: str,
    identity: dict[str, str] | None,
    counterpart_va: int | None,
    now: datetime | None,
) -> dict[str, Any]:
    return {
        "module": module,
        "va": f"0x{va:x}",
        "already_applied": True,
        "action": "rebind" if identity is not None else "retire",
        "reason": reason.strip(),
        "changed_at": stamp_now(now),
        "previous": {},
        "replacement": identity or {},
        "counterpart_va": counterpart_va or 0,
    }


def _run_binding_write(directory: Path, path: Path, dry_run: bool, prepare: Any) -> dict[str, Any]:
    if dry_run:
        _, report = prepare()
        return report
    with metadata_write_lock(directory, METADATA_FILENAME):
        doc, report = prepare()
        if not report.get("already_applied"):
            stamp_format(doc)
            metadata_store(path).write(doc, "metadata")
            invalidate_metadata_cache_for(path)
    return report


def change_source_binding(
    directory: Path | str | Any,
    module: str,
    va: int,
    *,
    reason: str,
    identity: dict[str, str] | None = None,
    counterpart_va: int | None = None,
    dry_run: bool = False,
    expected_digest: str | None = None,
    expected_inputs: dict[Path, str] | None = None,
    project_root: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Retire or replace one source claim while preserving native evidence.

    Keep the native ``size`` and prior ``verification``. Clear the current
    ``status`` and record the previous claim in ``binding_history``. The
    counterpart is checked and left byte-for-byte unchanged. Preview reads
    create no files. Apply revalidates under the shared writer lock.
    """
    _validate_change(module, va, reason, identity, counterpart_va)
    _validate_digest(expected_digest)
    directory = resolve_metadata_dir(directory)
    root = _resolve_project_root(directory, project_root)
    if identity is not None:
        identity = _normalise_identity(identity, directory=directory, project_root=root)
    path = directory / METADATA_FILENAME
    fields = _binding_fields()

    def prepare() -> tuple[Any, dict[str, Any]]:
        doc, digest = _load_binding_doc(path, fields, expected_digest, expected_inputs)
        key_index = build_metadata_key_index(doc)
        event = _apply_change(
            doc,
            directory,
            root,
            module,
            va,
            reason=reason,
            identity=identity,
            counterpart_va=counterpart_va,
            now=now,
            retired={},
            key_index=key_index,
        )
        body = (
            _already_applied_record(module, va, reason, identity, counterpart_va, now)
            if event is None
            else {"module": module, "va": f"0x{va:x}", **event}
        )
        return doc, {"dry_run": dry_run, "input_digest": digest, **body}

    return _run_binding_write(directory, path, dry_run, prepare)


def change_source_bindings_batch(
    directory: Path | str | Any,
    changes: list[dict[str, Any]],
    *,
    dry_run: bool = False,
    expected_digest: str | None = None,
    expected_inputs: dict[Path, str] | None = None,
    project_root: Path | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Retire or replace several source claims in one atomic store write.

    Each change is ``{module, va, reason, identity?, counterpart_va?, native_size?}`` with the
    same meaning as :func:`change_source_binding`. Any invalid or conflicting
    change rejects the whole batch before publication, and one TOML rewrite
    carries every change instead of one per row. Preview reads create no files;
    apply revalidates under the writer lock before the single write. An empty
    expected input digest requires that input to remain absent.
    """
    if not isinstance(changes, list) or not changes:
        raise ValueError("batch binding changes require at least one change")
    _validate_digest(expected_digest)
    metadata_dir = resolve_metadata_dir(directory)
    root = _resolve_project_root(metadata_dir, project_root)
    prepared: list[dict[str, Any]] = []
    for change in changes:
        module = change.get("module") or ""
        va = change.get("va")
        reason = change.get("reason") or ""
        identity = change.get("identity")
        counterpart_va = change.get("counterpart_va")
        native_size = change.get("native_size")
        if native_size is not None and (
            type(native_size) is not int or native_size <= 0 or identity is None
        ):
            raise ValueError("native size requires a replacement and a positive integer")
        if not isinstance(va, int):
            raise ValueError("batch binding changes require an integer VA")
        _validate_change(module, va, reason, identity, counterpart_va)
        prepared.append(
            {
                "module": module,
                "va": va,
                "reason": reason,
                "identity": (
                    _normalise_identity(identity, directory=metadata_dir, project_root=root)
                    if identity is not None
                    else None
                ),
                "counterpart_va": counterpart_va,
                "native_size": native_size,
            }
        )
    path = metadata_dir / METADATA_FILENAME
    fields = _binding_fields()

    def prepare() -> tuple[Any, dict[str, Any]]:
        doc, digest = _load_binding_doc(
            path, fields, expected_digest, expected_inputs, allow_absent_input=True
        )
        key_index = build_metadata_key_index(doc)
        retired: dict[Any, bool] = {}
        rebind_count = sum(1 for c in prepared if c["identity"] is not None)
        owner_indexes: dict[str, _ModuleOwnerIndex] | None = {} if rebind_count > 1 else None
        res_meta = resolved_path(metadata_dir)
        res_proj = resolved_path(root)
        dir_cache: dict[tuple[Path, str], Path] = {}
        raw_events = [
            _apply_change(
                doc,
                metadata_dir,
                root,
                change["module"],
                change["va"],
                reason=change["reason"],
                identity=change["identity"],
                counterpart_va=change["counterpart_va"],
                now=now,
                retired=retired,
                native_size=change["native_size"],
                key_index=key_index,
                owner_indexes=owner_indexes,
                res_meta=res_meta,
                res_proj=res_proj,
                dir_cache=dir_cache,
            )
            for change in prepared
        ]
        events = [
            (change, event)
            for change, event in zip(prepared, raw_events, strict=True)
            if event is not None
        ]
        already = [
            _already_applied_record(
                change["module"],
                change["va"],
                change["reason"],
                change["identity"],
                change["counterpart_va"],
                now,
            )
            for change, event in zip(prepared, raw_events, strict=True)
            if event is None
        ]
        return doc, {
            "dry_run": dry_run,
            "input_digest": digest,
            "already_applied": bool(already) and not events,
            "changes": [
                {"module": change["module"], "va": f"0x{change['va']:x}", **event}
                for change, event in events
            ],
            **({"already_applied_changes": already} if already else {}),
        }

    return _run_binding_write(metadata_dir, path, dry_run, prepare)
