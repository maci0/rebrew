"""Locked format-2 data identities, extents, storage relationships and verdicts.

All fields belong in rebrew-data.toml at cfg.metadata_dir. Optional source
addresses bind real declarations; externs and aliases do not allocate storage.
Writers validate under the shared storage lock. TOML uses atomic file
replacement, and SQLite and PostgreSQL commit through backend transactions.
TOML files and SQLite databases use mode 0444 at rest. Data comparison evidence
remains separate from ordinary edit stamps.
"""

from __future__ import annotations

import logging
import threading
from typing import TYPE_CHECKING, Any
lazy import contextlib
lazy import hashlib
lazy import heapq
lazy import os
lazy import unicodedata
lazy from collections.abc import Iterator
lazy from datetime import datetime
lazy from pathlib import Path

lazy import tomlkit

from rebrew.metadata.document import SHARED_METADATA_FIELD_TYPES
lazy from rebrew.metadata.document import (
    MetadataDocCache,
    build_metadata_key_index,
    clear_metadata_doc_cache,
    copy_file_index,
    delete_metadata_entries,
    load_metadata_doc,
    load_metadata_for_write,
    nfc_module,
    parse_stamp,
    pop_metadata_doc_cache,
    qualified_key,
    resolve_metadata_dir,
    resolve_metadata_key,
    resolved_store_path,
    stamp_format,
)
lazy from rebrew.metadata.functions import (
    PROVENANCE_TAGS,
    as_metadata_int,
    canonical_status,
    record_verification,
    stamp_provenance,
    validate_identity_file,
    validate_provenance_table,
)
lazy from rebrew.metadata.storage import metadata_store, metadata_write_lock
lazy from rebrew.utils import (
    clone_plain,
    posix_child,
    preset_module_key,
    resolved_path,
    toml_safe,
)

if TYPE_CHECKING:
    from rebrew.metadata.bindings import SourceBinding

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# In-memory cache for load_data_metadata(), mirroring metadata/functions.py's
# rebrew-functions.toml cache, so per-file (lint) and per-function
# (smart_reloc_compare global-name resolution) reads do not re-parse the TOML.
# Keyed by resolved Path; invalidated by stat-fingerprint change or the write
# helpers below.
# ---------------------------------------------------------------------------

_data_metadata_cache: MetadataDocCache = {}

#: Stored ``file`` path -> rows, keyed by cached document identity, so a
#: per-source lookup does not walk the table. The owner pin stops a freed
#: document's ``id`` being reused as a live key. Cleared on every data write.
_DATA_FILE_INDEX: dict[int, dict[str, list[tuple[str, int, dict[str, Any]]]]] = {}
_DATA_FILE_INDEX_OWNER: dict[int, dict[tuple[str, int], dict[str, Any]]] = {}
_DATA_FILE_INDEX_LOCK = threading.Lock()
_DATA_FILE_INDEX_MAX = 4


def clear_data_cache(*, cold: bool = False) -> None:
    """Drop the cached parse and file index; next loads re-read the store.

    ``cold=True`` also deletes the on-disk parsed-document sidecars (see
    :func:`rebrew.metadata.functions.clear_metadata_cache`).
    """
    clear_metadata_doc_cache(_data_metadata_cache, cold=cold)
    with _DATA_FILE_INDEX_LOCK:
        _DATA_FILE_INDEX.clear()
        _DATA_FILE_INDEX_OWNER.clear()


def clear_data_index() -> None:
    """Drop only the file index; next lookups re-index the cached store."""
    with _DATA_FILE_INDEX_LOCK:
        _DATA_FILE_INDEX.clear()
        _DATA_FILE_INDEX_OWNER.clear()


def invalidate_data_cache_for(path: Path) -> None:
    """Drop the cached parse for *path* (resolved) after a direct store write."""
    pop_metadata_doc_cache(_data_metadata_cache, path.resolve())
    with _DATA_FILE_INDEX_LOCK:
        _DATA_FILE_INDEX.clear()
        _DATA_FILE_INDEX_OWNER.clear()


def _save_data_doc(path: Path, doc: Any) -> None:
    """Stamp format, write *doc* to *path*, and invalidate the in-process cache."""
    stamp_format(doc)
    metadata_store(path).write(doc, "metadata")
    invalidate_data_cache_for(path)


def data_file_index(
    directory: Path | str | Any,
    *,
    copy: bool = True,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    """Index ``rebrew-data.toml`` rows by their stored ``file`` path.

    When *copy* is True (default), each row is a shallow copy of the cached
    entry: the index outlives the fingerprint check that guards the document
    cache, so a caller mutating a returned row (status overlays do) must not
    rewrite the cached document or strand the row under its old path.
    Read-only callers may pass ``copy=False`` to avoid cloning the full table.
    When *data_entries* is supplied, it is indexed directly without re-reading
    or hashing the store on disk.  An empty store returns an empty index.
    """
    cached = data_entries if data_entries is not None else _load_data_doc(directory, deepcopy=False)
    if not cached:
        return {}
    key = id(cached)
    with _DATA_FILE_INDEX_LOCK:
        owner = _DATA_FILE_INDEX_OWNER.get(key)
        if owner is cached:
            found = _DATA_FILE_INDEX.get(key)
            if found is not None:
                return copy_file_index(found) if copy else found
    index: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    isascii = str.isascii
    normalize = unicodedata.normalize
    index_get = index.get
    for (module, va), entry in cached.items():
        raw_file = entry.get("file")
        if not raw_file:
            continue
        stored = raw_file if type(raw_file) is str else str(raw_file)
        if "\\" in stored:
            stored = stored.replace("\\", "/")
        # NFC both sides, as in _metadata_file_index: NFD spellings from
        # a decomposing volume must hit NFC identities.
        norm = stored if isascii(stored) else normalize("NFC", stored)
        row = (module, va, entry.copy())
        bucket = index_get(norm)
        if bucket is None:
            index[norm] = [row]
        else:
            bucket.append(row)
    with _DATA_FILE_INDEX_LOCK:
        existing_index = _DATA_FILE_INDEX.get(key)
        if existing_index is not None and _DATA_FILE_INDEX_OWNER.get(key) is cached:
            return copy_file_index(existing_index) if copy else existing_index
        _DATA_FILE_INDEX[key] = index
        _DATA_FILE_INDEX_OWNER[key] = cached
        while len(_DATA_FILE_INDEX) > _DATA_FILE_INDEX_MAX:
            oldest = next(iter(_DATA_FILE_INDEX))
            del _DATA_FILE_INDEX[oldest]
            _DATA_FILE_INDEX_OWNER.pop(oldest, None)
    return copy_file_index(index) if copy else index


def _data_index_rows(
    directory: Path | str | Any, rel: str
) -> list[tuple[str, int, dict[str, Any]]]:
    """Copies of the cached-index rows for one ``file`` key only.

    ``data_rows_for_path`` runs once per source file; copying the whole
    index per call made a whole-tree scan O(files x rows).  Row dicts stay
    isolated, as in :func:`data_file_index`.
    """
    candidate = rel if rel.isascii() else unicodedata.normalize("NFC", rel)
    found = data_file_index(directory, copy=False)
    bucket = found.get(candidate)
    if not bucket:
        return []
    return [(module, va, entry.copy()) for module, va, entry in bucket]


def data_rows_for_path(
    directory: Path | str | Any,
    filepath: Path,
    *,
    index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
    relative_path: str | None = None,
) -> list[tuple[str, int, dict[str, Any]]]:
    """Return data rows whose ``file`` matches *filepath*.

    The match is the exact metadata-root-relative path. Sibling files with
    the same basename never inherit one another's rows.  *index* is a
    :func:`data_file_index` a whole-tree caller took once; without it each
    call resolves and fingerprints the store again, then copies only this
    file's rows.  When *relative_path* is supplied, it is used directly as the
    metadata-root-relative POSIX lookup key without re-resolving both paths.
    """
    if relative_path is not None:
        rel = relative_path
        resolved_dir: Path | str | Any = directory
    else:
        dir_path = resolve_metadata_dir(directory)
        resolved_file = resolved_path(filepath)
        resolved = os.fspath(resolved_file)
        resolved_dir = resolved_path(dir_path)
        # A whole-tree scan calls this once per source; the slice skips two Path walks.
        child = None if "\\" in resolved else posix_child(resolved, os.fspath(resolved_dir))
        if child is not None:
            rel = child or "."
        else:
            try:
                rel = resolved_file.relative_to(resolved_dir).as_posix()
            except ValueError:
                rel = Path(os.path.relpath(filepath, dir_path)).as_posix()
    if index is None:
        return _data_index_rows(resolved_dir, rel)
    seen: set[tuple[str, int]] = set()
    rows: list[tuple[str, int, dict[str, Any]]] = []
    # Same ASCII fast path as ``_data_index_rows``: whole-tree scans pass a
    # shared index and hit this once per source; ASCII paths are already NFC.
    candidate = rel if rel.isascii() else unicodedata.normalize("NFC", rel)
    for module, va, entry in index.get(candidate, ()):
        identity = (module, va)
        if identity in seen:
            continue
        seen.add(identity)
        rows.append((module, va, entry))
    return rows


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DATA_METADATA_FILENAME = "rebrew-data.toml"

#: Canonical ``storage_kind`` vocabulary. Other spellings are hand-written
#: drift; consumers switch on the exact lower-case string, so writers
#: normalise before validating.
DATA_STORAGE_KINDS: frozenset[str] = frozenset({"object", "alias", "literal", "span", "import"})

#: Fields owned by the data metadata; must match ``_CANONICAL_ORDER``. `type`
#: is written by `rebrew data set --type` and the binsync import/overlay paths.
#: Gated writers stamp the ``UPDATED_BY`` / ``UPDATED_AT`` provenance pair on
#: every change, so the canonical store answers who decided a symbol is DRIFT
#: and when. The coverage document's ``verify_results[]`` row is derived and
#: gitignored; a rebuild carries it forward but does not recreate it.
DATA_METADATA_FIELD_TYPES: dict[str, type | tuple[type, ...]] = {
    "file": str,
    "kind": str,
    "name": str,
    "type": str,
    **{
        key: SHARED_METADATA_FIELD_TYPES[key]
        for key in ("size", "note", "status", "updated_by", "updated_at", "origins", "verification")
    },
    "section": str,
    "storage_kind": str,
    "backing": str,
    "link_symbol": str,
    "moved_from": str,
}
DATA_METADATA_FIELDS = frozenset(key.upper() for key in DATA_METADATA_FIELD_TYPES)
_SORTED_DATA_METADATA_FIELDS_LOWER: list[str] = sorted(k.lower() for k in DATA_METADATA_FIELDS)

#: Data verification verdicts written by ``verify --data``, strongest first.
#: EXACT: the link map puts the symbol at its reference VA and its bytes match.
#: VERIFIED: bytes at the reference VA match; placement unchecked (no link
#: map, or the map does not name the symbol).
#: DISPLACED: the link map puts the symbol at another VA (a zero-filled symbol
#: matches anywhere in BSS, so only the map can tell).
#: DRIFT: the bytes at the reference VA differ or are missing.
DATA_STATUS_EXACT = "EXACT"
DATA_STATUS_VERIFIED = "VERIFIED"
DATA_STATUS_DISPLACED = "DISPLACED"
DATA_STATUS_DRIFT = "DRIFT"
DATA_STATUS_UNCHECKED = "UNCHECKED"
DATA_STATUSES: frozenset[str] = frozenset(
    {
        DATA_STATUS_EXACT,
        DATA_STATUS_VERIFIED,
        DATA_STATUS_DISPLACED,
        DATA_STATUS_DRIFT,
        DATA_STATUS_UNCHECKED,
    }
)
_SORTED_DATA_STATUSES: list[str] = sorted(DATA_STATUSES)


def data_status_bucket(status: object) -> str:
    """Partition a stored data STATUS into ``verified``, ``drift``, or ``unchecked``.

    Empty, blank, and unknown spellings are unchecked. ``rebrew status`` and
    the ``start-data`` queue both use this partition, so a hand-edited typo
    is unfinished work in both places. Writers still reject an unknown
    spelling; this is the read path for a row that was edited by hand.
    """
    verdict = str(status or "").strip().upper()
    if verdict in (DATA_STATUS_EXACT, DATA_STATUS_VERIFIED):
        return "verified"
    if verdict in (DATA_STATUS_DISPLACED, DATA_STATUS_DRIFT):
        return "drift"
    return "unchecked"


# Canonical TOML write order: identity, then fields `rebrew data set` and the
# verdict writers emit.
_CANONICAL_ORDER = [
    "file",
    "kind",
    "name",
    "type",
    "size",
    "section",
    "storage_kind",
    "backing",
    "link_symbol",
    "moved_from",
    "note",
    "status",
    "updated_by",
    "updated_at",
    "origins",
    "verification",
]

#: Canonical data identity keys. ``name`` fills only an absent value, keeping
#: explicit renames across registrations. Written by :func:`record_data_rows`,
#: not :func:`set_data_fields_batch` (which clears a verdict when
#: ``name`` / ``type`` / ``size`` / ``section`` change).
_DATA_BINDING_IDENTITY = ("file", "kind", "name")
_DATA_BINDING_FILL = ("type", "size", "section", "note")

__all__ = [
    "DATA_METADATA_FIELDS",
    "DATA_METADATA_FIELD_TYPES",
    "DATA_METADATA_FILENAME",
    "DATA_STORAGE_KINDS",
    "clear_data_cache",
    "clear_data_index",
    "data_address_owners",
    "data_definition_hash",
    "data_file_index",
    "data_name_counts",
    "data_rows_for_path",
    "data_status_bucket",
    "delete_data_entries_batch",
    "get_data_entry",
    "invalidate_data_cache_for",
    "iter_data_symbols",
    "load_data_document",
    "load_data_file",
    "load_data_metadata",
    "merge_into_data_binding",
    "module_visible_in_scope",
    "module_visible_to_target",
    "move_data_entry",
    "patch_data_fields_batch",
    "record_data_rows",
    "save_data_metadata",
    "set_data_field",
    "set_data_fields_batch",
    "target_scope",
    "validate_data_field",
]


_DATA_METADATA_FIELDS_LOWER: frozenset[str] = frozenset(DATA_METADATA_FIELD_TYPES)
_CANONICAL_DATA_KINDS: frozenset[str] = frozenset({"GLOBAL", "DATA", "VTABLE", "STRING"})


def validate_data_field(key: str, value: Any) -> Any:
    """Validate and normalize one lower-case data metadata field.

    Function-only fields (BLOCKER, CFLAGS, …) and function STATUS values have no
    meaning in the data store; accepting them would give a fact a second home.
    """
    if key not in _DATA_METADATA_FIELDS_LOWER:
        raise ValueError(
            f"unknown data metadata field {key!r} "
            f"(expected one of {', '.join(_SORTED_DATA_METADATA_FIELDS_LOWER)})"
        )
    if key in {"origins", "verification"}:
        return validate_provenance_table(key, value)
    if key == "size":
        if type(value) is int and value >= 0:
            return value
        try:
            size = as_metadata_int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"size must be a non-negative integer, got {value!r}") from exc
        if size < 0:
            raise ValueError(f"size must be a non-negative integer, got {value!r}")
        return size
    if type(value) is not str and not isinstance(value, str):
        raise ValueError(f"{key} must be a string, got {value!r}")
    if key == "storage_kind":
        # Canonical spellings are lower-case (DATA_STORAGE_KINDS); a
        # hand-written "Alias" is drift, not a new kind. Normalise here rather
        # than reject the row or pass it to exact-string consumers.
        if value in DATA_STORAGE_KINDS:
            return value
        value = value.strip().lower()
        if value not in DATA_STORAGE_KINDS:
            raise ValueError(f"invalid storage_kind {value!r}")
        return value
    if key == "status":
        # As functions.canonical_status: persisted statuses are upper-case;
        # lower-case spellings are drift.
        if value in DATA_STATUSES:
            return value
        value = value.strip().upper()
        if value not in DATA_STATUSES:
            raise ValueError(
                f"invalid data STATUS {value!r}: not one of {', '.join(_SORTED_DATA_STATUSES)}"
            )
        return value
    if key == "updated_at" and value.strip():
        # As in the function store: the provenance instant must be an aware
        # stamp, normalized to UTC.
        from datetime import UTC

        return parse_stamp(value, field="updated_at").astimezone(UTC).isoformat()
    if key == "file":
        return validate_identity_file(value)
    if key == "kind":
        if value in _CANONICAL_DATA_KINDS:
            return value
        # Import locally because rebrew.metadata.bindings also reads this store.
        from rebrew.metadata.bindings import DATA_KINDS

        value = value.strip().upper()
        if value not in DATA_KINDS:
            raise ValueError(f"kind must be one of {', '.join(sorted(DATA_KINDS))}, got {value!r}")
        return value
    return value


# ---------------------------------------------------------------------------
# Raw-document iteration
# ---------------------------------------------------------------------------


def iter_data_symbols(
    doc: dict[str, Any], section: str | None = ".data", *, deepcopy: bool = True
) -> Iterator[tuple[str, int, dict[str, Any]]]:
    """Yield typed rows for *section* (``.data`` by default), or all rows for ``None``.

    By default rows are detached from *doc*: mutating a yielded dict (or a
    nested list inside it) must not change the caller's document, which
    several callers retain and re-iterate. Read-only callers that discard
    rows pass ``deepcopy=False`` to skip a whole-table clone
    (``parse_metadata_doc``'s fast path; schema and duplicate-identity
    checks still run).
    """
    from rebrew.metadata.document import parse_metadata_doc

    for (module, va), entry in parse_metadata_doc(
        doc, known_fields=DATA_METADATA_FIELDS, deepcopy=deepcopy
    ).items():
        if section is None or entry.get("section") == section:
            yield module, va, entry


# ---------------------------------------------------------------------------
# Target scope
# ---------------------------------------------------------------------------


_SCOPE_LOCK = threading.Lock()
#: Bounded scope memo: alternating configs (multi-target status/lint) evicted
#: each other's single slot on every row. Entries are evicted oldest-first
#: at the cap; the key is every derivation input, so a mutated config misses.
_SCOPE_MEMOS_MAX = 8
_scope_memos: dict[tuple[str, str, tuple[str, ...]], tuple[str, frozenset[str]]] = {}


def _target_scope(cfg: Any) -> tuple[str, frozenset[str]]:
    """``(active module key, set of every target module key)`` for *cfg*.

    Both are config-constant for the process, but this predicate runs once per
    data row, so the derivation (including the ``target_modules`` set build) is
    memoised per config key. The memo key is every input to the derivation,
    not ``id(cfg)``: mutating one field in place (a second target bound to
    the same namespace object) must not keep serving the pre-edit scope.
    ``target_module`` reads both ``module`` and ``target_name``, and
    ``_target_scope`` reads ``target_modules``.
    """
    from rebrew.config import target_module

    modules = tuple(getattr(cfg, "target_modules", None) or ())
    key = (
        str(getattr(cfg, "module", "") or ""),
        str(getattr(cfg, "target_name", "") or ""),
        modules,
    )
    with _SCOPE_LOCK:
        memo = _scope_memos.get(key)
        if memo is not None:
            return memo
    active = preset_module_key(target_module(cfg))
    others = frozenset(preset_module_key(m) for m in modules)
    with _SCOPE_LOCK:
        existing = _scope_memos.get(key)
        if existing is not None:
            return existing
        if len(_scope_memos) >= _SCOPE_MEMOS_MAX:
            _scope_memos.pop(next(iter(_scope_memos)), None)
        _scope_memos[key] = (active, others)
    return active, others


def module_visible_to_target(module: str, cfg: Any) -> bool:
    """Decide whether a data row's module appears on the active target's reports.

    Show rows for the active module and rows with no module. When the target
    module set is known, also show modules outside it, such as ``MSVCRT`` or
    ``ZLIB``. This is a reporting filter shared by ``status``, ``data``,
    ``todo`` and ``verify --data``. An absent config or unresolved active module
    leaves all rows visible.
    """
    if cfg is None:
        return True
    return module_visible_in_scope(module, _target_scope(cfg))


def module_visible_in_scope(module: str, scope: tuple[str, frozenset[str]]) -> bool:
    """Apply the :func:`module_visible_to_target` rule to a precomputed scope.

    A whole-tree pass holds one scope for every row instead of rebuilding
    the memo key and lock per row; the caller recomputes it if ``cfg``
    mutates mid-pass.
    """

    active, others = scope
    if not active:
        return True
    mod = preset_module_key(module)
    if not mod or mod == active:
        return True
    if not others:
        return False
    return mod not in others


def target_scope(cfg: Any) -> tuple[str, frozenset[str]]:
    """Scope snapshot for a whole-tree pass: ``(active key, target keys)``.

    ``None`` config yields the all-visible scope ``("", frozenset())`` that
    :func:`module_visible_in_scope` reads through.  Recompute after any
    ``cfg`` edit; do not hold across a mutation.
    """
    if cfg is None:
        return "", frozenset()
    return _target_scope(cfg)


def data_name_counts(
    rows: dict[tuple[str, int], dict[str, Any]], scope: tuple[str, frozenset[str]]
) -> tuple[int, int, int]:
    """Count ``(meaningful, generated, unnamed)`` names in *rows* visible under *scope*.

    Raises ``ValueError`` naming the row when a stored ``name`` is not a string.
    """
    from rebrew.workspace.names import is_data_address_name, is_placeholder_name

    visible_cache: dict[str, bool] = {}
    visible_get = visible_cache.get
    meaningful = generated = unnamed = 0
    for (module, va), fields in rows.items():
        visible = visible_get(module)
        if visible is None:
            visible = module_visible_in_scope(module, scope)
            visible_cache[module] = visible
        if not visible:
            continue
        name = fields.get("name", "")
        if not isinstance(name, str):
            raise ValueError(f"{module}.{va:#x}: data name must be a string")
        name = name.strip()
        if not name:
            unnamed += 1
        elif is_placeholder_name(name) or is_data_address_name(name):
            generated += 1
        else:
            meaningful += 1
    return meaningful, generated, unnamed


def data_address_owners(cfg: Any, addresses: list[int], *, width: int = 1) -> list[dict[str, Any]]:
    """Report declared allocation candidates without treating aliases as objects."""
    if width < 1:
        raise ValueError("data access width must be positive")
    scope = target_scope(cfg)
    visible_cache: dict[str, bool] = {}
    visible_get = visible_cache.get
    rows: list[tuple[str, int, dict[str, Any]]] = []
    for (module, va), row in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        visible = visible_get(module)
        if visible is None:
            visible = module_visible_in_scope(module, scope)
            visible_cache[module] = visible
        if (
            visible
            and row.get("name")
            and (row.get("size") or 0) > 0
            and row.get("storage_kind", "object") in {"object", "literal"}
        ):
            rows.append((module, va, row))
    # Sweep in address order. The heap expires intervals by end address,
    # while the active dict retains start order and the original order of ties.
    rows.sort(key=lambda entry: entry[1])
    items: list[dict[str, Any]] = [{"address": f"{address:#x}"} for address in addresses]
    expiry: list[tuple[int, int]] = []
    active: dict[int, tuple[str, int, dict[str, Any]]] = {}
    cursor = 0
    for probe_index in sorted(range(len(addresses)), key=addresses.__getitem__):
        address = addresses[probe_index]
        probe_end = address + width
        while expiry and expiry[0][0] < probe_end:
            _, expired = heapq.heappop(expiry)
            del active[expired]
        while cursor < len(rows):
            module, va, row = rows[cursor]
            if va > address:
                break
            end = va + row["size"]
            if end >= probe_end:
                active[cursor] = (module, va, row)
                heapq.heappush(expiry, (end, cursor))
            cursor += 1
        owners = [
            {
                "module": module,
                "name": row["name"],
                "address": f"{va:#x}",
                "size": row["size"],
                "offset": address - va,
                "type": row.get("type"),
                "storage_kind": row.get("storage_kind", "object"),
                "link_symbol": row.get("link_symbol"),
            }
            for module, va, row in active.values()
        ]
        items[probe_index]["state"] = (
            "ambiguous" if len(owners) > 1 else "resolved" if owners else "unresolved"
        )
        items[probe_index]["owners"] = owners
    return items


def load_data_file(path: Path, *, deepcopy: bool = True) -> dict[tuple[str, int], dict[str, Any]]:
    """Read typed rows from an exact store path and its drop-ins.

    With deepcopy=False, callers must leave the cached rows untouched.
    """
    return load_metadata_doc(
        path.resolve(),
        _data_metadata_cache,
        "data metadata",
        deepcopy=deepcopy,
        known_fields=DATA_METADATA_FIELDS,
        resolved=True,
    )


def load_data_document(path: Path) -> dict[str, Any]:
    """Read a data store by filename, including its drop-ins, as a qualified-key document."""
    rows = load_data_file(path)
    return {
        "format": 2,
        **{qualified_key(module, va): row for (module, va), row in rows.items()},
    }


def load_data_metadata(
    directory: Path | str | Any, *, deepcopy: bool = True
) -> dict[tuple[str, int], dict[str, Any]]:
    """Load ``rebrew-data.toml`` and its ``.d/*.toml`` fragments from *directory*.

    *directory* must be the metadata root (``cfg.metadata_dir``), path string, or config.  There is
    no walk-up — the main file and drop-in directory live directly under *directory*.

    Returns a mapping of ``{(module, va_int): {field_name: value}}``.
    Returns an empty dict when the store is absent; malformed or unreadable files raise.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        deepcopy: Isolate the returned mapping from the process cache.  Pass
            ``False`` only for read-only consumers that must not mutate it.

    """
    return _load_data_doc(directory, deepcopy=deepcopy)


def _load_data_doc(
    directory: Path | str | Any, *, deepcopy: bool
) -> dict[tuple[str, int], dict[str, Any]]:
    dir_path = resolve_metadata_dir(directory)
    path = resolved_store_path(dir_path, DATA_METADATA_FILENAME)
    return load_metadata_doc(
        path,
        _data_metadata_cache,
        "data metadata",
        deepcopy=deepcopy,
        known_fields=DATA_METADATA_FIELDS,
        resolved=True,
    )


# ---------------------------------------------------------------------------
# Granular read/write
# ---------------------------------------------------------------------------


def get_data_entry(directory: Path | str | Any, va: int, module: str) -> dict[str, Any]:
    """Return data metadata fields for *(module, va)* in *directory*.

    Returns an empty dict if not found.  Copies only the selected entry, not
    the whole table, so per-symbol lookups in batch loops stay O(1).

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        va: Virtual address integer.
        module: Target module name (e.g. ``"SERVER"``).

    """
    cached = _load_data_doc(directory, deepcopy=False)
    entry = cached.get((nfc_module(module), va))
    return clone_plain(entry) if entry is not None else {}


def set_data_field(
    directory: Path | str | Any,
    va: int,
    key: str,
    value: Any,
    module: str,
    *,
    updated_by: str = "",
    now: datetime | None = None,
) -> None:
    """Set one field for *(module, va)* in the data metadata.

    Write through the selected storage backend. In a TOML collection, update
    the owning file or put a new record in the main TOML, preserving formatting
    and comments. The metadata root is used directly.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        va: Virtual address integer.
        key: Lower-case TOML key (e.g. ``"size"``, ``"section"``).
        value: Value to write.
        module: Target module name (e.g. ``"SERVER"``).
        updated_by: Provenance tag of the writing tool (``verify``, ``data``,
            ``rename``, ``lint``, ``binsync-import``, …).  When set, the same
            write records ``updated_by`` plus a UTC ``updated_at``; callers
            that pass "" leave the row's existing stamp alone.
        now: Instant that ``updated_at`` records, for a run replaying its own
            writes (see :func:`rebrew.metadata.functions.stamp_provenance`).  Unset reads
            the wall clock.

    """
    set_data_fields_batch(
        directory,
        [
            {
                "module": module,
                "va": va,
                "fields": {key: value},
                "updated_by": updated_by,
            }
        ],
        now=now,
    )


def set_data_fields_batch(
    directory: Path | str | Any, updates: list[dict[str, Any]], *, now: datetime | None = None
) -> int:
    """Set fields for many ``(module, va)`` entries in one TOML read-modify-write.

    Sibling of :func:`rebrew.metadata.functions.set_fields_batch` for the data store.
    Each update is ``{"module", "va", "fields": {key: value, ...}}`` plus an
    optional ``"updated_by"`` provenance tag, which stamps the entry's
    ``updated_by`` / ``updated_at`` pair in the same write when the update
    changes something.  Same-value short-circuit is preserved per field.
    Returns the number of entries that changed at least one field.

    Changing ``name``, ``type``, ``size``, ``section``, ``storage_kind``, ``backing``
    or ``link_symbol`` clears the current verdict unless the update supplies one.
    Notes and no-ops preserve the verdict.

    *now* fixes the instant every row the batch stamps records, so a replay
    lands the same bytes (see :func:`rebrew.metadata.functions.stamp_provenance`).

    Raises :class:`ValueError` for an update missing ``module`` or ``va``, or
    naming a negative VA. A malformed update rejects the entire batch.
    """
    if not updates:
        return 0
    dir_path = resolve_metadata_dir(directory)
    path = dir_path / DATA_METADATA_FILENAME
    changed_entries = 0
    with metadata_write_lock(dir_path, DATA_METADATA_FILENAME):
        doc = load_metadata_for_write(path, "data metadata", known_fields=DATA_METADATA_FIELDS)
        changed_entries = _patch_data_document(doc, updates, now=now)
        if changed_entries:
            _save_data_doc(path, doc)
    return changed_entries


_DATA_PATCH_FIELDS = frozenset(
    {
        "file",
        "kind",
        "name",
        "type",
        "size",
        "section",
        "storage_kind",
        "backing",
        "link_symbol",
        "note",
    }
)


def _data_document_digest(path: Path) -> str:
    """Hash complete input bytes, distinguishing an absent store from an empty one."""
    raw = metadata_store(path).snapshot()
    content = b"absent\0" if raw is None else b"present\0" + raw
    return hashlib.sha256(content).hexdigest()


def patch_data_fields_batch(
    directory: Path | str | Any,
    updates: list[dict[str, Any]],
    *,
    dry_run: bool = False,
    expected_digest: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Preview or atomically apply non-verdict edits with a complete-input guard.

    Previews never acquire the writer lock or create directories/sidecars. A
    reviewed digest is rechecked under the lock before any actual publication.
    Conflicting repeated fields and attempts to supply verdict/evidence fields
    are rejected before locking. Existing verification evidence is retained;
    definition and placement edits invalidate only the current verdict.
    """
    if expected_digest is not None and (
        len(expected_digest) != 64 or any(c not in "0123456789abcdef" for c in expected_digest)
    ):
        raise ValueError("expected digest must be a lowercase SHA-256 hex digest")
    merged: dict[tuple[str, int], dict[str, Any]] = {}
    for update in updates:
        if set(update) - {"module", "va", "fields"}:
            raise ValueError("data patches accept only module, va and non-verdict fields")
        module = update.get("module")
        if not isinstance(module, str) or not module:
            raise ValueError("data patches require a non-empty module")
        va = as_metadata_int(update.get("va"))
        if va < 0:
            raise ValueError("data patches require a non-negative VA")
        fields = update.get("fields")
        if not isinstance(fields, dict) or not fields:
            raise ValueError("data patches require a non-empty fields table")
        target = merged.setdefault((nfc_module(module), va), {})
        for field, value in fields.items():
            if field not in _DATA_PATCH_FIELDS:
                raise ValueError(f"{field!r} is not a non-verdict data patch field")
            value = validate_data_field(field, value)
            if field in target and target[field] != value:
                raise ValueError(f"conflicting repeated {field} for {module}.0x{va:x}")
            target[field] = value
    normalized = [
        {"module": module, "va": va, "fields": fields, "updated_by": "data"}
        for (module, va), fields in merged.items()
    ]
    directory = resolve_metadata_dir(directory)
    path = directory / DATA_METADATA_FILENAME

    def prepare(*, locked: bool) -> tuple[Any, str, int]:
        digest = _data_document_digest(path)
        if expected_digest is not None and digest != expected_digest:
            raise ValueError("data metadata changed since preview; review a new preview")
        doc = load_metadata_for_write(path, "data metadata", known_fields=DATA_METADATA_FIELDS)
        if not locked and _data_document_digest(path) != digest:
            raise ValueError("data metadata changed while reading; retry")
        changed = _patch_data_document(doc, normalized, now=now)
        return doc, digest, changed

    # Validate the whole operation before the lock can create any files.
    _doc, digest, changed = prepare(locked=False)
    if not dry_run:
        with metadata_write_lock(directory, DATA_METADATA_FILENAME):
            doc, digest, changed = prepare(locked=True)
            if changed:
                _save_data_doc(path, doc)
    return {"dry_run": dry_run, "input_digest": digest, "changed": changed}


def _ensure_data_table(
    doc: Any, key_index: dict[tuple[str, int], str], module: str, va_int: int
) -> Any:
    toml_key = resolve_metadata_key(doc, module, va_int, index=key_index)
    if toml_key not in doc:
        doc[toml_key] = tomlkit.table()
        # The index keys on the NFC module (build_metadata_key_index uses
        # parse_metadata_key); store that spelling or resolves miss.
        key_index[nfc_module(module), va_int] = toml_key
    elif not isinstance(doc[toml_key], dict):
        raise ValueError(
            f"data metadata entry {toml_key!r} is not a table "
            f"({type(doc[toml_key]).__name__}); repair or remove it first"
        )
    return doc[toml_key]


def _patch_data_document(
    doc: Any, updates: list[dict[str, Any]], *, now: datetime | None = None
) -> int:
    """Apply validated edits to an unpublished document shared by preview and writers."""
    changed_entries = 0
    key_index = build_metadata_key_index(doc)

    for u in updates:
        module = str(u.get("module") or "")
        if not module:
            raise ValueError("data metadata writes require a non-empty module")
        va = u.get("va")
        if va is None:
            raise ValueError(f"data field update for {module!r} missing 'va': {u!r}")
        va_int = as_metadata_int(va)
        if va_int < 0:
            raise ValueError(f"VA must be non-negative, got {va_int:#x}")
        fields = u.get("fields") or {}
        if not fields:
            continue
        tag = str(u.get("updated_by") or "")
        if tag and tag not in PROVENANCE_TAGS:
            raise ValueError(
                f"data field update for {module!r} 0x{va_int:x} names unknown "
                f"provenance tag {tag!r}, not one of {', '.join(sorted(PROVENANCE_TAGS))}"
            )
        entry = _ensure_data_table(doc, key_index, module, va_int)
        changed = False
        definition_changed = False
        for key, value in fields.items():
            safe = toml_safe(validate_data_field(key, value))
            if isinstance(entry, dict) and entry.get(key) == safe:
                continue
            entry[key] = safe
            changed = True
            definition_changed |= key in (
                "name",
                "type",
                "size",
                "section",
                "file",
                "kind",
                "storage_kind",
                "backing",
                "link_symbol",
            )
        evidence_changed = False
        evidence = u.get("verification")
        if evidence is not None:
            if tag != "verify" or evidence.get("status") != fields.get("status"):
                raise ValueError("data verification evidence requires its verify verdict")
            evidence_changed = record_verification(entry, evidence, now=now)
        if changed or evidence_changed:
            # A verdict measured the old extent/identity. Notes and provenance
            # keep it valid; a new measurement may set it in the same update
            # as the definition it verified.
            if definition_changed and "status" not in fields:
                entry.pop("status", None)
            tag = str(u.get("updated_by") or "")
            if tag and changed:
                stamp_provenance(entry, tag, now=now)
            changed_entries += 1
    return changed_entries


def delete_data_entries_batch(directory: Path | str | Any, targets: list[tuple[str, int]]) -> int:
    """Drop whole ``(module, va)`` entries from ``rebrew-data.toml`` in one rewrite.

    Sibling of :func:`rebrew.metadata.functions.delete_entries_batch` for the data
    store (orphan pruning: DATA/GLOBAL blocks whose VA has no source
    annotation).  Returns the number of entries removed.  Missing entries
    are no-ops.  Only touches the metadata file — never a source file.
    """
    if not targets:
        return 0
    dir_path = resolve_metadata_dir(directory)
    path = (dir_path / DATA_METADATA_FILENAME).resolve()
    if not metadata_store(path).exists():
        return 0
    # As in the function store; checked before opening the store so a bad
    # target cannot land a partial delete.
    for module, va in targets:
        if not module:
            raise ValueError(f"data entry delete missing module: {(module, va)!r}")
    with metadata_write_lock(dir_path, DATA_METADATA_FILENAME):
        doc = load_metadata_for_write(path, "data metadata", known_fields=DATA_METADATA_FIELDS)
        removed = delete_metadata_entries(doc, targets)
        if removed:
            _save_data_doc(path, doc)
    return removed


def move_data_entry(
    directory: Path | str | Any,
    module: str,
    old_va: int,
    new_va: int,
    *,
    dry_run: bool = False,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Re-address the ``(module, old_va)`` row to *new_va* in one locked rewrite.

    Every field moves with the row except ``status``: a verdict compared the
    reference bytes at the old address, so it is dropped and the next
    ``rebrew verify --data`` measures the new one.  The ``verification``
    table stays as the record of that last measurement; its
    ``definition_hash`` names the old VA, so a reader comparing it with the
    row sees it is stale.  The move stamps ``updated_by = "data"`` and
    records ``moved_from = "0x<old_va>"`` on the row: that stamp is the
    dedup token a replay checks, so a rerun converges while a mistyped
    *old_va* aimed at an unrelated row at *new_va* still refuses.  A later
    move overwrites the stamp with its own source.

    Raises :class:`ValueError` when the VAs are equal, no row is at
    *old_va*, a row already holds *new_va*, or the row's ``file`` still
    carries an address anchor for *old_va* (update or remove that anchor
    before moving the canonical row).  Returns the move as
    ``{module, from, to, name, status_was}``; *dry_run* checks without writing.

    A rerun after the move already landed (lost reply, job retry) converges:
    no row at *old_va* with a row at *new_va* whose ``moved_from`` names
    *old_va* returns that move without writing.  The returned
    ``status_was`` is the row's current status, which the first move
    already dropped.
    """
    from rebrew.config import address_comments_for_file
    from rebrew.metadata.bindings import address_pairs

    module = nfc_module(module)
    if not module:
        raise ValueError("data metadata writes require a non-empty module")
    if old_va == new_va:
        raise ValueError(f"0x{old_va:x} and 0x{new_va:x} are the same address")
    if new_va < 0:
        raise ValueError(f"VA must be non-negative, got {new_va:#x}")
    dir_path = resolve_metadata_dir(directory)
    path = dir_path / DATA_METADATA_FILENAME
    with (
        contextlib.nullcontext()
        if dry_run
        else metadata_write_lock(dir_path, DATA_METADATA_FILENAME)
    ):
        doc = load_metadata_for_write(path, "data metadata", known_fields=DATA_METADATA_FIELDS)
        index = build_metadata_key_index(doc)
        old_key = index.get((module, old_va))
        new_key = index.get((module, new_va))
        if old_key is None or old_key not in doc:
            # Replay only when the row at new_va records this move as its
            # origin; an unstamped occupant is a mistype, not a retry.
            if new_key is not None and new_key in doc and isinstance(doc[new_key], dict):
                dest = doc[new_key]
                if str(dest.get("moved_from") or "").casefold() == f"0x{old_va:x}":
                    return {
                        "module": module,
                        "from": f"0x{old_va:x}",
                        "to": f"0x{new_va:x}",
                        "name": dest.get("name"),
                        "status_was": dest.get("status"),
                        "changed": False,
                    }
            raise ValueError(f"no data row at 0x{old_va:08x} in {module}")
        if new_key is not None and new_key in doc:
            raise ValueError(f"{new_key} already holds a data row")
        entry = doc[old_key]
        if not isinstance(entry, dict):
            raise ValueError(f"data metadata entry {old_key!r} is not a table")
        source = dir_path / str(entry.get("file") or "")
        module_key = preset_module_key(module)
        if (
            entry.get("file")
            and source.is_file()
            and any(
                va == old_va and preset_module_key(anchor_module) == module_key
                for anchor_module, va in address_pairs(
                    source.read_text(encoding="utf-8", errors="replace"),
                    syntax=address_comments_for_file(source, module=module),
                )
            )
        ):
            raise ValueError(
                f"{entry['file']} still binds {module} 0x{old_va:x}; "
                "update or remove that ADDRESS anchor before moving the row"
            )
        moved = {
            "module": module,
            "from": f"0x{old_va:x}",
            "to": f"0x{new_va:x}",
            "name": entry.get("name"),
            "status_was": entry.get("status"),
            "changed": True,
        }
        if dry_run:
            return moved
        fields = entry.unwrap() if hasattr(entry, "unwrap") else dict(entry)
        fields.pop("status", None)
        # Dedup token for a replayed move; see the docstring.
        fields["moved_from"] = f"0x{old_va:x}"
        del doc[old_key]
        table = tomlkit.table()
        for key in _CANONICAL_ORDER:
            if key in fields:
                table[key] = fields.pop(key)
        for key, value in fields.items():
            table[key] = value
        stamp_provenance(table, "data", now=now)
        doc[qualified_key(module, new_va)] = table
        _save_data_doc(path, doc)
    return moved


def record_data_rows(metadata_dir: Path | str | Any, rows: list[dict[str, Any]]) -> None:
    """Write canonical data identity rows into ``rebrew-data.toml`` in one edit.

    Each row carries ``module``, ``va``, ``identity`` (``file``,
    ``kind``, and ``name``; empty values are skipped and ``name`` is
    set only when the entry has none) and ``fill`` (``type``, ``size``,
    ``section``, ``note``, written only when the entry lacks that key).  A stored
    verdict is left in place: this writer does not go through
    :func:`set_data_fields_batch`, which drops ``status`` when a definition
    field changes.  It also does not stamp ``updated_by``.  STATUS in either
    map is rejected.

    Raises:
        ValueError: The existing store cannot be parsed (it is left untouched),
            a row has no module, or a field fails validation.

    """
    if not rows:
        return

    dir_path = resolve_metadata_dir(metadata_dir)
    path = (dir_path / DATA_METADATA_FILENAME).resolve()
    with metadata_write_lock(dir_path, DATA_METADATA_FILENAME):
        doc = load_metadata_for_write(path, "data metadata", known_fields=DATA_METADATA_FIELDS)
        key_index = build_metadata_key_index(doc)
        changed = False
        for row in rows:
            module = str(row.get("module") or "")
            if not module:
                raise ValueError("data metadata writes require a non-empty module")
            va_int = as_metadata_int(row["va"])
            if va_int < 0:
                raise ValueError(f"VA must be non-negative, got {va_int:#x}")
            entry = _ensure_data_table(doc, key_index, module, va_int)
            updates: dict[str, Any] = {}
            for key, value in (row.get("identity") or {}).items():
                if key == "status":
                    raise ValueError("data registration does not write STATUS")
                if key not in _DATA_BINDING_IDENTITY:
                    raise ValueError(f"unknown data binding identity field {key!r}")
                if value and not (key == "name" and entry.get("name")):
                    stored = validate_data_field(key, value)
                    if stored:
                        updates[key] = toml_safe(stored)
            for key, value in (row.get("fill") or {}).items():
                if key == "status":
                    raise ValueError("data registration does not write STATUS")
                if key not in _DATA_BINDING_FILL:
                    raise ValueError(f"unknown data binding fill field {key!r}")
                if value in (None, "", 0):
                    continue
                if entry.get(key) not in (None, ""):
                    continue
                updates[key] = toml_safe(validate_data_field(key, value))
            for key, value in updates.items():
                if entry.get(key) != value:
                    entry[key] = value
                    changed = True
        if changed:
            _save_data_doc(path, doc)


# ---------------------------------------------------------------------------
# SourceBinding merge
# ---------------------------------------------------------------------------


def merge_into_data_binding(
    ann: SourceBinding,
    directory: Path | str | Any,
    *,
    entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> SourceBinding:
    """Overlay the stored data row onto *ann* in place and return it.

    Look up ``(ann.module, ann.va)``. If the binding and stored row have
    different nonempty names, leave the binding untouched. A declaration
    at the same VA can be an interior view or a first-field view.

    The overlay uses the row's ``name``, ``size``, ``section``, ``note``,
    ``status``, ``updated_by`` and ``updated_at`` when applicable. *ann* is a
    ``GLOBAL``, ``DATA``, ``VTABLE`` or ``STRING`` binding. *directory* is
    the metadata root, path string or config. A batch caller can supply an
    already-loaded *entries* mapping, which this function only reads.
    """
    module: str = getattr(ann, "module", None) or ""
    if not module:
        return ann
    entry = (
        entries.get((nfc_module(module), ann.va), {})
        if entries is not None
        else get_data_entry(directory, ann.va, module=module)
    )
    if not entry:
        return ann

    if name := entry.get("name"):
        # Another C declaration at the same VA can be an interior/first-field view.
        if ann.name and ann.name != name:
            return ann
        ann.name = str(name)

    if "size" in entry:
        try:
            ann.size = as_metadata_int(entry["size"])
        except (ValueError, TypeError) as exc:
            # ann.size 0 would read as unknown extent everywhere and render a
            # zero-width coverage cell. Same guard as
            # rebrew.metadata.functions.apply_metadata_entry: name entry and value.
            logger.warning(
                "rebrew-data.toml size for %s[0x%x] is not an integer (%r: %s); "
                "leaving the annotation's own size",
                getattr(ann, "module", None) or getattr(ann, "name", None) or "?",
                getattr(ann, "va", 0) or 0,
                entry["size"],
                exc,
            )

    if "section" in entry:
        ann.section = str(entry["section"])

    if "note" in entry:
        ann.note = str(entry["note"])

    if "status" in entry:
        ann.status = canonical_status(str(entry["status"]))

    if updated_by := entry.get("updated_by"):
        ann.updated_by = str(updated_by)

    if updated_at := entry.get("updated_at"):
        ann.updated_at = str(updated_at)

    return ann


#: Fields a stored data verdict was measured against. ``size``, ``type`` and
#: ``section`` bound the bytes; ``storage_kind``, ``backing`` and
#: ``link_symbol`` place them (an alias follows its backing object, a span its
#: section, a named symbol its link map entry). Labels, notes and edit stamps
#: change neither.
_DEFINITION_HASH_FIELDS: tuple[str, ...] = (
    "size",
    "type",
    "section",
    "storage_kind",
    "backing",
    "link_symbol",
)


def data_definition_hash(
    module: str, va: int, fields: dict[str, Any], *, arch: str = "x86_32"
) -> str:
    """Fingerprint the canonical definition without its label, note or edit stamps.

    Covers the extent fields and the placement fields.  A verdict whose
    ``definition_hash`` still matches was measured against the same extent and
    the same placement; a change to either moves the hash, so a reader that
    compares the stored hash (the binsync staleness check) sees the verdict as
    stale instead of trusting a placement the measurement never saw.
    """
    import json

    definition = {
        "module": module,
        "va": va,
        "arch": arch,
        **{field: fields.get(field, "") for field in _DEFINITION_HASH_FIELDS},
    }
    return hashlib.sha256(json.dumps(definition, sort_keys=True).encode("utf-8")).hexdigest()


_SAVE_DATA_ORDER: tuple[str, ...] = ("file", "name", "kind", "type", "size", "section", "status")
_SAVE_DATA_ORDER_SET: frozenset[str] = frozenset(_SAVE_DATA_ORDER)


def _render_data_toml(
    data: dict[tuple[str, int], dict[str, Any]],
    existing: dict[str, Any] | None,
) -> str | None:
    """Fast format-2 TOML renderer for scalar-only data rows; None falls back to tomlkit."""
    from json.encoder import encode_basestring

    index = build_metadata_key_index(existing) if existing is not None else None
    lines: list[str] = ["format = 2\n"]
    append = lines.append
    order = _SAVE_DATA_ORDER
    order_set = _SAVE_DATA_ORDER_SET
    for module, va_int in sorted(data):
        entry = data[module, va_int]
        if not entry:
            continue
        key = (
            resolve_metadata_key(existing, module, va_int, index=index)
            if existing is not None
            else qualified_key(module, va_int)
        )
        append(f"\n[{encode_basestring(key)}]\n")
        for field in order:
            if field in entry:
                val = entry[field]
                t = type(val)
                if t is str:
                    append(f"{field} = {encode_basestring(val)}\n")
                elif t is int:
                    append(f"{field} = {val}\n")
                elif t is bool:
                    append(f"{field} = {'true' if val else 'false'}\n")
                else:
                    return None
        for field, val in entry.items():
            if field in order_set:
                continue
            t = type(val)
            if t is str:
                append(f"{field} = {encode_basestring(val)}\n")
            elif t is int:
                append(f"{field} = {val}\n")
            elif t is bool:
                append(f"{field} = {'true' if val else 'false'}\n")
            else:
                return None
    return "".join(lines)


def save_data_metadata(
    directory: Path, rows: dict[tuple[str, int], dict[str, Any]], *, expected_hash: str | None
) -> None:
    """Write reviewed complete data rows, replacing the store's row set.

    *rows* must carry every field a row should keep; the existing store is read
    only to preserve key spellings, so an omitted row or field is dropped.
    """

    from rebrew.metadata.document import build_metadata_doc
    from rebrew.metadata.storage import TomlStore

    validated = {
        key: {field: validate_data_field(field, value) for field, value in row.items()}
        for key, row in rows.items()
    }
    path = directory / DATA_METADATA_FILENAME
    with metadata_write_lock(directory, DATA_METADATA_FILENAME):
        store = metadata_store(path)
        current = store.digest()
        if current != expected_hash:
            raise ValueError(f"{path} changed since its rows were reviewed")
        existing = (
            load_metadata_for_write(path, "data metadata", known_fields=DATA_METADATA_FIELDS)
            if current is not None
            else None
        )
        if type(store) is TomlStore:
            rendered = _render_data_toml(validated, existing)
            if rendered is not None:
                store.write_text(rendered, "metadata")
                invalidate_data_cache_for(path)
                return
        doc = build_metadata_doc(
            validated,
            _SAVE_DATA_ORDER,
            existing=existing,
        )
        store.write(doc, "metadata")
        invalidate_data_cache_for(path)
