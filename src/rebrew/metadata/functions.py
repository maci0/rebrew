"""Locked format-3 function identity, state, provenance and verification store.

All fields belong in ``rebrew-functions.toml`` at ``cfg.metadata_dir``.
Source comments carry only optional declaration-bound ``ADDRESS`` anchors.
Granular writes validate under the write lock. ``rebrew test`` and
``rebrew verify`` record byte verdicts. ``rebrew prove`` records semantic
equivalence as ``PROVEN``. STATUS writes use the promotion policy unless
the caller passes ``force=True``. :func:`save_metadata` replaces qualified
rows and keeps the existing ``source`` table.
"""

from __future__ import annotations

import logging
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from typing import TYPE_CHECKING, Any
lazy import copy
lazy import math
lazy import os
lazy import typing
lazy import unicodedata
lazy from collections.abc import Callable, Mapping
lazy from datetime import UTC, datetime
lazy from pathlib import Path

lazy import tomlkit

from rebrew.errors import RebrewError
from rebrew.metadata.document import (
    SHARED_METADATA_FIELD_TYPES,
    resolve_metadata_dir,
)
lazy from rebrew.config import METADATA_FILENAME
lazy from rebrew.metadata.document import (
    FUNCTION_FORMAT_VERSION,
    MetadataDocCache,
    MetadataDocFingerprint,
    build_metadata_doc,
    build_metadata_key_index,
    clear_metadata_doc_cache,
    delete_metadata_entries,
    load_metadata_doc,
    load_metadata_for_write,
    nfc_module,
    parse_stamp,
    pop_metadata_doc_cache,
    resolve_metadata_key,
    resolved_store_path,
    stamp_format,
    stamp_now,
)
lazy from rebrew.metadata.document import (
    UTC_ISO_FAST_MATCH as _UTC_ISO_FAST_MATCH,
)
lazy from rebrew.metadata.source_schema import validate_identity_file
lazy from rebrew.metadata.storage import (
    MetadataStore,
    metadata_store,
    metadata_stores_pinned,
    metadata_write_lock,
)
lazy from rebrew.utils import (
    clone_plain,
    parse_int_literal,
    portable_path_parts,
    posix_child,
    preset_module_key,
    resolved_path,
    toml_safe,
)
lazy from rebrew.workspace.status import (
    EARNED_STATUSES,
    INFRASTRUCTURE_STATUSES,
    KNOWN_STATUSES,
    STUB_PLACEHOLDER_STATUSES,
)
lazy from rebrew.workspace.status import canonical_status as workspace_canonical_status

if TYPE_CHECKING:
    from rebrew.metadata.bindings import SourceBinding

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# In-memory cache for load_metadata(), so batch operations (verify, status,
# merge) do not re-parse the same TOML. Keyed by resolved Path; invalidated by
# stat-fingerprint change or explicit clear.
# ---------------------------------------------------------------------------

_metadata_cache: MetadataDocCache = {}


def clear_metadata_cache(*, cold: bool = False) -> None:
    """Clear the in-memory metadata cache.

    Call between top-level CLI commands if running multiple in-process,
    or after writing metadata to ensure subsequent reads see fresh data.
    ``cold=True`` also deletes the on-disk parsed-document sidecars and
    drops the parsed-member memo, so the next read re-parses the TOML; a
    benchmark claiming a cold load must pass it, else it times the sidecar
    decode (or member-memo hit) a warm read wrote.
    """
    clear_metadata_doc_cache(_metadata_cache, cold=cold)


def invalidate_metadata_cache_for(path: Path) -> None:
    """Drop the in-memory doc-cache entry for *path* after a direct store write.

    Writers outside this module that replace the store through
    ``metadata_store(path).write(...)`` call this instead of relying on
    readers' stat fingerprints: the fingerprint cannot tell a same-stat
    rewrite (coarse timestamps, restored mtime) from the cached parse, and
    the pinned parsed-member/sidecar layers share that key. The pop also
    retires the on-disk sidecars for *path*. Readers key the cache on the
    absolute unlinked spelling (``resolved_store_path``); writers arrive
    with resolved spellings, so pop every spelling the readers use.
    """
    pop_metadata_doc_cache(_metadata_cache, resolved_store_path(path.parent, path.name))
    resolved = path.resolve()
    if resolved != path:
        pop_metadata_doc_cache(_metadata_cache, resolved)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Canonical TOML entry key order; unlisted fields follow in insertion order.
# Mirrors ``metadata.data._CANONICAL_ORDER``.
_CANONICAL_ORDER = [
    "size",
    "cflags",
    "toolchain",
    "status",
    "blocker",
    "blocker_delta",
    "note",
    "ghidra",
    "analysis",
    "skip",
    "globals",
    "locals",
    "comments",
    "source",
    "prove_constraints",
    "updated_by",
    "updated_at",
]

# Metadata fields: routing table for the update/delete helpers.
METADATA_FIELDS: frozenset[str]


__all__ = [
    "FUNCTION_IDENTITY_FIELDS",
    "GA_CEILING_PREFIX",
    "LIBRARY_METADATA_FILE",
    "LIBRARY_PRESET_ENTRY_POINT_GROUP",
    "METADATA_FIELDS",
    "METADATA_FIELD_TYPES",
    "METADATA_FILENAME",
    "PROVENANCE_TAGS",
    "SYNC_FIELD_RULES",
    "LibraryOverride",
    "LibraryOverrideError",
    "all_library_presets",
    "apply_library_presets",
    "apply_metadata_entry",
    "as_metadata_int",
    "canonical_status",
    "clear_answered_missing_sizes",
    "clear_identity_fields",
    "clear_library_override_cache",
    "clear_metadata_cache",
    "delete_entries_batch",
    "delete_metadata_entry",
    "find_library_override",
    "get_entry",
    "has_answered_missing_size",
    "identity_file",
    "import_status_history",
    "invalidate_metadata_cache_for",
    "is_metadata_key",
    "is_status_parked",
    "library_override_fingerprint",
    "library_presets_generation",
    "load_metadata",
    "load_status_history",
    "merge_into_binding",
    "metadata_path",
    "nearest_library_metadata_path",
    "parse_library_metadata",
    "record_function_identity",
    "record_function_rows",
    "record_verification",
    "refresh_library_presets",
    "remove_field",
    "remove_fields_batch",
    "resolve_metadata_dir",
    "save_metadata",
    "set_fields",
    "set_fields_batch",
    "should_promote_status",
    "stamp_provenance",
    "stored_file_matches",
    "update_field",
    "update_source_status",
    "update_statuses_batch",
    "validate_identity_file",
    "validate_library_document",
    "validate_metadata_field",
    "validate_provenance_table",
]


def is_metadata_key(key: str) -> bool:
    """Return True if *key* (annotation KV name, upper-case) belongs in the metadata."""
    return key.upper() in METADATA_FIELDS


def metadata_path(directory: Path | str | Any) -> Path:
    """Return the ``rebrew-functions.toml`` path for the metadata root directory.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.

    """
    return resolve_metadata_dir(directory) / METADATA_FILENAME


def load_metadata(
    directory: Path | str | Any,
    *,
    deepcopy: bool = True,
    slim: bool = False,
    omit_history: bool = False,
) -> dict[tuple[str, int], dict[str, Any]]:
    """Load ``rebrew-functions.toml`` and its ``.d/*.toml`` fragments from *directory*.

    *directory* must be the metadata root (``cfg.metadata_dir``), path string, or config.  There is
    no walk-up — the main file and drop-in directory live directly under *directory*.

    Returns a mapping of ``{(module, va_int): {field_name: value}}``.
    Returns an empty dict when the store is absent; malformed or unreadable files raise.

    Results are cached in-memory keyed by absolute path and store fingerprint.
    Call :func:`clear_metadata_cache` to force a re-read.

    When *deepcopy* is True (default), callers receive an isolated copy.
    Pass ``deepcopy=False`` only for read-only consumers that must not
    mutate the returned mapping (or any nested entry dict).

    When *slim* is True, inventory-only callers that never read
    ``verification`` or ``status_history`` may be served from the compact
    ``.slim.json`` projection sidecar unless the full table is already warm
    in memory.

    When *omit_history* is True (and *slim* is False), callers that need
    ``verification`` but never read ``binding_history`` or ``status_history``
    may be served from the on-demand ``.nohist.json`` projection sidecar
    unless the full table is already warm in memory.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        deepcopy: Isolate the returned mapping from the process cache.
        slim: Allow reading the compact projection omitting ``verification``/``status_history``.
        omit_history: Allow reading the on-demand projection omitting ``binding_history``/``status_history``.

    """
    dir_path = resolve_metadata_dir(directory)
    # Resolve for stable cache keys across relative/absolute call sites.
    # Memoized per directory spelling: a tree scan calls load_metadata per
    # source file (metadata.bindings._annotations_from_metadata) plus per
    # annotating command, and resolve lstats every component. Only a
    # mid-process symlink retarget changes the answer, and the doc cache
    # re-stats the file on every read.
    path = resolved_store_path(dir_path, METADATA_FILENAME)
    return load_metadata_doc(
        path,
        _metadata_cache,
        "metadata",
        deepcopy=deepcopy,
        known_fields=_KNOWN_METADATA_FIELDS,
        resolved=True,
        slim=slim,
        omit_history=omit_history,
    )


def save_metadata(
    directory: Path | str | Any,
    data: dict[tuple[str, int], dict[str, Any]],
    *,
    expected_hash: str | None = "",
) -> None:
    """Atomically write *data* to ``rebrew-functions.toml`` in *directory*.

    String values pass through :func:`toml_safe` first, the same gate the
    granular writers apply: a control character reaching tomlkit would
    serialize as an invalid escape and cost every entry in the file, not
    just the one carrying it.

    Args:
        directory: The directory to write into (Path, str, or ProjectConfig).
        data: Mapping of ``{(module, va_int): {field: value}}``.
        expected_hash: Require this prior SHA-256 (None means missing); empty skips the check.

    Raises:
        ValueError: The existing store cannot be parsed; it is left untouched.

    """
    dir_path = resolve_metadata_dir(directory)
    path = (dir_path / METADATA_FILENAME).resolve()
    safe = {key: {f: toml_safe(v) for f, v in entry.items()} for key, entry in data.items()}
    with metadata_write_lock(dir_path, METADATA_FILENAME):
        if expected_hash:
            current = metadata_store(path).digest()
            if current != expected_hash:
                raise ValueError(f"{path} changed since its rows were reviewed")
        existing = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        doc = build_metadata_doc(
            safe, _CANONICAL_ORDER, existing=existing, version=FUNCTION_FORMAT_VERSION
        )
        if "source" in existing:
            doc["source"] = existing["source"]
        _save_metadata_doc(path, doc)


def _save_metadata_doc(path: Path, doc: Any) -> None:
    """Stamp format, write *doc* to *path*, and drop its in-process cache entry."""
    stamp_format(doc, version=FUNCTION_FORMAT_VERSION)
    metadata_store(path).write(doc, "metadata")
    pop_metadata_doc_cache(_metadata_cache, path)


def _finish_metadata_write(path: Path, doc: Any, changed: Any) -> None:
    """Write *doc* when *changed* is truthy, otherwise still drop its cache entry."""
    if changed:
        _save_metadata_doc(path, doc)
    else:
        pop_metadata_doc_cache(_metadata_cache, path)


# ---------------------------------------------------------------------------
# Granular read/write
# ---------------------------------------------------------------------------


def get_entry(directory: Path | str | Any, va: int, module: str) -> dict[str, Any]:
    """Return metadata fields for *(module, va)* in *directory*.

    Returns an empty dict if not found.  Loads with ``deepcopy=False`` and
    deep-copies only the selected entry, isolating nested values from the
    process cache without copying the entire metadata table.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        va: Virtual address integer.
        module: Target module name (e.g. ``"SERVER"``).

    """
    entry = load_metadata(directory, deepcopy=False).get((nfc_module(module), va))
    return clone_plain(entry) if entry else {}


def _require_module(module: str) -> None:
    """Reject empty modules on metadata writes.

    A module-less key (``0xVA``) can be written but never read back —
    ``parse_metadata_key`` only accepts the qualified ``MODULE.0xVA`` form.
    The batch/status writers skip empty modules themselves; this guard
    covers the single-entry helpers that would otherwise silently write a
    key the loader drops.
    """
    if not module:
        raise ValueError("metadata writes require a non-empty module")


_SET_STATUS_ERROR = "Use update_source_status() for STATUS changes; it enforces promotion rules"
_BATCH_STATUS_ERROR = "Use update_statuses_batch() for STATUS changes"
_DELETE_STATUS_ERROR = "Cannot delete STATUS directly"


def _reject_reserved_field(key: Any, status_error: str) -> None:
    """Refuse a generic write or delete of a field with its own writer.

    *status_error* is the message for ``status``, naming the writer the
    caller's context offers instead.
    """
    if key == "similarity":
        raise ValueError("similarity is written only by test/verify evidence")
    if key in {"status_history", "binding_history", "native_identity"}:
        raise ValueError(
            "Use import_status_history() for comparison history; change_source_binding() for binding history; record_native_identity() for native identity"
        )
    if key == "status":
        raise ValueError(status_error)


METADATA_FIELD_TYPES: dict[str, type | tuple[type, ...]] = {
    "size": SHARED_METADATA_FIELD_TYPES["size"],
    "blocker_delta": (int, str),
    "cflags": str,
    "toolchain": str,
    "status": SHARED_METADATA_FIELD_TYPES["status"],
    "blocker": str,
    "note": SHARED_METADATA_FIELD_TYPES["note"],
    "ghidra": str,
    "analysis": str,
    "skip": (str, int, bool),
    "globals": (list, str),
    "locals": dict,
    "comments": dict,
    "source": str,
    "struct": str,
    "callers": str,
    "prove_constraints": dict,
    "updated_by": SHARED_METADATA_FIELD_TYPES["updated_by"],
    "updated_at": SHARED_METADATA_FIELD_TYPES["updated_at"],
    "origins": SHARED_METADATA_FIELD_TYPES["origins"],
    "verification": SHARED_METADATA_FIELD_TYPES["verification"],
    "similarity": (int, float),
    "status_history": list,
    "binding_history": list,
    "native_identity": dict,
    # Archive code sections a symbol-less LIBRARY row was tiled from
    # (``library adopt --section``): offset, size, object, section, name.
    "library_sections": list,
    # Dedup token a replayed ``source rehome`` checks: the file the row named
    # before its last rehome (see ``rebrew.source.rehoming.retarget_file``).
    "moved_from": str,
}
"""Lower-case TOML key → accepted value type(s) for :func:`update_field`.

A key absent here is rejected by :func:`update_field`; the identity fields
(``file``, ``symbol``, ``name``, ``kind``) are the exception, owned by the
identity writers instead.  ``size`` is strictly int (coerced from hex/decimal
strings); ``skip`` accepts the truthy spellings the readers understand.
"""


METADATA_FIELDS = frozenset(key.upper() for key in METADATA_FIELD_TYPES)
_LOWER_METADATA_FIELDS = frozenset(METADATA_FIELD_TYPES)
#: Pre-sorted spellings for error messages: validate_*_field runs per field
#: in batch writers, so re-sorting the constant on every rejection re-sorts
#: O(F log F) to build one message. Derived once at import.
_SORTED_METADATA_FIELDS: list[str] = sorted(METADATA_FIELDS)
_SORTED_KNOWN_STATUSES: list[str] = sorted(KNOWN_STATUSES)

#: Native integration fields: (local attribute, direction). STATUS is absent.
SYNC_FIELD_RULES: dict[str, dict[str, tuple[str, str]]] = {
    "function": {
        "name": ("symbol", "both"),
        "prototype": ("prototype", "both"),
        "size": ("size", "push"),
        "note": ("note", "both"),
        "ghidra": ("ghidra", "both"),
        "stack_vars": ("locals", "both"),
        "comments": ("comments", "both"),
    },
    "struct": {"definition": ("definition", "both")},
    "enum": {"definition": ("definition", "both")},
    "typedef": {"definition": ("definition", "both")},
    "global": {
        "name": ("name", "both"),
        "type": ("type", "both"),
        "size": ("size", "both"),
    },
}


# ``SYNC_FIELD_RULES`` is mutated live by plugins/tests; caching its flattening
# at import would pin import-time rules and race mutation. Derive per call.
_VERIF_COUNT_FIELDS: tuple[str, ...] = (
    "aligned_pairs",
    "target_instructions",
    "candidate_instructions",
    "hunks",
)
_MISSING: Any = object()
_VERIF_NON_STR: frozenset[str] = frozenset({"similarity", *_VERIF_COUNT_FIELDS})
_VERIF_WRITERS: frozenset[str] = frozenset({"test", "verify"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
_HEX64_MATCH = _HEX64_RE.match
_ALL_VERIF_STATUSES: frozenset[str] | None = None
_ALL_VERIF_STATUSES_LOCK = threading.Lock()
_METADATA_FIELDS_LOWER: frozenset[str] = frozenset(f.lower() for f in METADATA_FIELDS)


def validate_provenance_table(key: str, value: Any) -> Any:
    """Validate durable evidence or per-field external origins at the write boundary."""
    global _ALL_VERIF_STATUSES
    if not isinstance(value, dict):
        raise ValueError(f"{key} must be a table")
    if key == "origins":
        rule_tables = tuple(SYNC_FIELD_RULES.values())
        for field, origin in value.items():
            if not isinstance(field, str) or not any(field in rules for rules in rule_tables):
                raise ValueError(f"unknown origin field {field!r}")
            if not isinstance(origin, dict):
                raise ValueError(f"origin for {field!r} must contain string facts")
            for k, v in origin.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ValueError(f"origin for {field!r} must contain string facts")
    elif key == "verification":
        get = value.get
        missing = _MISSING
        raw_status = get("status", missing)
        writer = get("writer", missing)
        input_hash = get("input_hash", missing)
        if not (
            isinstance(raw_status, str) and isinstance(writer, str) and isinstance(input_hash, str)
        ):
            raise ValueError("verification requires string status, writer and input_hash")
        if _HEX64_MATCH(input_hash) is None:
            raise ValueError("verification input_hash must be a SHA256 digest")
        if writer not in _VERIF_WRITERS:
            raise ValueError("verification evidence is produced only by test/verify")
        # Publish and load under the lock: an unlocked warm-path load can
        # observe the frozenset reference before its body is visible under
        # free-threading (same barrier rule as BinaryInfo.data).
        with _ALL_VERIF_STATUSES_LOCK:
            if _ALL_VERIF_STATUSES is None:
                from rebrew.metadata.data import DATA_STATUSES

                _ALL_VERIF_STATUSES = KNOWN_STATUSES | DATA_STATUSES
            all_statuses = _ALL_VERIF_STATUSES
        if raw_status in all_statuses:
            evidence_status = raw_status
        else:
            evidence_status = workspace_canonical_status(raw_status)
            if not evidence_status:
                raise ValueError("verification requires a non-empty status")
            if evidence_status not in all_statuses:
                raise ValueError(
                    f"unknown verification STATUS {evidence_status!r} "
                    f"(expected one of {', '.join(sorted(all_statuses))})"
                )
        non_str = _VERIF_NON_STR
        norm_measured_at: str | None = None
        for k, v in value.items():
            if k in non_str:
                if k == "similarity":
                    if not ((type(v) is float or type(v) is int) and 0.0 <= v <= 100.0):
                        validate_metadata_field("similarity", v)
                elif isinstance(v, bool) or not isinstance(v, int) or v < 0:
                    raise ValueError(f"verification {k} must be a non-negative int")
            elif isinstance(v, str):
                if k == "linked_image":
                    if not portable_path_parts(v):
                        raise ValueError(
                            "verification linked_image must be a path inside the project"
                        )
                elif k == "measured_at" and _UTC_ISO_FAST_MATCH(v) is None:
                    # Readers compare stamps as text, where a zone-less or offset
                    # spelling names another instant (or none): store only aware
                    # stamps, normalized to UTC like status_history changed_at.
                    stamp = parse_stamp(v, field="verification measured_at")
                    norm_measured_at = stamp.astimezone(UTC).isoformat()
            else:
                raise ValueError("verification requires string status, writer and input_hash")
        if evidence_status != raw_status or norm_measured_at is not None:
            value = dict(value)
            if evidence_status != raw_status:
                value["status"] = evidence_status
            if norm_measured_at is not None:
                value["measured_at"] = norm_measured_at
    return value


def record_verification(
    entry: dict[str, Any], evidence: dict[str, Any], *, now: datetime | None = None
) -> bool:
    """Store changed measurement evidence without changing the ordinary edit stamp.

    An identical verdict and input digest preserves measured_at, avoiding churn
    on repeated checks. Input changes remain distinguishable even at the same status.
    """
    evidence = dict(validate_provenance_table("verification", evidence))
    old = entry.get("verification") or {}
    comparable = {k: v for k, v in old.items() if k != "measured_at"}
    evidence.pop("measured_at", None)
    similarity = evidence.get("similarity")
    similarity_changed = entry.get("similarity") != similarity
    if similarity is None:
        entry.pop("similarity", None)
    else:
        entry["similarity"] = similarity
    if comparable == evidence:
        return similarity_changed
    evidence["measured_at"] = stamp_now(now, timespec="seconds")
    entry["verification"] = evidence
    return True


def validate_metadata_field(key: str, value: Any, *, validate_only: bool = False) -> Any:
    """Validate *value* for lower-case TOML *key*; return the value to store.

    Raises :class:`ValueError` on an unknown key or a wrongly-typed value.
    ``size`` accepts hex/decimal string spellings (``"0x2A"``) and coerces
    them to int; ``blocker_delta`` coerces the same way when parseable and
    passes other spellings through (the merge layer treats them as unknown).
    Callers may pass mixed-case keys; they are normalized to lower-case for
    the type table (stored keys are always lower-case).
    Pass ``validate_only=True`` for read-only linters that discard the return
    value and do not need deep copies or history normalization.
    """
    # Fast path for canonical lowercase keys; else casefold so non-ASCII
    # spellings (``ſtatus`` -> ``status``) fold.
    if key not in _METADATA_FIELDS_LOWER:
        key = key.casefold()
        if key not in _METADATA_FIELDS_LOWER:
            raise ValueError(
                f"unknown metadata field {key!r} (expected one of {', '.join(_SORTED_METADATA_FIELDS)})"
            )
    if key == "similarity":
        # Finite gate on floats only: math.isfinite raises OverflowError on
        # ints past float range, and NaN/Inf must not store as a percentage
        # (a bare ``0 <= nan <= 100`` already rejects, but spell it).
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("similarity must be a numeric percentage between 0 and 100")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError("similarity must be a numeric percentage between 0 and 100")
        if not 0 <= value <= 100:
            raise ValueError("similarity must be a numeric percentage between 0 and 100")
        return value
    if key == "status_history":
        if validate_only:
            _validate_status_history_readonly(value)
            return value
        return _merge_status_history(value, [])
    if key == "native_identity":
        from rebrew.metadata.native_identity import validate_native_identity

        return validate_native_identity(value)
    if key == "library_sections":
        if not isinstance(value, list) or not value:
            raise ValueError("library_sections must be a non-empty list")
        for piece in value:
            if (
                not isinstance(piece, dict)
                or set(piece) != {"offset", "size", "object", "section", "name"}
                or any(
                    isinstance(piece[k], bool) or not isinstance(piece[k], int) or piece[k] < 0
                    for k in ("offset", "size", "section")
                )
                or not isinstance(piece["object"], str)
                or not isinstance(piece["name"], str)
            ):
                raise ValueError(
                    "library_sections entries need int offset/size/section and str object/name"
                )
        return value
    if key == "binding_history":
        if validate_only:
            from rebrew.metadata.binding_history import validated_history

            validated_history({"binding_history": value})
            return value
        from rebrew.metadata.binding_history import validate_binding_history

        return validate_binding_history(value)
    if key == "size":
        # Same coercion as data size / as_metadata_int: accept integral
        # floats (``12.0``), reject bool and truncated ``12.9``.
        try:
            size = as_metadata_int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"size must be an int, got {value!r}") from exc
        if size < 0:
            raise ValueError(f"size must be non-negative, got {value!r}")
        return size
    if key == "status":
        if not isinstance(value, str):
            raise ValueError(f"status must be str, got {type(value).__name__}")
        if not value or value in KNOWN_STATUSES:
            return value
        # Persisted STATUS is upper-case, alias-folded and in KNOWN_STATUSES
        # (the gate update_statuses_batch and validate_data_field apply), so
        # no writer persists 'exact', 'NEAR_MATCH' or a never-persisted
        # INTERNAL_ERROR/NOT_RUN that lint E004 rejects and exact-string
        # consumers miss. Empty means "no classification yet".
        canonical = workspace_canonical_status(value)
        if canonical and canonical not in KNOWN_STATUSES:
            raise ValueError(
                f"unknown STATUS {canonical!r} (expected one of {', '.join(_SORTED_KNOWN_STATUSES)})"
            )
        return canonical
    if key == "blocker_delta":
        # A byte delta is a magnitude (as ``rebrew blocker set --delta``
        # enforces): a negative renders as a ``-5B diff`` quick-win in
        # batch/todo and clamps to 0 only in coverage. Refuse bool
        # (``True`` would store as a 1-byte delta) and truncated floats;
        # non-numeric strings stay strings (``blocker_delta`` is int|str).
        if type(value) is str:
            try:
                parsed = parse_int_literal(value.strip())
            except ValueError:
                return value
            if parsed < 0:
                raise ValueError(f"blocker_delta must be non-negative, got {value!r}")
            return parsed
        try:
            parsed = as_metadata_int(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"blocker_delta must be an int, got {value!r}") from exc
        if parsed < 0:
            raise ValueError(f"blocker_delta must be non-negative, got {value!r}")
        return parsed
    if key in {"origins", "verification"}:
        return validate_provenance_table(key, value)
    if key == "updated_at":
        if not isinstance(value, str):
            raise ValueError(f"updated_at must be str, got {type(value).__name__}")
        if not value.strip():
            return value
        # The provenance pair needs an aware UTC instant; zone-less or
        # non-UTC spellings would sort and display as another instant.
        stamp = parse_stamp(value, field="updated_at")
        return stamp.astimezone(UTC).isoformat()
    want = METADATA_FIELD_TYPES.get(key)
    if want is not None and not isinstance(value, want):
        raise ValueError(f"{key} must be {want}, got {type(value).__name__}")
    return value


def _ensure_entry_table(
    doc_dict: dict[str, Any],
    module: str,
    va: int,
    key_index: dict[tuple[str, int], str] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Resolve and return (toml_key, entry) for (module, va), creating table if missing."""
    norm_module = nfc_module(module)
    toml_key = resolve_metadata_key(doc_dict, norm_module, va, index=key_index)
    if toml_key not in doc_dict:
        doc_dict[toml_key] = tomlkit.table()
        if key_index is not None:
            key_index[norm_module, va] = toml_key
    elif not isinstance(doc_dict[toml_key], dict):
        # Same predicate as the loader's unusable-entry skip and
        # ``set_data_field``'s guard: a scalar (or AoT) cannot hold fields
        # and indexing it raises a bare TypeError from the CLI. Fail loud
        # rather than corrupt or discard it.
        raise ValueError(
            f"metadata entry {toml_key!r} is not a table "
            f"({type(doc_dict[toml_key]).__name__}); repair or remove it first"
        )
    return toml_key, typing.cast("dict[str, Any]", doc_dict[toml_key])


def _drop_answered_missing_size(entry: Any) -> bool:
    """Remove a ``MISSING_SIZE`` status from a row that has a size.

    The status says that no size was recorded. A LIBRARY row has no body to
    compile, so no later verdict would replace it.
    """
    if not has_answered_missing_size(entry):
        return False
    del entry["status"]
    return True


def has_answered_missing_size(entry: Mapping[str, Any]) -> bool:
    """Whether a row keeps ``MISSING_SIZE`` next to a positive size."""
    size = entry.get("size")
    return (
        isinstance(size, int)  # tomlkit's Integer in a document loaded for writing
        and not isinstance(size, bool)
        and size > 0
        and canonical_status(str(entry.get("status", ""))) == "MISSING_SIZE"
    )


def clear_answered_missing_sizes(
    metadata_dir: Path | str | Any, module: str, *, dry_run: bool = False
) -> int:
    """Remove ``MISSING_SIZE`` from each row of *module* that has a size.

    One read-modify-write; returns the number of rows changed, or that a
    *dry_run* would change.
    """
    metadata_dir = resolve_metadata_dir(metadata_dir)
    module_key = preset_module_key(module)
    rows = [
        key
        for key, entry in load_metadata(metadata_dir, deepcopy=False, slim=True).items()
        if preset_module_key(key[0]) == module_key and has_answered_missing_size(entry)
    ]
    if dry_run or not rows:
        return len(rows)
    path = (metadata_dir / METADATA_FILENAME).resolve()
    changed = 0
    with metadata_write_lock(metadata_dir, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        key_index = build_metadata_key_index(doc)
        for owner, va in rows:
            if (owner, va) not in key_index:
                continue  # deleted since the read above
            _, entry = _ensure_entry_table(doc, owner, va, key_index)
            if _drop_answered_missing_size(entry):
                stamp_provenance(entry, "fix-sizes")
                changed += 1
        if changed:
            _finish_metadata_write(path, doc, changed)
    return changed


def _set_field(
    directory: Path | str | Any,
    va: int,
    key: str,
    value: Any,
    module: str,
    *,
    updated_by: str = "",
    now: datetime | None = None,
) -> bool:
    """Set one field for *(module, va)* in the metadata.  **Private** — use
    :func:`update_field` or :func:`update_source_status` instead.

    Updates the owning file, or the main TOML for a new record. No walk-up.
    Uses in-place ``tomlkit`` editing to preserve formatting and comments.

    *updated_by* stamps the row's ``updated_by`` / ``updated_at`` pair in the
    same write, so a BLOCKER or NOTE edit names the tool that made it instead
    of leaving the last STATUS writer's tag standing.  *now* fixes that pair's
    instant (see :func:`stamp_provenance`).

    Returns ``True`` when the store changed, ``False`` when the value was
    already current (no rewrite).
    """
    _require_module(module)
    dir_path = resolve_metadata_dir(directory)
    path = (dir_path / METADATA_FILENAME).resolve()

    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        _, entry = _ensure_entry_table(doc, module, va)

        # Same-value short-circuit (as set_fields / update_statuses_batch): a
        # retry must not rewrite the TOML.
        safe = toml_safe(value)
        if isinstance(entry, dict) and entry.get(key) == safe:
            return False

        entry[key] = safe
        _drop_answered_missing_size(entry)
        if updated_by:
            stamp_provenance(entry, updated_by, now=now)
        _save_metadata_doc(path, doc)
        return True


#: Provenance tags writers stamp into `UPDATED_BY`, one per tool writing a
#: canonical store (free-form strings would need grepping and make typos look
#: like new tools). ``rebrew lint`` reports others (W031) and writers reject
#: them, so no tool stamps what its own lint flags.
#: ``tests/test_provenance_tags.py`` pins the set against the stamping writers.
PROVENANCE_TAGS: frozenset[str] = frozenset(
    {
        "binsync-import",
        "blocker",
        "cross-import",
        "data",
        "diff",
        "document-unmatched",
        "fix-sizes",
        "import-splat",
        "inline-strings",
        "intake",
        "lint",
        "match",
        "near-diag",
        "prove",
        "rehome",
        "rename",
        "skeleton",
        "test",
        "verify",
    }
)
_SORTED_PROVENANCE_TAGS: list[str] = sorted(PROVENANCE_TAGS)


def stamp_provenance(
    entry: dict[str, Any], updated_by: str, *, now: datetime | None = None
) -> None:
    """Record *updated_by* plus a UTC ``updated_at`` on an open entry table.

    Shared by :func:`update_field`, :func:`update_statuses_batch` and the
    data store's writers to validate the tag and format the timestamp.

    *now* fixes the instant the stamp records.  A replay that drives the same
    writes from a seed passes the same instant, so the store lands the same
    bytes; left unset it reads the wall clock.
    """
    if updated_by not in PROVENANCE_TAGS:
        raise ValueError(f"Unknown provenance tag {updated_by!r}")
    entry["updated_by"] = updated_by
    entry["updated_at"] = stamp_now(now, timespec="seconds")


def set_fields(
    directory: Path | str | Any,
    va: int,
    fields: dict[str, Any],
    module: str,
    *,
    updated_by: str = "",
    now: datetime | None = None,
) -> None:
    """Write several fields for *(module, va)* in a single read-modify-write.

    Batches what would otherwise be N full TOML rewrites.  Skips fields whose
    value is unchanged.  Prefer :func:`update_field` for one key, or
    :func:`update_source_status` for STATUS; use this when several non-STATUS
    fields must land in one atomic write (e.g. ``blocker`` + ``blocker_delta``).
    *updated_by* stamps the provenance pair in that same write, as in
    :func:`update_field`; *now* fixes that pair's instant.
    """
    if not fields:
        return
    _require_module(module)
    dir_path = resolve_metadata_dir(directory)
    path = (dir_path / METADATA_FILENAME).resolve()

    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        _, entry = _ensure_entry_table(doc, module, va)

        changed = False
        for key, value in fields.items():
            key = key.casefold()
            _reject_reserved_field(key, _SET_STATUS_ERROR)
            safe = toml_safe(validate_metadata_field(key, value))
            if entry.get(key) != safe:
                entry[key] = safe
                changed = True
        if changed:
            _drop_answered_missing_size(entry)
            if updated_by:
                stamp_provenance(entry, updated_by, now=now)
            _save_metadata_doc(path, doc)


def set_fields_batch(
    metadata_dir: Path | str | Any,
    updates: list[dict[str, Any]],
    *,
    now: datetime | None = None,
) -> int:
    """Set fields for many ``(module, va)`` entries in ONE TOML read-modify-write.

    Avoids a full tomlkit parse + dumps + atomic write under the global
    lock per entry, while keeping per-field idempotency.
    Rejects ``status`` (use :func:`update_statuses_batch`, which enforces
    promotion rules).  An update's optional ``updated_by`` stamps the row's
    provenance pair via :func:`stamp_provenance` in the same write, but only
    for a row whose fields actually changed; it must be a member of
    :data:`PROVENANCE_TAGS`, so a writer cannot invent a tag that ``rebrew lint``
    would then report against.  Returns the number of entries whose fields
    changed.  *now* fixes the instant the stamp records, so a replay driven
    from a seed lands the same bytes.

    An update with no fields is a no-op: creating an entry for it would leave
    a bare table holding nothing but provenance.

    Raises :class:`ValueError` for an update missing ``module`` or ``va``, or
    naming an unknown provenance tag. A malformed update rejects the entire batch.
    """
    if not updates:
        return 0
    metadata_dir = resolve_metadata_dir(metadata_dir)
    path = (metadata_dir / METADATA_FILENAME).resolve()
    changed_entries = 0
    with metadata_write_lock(metadata_dir, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        key_index = build_metadata_key_index(doc)
        for u in updates:
            module = u.get("module") or ""
            if not module:
                raise ValueError(f"field update missing 'module': {u!r}")
            va = u.get("va")
            if va is None:
                raise ValueError(f"field update for {module!r} missing 'va': {u!r}")
            # as_metadata_int: bare int() truncates 0x401000.9 and turns True
            # into VA 1, inventing a wrong stored address.
            va_int = as_metadata_int(va)
            if va_int < 0:
                raise ValueError(f"VA must be non-negative, got {va_int:#x}")
            fields = u.get("fields") or {}
            if not fields:
                continue
            tag = str(u.get("updated_by") or "")
            if tag and tag not in PROVENANCE_TAGS:
                raise ValueError(
                    f"field update for {module!r} 0x{va_int:x} names unknown "
                    f"provenance tag {tag!r}, not one of {', '.join(_SORTED_PROVENANCE_TAGS)}"
                )
            _, entry = _ensure_entry_table(doc, module, va_int, key_index)
            changed = False
            for key, value in fields.items():
                key = key.casefold()
                _reject_reserved_field(key, _BATCH_STATUS_ERROR)
                safe = toml_safe(validate_metadata_field(key, value))
                if entry.get(key) != safe:
                    entry[key] = safe
                    changed = True
            if not changed:
                continue
            _drop_answered_missing_size(entry)
            if tag:
                stamp_provenance(entry, tag, now=now)
            changed_entries += 1
        _finish_metadata_write(path, doc, changed_entries)
    return changed_entries


#: Canonical function identity keys, registered from explicit rows or address anchors.
#: Kept outside :data:`METADATA_FIELDS`; explicit identity writers own them.
FUNCTION_IDENTITY_FIELDS: tuple[str, ...] = ("file", "symbol", "name", "kind")

#: Every upper-case key a hand-written ``rebrew-functions.toml`` entry may
#: carry. The reader reports others as unread instead of dropping them
#: (:func:`rebrew.metadata.document.parse_metadata_doc`), else a typo'd
#: ``CFLAGSS`` would compile with undeclared flags.
_KNOWN_METADATA_FIELDS: frozenset[str] = METADATA_FIELDS | {
    f.upper() for f in FUNCTION_IDENTITY_FIELDS
}


# History is comparison-owned evidence, deliberately absent from generic setters.
_HISTORY_RETENTION = 10000
#: The same (old, new, updated_by) triple within this window is one transition
#: replayed by a retry/flap; outside it, a return to an earlier status is new.
_HISTORY_REPLAY_WINDOW_SECONDS = 300


_HISTORY_EVENT_KEYS: frozenset[str] = frozenset(
    {"old_status", "new_status", "changed_at", "updated_by"}
)
_HISTORY_STATUSES: frozenset[str] = KNOWN_STATUSES | {"UNKNOWN"}


def _check_status_history_row(row: Any) -> tuple[str, str, str, str]:
    if not isinstance(row, dict) or row.keys() != _HISTORY_EVENT_KEYS:
        raise ValueError(
            "status history requires old_status, new_status, changed_at and updated_by"
        )
    old_s, new_s, changed_at, updated_by = (
        row["old_status"],
        row["new_status"],
        row["changed_at"],
        row["updated_by"],
    )
    if (
        not isinstance(old_s, str)
        or not isinstance(new_s, str)
        or not isinstance(changed_at, str)
        or not isinstance(updated_by, str)
    ):
        raise ValueError("status history facts must be strings")
    if old_s and old_s not in _HISTORY_STATUSES:
        raise ValueError(f"unknown history status {old_s!r}")
    if new_s and new_s not in _HISTORY_STATUSES:
        raise ValueError(f"unknown history status {new_s!r}")
    return old_s, new_s, changed_at, updated_by


def _validate_status_history_readonly(value: Any) -> None:
    """Validate *value* as a status_history list without copying, sorting, or formatting."""
    if not isinstance(value, list):
        raise ValueError("status_history must be an array")
    for row in value:
        _old_s, _new_s, changed_at, _updated_by = _check_status_history_row(row)
        if _UTC_ISO_FAST_MATCH(changed_at) is None:
            parse_stamp(changed_at, field="status history changed_at")


@lru_cache(maxsize=16_384)
def _utc_history_stamp(changed_at: str) -> str:
    """*changed_at* in UTC; the functions of one verify run share a stamp."""
    return parse_stamp(changed_at, field="status history changed_at").astimezone(UTC).isoformat()


def _history_event(row: Any) -> dict[str, str]:
    old_s, new_s, changed_at, updated_by = _check_status_history_row(row)
    return {
        "old_status": old_s or "UNKNOWN",
        "new_status": new_s or "UNKNOWN",
        "changed_at": _utc_history_stamp(changed_at),
        "updated_by": updated_by,
    }


def _merge_status_history(
    old: Any, new: list[dict[str, str]], *, replay_window: bool = True
) -> list[dict[str, str]]:
    if not isinstance(old, list):
        raise ValueError("status_history must be an array")
    events = [_history_event(row) for row in [*old, *new]]
    # Exact dedup, then (for live writers) replay-window dedup: a transition
    # repeated with a fresh stamp (crash-retry / flap) is one event. Keep the
    # earliest stamp so the merged row is stable across replays. Snapshot
    # import passes replay_window=False: its stamps are the evidence, so a
    # near-duplicate row must land verbatim or be an exact duplicate, never
    # silently dropped while the import still reports a change.
    unique: dict[tuple[tuple[str, str], ...], dict[str, str]] = {}
    for row in events:
        key = tuple(sorted(row.items()))
        if key not in unique:
            unique[key] = row
    # Dedup keys double as tiebreak; no tuple(sorted(row.items())) per compare.
    deduped = [
        row
        for _key, row in sorted(unique.items(), key=lambda item: (item[1]["changed_at"], item[0]))
    ]
    if not replay_window:
        return deduped[-_HISTORY_RETENTION:]
    merged: list[dict[str, str]] = []
    last_seen: dict[tuple[str, str, str], datetime] = {}
    for row in deduped:
        triple = (row["old_status"], row["new_status"], row["updated_by"])
        moment = datetime.fromisoformat(row["changed_at"])
        prev_moment = last_seen.get(triple)
        if (
            prev_moment is not None
            and 0 <= (moment - prev_moment).total_seconds() <= _HISTORY_REPLAY_WINDOW_SECONDS
        ):
            continue
        last_seen[triple] = moment
        merged.append(row)
    return merged[-_HISTORY_RETENTION:]


def load_status_history(directory: Path | str | Any, module: str) -> list[dict[str, Any]]:
    """Read durable comparison transitions, including retired source identities."""
    module = nfc_module(module)
    rows: list[dict[str, Any]] = []
    for (owner, va), entry in load_metadata(directory, deepcopy=False).items():
        if owner != module:
            continue
        # Most rows have no history; skip the empty merge (validate+dedup+sort)
        # that used to run once per function in the module. Only None/[] are
        # empty: other falsy non-lists must still reach _merge_status_history
        # so corrupt stores raise instead of vanishing.
        history = entry.get("status_history")
        if history is None or history == []:
            continue
        for event in _merge_status_history(history, [], replay_window=False):
            rows.append({"va": va, **event})
    return sorted(rows, key=lambda row: (row["changed_at"], row["va"]))


def import_status_history(
    directory: Path | str | Any, module: str, rows: list[dict[str, Any]], *, dry_run: bool = False
) -> int:
    """Import reviewed snapshot history without changing identity, STATUS or provenance.

    The complete batch is validated before publication; repeating an import is
    idempotent. Historical rows without source bindings remain evidence only.
    """
    _require_module(module)
    prepared: dict[int, list[dict[str, str]]] = {}
    for row in rows:
        if (
            not isinstance(row, dict)
            or isinstance(row.get("va"), bool)
            or not isinstance(row.get("va"), int)
            or row["va"] < 0
        ):
            raise ValueError("history row requires a nonnegative integer va")
        prepared.setdefault(row["va"], []).append(
            _history_event({k: v for k, v in row.items() if k != "va"})
        )
    if not prepared:
        return 0
    if dry_run:
        stored = load_metadata(directory, deepcopy=False)
        module = nfc_module(module)
        return sum(
            _merge_status_history(
                old := stored.get((module, va), {}).get("status_history", []),
                events,
                replay_window=False,
            )
            != old
            for va, events in prepared.items()
        )
    root = resolve_metadata_dir(directory)
    path = (root / METADATA_FILENAME).resolve()
    changed = 0
    with metadata_write_lock(root, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        index = build_metadata_key_index(doc)
        for va, events in prepared.items():
            _, entry = _ensure_entry_table(doc, module, va, index)
            old = entry.get("status_history", [])
            merged = _merge_status_history(old, events, replay_window=False)
            if old != merged:
                entry["status_history"] = merged
                changed += 1
        if changed and not dry_run:
            _save_metadata_doc(path, doc)
    return changed


def _identity_updates(
    entry: dict[str, Any],
    identity: Any,
    *,
    overwrite_name: bool,
) -> dict[str, Any]:
    """Identity keys to write, using :func:`record_function_rows`' rules.

    Empty values are skipped. ``name`` is left alone when the row already has
    one, unless ``overwrite_name``. A retired binding is not rewritten here.
    """
    if not identity:
        return {}
    from rebrew.metadata.binding_history import retired_binding

    if retired_binding(entry):
        raise ValueError("retired source bindings require an explicit reviewed rebind")
    updates: dict[str, Any] = {}
    for key, value in identity.items():
        if key not in FUNCTION_IDENTITY_FIELDS:
            raise ValueError(f"unknown function identity field {key!r}")
        if value and not (key == "name" and entry.get("name") and not overwrite_name):
            stored = validate_identity_file(str(value)) if key == "file" else str(value)
            if stored:
                updates[key] = toml_safe(stored)
    return updates


def record_function_rows(
    metadata_dir: Path | str | Any,
    rows: list[dict[str, Any]],
    *,
    overwrite_name: bool = False,
    updated_by: str = "",
) -> None:
    """Write canonical identity and field rows into ``rebrew-functions.toml`` in one edit.

    Each row carries ``module``, ``va``, ``identity`` (keys from
    :data:`FUNCTION_IDENTITY_FIELDS`; empty values are skipped and ``name`` is
    only set when absent unless an explicit rename sets ``overwrite_name``)
    and ``fields`` (metadata fields validated like
    :func:`set_fields`; STATUS is rejected).  The document is edited in place,
    so comments and entries the loader skips survive.

    Raises:
        ValueError: The existing store cannot be parsed (it is left untouched),
            a row has no module, or a field fails validation.

    """
    if not rows:
        return
    if updated_by and updated_by not in PROVENANCE_TAGS:
        raise ValueError(f"Unknown provenance tag {updated_by!r}")
    dir_path = resolve_metadata_dir(metadata_dir)
    path = (dir_path / METADATA_FILENAME).resolve()
    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        key_index = build_metadata_key_index(doc)
        changed = False
        for row in rows:
            module = str(row.get("module") or "")
            _require_module(module)
            # as_metadata_int: bare int() truncates a float VA and turns True
            # into address 1 on identity registration.
            va_int = as_metadata_int(row["va"])
            if va_int < 0:
                raise ValueError(f"VA must be non-negative, got {va_int:#x}")
            _, entry = _ensure_entry_table(doc, module, va_int, key_index)
            updates: dict[str, Any] = {}
            for key, value in (row.get("fields") or {}).items():
                key = key.casefold()
                _reject_reserved_field(key, _BATCH_STATUS_ERROR)
                updates[key] = toml_safe(validate_metadata_field(key, value))
            updates.update(
                _identity_updates(entry, row.get("identity"), overwrite_name=overwrite_name)
            )
            row_changed = False
            for key, value in updates.items():
                if entry.get(key) != value:
                    entry[key] = value
                    changed = True
                    row_changed = True
            if updated_by and row_changed:
                stamp_provenance(entry, updated_by)
        _finish_metadata_write(path, doc, changed)


def identity_file(filepath: Path | str, metadata_dir: Path | str) -> str:
    """Path stored in a row's ``file`` field, relative to *metadata_dir*.

    A source outside the metadata root keeps its ``..`` prefix. A path that
    only leaves the root lexically, because one side reaches the checkout
    through a symlink, is compared resolved.
    """
    child = posix_child(os.fspath(filepath), os.fspath(metadata_dir))
    if (
        child is not None
        and ".." not in child
        and "//" not in child
        and not child.startswith(("/", "./"))
        and "/./" not in child
        and not child.endswith(("/", "/."))
    ):
        rel_str = child or "."
        return rel_str if rel_str.isascii() else unicodedata.normalize("NFC", rel_str)
    rel = Path(os.path.relpath(filepath, metadata_dir))
    if rel.parts[:1] == ("..",):
        # resolved_path memoizes per-row resolves for sources outside the
        # metadata root.
        resolved = Path(
            os.path.relpath(resolved_path(Path(filepath)), resolved_path(Path(metadata_dir)))
        )
        if resolved.parts[:1] != ("..",):
            res_str = resolved.as_posix()
            return res_str if res_str.isascii() else unicodedata.normalize("NFC", res_str)
    # NFC: NFD names from a decomposing volume must equal the stored NFC
    # spelling (validate_identity_file; see stored_file_matches).
    rel_str = rel.as_posix()
    return rel_str if rel_str.isascii() else unicodedata.normalize("NFC", rel_str)


def stored_file_matches(stored: str, rel: str) -> bool:
    """True when two metadata-root-relative source identities are equal."""
    if not stored:
        return False
    left = stored.replace("\\", "/") if "\\" in stored else stored
    right = rel.replace("\\", "/") if "\\" in rel else rel
    # ASCII paths are already NFC; skip normalize on the common identity probe.
    if left.isascii() and right.isascii():
        return left == right
    return unicodedata.normalize("NFC", left) == unicodedata.normalize("NFC", right)


def record_function_identity(
    metadata_dir: Path | str | Any,
    *,
    module: str,
    va: int,
    file: str,
    kind: str,
    name: str = "",
    symbol: str = "",
    size: int = 0,
    cflags: str = "",
    source: str = "",
    updated_by: str = "",
    overwrite_name: bool = False,
) -> None:
    """Record one function's identity in ``rebrew-functions.toml``.

    ``size``, ``cflags``, and ``source`` are written only when set.  A
    ``source`` of ``naked`` records an assembly reconstruction.  STATUS
    is not written. ``overwrite_name`` replaces an existing name only for
    an explicit identity replacement; registration preserves it.
    """
    fields: dict[str, Any] = {}
    if size:
        # as_metadata_int: bare int(True)->1 and int(12.9)->12 would store a
        # wrong function size beside the identity row.
        fields["size"] = as_metadata_int(size)
        if fields["size"] < 0:
            raise ValueError(f"size must be non-negative, got {fields['size']!r}")
    if cflags:
        fields["cflags"] = cflags
    if source:
        fields["source"] = source
    # as_metadata_int: same VA gate as record_function_rows / data writers.
    va_int = as_metadata_int(va)
    if va_int < 0:
        raise ValueError(f"VA must be non-negative, got {va_int:#x}")
    record_function_rows(
        metadata_dir,
        [
            {
                "module": module,
                "va": va_int,
                "identity": {
                    "file": file,
                    "symbol": symbol,
                    "name": name,
                    "kind": kind,
                },
                "fields": fields,
            }
        ],
        updated_by=updated_by,
        overwrite_name=overwrite_name,
    )


def clear_identity_fields(
    directory: Path | str | Any,
    va: int,
    module: str,
    *keys: str,
) -> bool:
    """Remove identity keys from the ``MODULE.0xVA`` row.

    Only :data:`FUNCTION_IDENTITY_FIELDS` are accepted.  ``remove_field`` does
    not clear them.  Other metadata on the row, including a provenance stamp,
    stays.  An entry that has nothing left is removed.  Missing keys are a
    no-op.  Returns True when the store changed.
    """
    if not keys:
        return False
    wanted: list[str] = []
    for key in keys:
        if key not in FUNCTION_IDENTITY_FIELDS:
            raise ValueError(
                f"unknown function identity field {key!r} (expected one of {', '.join(FUNCTION_IDENTITY_FIELDS)})"
            )
        wanted.append(key)

    def _drop(doc_dict: dict[str, Any], toml_key: str) -> bool:
        entry = typing.cast("dict[str, Any]", doc_dict[toml_key])
        changed = False
        for key in wanted:
            if key in entry:
                del entry[key]
                changed = True
        if changed and not list(entry):
            del doc_dict[toml_key]
        return changed

    return _mutate_entry_doc(directory, va, module, _drop)


def remove_fields_batch(metadata_dir: Path | str | Any, updates: list[dict[str, Any]]) -> int:
    """Drop named fields from many ``(module, va)`` entries in one TOML rewrite.

    Sibling of :func:`set_fields_batch` for bulk deletes (``lint --fix`` W029
    dropping redundant per-function ``cflags``).  Rejects ``status`` (use
    :func:`update_statuses_batch`) and keys outside :data:`METADATA_FIELDS`,
    like :func:`remove_field`.  Returns the number of entries that lost
    at least one named field.  Missing entries / missing keys are no-ops.
    """
    if not updates:
        return 0
    dir_path = resolve_metadata_dir(metadata_dir)
    path = (dir_path / METADATA_FILENAME).resolve()
    if not metadata_store(path).exists():
        return 0
    changed_entries = 0
    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        key_index = build_metadata_key_index(doc)
        for u in updates:
            module = u.get("module") or ""
            if not module:
                continue
            va = u.get("va")
            if va is None:
                continue
            keys = u.get("keys") or ()
            if not keys:
                continue
            # as_metadata_int: bare int() would delete fields under VA 1 when
            # a bool sneaks in, or under a truncated float address.
            va_int = as_metadata_int(va)
            if va_int < 0:
                raise ValueError(f"VA must be non-negative, got {va_int:#x}")
            toml_key = resolve_metadata_key(doc, str(module), va_int, index=key_index)
            if toml_key not in doc:
                continue
            entry = typing.cast("dict[str, Any]", doc[toml_key])
            changed = False
            for key in keys:
                key = key.casefold() if isinstance(key, str) else key
                _reject_reserved_field(key, _DELETE_STATUS_ERROR)
                if not isinstance(key, str) or key.upper() not in METADATA_FIELDS:
                    raise ValueError(
                        f"unknown metadata field {key!r} (expected one of {', '.join(_SORTED_METADATA_FIELDS)})"
                    )
                if key in entry:
                    del entry[key]
                    changed = True
            if changed:
                changed_entries += 1
        _finish_metadata_write(path, doc, changed_entries)
    return changed_entries


def delete_entries_batch(metadata_dir: Path | str | Any, targets: list[tuple[str, int]]) -> int:
    """Drop whole ``(module, va)`` entries in one TOML rewrite.

    Sibling of :func:`remove_fields_batch` for bulk entry deletes (orphan
    pruning: metadata blocks whose VA has no source annotation).  Returns the
    number of entries removed.  Missing entries are no-ops.  Only touches the
    metadata file — never a source file.
    """
    if not targets:
        return 0
    dir_path = resolve_metadata_dir(metadata_dir)
    path = (dir_path / METADATA_FILENAME).resolve()
    if not metadata_store(path).exists():
        return 0
    # Validate all targets before deleting any entry.
    for module, va in targets:
        if not module:
            raise ValueError(f"entry delete missing module: {(module, va)!r}")
    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        removed = delete_metadata_entries(doc, targets)
        _finish_metadata_write(path, doc, removed)
    return removed


def _mutate_entry_doc(
    directory: Path | str | Any,
    va: int,
    module: str,
    mutate: Callable[[dict[str, Any], str], bool],
) -> bool:
    """Apply *mutate* to the entry for *(module, va)*.

    Opens ``directory / rebrew-functions.toml`` under the metadata write lock,
    hands the parsed document and the qualified key to *mutate*, and writes
    the document back only when *mutate* returns True.  No walk-up.
    Returns True if the file was modified.
    """
    dir_path = resolve_metadata_dir(directory)
    path = (dir_path / METADATA_FILENAME).resolve()
    _require_module(module)

    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        if not doc:
            return False

        toml_key = resolve_metadata_key(doc, module, va)
        if toml_key not in doc:
            return False
        if not mutate(doc, toml_key):
            return False
        _save_metadata_doc(path, doc)
        return True


def _delete_field(directory: Path | str | Any, va: int, key: str, module: str) -> bool:
    """Remove *key* from the metadata entry for *(module, va)*.  **Private** —
    use :func:`remove_field` instead.

    Reads the collection and updates the owning file. No walk-up.
    Returns True if removed.
    """

    def _drop(doc_dict: dict[str, Any], toml_key: str) -> bool:
        entry = typing.cast("dict[str, Any]", doc_dict[toml_key])
        if key in entry:
            del entry[key]
            return True
        return False

    return _mutate_entry_doc(directory, va, module, _drop)


def delete_metadata_entry(directory: Path | str | Any, va: int, module: str) -> bool:
    """Remove an entry without historical transitions for *(module, va)*.

    Used when a function disappears from the target on re-discovery (e.g.
    ``rebrew intake`` stale-stub pruning after an enumeration fix).  Only
    touches the metadata file — never a source file.
    """

    def _drop_entry(doc_dict: dict[str, Any], toml_key: str) -> bool:
        if doc_dict[toml_key].get("status_history") or doc_dict[toml_key].get("binding_history"):
            return False
        del doc_dict[toml_key]
        return True

    return _mutate_entry_doc(directory, va, module, _drop_entry)


def update_field(
    directory: Path | str | Any,
    va: int,
    key: str,
    value: Any,
    module: str,
    *,
    updated_by: str = "",
    now: datetime | None = None,
) -> bool:
    """Write one ordinary metadata field to ``rebrew-functions.toml``.

    Validate *key* and *value* against the field schema. Use :func:`set_fields`
    or :func:`set_fields_batch` for grouped edits and :func:`update_source_status`
    for STATUS.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        va: Virtual address integer.
        key: Lower-case TOML key (e.g. ``"cflags"``, ``"blocker"``).
        value: Value to write.
        module: Target module name (e.g. ``"SERVER"``).
        updated_by: Provenance tag of the writing tool (``blocker``, ``diff``,
            ``near-diag``, ``lint``, ``binsync-import``, ``cross-import``, …).
            When set, the same write records ``updated_by`` and a UTC
            ``updated_at``, so a row's stamp names the last write of any kind
            rather than only the last status write.  Callers that pass "" keep
            the stored stamp.
        now: Instant the ``updated_at`` stamp records, for a run replaying its
            own writes (see :func:`stamp_provenance`).  Unset reads the wall clock.

    A *key* of ``"status"`` is rejected (use :func:`update_source_status`);
    an unknown key or a wrongly typed *value* is rejected by validation.

    Returns:
        ``True`` when the store changed, ``False`` when the coerced value was
        already current. Callers that used to re-read after the write can use
        this instead of a second :func:`get_entry` (which re-parses the store
        after the write invalidates the doc cache).

    """
    key = key.casefold()
    _reject_reserved_field(key, _SET_STATUS_ERROR)
    return _set_field(
        directory,
        va,
        key,
        validate_metadata_field(key, value),
        module=module,
        updated_by=updated_by,
        now=now,
    )


def remove_field(directory: Path | str | Any, va: int, key: str, module: str) -> bool:
    """Remove one ordinary field from ``rebrew-functions.toml``.

    Use :func:`remove_fields_batch` for grouped removals.

    Args:
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        va: Virtual address integer.
        key: Lower-case TOML key to remove.
        module: Target module name.

    Returns:
        True if the field was removed, False otherwise.

    Raises:
        ValueError: If *key* is ``"status"`` — cannot delete STATUS directly.

    """
    key = key.casefold()
    _reject_reserved_field(key, _DELETE_STATUS_ERROR)
    if key not in _LOWER_METADATA_FIELDS:
        raise ValueError(
            f"unknown metadata field {key!r} (expected one of {', '.join(_SORTED_METADATA_FIELDS)})"
        )
    return _delete_field(directory, va, key, module=module)


# ---------------------------------------------------------------------------
# Status promotion
# ---------------------------------------------------------------------------


#: Canonical STATUS spelling: every persisted/compared status is upper-case,
#: so the dashboard and promotion policy agree. :mod:`rebrew.workspace.status`
#: owns the alias map, shared by the writer, status overlay and catalog grid.
canonical_status = workspace_canonical_status


def is_status_parked(current_status: str) -> bool:
    """True when *current_status* is user-parked (``SKIP``) and must not change.

    SKIP is an intentional "don't touch" parking classification: test/verify
    must not overwrite it without ``force=True``.
    """
    return canonical_status(current_status) == "SKIP"


#: Verdicts of a body that is written; the comparator calls a placeholder STUB.
_WRITTEN_BODY_STATUSES = frozenset({*EARNED_STATUSES, "NEAR_MATCHING", "SIZE_MISMATCH"})


def should_promote_status(current_status: str, new_status: str) -> bool:
    """True when *new_status* should overwrite *current_status* in metadata.

    Single canonical promotion decision, enforced both by ``rebrew test`` /
    ``rebrew verify`` call sites and inside :func:`update_statuses_batch`
    (the writer layer).  Refuses to promote when the current status is
    parked (SKIP), when a STUB was compared without a target size, when a
    tooling failure would overwrite an earned byte match or proof, or when the
    status did not change.  Both sides are compared case-insensitively.

    PROVEN gets no protection against a *byte* verdict: it records semantic
    equivalence, not a byte match, so the next byte verdict from test/verify
    replaces it.  It is protected against :data:`INFRASTRUCTURE_STATUSES` and ``MISSING_SIZE``
    like any other earned status.
    """
    current = canonical_status(current_status)
    new = canonical_status(new_status)
    if is_status_parked(current):
        return False
    if current == "STUB" and new in STUB_PLACEHOLDER_STATUSES:
        # No body was measured, so the placeholder status still holds.
        return False
    if current in EARNED_STATUSES and new in (*INFRASTRUCTURE_STATUSES, "MISSING_SIZE"):
        # A compile/extract error, deleted source, unaddressable VA or removed
        # SIZE means no comparison ran, not a lost match: keep the earned
        # status. Stay quiet; verify reports the failure once per run and a
        # later compare writes the real verdict.
        return False
    return current != new


def update_source_status(
    metadata_dir: Path | str | Any,
    new_status: str,
    module: str,
    va: int,
    *,
    clear_blockers: bool = True,
    force: bool = False,
    updated_by: str = "",
    now: datetime | None = None,
    verification: dict[str, Any] | None = None,
) -> bool:
    """Write STATUS for (module, va) to the metadata; never touches the .c file.

    Delegate to :func:`update_statuses_batch` for one locked read-modify-write
    through the selected storage backend. The write follows
    :func:`should_promote_status` unless ``force=True``.

    Args:
        metadata_dir: The metadata root directory (``cfg.metadata_dir``), path string, or config.
        new_status: New status string (e.g. ``EXACT``, ``RELOC``, ``NEAR_MATCHING``).
        module: Target module name from the annotation (e.g. ``NP``).
        va: Virtual address of the function.
        clear_blockers: If ``True`` (default), remove ``blocker`` and
            ``blocker_delta`` from the metadata entry (correct for EXACT/RELOC).
            Pass ``False`` when demoting to NEAR_MATCHING to preserve user-set blockers.
        force: If ``True``, bypass :func:`should_promote_status` (unpark
            SKIP).  Default ``False``.
        updated_by: Provenance tag for the write (``test``/``verify``/``prove``/
            ``binsync-import``/``intake``/``match``/``import-splat``).  Recorded as
            ``updated_by`` with a UTC ``updated_at`` timestamp.
        now: Instant that timestamp records, for a run replaying its own
            writes (see :func:`stamp_provenance`).  Unset reads the wall clock.
        verification: Comparison evidence retained independently of ordinary edits.

    Returns:
        ``True`` when the entry changed, including verification-only updates
        and blocker cleanup. ``False`` means the requested status was already
        current or the policy refused it. Callers coordinating another write
        can read the stored status to distinguish those cases.

    An empty *module* writes nothing (the loader only reads qualified
    ``MODULE.0xVA`` keys) and is rejected before the write.

    """
    _require_module(module)
    return (
        update_statuses_batch(
            metadata_dir,
            [
                {
                    "module": module,
                    "va": va,
                    "new_status": new_status,
                    "clear_blockers": clear_blockers,
                    "force": force,
                    "updated_by": updated_by,
                    "verification": verification,
                }
            ],
            now=now,
        )
        > 0
    )


def _validated_status_update(u: dict[str, Any]) -> tuple[str, int, str]:
    """Return (module, va, canonical STATUS) of update *u* or raise ``ValueError``."""
    module = u.get("module") or ""
    if not module:
        raise ValueError(f"STATUS update missing 'module': {u!r}")
    va = u.get("va")
    if va is None:
        raise ValueError(f"STATUS update for {module!r} missing 'va': {u!r}")
    if u.get("new_status") is None:
        raise ValueError(f"STATUS update for {module!r} missing 'new_status': {u!r}")
    new_status = canonical_status(str(u["new_status"]))
    if not new_status:
        raise ValueError(f"STATUS update for {module!r} resolved to an empty STATUS: {u!r}")
    # Refuse unknown STATUS values, else verify/test/lint could write a
    # typo lint E004 rejects.
    if new_status not in KNOWN_STATUSES:
        raise ValueError(
            f"unknown STATUS {new_status!r} (expected one of {', '.join(_SORTED_KNOWN_STATUSES)})"
        )
    # as_metadata_int: bare int(True)->1 and int(12.9)->12 would earn a
    # STATUS under the wrong address.
    va_int = as_metadata_int(va)
    if va_int < 0:
        raise ValueError(f"VA must be non-negative, got {va_int:#x}")
    return module, va_int, new_status


def _apply_status_update(
    entry: dict[str, Any], u: dict[str, Any], new_status: str, now: datetime | None
) -> tuple[bool, bool]:
    """Apply one validated STATUS update to *entry*; return (row_changed, evidence_changed)."""
    from rebrew.metadata.binding_history import retired_binding

    if retired_binding(entry):
        raise ValueError("a retired source binding cannot receive a comparison verdict")

    identity_changed = False
    for key, value in _identity_updates(
        entry,
        u.get("identity"),
        overwrite_name=bool(u.get("overwrite_name")),
    ).items():
        if entry.get(key) != value:
            entry[key] = value
            identity_changed = True

    clear_blockers = u.get("clear_blockers", True)
    force = u.get("force", False)

    current_status = canonical_status(str(entry.get("status", "")))
    current_blocker = entry.get("blocker", "")
    current_blocker_delta = entry.get("blocker_delta")
    status_change = (
        current_status != new_status
        or (clear_blockers and (bool(current_blocker) or current_blocker_delta is not None))
    ) and (
        current_status == new_status or force or should_promote_status(current_status, new_status)
    )
    row_changed = bool(status_change) or identity_changed
    if (
        (status_change or current_status == new_status)
        and new_status in _WRITTEN_BODY_STATUSES
        and entry.get("kind") == "STUB"
        and "kind" not in (u.get("identity") or {})
    ):
        # A written body ends a stub: STUB would trip lint E015 or E017 and read
        # as unreconstructed in status/todo. A kind named in the same update is kept.
        entry["kind"] = "FUNCTION"
        row_changed = True
    if status_change:
        if current_status and current_status != new_status:
            event = _history_event(
                {
                    "old_status": current_status,
                    "new_status": new_status,
                    "changed_at": stamp_now(now),
                    "updated_by": str(u.get("updated_by") or ""),
                }
            )
            entry["status_history"] = _merge_status_history(
                entry.get("status_history", []), [event]
            )
        entry["status"] = new_status
        if clear_blockers:
            entry.pop("blocker", None)
            entry.pop("blocker_delta", None)
    for key, value in (u.get("fields") or {}).items():
        key = key.casefold()
        _reject_reserved_field(key, "Use new_status for STATUS changes")
        safe = toml_safe(validate_metadata_field(key, value))
        if entry.get(key) != safe:
            entry[key] = safe
            row_changed = True
    if status_change and u.get("verification") is None:
        entry.pop("similarity", None)
    evidence_changed = False
    evidence = u.get("verification")
    if evidence is not None and (current_status == new_status or status_change):
        if str(u.get("updated_by") or "") not in {"test", "verify"}:
            raise ValueError("verification evidence requires a test/verify writer")
        if evidence.get("writer") != str(u.get("updated_by") or ""):
            raise ValueError("verification writer must match the comparison producer")
        if evidence.get("status") != new_status:
            raise ValueError("verification evidence must describe the compared status")
        evidence_changed = record_verification(entry, evidence, now=now)
    return row_changed, evidence_changed


def _status_batch_is_noop(
    dir_path: Path, updates: list[dict[str, Any]], now: datetime | None
) -> bool:
    """Return whether every update leaves its current row unchanged.

    Applies each update to a copy of its row from the read-only load, without
    ``publish_if``: a skipped publication changes nothing either. A missing row
    a rejected update or an unreadable store returns false so the locked write
    decides. Skipping a
    batch that changes nothing avoids the lock and the editable parse.
    """
    try:
        rows = load_metadata(dir_path, deepcopy=False)
    except OSError, ValueError:
        return False
    for u in updates:
        try:
            module, va_int, new_status = _validated_status_update(u)
            row = rows.get((nfc_module(module), va_int))
            if row is None:
                return False
            if any(_apply_status_update(clone_plain(row), u, new_status, now)):
                return False
        except ValueError:
            return False
    return True


def update_statuses_batch(
    metadata_dir: Path | str | Any,
    updates: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    status_outcomes: list[bool] | None = None,
) -> int:
    """Apply a batch of STATUS updates in one locked store write.

    Each update requires ``module``, ``va`` and ``new_status``. Optional keys
    are ``clear_blockers`` (default true), ``force`` (default false),
    ``updated_by``, ``fields``, ``identity``, ``overwrite_name`` (default
    false), ``publish_if`` and ``verification``. Associated non-STATUS
    ``fields`` can change while STATUS stays parked. ``identity`` follows
    the same key, empty-value and naming rules as :func:`record_function_rows`.
    ``publish_if`` runs under the lock and skips the update if it returns false.

    ``verification`` can be recorded when the status is accepted or already
    current. It requires ``updated_by`` of ``test`` or ``verify``, a matching
    ``writer`` in the evidence and a ``status`` that agrees with ``new_status``.
    Evidence-only changes preserve the ordinary edit stamp. *now* supplies the
    timestamp for this batch.

    Return the number of changed entries, including blocker cleanup, changes to
    associated fields and evidence-only refreshes. If supplied, *status_outcomes*
    receives one Boolean per update in input order indicating whether it
    changed the store. A skipped publication, refused promotion with no other
    changes, or no-op yields false.

    STATUS changes follow :func:`should_promote_status` unless ``force=True``.
    The original TOML measurement took about 9 s for 260 separate updates.
    Batching applies the same per-row rules in one read-modify-write.

    A malformed update, including one with an unknown STATUS, raises
    ``ValueError`` before publication.
    """
    if not updates:
        if status_outcomes is not None:
            status_outcomes.clear()
        return 0
    if status_outcomes is not None:
        status_outcomes[:] = [False] * len(updates)
    dir_path = resolve_metadata_dir(metadata_dir)
    path = (dir_path / METADATA_FILENAME).resolve()
    if _status_batch_is_noop(dir_path, updates, now):
        return 0
    changed = 0
    with metadata_write_lock(dir_path, METADATA_FILENAME):
        doc = load_metadata_for_write(path, "metadata", known_fields=_KNOWN_METADATA_FIELDS)
        key_index = build_metadata_key_index(doc)

        for update_index, u in enumerate(updates):
            module, va_int, new_status = _validated_status_update(u)
            publish_if = u.get("publish_if")
            if publish_if is not None and not publish_if():
                continue
            _, entry = _ensure_entry_table(doc, module, va_int, key_index)
            row_changed, evidence_changed = _apply_status_update(entry, u, new_status, now)
            if not row_changed and not evidence_changed:
                if status_outcomes is not None:
                    status_outcomes[update_index] = False
                continue
            updated_by = str(u.get("updated_by") or "")
            if updated_by and row_changed:
                stamp_provenance(entry, updated_by, now=now)
            if status_outcomes is not None:
                status_outcomes[update_index] = True
            changed += 1

        _finish_metadata_write(path, doc, changed)
    return changed


# ---------------------------------------------------------------------------
# SourceBinding merge
# ---------------------------------------------------------------------------


def merge_into_binding(ann: SourceBinding, directory: Path | str | Any) -> SourceBinding:
    """Overlay metadata values onto *ann*, returning the same object mutated.

    The metadata wins for every field it defines.

    Lookup uses the qualified key ``(ann.module, ann.va)``.  Multi-target
    ``.c`` files (with multiple ``/* ADDRESS: MODULE 0xVA */`` anchors) each
    receive their own metadata entry and are merged in isolation.

    Args:
        ann: The ``SourceBinding`` object to mutate.
        directory: The metadata root directory (``cfg.metadata_dir``), path string, or config.

    Returns:
        The mutated *ann* (same object, for chaining convenience).

    """
    module: str = getattr(ann, "module", None) or ""
    if not module:
        return ann
    entry = get_entry(directory, ann.va, module=module)
    if not entry:
        return ann
    apply_metadata_entry(ann, entry)
    return ann


_BINDING_ATOMIC_TYPES = frozenset({str, int, float, bool, bytes, type(None)})
_RARE_EVIDENCE_KEYS = frozenset({"locals", "comments", "prove_constraints"})
_RARE_ENTRY_KEYS = frozenset(
    {
        "toolchain",
        "blocker",
        "blocker_delta",
        "ghidra",
        "analysis",
        "skip",
        "source",
        "struct",
        "callers",
    }
)
_ALL_RARE_KEYS = _RARE_EVIDENCE_KEYS | _RARE_ENTRY_KEYS


def _copy_flat_or_clone(value: dict[Any, Any], *, deep_fallback: bool) -> dict[Any, Any]:
    """Fast shallow copy for plain dicts of atomic values (or nested flat string dicts)."""
    if type(value) is dict:
        if not value:
            return {}
        if deep_fallback:
            for k, v in value.items():
                if type(k) is not str or type(v) is not str:
                    break
            else:
                return value.copy()
            atomic = _BINDING_ATOMIC_TYPES
            for k, v in value.items():
                if (type(k) is not str and type(k) not in atomic) or (
                    type(v) is not str and type(v) not in atomic
                ):
                    return copy.deepcopy(value)
            return value.copy()
        for v in value.values():
            if type(v) is not str:
                break
        else:
            return value.copy()
        atomic = _BINDING_ATOMIC_TYPES
        for v in value.values():
            if type(v) is not str and type(v) not in atomic:
                break
        else:
            return value.copy()
        out: dict[Any, Any] = {}
        for k, v in value.items():
            tv = type(v)
            if tv is dict:
                if not v:
                    out[k] = {}
                    continue
                for sk, sv in v.items():
                    if type(sk) is not str or type(sv) is not str:
                        out[k] = clone_plain(v)
                        break
                else:
                    out[k] = v.copy()
            elif tv is str or tv in atomic:
                out[k] = v
            else:
                out[k] = clone_plain(v)
        return out
    return copy.deepcopy(value) if deep_fallback else clone_plain(value)


def apply_metadata_entry(
    ann: SourceBinding,
    entry: dict[str, Any],
    *,
    include_evidence: bool = True,
) -> None:
    """Overlay one ``{field: value}`` metadata *entry* onto *ann* in place.

    Used by :func:`merge_into_binding` and the binding loaders, which can load
    a store once and apply its rows to multiple definitions. Pass
    ``include_evidence=False`` for inventory-only scans that do not read
    ``origins``, ``verification``, ``locals``, ``comments``, or
    ``prove_constraints``.
    """
    missing = _MISSING
    if type(entry) is dict:
        known_statuses = KNOWN_STATUSES
        analysis: Any = missing
        for k, v in entry.items():
            if k == "size":
                if type(v) is int:
                    if v >= 0:
                        ann.size = v
                    else:
                        logger.warning(
                            "rebrew-functions.toml size for %s[0x%x] is negative (%r); "
                            "leaving the annotation's own size",
                            getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                            getattr(ann, "va", 0) or 0,
                            v,
                        )
                else:
                    try:
                        parsed_size = as_metadata_int(v)
                    except (ValueError, TypeError) as exc:
                        logger.warning(
                            "rebrew-functions.toml size for %s[0x%x] is not an integer (%r: %s); "
                            "leaving the annotation's own size",
                            getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                            getattr(ann, "va", 0) or 0,
                            v,
                            exc,
                        )
                    else:
                        if parsed_size < 0:
                            logger.warning(
                                "rebrew-functions.toml size for %s[0x%x] is negative (%r); "
                                "leaving the annotation's own size",
                                getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                                getattr(ann, "va", 0) or 0,
                                v,
                            )
                        else:
                            ann.size = parsed_size
            elif k == "status":
                ann.status = (
                    v if type(v) is str and v in known_statuses else canonical_status(str(v))
                )
            elif k == "cflags":
                ann.cflags = v if type(v) is str else str(v)
            elif k == "note":
                ann.note = v if type(v) is str else str(v)
            elif k == "globals":
                if v is not None:
                    if type(v) is list:
                        for g in v:
                            if type(g) is not str:
                                ann.globals_list = [g2 if type(g2) is str else str(g2) for g2 in v]
                                break
                        else:
                            ann.globals_list = v.copy()
                    elif isinstance(v, list):
                        ann.globals_list = [g if type(g) is str else str(g) for g in v]
                    elif type(v) is str or isinstance(v, str):
                        ann.globals_list = [g.strip() for g in v.split(",") if g.strip()]
            elif k == "updated_by":
                ann.updated_by = v if type(v) is str else str(v)
            elif k == "updated_at":
                ann.updated_at = v if type(v) is str else str(v)
            elif k == "origins":
                if include_evidence and v is not None:
                    if type(v) is dict:
                        if not v:
                            ann.origins = {}
                        else:
                            for sv in v.values():
                                if type(sv) is not str:
                                    ann.origins = _copy_flat_or_clone(v, deep_fallback=False)
                                    break
                            else:
                                ann.origins = v.copy()
                    elif isinstance(v, dict):
                        ann.origins = _copy_flat_or_clone(v, deep_fallback=False)
            elif k == "verification":
                if include_evidence and v is not None:
                    if type(v) is dict:
                        if not v:
                            ann.verification = {}
                        else:
                            for sk, sv in v.items():
                                if type(sk) is not str or type(sv) is not str:
                                    ann.verification = _copy_flat_or_clone(v, deep_fallback=True)
                                    break
                            else:
                                ann.verification = v.copy()
                    elif isinstance(v, dict):
                        ann.verification = _copy_flat_or_clone(v, deep_fallback=True)
            elif k in {"file", "symbol", "name", "kind"}:
                continue
            elif k == "locals":
                if include_evidence and v is not None and (type(v) is dict or isinstance(v, dict)):
                    ann.locals = {
                        lk if type(lk) is str else str(lk): clone_plain(lv) for lk, lv in v.items()
                    }
            elif k == "comments":
                if include_evidence and v is not None and (type(v) is dict or isinstance(v, dict)):
                    ann.comments = {
                        ck if type(ck) is str else str(ck): clone_plain(cv) for ck, cv in v.items()
                    }
            elif k == "prove_constraints":
                if include_evidence and v is not None and (type(v) is dict or isinstance(v, dict)):
                    ann.prove_constraints = clone_plain(v)
            elif k == "toolchain":
                ann.toolchain = v if type(v) is str else str(v)
            elif k == "blocker":
                ann.blocker = v if type(v) is str else str(v)
            elif k == "blocker_delta":
                try:
                    parsed_delta = v if type(v) is int else as_metadata_int(v)
                except (ValueError, TypeError) as exc:
                    logger.warning(
                        "rebrew-functions.toml blocker_delta for %s[0x%x] is not an integer (%r: %s); "
                        "the annotation carries no delta",
                        getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                        getattr(ann, "va", 0) or 0,
                        v,
                        exc,
                    )
                    ann.blocker_delta = None
                else:
                    if parsed_delta < 0:
                        logger.warning(
                            "rebrew-functions.toml blocker_delta for %s[0x%x] is negative (%r); "
                            "the annotation carries no delta",
                            getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                            getattr(ann, "va", 0) or 0,
                            v,
                        )
                        ann.blocker_delta = None
                    else:
                        ann.blocker_delta = parsed_delta
            elif k == "ghidra":
                ann.ghidra = v if type(v) is str else str(v)
            elif k == "analysis":
                analysis = v
            elif k == "skip":
                ann.skip = v if type(v) is str else str(v)
            elif k == "source":
                ann.source = v if type(v) is str else str(v)
            elif k == "struct":
                ann.struct = v if type(v) is str else str(v)
            elif k == "callers":
                ann.callers = v if type(v) is str else str(v)
        if analysis is not missing and not ann.note:
            ann.note = analysis if type(analysis) is str else str(analysis)
        return

    get = entry.get
    if include_evidence:
        origins = get("origins")
        if origins is not None and (type(origins) is dict or isinstance(origins, dict)):
            ann.origins = _copy_flat_or_clone(origins, deep_fallback=False)
        verification = get("verification")
        if verification is not None and (
            type(verification) is dict or isinstance(verification, dict)
        ):
            ann.verification = _copy_flat_or_clone(verification, deep_fallback=True)

    raw_size = get("size", missing)
    if raw_size is not missing:
        if type(raw_size) is int:
            if raw_size >= 0:
                ann.size = raw_size
            else:
                logger.warning(
                    "rebrew-functions.toml size for %s[0x%x] is negative (%r); "
                    "leaving the annotation's own size",
                    getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                    getattr(ann, "va", 0) or 0,
                    raw_size,
                )
        else:
            try:
                parsed_size = as_metadata_int(raw_size)
            except (ValueError, TypeError) as exc:
                # ann.size 0 would read as unknown extent and classify the
                # function MISSING_SIZE without saying a value was dropped.
                logger.warning(
                    "rebrew-functions.toml size for %s[0x%x] is not an integer (%r: %s); "
                    "leaving the annotation's own size",
                    getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                    getattr(ann, "va", 0) or 0,
                    raw_size,
                    exc,
                )
            else:
                # Writers refuse negatives; keeping one would shrink a VA span
                # backward in verify/todo and invent a negative SIZE mismatch.
                if parsed_size < 0:
                    logger.warning(
                        "rebrew-functions.toml size for %s[0x%x] is negative (%r); "
                        "leaving the annotation's own size",
                        getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                        getattr(ann, "va", 0) or 0,
                        raw_size,
                    )
                else:
                    ann.size = parsed_size

    status = get("status", missing)
    if status is not missing:
        ann.status = (
            status
            if type(status) is str and status in KNOWN_STATUSES
            else canonical_status(str(status))
        )

    cflags = get("cflags", missing)
    if cflags is not missing:
        ann.cflags = cflags if type(cflags) is str else str(cflags)

    note = get("note", missing)
    if note is not missing:
        ann.note = note if type(note) is str else str(note)

    raw_g = get("globals")
    if raw_g is not None:
        if type(raw_g) is list or isinstance(raw_g, list):
            ann.globals_list = [g if type(g) is str else str(g) for g in raw_g]
        elif type(raw_g) is str or isinstance(raw_g, str):
            ann.globals_list = [g.strip() for g in raw_g.split(",") if g.strip()]

    updated_by = get("updated_by", missing)
    if updated_by is not missing:
        ann.updated_by = updated_by if type(updated_by) is str else str(updated_by)

    updated_at = get("updated_at", missing)
    if updated_at is not missing:
        ann.updated_at = updated_at if type(updated_at) is str else str(updated_at)

    rare_keys = _ALL_RARE_KEYS if include_evidence else _RARE_ENTRY_KEYS
    if not rare_keys.isdisjoint(entry):
        if include_evidence:
            raw_locals = get("locals")
            if raw_locals is not None and (
                type(raw_locals) is dict or isinstance(raw_locals, dict)
            ):
                ann.locals = {
                    k if type(k) is str else str(k): clone_plain(v) for k, v in raw_locals.items()
                }
            raw_comments = get("comments")
            if raw_comments is not None and (
                type(raw_comments) is dict or isinstance(raw_comments, dict)
            ):
                ann.comments = {
                    k if type(k) is str else str(k): clone_plain(v) for k, v in raw_comments.items()
                }
            raw_pc = get("prove_constraints")
            if raw_pc is not None and (type(raw_pc) is dict or isinstance(raw_pc, dict)):
                ann.prove_constraints = clone_plain(raw_pc)

        toolchain = get("toolchain", missing)
        if toolchain is not missing:
            ann.toolchain = toolchain if type(toolchain) is str else str(toolchain)

        blocker = get("blocker", missing)
        if blocker is not missing:
            ann.blocker = blocker if type(blocker) is str else str(blocker)

        raw_delta = get("blocker_delta", missing)
        if raw_delta is not missing:
            try:
                parsed_delta = raw_delta if type(raw_delta) is int else as_metadata_int(raw_delta)
            except (ValueError, TypeError) as exc:
                # A silently dropped delta makes prove classify the function
                # undocumented without saying a value was lost.
                logger.warning(
                    "rebrew-functions.toml blocker_delta for %s[0x%x] is not an integer (%r: %s); "
                    "the annotation carries no delta",
                    getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                    getattr(ann, "va", 0) or 0,
                    raw_delta,
                    exc,
                )
                ann.blocker_delta = None
            else:
                # Writers refuse negatives; a hand-edited ``-5`` would render as a
                # ``-5B`` quick-win in todo/batch instead of an unknown delta.
                if parsed_delta < 0:
                    logger.warning(
                        "rebrew-functions.toml blocker_delta for %s[0x%x] is negative (%r); "
                        "the annotation carries no delta",
                        getattr(ann, "module", None) or getattr(ann, "symbol", None) or "?",
                        getattr(ann, "va", 0) or 0,
                        raw_delta,
                    )
                    ann.blocker_delta = None
                else:
                    ann.blocker_delta = parsed_delta

        ghidra = get("ghidra", missing)
        if ghidra is not missing:
            ann.ghidra = ghidra if type(ghidra) is str else str(ghidra)

        if not ann.note:
            analysis = get("analysis", missing)
            if analysis is not missing:
                ann.note = analysis if type(analysis) is str else str(analysis)

        # METADATA_FIELD_TYPES admits str | int | bool; str() keeps it comparable to
        # the raw entry, and the SKIP check reads falsy spellings itself.
        skip = get("skip", missing)
        if skip is not missing:
            ann.skip = skip if type(skip) is str else str(skip)

        src_val = get("source", missing)
        if src_val is not missing:
            ann.source = src_val if type(src_val) is str else str(src_val)

        struct_val = get("struct", missing)
        if struct_val is not missing:
            ann.struct = struct_val if type(struct_val) is str else str(struct_val)

        callers_val = get("callers", missing)
        if callers_val is not missing:
            ann.callers = callers_val if type(callers_val) is str else str(callers_val)


#: Marks a GA run with a register-allocation or instruction-encoding residual.
#: Matching batches skip these rows. ``rebrew prove --all --ceiling`` selects
#: otherwise eligible rows carrying this prefix.
GA_CEILING_PREFIX = "GA_CEILING:"


def as_metadata_int(value: Any) -> int:
    """Coerce *value* to int for ``size`` / ``blocker_delta`` / VA keys.

    Accepts plain ``int`` (not ``bool``), decimal/hex strings, and finite
    integral floats (``12.0``).  Non-integral floats (``12.9``), non-finite
    values, and integral floats past ``2**53`` are rejected: bare ``int()``
    would truncate toward zero or raise ``OverflowError`` on ``±inf``,
    inventing a wrong size or address, or crashing a merge that only
    catches ``ValueError``; past ``2**53`` a float cannot name every
    integer, so ``int(float(2**60 + 1))`` invents ``2**60`` — a VA or
    size nobody wrote (same guard as ``utils.try_parse_int``).
    """
    if isinstance(value, bool):
        raise ValueError(f"expected int, got {value!r}")
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer() or abs(value) > 2**53:
            raise ValueError(f"expected int, got {value!r}")
        return int(value)
    if isinstance(value, str):
        return parse_int_literal(value)
    raise ValueError(f"expected int, got {value!r}")


# ---------------------------------------------------------------------------
# Per-library toolchain/flags overrides (rebrew-libraries.toml)
# ---------------------------------------------------------------------------
#
# A library is a source subtree built with one compiler + flags (the normal
# case). A ``rebrew-libraries.toml`` at its root applies to every function
# under it, instead of tagging each rebrew-functions.toml entry. Discovery
# walks up (nearest ancestor wins), unlike function metadata, which lives only
# at cfg.metadata_dir.


#: See the section note above; discovery walks up from the function's directory.
LIBRARY_METADATA_FILE = "rebrew-libraries.toml"


class LibraryOverrideError(RebrewError, RuntimeError):
    """A declared library override is malformed (bad TOML / bad fields)."""


@dataclass(frozen=True, slots=True)
class LibraryOverride:
    """Effective per-library compile override found for a source directory.

    Empty fields mean "inherit" (project default or a wider library file);
    *presets* lists any known-library defaults that were merged in.
    """

    path: Path  # the rebrew-libraries.toml that matched (nearest ancestor)
    toolchain: str = ""  # override compiler profile, e.g. "msvc-6.0"
    cflags: str = ""  # override flags, e.g. "/O2 /Gd /MT"
    library: str = ""  # declared library name (may drive presets)
    presets: tuple[str, ...] = ()  # preset names that filled empty fields


#: Known shipped-runtime build settings (MSVC /MT vs /MD, 16-bit models,
#: Borland/Watcom defaults). ``library = "<name>"`` in rebrew-libraries.toml
#: fills the *missing* fields, so users write ``library = "msvcrt-static"``
#: instead of flags. Packaged base; ``rebrew.library_presets`` entry-point
#: providers extend/override per name (:func:`all_library_presets`).
LIBRARY_PRESETS: dict[str, dict[str, str]] = {
    # MSVC shipped CRT: libc.lib (static single-thread), libcmt.lib (static
    # multi-thread = /MT), msvcrt.lib (dynamic = /MD) — the classic /O2 /Gd
    "msvcrt-static": {"toolchain": "msvc-6.0", "cflags": "/O2 /Gd /MT"},
    "msvcrt-dynamic": {"toolchain": "msvc-6.0", "cflags": "/O2 /Gd /MD"},
    "msvc16-runtime": {"toolchain": "msvc-1.52", "cflags": "/O1 /Gd"},
    "borland-runtime": {"toolchain": "borland-3.1", "cflags": "-O2"},
    "watcom-runtime": {"toolchain": "watcom-2.0-win32", "cflags": "-ot"},
}

#: Entry-point group registering library presets: zero-arg callables returning
#: ``dict[name, {toolchain, cflags}]`` (e.g. a toolchain plugin naming the
#: compiler a shipped library used). Presets are tuning data; a provider may
#: override a packaged name.
LIBRARY_PRESET_ENTRY_POINT_GROUP = "rebrew.library_presets"


def _merged_library_presets() -> dict[str, dict[str, str]]:
    """Packaged presets + ``rebrew.library_presets`` providers (override).

    An optional registry: a broken provider is skipped with a warning (the
    packaged presets stand) instead of bricking metadata resolution."""
    from rebrew.registry import iter_optional_provider_dicts

    presets = {name: dict(fields) for name, fields in LIBRARY_PRESETS.items()}
    for reg, provided in iter_optional_provider_dicts(
        LIBRARY_PRESET_ENTRY_POINT_GROUP, logger, expected="dict[name, {toolchain, cflags}]"
    ):
        for name, fields in provided.items():
            if not isinstance(fields, dict):
                logger.warning(
                    "skipping %s provider %r: preset %r must be a table, got %s",
                    reg.group,
                    reg.name,
                    name,
                    type(fields).__name__,
                )
                continue
            presets[name] = {str(k): str(v) for k, v in fields.items()}
    return presets


_LIBRARY_PRESETS_ALL: dict[str, dict[str, str]] | None = None

#: Held across re-discovery and rebind of :data:`_LIBRARY_PRESETS_ALL`:
#: ``verify --jobs N`` workers read it via :func:`all_library_presets`,
#: :func:`validate_library_document` and :func:`apply_library_presets`, so a
#: refresh publishes the snapshot in one section.
_LIBRARY_PRESETS_LOCK = threading.Lock()

#: Bumped on every :func:`refresh_library_presets` rebind. Memos derived from
#: the preset table (:mod:`rebrew.compiler.overrides` library-override memo)
#: key on it, so a refresh cannot leave them serving stale toolchain/cflags.
_LIBRARY_PRESETS_GENERATION = 0


def library_presets_generation() -> int:
    """Return the generation of the current library-preset registry snapshot.

    Read under :data:`_LIBRARY_PRESETS_LOCK`, the same lock that publishes
    ``_LIBRARY_PRESETS_ALL`` and bumps the counter: a bare read of the int
    is one word on CPython and cannot tear, but pairing the generation with
    a preset snapshot taken separately would let a refresh landing between
    the calls mix generations (a memo keyed on the old generation serving
    a result computed from the new presets).
    """
    with _LIBRARY_PRESETS_LOCK:
        return _LIBRARY_PRESETS_GENERATION


def refresh_library_presets() -> dict[str, dict[str, str]]:
    """Re-run discovery and refresh the library-preset registry snapshot.

    Long-lived processes can pick up library-preset plugins installed after
    startup without a restart."""
    global _LIBRARY_PRESETS_ALL, _LIBRARY_PRESETS_GENERATION

    # Discovery imports plugins outside the lock: one calling back into
    # all_library_presets would deadlock on this non-reentrant lock.
    merged = _merged_library_presets()
    with _LIBRARY_PRESETS_LOCK:
        _LIBRARY_PRESETS_ALL = merged
        _LIBRARY_PRESETS_GENERATION += 1
    return {name: dict(fields) for name, fields in merged.items()}


def all_library_presets() -> dict[str, dict[str, str]]:
    """The full library-preset registry (packaged + plugin-provided)."""
    global _LIBRARY_PRESETS_ALL
    with _LIBRARY_PRESETS_LOCK:
        current = _LIBRARY_PRESETS_ALL
    if current is None:
        # Discover outside the lock to avoid deadlock if a plugin reads presets.
        merged = _merged_library_presets()
        with _LIBRARY_PRESETS_LOCK:
            if _LIBRARY_PRESETS_ALL is None:
                _LIBRARY_PRESETS_ALL = merged
            current = _LIBRARY_PRESETS_ALL
    return {name: dict(fields) for name, fields in current.items()}


#: Process memo for :func:`parse_library_metadata`, by file path:
#: ``(MetadataDocFingerprint, parsed_dict)``, so repeats skip read+parse until
#: an input stat (mtime, ctime, size, inode) changes. Cleared wholesale when
#: full (few library files per project). Locked: ``rebrew verify --jobs N``
#: workers resolve overrides and clear-then-store eviction is multi-step.
_LIBRARY_META_CACHE: dict[str, tuple[MetadataDocFingerprint, dict[str, Any]]] = {}
_LIBRARY_META_CACHE_MAX = 64
_LIBRARY_CACHE_LOCK = threading.Lock()


#: Keys a ``rebrew-libraries.toml`` may declare (exactly what ``rebrew library
#: set`` writes). Others are typos that would silently compile with defaults.
LIBRARY_OVERRIDE_KEYS = frozenset({"toolchain", "cflags", "library"})


def validate_library_document(path: Path, raw: dict[str, Any]) -> None:
    """Warn on a hand-written ``rebrew-libraries.toml`` that will not apply.

    A value that is not a string raises :class:`LibraryOverrideError`:
    ``str()`` would turn a table into ``"{'a': 1}"`` and hand that to the
    compiler as a profile name.  Everything that is merely wrong (unknown
    key, unknown toolchain, unknown preset name) warns, matching
    ``rebrew-project.toml``'s treatment of unrecognized keys, so a run is
    never blocked by a field rebrew did not recognize.
    """
    problems: list[str] = []
    unknown = sorted(str(k) for k in raw if k not in LIBRARY_OVERRIDE_KEYS)
    if unknown:
        problems.append(f"unrecognized keys: {', '.join(unknown)}")
    for key in sorted(LIBRARY_OVERRIDE_KEYS & set(raw)):
        value = raw[key]
        if not isinstance(value, str):
            raise LibraryOverrideError(
                f"{path}: {key} must be a string, got {type(value).__name__}"
            )
    toolchain = str(raw.get("toolchain") or "").strip()
    if toolchain:
        from rebrew.compiler.toolchain import TOOLCHAINS, unknown_toolchain

        if toolchain not in TOOLCHAINS:
            problems.append(unknown_toolchain(toolchain))
    library = str(raw.get("library") or "").strip()
    if library:
        presets = all_library_presets()
        if library not in presets:
            problems.append(
                f"unknown library preset {library!r} (known: {', '.join(sorted(presets))})"
            )
    if problems:
        logger.warning(
            "%s: %s; the fields rebrew understands still apply", path, "; ".join(problems)
        )


def parse_library_metadata(path: Path) -> dict[str, Any]:
    """Parse a ``rebrew-libraries.toml`` document into a plain dict.

    Return ``{}`` for an absent document. Malformed TOML, a non-dict document
    or a non-string value for a recognized field raises
    :class:`LibraryOverrideError`.

    Unknown keys, toolchains and presets warn. The returned mapping retains
    the input fields, including an explicit unknown ``toolchain``. Parsed
    documents are cached by the selected backend's fingerprint.
    """
    key = str(resolved_path(path))
    store = metadata_store(path)
    try:
        fp = store.fingerprint()
    except OSError as exc:
        raise LibraryOverrideError(f"cannot stat {LIBRARY_METADATA_FILE} at {path}: {exc}") from exc
    if not fp:
        with _LIBRARY_CACHE_LOCK:
            _LIBRARY_META_CACHE.pop(key, None)
        return {}
    with _LIBRARY_CACHE_LOCK:
        cached = _LIBRARY_META_CACHE.get(key)
        hit = cached[1] if cached is not None and cached[0] == fp else None
    if hit is not None:
        # Clone outside the lock: ``clone_plain`` walks the whole document,
        # and holding ``_LIBRARY_CACHE_LOCK`` across it starved fingerprint
        # and override lookups that share the same lock under ``verify -j``.
        isolated: dict[str, Any] = clone_plain(hit)
        return isolated
    try:
        raw = store.read(
            "library override", validate=lambda doc: validate_library_document(path, doc)
        )
    except (OSError, ValueError) as exc:
        raise LibraryOverrideError(f"bad {LIBRARY_METADATA_FILE} at {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise LibraryOverrideError(f"{path} must be a TOML table")
    validate_library_document(path, raw)
    with _LIBRARY_CACHE_LOCK:
        # Re-check: another worker may have filled it while we parsed.
        cached = _LIBRARY_META_CACHE.get(key)
        raced = cached[1] if cached is not None and cached[0] == fp else None
        if raced is None:
            if (
                key not in _LIBRARY_META_CACHE
                and len(_LIBRARY_META_CACHE) >= _LIBRARY_META_CACHE_MAX
            ):
                _LIBRARY_META_CACHE.pop(next(iter(_LIBRARY_META_CACHE)))
            _LIBRARY_META_CACHE[key] = (fp, raw)
            raced = raw
    # Deep copy: a shallow ``dict()`` shares nested values (including
    # unvalidated unknown keys) with the memo.
    result: dict[str, Any] = clone_plain(raced)
    assert isinstance(result, dict)
    return result


def apply_library_presets(meta: dict[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Fill missing toolchain/cflags from the known-library presets.

    Returns ``(merged, preset_names_used)``.  Explicit fields always win.
    The preset table is the merged registry (:func:`all_library_presets`),
    so plugin-provided presets apply here too."""
    name = str(meta.get("library") or "").strip()
    preset = all_library_presets().get(name, {})
    if not preset:
        return meta, ()
    merged = {**meta}
    for key, value in preset.items():
        if not str(merged.get(key) or "").strip():
            merged[key] = value
    return merged, (name,)


def clear_library_override_cache() -> None:
    """Forget cached ``rebrew-libraries.toml`` parse results (call after writes)."""
    with _LIBRARY_CACHE_LOCK:
        _LIBRARY_META_CACHE.clear()
        _LIBRARY_FP_MEMO.clear()
        _LIBRARY_DB_MEMO.clear()


def nearest_library_metadata_path(
    start_dir: str | Path, root: str | Path | None = None
) -> Path | None:
    """Nearest ``rebrew-libraries.toml`` at or above *start_dir*, or ``None``.

    Stops at *root* (project root — ``cfg.root``) inclusive.
    """
    cur = resolved_path(Path(start_dir))
    root_p = resolved_path(Path(root)) if root is not None else None

    walk = cur
    while True:
        candidate = walk / LIBRARY_METADATA_FILE
        if metadata_store(candidate).exists():
            return candidate
        if root_p is not None and walk == root_p:
            break
        if walk.parent == walk:
            break
        walk = walk.parent
    return None


_LibraryStat = tuple[int, int, int, int]
_LibraryWatch = tuple[str, _LibraryStat]


#: ``(start spelling, root spelling)`` -> watched directory stats, the
#: caller's lstat, and the fingerprint. Not keyed by SourceBinding: every
#: function in a directory asks the same pathlib walk. A hit re-stats those
#: directories and the file; a new ``rebrew-libraries.toml`` (parent dir) or
#: in-place edit (file) misses. In the racily-clean window
#: (``utils.is_racy_stat``) a new fragment leaves its directory stat
#: unchanged, so the caller re-walks. ``clear_library_override_cache`` drops
#: the map after a tool write that can share the timestamp.
_LIBRARY_FP_MEMO: OrderedDict[
    tuple[str, str],
    tuple[
        tuple[_LibraryWatch, ...],
        _LibraryWatch,
        tuple[str, MetadataDocFingerprint] | None,
    ],
] = OrderedDict()
_LIBRARY_FP_MEMO_MAX = 256


def _library_stat_id(path: str, *, follow: bool) -> _LibraryStat | None:
    """Stat identity for *path*, or None when it cannot be stat'ed.

    ``os.stat`` rather than ``Path.stat``: this re-check runs once per
    function, and building a ``Path`` for it was the walk's cost.
    """
    try:
        st = os.stat(path, follow_symlinks=follow)  # ruff: ignore[os-stat] -- metadata walk hot path, no Path per stat
    except FileNotFoundError:
        return None
    except OSError as exc:
        logger.debug("library metadata stat failed for %s: %s", path, exc)
        return None
    return (st.st_mtime_ns, st.st_ctime_ns, st.st_ino, st.st_dev)


def _library_watch_ids(
    start_dir: str | Path, root: str | Path | None
) -> tuple[tuple[_LibraryWatch, ...], _LibraryWatch] | None:
    """Directory chain a later call re-stats instead of resolving again.

    The first row is the caller's path via ``lstat``, so a symlink retarget
    misses.  The rest are the resolved directories from *start_dir* through
    *root*: creating a library file bumps one of those directories.
    """
    start_spelling = str(Path(start_dir))
    link = _library_stat_id(start_spelling, follow=False)
    if link is None:
        return None
    try:
        cur = resolved_path(Path(start_dir))
        root_p = resolved_path(Path(root)) if root is not None else None
    except OSError:
        return None
    dirs: list[_LibraryWatch] = []
    walk = cur
    while True:
        ident = _library_stat_id(str(walk), follow=True)
        if ident is None:
            return None
        dirs.append((str(walk), ident))
        dropins = walk / Path(LIBRARY_METADATA_FILE).with_suffix(".d")
        dropin_id = _library_stat_id(str(dropins), follow=True)
        if dropin_id is not None:
            dirs.append((str(dropins), dropin_id))
        if root_p is not None and walk == root_p:
            break
        if walk.parent == walk:
            break
        walk = walk.parent
    return tuple(dirs), (start_spelling, link)


def _library_watch_unchanged(
    dirs: tuple[_LibraryWatch, ...],
    link: _LibraryWatch,
    found: tuple[str, MetadataDocFingerprint] | None,
) -> bool:
    """True while the watched directories, the start path, and the file match.

    Any watched stat inside the racily-clean window rejects the hit: a
    same-tick creation (a first fragment in ``rebrew-libraries.d``) leaves
    the directory stat untouched on a coarse-timestamp filesystem, and
    trusting the watch would serve the pre-creation ``None`` until the
    process exits.  The same discipline as ``_DIR_INDEX`` validation in
    ``compiler.cache``.
    """
    from rebrew.utils import is_racy_stat

    if _library_stat_id(link[0], follow=False) != link[1] or is_racy_stat(link[1][0]):
        return False
    for path, identity in dirs:
        if is_racy_stat(identity[0]) or _library_stat_id(path, follow=True) != identity:
            return False
    if found is None:
        return True
    try:
        return metadata_store(Path(found[0])).fingerprint() == found[1]
    except OSError:
        return False


#: ``(start spelling, root spelling)`` -> (library-document token, fingerprint)
#: for database stores, where each walk step is a query. The token lists every
#: library document's path and content digest, the replication journal's stat
#: and the caller's lstat, so adds, removes, edits, a replaced database with
#: other text under the same revisions, and symlink retargets all miss.

_LIBRARY_DB_MEMO: OrderedDict[
    tuple[str, str], tuple[tuple[object, ...], tuple[str, MetadataDocFingerprint] | None]
] = OrderedDict()
_LIBRARY_DB_MEMO_MAX = 256


def _database_library_fingerprint(
    start_dir: str | Path, root: str | Path | None, store: MetadataStore
) -> tuple[str, MetadataDocFingerprint] | None:
    """:func:`library_override_fingerprint` for database-backed stores, memoized by token."""
    from rebrew.metadata.storage import named_documents_token

    start = os.fspath(start_dir)
    root_path = Path(root) if isinstance(root, str) else root

    def current_token(selected: MetadataStore) -> tuple[object, ...] | None:
        if root_path is None or selected.root != root_path:
            # The walk can cross two projects, and one database cannot watch both.
            return None
        documents = named_documents_token(root_path, LIBRARY_METADATA_FILE, selected=selected)
        return (
            None
            if documents is None
            else (selected, documents, _library_stat_id(start, follow=False))
        )

    token = current_token(store)
    key = (start, "" if root_path is None else os.fspath(root_path))
    if token is not None:
        with _LIBRARY_CACHE_LOCK:
            cached = _LIBRARY_DB_MEMO.get(key)
            if cached is not None and cached[0] == token:
                _LIBRARY_DB_MEMO.move_to_end(key)
                return cached[1]
    found = nearest_library_metadata_path(start_dir, root)
    result = (str(found), metadata_store(found).fingerprint()) if found else None
    if token is not None and current_token(metadata_store(store.path)) == token:
        with _LIBRARY_CACHE_LOCK:
            _LIBRARY_DB_MEMO[key] = (token, result)
            _LIBRARY_DB_MEMO.move_to_end(key)
            while len(_LIBRARY_DB_MEMO) > _LIBRARY_DB_MEMO_MAX:
                _LIBRARY_DB_MEMO.popitem(last=False)
    return result


def library_override_fingerprint(
    start_dir: str | Path, root: str | Path | None = None
) -> tuple[str, MetadataDocFingerprint] | None:
    """Return the nearest library override path and its backend fingerprint.

    Return ``None`` when no override applies. TOML checks the walked
    directories and collection members. Supported database routes can reuse
    a lookup while the backend's document change token stays current.
    The fingerprint lets compile callers detect edits without reparsing.
    """
    if metadata_stores_pinned():
        found = nearest_library_metadata_path(start_dir, root)
        return (str(found), metadata_store(found).fingerprint()) if found else None
    directory = start_dir if isinstance(start_dir, Path) else Path(start_dir)
    store = metadata_store(directory / LIBRARY_METADATA_FILE)
    is_toml_only = getattr(store, "is_toml_only", None)
    toml_routed = (
        store.name != "toml"
        and is_toml_only is not None
        and is_toml_only()
        and root is not None
        and resolved_path(Path(root)) == store.root
    )
    if store.name != "toml" and not toml_routed:
        return _database_library_fingerprint(start_dir, root, store)
    key = (os.fspath(start_dir), "" if root is None else os.fspath(root))
    with _LIBRARY_CACHE_LOCK:
        cached = _LIBRARY_FP_MEMO.get(key)
    if cached is not None and _library_watch_unchanged(cached[0], cached[1], cached[2]):
        with _LIBRARY_CACHE_LOCK:
            if key in _LIBRARY_FP_MEMO:
                _LIBRARY_FP_MEMO.move_to_end(key)
        return cached[2]
    if toml_routed:
        store_for = getattr(store, "store")  # ruff: ignore[getattr-with-constant] -- attribute name is dynamic across store backends
        cur = resolved_path(directory)
        root_p = store.root
        walk = cur
        found: Path | None = None
        while True:
            candidate = walk / LIBRARY_METADATA_FILE
            if store_for("toml", candidate.relative_to(root_p).as_posix()).exists():
                found = candidate
                break
            if walk in (root_p, walk.parent):
                break
            walk = walk.parent
    else:
        found = nearest_library_metadata_path(start_dir, root)
    result: tuple[str, MetadataDocFingerprint] | None
    if found is None:
        result = None
    else:
        try:
            fp_store: MetadataStore = (
                store_for("toml", found.relative_to(store.root).as_posix())
                if toml_routed
                else metadata_store(found)
            )
            result = (str(found), fp_store.fingerprint())
        except OSError as exc:
            logger.warning("cannot stat library override %s, key is stale: %s", found, exc)
            return None
    watched = _library_watch_ids(start_dir, root)
    if watched is None:
        return result
    with _LIBRARY_CACHE_LOCK:
        _LIBRARY_FP_MEMO[key] = (watched[0], watched[1], result)
        _LIBRARY_FP_MEMO.move_to_end(key)
        while len(_LIBRARY_FP_MEMO) > _LIBRARY_FP_MEMO_MAX:
            _LIBRARY_FP_MEMO.popitem(last=False)
    return result


def find_library_override(
    start_dir: str | Path, root: str | Path | None = None
) -> LibraryOverride | None:
    """Find the nearest ``rebrew-libraries.toml`` by walking up from *start_dir*.

    The walk stops at *root* (project root — ``cfg.root``) inclusive.  Returns
    the merged override (explicit fields + known-library presets) or ``None``
    when no library file exists on the path.

    The walk is not memoized: a remembered hit would have to re-stat every
    directory between *start_dir* and the hit to honor nearest-wins (a closer
    library file created mid-process must take over), which is the walk
    itself.  Field values go through :func:`parse_library_metadata`, whose
    stat-fingerprint memo skips re-parsing unchanged files."""
    found = nearest_library_metadata_path(start_dir, root)

    if found is None:
        return None
    meta = parse_library_metadata(found)
    merged, presets = apply_library_presets(meta)
    return LibraryOverride(
        path=found,
        toolchain=str(merged.get("toolchain") or "").strip(),
        cflags=str(merged.get("cflags") or "").strip(),
        library=str(merged.get("library") or "").strip(),
        presets=presets,
    )
