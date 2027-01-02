"""catalog/loaders.py - File loaders and parsers for function/data sources.

Loads Ghidra function JSON, function lists, Ghidra data labels,
and scans reversed directories for annotated source files.
"""

import threading
from typing import Any
lazy import warnings
lazy from collections import Counter
lazy from collections.abc import Mapping, Sequence
lazy from collections.abc import Set as AbstractSet
lazy from pathlib import Path
lazy from types import MappingProxyType

lazy import msgspec

lazy from rebrew.catalog.models import FunctionEntry, GhidraDataLabel, function_name_problem
lazy from rebrew.config import ProjectConfig, inventory_path_for, target_module
lazy from rebrew.metadata.bindings import (
    SourceBinding,
    iter_source_bindings,
    library_bindings_for_file,
    library_inventory_bindings,
    read_source_bindings,
)
lazy from rebrew.source.discovery import iter_library_headers, iter_sources, scan_files
lazy from rebrew.utils import (
    atomic_write_bytes,
    counted,
    is_racy_stat,
    parse_int_literal,
    preset_module_key,
    sha256_file,
)
lazy from rebrew.utils import try_parse_int as try_parse_int

# ---------------------------------------------------------------------------
# Ghidra function loader
# ---------------------------------------------------------------------------


# Cache decoded structure JSON by path plus mtime, ctime, size and inode; a
# new revision replaces the slot. Callers get fresh FunctionEntry objects.
# Retained source characters are bounded (decoded inventories can be several
# times the text); one oversized entry stays until the next store.
_structure_json_cache: dict[
    str, tuple[str, int, tuple[tuple[tuple[int, int, str, str], ...], tuple[tuple[str, int], ...]]]
] = {}
_STRUCTURE_JSON_CACHE_MAX_CHARS = 32 * 1024 * 1024
_structure_json_chars = 0
_structure_json_cache_lock = threading.Lock()


def clear_structure_json_cache() -> None:
    """Drop decoded ``function_structure.json`` payloads; the next load re-reads."""
    global _structure_json_chars
    with _structure_json_cache_lock:
        _structure_json_cache.clear()
        _structure_json_chars = 0
    with _function_list_cache_lock:
        _function_list_cache.clear()
        _function_vas_cache.clear()
        _sorted_vas_cache.clear()
        _function_by_va_cache.clear()


def _read_json_bytes(path: Path) -> bytes | memoryview:
    """Read raw JSON bytes from *path*, stripping a leading UTF-8 BOM if present."""
    raw = path.read_bytes()
    return memoryview(raw)[3:] if raw.startswith(b"\xef\xbb\xbf") else raw


_INVENTORY_ROW_LIST_TYPE: Any = None


def _inventory_row_list_type() -> Any:
    """Return ``list[_InventoryRow]`` lazily so ``msgspec`` stays lazy-imported."""
    global _INVENTORY_ROW_LIST_TYPE
    # Warm and cold paths both take the lock: an unlocked warm-path load can
    # observe the type reference before its body is visible under
    # free-threading (same barrier rule as ``BinaryInfo.data``). Build the
    # class outside the lock so concurrent first callers (verify pools, ops
    # threads) do not hold it across msgspec.Struct construction; last
    # coherent publish wins.
    with _structure_json_cache_lock:
        cached = _INVENTORY_ROW_LIST_TYPE
        if cached is not None:
            return cached

    class _InventoryRow(msgspec.Struct):
        va: Any = None
        size: Any = None
        name: Any = None
        ghidra_name: Any = None
        tool_name: Any = None
        generated_by: Any = msgspec.field(name="_generated_by", default=None)

    row_list_type = list[_InventoryRow]
    with _structure_json_cache_lock:
        if _INVENTORY_ROW_LIST_TYPE is None:
            _INVENTORY_ROW_LIST_TYPE = row_list_type
        return _INVENTORY_ROW_LIST_TYPE


_STRUCTURE_SIDECAR_VERSION = 1
_STRUCTURE_SIDECAR_MIN_BYTES = 512 * 1024
_STRUCTURE_SIDECAR_DECODER: Any = None


def _structure_sidecar_decoder() -> Any:
    global _STRUCTURE_SIDECAR_DECODER
    with _structure_json_cache_lock:
        cached = _STRUCTURE_SIDECAR_DECODER
        if cached is not None:
            return cached

    class _StructureSidecar(msgspec.Struct):
        v: int
        fp: str
        rows: list[tuple[int, int, str, str]]
        dropped: list[tuple[str, int]]

    decoder = msgspec.json.Decoder(type=_StructureSidecar)
    with _structure_json_cache_lock:
        if _STRUCTURE_SIDECAR_DECODER is None:
            _STRUCTURE_SIDECAR_DECODER = decoder
        return _STRUCTURE_SIDECAR_DECODER


def _structure_sidecar_path(path: Path) -> Path | None:
    """Return ``.rebrew/metadata-doc/inventory-cache.<name>`` only if ``.rebrew`` already exists."""
    name = (
        f"inventory-cache.{path.name}"
        if path.name.endswith(".json")
        else f"inventory-cache.{path.name}.json"
    )
    for parent in (path.parent, path.parent.parent):
        rebrew_dir = parent / ".rebrew"
        if rebrew_dir.is_dir():
            return rebrew_dir / "metadata-doc" / name
    return None


def _read_structure_sidecar(
    path: Path, fp: str
) -> tuple[tuple[tuple[int, int, str, str], ...], tuple[tuple[str, int], ...]] | None:
    if not fp:
        return None
    cache_path = _structure_sidecar_path(path)
    if cache_path is None:
        return None
    try:
        raw = cache_path.read_bytes()
    except OSError:
        return None
    try:
        payload = _structure_sidecar_decoder().decode(raw)
    except ValueError, TypeError, msgspec.DecodeError:
        return None
    if payload.v != _STRUCTURE_SIDECAR_VERSION or payload.fp != fp:
        return None
    return (tuple(payload.rows), tuple(payload.dropped))


def _write_structure_sidecar(
    path: Path,
    fp: str,
    parsed: tuple[tuple[tuple[int, int, str, str], ...], tuple[tuple[str, int], ...]],
) -> None:
    if not fp:
        return
    cache_path = _structure_sidecar_path(path)
    if cache_path is None:
        return
    rows, dropped = parsed
    body = msgspec.json.encode(
        {
            "v": _STRUCTURE_SIDECAR_VERSION,
            "fp": fp,
            "rows": rows,
            "dropped": dropped,
        }
    )
    try:
        atomic_write_bytes(cache_path, body, durable=False)
    except OSError:
        return


def _parse_structure_rows(
    path: Path,
) -> tuple[tuple[tuple[int, int, str, str], ...], tuple[tuple[str, int], ...]]:
    """Decode and validate ``function_structure.json`` once per revision."""
    global _structure_json_chars
    key = str(path)
    fp = _inventory_fingerprint(key)
    with _structure_json_cache_lock:
        cached = _structure_json_cache.get(key)
    if cached is not None and cached[0] == fp:
        return cached[2]
    sidecar_parsed = _read_structure_sidecar(path, fp)
    if sidecar_parsed is not None:
        with _structure_json_cache_lock:
            cached = _structure_json_cache.get(key)
            if cached is not None and cached[0] == fp:
                return cached[2]
            if _inventory_fingerprint(key) != fp:
                return sidecar_parsed
            stale = _structure_json_cache.pop(key, None)
            if stale is not None:
                _structure_json_chars -= stale[1]
            cost = len(sidecar_parsed[0]) * 64
            _structure_json_cache[key] = (fp, cost, sidecar_parsed)
            _structure_json_chars += cost
            while (
                _structure_json_chars > _STRUCTURE_JSON_CACHE_MAX_CHARS
                and len(_structure_json_cache) > 1
            ):
                oldest = next(iter(_structure_json_cache))
                _structure_json_chars -= _structure_json_cache.pop(oldest)[1]
        return sidecar_parsed
    payload = _read_json_bytes(path)
    typed_rows: list[Any] | None = None
    try:
        typed_rows = msgspec.json.decode(payload, type=_inventory_row_list_type())
    except msgspec.ValidationError:
        # Fallback for arrays containing non-object items (skipped below) or non-array root.
        typed_rows = None
    except msgspec.DecodeError as e:
        raise ValueError(f"Corrupt structure JSON at {path}: {e}") from e

    dropped: Counter[str] = Counter()
    rows: list[tuple[int, int, str, str]] = []
    rows_append = rows.append
    from_dict = FunctionEntry.from_dict
    name_problem = function_name_problem
    max_chars = 4096

    if typed_rows is not None:
        int_type = int
        str_type = str
        for item in typed_rows:
            gen_by = item.generated_by
            if gen_by is not None and gen_by == "rebrew coverage catalog":
                continue
            va = item.va
            size = item.size
            if type(va) is int_type and type(size) is int_type and va >= 0 and size >= 0:
                r_name = item.name
                r_ghidra = item.ghidra_name
                r_tool = item.tool_name
                if type(r_name) is str_type and r_name:
                    name = r_name
                else:
                    raw_name = r_name or r_ghidra or r_tool or ""
                    name = raw_name if type(raw_name) is str_type else ""
                if r_tool is None and r_ghidra is None:
                    tool_name = ""
                else:
                    raw_tool = r_tool or r_ghidra or ""
                    tool_name = raw_tool if type(raw_tool) is str_type else ""
            else:
                r_name = item.name
                r_ghidra = item.ghidra_name
                r_tool = item.tool_name
                d_fallback: dict[str, Any] = {}
                if va is not None:
                    d_fallback["va"] = va
                if size is not None:
                    d_fallback["size"] = size
                if r_name is not None:
                    d_fallback["name"] = r_name
                if r_ghidra is not None:
                    d_fallback["ghidra_name"] = r_ghidra
                if r_tool is not None:
                    d_fallback["tool_name"] = r_tool
                entry = from_dict(d_fallback)
                va, size, name, tool_name = entry.va, entry.size, entry.name, entry.tool_name
            name_prob: str | None = None
            if name and not (len(name) <= max_chars and name.isascii() and name.isprintable()):
                name_prob = name_problem(name)
                if name_prob is not None:
                    dropped[name_prob] += 1
                    name = ""
            if tool_name:
                if tool_name == name:
                    if name_prob is not None:
                        dropped[name_prob] += 1
                        tool_name = ""
                elif not (
                    len(tool_name) <= max_chars and tool_name.isascii() and tool_name.isprintable()
                ):
                    problem = name_problem(tool_name)
                    if problem is not None:
                        dropped[problem] += 1
                        tool_name = ""
            rows_append((va, size, name, tool_name))
    else:
        try:
            data = msgspec.json.decode(payload)
        except msgspec.DecodeError as e:
            raise ValueError(f"Corrupt structure JSON at {path}: {e}") from e
        if not isinstance(data, list):
            raise ValueError(
                f"Corrupt structure JSON at {path}: Expected a JSON array, got {type(data).__name__}"
            )
        for d in data:
            # Entries stamped `_generated_by: "rebrew coverage catalog"` are the
            # catalog's own export; reading them as Ghidra evidence would inflate
            # detection stats.
            if type(d) is not dict or d.get("_generated_by") == "rebrew coverage catalog":
                continue
            entry = from_dict(d)
            name = entry.name
            if name:
                problem = name_problem(name)
                if problem is not None:
                    dropped[problem] += 1
                    name = ""
            tool_name = entry.tool_name
            if tool_name:
                problem = name_problem(tool_name)
                if problem is not None:
                    dropped[problem] += 1
                    tool_name = ""
            rows_append((entry.va, entry.size, name, tool_name))
    parsed = (tuple(rows), tuple(dropped.items()))
    cost = len(payload)
    write_sidecar = False
    with _structure_json_cache_lock:
        # A peer may have published this revision while we decoded.
        cached = _structure_json_cache.get(key)
        if cached is not None and cached[0] == fp:
            return cached[2]
        # Fingerprint-then-read: a rewrite between the opening stat and the
        # decode leaves payload that does not belong under *fp*.  Storing that
        # pair poisons the slot until eviction (a later restore to the same
        # identity would hit the wrong rows).  Match include-closure / derived
        # VA caches: serve this call's decode, never memoize the mismatch.
        if _inventory_fingerprint(key) != fp:
            return parsed
        stale = _structure_json_cache.pop(key, None)
        if stale is not None:
            _structure_json_chars -= stale[1]
        _structure_json_cache[key] = (fp, cost, parsed)
        _structure_json_chars += cost
        write_sidecar = cost >= _STRUCTURE_SIDECAR_MIN_BYTES
        while (
            _structure_json_chars > _STRUCTURE_JSON_CACHE_MAX_CHARS
            and len(_structure_json_cache) > 1
        ):
            oldest = next(iter(_structure_json_cache))
            _structure_json_chars -= _structure_json_cache.pop(oldest)[1]
    if write_sidecar:
        _write_structure_sidecar(path, fp, parsed)
    return parsed


def read_function_structure(path: Path) -> tuple[list[FunctionEntry], Counter[str]]:
    """The function structure cache (``function_structure.json``) and its dropped names.

    A ``name`` or ``tool_name`` that is not a function name
    (:func:`~rebrew.catalog.models.function_name_problem`) is emptied; the
    counter holds how many were, by reason.  No file gives ``([], Counter())``.
    Raises ``ValueError`` if the file is corrupt, ``OSError`` on I/O failure.
    """
    # One open/stat pair: _parse_structure_rows fingerprints (stat) then
    # reads; a probing exists() first doubled the stat on the common path.
    # FileNotFoundError from either step means no inventory yet.
    try:
        rows, dropped_items = _parse_structure_rows(path)
    except FileNotFoundError:
        return [], Counter()
    return [
        FunctionEntry(va, size, name, tool_name) for va, size, name, tool_name in rows
    ], Counter(dict(dropped_items))


def load_function_structure(path: Path) -> list[FunctionEntry]:
    """Load the function structure cache (``function_structure.json``).

    Names :func:`read_function_structure` drops are reported in one warning.
    Returns an empty list if the file does not exist.
    Raises ``ValueError`` if the file is corrupt, ``OSError`` on I/O failure.
    """
    entries, dropped = read_function_structure(path)
    if dropped:
        warnings.warn(
            f"Dropped function names from {path}: {name_problem_counts(dropped)}", stacklevel=2
        )
    return entries


def name_problem_counts(dropped: Counter[str]) -> str:
    """``"2 names longer than 4096 characters, 1 name with ..."`` for *dropped*."""
    return ", ".join(
        f"{count} {'name' if count == 1 else 'names'} {problem}"
        for problem, count in sorted(dropped.items())
    )


def _classify_ghidra_label(label: str) -> str:
    """Classify a Ghidra data label name into a grid cell state string.

    Returns ``"thunk"`` for ``thunk_*`` prefixed labels, ``"data"`` otherwise
    (switch tables are absorbed into parent functions during grid generation).
    """
    return "thunk" if label[:6].lower() == "thunk_" else "data"


def load_ghidra_data_labels(src_dir: Path | None) -> dict[int, GhidraDataLabel]:
    """Load Ghidra data labels → {va: GhidraDataLabel}.

    Tries ghidra_data_labels.json first, falls back to ghidra_switchdata.json
    (older format).

    ghidra_data_labels.json format:
        [{"va": int, "size": int, "label": "switchdataD_10002e9c"}, ...]

    ghidra_switchdata.json format (legacy):
        [{"va": int, "size": int}, ...]
    """
    if src_dir is None:
        return {}

    # One open per candidate: probing exists() first cost a stat per file
    # (two on the common fallback path) before the read that decides anyway.
    # FileNotFoundError must precede OSError (it is a subclass).
    path = src_dir / "ghidra_data_labels.json"
    entries: Any = None
    for candidate in (path, src_dir / "ghidra_switchdata.json"):
        try:
            entries = msgspec.json.decode(_read_json_bytes(candidate))
        except FileNotFoundError:
            continue
        except ValueError as exc:
            warnings.warn(
                f"Ignoring corrupt Ghidra data labels at {candidate}: {exc}", stacklevel=2
            )
            return {}
        except OSError as exc:
            warnings.warn(f"Cannot read Ghidra data labels at {candidate}: {exc}", stacklevel=2)
            return {}
        path = candidate
        break
    else:
        return {}
    if not isinstance(entries, list):
        warnings.warn(
            f"Ignoring corrupt Ghidra data labels at {path}: expected JSON array, got {type(entries).__name__}",
            stacklevel=2,
        )
        return {}

    result: dict[int, GhidraDataLabel] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        gdl = GhidraDataLabel.from_dict(entry)
        if gdl.label:
            gdl.state = _classify_ghidra_label(gdl.label)
        # Skip VA 0 (null), negative size or VA (corrupt; grid.py's gap end
        # label_va + size would run backwards), and duplicates.
        if gdl.va > 0 and gdl.size > 0 and gdl.va not in result:
            result[gdl.va] = gdl
    return result


# ---------------------------------------------------------------------------
# Discovery inventory (function_structure.json)
# ---------------------------------------------------------------------------

# Path-keyed cache of discovery inventories (multiple projects per process):
# current value plus mtime/ctime/size/inode fingerprint; revisions replace the
# slot. Locked: eviction is a multi-step next(iter)+del on a shared dict that
# concurrent catalog/verify callers must not race.
_function_list_cache: dict[str, tuple[str, tuple[Mapping[str, Any], ...]]] = {}
_FUNCTION_LIST_CACHE_MAX = 32
_function_list_cache_lock = threading.Lock()
# VA frozenset derived from the same inventory; avoids rebuilding
# ``{f["va"] for f in funcs}`` on every EXTRACT_ERROR in verify.
_function_vas_cache: dict[str, tuple[str, frozenset[int]]] = {}
# Same derivation, ordered: callers that bisect for the next function VA
# (skeleton generation, gap tracing) run once per function over a batch.
_sorted_vas_cache: dict[str, tuple[str, tuple[int, ...]]] = {}
# VA → entry, same fingerprint: per-function size/name lookups (verify, asm,
# binsync import) would otherwise rescan the whole inventory.
_function_by_va_cache: dict[str, tuple[str, Mapping[int, Mapping[str, Any]]]] = {}


def _bound_derived_caches_locked() -> None:
    """Bound every per-path derived cache to the list cache's path set.

    The derivations are published for paths the list cache may not hold
    (``cached_function_vas``/``cached_function_by_va`` on a path whose list
    read failed, or one already evicted), so without this sweep each one
    grows by one full inventory per distinct path a long-lived worker
    ever touches.  A derived slot whose path left the list cache is
    dropped; a slot for a path the list cache holds stays.  The length
    caps cover a derived slot published for the path just inserted, which
    the set sweep keeps.  Caller holds ``_function_list_cache_lock``.
    """
    for derived in (_function_vas_cache, _sorted_vas_cache, _function_by_va_cache):
        for stale in [key for key in derived if key not in _function_list_cache]:
            del derived[stale]
    while len(_function_vas_cache) > _FUNCTION_LIST_CACHE_MAX:
        del _function_vas_cache[next(iter(_function_vas_cache))]
    while len(_sorted_vas_cache) > _FUNCTION_LIST_CACHE_MAX:
        del _sorted_vas_cache[next(iter(_sorted_vas_cache))]
    while len(_function_by_va_cache) > _FUNCTION_LIST_CACHE_MAX:
        del _function_by_va_cache[next(iter(_function_by_va_cache))]


def _inventory_fingerprint(path: str) -> str:
    """``mtime_ns:ctime_ns:size:ino`` for *path*, or ``""`` when unreadable / unset.

    Inside the racily-clean window the stat identity cannot tell a
    same-size rewrite apart, so the content hash joins the fingerprint
    (the ``binary_fingerprint`` / ``project_toml`` rule): a fingerprint
    minted fresh differs from its aged form, which is a miss, never a
    wrong hit.
    """
    if not path:
        return ""
    try:
        st = Path(path).stat()
    except OSError:
        return ""
    fingerprint = f"{st.st_mtime_ns}:{st.st_ctime_ns}:{st.st_size}:{st.st_ino}"
    if is_racy_stat(st.st_mtime_ns):
        # Streamed sha256_file, not read_bytes().hex(): hex held the inventory
        # in memory twice over and drifted from sibling fingerprints
        # (binary_fingerprint, metadata_fingerprint).
        try:
            fingerprint += f":{sha256_file(Path(path))}"
        except OSError:
            # No hash suffix would read exactly like an aged fingerprint,
            # so a same-tick rewrite could hit the cached inventory for
            # other bytes. The marker keeps the key distinct.
            fingerprint += ":unreadable"
    return fingerprint


def _inventory_key(cfg: ProjectConfig) -> tuple[str, str]:
    reversed_dir = getattr(cfg, "reversed_dir", "")
    path = str(inventory_path_for(reversed_dir, cfg)) if reversed_dir else ""
    return path, _inventory_fingerprint(path)


def cached_function_list(cfg: ProjectConfig) -> tuple[Mapping[str, Any], ...]:
    """Discovery inventory as ``({va, size, name}, ...)``, once per path.

    Reads ``function_structure.json`` next to the target (from
    ``rebrew intake``, ``rebrew binary functions`` or Ghidra). Returns ``()`` when
    unset, missing or corrupt. Corruption is logged at WARNING. Callers that
    cannot treat a corrupt inventory as empty (e.g. orphan pruning) should call
    :func:`load_function_structure` and fail closed instead.

    The tuple and its rows are the cached objects, frozen read-only. A hit
    returns them without copying: verify, asm, and the other per-function
    lookups call this once per function, and copying every entry each time
    dominated the lookup. A caller that needs to edit a row copies it first
    (``dict(entry)``); an in-place write on a returned row raises instead of
    poisoning the shared slot. A *replacement* slot is safe to swap under
    readers, because each revision publishes a fresh tuple and readers that
    already hold the old one keep it whole.
    """
    import logging

    path, fp = _inventory_key(cfg)
    with _function_list_cache_lock:
        cached = _function_list_cache.get(path)
        if cached is not None and cached[0] == fp:
            return cached[1]
    funcs: tuple[Mapping[str, Any], ...] = ()
    vas_list: list[int] = []
    if path and fp:
        file_path = Path(path)
        if file_path.is_file():
            try:
                rows, dropped_items = _parse_structure_rows(file_path)
                if dropped_items:
                    dropped = Counter(dict(dropped_items))
                    summary = ", ".join(
                        f"{count} {reason}" for reason, count in sorted(dropped.items())
                    )
                    warnings.warn(
                        f"{file_path}: dropped {counted(sum(dropped.values()), 'invalid function name')} ({summary})",
                        UserWarning,
                        stacklevel=2,
                    )
                proxy = MappingProxyType
                funcs_list: list[Mapping[str, Any]] = []
                funcs_append = funcs_list.append
                vas_append = vas_list.append
                for va, size, name, tool_name in rows:
                    funcs_append(proxy({"va": va, "size": size, "name": name or tool_name}))
                    vas_append(va)
                funcs = tuple(funcs_list)
            except (OSError, ValueError, KeyError) as exc:
                logging.getLogger(__name__).warning(
                    "Failed to load function inventory %s (%s); treating as empty", path, exc
                )
                # Not memoized: a transient read error under an unchanged
                # mtime/size would otherwise pin () until the file is rewritten.
                return ()
    with _function_list_cache_lock:
        cached = _function_list_cache.get(path)
        if cached is not None and cached[0] == fp:
            return cached[1]
        # Same fingerprint-then-read rule as ``_parse_structure_rows``: a
        # rewrite between ``_inventory_key`` and the decode must not publish
        # (stale_fp, new_rows).  Derived VA slots share that gate.
        if _inventory_fingerprint(path) != fp:
            return funcs
        if (
            len(_function_list_cache) >= _FUNCTION_LIST_CACHE_MAX
            and path not in _function_list_cache
        ):
            oldest = next(iter(_function_list_cache))
            _function_list_cache.pop(oldest, None)
            _function_vas_cache.pop(oldest, None)
            _sorted_vas_cache.pop(oldest, None)
            _function_by_va_cache.pop(oldest, None)
        _function_list_cache[path] = (fp, funcs)
        _function_vas_cache[path] = (fp, frozenset(vas_list))
        _sorted_vas_cache[path] = (fp, tuple(sorted(vas_list)))
        _bound_derived_caches_locked()
    return funcs


def trusted_function_list(cfg: ProjectConfig) -> list[dict[str, Any]]:
    """Read the retained inventory without the live cache's degraded fallback."""
    path = inventory_path_for(cfg.reversed_dir, cfg)
    if not path.is_file():
        raise ValueError("trusted coverage inventory is missing")
    functions = load_function_structure(path)
    result: list[dict[str, Any]] = [
        {"va": e.va, "size": e.size, "name": e.name or e.tool_name} for e in functions
    ]
    if len({item["va"] for item in result}) != len(result) or any(
        item["va"] < 0 or item["size"] < 0 for item in result
    ):
        raise ValueError("trusted coverage inventory has ambiguous extents")
    return result


def trusted_function_sizes(inventory: list[dict[str, Any]]) -> dict[int, int]:
    """VA-to-size map from a :func:`trusted_function_list` inventory.

    Already-validated ints; bare ``int()`` would truncate a corrupt float
    size (12.9 -> 12), so non-int rows are dropped, not coerced.
    """
    return {
        item["va"]: item["size"]
        for item in inventory
        if type(item["va"]) is int and type(item["size"]) is int
    }


def function_size(stored: int, listed: int, *, matched: bool, library: bool) -> int:
    """Bytes of one function, from its stored ``SIZE`` and its row of the function list.

    ``SIZE`` is what ``test`` and ``verify`` compare. The extent of the list can run on into a
    jump table, padding or the next function, or end at the first switch arm. A ``SIZE`` past
    that extent is evidence for a *matched* function and a guess for any other. Both can cut a
    *library* function short, so its larger one stands. 0 is unknown.
    """
    if stored <= 0 or listed <= 0 or library:
        return max(stored, listed, 0)
    return stored if matched else min(stored, listed)


def cached_function_vas(cfg: ProjectConfig) -> frozenset[int]:
    """VA set for the discovery inventory, once per path.

    Shares invalidation with :func:`cached_function_list`.  Prefer this over
    rebuilding a set comprehension from the list on hot membership checks.
    """
    path, fp = _inventory_key(cfg)
    with _function_list_cache_lock:
        cached = _function_vas_cache.get(path)
        if cached is not None and cached[0] == fp:
            return cached[1]
        by_va = _function_by_va_cache.get(path)
        if by_va is not None and by_va[0] == fp:
            vas = frozenset(by_va[1])
            _function_vas_cache[path] = (fp, vas)
            _bound_derived_caches_locked()
            return vas
        list_cached = _function_list_cache.get(path)
        if list_cached is not None and list_cached[0] == fp:
            # type() rejects bool: isinstance(True, int) would admit JSON true as VA 1.
            vas = frozenset(va for f in list_cached[1] if type(va := f.get("va")) is int)
            _function_vas_cache[path] = (fp, vas)
            _bound_derived_caches_locked()
            return vas
    # Derive from the returned list. A concurrent rewrite can change the
    # fingerprint between the initial stat and the reload: never memoize
    # under the stale fp (that would pin another revision's VA set to this
    # path until eviction). Match :func:`cached_sorted_function_vas` /
    # :func:`cached_function_by_va`: store only when the list slot still
    # carries this fp. A failed list read returns () without a list slot,
    # so that path stays unmemoized too.
    funcs = cached_function_list(cfg)
    vas = frozenset(va for f in funcs if type(va := f.get("va")) is int)
    with _function_list_cache_lock:
        listed = _function_list_cache.get(path)
        if listed is not None and listed[0] == fp:
            _function_vas_cache[path] = (fp, vas)
            _bound_derived_caches_locked()
    return vas


def cached_function_by_va(cfg: ProjectConfig) -> Mapping[int, Mapping[str, Any]]:
    """Discovery inventory keyed by VA, once per path.

    Shares invalidation with :func:`cached_function_list`. The values are
    that cache's own entries, so a lookup reads size and name without
    scanning the inventory. A duplicate VA keeps the first entry.

    Returns a read-only view, never a copy: per-function callers each
    fetched the whole map to answer one ``.get(va)``, so a 20k-function
    inventory cost an O(inventory) copy per lookup. The cached dict is
    never mutated after publication (a revision publishes a fresh dict),
    so the view is stable; a caller that needs its own map copies it.
    """
    path, fp = _inventory_key(cfg)
    with _function_list_cache_lock:
        cached = _function_by_va_cache.get(path)
        if cached is not None and cached[0] == fp:
            return cached[1]
        listed = _function_list_cache.get(path)
    funcs = listed[1] if listed is not None and listed[0] == fp else cached_function_list(cfg)
    by_va: dict[int, Mapping[str, Any]] = {}
    for entry in funcs:
        va = entry.get("va")
        # type() rejects bool: isinstance(True, int) would key the map at VA 1.
        if type(va) is int and va not in by_va:
            by_va[va] = entry
    view: Mapping[int, Mapping[str, Any]] = MappingProxyType(by_va)
    with _function_list_cache_lock:
        current = _function_list_cache.get(path)
        if current is not None and current[0] == fp:
            _function_by_va_cache[path] = (fp, view)
            _bound_derived_caches_locked()
            return view
        # No list slot (failed read or evicted): publishing would linger
        # unbounded, so return the derivation unmemoized.
    return view


def cached_sorted_function_vas(cfg: ProjectConfig) -> tuple[int, ...]:
    """Function VAs from the discovery inventory, ascending, once per path.

    Shares invalidation with :func:`cached_function_list`.  Callers that ask
    "which function starts after this VA" read this instead of re-sorting
    the inventory on every lookup.
    """
    path, fp = _inventory_key(cfg)
    with _function_list_cache_lock:
        cached = _sorted_vas_cache.get(path)
        if cached is not None and cached[0] == fp:
            return cached[1]
        listed = _function_list_cache.get(path)
    funcs = listed[1] if listed is not None and listed[0] == fp else cached_function_list(cfg)
    sorted_vas = tuple(sorted(va for f in funcs if type(va := f.get("va")) is int))
    with _function_list_cache_lock:
        listed = _function_list_cache.get(path)
        if listed is not None and listed[0] == fp:
            _sorted_vas_cache[path] = (fp, sorted_vas)
            _bound_derived_caches_locked()
    return sorted_vas


def parse_rizin_afl(text: str) -> list[tuple[int, int, str]]:
    """Parse rizin ``afl`` output into ``(va, size, name)`` tuples.

    Shared by discover and intake.  Handles both afl column
    layouts (``va size name`` / ``va offset size name``) and rizin versions
    that print sizes as 0x-prefixed hex; ``->``/``loc``/``sub.*`` names are
    normalized to ``fcn.<va>``.
    """
    funcs: list[tuple[int, int, str]] = []
    for line in text.splitlines():
        p = line.split()
        if not p or not p[0].startswith("0x"):
            continue
        # Bare int(..., 16) reads ``0x1_000``; strict parser refuses it and
        # a negative VA (``0x-1``) is not an address.
        try:
            va = parse_int_literal(p[0], base=16)
        except ValueError:
            continue
        if va < 0:
            continue
        # 4-column layout ``va offset size name``: p[2] size, p[3] name.  Test
        # for any parseable number so a 0x size still selects this branch;
        # falling through reads offset as size and size as name.
        four_col_size: int | None = None
        if len(p) >= 4:
            try:
                four_col_size = parse_int_literal(p[2])
            except ValueError:
                four_col_size = None
        if four_col_size is not None:
            size, name = four_col_size, p[3]
        elif len(p) >= 3:
            try:
                # Rizin versions print size as decimal or 0x hex;
                # parse_int_literal takes both without reading decimal as hex.
                size = parse_int_literal(p[1])
            except ValueError:
                continue
            name = p[2]
        else:
            continue
        if size < 0:
            continue
        if name in ("->", "loc") or name.startswith("sub."):
            name = f"fcn.{va:08x}"
        funcs.append((va, size, name))
    return funcs


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def scan_source_bindings(
    reversed_dir: Path,
    cfg: ProjectConfig | None,
    sources: Sequence[Path],
    metadata_root: Path,
    function_entries: dict[tuple[str, int], dict[str, Any]],
) -> list[tuple[Path, list[SourceBinding]]]:
    """Each source's bindings, as :func:`scan_reversed_dir` reads them, in *sources* order.

    A source that fails to parse raises, as in the scan.  *metadata_root* is the
    scan's store root (``cfg.metadata_dir``, else *reversed_dir*) and
    *function_entries* its function store (``load_metadata(..., deepcopy=False)``).
    """
    from rebrew.metadata.data import data_file_index, data_rows_for_path, load_data_metadata

    if not sources:
        # A scan with no sources does not read the data store.
        return []
    data_entries = load_data_metadata(metadata_root, deepcopy=False)
    data_index = data_file_index(metadata_root, copy=False)
    return [
        (
            cfile,
            read_source_bindings(
                cfile,
                target_name=target_module(cfg),
                base_dir=reversed_dir,
                metadata_dir=metadata_root,
                project_root=cfg.root if cfg else None,
                # One snapshot of both stores for every source, instead of
                # re-reading and re-fingerprinting them per file.
                function_entries=function_entries,
                preloaded_data_rows=data_rows_for_path(metadata_root, cfile, index=data_index),
                data_entries=data_entries,
            ),
        )
        for cfile in sources
    ]


def scan_reversed_dir(
    reversed_dir: Path,
    cfg: ProjectConfig | None = None,
    *,
    inventory_only: bool = False,
    scanned: Sequence[Path] | None = None,
    source_bindings: list[tuple[Path, list[SourceBinding]]] | None = None,
    similarity: bool = True,
    check_sources: bool = True,
    slim_metadata: bool = False,
    only_files: AbstractSet[str] | None = None,
) -> list[SourceBinding]:
    """Scan source files and ``library_*.h`` headers under *reversed_dir*.

    Supports multi-function files through stored identities or address anchors.
    With *inventory_only*, metadata-backed files need no source parsing;
    declaration consumers retain prototype and anchor validation by default.
    *check_sources* goes to :func:`iter_source_bindings`: False serves stored
    identities without reading their sources.  *slim_metadata* lets callers
    that never read ``verification`` or ``status_history`` load the compact
    slim metadata projection (default False so callers such as ``verify``
    retain ``entry.verification``).  *only_files* restricts metadata-backed
    binding and compiled-source loading to the named files.

    Loads the dedicated function store once: ``cfg.metadata_dir`` when *cfg*
    is provided, otherwise *reversed_dir* itself.  Its volatile fields (STATUS,
    CFLAGS, SIZE, BLOCKER, etc.) are then visible to catalog tools.

    *scanned* is a :func:`rebrew.source.discovery.scan_files` result for
    *reversed_dir*, so a caller that already walked the tree does not walk it
    again for sources and headers.  *source_bindings* is a
    :func:`scan_source_bindings` result for the same sources, so a caller that
    also needs them per file reads each source once.  Without *similarity* the
    bindings carry no ``similarity``; checking that each stored score is still
    current hashes every function's compile inputs.
    """
    entries: list[SourceBinding] = []
    # Hoisted: `metadata_dir` re-derives its answer with a filesystem probe
    # per ancestor, and this loop runs once per source file.
    metadata_root = cfg.metadata_dir if cfg else reversed_dir
    from rebrew.metadata.functions import load_metadata

    metadata = load_metadata(metadata_root, deepcopy=False, slim=slim_metadata)
    tree = list(scanned) if scanned is not None else scan_files(reversed_dir)
    # One shared-tree walk feeds both filters below; before this each of
    # iter_sources/iter_library_headers re-walked cfg.shared_dir.
    shared_tree: list[Path] | None = None
    shared_dir = getattr(cfg, "shared_dir", None) if cfg else None
    if (
        shared_dir is not None
        and Path(shared_dir) != Path(reversed_dir)
        and Path(shared_dir).is_dir()
    ):
        shared_tree = scan_files(Path(shared_dir))
    sources = iter_sources(reversed_dir, cfg, scanned=tree, shared_scanned=shared_tree)
    if inventory_only:
        for _cfile, parsed in iter_source_bindings(
            sources,
            target=target_module(cfg),
            base_dir=reversed_dir,
            metadata_dir=metadata_root,
            project_root=cfg.root if cfg else None,
            inventory_only=True,
            function_entries=metadata,
            check_sources=check_sources,
            only_files=only_files,
        ):
            entries.extend(parsed)
    else:
        if source_bindings is None:
            source_bindings = scan_source_bindings(
                reversed_dir, cfg, sources, metadata_root, metadata
            )
        for _cfile, parsed in source_bindings:
            entries.extend(parsed)

    # Scan library_*.h for LIBRARY bindings (CRT/zlib identifications).
    # `cfg` adds the shared root, as scan_reversed_dir did for the catalog.
    # Header paths carry no target, so keep only this target's module rows
    # (read_source_bindings above scopes sources).
    target_module_name = preset_module_key(target_module(cfg)) if cfg else ""
    from rebrew.function_providers import (
        bind_compiled_row,
        compiled_source_annotations,
        compiled_source_binder_context,
        compiled_suffix,
    )

    empty_meta: dict[str, Any] = {}
    bind_row = None
    if cfg is not None:
        # Roots and display prefixes once for every library/compiled bind below:
        # bind_compiled_source re-resolved them per row and dominated large scans.
        binder_root, binder_meta, binder_rev, binder_parents, binder_facts = (
            compiled_source_binder_context(cfg, metadata_dir=metadata_root)
        )
        filepath_cache: dict[tuple[bool, str], str] = {}

        def bind_row(entry: SourceBinding) -> SourceBinding:
            meta = metadata.get((entry.module, entry.va))
            if not meta:
                return entry
            stored = str(meta.get("file", ""))
            # Non-compiled identities are returned unchanged by bind_compiled_row.
            if not stored or not compiled_suffix(stored):
                return entry
            kind = meta.get("kind", entry.kind)
            cache_key = (kind == "LIBRARY", stored)
            cached_rel = filepath_cache.get(cache_key)
            if cached_rel is not None:
                entry.filepath = cached_rel
                entry.symbol = str(meta.get("symbol") or entry.symbol)
                entry.status = str(meta.get("status") or "STUB")
                return entry
            bound = bind_compiled_row(
                cfg,
                entry,
                meta,
                root=binder_root,
                metadata_base=binder_meta,
                reversed_dir=binder_rev,
                real_parents=binder_parents,
                base_facts=binder_facts,
            )
            filepath_cache[cache_key] = bound.filepath
            return bound

    # Module keys repeat across library headers and inventory rows; fold once.
    mod_key_cache: dict[str, str] = {}

    def _module_kept(module: str) -> bool:
        if not target_module_name:
            return True
        key = mod_key_cache.get(module)
        if key is None:
            key = mod_key_cache[module] = preset_module_key(module)
        return key in ("", target_module_name)

    for hfile in iter_library_headers(reversed_dir, cfg, scanned=tree, shared_scanned=shared_tree):
        parsed = library_bindings_for_file(
            hfile,
            metadata_dir=metadata_root,
            function_entries=metadata,
            inventory_only=inventory_only,
        )
        # One filter pass: binding then re-testing the same predicate below
        # re-normalized every kept row's module for nothing.
        kept = [entry for entry in parsed if _module_kept(entry.module or "")]
        if bind_row is not None:
            kept = [bind_row(entry) for entry in kept]
        entries.extend(kept)

    if cfg and metadata_root is not None and bind_row is not None:
        seen = {(entry.module, entry.va) for entry in entries}
        for entry in library_inventory_bindings(
            metadata_root, reversed_dir, function_entries=metadata
        ):
            if _module_kept(entry.module or "") and (entry.module, entry.va) not in seen:
                entries.append(bind_row(entry))
                seen.add((entry.module, entry.va))
        for entry in compiled_source_annotations(cfg, metadata=metadata, only_files=only_files):
            if (entry.module, entry.va) not in seen:
                entries.append(entry)
                seen.add((entry.module, entry.va))

    if cfg is not None and similarity:
        from rebrew.verify.hash import similarity_checker

        with similarity_checker(cfg) as check_similarity:
            for entry in entries:
                entry.similarity = check_similarity(
                    metadata.get((entry.module, entry.va), empty_meta)
                )

    return entries
