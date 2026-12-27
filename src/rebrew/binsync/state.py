"""Read BinSync state and reconcile shared fields against per-peer baselines.

``importer`` and ``diff`` both need the same indexes over a
BinSync state directory: the raw function/global maps and the local
annotation + catalog overlay.  This module is that single source; it imports
no CLI machinery so both tools stay independently importable.

State is read through :mod:`rebrew.binsync.serial` (declib), so a directory
written by rebrew, BinSync, IDA, Ghidra, or Binary Ninja parses the same way.
"""

from __future__ import annotations

import contextlib
import dataclasses
import logging
import re
from dataclasses import dataclass
from functools import lru_cache
lazy import hashlib
lazy import json
lazy import os
lazy import threading
lazy import tomllib
lazy import warnings
lazy from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
lazy from functools import partial
lazy from pathlib import Path
lazy from typing import Any

lazy import msgspec
lazy import rtoml
lazy import tomlkit

lazy from rebrew.c_syntax.parser import ExternVar, node_text, parse_c_source, prototype_name_span
lazy from rebrew.c_syntax.struct_parser import extract_type_blocks
lazy from rebrew.c_syntax.types import StructDef, type_size
lazy from rebrew.catalog import build_function_registry, cached_function_list, scan_reversed_dir
lazy from rebrew.config import ProjectConfig
lazy from rebrew.fact_cache import FactCache
lazy from rebrew.metadata.bindings import SourceBinding
lazy from rebrew.metadata.document import nfc_module
lazy from rebrew.metadata.functions import SYNC_FIELD_RULES, as_metadata_int
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.utils import (
    agree,
    atomic_write_locked,
    counted,
    file_lock,
    fold_ident,
    is_safe_c_ident,
    parse_int_literal,
    preset_module_key,
    read_source_bytes_text,
    read_source_text,
    read_toml_text,
    strip_body,
    try_parse_int,
    warnings_filters_locked,
)

log = logging.getLogger(__name__)

_NOTE_PREFIX = "[rebrew:note]"
_GHIDRA_PREFIX = "[rebrew:ghidra]"
_EMPTY_DICT: dict[str, Any] = {}


def _fast_parse_int(value: Any) -> int | None:
    """Fast-path exact ``int`` before falling back to :func:`try_parse_int`."""
    if type(value) is int:
        return value
    return try_parse_int(value)


def _sync_identity(key: str) -> tuple[str, str, int] | None:
    """Parse ``<kind>.<module>.<hex-va>``; ``None`` for non-function/global keys."""
    kind, dot, identity = key.partition(".")
    if not dot or kind not in {"function", "global"}:
        return None
    module, dot, address = identity.rpartition(".")
    if not dot:
        return None
    try:
        return kind, nfc_module(module), int(address, 16)
    except ValueError:
        return None


def sync_record_in_module(key: str, wanted_module: str) -> bool:
    """Whether sync *key* passes a ``--module`` filter for *wanted_module*.

    Non-function/global records (types) always pass. A malformed
    function/global key (no ``.<module>.<va>`` tail) cannot prove it belongs
    to another module, so it passes too — the same fail-open shape the
    inline ``split`` filters had, without their ``IndexError`` on dotless
    tails. *wanted_module* is already canonical (:func:`preset_module_key`);
    the parsed module is canonicalized the same way, so a key stored as
    ``function.server.0x1`` still matches ``SERVER``."""
    parsed = _sync_identity(key)
    if parsed is None:
        return True
    return preset_module_key(parsed[1]) == wanted_module


def _sync_metadata_entry(
    kind: str,
    metadata_key: tuple[str, int],
    metadata_dir: Path,
    caches: dict[str, dict[tuple[str, int], dict[str, Any]] | None],
) -> dict[str, Any]:
    """Metadata row for one sync identity, lazily loading its store once.

    *caches* carries ``"function"``/``"data"`` snapshots across calls (both
    ``None`` until first needed) so a loop over many identities reads each
    document once. One implementation for every reconciliation loop: the
    copies had drifted on which store a kind reads.
    """
    if kind == "function":
        entries = caches["function"]
        if entries is None:
            from rebrew.metadata.functions import load_metadata

            entries = load_metadata(metadata_dir, deepcopy=False)
            caches["function"] = entries
    else:
        entries = caches["data"]
        if entries is None:
            from rebrew.metadata.data import load_data_metadata

            entries = load_data_metadata(metadata_dir, deepcopy=False)
            caches["data"] = entries
    return entries.get(metadata_key, _EMPTY_DICT)


def load_binsync_comments(state_dir: Path) -> dict[int, dict[str, Any]]:
    """Load ``comments.toml`` as ``{addr: {"comment", "func_addr"}}``."""
    from rebrew.binsync import serial

    out: dict[int, dict[str, Any]] = {}
    for comment in serial.load_many(state_dir / serial.COMMENTS_FILE, "comment"):
        if comment.addr is None:
            continue
        addr = _fast_parse_int(comment.addr)
        if addr is None:
            continue
        func_addr = _fast_parse_int(comment.func_addr) if comment.func_addr is not None else None
        out[addr] = {
            "comment": comment.comment or "",
            "func_addr": func_addr,
        }
    return out


def _fold_provenance_comments(
    funcs: dict[int, dict[str, Any]], comments: Mapping[int, Mapping[str, Any]]
) -> None:
    """Fold ``[rebrew:note]`` / ``[rebrew:ghidra]`` comments into *funcs* in place.

    Provenance travels as prefixed comments at ``va+1`` (note) / ``va+2``
    (ghidra), tagged with the owning function's addr. Callers that already
    loaded ``comments.toml`` pass that map so the file is not read again.
    """
    for addr, comment in comments.items():
        text = str(comment.get("comment") or "")
        raw_func = comment.get("func_addr")
        if raw_func is None:
            # Notes sit at va+1, ghidra at va+2; addr-1 alone would fold a
            # missing-owner ghidra comment onto va+1 (or a trap function there).
            if text.startswith(_NOTE_PREFIX):
                func_addr = int(addr) - 1
            elif text.startswith(_GHIDRA_PREFIX):
                func_addr = int(addr) - 2
            else:
                continue
        else:
            parsed_func = _fast_parse_int(raw_func)
            if parsed_func is None:
                continue
            func_addr = parsed_func
        func_entry = funcs.get(func_addr)
        if func_entry is None:
            continue
        if text.startswith(_NOTE_PREFIX):
            func_entry["note"] = text[len(_NOTE_PREFIX) :].strip()
        elif text.startswith(_GHIDRA_PREFIX):
            func_entry["ghidra"] = text[len(_GHIDRA_PREFIX) :].strip()


def load_binsync_state(
    state_dir: Path,
    *,
    comments: Mapping[int, Mapping[str, Any]] | None = None,
) -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]]]:
    """Load a declib-backed BinSync state directory.

    Returns ``(funcs_by_va, globals_by_va)``.  Function entries carry
    ``name``/``prototype``/``size``/``stack_vars``; rebrew's note/ghidra
    provenance comments (kept at ``va+1``/``va+2`` in ``comments.toml``) are
    folded back in as ``note``/``ghidra``.  Foreign declib state dirs load the
    same way.

    Pass *comments* when the caller already loaded ``comments.toml`` (for
    example via :func:`load_binsync_comments`) so that file is not read twice
    on the import/diff path that also needs the full comment map.
    """
    from rebrew.binsync import serial

    funcs: dict[int, dict[str, Any]] = {}
    funcs_dir = state_dir / serial.FUNCTIONS_DIR
    if not funcs_dir.is_dir():
        # An empty map means "nothing to import"; a partial state dir must not
        # look like that, or its global_vars.toml/comments.toml never apply.
        # A new directory, with its manifest only, has nothing to miss.
        if any(
            path.name not in {"manifest.toml", serial.METADATA_FILE}
            for pattern in ("*.toml", serial.STRUCTS_DIR)
            for path in state_dir.glob(pattern)
        ):
            log.warning(
                "no %s directory under %s; BinSync import sees no functions",
                serial.FUNCTIONS_DIR,
                state_dir,
            )
    else:
        with os.scandir(funcs_dir) as entries_iter:
            toml_names = sorted(
                entry.name for entry in entries_iter if entry.name.endswith(".toml")
            )
        for name in toml_names:
            toml_path = funcs_dir / name
            func = serial.load_artifact(toml_path, "function")
            if func is None:
                continue
            addr = func.addr
            if addr is None:
                try:
                    addr = int(name[:-5], 16)
                except ValueError:
                    continue
            parsed_addr = _fast_parse_int(addr)
            if parsed_addr is None:
                continue
            entry: dict[str, Any] = {}
            if func.name:
                entry["name"] = func.name
            prototype = func.type
            if isinstance(prototype, str) and prototype.strip():
                entry["prototype"] = prototype.strip()
            # A negative size is sizeless, not an extent: ``or 0`` keeps
            # -3, which downstream size arithmetic reads as a real extent.
            raw_size = func.size
            parsed_func_size = _fast_parse_int(raw_size) if raw_size else 0
            if parsed_func_size is not None and parsed_func_size > 0:
                entry["size"] = str(parsed_func_size)
            raw_stack_vars = func.stack_vars
            if raw_stack_vars:
                stack_vars: dict[str, dict[str, Any]] = {}
                for offset, var in raw_stack_vars.items():
                    raw_var_size = var.size
                    parsed_var_size = _fast_parse_int(raw_var_size) if raw_var_size else 0
                    stack_vars[str(offset)] = {
                        "name": var.name or "",
                        "type": var.type or "",
                        "size": parsed_var_size
                        if parsed_var_size is not None and parsed_var_size >= 0
                        else 0,
                    }
                if stack_vars:
                    entry["stack_vars"] = stack_vars
            funcs[parsed_addr] = entry

    globals_map: dict[int, dict[str, Any]] = {}
    for gvar in serial.load_many(state_dir / serial.GLOBAL_VARS_FILE, "global_variable"):
        addr = gvar.addr
        if addr is None:
            continue
        parsed_addr = _fast_parse_int(addr)
        if parsed_addr is None:
            continue
        record: dict[str, Any] = {}
        if gvar.name:
            record["name"] = gvar.name
        if isinstance(gvar.type, str) and gvar.type.strip():
            record["type"] = gvar.type.strip()
        parsed_global_size = _fast_parse_int(gvar.size) if gvar.size is not None else None
        if parsed_global_size is not None and parsed_global_size >= 0:
            record["size"] = str(parsed_global_size)
        if gvar.size is not None and (parsed_global_size is None or parsed_global_size <= 0):
            # Reconciliation can filter out size, but pull must still reject the row.
            record["_invalid_size"] = gvar.size
        globals_map[parsed_addr] = record

    _fold_provenance_comments(
        funcs, comments if comments is not None else load_binsync_comments(state_dir)
    )
    return funcs, globals_map


def load_manifest(state_dir: Path) -> dict[str, str]:
    """Read ``manifest.toml`` freshness facts; empty dict when absent."""
    manifest = state_dir / "manifest.toml"
    if not manifest.exists():
        return {}
    try:
        doc = tomllib.loads(read_toml_text(manifest))
    except (OSError, ValueError) as exc:
        raise ValueError(f"unparseable BinSync manifest {manifest}: {exc}") from exc
    out: dict[str, str] = {}
    for key in (
        "exported_at",
        "content_hash",
        "commit",
        "target",
        "binary_hash",
        "input_hash",
        "metadata_schema",
    ):
        val = doc.get(key)
        if key == "metadata_schema" and isinstance(val, int) and not isinstance(val, bool):
            val = str(val)
        if key in doc and not isinstance(val, str):
            raise ValueError(f"invalid BinSync manifest field {key!r} in {manifest}")
        if isinstance(val, str) and val.strip():
            out[key] = val.strip()
    return out


def load_binsync_structs(state_dir: Path) -> dict[str, dict[str, object]]:
    """Load ``structs/*.toml`` declib Structs.

    Returns ``{name: {"definition": synthesized_typedef, "size": total_size, "fields": {name:
    {"type", "offset", "size"}}}}``.  The synthesized definition lets the
    import path reuse the same shared type-model validation as before.
    """
    from rebrew.binsync import serial

    structs: dict[str, dict[str, object]] = {}
    structs_dir = state_dir / serial.STRUCTS_DIR
    if not structs_dir.is_dir():
        return structs
    with os.scandir(structs_dir) as entries_iter:
        toml_names = sorted(entry.name for entry in entries_iter if entry.name.endswith(".toml"))
    for filename in toml_names:
        toml_path = structs_dir / filename
        struct = serial.load_artifact(toml_path, "struct")
        if struct is None:
            continue
        name = struct.name
        if not isinstance(name, str) or not name.strip():
            name = filename[:-5]
        members: dict[int, Any] = dict(struct.members or {})
        fields: dict[str, dict[str, object]] = {}
        lines: list[str] = []
        for offset in sorted(members):
            member = members[offset]
            # Spliced into the declaration: a bad name could close the body and add code.
            if not is_safe_c_ident(member.name):
                log.warning("skipping struct %s member at offset %s: bad name", name, offset)
                continue
            member_type = member.type or "int"
            parsed_member_size = try_parse_int(member.size or 0)
            fields[member.name] = {
                "type": member_type,
                "offset": offset,
                # A negative member size walks layout arithmetic backwards.
                "size": parsed_member_size
                if parsed_member_size is not None and parsed_member_size >= 0
                else 0,
            }
            lines.append(f"\t{member_type} {member.name};")
        definition = f"typedef struct {name} {{\n" + "\n".join(lines) + f"\n}} {name};"
        parsed_struct_size = try_parse_int(struct.size or 0)
        structs[name.strip()] = {
            "definition": definition,
            "fields": fields,
            "size": parsed_struct_size
            if parsed_struct_size is not None and parsed_struct_size >= 0
            else 0,
        }
    return structs


def load_binsync_enums(state_dir: Path) -> dict[str, dict[str, object]]:
    """Load ``enums.toml`` declib Enums.

    Returns ``{name: {"definition": synthesized_typedef, "members":
    {MEMBER: int}}}``.  declib carries no enum body text, so the definition is
    synthesized from the members for the import path."""
    from rebrew.binsync import serial

    enums: dict[str, dict[str, object]] = {}
    for enum in serial.load_many(state_dir / serial.ENUMS_FILE, "enum"):
        name = enum.name
        if not isinstance(name, str) or not name.strip():
            continue
        raw_members: dict[str, int] = {}
        for key, value in (enum.members or {}).items():
            parsed = try_parse_int(value)
            if parsed is None:
                log.warning(
                    "skipping enum %s member %r: value %r is not an int",
                    name,
                    key,
                    value,
                )
                continue
            raw_members[str(key)] = parsed
        # A non-identifier would inject more than a member into the enumerator list.
        members = {k: v for k, v in raw_members.items() if is_safe_c_ident(k)}
        # Sorted: set order follows per-process str hashing.
        for skipped in sorted(raw_members.keys() - members.keys()):
            log.warning("skipping enum %s member %r: not an identifier", name, skipped)
        if not members:
            continue
        body = ", ".join(f"{member} = {value}" for member, value in members.items())
        definition = f"typedef enum {{ {body} }} {name};"
        enums[name.strip()] = {"definition": definition, "members": members}
    return enums


def load_binsync_typedefs(state_dir: Path) -> dict[str, dict[str, object]]:
    """Load ``typedefs.toml`` declib Typedefs.

    Returns ``{name: {"definition": synthesized_typedef, "type": underlying}}``.
    """
    from rebrew.binsync import serial

    typedefs: dict[str, dict[str, object]] = {}
    for typedef in serial.load_many(state_dir / serial.TYPEDEFS_FILE, "typedef"):
        name = typedef.name
        if not isinstance(name, str) or not name.strip():
            continue
        underlying = typedef.type if isinstance(typedef.type, str) else ""
        definition = " ".join(f"typedef {underlying} {name};".split())
        typedefs[name.strip()] = {"definition": definition, "type": underlying}
    return typedefs


def index_local_and_catalog(cfg: ProjectConfig) -> tuple[dict[int, object], dict[int, int]]:
    """Index local annotations by VA, and catalog-only VAs by their size.

    The catalog (discovery inventory, the project file) is the ground-truth
    layout even without a .c file. Catalog-only VAs go in the second map so
    callers can surface them (stub-able / new-in-BinSync) without overwriting
    annotations; it carries only the size, the one property callers read.
    """
    local_entries = scan_reversed_dir(cfg.reversed_dir, cfg=cfg, similarity=False)
    local_by_va: dict[int, object] = {}
    for e in local_entries:
        va = getattr(e, "va", None)
        if va is not None and (va not in local_by_va or getattr(e, "kind", "") == "FUNCTION"):
            # FUNCTION wins; DATA/GLOBAL only fill an empty VA
            local_by_va[va] = e

    catalog_sizes: dict[int, int] = {}
    try:
        with warnings_filters_locked(), warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            funcs = cached_function_list(cfg)
        registry = build_function_registry(funcs, cfg, cfg.target_binary)
        for va, reg_entry in registry.items():
            if va in local_by_va:
                continue
            if reg_entry.get("is_thunk"):
                continue
            size = try_parse_int(reg_entry.get("canonical_size", 0) or 0) or 0
            if size <= 0:
                continue
            catalog_sizes[va] = size
    except Exception:
        # An empty catalog means "nothing to import"; a failed scan must not
        # look like that, or create-missing skips catalog-only functions for good.
        log.warning(
            "catalog scan failed: BinSync import will not see catalog-only functions",
            exc_info=True,
        )

    return local_by_va, catalog_sizes


# ---------------------------------------------------------------------------
# Result-dict readers
# ---------------------------------------------------------------------------


def result_count(result: dict[str, object], key: str, default: int = 0) -> int:
    """Read a counter out of an export/import result, narrowing the ``object`` value.

    A result that reaches a CLI printer may have been through a JSON round-trip,
    so the value is checked rather than asserted. ``bool`` is an ``int``
    subclass; ``True`` must not count as one applied row.
    """
    value = result.get(key, default)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"result field {key!r} is not an int: {value!r}")
    return value


def result_rows(result: dict[str, object], key: str) -> list[dict[str, Any]]:
    """Read a list-of-mappings field out of an export/import result."""
    value = _result_list(result, key)
    rows: list[dict[str, Any]] = []
    for row in value:
        if not isinstance(row, dict):
            raise TypeError(f"result field {key!r} holds a non-mapping row: {row!r}")
        rows.append(row)
    return rows


def result_paths(result: dict[str, object], key: str) -> list[str]:
    """Read a list-of-path-strings field out of an export/import result."""
    return [str(item) for item in _result_list(result, key)]


def module_predicate(wanted: str | None) -> Callable[[str], bool]:
    """Build the ``--module`` row filter for an already-canonical *wanted* name.

    The filter and the stored row meet in
    :func:`~rebrew.utils.preset_module_key` (NFC, then upper), the spelling every
    metadata writer emits, so ``--module server`` selects the same rows as
    ``--module SERVER`` instead of skipping all of them.  ``None`` (no
    ``--module``) passes every row.
    """
    return lambda local_module: wanted is None or preset_module_key(local_module) == wanted


def _result_list(result: dict[str, object], key: str) -> list[Any]:
    """Read the list behind *key*, treating an absent or null field as empty."""
    value = result.get(key) or []
    if not isinstance(value, list):
        raise TypeError(f"result field {key!r} is not a list: {value!r}")
    return value


#: One per-file entry in :class:`DeclCache`: the file's bindings plus its
#: parsed externs (``None`` until a match needs them).
type _DeclFileCacheEntry = tuple[list[SourceBinding], dict[str, ExternVar] | None]


@dataclass
class DeclCache:
    """Batch cache shared by ``resolve_global_names``/``resolve_global_types``.

    ``files`` memoizes per-file bindings/externs; ``source_paths`` memoizes
    the discovered source list (``None`` until the first tree walk), so a
    miss on a filepath that does not resolve costs one walk per batch, not
    one per entry.
    """

    files: dict[Path, _DeclFileCacheEntry] = dataclasses.field(default_factory=dict)
    source_paths: Sequence[Path] | None = None
    _va_index: dict[Path, dict[int, list[SourceBinding]]] = dataclasses.field(default_factory=dict)


def global_name_and_type(
    cfg: Any, va: int, filepath: str, *, cache: DeclCache | None = None
) -> tuple[str | None, str | None]:
    """Resolve a canonical data identity to its actual C declaration.

    *cache* (batch callers) memoizes per-file bindings and parsed externs,
    so N globals in one file cost one parse instead of N full scans.
    """
    from rebrew.c_syntax.parser import find_extern_variables
    from rebrew.metadata.bindings import DATA_KINDS, read_source_bindings
    from rebrew.source.discovery import iter_sources

    directory = getattr(cfg, "reversed_dir", None)
    if directory is None:
        return None, None
    candidate = Path(directory) / filepath if filepath else None
    if candidate is not None and (
        (cache is not None and candidate in cache.files) or candidate.is_file()
    ):
        paths: Sequence[Path] = (candidate,)
    elif cache is not None:
        # Batch callers (resolve_global_names/types) share one cache dict
        # across many entries. The old fallback re-walked the whole tree
        # (iter_sources scandir) on every call whose filepath did not
        # resolve, even though the per-file bindings were already cached —
        # O(entries x tree). Cache the discovered list itself on the cache,
        # so repeat misses reuse one walk.
        if cache.source_paths is None:
            cache.source_paths = iter_sources(Path(directory), cfg)
        paths = cache.source_paths
    else:
        paths = iter_sources(Path(directory), cfg)
    cfg_module = getattr(cfg, "module", "")
    for path in paths:
        cached_entry = cache.files.get(path) if cache is not None else None
        if cached_entry is not None:
            bindings, variables = cached_entry
        else:
            bindings = read_source_bindings(
                path,
                metadata_dir=getattr(cfg, "metadata_dir", None),
                project_root=getattr(cfg, "root", None),
            )
            variables = None
            if cache is not None:
                cache.files[path] = (bindings, None)
        if cache is not None:
            va_map = cache._va_index.get(path)
            if va_map is None:
                va_map = {}
                for b in bindings:
                    if b.kind in DATA_KINDS:
                        va_map.setdefault(b.va, []).append(b)
                cache._va_index[path] = va_map
            candidates = va_map.get(va)
            if not candidates:
                continue
            matching = (
                [b for b in candidates if b.module == cfg_module] if cfg_module else candidates
            )
        else:
            matching = [
                b
                for b in bindings
                if b.va == va
                and b.kind in DATA_KINDS
                and (not cfg_module or b.module == cfg_module)
            ]
        if not matching:
            continue
        if variables is None:
            text, _ = read_source_text(path)
            variables = {v.name: v for v in find_extern_variables(text, include_definitions=True)}
            if cache is not None:
                cache.files[path] = (bindings, variables)
        for binding in matching:
            variable = variables.get(binding.name)
            if variable is not None:
                return variable.name, variable.type_str
    return None, None


def resolve_global_types(
    cfg: ProjectConfig, global_entries: Sequence[object], *, cache: DeclCache | None = None
) -> dict[int, str]:
    """Map VA → C type string for each global entry.

    Uses :func:`rebrew.c_syntax.parser.find_extern_variables` on the C declaration
    bound to each data row, which is the authoritative source (also handles
    non-extern DATA declarations).  Falls back to
    :func:`rebrew.data.scan.scan_globals` name→type index when the direct
    parse finds no extern.
    """
    va_to_type: dict[int, str] = {}
    if not global_entries:
        return va_to_type

    name_to_type: dict[str, str] | None = None
    _cache: DeclCache = cache if cache is not None else DeclCache()
    for e in global_entries:
        va = getattr(e, "va", 0)
        if va in va_to_type:
            continue
        filepath = getattr(e, "filepath", "")
        _decl_name, found_type = global_name_and_type(cfg, va, filepath, cache=_cache)
        if found_type:
            va_to_type[va] = found_type
            continue
        # Scan once on a declaration miss, including diagnostics for unnamed rows.
        if name_to_type is None:
            name_to_type = {}
            try:
                from rebrew.data.scan import scan_globals

                scan = scan_globals(cfg.reversed_dir, cfg=cfg)
                for ge in scan.globals.values():
                    if ge.type_str and not ge.conflict and ge.name and ge.name != "unknown":
                        name_to_type[ge.name] = ge.type_str
            except Exception:
                log.warning(
                    "scan_globals unavailable for type resolution in %s; "
                    "data types fall back to declaration parsing only",
                    cfg.reversed_dir,
                    exc_info=True,
                )
        gname = getattr(e, "symbol", "") or getattr(e, "name", "")
        if gname in name_to_type:
            va_to_type[va] = name_to_type[gname]

    return va_to_type


def resolve_global_names(
    cfg: ProjectConfig, global_entries: Sequence[object], *, cache: DeclCache | None = None
) -> dict[int, str]:
    """Map VA → variable name for each DATA/GLOBAL entry.

    A data row may carry no ``name``/``symbol``.  This helper extracts the
    real variable name from the C declaration bound to the row, so that
    ``global_vars.toml`` contains ``g_szBuffer`` rather than ``g_01008000``.
    Falls back to ``g_<hex>`` when the declaration cannot be resolved.
    """
    va_to_name: dict[int, str] = {}
    _cache: DeclCache = cache if cache is not None else DeclCache()
    for e in global_entries:
        va = getattr(e, "va", 0)
        existing = getattr(e, "symbol", "") or getattr(e, "name", "")
        if existing:
            va_to_name[va] = existing
            continue
        filepath = getattr(e, "filepath", "")
        decl_name, _ = global_name_and_type(cfg, va, filepath, cache=_cache)
        if decl_name:
            va_to_name[va] = decl_name
        else:
            va_to_name[va] = f"g_{va:08x}"
    return va_to_name


def locals_map(entry: object) -> dict[int, dict[str, object]]:
    """``{offset: {"name", "type", "size"}}`` from an annotation's LOCALS metadata."""
    raw = getattr(entry, "locals", None)
    if not isinstance(raw, dict):
        return {}
    out: dict[int, dict[str, object]] = {}
    for key, value in raw.items():
        if not isinstance(value, dict):
            continue
        try:
            offset = parse_int_literal(str(key))
        except TypeError, ValueError:
            continue
        out[offset] = value
    return out


# ---------------------------------------------------------------------------
# Canonical projections and the last successfully shared field values
# ---------------------------------------------------------------------------


@lru_cache(maxsize=4096)
def _normalize_prototype_cached(proto: str) -> str:
    text = strip_body(proto).strip().rstrip(";").strip()
    if not text:
        return ""
    span = prototype_name_span(text)
    if span:
        _name, start, end = span
        encoded = text.encode("utf-8", errors="surrogateescape")
        text = (encoded[:start] + b"__rebrew_function" + encoded[end:]).decode(
            "utf-8", errors="surrogateescape"
        )
    text = " ".join(text.split())
    return _PUNCT_SPACE_RE.sub(r"\1", text)


def normalize_prototype(proto: str) -> str:
    """Canonical signature for sync comparisons, without body or cosmetic spacing."""
    if not proto:
        return ""
    return _normalize_prototype_cached(proto)


def normalize_comment_text(text: Any) -> str:
    """Comment text with every whitespace run folded to one space.

    declib's ``Comment`` re-wraps text at 100 columns when it loads or builds
    an artifact, so a note that went out as one line comes back with line
    breaks, including one after the hyphen of a hyphenated word
    (``double-\nfree``).  Comparing the folded text lets that round trip
    settle instead of reading as a remote edit on every pull.
    """
    return " ".join(_WRAPPED_HYPHEN_RE.sub("-", str(text or "")).split())


#: A line break textwrap inserted after a hyphen (it breaks on hyphens).
_WRAPPED_HYPHEN_RE = re.compile(r"(?<=\w)-\n[ \t]*")


def normalize_sync_value(field: str, value: Any, *, kind: str = "function") -> Any:
    """Normalize native fields identically for baseline, push, pull and diff."""
    if field == "name":
        text = str(value or "").strip()
        if kind == "function":
            # The sync name is the linker symbol. ``hook@@12`` and ``_hook``
            # are one C function; stripping one ``_`` left the decoration.

            text = c_name_from_symbol(text)
        return fold_ident(text)
    if field == "prototype":
        return normalize_prototype(str(value or ""))
    if field == "size":
        # as_metadata_int rejects floats past 2**53 and non-integral floats;
        # this tighter 1e15 bound stays as the sync-side byte-count ceiling.
        # A negative size synced into metadata shrinks layout; a float past
        # the mantissa bound is not an exact byte count.
        if value in (None, ""):
            return 0
        if type(value) is int:
            if value < 0:
                raise ValueError(f"expected non-negative size, got {value}")
            return value
        if type(value) is str and value.isascii() and value.isdigit():
            return int(value)
        if isinstance(value, float) and (not value.is_integer() or abs(value) >= 1e15):
            raise ValueError(f"expected int size, got {value!r}")
        parsed = as_metadata_int(value)
        if parsed < 0:
            raise ValueError(f"expected non-negative size, got {parsed}")
        return parsed
    if field == "stack_vars":
        # ``try_parse_int(-3) or 0`` keeps -3; a negative stack-var size
        # corrupts frame layout on import.
        if not value:
            return {}
        normalized: dict[str, dict[str, Any]] = {}
        for k, v in value.items():
            if not isinstance(v, dict):
                continue
            raw_size = v.get("size")
            if type(raw_size) is int:
                size_int = max(raw_size, 0)
            else:
                size = try_parse_int(raw_size or 0)
                size_int = size if size is not None and size >= 0 else 0
            if type(k) is int:
                key_str = str(k)
            elif (
                type(k) is str
                and k.isascii()
                and (k.isdigit() or (len(k) > 1 and k[0] == "-" and k[1:].isdigit()))
            ):
                key_str = str(int(k))
            else:
                key_str = str(parse_int_literal(str(k)))
            normalized[key_str] = {
                "name": v.get("name") or "",
                "type": v.get("type") or "",
                "size": size_int,
            }
        return normalized
    if field == "comments":
        if not value:
            return {}
        return {
            f"0x{(k if type(k) is int else parse_int_literal(str(k))):08x}": (
                {**v, "comment": normalize_comment_text(v.get("comment"))}
                if isinstance(v, dict)
                else v
            )
            for k, v in value.items()
        }
    if field == "note":
        return normalize_comment_text(value)
    if field in {"ghidra", "type"}:
        return str(value or "").strip()
    if isinstance(value, str):
        return value.strip()
    return value


def keys_by_va(records: dict[str, dict[str, Any]], kind: str) -> dict[int, str]:
    """``{va: sync key}`` for the *kind* records, the first key per VA."""
    keys: dict[int, str] = {}
    prefix = f"{kind}."
    for key in records:
        _, _, va_text = key.rpartition(".")
        if not key.startswith(prefix) or not va_text.startswith("0x"):
            continue
        try:
            va = int(va_text, 16)
        except ValueError:
            continue
        if va_text == f"0x{va:x}":
            keys.setdefault(va, key)
    return keys


def local_sync_records(
    cfg: ProjectConfig,
    entries: Sequence[Any] | None = None,
    *,
    type_records: dict[str, dict[str, Any]] | None = None,
    type_blocks_out: dict[Path, tuple[list[str], list[str], list[str]]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Project native field values from the same annotations all sync paths use."""
    from rebrew.config import target_module
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import clone_plain

    if entries is None:
        indexed, _ = index_local_and_catalog(cfg)
        entries = list(indexed.values())
    globals_ = [e for e in entries if getattr(e, "is_data", False)]
    decl_cache = DeclCache()
    names = resolve_global_names(cfg, globals_, cache=decl_cache)
    types = resolve_global_types(cfg, globals_, cache=decl_cache)
    # One locked-table read each, not a per-entry get_entry/get_data_entry
    # (one fingerprint per row). The per-entry copy keeps entries isolated.
    data_rows = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    function_rows = load_metadata(cfg.metadata_dir, deepcopy=False)
    default_module = target_module(cfg)
    default_nfc = nfc_module(default_module)
    default_mod_key = preset_module_key(default_module)
    fn_rules = tuple(
        (field, attr) for field, (attr, _direction) in SYNC_FIELD_RULES["function"].items()
    )
    gl_rules = tuple(
        (field, attr) for field, (attr, _direction) in SYNC_FIELD_RULES["global"].items()
    )
    records: dict[str, dict[str, Any]] = {}
    for entry in entries:
        address = getattr(entry, "va", None)
        if address is None:
            continue
        parsed_va = _fast_parse_int(address)
        if parsed_va is None:
            continue
        va = parsed_va
        is_data = bool(getattr(entry, "is_data", False))
        kind = "global" if is_data else "function"
        module = getattr(entry, "module", "") or default_module
        if module == default_module:
            mod_nfc = default_nfc
            mod_key = default_mod_key
        else:
            mod_nfc = nfc_module(module)
            mod_key = preset_module_key(module)
        key = (mod_nfc, va)
        rules = gl_rules if is_data else fn_rules
        fields = {field: getattr(entry, attr, "") for field, attr in rules}
        if is_data:
            row = data_rows.get(key)
            if row:
                for k in fields:
                    if k in row:
                        v = row[k]
                        fields[k] = (
                            v if type(v) in (str, int, float, bool, type(None)) else clone_plain(v)
                        )
            fields["name"] = fields.get("name") or names.get(va) or f"g_{va:08x}"
            fields["type"] = fields.get("type") or types.get(va) or "char"
        else:
            # Undecorated C name for Ghidra (``_x@4`` -> ``x``); decoration stays local.
            fields["name"] = (
                c_name_from_symbol(str(fields.get("name") or ""))
                or str(getattr(entry, "name", "") or "")
                or f"func_{va:08x}"
            )
            if not is_safe_c_ident(fields["name"]):
                # A catalog label (``fcn.<va>``) or a prose row name cannot be
                # a symbol in Ghidra; export reports the prose case.
                fields["name"] = f"func_{va:08x}"
            # A Ghidra name equal to the own name (decorated or not) is no alternate.
            ghidra_val = fields.get("ghidra")
            if ghidra_val and normalize_sync_value("name", ghidra_val) == normalize_sync_value(
                "name", fields["name"]
            ):
                fields["ghidra"] = ""
            row = function_rows.get(key)
            if row:
                raw_locals = row.get("locals")
                raw_comments = row.get("comments")
                fields["stack_vars"] = (
                    clone_plain(raw_locals) if raw_locals else fields.get("stack_vars") or {}
                )
                fields["comments"] = (
                    clone_plain(raw_comments) if raw_comments else fields.get("comments") or {}
                )
            else:
                fields["stack_vars"] = fields.get("stack_vars") or {}
                fields["comments"] = fields.get("comments") or {}
        records[f"{kind}.{mod_key}.0x{va:x}"] = fields
    # Callers that already hold a type scan (export/import pass their
    # before-scan) reuse it instead of re-extracting every definition file.
    records.update(
        type_records
        if type_records is not None
        else type_sync_records(cfg, type_blocks_out=type_blocks_out)
    )
    return records


def remote_sync_records(
    cfg: ProjectConfig,
    state_dir: Path,
    funcs: dict[int, dict[str, Any]] | None = None,
    globals_: dict[int, dict[str, Any]] | None = None,
    local: dict[str, dict[str, Any]] | None = None,
    *,
    comments: dict[int, dict[str, Any]] | None = None,
    structs: dict[str, dict[str, object]] | None = None,
    enums: dict[str, dict[str, object]] | None = None,
    typedefs: dict[str, dict[str, object]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Read native records under their local module identity; ignore private fields."""
    from rebrew.config import target_module

    # One comments.toml read when this call also has to load the function map:
    # load_binsync_state folds provenance from the same map.
    if funcs is None or globals_ is None:
        if comments is None:
            comments = load_binsync_comments(state_dir)
        funcs, globals_ = load_binsync_state(state_dir, comments=comments)
    local = local or _EMPTY_DICT
    local_keys: dict[tuple[str, str], str] = {}
    for key in local:
        kind, dot, rest = key.partition(".")
        if dot and kind in ("function", "global"):
            local_keys.setdefault((kind, rest.rpartition(".")[2]), key)
    default_mod_key = preset_module_key(target_module(cfg))
    records: dict[str, dict[str, Any]] = {}
    for kind, source in (("function", funcs), ("global", globals_)):
        allowed_fields = SYNC_FIELD_RULES[kind]
        prefix = f"{kind}.{default_mod_key}."
        for va, entry in source.items():
            va_hex = f"0x{va:x}"
            key = local_keys.get((kind, va_hex))
            if key is None:
                key = f"{prefix}{va_hex}"
            records[key] = {k: v for k, v in entry.items() if k in allowed_fields}
    function_records: dict[str, list[dict[str, Any]]] = {}
    for key, fields in records.items():
        if key.startswith("function."):
            function_records.setdefault(key.rpartition(".")[2], []).append(fields)
    loaded_comments = comments if comments is not None else load_binsync_comments(state_dir)
    for addr, comment in loaded_comments.items():
        text = str(comment.get("comment") or "")
        if text.startswith((_NOTE_PREFIX, _GHIDRA_PREFIX)):
            continue
        owner = comment.get("func_addr")
        # bool is an int subclass; True must not attach a comment at VA 1.
        if type(owner) is not int:
            continue
        targets = function_records.get(f"0x{owner:x}")
        if targets:
            addr_key = f"0x{addr:08x}"
            for fields in targets:
                fields.setdefault("comments", {})[addr_key] = {
                    "comment": text,
                    "func_addr": owner,
                }
    if structs is None and enums is None and typedefs is None:
        records.update(incoming_type_records(state_dir))
    else:
        records.update(
            incoming_type_records(state_dir, structs=structs, enums=enums, typedefs=typedefs)
        )
    return records


def records_hash(records: dict[str, dict[str, Any]]) -> str:
    """Stable SHA256 of the canonical integration projection; excludes edit stamps."""
    normalized: dict[str, dict[str, Any]] = {}
    for key, fields in records.items():
        kind = key.partition(".")[0]
        normalized[key] = {
            field: normalize_sync_value(field, value, kind=kind) for field, value in fields.items()
        }
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def artifact_hash(state_dir: Path) -> str:
    """Hash artifact paths and content, including removals, excluding sync bookkeeping."""

    digest = hashlib.sha256()
    entries: list[tuple[tuple[str, ...], str, str]] = []
    if state_dir.is_dir():
        stack: list[tuple[str, tuple[str, ...], str]] = [(os.fspath(state_dir), (), "")]
        while stack:
            dirpath, rel_parts, rel_prefix = stack.pop()
            try:
                with os.scandir(dirpath) as it:
                    for entry in it:
                        name = entry.name
                        if entry.is_dir(follow_symlinks=True):
                            if name != ".git" and not entry.is_symlink():
                                stack.append(
                                    (entry.path, (*rel_parts, name), f"{rel_prefix}{name}/")
                                )
                        elif name.endswith(".toml") and name != "manifest.toml":
                            entries.append(((*rel_parts, name), f"{rel_prefix}{name}", entry.path))
            except OSError:
                continue
    entries.sort(key=lambda item: item[0])
    for _rel_parts, rel_posix, full_path in entries:
        name_bytes = rel_posix.encode("utf-8", errors="surrogateescape")
        digest.update(len(name_bytes).to_bytes(8, "big") + name_bytes)
        try:
            # Streamed: read_bytes() pinned each artifact whole only to hash it.
            with Path(full_path).open("rb") as stream:
                size = os.fstat(stream.fileno()).st_size
                digest.update(size.to_bytes(8, "big"))
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
        except OSError as exc:
            raise OSError(f"cannot hash BinSync artifact {full_path}: {exc}") from exc
    return digest.hexdigest()


def sync_baseline_path(cfg: ProjectConfig, state_dir: Path) -> Path:
    """A project-local sidecar for this integration directory and target module."""

    from rebrew.config import target_module

    identity = f"{state_dir.resolve()}\0{target_module(cfg)}"
    # ``surrogatepass``: a state dir name with non-UTF-8 bytes arrives as
    # surrogateescape halves with no strict UTF-8 form; valid text hashes
    # identically either way, so existing sidecar names stand.
    key = hashlib.sha256(identity.encode("utf-8", "surrogatepass")).hexdigest()[:24]
    root = Path(getattr(cfg, "root", None) or Path(cfg.reversed_dir).parent)
    return root / ".rebrew" / "sync" / f"{key}.toml"


_BINARY_IDENTITY_CACHE: dict[tuple[str, int, int, int, int], str] = {}
_BINARY_IDENTITY_CACHE_MAX = 8
#: Locked: concurrent ops dispatch (and verify/GA workers) share the memo;
#: an unlocked clear-then-store drops a peer's just-stored entry and races
#: the dict itself on free-threaded builds (same hazard as the
#: ``metadata_dir`` cache in ``rebrew.config.project``).
_BINARY_IDENTITY_CACHE_LOCK = threading.Lock()


def binary_identity(cfg: ProjectConfig) -> str:
    """BinSync's native binary fingerprint, empty only when no binary is available.

    One export/import calls this from ``sync_health``, ``acknowledge_sync``
    and ``load_sync_baseline`` (plus a manifest read), each re-MD5ing the
    whole target binary. Memoize on ``(path, ino, size, mtime_ns,
    ctime_ns)`` — the full stat identity every sibling memo keys on — so a
    content edit, replacement, or same-size rewrite that only restored
    ``mtime_ns`` misses; only an equal-stat rewrite (inside the racily
    fresh window, where even ``ctime_ns`` ties) would serve stale.
    """
    from rebrew.utils import md5_file

    binary = getattr(cfg, "target_binary", None)
    if not binary:
        return ""
    path = Path(binary)
    try:
        st = path.stat()
    except OSError:
        return ""
    key = (str(path), st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    with _BINARY_IDENTITY_CACHE_LOCK:
        cached = _BINARY_IDENTITY_CACHE.get(key)
        if cached is not None:
            return cached
    digest = md5_file(path)
    with _BINARY_IDENTITY_CACHE_LOCK:
        # Re-check: a peer may have stored this key while we hashed.
        cached = _BINARY_IDENTITY_CACHE.get(key)
        if cached is not None:
            return cached
        if len(_BINARY_IDENTITY_CACHE) >= _BINARY_IDENTITY_CACHE_MAX:
            _BINARY_IDENTITY_CACHE.clear()
        _BINARY_IDENTITY_CACHE[key] = digest
        return digest


def _dump_baseline_toml(doc: dict[str, Any]) -> str:
    """Serialize a sync baseline document via rtoml, falling back to tomlkit."""
    try:
        return rtoml.dumps(doc)
    except rtoml.TomlSerializationError, TypeError, ValueError:
        return tomlkit.dumps(doc)


def _load_sync_baseline_at(path: Path, expected_hash: str) -> dict[str, dict[str, Any]]:
    """Load acknowledged values from an already-resolved baseline *path*."""
    # read_toml_text (utf-8-sig): tomllib.load rejects a BOM a Windows
    # editor may have added to the baseline sidecar.
    try:
        text = read_toml_text(path)
    except FileNotFoundError:
        return {}
    try:
        doc = rtoml.loads(text)
    except rtoml.TomlParsingError, RecursionError:
        try:
            doc = tomllib.loads(text)
        except RecursionError as exc:
            raise ValueError(f"invalid sync baseline {path}") from exc
    if doc.get("format") != 1 or not isinstance(doc.get("records"), dict):
        raise ValueError(f"invalid sync baseline {path}")
    if doc.get("binary_hash", "") != expected_hash:
        return {}
    records = doc["records"]
    if any(not isinstance(v, dict) for v in records.values()):
        raise ValueError(f"invalid sync baseline records in {path}")
    result = {str(k): dict(v) for k, v in records.items()}
    for key, fields in result.items():
        if not key.startswith("struct."):
            continue
        definition = fields.get("definition")
        if isinstance(definition, dict) and not (
            type(definition.get("size")) is int and definition["size"] >= 0
        ):
            # Old baselines shared only the member extent, without tail padding.
            # A bool or negative size is damaged, not an extent: bool is an
            # int subclass, so ``isinstance(True, int)`` would keep it.
            if "size" in definition:
                raise ValueError(f"invalid sync baseline struct {key} in {path}")
            if any(
                not isinstance(member, dict)
                or not all(
                    type(member.get(k)) is int and member[k] >= 0 for k in ("offset", "size")
                )
                for member in definition.values()
            ):
                raise ValueError(f"invalid sync baseline struct {key} in {path}")
            extent = max(
                (int(member["offset"]) + int(member["size"]) for member in definition.values()),
                default=0,
            )
            fields["definition"] = {"size": extent, "members": definition}
    return result


def load_sync_baseline(
    cfg: ProjectConfig, state_dir: Path, *, binary_hash: str | None = None
) -> dict[str, dict[str, Any]]:
    """Load acknowledged values; reject damaged sidecars and discard a foreign binary."""
    path = sync_baseline_path(cfg, state_dir)
    expected_hash = binary_identity(cfg) if binary_hash is None else binary_hash
    return _load_sync_baseline_at(path, expected_hash)


def sync_action(
    field: str, local: Any, remote: Any, base: dict[str, Any], *, kind: str = "function"
) -> str:
    """Three-way decision; an omitted remote field never authorizes a deletion."""
    if local is remote or (type(local) is type(remote) and local == remote):
        return "same"
    left = normalize_sync_value(field, local, kind=kind)
    right = normalize_sync_value(field, remote, kind=kind)
    if left == right:
        return "same"
    if field not in base:
        return "unbased"
    previous = base[field]
    if left == previous:
        return "deletion_required" if remote is None else "pull"
    if right == previous:
        return "push"
    return "conflict"


#: Per-baseline-path thread locks paired with the sidecar ``flock``. On Windows
#: ``msvcrt.locking`` raises after a short retry instead of waiting for another
#: thread of this process, so :func:`file_lock`'s contract requires a companion
#: thread lock (same pairing as :func:`rebrew.metadata.locking.file_transaction`
#: and BinSync repo git locks). Keyed by resolved baseline path so unrelated
#: peer baselines still acknowledge in parallel. Refcounted: the entry is
#: discarded when the last holder releases, so a long-lived process syncing
#: many peers does not pin one lock per baseline path forever.
@dataclass(slots=True)
class _SyncBaselineLock:
    lock: threading.Lock
    count: int = 0


_SYNC_BASELINE_THREAD_LOCKS: dict[str, _SyncBaselineLock] = {}
_SYNC_BASELINE_THREAD_LOCKS_GUARD = threading.Lock()


@contextlib.contextmanager
def _sync_baseline_thread_lock(path: Path) -> Generator[None]:
    """Hold the in-process lock pairing with *path*'s baseline flock."""
    try:
        key = str(path.resolve())
    except OSError:
        key = str(path)
    with _SYNC_BASELINE_THREAD_LOCKS_GUARD:
        entry = _SYNC_BASELINE_THREAD_LOCKS.get(key)
        if entry is None:
            entry = _SyncBaselineLock(threading.Lock())
            _SYNC_BASELINE_THREAD_LOCKS[key] = entry
        entry.count += 1
        lock = entry.lock
    try:
        with lock:
            yield
    finally:
        with _SYNC_BASELINE_THREAD_LOCKS_GUARD:
            entry.count -= 1
            if entry.count == 0:
                del _SYNC_BASELINE_THREAD_LOCKS[key]


def acknowledge_sync(
    cfg: ProjectConfig,
    state_dir: Path,
    local: dict[str, dict[str, Any]],
    remote: dict[str, dict[str, Any]],
) -> None:
    """Advance only fields equal after successful application; preserve unresolved bases."""

    path = sync_baseline_path(cfg, state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    binary = binary_identity(cfg)
    with _sync_baseline_thread_lock(path), file_lock(path.with_suffix(".lock")):
        baseline = _load_sync_baseline_at(path, binary)
        changed = False
        for key in local.keys() & remote.keys():
            kind = key.partition(".")[0]
            local_fields = local[key]
            remote_fields = remote[key]
            entry = baseline.get(key)
            for field, local_val in local_fields.items():
                remote_val = remote_fields.get(field)
                left = normalize_sync_value(field, local_val, kind=kind)
                if (
                    local_val is remote_val
                    or (type(local_val) is type(remote_val) and local_val == remote_val)
                    or left == normalize_sync_value(field, remote_val, kind=kind)
                ):
                    if entry is None:
                        entry = {field: left}
                        baseline[key] = entry
                        changed = True
                    elif field not in entry or entry[field] != left:
                        entry[field] = left
                        changed = True
        if changed:
            doc = {"format": 1, "binary_hash": binary, "records": baseline}
            atomic_write_locked(path, _dump_baseline_toml(doc))


def seed_peer_baseline(cfg: ProjectConfig, state_dir: Path, peer_dir: Path) -> None:
    """Fill a peer's baseline from what rebrew last shared through *state_dir*.

    A peer branch is reconciled against its own baseline (keyed by the
    peer's snapshot directory), so a field rebrew changed after the peer last
    synced reads as a local edit, not as the peer reverting it.  Fields the
    peer baseline has never recorded start from rebrew's own baseline: the
    value rebrew published, which a peer's differing value then edited.
    Only identities present in the peer's state are seeded.
    """

    binary = binary_identity(cfg)
    own = load_sync_baseline(cfg, state_dir, binary_hash=binary)
    if not own:
        return
    present = remote_sync_records(cfg, peer_dir).keys()
    path = sync_baseline_path(cfg, peer_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with _sync_baseline_thread_lock(path), file_lock(path.with_suffix(".lock")):
        baseline = _load_sync_baseline_at(path, binary)
        changed = False
        for key in present & own.keys():
            existing = baseline.get(key)
            merged = {**own[key], **(existing or _EMPTY_DICT)}
            if existing != merged:
                baseline[key] = merged
                changed = True
        if changed:
            doc = {"format": 1, "binary_hash": binary, "records": baseline}
            atomic_write_locked(path, _dump_baseline_toml(doc))


def _dir_has_toml(directory: Path) -> bool:
    """True when *directory* exists and contains at least one ``*.toml`` entry."""
    try:
        with os.scandir(directory) as it:
            return any(entry.name.endswith(".toml") for entry in it)
    except OSError:
        return False


def has_state_data(state_dir: Path) -> bool:
    """True when *state_dir* carries any artifact beyond ``metadata.toml``."""
    from rebrew.binsync import serial

    return (
        _dir_has_toml(state_dir / serial.FUNCTIONS_DIR)
        or _dir_has_toml(state_dir / serial.STRUCTS_DIR)
        or any(
            (state_dir / name).is_file()
            for name in (
                serial.GLOBAL_VARS_FILE,
                serial.COMMENTS_FILE,
                serial.ENUMS_FILE,
                serial.TYPEDEFS_FILE,
            )
        )
    )


def sync_origin(state_dir: Path) -> dict[str, str]:
    """External source facts, distinct from the rebrew command applying them."""

    origin = {"tool": "binsync"}
    metadata = state_dir / "metadata.toml"
    try:
        user = tomllib.loads(read_toml_text(metadata)).get("user")
    except FileNotFoundError:
        user = None
    if isinstance(user, str) and user:
        origin["user"] = user
    origin.update(
        {k: v for k, v in load_manifest(state_dir).items() if k in {"commit", "binary_hash"}}
    )
    origin["content_hash"] = artifact_hash(state_dir)
    return origin


def sync_health(
    cfg: ProjectConfig,
    state_dir: Path,
    local: dict[str, dict[str, Any]],
    remote: dict[str, dict[str, Any]],
    *,
    peer: bool = False,
    indexed: dict[int, Any] | None = None,
    content_hash: str | None = None,
    baseline: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Actionable freshness and field decisions shared by previews and sync commands.

    *peer* marks *state_dir* as another BinSync user's branch: that user holds
    only what they synced or edited, so an identity absent from it is not a
    removal and is left out of the field decisions.
    """
    from rebrew.metadata.document import FORMAT_VERSION

    manifest = load_manifest(state_dir)
    binary = binary_identity(cfg)
    stored_binaries = {manifest.get("binary_hash", "")}
    with contextlib.suppress(FileNotFoundError):
        stored_binaries.add((state_dir / "binary_hash").read_text(encoding="utf-8-sig").strip())
    issues: list[str] = []
    if binary and any(stored and stored != binary for stored in stored_binaries):
        issues.append("binary_mismatch")
    if manifest.get("metadata_schema") and manifest["metadata_schema"] != str(FORMAT_VERSION):
        issues.append("schema_mismatch")
    # ``content_hash`` lets a caller that just hashed (export's manifest
    # write, import's origin read) reuse it instead of re-walking the tree.
    current_hash = content_hash if content_hash is not None else artifact_hash(state_dir)
    if manifest.get("content_hash") and manifest["content_hash"] != current_hash:
        issues.append("remote_changed_since_export")
    local_hash = records_hash(local)
    if manifest.get("input_hash") and manifest["input_hash"] != local_hash:
        issues.append("local_changed_since_export")
    baseline_path = sync_baseline_path(cfg, state_dir)
    if baseline is None:
        baseline = _load_sync_baseline_at(baseline_path, binary)
    counts = dict.fromkeys(("push", "pull", "conflict", "unbased", "deletion_required"), 0)
    items: list[dict[str, Any]] = []
    all_keys = sorted(remote.keys()) if peer else sorted(local.keys() | remote.keys())
    for key in all_keys:
        kind = key.partition(".")[0]
        left = local.get(key, _EMPTY_DICT)
        right = remote.get(key, _EMPTY_DICT)
        base = baseline.get(key, _EMPTY_DICT)
        for field, (_attr, direction) in SYNC_FIELD_RULES[kind].items():
            left_val = left.get(field)
            right_val = right.get(field)
            action = sync_action(field, left_val, right_val, base, kind=kind)
            if action == "same":
                continue
            if direction == "push":
                action = "push"
            if action in counts:
                counts[action] += 1
            items.append(
                {
                    "identity": key,
                    "field": field,
                    "action": action,
                    "direction": direction,
                    "local": left_val,
                    "remote": right_val,
                }
            )
    stale_verification: list[str] = []
    stale_origins: list[dict[str, str]] = []
    from rebrew.compiler.cache import include_cache_scope, include_closure_cache
    from rebrew.compiler.overrides import batch_override_scope
    from rebrew.metadata.data import data_definition_hash
    from rebrew.source.discovery import contained_path, source_roots
    from rebrew.verify.hash import compiler_config_hash, entry_fingerprint, source_hash

    caches: dict[str, dict[tuple[str, int], dict[str, Any]] | None] = {
        "function": None,
        "data": None,
    }
    metadata_dir = cfg.metadata_dir
    indexed_local: dict[int, object] | None = indexed
    compiler_hash_val: str | None = None
    defines_json_val: str | None = None
    roots_val: tuple[Path, ...] | None = None
    path_cache: dict[str, Path | None] = {}
    closures = cfg.root / ".rebrew" / "include-closures.json"
    with include_closure_cache(closures), include_cache_scope(), batch_override_scope():
        for key, values in local.items():
            parsed = _sync_identity(key)
            if parsed is None:
                continue
            kind, module, va = parsed
            entry = _sync_metadata_entry(kind, (module, va), metadata_dir, caches)
            if not entry:
                continue
            origins = entry.get("origins")
            if origins:
                for field, origin in origins.items():
                    if (
                        isinstance(origin, dict)
                        and origin.get("value_hash")
                        and origin["value_hash"]
                        != sync_value_hash(field, values.get(field), kind=kind)
                    ):
                        stale_origins.append({"identity": key, "field": field})
            evidence = entry.get("verification")
            if not isinstance(evidence, dict) or not evidence:
                continue
            stale = evidence.get("status") != entry.get("status")
            if kind == "global" and evidence.get("definition_hash"):
                stale |= evidence["definition_hash"] != data_definition_hash(
                    module, va, entry, arch=getattr(cfg, "arch", "x86_32")
                )
            elif evidence.get("source_hash"):
                if indexed_local is None:
                    indexed_local, _ = index_local_and_catalog(cfg)
                if compiler_hash_val is None:
                    compiler_hash_val = compiler_config_hash(cfg)
                    defines_json_val = msgspec.json.encode(
                        sorted(getattr(cfg, "defines", None) or [])
                    ).decode("utf-8")
                    roots_val = source_roots(cfg)
                annotation = indexed_local.get(va)
                fingerprint = entry_fingerprint(cfg, annotation) if annotation is not None else None
                if fingerprint is None:
                    stale = True
                else:
                    current = {
                        "source_hash": fingerprint.source_hash,
                        "headers_hash": fingerprint.headers_fp,
                        "toolchain": fingerprint.toolchain,
                        "cflags": fingerprint.cflags,
                        "reference_size": str(fingerprint.size),
                        "compiler_hash": compiler_hash_val,
                        "defines": defines_json_val,
                    }
                    stale |= any(
                        evidence[field] != value
                        for field, value in current.items()
                        if field in evidence
                    )
                assert roots_val is not None
                raw_fp = getattr(annotation, "filepath", "")
                fp_key = str(raw_fp) if raw_fp else ""
                if fp_key in path_cache:
                    path = path_cache[fp_key]
                else:
                    path = contained_path(roots_val, raw_fp)
                    path_cache[fp_key] = path
                if path is None:
                    stale = True
                elif fingerprint is None:
                    try:
                        stale |= source_hash(path) != evidence["source_hash"]
                    except OSError:
                        stale = True
            if stale:
                stale_verification.append(key)
    return {
        "issues": issues,
        "stale_verification": stale_verification,
        "stale_origins": stale_origins,
        "pending": counts,
        "items": items,
        "baseline": str(baseline_path),
        "input_hash": local_hash,
        "metadata_schema": FORMAT_VERSION,
        "binary_hash": binary,
        "blocked": bool({"binary_mismatch", "schema_mismatch"} & set(issues)),
    }


_SYNC_ISSUES = {
    "binary_mismatch": "The BinSync state belongs to another binary.",
    "schema_mismatch": "The BinSync state has another metadata format.",
    "remote_changed_since_export": "The BinSync state changed since the last export.",
    "local_changed_since_export": "The project changed since the last export.",
}


def sync_health_messages(health: dict[str, Any], *, in_diff: bool = False) -> list[str]:
    """Plain summaries shared by the human push, pull and diff output paths.

    *in_diff* leaves out the pointer to ``binsync diff``, whose table follows.
    """
    messages = [
        _SYNC_ISSUES.get(issue, issue.replace("_", " ")) for issue in health.get("issues", [])
    ]
    pending = ", ".join(
        f"{count} {action.replace('_', ' ')}"
        for action, count in health.get("pending", {}).items()
        if count
    )
    if pending:
        pointer = "" if in_diff else ". 'rebrew binsync diff' lists them."
        messages.append(f"Pending: {pending}{pointer}")
    unresolved = [
        item
        for item in health.get("items", [])
        if item["action"] in {"conflict", "deletion_required"}
    ]
    for item in unresolved[:10]:
        messages.append(f"  {item['identity']} {item['field']}: {item['action'].replace('_', ' ')}")
    if len(unresolved) > 10:
        messages.append(f"  … and {len(unresolved) - 10} more; see --json health.items")
    for key, label in (
        ("stale_verification", "verification record"),
        ("stale_origins", "field origin"),
    ):
        count = len(health.get(key, []))
        if count:
            messages.append(f"{counted(count, label)} out of date")
    return messages


def prepare_sync_import(
    cfg: ProjectConfig,
    state_dir: Path,
    local: dict[str, dict[str, Any]],
    remote: dict[str, dict[str, Any]],
    funcs: dict[int, dict[str, Any]],
    globals_: dict[int, dict[str, Any]],
    *,
    accept_binsync: bool,
    accept_local: bool,
    peer: bool = False,
    health: dict[str, Any] | None = None,
    baseline: dict[str, dict[str, Any]] | None = None,
) -> tuple[
    dict[int, dict[str, Any]], dict[int, dict[str, Any]], set[tuple[int, str]], list[dict[str, str]]
]:
    """Filter incoming native fields with the same three-way decisions used by diff."""
    if accept_binsync and accept_local:
        raise ValueError("accept-binsync and accept-local are mutually exclusive")
    if baseline is None:
        baseline = load_sync_baseline(cfg, state_dir)
    if health is None:
        health = sync_health(cfg, state_dir, local, remote, peer=peer, baseline=baseline)
    if health["blocked"]:
        raise ValueError(f"sync refused: {', '.join(health['issues'])}")

    prepared = (
        {va: dict(row) for va, row in funcs.items()},
        {va: dict(row) for va, row in globals_.items()},
    )
    safe: set[tuple[int, str]] = set()
    conflicts: list[dict[str, str]] = []
    for key, fields in remote.items():
        kind, _dot, rest = key.partition(".")
        if kind not in {"function", "global"}:
            continue
        va = int(rest.rpartition(".")[2], 16)
        target = prepared[0 if kind == "function" else 1][va]
        if "comments" in fields:
            target["comments"] = fields["comments"]
        rules = SYNC_FIELD_RULES[kind]
        local_fields = local.get(key, _EMPTY_DICT)
        base_fields = baseline.get(key, _EMPTY_DICT)
        for field, value in fields.items():
            if rules[field][1] == "push":
                target.pop(field, None)
                continue
            local_val = local_fields.get(field)
            action = sync_action(field, local_val, value, base_fields, kind=kind)
            if action == "pull":
                safe.add((va, field))
            elif action == "push" or (action == "conflict" and not accept_binsync):
                if action == "conflict" and not accept_local:
                    conflicts.append(
                        {
                            "va": f"0x{va:08x}",
                            "field": field,
                            "local": str(local_fields.get(field, "")),
                            "binsync": str(value),
                            "action": "conflict",
                        }
                    )
                target.pop(field, None)
        # Keep the local label when its incoming name was filtered, so unrelated
        # global type/size changes still reach the existing writer.
        if "name" not in target and local_fields.get("name"):
            target["name"] = local_fields["name"]
    return *prepared, safe, conflicts


def record_sync_origins(
    cfg: ProjectConfig,
    state_dir: Path,
    before: dict[str, dict[str, Any]],
    after: dict[str, dict[str, Any]],
    remote: dict[str, dict[str, Any]],
) -> None:
    """Stamp only externally changed fields that actually landed in canonical metadata."""
    from rebrew.metadata.data import set_data_fields_batch
    from rebrew.metadata.functions import set_fields_batch

    origin = sync_origin(state_dir)
    function_updates: list[dict[str, Any]] = []
    data_updates: list[dict[str, Any]] = []
    caches: dict[str, dict[tuple[str, int], dict[str, Any]] | None] = {
        "function": None,
        "data": None,
    }
    for key in after.keys() & remote.keys():
        parsed = _sync_identity(key)
        if parsed is None:
            continue
        kind, module, va = parsed
        after_fields = after[key]
        before_fields = before.get(key, _EMPTY_DICT)
        accepted = {}
        for field, value in remote[key].items():
            normalized = normalize_sync_value(field, value, kind=kind)
            if normalized == normalize_sync_value(
                field, after_fields.get(field), kind=kind
            ) and normalized != normalize_sync_value(field, before_fields.get(field), kind=kind):
                accepted[field] = {
                    **origin,
                    "value_hash": sync_value_hash(field, normalized, kind=kind),
                }
        if not accepted:
            continue
        # One read-only snapshot per store for the whole reconciliation, not a
        # per-identity getter (re-fingerprint plus row copy each).
        entry = _sync_metadata_entry(kind, (module, va), cfg.metadata_dir, caches)
        origins = dict(entry.get("origins") or _EMPTY_DICT)
        if all(origins.get(field) == value for field, value in accepted.items()):
            continue
        origins.update(accepted)
        update = {
            "module": module,
            "va": va,
            "fields": {"origins": origins},
            "updated_by": "binsync-import",
        }
        (function_updates if kind == "function" else data_updates).append(update)
    set_fields_batch(cfg.metadata_dir, function_updates)
    set_data_fields_batch(cfg.metadata_dir, data_updates)


def merge_sync_record(
    key: str, local: dict[str, Any], remote: dict[str, Any], baseline: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    """Push local changes while retaining incoming/conflicting native field values."""

    kind = key.partition(".")[0]
    rules = SYNC_FIELD_RULES[kind]
    base = baseline.get(key, _EMPTY_DICT)
    result = dict(local)
    for field in local.keys() | remote.keys():
        if rules[field][1] == "push":
            continue
        action = sync_action(
            field,
            local.get(field),
            remote.get(field),
            base,
            kind=kind,
        )
        if action in {"pull", "conflict", "unbased", "deletion_required"}:
            if field in remote:
                result[field] = remote[field]
            elif action == "deletion_required":
                result.pop(field, None)
    return result


#: Spellings of C types that Win32 headers and Ghidra use for the same type.
#: Project typedefs (:func:`type_aliases`) extend and override these.
_BUILTIN_TYPE_ALIASES: dict[str, str] = {
    "BOOL": "int",
    "BYTE": "unsigned char",
    "CHAR": "char",
    "DWORD": "unsigned long",
    "HANDLE": "void *",
    "INT": "int",
    "LONG": "long",
    "LPCSTR": "const char *",
    "LPDWORD": "unsigned long *",
    "LPSTR": "char *",
    "LPVOID": "void *",
    "PVOID": "void *",
    "SHORT": "short",
    "UCHAR": "unsigned char",
    "UINT": "unsigned int",
    "ULONG": "unsigned long",
    "USHORT": "unsigned short",
    "WORD": "unsigned short",
    "byte": "unsigned char",
    "uchar": "unsigned char",
    "uint": "unsigned int",
    "ulong": "unsigned long",
    "ushort": "unsigned short",
}

#: An alias's underlying type must be this simple to substitute textually:
#: words and trailing pointers, nothing a function-pointer typedef carries.
_SIMPLE_TYPE_RE = re.compile(r"[A-Za-z_]\w*+(?: ++\w++)*+[\s*]*+\Z")

#: Rounds of alias substitution (an alias may name another alias).
_ALIAS_DEPTH = 4

_WORD_RE = re.compile(r"\b[A-Za-z_]\w*\b")

#: Hot-path patterns compiled once at module load.
_PUNCT_SPACE_RE = re.compile(r"(?:(?<!\s)\s++)?([(),;*])\s*+")
_STRUCT_OR_ENUM_RE = re.compile(r"\b(?:struct|enum)\b")


def type_aliases(
    cfg: ProjectConfig, *, local_records: dict[str, dict[str, Any]] | None = None
) -> dict[str, str]:
    """``{alias: underlying}`` for simple typedefs, Win32 spellings included.

    With *local_records*, read its ``typedef.*`` entries instead of scanning C sources.
    """
    if local_records is None:
        typedefs = ((name, t) for name, (_, t) in collect_typedef_definitions(cfg).items())
    else:
        typedefs = (
            (key.removeprefix("typedef."), record["definition"])
            for key, record in local_records.items()
            if key.startswith("typedef.")
        )
    return _BUILTIN_TYPE_ALIASES | {
        name: underlying
        for name, underlying in typedefs
        if underlying and _SIMPLE_TYPE_RE.match(underlying)
    }


def expand_type_aliases(text: str, aliases: dict[str, str]) -> str:
    """*text* with every alias word replaced by its underlying type, to a fixed point."""
    if not aliases:
        return text
    # Resolve each distinct word once against this alias table, then replay
    # the fixed rounds over words only. Byte-identical to substituting every
    # word each round: the rewrite of a word depends only on the word.

    def _expand_word(word: str) -> str:
        for _round in range(_ALIAS_DEPTH):
            expanded = _WORD_RE.sub(lambda m: aliases.get(m.group(), m.group()), word)
            if expanded == word:
                break
            word = expanded
        return word

    return _WORD_RE.sub(lambda m: _expand_word(m.group()), text)


_BODY_TOKEN_RE = re.compile(r"//[^\n]*|/\*[\s\S]*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|[{}]")
_BODY_KEEP_RE = re.compile(
    r"\b(?:struct|enum)\b[^{;]*\{|\b(?:typedef|pack|__asm|_asm|asm)\b|#\s*(?:if|else|elif|endif)"
)


def _blank_plain_function_bodies(source: str) -> str:
    """Replace top-level function bodies lacking type/pack/conditional syntax with spaces."""
    if "{" not in source or ")" not in source:
        return source
    parts: list[str] = []
    pos = 0
    depth = 0
    body_start = -1
    for match in _BODY_TOKEN_RE.finditer(source):
        tok = match.group()
        if tok == "{":
            if depth == 0:
                j = match.start() - 1
                while j >= 0 and source[j] in " \t\r\n":
                    j -= 1
                body_start = match.end() if j >= 0 and source[j] == ")" else -1
            depth += 1
        elif tok == "}" and depth > 0:
            depth -= 1
            if depth == 0 and body_start >= 0:
                end = match.start()
                if end > body_start and not _BODY_KEEP_RE.search(source, body_start, end):
                    parts.append(source[pos:body_start])
                    parts.append(" " * (end - body_start))
                    pos = end
                body_start = -1
    if not parts:
        return source
    parts.append(source[pos:])
    return "".join(parts)


#: Per-language compiled queries; bounded like the former ``lru_cache(maxsize=2)``.
_STATE_TYPE_QUERIES: dict[Any, tuple[Any, Any, Any, Any]] = {}
_STATE_TYPE_QUERIES_MAX = 2
#: Guards first-use compilation and map mutation: tree-sitter's ``Query``
#: constructor can release the GIL, so two threads missing the map would both
#: compile and leave distinct handles (same hazard as
#: :class:`rebrew.matcher.mutations.queries.LazyQuery`). Compilation runs under
#: the lock so callers always share one published tuple per language.
_STATE_TYPE_QUERIES_LOCK = threading.Lock()


def _state_type_queries(language: Any) -> tuple[Any, Any, Any, Any]:
    """Compiled tree-sitter queries for unsafe type checks, alias expansion, and pack extraction."""
    with _STATE_TYPE_QUERIES_LOCK:
        cached = _STATE_TYPE_QUERIES.get(language)
        if cached is not None:
            return cached
        from tree_sitter import Query

        unsafe_q = Query(
            language,
            "(type_definition) @node\n"
            "(struct_specifier body: (_)) @node\n"
            "(enum_specifier body: (_)) @node",
        )
        expand_q = Query(
            language,
            "(struct_specifier body: (_)) @struct\n"
            "(field_declaration type: (type_identifier) @member_type)",
        )
        combined_q = Query(
            language,
            "(type_definition) @typedef\n"
            "(struct_specifier body: (_)) @struct\n"
            "(enum_specifier body: (_)) @enum\n"
            "(field_declaration type: (type_identifier) @member_type)",
        )
        combined_pack_q = Query(
            language,
            "(type_definition) @typedef\n"
            "(struct_specifier body: (_)) @struct\n"
            "(enum_specifier body: (_)) @enum\n"
            "(field_declaration type: (type_identifier) @member_type)\n"
            "(preproc_call) @pack",
        )
        compiled = (unsafe_q, expand_q, combined_q, combined_pack_q)
        if (
            language not in _STATE_TYPE_QUERIES
            and len(_STATE_TYPE_QUERIES) >= _STATE_TYPE_QUERIES_MAX
        ):
            _STATE_TYPE_QUERIES.pop(next(iter(_STATE_TYPE_QUERIES)))
        _STATE_TYPE_QUERIES[language] = compiled
        return compiled


def _collect_member_type_edits(
    source: bytes,
    struct_nodes: Sequence[Any],
    member_nodes: Sequence[Any],
    aliases: dict[str, str],
) -> list[tuple[int, int, bytes]]:
    """Return sorted ``(start_byte, end_byte, replacement)`` edits for member type aliases."""
    if not aliases or not member_nodes:
        return []
    declared: set[str] = set()
    for node in struct_nodes:
        parent = node.parent
        if parent is not None and parent.type == "type_definition":
            for child in parent.children:
                if child.type == "type_identifier":
                    declared.add(node_text(child, source))
    active_aliases = (
        {name: spelling for name, spelling in aliases.items() if name not in declared}
        if declared
        else aliases
    )
    if not active_aliases:
        return []
    edits: list[tuple[int, int, bytes]] = []
    for base in member_nodes:
        spelling = node_text(base, source)
        if spelling in active_aliases:
            expanded = expand_type_aliases(spelling, active_aliases)
            if expanded != spelling:
                edits.append(
                    (
                        base.start_byte,
                        base.end_byte,
                        expanded.encode("utf-8", errors="surrogateescape"),
                    )
                )
    if len(edits) > 1:
        edits.sort(key=lambda item: item[0])
    return edits


def _extract_expanded_struct_source_from_captures(
    source: bytes,
    captures: Mapping[str, Sequence[Any]],
    aliases: dict[str, str],
    *,
    has_pack: bool,
) -> str:
    """Extract only struct/typedef and pack-pragma spans with member aliases expanded."""
    struct_nodes = captures.get("struct", ())
    if not struct_nodes:
        return ""
    edits = _collect_member_type_edits(
        source, struct_nodes, captures.get("member_type", ()), aliases
    )
    spans: list[tuple[int, int, bool]] = []
    for node in struct_nodes:
        parent = node.parent
        if parent is not None and parent.type == "type_definition":
            spans.append((parent.start_byte, parent.end_byte, False))
        else:
            spans.append((node.start_byte, node.end_byte, True))
    if has_pack:
        for node in captures.get("pack", ()):
            if b"pack" in source[node.start_byte : node.end_byte]:
                spans.append((node.start_byte, node.end_byte, False))
    if len(spans) > 1:
        spans.sort(key=lambda item: (item[0], -item[1]))
    parts: list[bytes] = []
    prev_end = -1
    edit_idx = 0
    num_edits = len(edits)
    for s_start, s_end, needs_semi in spans:
        if s_start < prev_end:
            continue
        prev_end = s_end
        while edit_idx < num_edits and edits[edit_idx][1] <= s_start:
            edit_idx += 1
        pos = s_start
        while edit_idx < num_edits and edits[edit_idx][0] < s_end:
            e_start, e_end, replacement = edits[edit_idx]
            edit_idx += 1
            if e_start < pos or e_end > s_end:
                continue
            parts.append(source[pos:e_start])
            parts.append(replacement)
            pos = e_end
        parts.append(source[pos:s_end])
        parts.append(b";\n" if needs_semi else b"\n")
    return b"".join(parts).decode("utf-8", errors="surrogateescape")


def _parsed_struct_fields(
    name: str, struct: StructDef, known: dict[str, StructDef]
) -> list[dict[str, Any]]:
    """Convert the shared layout without losing its file's packing context."""

    fields = [
        {"name": field, "type": spelling, "offset": offset, "size": type_size(spelling, known) or 0}
        for field, spelling, offset in struct.fields
    ]
    if not struct.complete:
        after = f"after member {fields[-1]['name']}" if fields else "at its first member"
        log.warning(
            "struct %s: layout stops %s (a member of unknown size: nested or unknown "
            "aggregate, bitfield, or function pointer); %s known",
            name or "?",
            after,
            counted(len(fields), "member offset"),
        )
    return fields


def _typedef_declarator_or_tag(
    node: Any, spec: Any, raw: bytes, node_text: Callable[[Any, bytes], str]
) -> str:
    """Typedef alias on *node*, else the tag name on *spec*, else ``""``."""
    for decl in node.children_by_field_name("declarator"):
        if decl.type == "type_identifier":
            return node_text(decl, raw)
    tag = spec.child_by_field_name("name")
    return node_text(tag, raw) if tag is not None else ""


@lru_cache(maxsize=4096)
def _tag_or_typedef_name(definition: str, specifier_type: str) -> str:
    """Return the typedef alias or tag name for a top-level struct/enum definition."""

    tree, raw = parse_c_source(definition.strip())
    for node in tree.root_node.named_children:
        if node.type == "type_definition":
            spec = node.child_by_field_name("type")
            if (
                spec is not None
                and spec.type == specifier_type
                and (name := _typedef_declarator_or_tag(node, spec, raw, node_text))
            ):
                return name
        elif node.type == specifier_type:
            tag = node.child_by_field_name("name")
            if tag is not None:
                return node_text(tag, raw)
        elif node.type == "declaration":
            spec = node.child_by_field_name("type")
            if spec is not None and spec.type == specifier_type:
                tag = spec.child_by_field_name("name")
                if tag is not None:
                    return node_text(tag, raw)
    return ""


def _node_type_name(node: Any, raw: bytes, node_text: Callable[[Any, bytes], str]) -> str:
    """Extract the declared type/tag name directly from an already-parsed AST node."""
    if node.type == "type_definition":
        if not node.has_error and b"{" not in raw[node.start_byte : node.end_byte]:
            declarators = node.children_by_field_name("declarator")
            if len(declarators) == 1:
                declarator = declarators[0]
                while declarator is not None and declarator.type == "pointer_declarator":
                    declarator = declarator.child_by_field_name("declarator")
                if declarator is not None and declarator.type in {
                    "type_identifier",
                    "primitive_type",
                }:
                    return node_text(declarator, raw)
        spec = node.child_by_field_name("type")
        if spec is not None and spec.type in {"struct_specifier", "enum_specifier"}:
            return _typedef_declarator_or_tag(node, spec, raw, node_text)
        return ""
    tag = node.child_by_field_name("name")
    return node_text(tag, raw) if tag is not None else ""


def _unsafe_type_names_from_nodes(root: Any, raw: bytes, nodes: Iterable[Any]) -> set[str]:
    """Compute unsafe type names from already-queried definition/specifier nodes."""
    allowed = {root}
    children = [child for child in root.named_children if child.type != "comment"]
    if len(children) == 1 and children[0].type == "preproc_ifdef":
        guard = children[0]
        name = guard.child_by_field_name("name")
        if (
            guard.children[0].type == "#ifndef"
            and name is not None
            and not any(c.type in {"preproc_else", "preproc_elif"} for c in guard.children)
            and any(
                c.type == "preproc_def"
                and (defined := c.child_by_field_name("name")) is not None
                and node_text(defined, raw) == node_text(name, raw)
                for c in guard.named_children
            )
        ):
            allowed.add(guard)
    counts: dict[str, int] = {}
    unsafe: set[str] = set()
    for node in nodes:
        if (
            node.type != "type_definition"
            and node.parent is not None
            and node.parent.type == "type_definition"
        ):
            continue
        name = _node_type_name(node, raw, node_text)
        if not name:
            continue
        counts[name] = counts.get(name, 0) + 1
        parent = node.parent
        if parent is not None and parent.type == "declaration":
            parent = parent.parent
        if parent not in allowed or node.has_error:
            unsafe.add(name)
    return unsafe | {name for name, count in counts.items() if count > 1}


def _unsafe_type_names(source: str) -> set[str]:
    """Names whose scope, conditional selection or repeated definition is unknown."""
    from tree_sitter import QueryCursor

    tree, raw = parse_c_source(_blank_plain_function_bodies(source))
    unsafe_q, _, _, _ = _state_type_queries(tree.language)
    nodes = QueryCursor(unsafe_q).captures(tree.root_node).get("node", ())
    return _unsafe_type_names_from_nodes(tree.root_node, raw, nodes)


def _unsafe_names_for(path: Path, unsafe_cache: dict[Path, set[str]] | None) -> set[str]:
    """Return (and cache, if *unsafe_cache* is provided) unsafe type names in *path*."""
    if unsafe_cache is not None and path in unsafe_cache:
        return unsafe_cache[path]
    source, _ = read_source_text(path)
    unsafe = _unsafe_type_names(source)
    if unsafe_cache is not None:
        unsafe_cache[path] = unsafe
    return unsafe


def _struct_layout_source(source: str, typedefs: Sequence[str]) -> tuple[list[str], str]:
    """``(unsafe type names, struct text with member aliases expanded)`` of one file."""
    from tree_sitter import QueryCursor

    tree, raw = parse_c_source(_blank_plain_function_bodies(source))
    _, _, combined_q, combined_pack_q = _state_type_queries(tree.language)
    has_pack = b"pack" in raw
    captures = QueryCursor(combined_pack_q if has_pack else combined_q).captures(tree.root_node)
    type_nodes = (
        *captures.get("typedef", ()),
        *captures.get("struct", ()),
        *captures.get("enum", ()),
    )
    unsafe = _unsafe_type_names_from_nodes(tree.root_node, raw, type_nodes)
    aliases = dict(_BUILTIN_TYPE_ALIASES)
    for text in typedefs:
        if (
            "{" not in text
            and (alias := _typedef_name_and_type(text)) is not None
            and alias[0] not in unsafe
        ):
            aliases[alias[0]] = alias[1]
    for name in unsafe:
        aliases.pop(name, None)
    # shortcut: include packing is unknown, use preprocessed input to resolve it.
    return sorted(unsafe), _extract_expanded_struct_source_from_captures(
        raw, captures, aliases, has_pack=has_pack
    )


def collect_struct_definitions(
    cfg: ProjectConfig,
    *,
    files: Sequence[Path] | None = None,
    type_blocks: Mapping[Path, tuple[list[str], list[str], list[str]]] | None = None,
    unsafe_cache: dict[Path, set[str]] | None = None,
    facts: FactCache | None = None,
) -> dict[str, tuple[str, list[dict[str, Any]], int | None]]:
    """Collect struct definitions from ``reversed_dir`` headers and sources.

    Returns ``{struct_name: (raw_typedef_text, fields, complete_size)}``.
    Differing definitions or layouts are omitted: BinSync cannot represent
    translation-unit-private types under the same name.

    *files* is an already-built :func:`_iter_definition_files` list, so a
    caller collecting several kinds of definition walks the tree once.
    *type_blocks*, when provided, maps each file to its pre-extracted
    ``(structs, typedefs, enums)`` tuple from :func:`extract_type_blocks`.
    *facts* reuses each unchanged file's :func:`_struct_layout_source`.
    """
    from rebrew.c_syntax.types import parse_structs

    result: dict[str, tuple[str, list[dict[str, Any]], int | None]] = {}
    duplicates: set[str] = set()
    unresolved: set[str] = set()
    parsed_cache: dict[str, dict[str, StructDef]] = {}
    for path in files if files is not None else _iter_definition_files(cfg):
        try:
            if type_blocks is not None:
                blocks = type_blocks.get(path)
                if blocks is None:
                    continue
                definitions, typedefs, _ = blocks
            else:
                definitions, typedefs, _ = extract_type_blocks(path)
            if not definitions:
                continue
            source, _ = read_source_text(path)
            compute = partial(_struct_layout_source, source, typedefs)
            unsafe_names, struct_source = (
                compute()
                if facts is None
                else facts.get(source.encode("utf-8", errors="surrogateescape"), compute)
            )
            unsafe = set(unsafe_names)
            if unsafe_cache is not None:
                unsafe_cache[path] = unsafe
            named_defs: list[tuple[str, str]] = []
            for typedef_text in definitions:
                name = _tag_or_typedef_name(typedef_text, "struct_specifier")
                if not name:
                    continue
                if name in unsafe:
                    unresolved.add(name)
                    log.warning(
                        "struct %s in %s: unresolved scope or conditional context; omitted",
                        name,
                        path,
                    )
                    continue
                named_defs.append((name, typedef_text))
            if not named_defs:
                continue
            parsed = parsed_cache.get(struct_source)
            if parsed is None:
                parsed = parse_structs(struct_source)
                parsed_cache[struct_source] = parsed
            for name, typedef_text in named_defs:
                struct = parsed.get(name)
                if struct is None:
                    continue
                candidate = (
                    typedef_text.strip(),
                    _parsed_struct_fields(name, struct, parsed),
                    struct.size if struct.complete else None,
                )
                if name in result:
                    previous = result[name]
                    if (
                        " ".join(previous[0].split()) != " ".join(typedef_text.split())
                        or previous[1:] != candidate[1:]
                    ):
                        duplicates.add(name)
                else:
                    result[name] = candidate
        except Exception:
            # One malformed file must not drop every later definition from the export.
            log.warning("struct collection failed for %s; skipped", path, exc_info=True)
    if duplicates:
        listed = ", ".join(sorted(duplicates)[:_DUPLICATE_LIST_LIMIT])
        more = len(duplicates) - _DUPLICATE_LIST_LIMIT
        log.warning(
            "%s %s more than one differing definition or layout; omitted from sync: %s%s",
            counted(len(duplicates), "struct name"),
            agree(len(duplicates), "has", "have"),
            listed,
            f" and {more} more" if more > 0 else "",
        )
    return {
        name: definition
        for name, definition in result.items()
        if name not in duplicates | unresolved
    }


#: Duplicate struct names listed by name in the collection warning.
_DUPLICATE_LIST_LIMIT = 10


def _iter_definition_files(cfg: ProjectConfig) -> list[Path]:
    """Files scanned for type definitions, in preference order.

    Target-local headers, then the project-shared header tree, then the
    target's sources. Collectors must check name collisions across these files.
    One walk feeds both the header and the source half, including the shared
    tree when configured, so the three collectors over these files do not
    each re-traverse it.
    """
    reversed_dir = getattr(cfg, "reversed_dir", None)
    if reversed_dir is None:
        return []
    from rebrew.source.discovery import is_folded_suffix, iter_sources_and_headers

    try:
        files = iter_sources_and_headers(Path(reversed_dir), cfg)
    except OSError:
        log.warning(
            "cannot list sources under %s; exporting header types only", reversed_dir, exc_info=True
        )
        return []
    headers = [path for path in files if is_folded_suffix(path, ".h")]
    sources = [path for path in files if not is_folded_suffix(path, ".h")]
    return headers + sources


def _enum_members(definition: str) -> dict[str, int]:
    """``{member: value}`` for an enum body.

    A bare ``IDENT`` takes the previous value + 1, starting at 0.
    An unknown explicit value invalidates the complete projection.
    """

    tree, raw = parse_c_source(definition.strip())
    enum_spec: Any = None
    for node in tree.root_node.named_children:
        if node.type == "enum_specifier":
            enum_spec = node
            break
        if node.type in ("type_definition", "declaration"):
            spec = node.child_by_field_name("type")
            if spec is not None and spec.type == "enum_specifier":
                enum_spec = spec
                break
    if enum_spec is None:
        return {}
    body = enum_spec.child_by_field_name("body")
    if body is None or body.has_error:
        return {}

    members: dict[str, int] = {}
    next_value = 0
    for child in body.named_children:
        if child.type == "comment":
            continue
        if child.type != "enumerator":
            return {}
        name_node = child.child_by_field_name("name")
        if name_node is None:
            return {}
        ident = node_text(name_node, raw)
        if not is_safe_c_ident(ident):
            return {}
        val_node = child.child_by_field_name("value")
        if val_node is not None:
            raw_value = node_text(val_node, raw).strip()
            try:
                value = parse_int_literal(raw_value)
            except ValueError:
                # The projection is dropped (see docstring); log the culprit.
                log.warning(
                    "enum member %s has unparseable value %r; enum projection dropped",
                    ident,
                    raw_value,
                )
                return {}
        else:
            value = next_value
        members[ident] = value
        next_value = value + 1
    return members


def _blocks_for_path(
    path: Path,
    type_blocks: Mapping[Path, tuple[list[str], list[str], list[str]]] | None,
    block_idx: int,
    fallback: Callable[[Path], Iterable[str]],
) -> Sequence[str]:
    """Return extracted type blocks for *path* from precomputed *type_blocks* or *fallback*."""
    if type_blocks is not None:
        blocks = type_blocks.get(path)
        return () if blocks is None else blocks[block_idx]
    return list(fallback(path))


def collect_enum_definitions(
    cfg: ProjectConfig,
    *,
    files: Sequence[Path] | None = None,
    type_blocks: Mapping[Path, tuple[list[str], list[str], list[str]]] | None = None,
    unsafe_cache: dict[Path, set[str]] | None = None,
) -> dict[str, tuple[str, dict[str, int]]]:
    """Collect ``{enum_name: (raw_definition, {member: value})}``.

    *files* is an already-built :func:`_iter_definition_files` list.
    *type_blocks*, when provided, maps each file to its pre-extracted
    ``(structs, typedefs, enums)`` tuple from :func:`extract_type_blocks`.
    """
    from rebrew.c_syntax.struct_parser import extract_enums_from_file

    result: dict[str, tuple[str, dict[str, int]]] = {}
    ambiguous: set[str] = set()
    for path in files if files is not None else _iter_definition_files(cfg):
        try:
            enum_blocks = _blocks_for_path(path, type_blocks, 2, extract_enums_from_file)
            if not enum_blocks:
                continue
            unsafe: set[str] | None = None
            for text in enum_blocks:
                name = _tag_or_typedef_name(text, "enum_specifier")
                if not name:
                    continue
                if unsafe is None:
                    unsafe = _unsafe_names_for(path, unsafe_cache)
                members = _enum_members(text)
                if name in unsafe or not members or (name in result and result[name][1] != members):
                    ambiguous.add(name)
                else:
                    result[name] = (text.strip(), members)
        except Exception:
            log.warning("enum collection failed for %s; skipped", path, exc_info=True)
    if ambiguous:
        log.warning(
            "ambiguous or unresolved enum names omitted from sync: %s", ", ".join(sorted(ambiguous))
        )
    return {name: definition for name, definition in result.items() if name not in ambiguous}


@lru_cache(maxsize=4096)
def _typedef_name_and_type(definition: str) -> tuple[str, str] | None:
    """``(name, underlying_type)`` for a plain or pointer typedef with one declarator, else None.

    The name is the declarator's identifier in the C AST. Function-pointer and
    array typedefs give None: their last identifier is a parameter
    (``self`` in ``typedef int (__stdcall *Fn)(void *self);``) or part of a
    hex size (``x106`` in ``typedef char Pad[0x106];``), which the sync
    exported as a type of that name.
    """

    tree, raw = parse_c_source(definition.strip())
    nodes = [node for node in tree.root_node.named_children if node.type != "comment"]
    if tree.root_node.has_error or len(nodes) != 1 or nodes[0].type != "type_definition":
        return None
    declarators = nodes[0].children_by_field_name("declarator")
    if len(declarators) != 1:
        return None
    declarator = declarators[0]
    while declarator is not None and declarator.type == "pointer_declarator":
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None or declarator.type not in {"type_identifier", "primitive_type"}:
        return None
    body = raw[nodes[0].start_byte : declarator.start_byte].decode(
        "utf-8", errors="surrogateescape"
    )
    underlying = " ".join(body.split()[1:])
    return node_text(declarator, raw), underlying


def collect_typedef_definitions(
    cfg: ProjectConfig,
    *,
    files: Sequence[Path] | None = None,
    type_blocks: Mapping[Path, tuple[list[str], list[str], list[str]]] | None = None,
    unsafe_cache: dict[Path, set[str]] | None = None,
) -> dict[str, tuple[str, str]]:
    """Collect ``{name: (raw_definition, underlying_type)}`` for plain typedefs.

    Struct and enum typedefs are excluded (the struct/enum collectors own them).
    *files* is an already-built :func:`_iter_definition_files` list.
    *type_blocks*, when provided, maps each file to its pre-extracted
    ``(structs, typedefs, enums)`` tuple from :func:`extract_type_blocks`.
    """
    from rebrew.c_syntax.struct_parser import extract_type_definitions

    result: dict[str, tuple[str, str]] = {}
    ambiguous: set[str] = set()
    for path in files if files is not None else _iter_definition_files(cfg):
        try:
            typedef_blocks = _blocks_for_path(path, type_blocks, 1, extract_type_definitions)
            if not typedef_blocks:
                continue
            unsafe: set[str] | None = None
            for text in typedef_blocks:
                if _STRUCT_OR_ENUM_RE.search(text) or "{" in text:
                    continue
                parsed = _typedef_name_and_type(text)
                if parsed is None:
                    continue
                name, underlying = parsed
                if unsafe is None:
                    unsafe = _unsafe_names_for(path, unsafe_cache)
                if name in unsafe:
                    ambiguous.add(name)
                if name in result and result[name][1] != underlying:
                    ambiguous.add(name)
                elif name:
                    result[name] = (text.strip(), underlying)
        except Exception:
            log.warning("typedef collection failed for %s; skipped", path, exc_info=True)
    if ambiguous:
        log.warning("ambiguous typedef names omitted from sync: %s", ", ".join(sorted(ambiguous)))
    return {name: definition for name, definition in result.items() if name not in ambiguous}


def _struct_names_in_spelling(spelling: str) -> set[str]:
    """Candidate struct names a field spelling could resolve through ``type_size``.

    Follows ``type_size`` normalization (whitespace, leading qualifiers,
    ``unsigned``/``signed``, ``struct `` prefixes) without evaluating
    sizes, with one deliberate difference: the token before any ``[`` is
    the candidate even after a ``struct `` prefix, where ``type_size``
    looks up the whole remainder (``struct Foo [3]`` resolves to nothing
    there). The pruning caller only reaches this helper when
    ``type_size(spelling, None)`` is ``None``, so pointer spellings,
    which ``type_size`` sizes directly, never arrive; the extra edge
    only prunes a dependent when its base struct is pruned.
    """
    text = " ".join(spelling.strip().split())
    while text.startswith(("const ", "volatile ")):
        text = text.split(None, 1)[1].strip()
    text = text.removeprefix("unsigned ").removeprefix("signed ")
    for prefix in ("struct ", "union ", "enum "):
        if text.startswith(prefix):
            text = text.split(None, 1)[1].strip()
            break
    bracket = text.find("[")
    if bracket >= 0:
        text = text[:bracket].strip()
    return {text} if text else set()


def type_sync_records(
    cfg: ProjectConfig,
    *,
    type_blocks_out: dict[Path, tuple[list[str], list[str], list[str]]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Native type projections shared by hashing, reconciliation and export."""

    records: dict[str, dict[str, Any]] = {}
    files = _iter_definition_files(cfg)
    type_blocks: dict[Path, tuple[list[str], list[str], list[str]]] = {}
    root = cfg.root
    with FactCache(root, "type-blocks") as block_facts:
        for path in files:
            try:
                # read_source_bytes_text publishes the memo entry read_source_text
                # would, so collect_struct_definitions reuses this read instead
                # of a second open+decode per file (read_bytes bypasses the memo).
                code_bytes, _text, _enc = read_source_bytes_text(path)
            except OSError as exc:
                # An unreadable definition file contributes no types, but the
                # empty block alone reads as "this file defines nothing": warn
                # (like the extraction failure below and collect_struct_definitions)
                # so a permission/deleted-mid-scan file is not silently dropped
                # from the sync projection.
                log.warning("type definition file unreadable, skipped: %s: %s", path, exc)
                type_blocks[path] = ([], [], [])
                continue
            try:
                structs, typedefs, enums = block_facts.get(
                    code_bytes, partial(extract_type_blocks, path, code_bytes=code_bytes)
                )
                type_blocks[path] = (structs, typedefs, enums)
            except Exception:
                log.warning("type block extraction failed for %s; skipped", path, exc_info=True)
    if type_blocks_out is not None:
        type_blocks_out.update(type_blocks)
    unsafe_cache: dict[Path, set[str]] = {}
    with FactCache(root, "struct-sources", __file__) as struct_facts:
        definitions = collect_struct_definitions(
            cfg,
            files=files,
            type_blocks=type_blocks,
            unsafe_cache=unsafe_cache,
            facts=struct_facts,
        )
    known = {
        name: StructDef(name, size=size)
        for name, (_text, _fields, size) in definitions.items()
        if size is not None and size > 0
    }
    # Greatest fixpoint by reverse reachability: seed from structs with an
    # unresolvable field, then walk dependents. The rescan loop took one pass
    # per chain link (O(structs * fields * chain)) on deep embeds.
    dependents: dict[str, set[str]] = {}
    queue: list[str] = []
    queued: set[str] = set()
    for name in known:
        for field in definitions[name][1]:
            spelling = str(field["type"])
            if type_size(spelling, None) is not None:
                continue
            # Map the spelling to the known-struct names type_size could
            # resolve through it (type_size already normalized qualifiers,
            # prefixes, and array bases); only those create edges. A spelling
            # resolving to no known name stays unknown forever: seed it.
            targets = _struct_names_in_spelling(spelling) & known.keys()
            if targets:
                for target in targets:
                    dependents.setdefault(target, set()).add(name)
            elif name not in queued:
                queued.add(name)
                queue.append(name)
    while queue:
        name = queue.pop()
        if name not in known:
            continue
        del known[name]
        log.warning("struct %s: embedded type has no unambiguous exported layout; omitted", name)
        for dependent in dependents.get(name, ()):
            if dependent in known and dependent not in queued:
                queued.add(dependent)
                queue.append(dependent)
    for name, (_text, fields, total_size) in definitions.items():
        if total_size is None or total_size <= 0:
            log.warning("struct %s: incomplete or zero-size layout omitted from sync", name)
            continue
        if name not in known:
            continue
        members = {}
        next_offset = 0
        for field in fields:
            size = (
                try_parse_int(field.get("size") or 0)
                or try_parse_int(type_size(str(field["type"])) or 0)
                or 0
            )
            # ``try_parse_int(-3) or 0`` keeps -3; a negative size walks
            # next_offset backwards and invents overlapping members.
            size = max(size, 0)
            offset = try_parse_int(field.get("offset", next_offset))
            if offset is None or offset < 0:
                offset = next_offset
            members[field["name"]] = {"type": field["type"], "offset": offset, "size": size}
            next_offset = offset + size
        records[f"struct.{name}"] = {"definition": {"size": total_size, "members": members}}
    for name, (_text, members_) in collect_enum_definitions(
        cfg, files=files, type_blocks=type_blocks, unsafe_cache=unsafe_cache
    ).items():
        records[f"enum.{name}"] = {"definition": members_}
    for name, (_text, underlying) in collect_typedef_definitions(
        cfg, files=files, type_blocks=type_blocks, unsafe_cache=unsafe_cache
    ).items():
        records[f"typedef.{name}"] = {"definition": underlying}
    return records


def incoming_type_records(
    state_dir: Path,
    *,
    structs: dict[str, dict[str, object]] | None = None,
    enums: dict[str, dict[str, object]] | None = None,
    typedefs: dict[str, dict[str, object]] | None = None,
) -> dict[str, dict[str, Any]]:
    """Read external type projections through the shared artifact readers."""
    records: dict[str, dict[str, Any]] = {}
    loaded_structs = structs if structs is not None else load_binsync_structs(state_dir)
    loaded_enums = enums if enums is not None else load_binsync_enums(state_dir)
    loaded_typedefs = typedefs if typedefs is not None else load_binsync_typedefs(state_dir)
    for name, entry in loaded_structs.items():
        records[f"struct.{name}"] = {
            "definition": {"size": entry["size"], "members": entry["fields"]}
        }
    for name, entry in loaded_enums.items():
        records[f"enum.{name}"] = {"definition": entry["members"]}
    for name, entry in loaded_typedefs.items():
        records[f"typedef.{name}"] = {"definition": entry["type"]}
    return records


def sync_watch_paths(cfg: ProjectConfig, state_dir: Path) -> list[Path]:
    """All inputs that can change the integration projection, including new sources.

    Polled once per ``--watch`` interval, so the tree is walked once: the
    definition-file list already holds every source and header the projection
    reads.
    """
    from rebrew.metadata.storage import metadata_store

    paths = set(_iter_definition_files(cfg))
    paths.update(
        Path(root) for root in (cfg.reversed_dir, getattr(cfg, "shared_dir", None)) if root
    )
    for name in ("rebrew-functions.toml", "rebrew-data.toml", "rebrew-libraries.toml"):
        store = cfg.metadata_dir / name
        paths.update(metadata_store(store).inputs())
    root = getattr(cfg, "root", None)
    if root:
        paths.add(Path(root) / "rebrew-project.toml")
    binary = getattr(cfg, "target_binary", None)
    if binary:
        paths.add(Path(binary))
    # Remote edits also require reconciliation, even when local sources stand still.
    paths.add(state_dir)
    paths.update(state_dir.rglob("*.toml"))
    return sorted(paths)


def sync_value_hash(field: str, value: Any, *, kind: str = "function") -> str:
    """Digest of the accepted field value, so a later local edit cannot inherit its origin."""

    normalized = normalize_sync_value(field, value, kind=kind)
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()
