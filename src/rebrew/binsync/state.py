"""Read BinSync state and reconcile shared fields against per-peer baselines.

``importer`` and ``diff`` both need the same indexes over a
BinSync state directory: the raw function/global maps and the local
annotation + catalog overlay.  This module is that single source; it imports
no CLI machinery so both tools stay independently importable.

State is read through :mod:`rebrew.binsync.serial` (declib), so a directory
written by rebrew, BinSync, IDA, Ghidra, or Binary Ninja parses the same way.
"""

from __future__ import annotations

import logging
import re
lazy import unicodedata
lazy import warnings
lazy from collections.abc import Callable, Mapping, Sequence
lazy from pathlib import Path
lazy from typing import Any

lazy import msgspec
lazy import tomlkit
lazy from tomlkit.exceptions import TOMLKitError

lazy from rebrew.c_syntax.types import StructDef
lazy from rebrew.catalog import build_function_registry, cached_function_list, scan_reversed_dir
lazy from rebrew.config import ProjectConfig
lazy from rebrew.utils import (
    is_safe_c_ident,
    parse_int_literal,
    preset_module_key,
    read_toml_text,
    try_parse_int,
    warnings_filters_locked,
)

log = logging.getLogger(__name__)

_NOTE_PREFIX = "[rebrew:note]"
_GHIDRA_PREFIX = "[rebrew:ghidra]"


def _sync_identity(key: str) -> tuple[str, str, int] | None:
    """Parse ``<kind>.<module>.<hex-va>``; ``None`` for non-function/global keys."""
    kind, identity = key.split(".", 1)
    if kind not in {"function", "global"}:
        return None
    module, address = identity.rsplit(".", 1)
    return kind, unicodedata.normalize("NFC", module), int(address, 16)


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
        if caches["function"] is None:
            from rebrew.metadata.functions import load_metadata

            caches["function"] = load_metadata(metadata_dir, deepcopy=False)
        entries = caches["function"]
    else:
        if caches["data"] is None:
            from rebrew.metadata.data import load_data_metadata

            caches["data"] = load_data_metadata(metadata_dir, deepcopy=False)
        entries = caches["data"]
    assert entries is not None
    return entries.get(metadata_key, {})


def containing_va(candidates: list[tuple[int, int]], addr: int) -> int | None:
    """VA of the first ``(va, size)`` candidate whose range contains *addr*."""
    for va, size in candidates:
        if size and va <= addr < va + size:
            return va
    return None


def load_binsync_state(
    state_dir: Path,
) -> tuple[dict[int, dict[str, Any]], dict[int, dict[str, Any]]]:
    """Load a declib-backed BinSync state directory.

    Returns ``(funcs_by_va, globals_by_va)``.  Function entries carry
    ``name``/``prototype``/``size``/``stack_vars``; rebrew's note/ghidra
    provenance comments (kept at ``va+1``/``va+2`` in ``comments.toml``) are
    folded back in as ``note``/``ghidra``.  Foreign declib state dirs load the
    same way.
    """
    from rebrew.binsync import serial

    funcs: dict[int, dict[str, Any]] = {}
    funcs_dir = state_dir / serial.FUNCTIONS_DIR
    if not funcs_dir.is_dir():
        # An empty map is also the "nothing to import" signal.  A partial or
        # unreadable state dir must not look like that: global_vars.toml and
        # comments.toml beside it carry entries that would never be applied.
        log.warning(
            "no %s directory under %s — BinSync import sees no functions",
            serial.FUNCTIONS_DIR,
            state_dir,
        )
    else:
        for toml_path in sorted(funcs_dir.glob("*.toml")):
            func = serial.load_artifact(toml_path, "function")
            if func is None:
                continue
            addr = func.addr
            if addr is None:
                try:
                    addr = int(toml_path.stem, 16)
                except ValueError:
                    continue
            entry: dict[str, Any] = {}
            if func.name:
                entry["name"] = func.name
            prototype = func.type
            if isinstance(prototype, str) and prototype.strip():
                entry["prototype"] = prototype.strip()
            if func.size:
                entry["size"] = str(func.size)
            stack_vars: dict[str, dict[str, Any]] = {}
            for offset, var in (func.stack_vars or {}).items():
                stack_vars[str(offset)] = {
                    "name": var.name or "",
                    "type": var.type or "",
                    "size": int(var.size or 0),
                }
            if stack_vars:
                entry["stack_vars"] = stack_vars
            funcs[int(addr)] = entry

    globals_map: dict[int, dict[str, Any]] = {}
    for gvar in serial.load_many(state_dir / serial.GLOBAL_VARS_FILE, "global_variable"):
        addr = gvar.addr
        if addr is None:
            continue
        record: dict[str, Any] = {}
        if gvar.name:
            record["name"] = gvar.name
        if isinstance(gvar.type, str) and gvar.type.strip():
            record["type"] = gvar.type.strip()
        if gvar.size is not None:
            record["size"] = str(gvar.size)
        globals_map[int(addr)] = record

    # rebrew provenance travels as prefixed comments at va+1 (note) / va+2
    # (ghidra), tagged with the owning function's addr.
    for comment in serial.load_many(state_dir / serial.COMMENTS_FILE, "comment"):
        text = comment.comment or ""
        func_addr = comment.func_addr
        if func_addr is None:
            if comment.addr is None:
                continue
            func_addr = comment.addr - 1
        func_entry = funcs.get(int(func_addr))
        if func_entry is None:
            continue
        if text.startswith(_NOTE_PREFIX):
            func_entry["note"] = text[len(_NOTE_PREFIX) :].strip()
        elif text.startswith(_GHIDRA_PREFIX):
            func_entry["ghidra"] = text[len(_GHIDRA_PREFIX) :].strip()

    return funcs, globals_map


def load_binsync_comments(state_dir: Path) -> dict[int, dict[str, Any]]:
    """Load ``comments.toml`` as ``{addr: {"comment", "func_addr"}}``."""
    from rebrew.binsync import serial

    out: dict[int, dict[str, Any]] = {}
    for comment in serial.load_many(state_dir / serial.COMMENTS_FILE, "comment"):
        if comment.addr is None:
            continue
        out[int(comment.addr)] = {
            "comment": comment.comment or "",
            "func_addr": int(comment.func_addr) if comment.func_addr is not None else None,
        }
    return out


def load_manifest(state_dir: Path) -> dict[str, str]:
    """Read ``manifest.toml`` freshness facts; empty dict when absent."""
    manifest = state_dir / "manifest.toml"
    if not manifest.exists():
        return {}
    try:
        doc = tomlkit.parse(manifest.read_text(encoding="utf-8-sig", newline=""))
    except (OSError, ValueError, TOMLKitError) as exc:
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
    for toml_path in sorted(structs_dir.glob("*.toml")):
        struct = serial.load_artifact(toml_path, "struct")
        if struct is None:
            continue
        name = struct.name
        if not isinstance(name, str) or not name.strip():
            name = toml_path.stem
        members: dict[int, Any] = dict(struct.members or {})
        fields: dict[str, dict[str, object]] = {}
        lines: list[str] = []
        for offset in sorted(members):
            member = members[offset]
            # A member name is spliced into the synthesized declaration, so a
            # collaborator's struct cannot close the body and add its own code.
            if not is_safe_c_ident(member.name):
                log.warning("skipping struct %s member at offset %s: bad name", name, offset)
                continue
            member_type = member.type or "int"
            fields[member.name] = {
                "type": member_type,
                "offset": offset,
                "size": int(member.size or 0),
            }
            lines.append(f"\t{member_type} {member.name};")
        definition = f"typedef struct {name} {{\n" + "\n".join(lines) + f"\n}} {name};"
        structs[name.strip()] = {
            "definition": definition,
            "fields": fields,
            "size": int(struct.size or 0),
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
        raw_members = {str(k): int(v) for k, v in (enum.members or {}).items()}
        # As with struct members, a name that is not an identifier would carry
        # more than a member into the synthesized enumerator list.
        members = {k: v for k, v in raw_members.items() if is_safe_c_ident(k)}
        # Sorted: the difference is a set, so its order follows str hashing and
        # the same state dir would warn in a different order on every process.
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


def index_local_and_catalog(
    cfg: ProjectConfig,
) -> tuple[dict[int, object], dict[int, int]]:
    """Index local annotations by VA, and catalog-only VAs by their size.

    The catalog (discovery inventory) is the project file:
    its VAs represent the ground truth binary layout even when no .c file
    exists yet.  Catalog-only VAs land in the second map so callers can
    surface them (stub-able / new-in-BinSync) without overwriting real
    annotations.  Membership is the catalog signal and the size is the only
    property a caller reads, so the map carries the size and nothing else.
    """
    local_entries = scan_reversed_dir(cfg.reversed_dir, cfg=cfg)
    local_by_va: dict[int, object] = {}
    for e in local_entries:
        va = getattr(e, "va", None)
        if va is not None and (va not in local_by_va or getattr(e, "kind", "") == "FUNCTION"):
            # Keep FUNCTION entries preferentially; DATA/GLOBAL overwrite only if no function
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
            # try_parse_int: bare int() truncates a corrupt float size (12.9 -> 12).
            size = try_parse_int(reg_entry.get("canonical_size", 0) or 0) or 0
            if size <= 0:
                continue
            catalog_sizes[va] = size
    except Exception:
        # An empty catalog is also the "nothing to import" signal.  A scan
        # failure must not look like that: create-missing would skip every
        # catalog-only function and a re-run would not retry them.
        log.warning(
            "catalog scan failed — BinSync import will not see catalog-only functions",
            exc_info=True,
        )

    return local_by_va, catalog_sizes


# ---------------------------------------------------------------------------
# Result-dict readers
# ---------------------------------------------------------------------------


def result_count(result: dict[str, object], key: str, default: int = 0) -> int:
    """Read a counter out of an export/import result, narrowing the ``object`` value.

    A result that reaches a CLI printer may have been through a JSON round-trip,
    so the value is checked rather than asserted.
    """
    value = result.get(key, default)
    if value is None:
        return default
    if not isinstance(value, int):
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


def global_name_and_type(
    cfg: Any,
    va: int,
    filepath: str,
    *,
    cache: dict[Path, Any] | None = None,
) -> tuple[str | None, str | None]:
    """Resolve a canonical data identity to its actual C declaration.

    *cache* (batch callers) memoizes per-file bindings and parsed externs,
    so N globals in one file cost one parse instead of N full scans.
    """
    from rebrew.c_syntax.parser import find_extern_variables
    from rebrew.metadata.bindings import DATA_KINDS, read_source_bindings
    from rebrew.source.discovery import iter_sources
    from rebrew.utils import read_source_text

    directory = getattr(cfg, "reversed_dir", None)
    if directory is None:
        return None, None
    candidate = Path(directory) / filepath if filepath else None
    paths = (
        [candidate]
        if candidate is not None and candidate.is_file()
        else iter_sources(Path(directory), cfg)
    )
    for path in paths:
        if cache is not None and path in cache:
            bindings, variables = cache[path]
        else:
            bindings = read_source_bindings(
                path,
                metadata_dir=getattr(cfg, "metadata_dir", None),
                project_root=getattr(cfg, "root", None),
            )
            variables = None
            if cache is not None:
                cache[path] = (bindings, None)
        matching = [
            b
            for b in bindings
            if b.va == va
            and b.kind in DATA_KINDS
            and (not getattr(cfg, "module", "") or b.module == cfg.module)
        ]
        if not matching:
            continue
        if variables is None:
            text, _ = read_source_text(path)
            variables = {v.name: v for v in find_extern_variables(text, include_definitions=True)}
            if cache is not None:
                cache[path] = (bindings, variables)
        for binding in matching:
            variable = variables.get(binding.name)
            if variable is not None:
                return variable.name, variable.type_str
    return None, None


def resolve_global_types(
    cfg: ProjectConfig,
    global_entries: Sequence[object],
    *,
    cache: dict[Path, Any] | None = None,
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

    # Build a name→type index from scan_globals lazily only if a global misses
    # direct declaration parsing.
    name_to_type: dict[str, str] | None = None
    _cache: dict[Path, Any] = cache if cache is not None else {}
    for e in global_entries:
        va = getattr(e, "va", 0)
        if va in va_to_type:
            continue
        filepath = getattr(e, "filepath", "")
        _decl_name, found_type = global_name_and_type(cfg, va, filepath, cache=_cache)
        if found_type:
            va_to_type[va] = found_type
            continue
        # Supplementary: if the declaration lookup failed, try name-indexed map
        gname = getattr(e, "symbol", "") or getattr(e, "name", "")
        if gname:
            if name_to_type is None:
                name_to_type = {}
                try:
                    from rebrew.data.scan import scan_globals as _scan_globals

                    scan = _scan_globals(cfg.reversed_dir, cfg=cfg)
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
            if gname in name_to_type:
                va_to_type[va] = name_to_type[gname]

    return va_to_type


def resolve_global_names(
    cfg: ProjectConfig,
    global_entries: Sequence[object],
    *,
    cache: dict[Path, Any] | None = None,
) -> dict[int, str]:
    """Map VA → variable name for each DATA/GLOBAL entry.

    A data row may carry no ``name``/``symbol``.  This helper extracts the
    real variable name from the C declaration bound to the row, so that
    ``global_vars.toml`` contains ``g_szBuffer`` rather than ``g_01008000``.
    Falls back to ``g_<hex>`` when the declaration cannot be resolved.
    """
    va_to_name: dict[int, str] = {}
    _cache: dict[Path, Any] = cache if cache is not None else {}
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


def normalize_prototype(proto: str) -> str:
    """Canonical signature for sync comparisons, without body or cosmetic spacing."""
    from rebrew.c_syntax.parser import prototype_name_span
    from rebrew.utils import strip_body

    text = strip_body(proto).strip().rstrip(";").strip()
    span = prototype_name_span(text)
    if span:
        _name, start, end = span
        encoded = text.encode("utf-8", errors="surrogateescape")
        text = (encoded[:start] + b"__rebrew_function" + encoded[end:]).decode(
            "utf-8", errors="surrogateescape"
        )
    text = " ".join(text.split())
    return _PUNCT_SPACE_RE.sub(r"\1", text)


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
    from rebrew.metadata.functions import as_metadata_int
    from rebrew.utils import fold_ident

    if field == "name":
        text = str(value or "").strip()
        if kind == "function":
            # The sync name is the linker symbol. ``hook@@12`` and ``_hook``
            # are one C function; stripping one ``_`` left the decoration.
            from rebrew.source.rename_ops import c_name_from_symbol

            text = c_name_from_symbol(text)
        return fold_ident(text)
    if field == "prototype":
        return normalize_prototype(str(value or ""))
    if field == "size":
        return as_metadata_int(value) if value not in (None, "") else 0
    if field == "stack_vars":
        return {
            str(parse_int_literal(str(k))): {
                "name": v.get("name") or "",
                "type": v.get("type") or "",
                "size": v.get("size") or 0,
            }
            for k, v in (value or {}).items()
            if isinstance(v, dict)
        }
    if field == "comments":
        return {
            f"0x{parse_int_literal(str(k)):08x}": (
                {**v, "comment": normalize_comment_text(v.get("comment"))}
                if isinstance(v, dict)
                else v
            )
            for k, v in (value or {}).items()
        }
    if field == "note":
        return normalize_comment_text(value)
    if field in {"ghidra", "type"}:
        return str(value or "").strip()
    if isinstance(value, str):
        return value.strip()
    return value


def sync_key(kind: str, module: str, va: int) -> str:
    """Qualified identity inside a binary-scoped integration baseline."""
    return f"{kind}.{preset_module_key(module)}.0x{va:x}"


def keys_by_va(records: dict[str, dict[str, Any]], kind: str) -> dict[int, str]:
    """``{va: sync key}`` for the *kind* records, the first key per VA."""
    keys: dict[int, str] = {}
    for key in records:
        _, _, va_text = key.rpartition(".")
        if not key.startswith(f"{kind}.") or not va_text.startswith("0x"):
            continue
        try:
            va = int(va_text, 16)
        except ValueError:
            continue
        if va_text == f"0x{va:x}":
            keys.setdefault(va, key)
    return keys


def local_sync_records(
    cfg: ProjectConfig, entries: Sequence[Any] | None = None
) -> dict[str, dict[str, Any]]:
    """Project native field values from the same annotations all sync paths use."""
    from rebrew.config import target_module
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import SYNC_FIELD_RULES, load_metadata
    from rebrew.source.rename_ops import c_name_from_symbol
    from rebrew.utils import clone_plain

    if entries is None:
        indexed, _ = index_local_and_catalog(cfg)
        entries = list(indexed.values())
    globals_ = [e for e in entries if getattr(e, "is_data", False)]
    decl_cache: dict[Path, Any] = {}
    names = resolve_global_names(cfg, globals_, cache=decl_cache)
    types = resolve_global_types(cfg, globals_, cache=decl_cache)
    # One locked-table read each: a per-entry get_entry/get_data_entry call
    # stats every store file again, so a project-sized sync paid one fingerprint
    # per function and global.  Entries stay isolated through the per-entry copy.
    data_rows = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    function_rows = load_metadata(cfg.metadata_dir, deepcopy=False)
    default_module = target_module(cfg)
    records: dict[str, dict[str, Any]] = {}
    for entry in entries:
        address = getattr(entry, "va", None)
        if address is None:
            continue
        va = int(address)
        kind = "global" if getattr(entry, "is_data", False) else "function"
        module = getattr(entry, "module", "") or default_module
        key = (unicodedata.normalize("NFC", module), va)
        fields = {
            field: getattr(entry, attr, "")
            for field, (attr, _direction) in SYNC_FIELD_RULES[kind].items()
        }
        if kind == "global":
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
            # The linker symbol's C name: undecorated for Ghidra (``_x@4`` is
            # ``x``), the decorated spelling stays local.
            fields["name"] = (
                c_name_from_symbol(str(fields.get("name") or ""))
                or str(getattr(entry, "name", "") or "")
                or f"func_{va:08x}"
            )
            if not is_safe_c_ident(fields["name"]):
                # A catalog label (``fcn.<va>``) or a prose row name cannot be
                # a symbol in Ghidra; export reports the prose case.
                fields["name"] = f"func_{va:08x}"
            # A Ghidra name that is the function's own name, decorated or not,
            # is not an alternate name.
            if normalize_sync_value("name", fields.get("ghidra")) == normalize_sync_value(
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
        records[sync_key(kind, module, va)] = fields
    records.update(type_sync_records(cfg))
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
    from rebrew.metadata.functions import SYNC_FIELD_RULES

    if funcs is None or globals_ is None:
        funcs, globals_ = load_binsync_state(state_dir)
    local = local or {}
    local_keys: dict[tuple[str, str], str] = {}
    for key in local:
        kind, _, _ = key.partition(".")
        if kind in ("function", "global") and "." in key:
            local_keys.setdefault((kind, key.rsplit(".", 1)[1]), key)
    default_module = target_module(cfg)
    records: dict[str, dict[str, Any]] = {}
    for kind, source in (("function", funcs), ("global", globals_)):
        for va, entry in source.items():
            key = local_keys.get((kind, f"0x{va:x}"), sync_key(kind, default_module, va))
            records[key] = {k: v for k, v in entry.items() if k in SYNC_FIELD_RULES[kind]}
    function_records: dict[str, list[dict[str, Any]]] = {}
    for key, fields in records.items():
        if key.startswith("function."):
            function_records.setdefault(key.rsplit(".", 1)[1], []).append(fields)
    loaded_comments = comments if comments is not None else load_binsync_comments(state_dir)
    for addr, comment in loaded_comments.items():
        text = str(comment.get("comment") or "")
        if text.startswith((_NOTE_PREFIX, _GHIDRA_PREFIX)):
            continue
        owner = comment.get("func_addr")
        if not isinstance(owner, int):
            continue
        for fields in function_records.get(f"0x{owner:x}", []):
            fields.setdefault("comments", {})[f"0x{addr:08x}"] = {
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
    import hashlib
    import json

    normalized = {
        key: {
            field: normalize_sync_value(field, value, kind=key.split(".", 1)[0])
            for field, value in fields.items()
        }
        for key, fields in records.items()
    }
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def artifact_hash(state_dir: Path) -> str:
    """Hash artifact paths and content, including removals, excluding sync bookkeeping."""
    import hashlib

    digest = hashlib.sha256()
    for path in sorted(state_dir.rglob("*.toml")):
        relative = path.relative_to(state_dir)
        if path.name == "manifest.toml" or ".git" in relative.parts:
            continue
        name = relative.as_posix().encode("utf-8", errors="surrogateescape")
        try:
            body = path.read_bytes()
        except OSError as exc:
            raise OSError(f"cannot hash BinSync artifact {path}: {exc}") from exc
        digest.update(len(name).to_bytes(8, "big") + name)
        digest.update(len(body).to_bytes(8, "big") + body)
    return digest.hexdigest()


def sync_baseline_path(cfg: ProjectConfig, state_dir: Path) -> Path:
    """A project-local sidecar for this integration directory and target module."""
    import hashlib

    from rebrew.config import target_module

    identity = f"{state_dir.resolve()}\0{target_module(cfg)}"
    key = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    root = Path(getattr(cfg, "root", None) or Path(cfg.reversed_dir).parent)
    return root / ".rebrew" / "sync" / f"{key}.toml"


def binary_identity(cfg: ProjectConfig) -> str:
    """BinSync's native binary fingerprint, empty only when no binary is available."""
    from rebrew.utils import md5_file

    binary = getattr(cfg, "target_binary", None)
    return md5_file(Path(binary)) if binary and Path(binary).is_file() else ""


def load_sync_baseline(cfg: ProjectConfig, state_dir: Path) -> dict[str, dict[str, Any]]:
    """Load acknowledged values; reject damaged sidecars and discard a foreign binary."""
    import tomllib

    import rtoml

    path = sync_baseline_path(cfg, state_dir)
    if not path.exists():
        return {}
    # read_toml_text (utf-8-sig): tomllib.load rejects a BOM a Windows
    # editor may have added to the baseline sidecar.
    text = read_toml_text(path)
    try:
        doc = rtoml.loads(text)
    except rtoml.TomlParsingError:
        doc = tomllib.loads(text)
    if doc.get("format") != 1 or not isinstance(doc.get("records"), dict):
        raise ValueError(f"invalid sync baseline {path}")
    if doc.get("binary_hash", "") != binary_identity(cfg):
        return {}
    records = doc["records"]
    if any(not isinstance(v, dict) for v in records.values()):
        raise ValueError(f"invalid sync baseline records in {path}")
    result = {str(k): dict(v) for k, v in records.items()}
    for key, fields in result.items():
        definition = fields.get("definition")
        if (
            key.startswith("struct.")
            and isinstance(definition, dict)
            and not isinstance(definition.get("size"), int)
        ):
            # Old baselines shared only the member extent, without tail padding.
            if any(
                not isinstance(member, dict)
                or not all(
                    isinstance(member.get(k), int) and not isinstance(member.get(k), bool)
                    for k in ("offset", "size")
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


def sync_action(
    field: str, local: Any, remote: Any, base: dict[str, Any], *, kind: str = "function"
) -> str:
    """Three-way decision; an omitted remote field never authorizes a deletion."""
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


def acknowledge_sync(
    cfg: ProjectConfig,
    state_dir: Path,
    local: dict[str, dict[str, Any]],
    remote: dict[str, dict[str, Any]],
) -> None:
    """Advance only fields equal after successful application; preserve unresolved bases."""
    from rebrew.utils import atomic_write_locked, file_lock

    path = sync_baseline_path(cfg, state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path.with_suffix(".lock")):
        baseline = load_sync_baseline(cfg, state_dir)
        before = {k: dict(v) for k, v in baseline.items()}
        for key in local.keys() & remote.keys():
            for field in local[key]:
                left = normalize_sync_value(field, local[key][field], kind=key.split(".", 1)[0])
                if left == normalize_sync_value(
                    field, remote[key].get(field), kind=key.split(".", 1)[0]
                ):
                    baseline.setdefault(key, {})[field] = left
        if baseline != before:
            doc = {"format": 1, "binary_hash": binary_identity(cfg), "records": baseline}
            atomic_write_locked(path, tomlkit.dumps(doc))


def seed_peer_baseline(cfg: ProjectConfig, state_dir: Path, peer_dir: Path) -> None:
    """Fill a peer's baseline from what rebrew last shared through *state_dir*.

    A peer branch is reconciled against its own baseline (keyed by the
    peer's snapshot directory), so a field rebrew changed after the peer last
    synced reads as a local edit, not as the peer reverting it.  Fields the
    peer baseline has never recorded start from rebrew's own baseline: the
    value rebrew published, which a peer's differing value then edited.
    Only identities present in the peer's state are seeded.
    """
    from rebrew.utils import atomic_write_locked, file_lock

    own = load_sync_baseline(cfg, state_dir)
    if not own:
        return
    present = remote_sync_records(cfg, peer_dir).keys()
    path = sync_baseline_path(cfg, peer_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with file_lock(path.with_suffix(".lock")):
        baseline = load_sync_baseline(cfg, peer_dir)
        before = {k: dict(v) for k, v in baseline.items()}
        for key in present & own.keys():
            baseline[key] = {**own[key], **baseline.get(key, {})}
        if baseline != before:
            doc = {"format": 1, "binary_hash": binary_identity(cfg), "records": baseline}
            atomic_write_locked(path, tomlkit.dumps(doc))


def has_state_data(state_dir: Path) -> bool:
    """True when *state_dir* carries any artifact beyond ``metadata.toml``."""
    from rebrew.binsync import serial

    funcs = state_dir / serial.FUNCTIONS_DIR
    structs = state_dir / serial.STRUCTS_DIR
    return (
        (funcs.is_dir() and any(funcs.glob("*.toml")))
        or (structs.is_dir() and any(structs.glob("*.toml")))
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
    import tomllib

    origin = {"tool": "binsync"}
    metadata = state_dir / "metadata.toml"
    if metadata.exists():
        user = tomllib.loads(read_toml_text(metadata)).get("user")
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
) -> dict[str, Any]:
    """Actionable freshness and field decisions shared by previews and sync commands.

    *peer* marks *state_dir* as another BinSync user's branch: that user holds
    only what they synced or edited, so an identity absent from it is not a
    removal and is left out of the field decisions.
    """
    from rebrew.metadata.document import FORMAT_VERSION
    from rebrew.metadata.functions import SYNC_FIELD_RULES

    manifest = load_manifest(state_dir)
    binary = binary_identity(cfg)
    stored_binaries = {manifest.get("binary_hash", "")}
    if (state_dir / "binary_hash").exists():
        stored_binaries.add((state_dir / "binary_hash").read_text(encoding="utf-8-sig").strip())
    issues: list[str] = []
    if binary and any(stored and stored != binary for stored in stored_binaries):
        issues.append("binary_mismatch")
    if manifest.get("metadata_schema") and manifest["metadata_schema"] != str(FORMAT_VERSION):
        issues.append("schema_mismatch")
    if manifest.get("content_hash") and manifest["content_hash"] != artifact_hash(state_dir):
        issues.append("remote_changed_since_export")
    local_hash = records_hash(local)
    if manifest.get("input_hash") and manifest["input_hash"] != local_hash:
        issues.append("local_changed_since_export")
    baseline = load_sync_baseline(cfg, state_dir)
    items: list[dict[str, Any]] = []
    for key in sorted(local.keys() | remote.keys()):
        if peer and key not in remote:
            continue
        kind = key.split(".", 1)[0]
        left, right = local.get(key, {}), remote.get(key, {})
        for field, (_attr, direction) in SYNC_FIELD_RULES[kind].items():
            action = sync_action(
                field, left.get(field), right.get(field), baseline.get(key, {}), kind=kind
            )
            if action == "same":
                continue
            if direction == "push":
                action = "push"
            items.append(
                {
                    "identity": key,
                    "field": field,
                    "action": action,
                    "direction": direction,
                    "local": left.get(field),
                    "remote": right.get(field),
                }
            )
    counts = {
        action: sum(i["action"] == action for i in items)
        for action in (
            "push",
            "pull",
            "conflict",
            "unbased",
            "deletion_required",
        )
    }
    stale_verification: list[str] = []
    stale_origins: list[dict[str, str]] = []
    from rebrew.compiler.overrides import batch_override_scope
    from rebrew.metadata.data import data_definition_hash
    from rebrew.source.discovery import contained_path, source_roots
    from rebrew.verify.hash import compiler_config_hash, entry_fingerprint, source_hash

    caches: dict[str, dict[tuple[str, int], dict[str, Any]] | None] = {
        "function": None,
        "data": None,
    }
    indexed_local: dict[int, object] | None = indexed
    compiler_hash_val: str | None = None
    defines_json_val: str | None = None
    roots_val: tuple[Path, ...] | None = None
    with batch_override_scope():
        for key, values in local.items():
            parsed = _sync_identity(key)
            if parsed is None:
                continue
            kind, module, va = parsed
            entry = _sync_metadata_entry(kind, (module, va), cfg.metadata_dir, caches)
            for field, origin in (entry.get("origins") or {}).items():
                if (
                    isinstance(origin, dict)
                    and origin.get("value_hash")
                    and origin["value_hash"] != sync_value_hash(field, values.get(field), kind=kind)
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
                path = contained_path(roots_val, getattr(annotation, "filepath", ""))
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
        "baseline": str(sync_baseline_path(cfg, state_dir)),
        "input_hash": local_hash,
        "metadata_schema": FORMAT_VERSION,
        "binary_hash": binary,
        "blocked": bool({"binary_mismatch", "schema_mismatch"} & set(issues)),
    }


def sync_health_messages(health: dict[str, Any]) -> list[str]:
    """Plain summaries shared by the human push, pull and diff output paths."""
    messages = [f"Sync freshness: {issue.replace('_', ' ')}" for issue in health.get("issues", [])]
    pending = ", ".join(
        f"{count} {action.replace('_', ' ')}"
        for action, count in health.get("pending", {}).items()
        if count
    )
    if pending:
        messages.append(f"Sync pending: {pending}; inspect with rebrew binsync diff")
    unresolved = [
        item
        for item in health.get("items", [])
        if item["action"] in {"conflict", "deletion_required"}
    ]
    for item in unresolved[:10]:
        messages.append(f"  {item['identity']} {item['field']}: {item['action'].replace('_', ' ')}")
    if len(unresolved) > 10:
        messages.append(f"  ... and {len(unresolved) - 10} more; see --json health.items")
    for key, label in (
        ("stale_verification", "verification records"),
        ("stale_origins", "field origins"),
    ):
        count = len(health.get(key, []))
        if count:
            messages.append(f"Sync freshness: {count} stale {label}")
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
) -> tuple[
    dict[int, dict[str, Any]], dict[int, dict[str, Any]], set[tuple[int, str]], list[dict[str, str]]
]:
    """Filter incoming native fields with the same three-way decisions used by diff."""
    if accept_binsync and accept_local:
        raise ValueError("accept-binsync and accept-local are mutually exclusive")
    if health is None:
        health = sync_health(cfg, state_dir, local, remote, peer=peer)
    if health["blocked"]:
        raise ValueError(f"sync refused: {', '.join(health['issues'])}")
    from rebrew.metadata.functions import SYNC_FIELD_RULES

    baseline = load_sync_baseline(cfg, state_dir)
    prepared = (
        {va: dict(row) for va, row in funcs.items()},
        {va: dict(row) for va, row in globals_.items()},
    )
    safe: set[tuple[int, str]] = set()
    conflicts: list[dict[str, str]] = []
    for key, fields in remote.items():
        kind, _module_va = key.split(".", 1)
        if kind not in {"function", "global"}:
            continue
        va = int(key.rsplit(".", 1)[1], 16)
        target = prepared[0 if kind == "function" else 1][va]
        if "comments" in fields:
            target["comments"] = fields["comments"]
        for field, value in fields.items():
            if SYNC_FIELD_RULES[kind][field][1] == "push":
                target.pop(field, None)
                continue
            action = sync_action(
                field, local.get(key, {}).get(field), value, baseline.get(key, {}), kind=kind
            )
            if action == "pull":
                safe.add((va, field))
            elif action == "push" or (action == "conflict" and not accept_binsync):
                if action == "conflict" and not accept_local:
                    conflicts.append(
                        {
                            "va": f"0x{va:08x}",
                            "field": field,
                            "local": str(local.get(key, {}).get(field, "")),
                            "binsync": str(value),
                            "action": "conflict",
                        }
                    )
                target.pop(field, None)
        # Keep the local label when its incoming name was filtered, so unrelated
        # global type/size changes still reach the existing writer.
        if "name" not in target and local.get(key, {}).get("name"):
            target["name"] = local[key]["name"]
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
        accepted = {}
        for field, value in remote[key].items():
            normalized = normalize_sync_value(field, value, kind=kind)
            if normalized == normalize_sync_value(
                field, after[key].get(field), kind=kind
            ) and normalized != normalize_sync_value(
                field, before.get(key, {}).get(field), kind=kind
            ):
                accepted[field] = {**origin, "value_hash": sync_value_hash(field, value, kind=kind)}
        if not accepted:
            continue
        # One read-only snapshot per store for the whole reconciliation. A
        # granular getter here resolved and fingerprinted the same document and
        # copied the selected row for every changed identity.
        entry = _sync_metadata_entry(kind, (module, va), cfg.metadata_dir, caches)
        origins = dict(entry.get("origins") or {})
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
    key: str,
    local: dict[str, Any],
    remote: dict[str, Any],
    baseline: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Push local changes while retaining incoming/conflicting native field values."""
    from rebrew.metadata.functions import SYNC_FIELD_RULES

    kind = key.split(".", 1)[0]
    result = dict(local)
    for field in local.keys() | remote.keys():
        if SYNC_FIELD_RULES[kind][field][1] == "push":
            continue
        action = sync_action(
            field,
            local.get(field),
            remote.get(field),
            baseline.get(key, {}),
            kind=key.split(".", 1)[0],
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
_SIMPLE_TYPE_RE = re.compile(r"[A-Za-z_][\w ]*[\s*]*\Z")

#: Rounds of alias substitution (an alias may name another alias).
_ALIAS_DEPTH = 4

_WORD_RE = re.compile(r"\b[A-Za-z_]\w*\b")

#: Hot-path patterns compiled once at module load.
_PUNCT_SPACE_RE = re.compile(r"\s*([(),;*])\s*")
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
    for _round in range(_ALIAS_DEPTH):
        expanded = _WORD_RE.sub(lambda m: aliases.get(m.group(), m.group()), text)
        if expanded == text:
            break
        text = expanded
    return text


def _expand_member_types(source_text: str, aliases: dict[str, str]) -> str:
    """Expand member type identifiers without changing names, bounds or pragmas."""
    from rebrew.c_syntax.parser import node_text, parse_c_source

    tree, source = parse_c_source(source_text)
    declared: set[str] = set()
    member_types: list[Any] = []
    edits: list[tuple[int, int, str]] = []
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "struct_specifier" and node.child_by_field_name("body") is not None:
            parent = node.parent
            if parent is not None and parent.type == "type_definition":
                declared.update(
                    node_text(child, source)
                    for child in parent.children
                    if child.type == "type_identifier"
                )
        if node.type == "field_declaration":
            base = node.child_by_field_name("type")
            if base is not None and base.type == "type_identifier":
                member_types.append(base)
        pending.extend(node.children)
    aliases = {name: spelling for name, spelling in aliases.items() if name not in declared}
    for base in member_types:
        spelling = node_text(base, source)
        expanded = expand_type_aliases(spelling, aliases)
        if expanded != spelling:
            edits.append((base.start_byte, base.end_byte, expanded))
    if edits:
        parts: list[bytes] = []
        pos = 0
        for start, end, spelling in sorted(edits):
            if start < pos:
                continue
            parts.append(source[pos:start])
            parts.append(spelling.encode("utf-8", errors="surrogateescape"))
            pos = end
        parts.append(source[pos:])
        source = b"".join(parts)
    return source.decode("utf-8", errors="surrogateescape")


def _parsed_struct_fields(
    name: str, struct: StructDef, known: dict[str, StructDef]
) -> list[dict[str, Any]]:
    """Convert the shared layout without losing its file's packing context."""
    from rebrew.c_syntax.types import type_size

    fields = [
        {"name": field, "type": spelling, "offset": offset, "size": type_size(spelling, known) or 0}
        for field, spelling, offset in struct.fields
    ]
    if not struct.complete:
        after = f"after member {fields[-1]['name']}" if fields else "at its first member"
        log.warning(
            "struct %s: layout stops %s (a member of unknown size: nested or unknown "
            "aggregate, bitfield, or function pointer); %d member offset(s) known",
            name or "?",
            after,
            len(fields),
        )
    return fields


def _tag_or_typedef_name(definition: str, specifier_type: str) -> str:
    """Return the typedef alias or tag name for a top-level struct/enum definition."""
    from rebrew.c_syntax.parser import node_text, parse_c_source

    tree, raw = parse_c_source(definition.strip())
    for node in tree.root_node.named_children:
        if node.type == "type_definition":
            spec = node.child_by_field_name("type")
            if spec is not None and spec.type == specifier_type:
                for decl in node.children_by_field_name("declarator"):
                    if decl.type == "type_identifier":
                        return node_text(decl, raw)
                tag = spec.child_by_field_name("name")
                if tag is not None:
                    return node_text(tag, raw)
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


def _struct_name(typedef_text: str) -> str:
    """Struct name: the typedef alias after the closing brace, else the ``struct Name {`` tag.

    The alias follows the outermost ``}``; a nested member aggregate
    (``struct { ... } check;``) closes earlier and is not the type's name.
    """
    return _tag_or_typedef_name(typedef_text, "struct_specifier")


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
            for decl in node.children_by_field_name("declarator"):
                if decl.type == "type_identifier":
                    return node_text(decl, raw)
            tag = spec.child_by_field_name("name")
            if tag is not None:
                return node_text(tag, raw)
        return ""
    tag = node.child_by_field_name("name")
    return node_text(tag, raw) if tag is not None else ""


def _unsafe_type_names(source: str) -> set[str]:
    """Names whose scope, conditional selection or repeated definition is unknown."""
    from rebrew.c_syntax.parser import node_text, parse_c_source

    tree, raw = parse_c_source(source)
    root = tree.root_node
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
    pending = [root]
    while pending:
        node = pending.pop()
        pending.extend(node.named_children)
        if node.type == "type_definition" or (
            node.type in {"struct_specifier", "enum_specifier"}
            and node.child_by_field_name("body") is not None
            and node.parent.type != "type_definition"
        ):
            name = _node_type_name(node, raw, node_text)
        else:
            continue
        if not name:
            continue
        counts[name] = counts.get(name, 0) + 1
        parent = node.parent
        if parent.type == "declaration":
            parent = parent.parent
        if parent not in allowed or node.has_error:
            unsafe.add(name)
    return unsafe | {name for name, count in counts.items() if count > 1}


def collect_struct_definitions(
    cfg: ProjectConfig,
    *,
    files: Sequence[Path] | None = None,
    type_blocks: Mapping[Path, tuple[list[str], list[str], list[str]]] | None = None,
    unsafe_cache: dict[Path, set[str]] | None = None,
) -> dict[str, tuple[str, list[dict[str, Any]], int | None]]:
    """Collect struct definitions from ``reversed_dir`` headers and sources.

    Returns ``{struct_name: (raw_typedef_text, fields, complete_size)}``.
    Differing definitions or layouts are omitted: BinSync cannot represent
    translation-unit-private types under the same name.

    *files* is an already-built :func:`_iter_definition_files` list, so a
    caller collecting several kinds of definition walks the tree once.
    *type_blocks*, when provided, maps each file to its pre-extracted
    ``(structs, typedefs, enums)`` tuple from :func:`extract_type_blocks`.
    """
    from rebrew.c_syntax.struct_parser import extract_type_blocks
    from rebrew.c_syntax.types import parse_structs
    from rebrew.utils import read_source_text

    result: dict[str, tuple[str, list[dict[str, Any]], int | None]] = {}
    duplicates: set[str] = set()
    unresolved: set[str] = set()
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
            if unsafe_cache is not None and path in unsafe_cache:
                unsafe = unsafe_cache[path]
            else:
                unsafe = _unsafe_type_names(source)
                if unsafe_cache is not None:
                    unsafe_cache[path] = unsafe
            file_aliases = dict(_BUILTIN_TYPE_ALIASES)
            for text in typedefs:
                if (
                    "{" not in text
                    and (alias := _typedef_name_and_type(text)) is not None
                    and alias[0] not in unsafe
                ):
                    file_aliases[alias[0]] = alias[1]
            for name in unsafe:
                file_aliases.pop(name, None)
            # shortcut: include packing is unknown, use preprocessed input to resolve it.
            parsed = parse_structs(_expand_member_types(source, file_aliases))
            for typedef_text in definitions:
                name = _struct_name(typedef_text)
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
            "%d struct name(s) have more than one differing definition or layout; "
            "omitted from sync: %s%s",
            len(duplicates),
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
    from rebrew.source.discovery import iter_sources_and_headers

    try:
        files = iter_sources_and_headers(Path(reversed_dir), cfg)
    except OSError:
        log.warning(
            "cannot list sources under %s; exporting header types only",
            reversed_dir,
            exc_info=True,
        )
        return []
    headers = [path for path in files if path.suffix.lower() == ".h"]
    sources = [path for path in files if path.suffix.lower() != ".h"]
    return headers + sources


def _enum_name(definition: str) -> str:
    """Enum name: the trailing typedef identifier, else the ``enum Tag`` name."""
    return _tag_or_typedef_name(definition, "enum_specifier")


def _enum_members(definition: str) -> dict[str, int]:
    """``{member: value}`` for an enum body.

    A bare ``IDENT`` takes the previous value + 1, starting at 0.
    An unknown explicit value invalidates the complete projection.
    """
    from rebrew.c_syntax.parser import node_text, parse_c_source

    tree, raw = parse_c_source(definition.strip())
    enum_spec: Any = None
    for node in tree.root_node.named_children:
        if node.type == "type_definition":
            spec = node.child_by_field_name("type")
            if spec is not None and spec.type == "enum_specifier":
                enum_spec = spec
                break
        elif node.type == "enum_specifier":
            enum_spec = node
            break
        elif node.type == "declaration":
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
                # The whole projection is invalidated (see docstring), but
                # name the offending member/value so a sync that silently
                # drops the enum is debuggable from the log alone.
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
    from rebrew.utils import read_source_text

    result: dict[str, tuple[str, dict[str, int]]] = {}
    ambiguous: set[str] = set()
    for path in files if files is not None else _iter_definition_files(cfg):
        try:
            if type_blocks is not None:
                blocks = type_blocks.get(path)
                if blocks is None:
                    continue
                enum_blocks: Sequence[str] = blocks[2]
                if not enum_blocks:
                    continue
            else:
                enum_blocks = list(extract_enums_from_file(path))
                if not enum_blocks:
                    continue
            unsafe: set[str] | None = unsafe_cache.get(path) if unsafe_cache is not None else None
            for text in enum_blocks:
                name = _enum_name(text)
                if not name:
                    continue
                if unsafe is None:
                    source, _ = read_source_text(path)
                    unsafe = _unsafe_type_names(source)
                    if unsafe_cache is not None:
                        unsafe_cache[path] = unsafe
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


def _typedef_name_and_type(definition: str) -> tuple[str, str] | None:
    """``(name, underlying_type)`` for a plain or pointer typedef with one declarator, else None.

    The name is the declarator's identifier in the C AST. Function-pointer and
    array typedefs give None: their last identifier is a parameter
    (``self`` in ``typedef int (__stdcall *Fn)(void *self);``) or part of a
    hex size (``x106`` in ``typedef char Pad[0x106];``), which the sync
    exported as a type of that name.
    """
    from rebrew.c_syntax.parser import node_text, parse_c_source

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
    from rebrew.utils import read_source_text

    result: dict[str, tuple[str, str]] = {}
    ambiguous: set[str] = set()
    for path in files if files is not None else _iter_definition_files(cfg):
        try:
            if type_blocks is not None:
                blocks = type_blocks.get(path)
                if blocks is None:
                    continue
                typedef_blocks: Sequence[str] = blocks[1]
                if not typedef_blocks:
                    continue
            else:
                typedef_blocks = list(extract_type_definitions(path))
                if not typedef_blocks:
                    continue
            unsafe: set[str] | None = unsafe_cache.get(path) if unsafe_cache is not None else None
            for text in typedef_blocks:
                if _STRUCT_OR_ENUM_RE.search(text) or "{" in text:
                    continue
                parsed = _typedef_name_and_type(text)
                if parsed is None:
                    continue
                name, underlying = parsed
                if unsafe is None:
                    source, _ = read_source_text(path)
                    unsafe = _unsafe_type_names(source)
                    if unsafe_cache is not None:
                        unsafe_cache[path] = unsafe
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


def type_sync_records(cfg: ProjectConfig) -> dict[str, dict[str, Any]]:
    """Native type projections shared by hashing, reconciliation and export."""
    from rebrew.c_syntax.struct_parser import extract_type_blocks
    from rebrew.c_syntax.types import type_size

    records: dict[str, dict[str, Any]] = {}
    files = _iter_definition_files(cfg)
    type_blocks: dict[Path, tuple[list[str], list[str], list[str]]] = {}
    for path in files:
        try:
            type_blocks[path] = extract_type_blocks(path)
        except Exception:
            log.warning("type block extraction failed for %s; skipped", path, exc_info=True)
    unsafe_cache: dict[Path, set[str]] = {}
    definitions = collect_struct_definitions(
        cfg, files=files, type_blocks=type_blocks, unsafe_cache=unsafe_cache
    )
    known = {
        name: StructDef(name, size=size)
        for name, (_text, _fields, size) in definitions.items()
        if size is not None and size > 0
    }
    while True:
        missing = {
            name
            for name in known
            if any(type_size(str(field["type"]), known) is None for field in definitions[name][1])
        }
        if not missing:
            break
        for name in missing:
            log.warning(
                "struct %s: embedded type has no unambiguous exported layout; omitted", name
            )
            del known[name]
    for name, (_text, fields, total_size) in definitions.items():
        if total_size is None or total_size <= 0:
            log.warning("struct %s: incomplete or zero-size layout omitted from sync", name)
            continue
        if name not in known:
            continue
        members = {}
        next_offset = 0
        for field in fields:
            # try_parse_int: field size/offset come from the shared layout
            # parser (ints today); a non-integral value must not truncate
            # into a wrong member offset/size or OverflowError on inf.
            size = (
                try_parse_int(field.get("size") or 0)
                or try_parse_int(type_size(str(field["type"])) or 0)
                or 0
            )
            offset = try_parse_int(field.get("offset", next_offset))
            if offset is None:
                offset = next_offset
            members[field["name"]] = {"type": field["type"], "offset": offset, "size": size}
            next_offset = offset + size
        records[f"struct.{name}"] = {
            "definition": {
                "size": total_size,
                "members": members,
            }
        }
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
    import hashlib
    import json

    normalized = normalize_sync_value(field, value, kind=kind)
    return hashlib.sha256(
        json.dumps(normalized, sort_keys=True, ensure_ascii=True).encode("utf-8")
    ).hexdigest()
