"""importer.py — Import a BinSync state directory into rebrew metadata.

Reads a BinSync state directory (as produced by ``rebrew binsync export`` or
any BinSync-aware decompiler) and offers to apply function renames,
prototype updates, and global names back into the rebrew project.

This is the inverse of :mod:`rebrew.binsync.export`; both read and write the
BinSync state through :mod:`rebrew.binsync.serial` (declib, the ``binsync``
extra).  Conflict handling mirrors :mod:`rebrew.ghidra.commands`
(``--accept-binsync`` / ``--accept-local``).

Typical flow::

    rebrew binsync export ./state          # export before a teammate renames in IDA
    rebrew binsync import ./state --dry-run
    rebrew binsync import ./state --accept-binsync

Resolve conflicts field by field. For example, a meaningful incoming name
can replace a generic local name. Conflicting fields stay local until a
resolution flag is supplied. Other eligible changes can still apply.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
lazy from itertools import pairwise
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    CREATE_MISSING_HELP,
    EXIT_MISMATCH,
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
    run_standalone,
)
lazy from rebrew import utils as _utils
lazy from rebrew.binsync.serial import DeclibUnavailable, require_declib
lazy from rebrew.binsync.state import (
    acknowledge_sync,
    expand_type_aliases,
    has_state_data,
    index_local_and_catalog,
    keys_by_va,
    load_binsync_comments,
    load_binsync_enums,
    load_binsync_state,
    load_binsync_structs,
    load_binsync_typedefs,
    load_sync_baseline,
    local_sync_records,
    module_predicate,
    normalize_comment_text,
    normalize_prototype,
    normalize_sync_value,
    prepare_sync_import,
    record_sync_origins,
    remote_sync_records,
    result_count,
    result_rows,
    seed_peer_baseline,
    sync_action,
    sync_health,
    sync_health_messages,
    sync_origin,
    sync_record_in_module,
    sync_value_hash,
    type_aliases,
)
lazy from rebrew.c_syntax.parser import parse_c_source
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.naming import avoid_windows_reserved
lazy from rebrew.source.rename_ops import RenameError
lazy from rebrew.utils import (
    atomic_write_text,
    c_comment_safe,
    counted,
    counted_kinds,
    file_bytes_equal,
    fold_ident,
    is_safe_c_ident,
    preset_module_key,
    resolved_path,
    strip_body,
    try_parse_int,
    untrusted_ident,
)
lazy from rebrew.workspace.names import is_placeholder_name

log = logging.getLogger(__name__)

#: Result counts of one import, in the order a report names them.
_IMPORTED = (
    "applied_names",
    "applied_prototypes",
    "applied_globals",
    "applied_structs",
    "applied_enums",
    "applied_typedefs",
    "applied_locals",
    "applied_comments",
    "applied_notes",
)

#: Collaborator-written prototypes are one declarator line: a body, statement
#: end, comment, preprocessor, or control character is refused before splicing
#: into a ``.c`` file or PROTOTYPE.
_UNSAFE_PROTOTYPE_RE = re.compile(r"[{};#\x00-\x08\x0a-\x1f\x7f]|/\*|\*/|//")

#: Allowed ``type`` of a synthesized struct member. The collaborator-written
#: value is interpolated into the header, so ``int; int evil(`` would compile.
_C_TYPE_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_ ]*\*?\Z")

app = typer.Typer(
    help="Import a BinSync state directory into rebrew metadata.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binsync import ./state --dry-run  # Preview without writing\n\n"
        "  rebrew binsync import ./state --accept-binsync  # Accept BinSync names\n\n"
        "  # Keep local, record provenance\n"
        "  rebrew binsync import ./state --accept-local\n\n"
        "  rebrew binsync import ./state --module SERVER  # Only import one module\n\n"
        "[dim]Reads functions/*.toml, global_vars.toml, and structs/*.toml from a BinSync state directory and applies names/prototypes/globals back to rebrew metadata.[/dim]"
    ),
)


def resolve_state_dir(state_dir: Path, *, json_mode: bool) -> Path:
    """Resolve *state_dir*; abort when it is not an existing directory."""
    try:
        resolved = state_dir.resolve()
    except OSError as exc:
        error_exit(f"Cannot resolve state directory {state_dir}: {exc}", json_mode=json_mode)
    if not resolved.exists():
        error_exit(f"State directory not found: {state_dir}", json_mode=json_mode)
    if not resolved.is_dir():
        error_exit(f"Not a directory: {state_dir}", json_mode=json_mode)
    return resolved


def is_meaningful(name: str) -> bool:
    """Return True when *name* looks user-assigned rather than an auto-label.

    Shared by import, diff, and overlay so placeholder names
    (:func:`rebrew.workspace.names.is_placeholder_name`) are treated consistently.
    """
    return not is_placeholder_name(name)


#: Global fields a BinSync ``GlobalVariable`` carries (declib has no section).
_GLOBAL_SYNC_FIELDS: tuple[str, ...] = ("name", "type", "size")


def _global_changes(record: dict[str, Any], bs_entry: dict[str, Any]) -> dict[str, Any]:
    """Incoming global fields that differ from the local *record* after normalization.

    Raises:
        ValueError: *bs_entry* (from the untrusted remote state) carries a size
            that is not a positive integer; the global is then not imported
            at all, so a rename never lands without the rest of its row.

    """
    if "_invalid_size" in bs_entry:
        raise ValueError(f"BinSync size {bs_entry['_invalid_size']!r} is not a positive byte count")
    changes: dict[str, Any] = {}
    for field in _GLOBAL_SYNC_FIELDS:
        value = bs_entry.get(field)
        if value in (None, ""):
            continue
        if field == "size":
            parsed = try_parse_int(value)
            if parsed is None:
                raise ValueError(f"BinSync size {value!r} is not an integer")
            if parsed <= 0:
                raise ValueError(f"BinSync size {parsed} is not a positive byte count")
            value = parsed
        if normalize_sync_value(field, value, kind="global") != normalize_sync_value(
            field, record.get(field), kind="global"
        ):
            changes[field] = value
    return changes


def _member_key(member_type: object) -> str:
    """A member type with canonical spacing, for layout comparison."""
    text = " ".join(str(member_type or "").split())
    return _MEMBER_PUNCT_RE.sub(r"\1", text)


def _member_renames(
    local: dict[str, Any], remote: dict[str, Any]
) -> tuple[list[tuple[str, str]], bool]:
    """Members renamed between two struct projections, matched by offset.

    Returns ``(renames, names_only)``: ``(old, new)`` for each offset whose
    member keeps its type under a different name, and whether names are the
    only difference (same offsets, same types).
    """

    def by_offset(definition: dict[str, Any]) -> dict[int, tuple[str, str]]:
        out: dict[int, tuple[str, str]] = {}
        for member, fields in definition.items():
            if isinstance(fields, dict) and "offset" in fields:
                offset = try_parse_int(fields["offset"])
                if offset is None:
                    continue
                out[offset] = (str(member), _member_key(fields.get("type")))
        return out

    left, right = by_offset(local), by_offset(remote)
    renames = [
        (left[offset][0], right[offset][0])
        for offset in sorted(left.keys() & right.keys())
        if left[offset][1] == right[offset][1] and left[offset][0] != right[offset][0]
    ]
    names_only = left.keys() == right.keys() and all(
        left[offset][1] == right[offset][1] for offset in left
    )
    return renames, names_only


def rename_struct_member(cfg: Any, record: str, old_name: str, new_name: str) -> str | None:
    """Rename member *old_name* of struct *record* through the project rename engine.

    Returns ``None`` on success, else the reason the rename was refused
    (nothing is written then).
    """
    from rebrew.source.rename_ops import apply_rename_plan, plan_field_rename

    try:
        apply_rename_plan(cfg, plan_field_rename(cfg, record, old_name, new_name))
    except (RenameError, ValueError) as exc:
        return str(exc)
    return None


def rename_global(
    cfg: Any,
    module: str,
    va: int,
    old_name: str,
    new_name: str,
    *,
    stored_file: str | None = None,
) -> str | None:
    """Rename the global bound to row ``module.va`` in the sources and the store.

    Goes through the project rename engine (:mod:`rebrew.source.rename_ops`), so the
    definition, declarations, references and every bound row (including the
    native ``link_symbol``) move together.  Returns ``None`` on success, else
    the reason the rename was refused; nothing is written then.
    """
    from rebrew.metadata.data import get_data_entry
    from rebrew.source.discovery import contained_path, source_roots
    from rebrew.source.rename_ops import KIND_DATA, Selection, apply_rename_plan, plan_symbol_rename

    stored = (
        stored_file
        if stored_file is not None
        else str(get_data_entry(cfg.metadata_dir, va, module).get("file") or "")
    )
    definition = contained_path(source_roots(cfg), stored) if stored else None
    try:
        plan = plan_symbol_rename(
            cfg,
            old_name,
            new_name,
            store=KIND_DATA,
            selected=Selection(KIND_DATA, module, va),
            definition_file=definition if definition is not None and definition.is_file() else None,
            require_ack=False,
        )
        apply_rename_plan(cfg, plan)
    except (RenameError, ValueError) as exc:
        return str(exc)
    return None


def _global_fields_update(
    metadata_dir: Path,
    va: int,
    module: str,
    fields: dict[str, Any],
    *,
    origin: dict[str, str] | None = None,
    entry: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Accepted BinSync global *fields* (and origins) as one batched store update.

    Returns ``None`` when the store already holds every accepted value.  The
    caller collects the updates so one pull performs one read-modify-write of
    ``rebrew-data.toml`` instead of one per global.

    Pass *entry* when the caller already holds the store row (for example the
    ``load_data_metadata`` snapshot used by the import loop) so each VA does
    not re-enter :func:`~rebrew.metadata.data.get_data_entry`.
    """
    from rebrew.metadata.data import get_data_entry

    if entry is None:
        entry = get_data_entry(metadata_dir, va, module)
    writes = {k: v for k, v in fields.items() if entry.get(k) != v}
    if origin:
        origins = dict(entry.get("origins") or {})
        for field, value in fields.items():
            origins[field] = {**origin, "value_hash": sync_value_hash(field, value, kind="global")}
        if origins != entry.get("origins"):
            writes["origins"] = origins
    if not writes:
        return None
    return {"module": module, "va": va, "fields": writes, "updated_by": "binsync-import"}


def strip_cdecl_prefix(name: str) -> str:
    """C name inside an MSVC symbol.

    ``_Foo`` is ``Foo``. ``__foo`` is ``_foo``. ``hook@@12`` is ``hook``.
    ``@keeps@4`` is ``keeps``. Stripping one leading ``_`` left the
    ``@@N`` and ``@name@N`` decorations in place, so a stub of either
    was not a C identifier.
    """
    from rebrew.source.c_rename import c_name_from_symbol

    return c_name_from_symbol(name)


def same_function_name(bs_name: str, local_name: str) -> bool:
    """True when a BinSync name and a local symbol (or C name) name one C function.

    A state written by rebrew carries the C name (``_tr_init``); one written by
    a decompiler may carry that or the MSVC symbol (``__tr_init``). The local
    side is the symbol when the row has one. Stripping a cdecl prefix from both
    sides took one underscore too many from a C name, so ``_tr_init`` against
    ``__tr_init`` read as a rename conflict. Names are compared NFC-casefolded.
    """

    local = fold_ident(strip_cdecl_prefix(local_name))
    return local in {fold_ident(bs_name), fold_ident(strip_cdecl_prefix(bs_name))}


def _inside_project(fp: Path, cfg: Any) -> bool:
    """True when *fp* is a project source (reversed dir or shared tree).

    Both roots are eligible for source edits during pull.
    """
    try:
        resolved = resolved_path(fp)
    except OSError, RuntimeError, ValueError:
        return False
    for root in (getattr(cfg, "reversed_dir", None), getattr(cfg, "shared_dir", None)):
        if root is None:
            continue
        try:
            # resolved_path is memoized on the root's lstat identity; the
            # per-row Path(root).resolve() it replaces re-walked the whole
            # path chain for every imported row.
            if resolved.is_relative_to(resolved_path(Path(root))):
                return True
        except OSError, RuntimeError, ValueError:
            continue
    return False


#: Ghidra's size-only placeholder types (``undefined``, ``undefined4``).
_PLACEHOLDER_TYPE_RE = re.compile(r"\bundefined\d*\b")

#: Reused patterns for validating member and prototype text.
_MEMBER_PUNCT_RE = re.compile(r"\s*([*\[\]()])\s*")
_KEY_PUNCT_RE = re.compile(r"\s*([(),*\[\]])\s*")


def _expanded_type_key(prototype: str, aliases: dict[str, str]) -> str | None:
    """:func:`rebrew.c_syntax.parser.prototype_type_key` with aliases substituted."""
    from rebrew.c_syntax.parser import prototype_type_key

    key = prototype_type_key(prototype)
    if key is None:
        return None
    key = " ".join(expand_type_aliases(key, aliases).split())
    return _KEY_PUNCT_RE.sub(r"\1", key)


def prototypes_equivalent(left: str, right: str, aliases: dict[str, str]) -> bool:
    """True when two prototypes declare the same types under *aliases*.

    Function and parameter names, spacing, an explicit ``__cdecl`` and
    ``(void)`` versus ``()`` do not count as differences.
    """
    left_key = _expanded_type_key(left, aliases)
    return left_key is not None and left_key == _expanded_type_key(right, aliases)


def is_placeholder_prototype(prototype: str) -> bool:
    """True when the prototype uses Ghidra's size-only ``undefined`` types."""
    return _PLACEHOLDER_TYPE_RE.search(prototype) is not None


def is_safe_prototype(proto: str) -> bool:
    """Whether a BinSync *proto* (trailing ``;`` allowed) is a bare declarator.

    ASCII only: a declarator naming a non-ASCII identifier (``int café(void)``)
    is refused for the same reason a body is, because it reaches a ``.c`` file
    that the next build compiles.
    """
    text = proto.strip()
    if text.endswith(";"):
        text = text[:-1]
    if not text.isascii():
        return False
    return not _UNSAFE_PROTOTYPE_RE.search(text)


def normalize_stack_vars(stack_vars: Any) -> dict[str, dict[str, Any]]:
    """Normalize a BinSync ``stack_vars`` mapping to ``{offset: {name, type, size}}``.

    Shared by the import and overlay paths — frame offsets are
    address-independent, so both apply the source's variables unchanged.
    """
    if not isinstance(stack_vars, dict) or not stack_vars:
        return {}
    return {
        str(offset): {
            "name": str(value.get("name") or ""),
            "type": str(value.get("type") or ""),
            # Remote size: bare int() truncates 12.9->12 and raises on inf;
            # ``try_parse_int(-3) or 0`` keeps -3 and would shrink the frame.
            "size": (
                n if (n := try_parse_int(value.get("size") or 0)) is not None and n >= 0 else 0
            ),
        }
        for offset, value in stack_vars.items()
        if isinstance(value, dict)
    }


def apply_binsync_func_name(cfg: Any, local: Any, bs_name: str, local_filepath: str | None) -> bool:
    """Rename the local function *local* to the BinSync name, everywhere.

    Returns False (nothing written) when the source file is missing or the
    BinSync name is not a valid identifier, and also when the rename landed
    on the definition but left a call site behind: reporting True there would
    tell the drift report the name is in sync while the tree no longer builds.
    """
    from rebrew.source.rename_ops import rename_function_everywhere

    if not local_filepath:
        return False
    fp = Path(cfg.reversed_dir) / local_filepath
    if not _inside_project(fp, cfg):
        return False
    if not fp.exists():
        return False
    old_name = getattr(local, "name", "") or ""
    old_sym = getattr(local, "symbol", "") or old_name
    if not is_safe_c_ident(bs_name):
        return False
    try:
        rename_function_everywhere(
            cfg=cfg,
            filepath=fp,
            old_name=old_name,
            old_sym=old_sym,
            target_func=bs_name,
            rename_file=True,
            dry_run=False,
        )
    except RenameError:
        log.exception("binsync rename of %s left stale call sites", local_filepath)
        return False
    return True


def apply_binsync_prototype(cfg: Any, local: Any, prototype: str, filepath: str) -> bool:
    """Apply a received prototype to the C definition, the canonical signature source."""
    from rebrew.c_syntax.parser import replace_function_prototype

    path = Path(cfg.reversed_dir) / filepath
    if not _inside_project(path, cfg) or not is_safe_prototype(prototype):
        return False
    text, encoding = _utils.read_source_text(path)
    name = str(getattr(local, "name", "") or strip_cdecl_prefix(getattr(local, "symbol", "")))
    updated = replace_function_prototype(text, name, prototype)
    if updated == text:
        return False
    atomic_write_text(path, updated, encoding=encoding)
    return True


def _entry_module(cfg: Any, local: Any = None) -> str:
    """Module for a metadata write.

    The local entry's module wins. Otherwise the project module
    (:func:`rebrew.config.target_module`). A hardcoded ``SERVER`` would
    store the row under another project's module when this one has none.
    Empty means the caller must skip the write.
    """
    named = ""
    if local is not None:
        named = str(getattr(local, "module", "") or "").strip()
    if named:
        return named
    return target_module(cfg)


def _stub_text(cfg: Any, va: int, bs_name: str, bs_proto: str) -> tuple[Path, str, str]:
    """``(path, source, module)`` of the stub ``--create-missing`` would write."""
    bs_stripped = strip_cdecl_prefix(bs_name)
    target_func = bs_stripped if is_safe_c_ident(bs_stripped) else f"func_{va:08x}"
    mod = target_module(cfg)
    if not mod:
        raise ValueError(
            "cannot create a stub without a module "
            "(set [targets.<name>].module, or use a target name with identifier characters)"
        )
    proto = (bs_proto or "").strip()
    if proto.endswith(";"):
        proto = proto[:-1].strip()
    body = proto if proto else f"void {target_func}(void)"
    text = f"{body} {{}}\n"
    path = Path(cfg.reversed_dir) / f"{avoid_windows_reserved(target_func)}.c"
    return path, text, mod


def _inventory_size(cfg: Any, va: int) -> int:
    """Catalog size for *va*, or 0 when the inventory has none."""
    from rebrew.catalog import cached_function_by_va

    try:
        entry = cached_function_by_va(cfg).get(va)
    except OSError, ValueError, KeyError, TypeError:
        return 0
    if entry is None:
        return 0
    parsed = try_parse_int(entry.get("size") or 0)
    return parsed if parsed is not None and parsed > 0 else 0


def _queue_stub(
    identities: list[dict[str, Any]],
    statuses: list[dict[str, Any]],
    field_updates: list[dict[str, Any]],
    *,
    cfg: Any,
    path: Path,
    module: str,
    va: int,
    bs_name: str,
    proto: str,
    size_hint: int,
) -> None:
    """Queue the identity row and STATUS/SIZE/NOTE for a created stub."""
    from rebrew.metadata.bindings import derive_c_symbol
    from rebrew.metadata.functions import identity_file

    name = path.stem
    identities.append(
        {
            "module": module,
            "va": va,
            "identity": {
                "file": identity_file(path, cfg.metadata_dir),
                "symbol": derive_c_symbol(name, proto),
                "name": name,
                "kind": "FUNCTION",
            },
            "fields": {},
        }
    )
    statuses.append(
        {"module": module, "va": va, "new_status": "STUB", "updated_by": "binsync-import"}
    )
    fields: dict[str, Any] = {"note": f"imported from BinSync as {bs_name}"}
    # A negative hint (corrupt catalog size) is sizeless, not a SIZE claim.
    if size_hint > 0:
        fields["size"] = size_hint
    field_updates.append({"module": module, "va": va, "fields": fields})


def _try_apply_binsync_name(
    cfg: Any, local: Any, bs_name: str, local_filepath: str | None, va: int
) -> tuple[bool, str]:
    """Apply a BinSync rename. False when nothing was written.

    Returns ``(applied, reason)``; callers record *reason* in
    ``skipped_details`` so a failed rename is visible in the import
    result, not only in the log.
    """
    try:
        return apply_binsync_func_name(cfg, local, bs_name, local_filepath), ""
    except Exception as exc:
        log.warning("rename apply failed for VA 0x%x: %s", va, exc, exc_info=True)
        return False, str(exc)


@app.callback(invoke_without_command=True)
def main(
    state_dir: Path = typer.Argument(..., help="BinSync state directory to import"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    module: str | None = typer.Option(
        None, "--module", help="Only import this module (e.g. SERVER)"
    ),
    accept_binsync: bool = typer.Option(
        False, "--accept-binsync", help="Accept BinSync values for all conflicts"
    ),
    accept_local: bool = typer.Option(
        False, "--accept-local", help="Keep local values for all conflicts (records provenance)"
    ),
    create_missing: bool = typer.Option(False, "--create-missing", help=CREATE_MISSING_HELP),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Import a BinSync state directory into rebrew metadata."""
    try:
        require_declib()
    except DeclibUnavailable as exc:
        error_exit(str(exc), json_mode=json_output)
    if accept_binsync and accept_local:
        error_exit(
            "--accept-binsync and --accept-local are mutually exclusive", json_mode=json_output
        )

    state_dir = resolve_state_dir(state_dir, json_mode=json_output)

    cfg = require_config(target=target, json_mode=json_output)

    result = import_state(
        cfg,
        state_dir,
        dry_run=dry_run,
        json_output=json_output,
        module=module,
        accept_binsync=accept_binsync,
        accept_local=accept_local,
        create_missing=create_missing,
    )

    print_import_result(result, json_output=json_output, dry_run=dry_run)


def import_state(
    cfg: ProjectConfig,
    state_dir: Path,
    *,
    dry_run: bool,
    json_output: bool,
    module: str | None = None,
    accept_binsync: bool = False,
    accept_local: bool = False,
    create_missing: bool = False,
    peer: bool = False,
) -> dict[str, object]:
    """Import a BinSync state directory into rebrew metadata (programmatic).

    Returns the result dict: counts, ``touched_vas`` (the VAs the import
    applied names/prototypes/globals to or created stubs for) and
    ``created_vas`` (only the functions a stub was created for, or would be
    under *dry_run*), which ``rebrew sync pull --create-functions`` creates in
    Ghidra.

    *peer* marks *state_dir* as another BinSync user's branch snapshot (see
    :func:`import_from_repo`): identities that user never synced are not
    reported as removals.
    """
    wanted_module = preset_module_key(module) if module else None
    module_selected = module_predicate(wanted_module)

    # comments.toml once: provenance fold in load_binsync_state and the
    # comment import path share the same map (no second disk read).
    comments_by_addr = load_binsync_comments(state_dir)
    funcs_by_va, globals_by_va = load_binsync_state(state_dir, comments=comments_by_addr)
    structs_by_name = load_binsync_structs(state_dir)
    enums_by_name = load_binsync_enums(state_dir)
    typedefs_by_name = load_binsync_typedefs(state_dir)

    if (
        not funcs_by_va
        and not globals_by_va
        and not structs_by_name
        and not enums_by_name
        and not typedefs_by_name
        and not comments_by_addr
    ):
        error_exit(f"No BinSync data found in {state_dir}", json_mode=json_output)

    local_by_va, catalog_sizes = index_local_and_catalog(cfg)
    type_blocks: dict[Path, tuple[list[str], list[str], list[str]]] = {}
    before_sync = local_sync_records(cfg, list(local_by_va.values()), type_blocks_out=type_blocks)
    incoming_sync = remote_sync_records(
        cfg,
        state_dir,
        funcs_by_va,
        globals_by_va,
        before_sync,
        comments=comments_by_addr,
        structs=structs_by_name,
        enums=enums_by_name,
        typedefs=typedefs_by_name,
    )
    baseline = load_sync_baseline(cfg, state_dir)
    health = sync_health(
        cfg,
        state_dir,
        before_sync,
        incoming_sync,
        peer=peer,
        indexed=local_by_va,
        baseline=baseline,
    )
    funcs_by_va, globals_by_va, remote_changes, sync_conflicts = prepare_sync_import(
        cfg,
        state_dir,
        before_sync,
        incoming_sync,
        funcs_by_va,
        globals_by_va,
        accept_binsync=accept_binsync,
        accept_local=accept_local,
        peer=peer,
        health=health,
        baseline=baseline,
    )
    function_fields: dict[tuple[str, int], dict[str, Any]] = {}
    global_updates: list[dict[str, Any]] = []
    origin = sync_origin(state_dir)
    aliases = type_aliases(cfg, local_records=before_sync)
    settled_prototypes: set[int] = set()

    # Globals route by module via local_by_va (DATA entries); unannotated
    # externs are absent and cannot be imported meaningfully.

    proposed: list[dict[str, str]] = []  # for dry-run / json
    skipped_details: list[dict[str, str]] = []  # skipped edits with their reason
    conflicts: list[dict[str, str]] = list(sync_conflicts)
    applied_names = 0
    applied_protos = 0
    applied_globals = 0
    applied_structs = 0
    applied_enums = 0
    applied_typedefs = 0
    applied_locals = 0
    applied_comments = 0
    applied_notes = 0
    skipped = 0
    touched_vas: list[int] = []
    # VAs given a stub (or would be, under dry_run): the only ones
    # `sync pull --create-functions` may create in Ghidra.
    created_vas: list[int] = []
    stub_statuses: list[dict[str, Any]] = []
    stub_field_updates: list[dict[str, Any]] = []
    stub_identities: list[dict[str, Any]] = []

    # One store snapshot for the loop: get_entry per VA re-reads and re-hashes
    # the whole store (doc cache validates by content digest). It stays valid:
    # stub/note writes are queued until after the loop, and the one set_fields
    # write targets the VA just read.
    from rebrew.metadata.document import nfc_module
    from rebrew.metadata.functions import load_metadata

    function_entries = load_metadata(cfg.metadata_dir, deepcopy=False)

    def _stored_entry(module: str, va: int) -> dict[str, Any]:
        return function_entries.get((nfc_module(module), va), {})

    default_stub_mod = target_module(cfg) if create_missing and not dry_run else ""

    def _record_stub(
        path: Path, mod: str, va: int, bs_name: str, bs_proto: str, size_hint: int
    ) -> None:
        nonlocal applied_names
        _queue_stub(
            stub_identities,
            stub_statuses,
            stub_field_updates,
            cfg=cfg,
            path=path,
            module=mod,
            va=va,
            bs_name=bs_name,
            proto=bs_proto or "",
            size_hint=size_hint,
        )
        applied_names += 1
        touched_vas.append(va)
        created_vas.append(va)

    # --- Function names + prototypes ---
    for va, bs_entry in sorted(funcs_by_va.items()):
        bs_name = bs_entry.get("name", "")
        bs_proto = bs_entry.get("prototype", "")
        if bs_proto and not is_safe_prototype(bs_proto):
            log.warning("ignoring unsafe BinSync prototype for VA 0x%x: %r", va, bs_proto)
            bs_proto = ""

        # Module filter: only import entries whose local module matches filter
        local = local_by_va.get(va)
        if local is not None and not module_selected(getattr(local, "module", "")):
            skipped += 1
            continue

        # No local function: a catalog-known VA can become a stub; unknown is skipped.
        if local is None:
            if va in catalog_sizes and is_meaningful(bs_name) and bs_name.strip():
                if create_missing:
                    if dry_run:
                        proposed.append(
                            {
                                "va": f"0x{va:08x}",
                                "field": "new_function",
                                "local": "",
                                "binsync": bs_name,
                                "action": "would create STUB",
                            }
                        )
                        created_vas.append(va)
                        skipped += 1
                        continue
                    # Minimal stub: the shared skeleton helper's CLI parsing
                    # and metadata logic don't fit this batch path.
                    try:
                        size_hint = catalog_sizes.get(va, 0)
                        out_path, stub, mod = _stub_text(cfg, va, bs_name, bs_proto)
                        if out_path.exists():
                            # A file at the stub's path is the user's (this VA's
                            # own unfinished stub is repaired below).
                            skipped += 1
                            continue
                        from rebrew.utils import atomic_write_text as _awt

                        # Pure C; identity, STATUS, NOTE go to rebrew-functions.toml
                        # after the loop. If that fails, the next import repairs it.
                        _awt(out_path, stub, encoding="utf-8")
                        _record_stub(out_path, mod, va, bs_name, bs_proto, size_hint)
                    except Exception:
                        log.warning("stub write failed for VA 0x%x", va, exc_info=True)
                        skipped += 1
                    continue
                # Not creating: surface as a new_function row in proposed
                proposed.append(
                    {
                        "va": f"0x{va:08x}",
                        "field": "new_function",
                        "local": "",
                        "binsync": bs_name,
                        "action": "new BinSync function not in catalog annotations (use --create-missing)",
                    }
                )
            skipped += 1
            continue

        # A prior --create-missing wrote this exact stub but died before STATUS;
        # the create path will not rerun, so finish the metadata here.
        if create_missing and not dry_run and not _stored_entry(default_stub_mod, va).get("status"):
            out_path, stub, mod = _stub_text(cfg, va, bs_name, bs_proto)
            try:
                unfinished = out_path.is_file() and file_bytes_equal(out_path, stub.encode("utf-8"))
            except OSError as exc:
                log.warning("Cannot read stub %s for VA 0x%x: %s", out_path, va, exc)
                unfinished = False
            if unfinished:
                parsed_hint = try_parse_int(getattr(local, "size", 0) or 0)
                size_hint = parsed_hint if parsed_hint is not None and parsed_hint > 0 else 0
                if size_hint <= 0:
                    size_hint = _inventory_size(cfg, va)
                _record_stub(out_path, mod, va, bs_name, bs_proto, size_hint)

        local_name = getattr(local, "symbol", "") or getattr(local, "name", "") or ""
        raw_proto = getattr(local, "prototype", "") or ""
        # BinSync [header].type stores signature without body; local prototype may have body
        local_proto = strip_body(raw_proto) if raw_proto else ""
        local_filepath = getattr(local, "filepath", "")

        # Strip the cdecl "_" prefix both sides typically carry, for comparison.
        bs_stripped = strip_cdecl_prefix(bs_name)

        # An equivalent remote spelling (LPVOID for void *, other parameter
        # names, explicit __cdecl) or Ghidra placeholders (undefined4) is no
        # edit: source keeps its text, the baseline settles on the remote one.
        # Normalize each side once per VA: both gates below read the same pair,
        # and when the first gate settles ``bs_proto`` to "" the second is off.
        normalized_bs = normalize_prototype(bs_proto) if bs_proto else ""
        normalized_local = normalize_prototype(local_proto) if bs_proto and local_proto else ""
        if (
            bs_proto
            and local_proto
            and normalized_bs != normalized_local
            and (
                prototypes_equivalent(bs_proto, local_proto, aliases)
                or is_placeholder_prototype(bs_proto)
            )
        ):
            settled_prototypes.add(va)
            bs_proto = ""

        # Prototype (whitespace-normalized). A differing nonempty local one is a
        # conflict: --accept-binsync overwrites, --accept-local keeps, else
        # reported and skipped. A conflict or failure skips only this step.
        proto_differs = bool(bs_proto) and normalized_bs != normalized_local
        proto_row = {
            "va": f"0x{va:08x}",
            "field": "prototype",
            "local": local_proto,
            "binsync": bs_proto,
        }
        if (
            proto_differs
            and local_proto
            and not accept_binsync
            and (va, "prototype") not in remote_changes
        ):
            conflicts.append(dict(proto_row))
            if dry_run:
                proposed.append(dict(proto_row))
            elif not json_output:
                console.print(
                    f"  conflict 0x{va:08x}: the prototypes differ (--accept-binsync takes the one of BinSync)"
                )
            skipped += 1
        elif proto_differs and dry_run:
            proposed.append(dict(proto_row))
            if not json_output:
                # Preview output belongs only to the dry-run path.
                console.print(f"  Dry run: would update prototype 0x{va:08x}")
            applied_protos += 1
        elif proto_differs:
            if not json_output:
                console.print(f"  Updating prototype 0x{va:08x}")
            try:
                fp = Path(cfg.reversed_dir) / local_filepath if local_filepath else None
                if (
                    fp is None
                    or not _inside_project(fp, cfg)
                    or not fp.exists()
                    or not apply_binsync_prototype(cfg, local, bs_proto, local_filepath)
                ):
                    skipped += 1
                else:
                    applied_protos += 1
                    touched_vas.append(va)
            except Exception:
                log.warning("prototype apply failed for VA 0x%x", va, exc_info=True)
                skipped += 1

        # Note import from [comments] (independent of name/prototype)
        bs_note = bs_entry.get("note", "")
        if bs_note or ("note" in bs_entry and (va, "note") in remote_changes):
            local_mod = _entry_module(cfg, local)
            if not local_mod:
                log.warning("skipping note for VA 0x%x: no module", va)
                skipped += 1
            else:
                local_note = str(_stored_entry(local_mod, va).get("note") or "")
                # declib re-wraps comment text at 100 columns; a re-wrapped
                # copy of the local note is the same note.
                if normalize_comment_text(local_note) != normalize_comment_text(bs_note):
                    if dry_run:
                        proposed.append(
                            {
                                "va": f"0x{va:08x}",
                                "field": "note",
                                "local": local_note,
                                "binsync": bs_note,
                            }
                        )
                        applied_notes += 1
                    else:
                        try:
                            function_fields.setdefault((local_mod, va), {})["note"] = bs_note
                            applied_notes += 1
                            touched_vas.append(va)
                        except Exception:
                            log.warning("note apply failed for VA 0x%x", va, exc_info=True)
                            skipped += 1

        if not bs_name or not is_meaningful(bs_name):
            continue

        # Same name (ignoring _ prefix, fold_ident): the symbol may arrive NFC
        # from Windows and NFD from macOS; bytewise it would read as a rename.
        if same_function_name(bs_name, local_name):
            continue

        # Generic local: safe. Both meaningful: conflict, needs --accept-binsync.
        safe_rename = not is_meaningful(local_name) or (va, "name") in remote_changes
        if not safe_rename:
            conflicts.append(
                {
                    "va": f"0x{va:08x}",
                    "local": local_name,
                    "binsync": bs_name,
                    "filepath": str(local_filepath),
                }
            )
        if safe_rename or accept_binsync:
            if dry_run:
                row = {
                    "va": f"0x{va:08x}",
                    "field": "name",
                    "local": local_name,
                    "binsync": bs_name,
                }
                if not safe_rename:
                    row["action"] = "conflict (accept-binsync)"
                proposed.append(row)
                applied_names += 1
            else:
                applied, name_reason = _try_apply_binsync_name(
                    cfg, local, bs_stripped, local_filepath, va
                )
                if applied:
                    applied_names += 1
                    touched_vas.append(va)
                else:
                    skipped += 1
                    skipped_details.append(
                        {"va": f"0x{va:08x}", "field": "name", "reason": name_reason}
                    )
            continue
        if accept_local:
            if not dry_run:
                try:
                    if local_filepath:
                        fp = Path(cfg.reversed_dir) / local_filepath
                        if _inside_project(fp, cfg) and fp.exists():
                            entry_mod = _entry_module(cfg, local)
                            queued = function_fields.setdefault((entry_mod, va), {})
                            origins = dict(
                                queued.get("origins")
                                or _stored_entry(entry_mod, va).get("origins")
                                or {}
                            )
                            origins["ghidra"] = {
                                **origin,
                                "value_hash": sync_value_hash("ghidra", bs_name),
                            }
                            queued["ghidra"] = bs_name
                            queued["origins"] = origins
                        else:
                            # Mirrors the prototype branch: a GHIDRA field that
                            # was never written is a skipped row, not a
                            # deliberate "keep local" decision.
                            log.warning(
                                "no local file for VA 0x%x, GHIDRA name not applied (%r)",
                                va,
                                local_filepath,
                            )
                            skipped += 1
                    else:
                        log.warning("VA 0x%x has no local file, GHIDRA name not applied", va)
                        skipped += 1
                except Exception:
                    log.warning("GHIDRA annotation apply failed for VA 0x%x", va, exc_info=True)
                    skipped += 1
            proposed.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "GHIDRA",
                    "local": local_name,
                    "binsync": bs_name,
                    "action": "keep local (accept-local)",
                }
            )
            continue
        # No resolution flag → report conflict, no write
        if not json_output and not dry_run:
            console.print(
                f"  conflict 0x{va:08x}: {local_name or 'none'} here, {bs_name or 'none'} in BinSync",
                markup=False,
            )

    if stub_identities or stub_statuses:
        from rebrew.metadata.functions import record_function_rows, update_statuses_batch

        if stub_identities:
            record_function_rows(cfg.metadata_dir, stub_identities)
        if stub_statuses:
            for update, fields in zip(stub_statuses, stub_field_updates, strict=True):
                update["fields"] = fields["fields"]
            update_statuses_batch(cfg.metadata_dir, stub_statuses)

    # --- Global names, types and sizes ---
    # Compared against the baseline's local projection: agreeing globals are not
    # rewritten (no stamps, no origins), so a repeated pull is a no-op.
    from rebrew.metadata.data import load_data_metadata

    # One snapshot for the loop (get_data_entry re-hashes the whole store per
    # call). Writes are queued until after it, and a rename touches only its
    # own VA's row, so the snapshot stays valid.
    data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    local_global_keys = keys_by_va(before_sync, "global")
    for va, bs_entry in sorted(globals_by_va.items()):
        bs_name = bs_entry.get("name", "")
        if not bs_name or not is_meaningful(bs_name):
            continue
        if va in funcs_by_va:
            continue  # already handled as function
        local = local_by_va.get(va)
        if local is not None and not module_selected(getattr(local, "module", "")):
            skipped += 1
            continue
        mod = (
            _entry_module(cfg, local)
            if local is not None
            else (wanted_module or target_module(cfg))
        )
        if not mod:
            log.warning("skipping global for VA 0x%x: no module", va)
            skipped += 1
            continue
        store_key = (nfc_module(mod), va)
        store_entry = data_entries.get(store_key, {})
        if local is not None:
            record = before_sync.get(local_global_keys.get(va, ""), {})
        else:
            record = dict(store_entry)
        try:
            changes = _global_changes(record, bs_entry)
        except ValueError as exc:
            skipped += 1
            skipped_details.append({"va": f"0x{va:08x}", "field": "global", "reason": str(exc)})
            continue
        if not changes:
            continue
        local_name = str(record.get("name") or "")
        if dry_run:
            proposed.append(
                {
                    "va": f"0x{va:08x}",
                    "field": "global_name" if "name" in changes else "global",
                    "local": local_name,
                    "binsync": bs_name,
                }
            )
            applied_globals += 1
            continue
        if "name" in changes and local is not None and local_name:
            reason = rename_global(
                cfg,
                mod,
                va,
                local_name,
                str(changes["name"]),
                stored_file=str(store_entry.get("file") or ""),
            )
            if reason is not None:
                skipped += 1
                skipped_details.append(
                    {"va": f"0x{va:08x}", "field": "global_name", "reason": reason}
                )
                continue
        try:
            global_update = _global_fields_update(
                cfg.metadata_dir, va, mod, changes, origin=origin, entry=store_entry
            )
            if global_update is not None:
                global_updates.append(global_update)
            applied_globals += 1
            touched_vas.append(va)
        except Exception:
            log.warning("global apply failed for VA 0x%x", va, exc_info=True)
            skipped += 1

    # Type definitions use the same baseline and conflict decisions as symbols.
    type_updates: dict[str, set[str]] = {"struct": set(), "enum": set(), "typedef": set()}
    for kind, definitions in (
        ("struct", structs_by_name),
        ("enum", enums_by_name),
        ("typedef", typedefs_by_name),
    ):
        for name in list(definitions):
            key = f"{kind}.{name}"
            action = sync_action(
                "definition",
                before_sync.get(key, {}).get("definition"),
                incoming_sync.get(key, {}).get("definition"),
                baseline.get(key, {}),
            )
            if action in {"same", "push"} or (action == "conflict" and accept_local):
                definitions.pop(name)
            elif action == "conflict" and not accept_binsync:
                conflicts.append(
                    {
                        "field": "definition",
                        "type": name,
                        "local": str(before_sync[key]),
                        "binsync": str(incoming_sync[key]),
                    }
                )
                definitions.pop(name)
            elif action == "pull" or (key in before_sync and accept_binsync):
                type_updates[kind].add(name)

    # A struct whose incoming change renames members goes through the field
    # rename engine (definition, every access, designated initializers), not
    # a definition rewrite that would leave the accesses on the old names.
    applied_members = 0
    for name in sorted(type_updates["struct"]):
        key = f"struct.{name}"
        renames, names_only = _member_renames(
            (before_sync.get(key, {}).get("definition") or {}).get("members") or {},
            (incoming_sync.get(key, {}).get("definition") or {}).get("members") or {},
        )
        if names_only and (
            before_sync[key]["definition"]["size"] != incoming_sync[key]["definition"]["size"]
        ):
            skipped += 1
            skipped_details.append(
                {
                    "type": name,
                    "field": "definition",
                    "reason": "struct size changed without a layout change; source packing or padding must be resolved locally",
                }
            )
            type_updates["struct"].discard(name)
            structs_by_name.pop(name, None)
            continue
        if not renames:
            continue
        if dry_run:
            proposed.extend(
                {"field": "struct_member", "type": name, "local": old, "binsync": new}
                for old, new in renames
            )
            applied_members += len(renames)
        else:
            for old, new in renames:
                reason = rename_struct_member(cfg, name, old, new)
                if reason is not None:
                    skipped += 1
                    skipped_details.append(
                        {"type": name, "field": f"member {old} -> {new}", "reason": reason}
                    )
                    names_only = True  # do not rewrite a definition the rename refused
                    break
                applied_members += 1
        if names_only:
            type_updates["struct"].discard(name)
            structs_by_name.pop(name, None)

    # --- Structs / enums / typedefs: unknown definitions into a local header ---
    # Reuse the before-scan type blocks when no rename rewrote headers/sources.
    type_files, type_names = type_definition_scan(
        cfg,
        type_blocks=type_blocks
        if (dry_run or (not applied_members and not applied_globals))
        else None,
    )
    type_applied = {"struct": applied_members, "enum": 0, "typedef": 0}
    for kind, definitions in (
        ("struct", structs_by_name),
        ("enum", enums_by_name),
        ("typedef", typedefs_by_name),
    ):
        if definitions:
            type_applied[kind] += import_type_definitions(
                cfg,
                definitions,
                dry_run=dry_run,
                proposed=proposed,
                update_names=type_updates[kind],
                skipped_details=skipped_details,
                files=type_files,
                local_names=type_names,
            )
    applied_structs = type_applied["struct"]
    applied_enums = type_applied["enum"]
    applied_typedefs = type_applied["typedef"]

    # --- LOCALS / COMMENTS: declib stack vars + per-instruction comments ---

    for va, bs_entry in sorted(funcs_by_va.items()):
        local = local_by_va.get(va)
        if local is None:
            continue
        if not module_selected(getattr(local, "module", "")):
            continue
        local_mod = _entry_module(cfg, local)
        if not local_mod:
            log.warning("skipping locals for VA 0x%x: no module", va)
            skipped += 1
            continue

        normalized = normalize_stack_vars(bs_entry.get("stack_vars"))
        if normalized:
            if dry_run:
                proposed.append(
                    {
                        "va": f"0x{va:08x}",
                        "field": "locals",
                        "local": "",
                        "binsync": str(len(normalized)),
                    }
                )
                applied_locals += 1
            else:
                try:
                    function_fields.setdefault((local_mod, va), {})["locals"] = normalized
                    applied_locals += 1
                    touched_vas.append(va)
                except Exception:
                    log.warning("locals apply failed for VA 0x%x", va, exc_info=True)
                    skipped += 1

    # Per-instruction comments live only in the lossless metadata comments store.
    # Collect every VA whose comments drop out, then filter once: rebuilding
    # the dict per VA copied all remaining comments each time (O(F x C)).
    incoming_function_keys = keys_by_va(incoming_sync, "function")
    dropped_comment_vas = {
        va
        for va, entry in funcs_by_va.items()
        if "comments" in incoming_sync.get(incoming_function_keys.get(va, ""), {})
        and "comments" not in entry
    }
    if dropped_comment_vas:
        comments_by_addr = {
            a: c
            for a, c in comments_by_addr.items()
            if c.get("func_addr") not in dropped_comment_vas
        }
    comments_by_func = _route_comments(comments_by_addr, local_by_va, module)
    local_function_keys = keys_by_va(before_sync, "function")
    for owner_va in sorted(comments_by_func):
        func_comments = comments_by_func[owner_va]
        owner = local_by_va.get(owner_va)
        owner_mod = _entry_module(cfg, owner)
        local_comments = before_sync.get(local_function_keys.get(owner_va, ""), {}).get("comments")
        if normalize_sync_value("comments", func_comments) == normalize_sync_value(
            "comments", local_comments
        ):
            continue  # A repeated pull writes nothing.
        if not owner_mod:
            log.warning("skipping comments for VA 0x%x: no module", owner_va)
            skipped += 1
        elif dry_run:
            proposed.append(
                {
                    "va": f"0x{owner_va:08x}",
                    "field": "comments",
                    "local": "",
                    "binsync": str(len(func_comments)),
                }
            )
            applied_comments += len(func_comments)
        else:
            try:
                function_fields.setdefault((owner_mod, owner_va), {})["comments"] = func_comments
                applied_comments += len(func_comments)
                touched_vas.append(owner_va)
            except Exception:
                log.warning("comments apply failed for VA 0x%x", owner_va, exc_info=True)
                skipped += 1

    if not dry_run:
        from rebrew.metadata.data import set_data_fields_batch
        from rebrew.metadata.functions import set_fields_batch

        set_data_fields_batch(cfg.metadata_dir, global_updates)
        set_fields_batch(
            cfg.metadata_dir,
            [
                {"module": mod, "va": va, "fields": fields, "updated_by": "binsync-import"}
                for (mod, va), fields in function_fields.items()
            ],
        )
        # Reuse the before-scan's type projections only when the type
        # import wrote no C sources; a rewrite would stale them.
        type_records = (
            {
                k: v
                for k, v in before_sync.items()
                if k.split(".", 1)[0] in {"struct", "enum", "typedef"}
            }
            if not (applied_structs or applied_enums or applied_typedefs)
            else None
        )
        after_sync = local_sync_records(cfg, type_records=type_records)
        if wanted_module is not None:
            after_sync = {
                k: v for k, v in after_sync.items() if sync_record_in_module(k, wanted_module)
            }
        record_sync_origins(cfg, state_dir, before_sync, after_sync, incoming_sync)
        for key, fields in after_sync.items():
            if (
                key.startswith("function.")
                and int(key.rsplit(".", 1)[1], 16) in settled_prototypes
                and "prototype" in incoming_sync.get(key, {})
            ):
                fields["prototype"] = incoming_sync[key]["prototype"]
        acknowledge_sync(cfg, state_dir, after_sync, incoming_sync)
        # Import never writes the BinSync state dir: reuse the remote map
        # already built above instead of re-reading every artifact.
        health = sync_health(
            cfg,
            state_dir,
            after_sync,
            incoming_sync,
            peer=peer,
            content_hash=origin.get("content_hash"),
        )

    return {
        "state_dir": str(state_dir),
        "dry_run": dry_run,
        "applied_names": applied_names,
        "applied_prototypes": applied_protos,
        "applied_globals": applied_globals,
        "applied_structs": applied_structs,
        "applied_enums": applied_enums,
        "applied_typedefs": applied_typedefs,
        "applied_locals": applied_locals,
        "applied_comments": applied_comments,
        "applied_notes": applied_notes,
        "conflicts": len(conflicts),
        "skipped": skipped,
        "touched_vas": sorted(set(touched_vas)),
        "created_vas": sorted(set(created_vas)),
        "proposed": proposed,
        "skipped_details": skipped_details,
        "conflict_details": conflicts,
        "module": wanted_module,
        "accept_binsync": accept_binsync,
        "accept_local": accept_local,
        "health": health,
    }


#: Integer counters an :func:`import_state` result carries, summed across peers.
_IMPORT_COUNTS: tuple[str, ...] = (
    "applied_names",
    "applied_prototypes",
    "applied_globals",
    "applied_structs",
    "applied_enums",
    "applied_typedefs",
    "applied_locals",
    "applied_comments",
    "applied_notes",
    "conflicts",
    "skipped",
)

#: List fields an :func:`import_state` result carries, concatenated across peers.
_IMPORT_LISTS: tuple[str, ...] = ("proposed", "skipped_details", "conflict_details")


def import_from_repo(
    cfg: ProjectConfig,
    state_dir: Path,
    *,
    user: str | None,
    dry_run: bool,
    json_output: bool,
    module: str | None = None,
    accept_binsync: bool = False,
    accept_local: bool = False,
    create_missing: bool = False,
    remote: str = "origin",
) -> dict[str, object]:
    """Import every other BinSync user's branch of a state repo, one at a time.

    A state directory that is not a BinSync repo (no ``binsync/__root__``) is
    imported from its working tree, as :func:`import_state` does.  In a
    BinSync repo the working tree is rebrew's own branch, so the edits to
    import live on the other users' branches: each ``binsync/<peer>`` (the
    ``<remote>`` tracking ref when fetched) is checked out detached into a
    project-local snapshot and imported against that peer's own baseline,
    seeded from rebrew's.  Peers are imported in name order; one with no
    artifacts is skipped. With no importable peers, use the working tree.
    The state repo's branches and working tree stay in place.

    The result has :func:`import_state`'s shape with counts summed and lists
    concatenated, plus ``peers`` (the users imported).  An invalid user or a
    failed git step propagates the underlying error.
    """
    from rebrew.binsync.repo import is_binsync_repo, peer_refs, peer_snapshot, resolve_user

    def run(source: Path, *, peer: bool) -> dict[str, object]:
        return import_state(
            cfg,
            source,
            dry_run=dry_run,
            json_output=json_output,
            module=module,
            accept_binsync=accept_binsync,
            accept_local=accept_local,
            create_missing=create_missing,
            peer=peer,
        )

    if not is_binsync_repo(state_dir):
        return run(state_dir, peer=False)
    own = resolve_user(cfg, state_dir, user)
    results: list[tuple[str, dict[str, object]]] = []
    for name, ref in peer_refs(state_dir, own, remote).items():
        with peer_snapshot(cfg, state_dir, name, ref) as snapshot:
            if not has_state_data(snapshot):
                continue
            # Seeding initializes the peer's baseline from rebrew's; it never
            # advances either, so a preview needs it as much as a write.
            seed_peer_baseline(cfg, state_dir, snapshot)
            results.append((name, run(snapshot, peer=True)))
    if not results:
        # No other user has committed: the working tree is rebrew's own state.
        return {**run(state_dir, peer=False), "peers": []}
    merged = dict(results[-1][1])
    merged["state_dir"] = str(state_dir)
    merged["peers"] = [name for name, _result in results]
    for key in _IMPORT_COUNTS:
        merged[key] = sum(result_count(result, key) for _name, result in results)
    for key in _IMPORT_LISTS:
        merged[key] = [item for _name, result in results for item in _result_items(result, key)]
    for key in ("touched_vas", "created_vas"):
        merged[key] = sorted(
            {int(va) for _name, result in results for va in _result_items(result, key)}
        )
    return merged


def _result_items(result: dict[str, object], key: str) -> list[Any]:
    """The list stored at *key* in an import result (``[]`` when absent)."""
    value = result.get(key)
    return list(value) if isinstance(value, list) else []


def _route_comments(
    comments_by_addr: dict[int, dict[str, Any]], local_by_va: dict[int, object], module: str | None
) -> dict[int, dict[str, dict[str, Any]]]:
    """Route per-instruction comments into their owning function's metadata."""
    from bisect import bisect_right

    ranges = [
        (
            va,
            (
                parsed
                if (parsed := try_parse_int(getattr(ann, "size", 0) or 0)) is not None
                and parsed > 0
                else 0
            ),
        )
        for va, ann in local_by_va.items()
    ]
    non_empty = sorted((va, va + size) for va, size in ranges if size > 0)
    disjoint = all(prev[1] <= nxt[0] for prev, nxt in pairwise(non_empty))
    starts = [va for va, _end in non_empty] if disjoint else []
    # Overlapping fallback index: ranges sorted by VA with a prefix-max end,
    # so the backward walk stops once no earlier range can reach *addr*.
    # Winner is first-in-list-order, so the walk keeps the containing range
    # with the smallest original index. Without the prune one overlap
    # disabled the bisect path and every comment paid a full O(functions) scan.
    overlap_index: list[tuple[int, int, int]] = []
    overlap_starts: list[int] = []
    overlap_prefix_max_end: list[int] = []
    if not disjoint:
        overlap_index = sorted(
            (va, size, order) for order, (va, size) in enumerate(ranges) if size > 0
        )
        overlap_starts = [va for va, _size, _order in overlap_index]
        _max_end = -1
        for va, size, _order in overlap_index:
            _max_end = max(_max_end, va + size)
            overlap_prefix_max_end.append(_max_end)
    wanted_module = preset_module_key(module) if module is not None else None
    by_func: dict[int, dict[str, dict[str, Any]]] = {}
    for addr, comment in comments_by_addr.items():
        text = str(comment.get("comment") or "")
        if text.startswith(("[rebrew:note]", "[rebrew:ghidra]")):
            continue
        if disjoint:
            idx = bisect_right(starts, addr) - 1
            owner = non_empty[idx][0] if idx >= 0 and addr < non_empty[idx][1] else None
        else:
            # Pruned walk over the sorted index; first-in-list-order winner
            # (smallest original index).
            owner = None
            _best_order: int | None = None
            idx = bisect_right(overlap_starts, addr) - 1
            while idx >= 0 and overlap_prefix_max_end[idx] > addr:
                _va, _size, _order = overlap_index[idx]
                if _va <= addr < _va + _size and (_best_order is None or _order < _best_order):
                    _best_order = _order
                    owner = _va
                    if _order == 0:
                        break
                idx -= 1
        if owner is None:
            candidate = comment.get("func_addr")
            # bool is an int subclass; True must not claim ownership of VA 1.
            if (
                isinstance(candidate, bool)
                or not isinstance(candidate, int)
                or candidate not in local_by_va
            ):
                continue
            owner = candidate
        ann = local_by_va.get(owner)
        if wanted_module is not None and preset_module_key(getattr(ann, "module", "")) != (
            wanted_module
        ):
            continue
        by_func.setdefault(owner, {})[f"0x{addr:08x}"] = {"comment": text, "func_addr": owner}
    return by_func


def _definition_files(cfg: ProjectConfig) -> list[Path]:
    """Local header + source files scanned for known type names.

    Headers include the shared tree: a struct in ``src/shared`` is already
    defined for every target, and missing it re-imports a duplicate into
    ``binsync_types.h``.  One walk feeds both halves, including the shared
    tree when configured.
    """
    reversed_dir = Path(cfg.reversed_dir)
    try:
        from rebrew.source.discovery import is_folded_suffix, iter_sources_and_headers

        files = iter_sources_and_headers(reversed_dir, cfg)
    except OSError as exc:
        log.warning("cannot scan headers and sources under %s: %s", reversed_dir, exc)
        return []
    headers = [path for path in files if is_folded_suffix(path, ".h")]
    sources = [path for path in files if not is_folded_suffix(path, ".h")]
    return headers + sources


@lru_cache(maxsize=4096)
def _declared_type_names(definition: str) -> frozenset[str]:
    """Return top-level typedef or enum/struct tag names in *definition*."""
    from rebrew.c_syntax.parser import find_declarator_name, node_text

    tree, raw = parse_c_source(definition.strip())
    found: set[str] = set()
    for node in tree.root_node.named_children:
        if node.type == "type_definition":
            declarators = node.children_by_field_name("declarator")
            for decl in declarators:
                if decl.type == "type_identifier":
                    found.add(node_text(decl, raw))
                else:
                    name = find_declarator_name(decl, raw)
                    if name:
                        found.add(name)
            if not found:
                spec = node.child_by_field_name("type")
                if spec is not None:
                    tag = spec.child_by_field_name("name")
                    if tag is not None:
                        found.add(node_text(tag, raw))
        elif node.type in ("enum_specifier", "struct_specifier"):
            tag = node.child_by_field_name("name")
            if tag is not None:
                found.add(node_text(tag, raw))
        elif node.type == "declaration":
            spec = node.child_by_field_name("type")
            if spec is not None and spec.type in ("enum_specifier", "struct_specifier"):
                tag = spec.child_by_field_name("name")
                if tag is not None:
                    found.add(node_text(tag, raw))
    return frozenset(found)


@lru_cache(maxsize=4096)
def _struct_block_names(definition: str) -> frozenset[str]:
    """Return struct names matching :func:`parse_structs` keys without layout work."""
    if "struct" not in definition:
        return frozenset()
    tree, raw = parse_c_source(definition)
    found: set[str] = set()
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "struct_specifier":
            body = next((c for c in node.children if c.type == "field_declaration_list"), None)
            if body is not None:
                parent = node.parent
                name = ""
                if parent is not None and parent.type == "type_definition":
                    name = next(
                        (
                            raw[c.start_byte : c.end_byte].decode("utf-8", errors="surrogateescape")
                            for c in parent.children
                            if c.type == "type_identifier"
                        ),
                        "",
                    )
                if not name:
                    name = next(
                        (
                            raw[c.start_byte : c.end_byte].decode("utf-8", errors="surrogateescape")
                            for c in node.children
                            if c.type == "type_identifier"
                        ),
                        "",
                    )
                if name and "\x00" not in name:
                    found.add(name)
        stack.extend(node.children)
    return frozenset(found)


def _local_type_names(
    cfg: ProjectConfig,
    *,
    files: list[Path] | None = None,
    type_blocks: dict[Path, tuple[list[str], list[str], list[str]]] | None = None,
) -> set[str]:
    """Names of type definitions already present in the local tree.

    *files* is an already-built :func:`_definition_files` list. When
    *type_blocks* is given (from :func:`type_sync_records`), extracted blocks
    are reused directly without re-reading or re-parsing files.
    """
    names: set[str] = set()
    target_files = files if files is not None else _definition_files(cfg)
    if type_blocks is not None:
        for path in target_files:
            blocks = type_blocks.get(path)
            if blocks is None:
                continue
            structs, typedefs, enums = blocks
            for text in structs:
                names.update(_struct_block_names(text))
            for text in enums:
                names.update(_declared_type_names(text))
            for text in typedefs:
                names.update(_declared_type_names(text))
        return names

    from functools import partial

    from rebrew.c_syntax.struct_parser import extract_type_blocks
    from rebrew.fact_cache import FactCache
    from rebrew.utils import read_source_bytes_text

    root = getattr(cfg, "root", None) or Path(
        getattr(cfg, "metadata_dir", None) or getattr(cfg, "reversed_dir", ".")
    )
    with FactCache(root, "type-blocks") as block_facts:
        for path in target_files:
            try:
                code_bytes, _text, _enc = read_source_bytes_text(path)
                structs, typedefs, enums = block_facts.get(
                    code_bytes, partial(extract_type_blocks, path, code_bytes=code_bytes)
                )
            except OSError as exc:
                log.warning("binsync: skipping unreadable local definition file %s: %s", path, exc)
                continue
            for text in structs:
                names.update(_struct_block_names(text))
            for text in enums:
                names.update(_declared_type_names(text))
            for text in typedefs:
                names.update(_declared_type_names(text))
    return names


def type_definition_scan(
    cfg: ProjectConfig,
    *,
    type_blocks: dict[Path, tuple[list[str], list[str], list[str]]] | None = None,
) -> tuple[list[Path], set[str]]:
    """Local definition files and type names for a multi-kind type import.

    Callers that import structs, enums, and typedefs in one run share this
    scan so the tree is walked and parsed once.
    """
    files = list(type_blocks) if type_blocks is not None else _definition_files(cfg)
    return files, _local_type_names(cfg, files=files, type_blocks=type_blocks)


def _definition_kind(entry: dict[str, object]) -> str:
    """``"enum"`` / ``"typedef"`` / ``"struct"`` from the entry's shape."""
    if "members" in entry:
        return "enum"
    if str(entry.get("type") or "").strip():
        return "typedef"
    return "struct"


def _definition_text(name: str, entry: dict[str, object]) -> str:
    """Raw definition text, synthesizing one from fields when absent.

    Synthesized member and field names must be C identifiers.  A BinSync
    key is collaborator-written text and may spell one ``café`` or ``日本``,
    which MSVC rejects in the header every later build reads, so an
    unusable name yields no text and nothing lands.
    """
    if not is_safe_c_ident(name):
        return ""
    definition = str(entry.get("definition") or "").strip()
    if definition:
        return definition
    members = entry.get("members")
    if isinstance(members, dict) and members:
        lines = [
            f"\t{member} = {value},"
            for member, value in members.items()
            if is_safe_c_ident(str(member))
        ]
        if not lines:
            return ""
        return "typedef enum {\n" + "\n".join(lines) + f"\n}} {name};"
    fields = entry.get("fields")
    if isinstance(fields, dict) and fields:
        lines = [
            f"\t{f.get('type', 'int')!s} {fname};"
            for fname, f in fields.items()
            if isinstance(f, dict)
            and is_safe_c_ident(str(fname))
            and _C_TYPE_RE.match(str(f.get("type", "int")))
        ]
        if not lines:
            return ""
        return f"typedef struct {name}_s {{\n" + "\n".join(lines) + f"\n}} {name};"
    return ""


def _has_preprocessor_line(definition: str) -> bool:
    """Whether *definition* carries a preprocessor directive.

    Uses ``tree-sitter-c`` to detect ``preproc_*`` nodes (including directives
    preceded by comments such as ``/*x*/ #define FOO 1``) and rejects any bare
    leading ``#`` line remaining after comments and literals are masked.
    """
    from rebrew.c_syntax.parser import mask_comments_and_literals

    tree, _raw = parse_c_source(definition)
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type.startswith("preproc_"):
            return True
        stack.extend(node.children)
    masked = mask_comments_and_literals(definition)
    return any(line.lstrip(" \t\f\v").startswith("#") for line in masked.splitlines())


def _declares_body(node: Any, specifier: str) -> bool:
    """Whether *node* is a *specifier* with a body, bare or as a declaration's type."""
    if node.type in ("type_definition", "declaration"):
        node = node.child_by_field_name("type")
        if node is None:
            return False
    return node.type == specifier and node.child_by_field_name("body") is not None


def _top_level_names(node: Any, raw: bytes) -> set[str]:
    """The tag of *node*'s own specifier, plus its typedef names."""
    spec = (
        node.child_by_field_name("type")
        if node.type in ("type_definition", "declaration")
        else node
    )
    names: set[str] = set()
    tag = spec.child_by_field_name("name") if spec is not None else None
    if tag is not None:
        names.add(raw[tag.start_byte : tag.end_byte].decode("utf-8", errors="surrogateescape"))
    if node.type == "type_definition":
        for declarator in node.children_by_field_name("declarator"):
            if declarator.type == "type_identifier":
                names.add(
                    raw[declarator.start_byte : declarator.end_byte].decode(
                        "utf-8", errors="surrogateescape"
                    )
                )
    return names


def _definition_is_valid(definition: str, name: str, entry: dict[str, object]) -> bool:
    """Whether *definition* is a complete, non-breaking declaration for *name*."""

    # Shared state must not smuggle preprocessor lines into binsync_types.h.
    if _has_preprocessor_line(definition):
        return False

    # A C declaration is ASCII and its tag is an identifier.  A definition
    # spelling a member ``café`` parses as a struct yet fails every later
    # compile, so it takes the UNPARSED-comment path with the rest.
    if not is_safe_c_ident(name) or not definition.isascii():
        return False

    tree, raw = parse_c_source(definition.strip())
    if tree.root_node.has_error:
        return False
    nodes = [n for n in tree.root_node.named_children if n.type != "comment"]
    if len(nodes) != 1:
        return False
    node = nodes[0]
    if _declares_body(node, "struct_specifier"):
        # Reject nested tags: `struct A { struct B ... }` must not pass as B's
        # definition and land A's layout.
        return name in _top_level_names(node, raw)
    kind = _definition_kind(entry)
    if kind == "enum":
        return _declares_body(node, "enum_specifier")
    if kind == "typedef":
        return node.type == "type_definition"
    return False


def import_type_definitions(
    cfg: ProjectConfig,
    definitions: dict[str, dict[str, object]],
    *,
    dry_run: bool,
    proposed: list[dict[str, str]],
    update_names: set[str] | None = None,
    skipped_details: list[dict[str, str]] | None = None,
    files: list[Path] | None = None,
    local_names: set[str] | None = None,
) -> int:
    """Write unknown BinSync type definitions into ``binsync_types.h``.

    Handles structs, enums, and typedefs: a name already defined locally
    (across headers and sources) is skipped, never overwritten.  Each new
    definition is validated through the shared type model; an unparseable one
    imports as a comment instead of compile-breaking code.  Returns the
    applied count (dry-run counts without writing).

    Pass *files* / *local_names* when the caller imports several kinds in one
    run so the tree is walked and parsed once; names written here are added
    to *local_names* so a later kind does not re-import them.
    """
    scan_files = files if files is not None else _definition_files(cfg)
    names = local_names if local_names is not None else _local_type_names(cfg, files=scan_files)
    rewritten = 0
    if update_names:
        from rebrew.c_syntax.struct_parser import type_definition_spans, validate_type_replacement

        files_with_key = [(path, str(path)) for path in scan_files]
        edits: dict[str, tuple[Path, str, str]] = {}
        file_texts: dict[str, tuple[str, str]] = {}
        file_spans: dict[str, dict[str, list[tuple[int, int]]]] = {}
        dirty_keys: set[str] = set()
        type_index: dict[str, list[tuple[Path, str, str]]] = {}

        for path, key in files_with_key:
            try:
                text, encoding = _utils.read_source_text(path)
            except OSError:
                continue
            file_texts[key] = (text, encoding)
            if "typedef" not in text and "struct" not in text and "enum" not in text:
                continue
            spans_map = type_definition_spans(text)
            if spans_map:
                file_spans[key] = spans_map
                for tname in spans_map:
                    type_index.setdefault(tname, []).append((path, key, encoding))

        for name in sorted(update_names):
            definition = _definition_text(name, definitions[name])
            if not _definition_is_valid(definition, name, definitions[name]):
                log.warning("refusing invalid replacement type %s", name)
                continue
            try:
                validate_type_replacement(name, definition)
            except ValueError:
                reason = (
                    f"cannot replace type {name} unambiguously (0 definitions "
                    "in the scanned headers and sources)"
                )
                log.warning("%s", reason)
                if skipped_details is not None:
                    skipped_details.append({"type": name, "field": "definition", "reason": reason})
                continue
            def_bytes = definition.encode("utf-8", errors="surrogateescape")
            candidates: list[tuple[Path, str, str, str]] = []
            for path, key, encoding in type_index.get(name, ()):
                if key in dirty_keys:
                    edited = edits[key]
                    text = edited[1]
                    spans_map = type_definition_spans(text)
                    file_spans[key] = spans_map
                    dirty_keys.discard(key)
                else:
                    edited = edits.get(key)
                    text = edited[1] if edited is not None else file_texts[key][0]
                    spans_map = file_spans.get(key, {})
                matches = spans_map.get(name, ())
                if len(matches) != 1:
                    continue
                start, end = matches[0]
                raw = text.encode("utf-8", errors="surrogateescape")
                if raw[start:end] == def_bytes:
                    continue
                replacement = (raw[:start] + def_bytes + raw[end:]).decode(
                    "utf-8", errors="surrogateescape"
                )
                candidates.append((path, key, replacement, encoding))
            if len(candidates) != 1:
                reason = (
                    f"cannot replace type {name} unambiguously ({len(candidates)} definitions "
                    "in the scanned headers and sources)"
                )
                log.warning("%s", reason)
                if skipped_details is not None:
                    skipped_details.append({"type": name, "field": "definition", "reason": reason})
                continue
            path, key, replacement, encoding = candidates[0]
            if dry_run:
                proposed.append(
                    {
                        "field": "type_definition",
                        "type": name,
                        "local": "existing",
                        "binsync": name,
                        "action": "update",
                    }
                )
            else:
                edits[key] = (path, replacement, encoding)
                dirty_keys.add(key)
            rewritten += 1
        if not dry_run:
            for path, text, encoding in edits.values():
                atomic_write_text(path, text, encoding=encoding)
    new = {name: entry for name, entry in definitions.items() if name not in names}
    if not new:
        return rewritten
    if dry_run:
        for name in sorted(new):
            kind = _definition_kind(new[name])
            proposed.append(
                {kind: name, "field": f"{kind}_definition", "local": "", "binsync": name}
            )
        names.update(new)
        return rewritten + len(new)

    reversed_dir = Path(cfg.reversed_dir)
    header = reversed_dir / "binsync_types.h"
    try:
        existing, header_encoding = _utils.read_source_text(header)
    except FileNotFoundError:
        existing, header_encoding = "", "utf-8"
    blocks = [
        existing
        or "/* binsync_types.h - type definitions imported from BinSync.\n"
        " * Regenerate/extend via: rebrew binsync import\n */\n\n"
    ]
    written = 0
    landed_names: set[str] = set()
    # Exact texts appended in this call so two keys that emit the same body
    # cannot both land.  Substring check against *existing* keeps the old
    # "already in the header" guard; a name-only test used to drop `Foo`
    # beside `struct FooBar`.  A growing ``landed += block`` string made
    # each membership scan re-walk every prior append (quadratic in the
    # number of new types).
    landed_exact: set[str] = set()
    for name in sorted(new):
        definition = _definition_text(name, new[name])
        if not definition:
            continue
        if not _definition_is_valid(definition, name, new[name]):
            # ASCII escapes, not the raw text: the header is written in the
            # project's source encoding, where the lenient write turns a code
            # point it lacks into `?`, and a collaborator-written identifier
            # must not reach the header verbatim even as a comment.
            inert = c_comment_safe(definition).encode("ascii", "backslashreplace").decode("ascii")
            definition = f"/* UNPARSED from BinSync (no known layout):\n{inert}\n*/"
        # Deduplicate the emitted text. It can be an UNPARSED comment or a
        # declaration whose name differs from its BinSync key.
        stripped = definition.strip()
        if stripped in landed_exact or stripped in existing:
            continue
        blocks.append(definition + "\n\n")
        landed_exact.add(stripped)
        landed_names.add(name)
        written += 1

    if written == 0:
        return rewritten
    atomic_write_text(header, "".join(blocks), encoding=header_encoding, lenient=True)
    names.update(landed_names)
    return rewritten + written


def print_import_result(result: dict[str, object], *, json_output: bool, dry_run: bool) -> None:
    """Render an :func:`import_state` result (the CLI summary/exit path)."""
    state_dir = str(result["state_dir"])
    counts = {k: result_count(result, k) for k in _IMPORT_COUNTS}
    conflicts = counts["conflicts"]
    proposed = result_rows(result, "proposed")
    conflict_details = result_rows(result, "conflict_details")
    module = result.get("module")
    accept_binsync = bool(result.get("accept_binsync"))
    accept_local = bool(result.get("accept_local"))
    has_applied = any(counts[k] for k in _IMPORT_COUNTS[:9])
    if json_output:
        payload: dict[str, object] = {
            "state_dir": state_dir,
            "dry_run": dry_run,
            **{k: counts[k] for k in _IMPORT_COUNTS[:9]},
            "health": result.get("health", {}),
            "conflicts": conflicts,
            "skipped": counts["skipped"],
            "touched_vas": [f"0x{int(va):08x}" for va in _result_items(result, "touched_vas")],
            "created_vas": [f"0x{int(va):08x}" for va in _result_items(result, "created_vas")],
        }
        if proposed:
            payload["proposed"] = proposed
        skipped_details = result_rows(result, "skipped_details")
        if skipped_details:
            payload["skipped_details"] = skipped_details
        if conflict_details:
            payload["conflict_details"] = conflict_details
        if module is not None:
            payload["module"] = module
        if "peers" in result:
            payload["peers"] = result["peers"]
        json_print(payload)
        if conflicts and not accept_binsync and not accept_local:
            raise typer.Exit(code=EXIT_MISMATCH)
        return

    health = result.get("health", {})
    if isinstance(health, dict):
        for message in sync_health_messages(health):
            console.print(message, markup=False)
    if dry_run:
        if proposed or conflict_details:
            console.print(
                f"Dry run: would apply {counted(len(proposed), 'change')}, "
                f"{counted(len(conflict_details), 'conflict')}"
            )
            # Collaborator-written names: printed literally, like skipped_details.
            for p in proposed[:20]:
                console.print(
                    f"  {p.get('va')} {p.get('field')}: {p.get('local') or 'none'} → {p.get('binsync') or 'none'}",
                    markup=False,
                )
            if len(proposed) > 20:
                console.print(f"  … and {len(proposed) - 20} more")
            for c in conflict_details[:10]:
                console.print(
                    f"  conflict {c['va']}: {c['local'] or 'none'} here, {c['binsync'] or 'none'} in BinSync",
                    markup=False,
                )
        else:
            console.print("Dry run: nothing to import. The names are the same or generated.")
        if conflicts and not accept_binsync and not accept_local:
            raise typer.Exit(code=EXIT_MISMATCH)
        return

    # Non-dry-run, non-json summary
    if has_applied:
        console.print(
            f"Imported {counted_kinds((counts[key], key.removeprefix('applied_').removesuffix('s')) for key in _IMPORTED)} "
            f"from {untrusted_ident(str(state_dir))}"
        )
    skipped_details = result_rows(result, "skipped_details")
    for item in skipped_details[:10]:
        where = item.get("va") or item.get("type") or "?"
        console.print(
            f"  skipped {where} {item.get('field', '')}: {item.get('reason', '')}",
            markup=False,
        )
    if len(skipped_details) > 10:
        console.print(f"  … and {len(skipped_details) - 10} more; see --json skipped_details")
    if conflicts:
        if accept_binsync or accept_local:
            mode = "accept-binsync" if accept_binsync else "accept-local"
            console.print(f"[dim]{counted(conflicts, 'conflict')} resolved via --{mode}[/dim]")
        else:
            console.print(
                f"[yellow]{counted(conflicts, 'conflict')}[/yellow]; re-run with "
                "--accept-binsync or --accept-local to resolve"
            )
            raise typer.Exit(code=EXIT_MISMATCH)
    if not has_applied and not conflicts:
        if isinstance(health, dict) and any(health.get("pending", {}).values()):
            console.print("Nothing imported. The pending changes are the project's own.")
        else:
            console.print("Nothing to import: the project and the BinSync state agree.")


def main_entry() -> None:
    """Run the Typer CLI application."""
    run_standalone(main)


if __name__ == "__main__":
    main_entry()
