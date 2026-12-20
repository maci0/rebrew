"""orphans.py - Prune orphaned metadata entries and remove a VA's metadata block.

An *orphan* is a ``rebrew-functions.toml`` / ``rebrew-data.toml`` block that
no source binding claims.  A source claims a block when its metadata row's
``file`` names that source, because the parse synthesizes the binding from
the store.  Rows left behind when a function is deleted, moved without its
identity, or re-discovered at a new VA are invisible to verify, status, and
todo, and accumulate silently.

A support-file purpose (``[source.files]``, recorded by
``rebrew source register FILE --support``) is orphaned when its file is gone:
source selection only walks existing files, so the entry would stay unseen.

``rebrew orphans list`` lists them; ``rebrew orphans prune`` deletes them;
``rebrew orphans drop`` removes one VA's block on demand.
"""

lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    SOURCE_HELP,
    TargetOption,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    parse_va,
    print_truncated_if,
    require_config,
    select_output_fields,
)
from rebrew.errors import RebrewError
lazy from rebrew.config import address_comments_for_file, inventory_path_for, target_module
lazy from rebrew.metadata.data import DATA_STATUS_VERIFIED
lazy from rebrew.metadata.functions import stored_file_matches
lazy from rebrew.utils import preset_module_key, read_toml_text, try_parse_int
lazy from rebrew.workspace.status import EARNED_STATUSES

#: Pruning holds back :data:`EARNED_STATUSES` blocks (a byte match or a
#: PROVEN result), including VERIFIED data, unless ``--include-matched``.


class OrphanInventoryError(RebrewError, RuntimeError):
    """Raised when the function inventory cannot be trusted for orphan safety."""


app = typer.Typer(
    help="List or prune metadata rows without a live source binding.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew orphans list --json\n\n"
        "  rebrew orphans prune --dry-run\n\n"
        "  rebrew orphans prune\n\n"
        "  rebrew orphans drop 0x10009310 --dry-run\n\n"
        "[dim]Orphans are metadata rows without a live source binding, and support-file purposes whose file is gone. Function addresses still in the target inventory are protected, and prune refuses when the inventory is missing. prune also preserves EXACT, RELOC, and PROVEN results and VERIFIED data unless --include-matched is supplied. drop explicitly removes one selected row; inspect and preview it first.[/dim]\n\n"
    ),
)


def snapshot_prune_targets(cfg: Any, store_names: Sequence[str]) -> list[Path]:
    """Preserve pre-prune bytes of each named store; return snapshot paths.

    Prune is mass deletion: on the TOML backend git can recover it, but on
    SQLite/PGSQL the deleted rows exist nowhere else. Snapshot first,
    mirroring ``metadata_transfer``: non-SQLite documents ride in
    ``.rebrew/prune-snapshots/`` via :func:`preserve_prune_snapshot`;
    SQLite rides as ``<db>.before-prune`` beside the live database
    (rotated on a differing re-run), so a mistaken prune is recoverable
    and the copies ride in backup bundles. A snapshot failure raises
    before any delete runs.
    """
    if not store_names:
        return []
    from rebrew.metadata.sqlite import (
        DATABASE_FILENAME,
        preserve_prune_snapshot,
        preserve_sqlite_before_prune,
    )
    from rebrew.metadata.storage import metadata_store

    metadata_dir = Path(cfg.metadata_dir)
    root = Path(cfg.root)
    taken: list[Path] = []
    seen_db: set[Path] = set()
    for name in dict.fromkeys(store_names):
        store = metadata_store(metadata_dir / name, root=root)
        location = getattr(store, "location", None)
        if isinstance(location, Path) and location.name == DATABASE_FILENAME:
            if not location.is_file() or location in seen_db:
                continue
            seen_db.add(location)
            taken.append(preserve_sqlite_before_prune(location))
            continue
        data = store.snapshot()
        if data is None:
            continue
        taken.append(preserve_prune_snapshot(root, metadata_dir / name, data))
    return taken


def _snapshot_documents(cfg: Any, store_name: str) -> list[dict[str, Any]]:
    """Parse every pre-delete snapshot :func:`snapshot_prune_targets` kept of *store_name*."""
    from rebrew.metadata import rendered_toml
    from rebrew.metadata.sqlite import (
        SqliteStore,
        preserved_copies,
        prune_snapshot_path,
        read_metadata_database_documents,
    )
    from rebrew.metadata.storage import metadata_store

    root = Path(cfg.root)
    logical = Path(cfg.metadata_dir) / store_name
    store = metadata_store(logical, root=root)
    if isinstance(store, SqliteStore):
        db = store.location
        snapshots = preserved_copies(db.with_name(db.name + ".before-prune"))
        docs = (read_metadata_database_documents(s).get(store.key) for s in snapshots)
        return [doc for doc in docs if doc is not None]
    return [
        rendered_toml.loads(read_toml_text(s))
        for s in preserved_copies(prune_snapshot_path(root, logical))
    ]


def _block_was_stored(cfg: Any, module: str, va: int) -> bool:
    """True when a drop or prune snapshot holds *module*'s block at *va*."""
    from rebrew.metadata.document import nfc_module, parse_metadata_key

    wanted = (nfc_module(module), va)
    return any(
        parse_metadata_key(str(key)) == wanted
        for name in ("rebrew-functions.toml", "rebrew-data.toml")
        for doc in _snapshot_documents(cfg, name)
        for key in doc
    )


def _support_was_stored(cfg: Any, stored: str, module: str) -> bool:
    """True when a drop or prune snapshot holds *module*'s purpose of *stored*."""
    module_key = preset_module_key(module)
    return any(
        stored_file_matches(file, stored)
        and any(preset_module_key(m) == module_key for m in modules)
        for doc in _snapshot_documents(cfg, "rebrew-functions.toml")
        for file, modules in doc.get("source", {}).get("files", {}).items()
    )


def find_orphans(
    cfg: Any,
    *,
    scanned: Sequence[Path] | None = None,
    fn_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> tuple[list[tuple[str, int, str]], list[tuple[str, int, str]]]:
    """Return ``(function_orphans, data_orphans)`` as ``(module, va, store)`` triples.

    A metadata block is orphaned when no source binding claims its
    ``(module, va)``.  Pure metadata + source logic — no writes.

    Safety rule: a block whose VA is a real function in the target's
    function list is *not* an orphan even without a source binding — the
    source file may be mid-split, the binding may live under a different
    module spelling, or the function may simply not be reversed yet.  Deleting
    its block would destroy earned STATUS.  Only blocks whose VA is
    absent from the function list (stale annotations, scratch VAs like
    ``0xdeadbeef``) are reported. A data block is live when a source DATA
    anchor claims it or its VA is exported; a function at its VA is no claim.

    Blocks are also scoped to the target's own module.  One metadata file
    holds every target's blocks, so a scan of the second target would
    otherwise report every first-target block as an orphan, and a prune
    would delete the other target's earned STATUS wholesale.

    *scanned* is a :func:`rebrew.source.discovery.scan_files` result for
    ``cfg.reversed_dir``; the walk runs only when a caller has none.

    Pass *fn_entries* / *data_entries* when the caller already loaded the
    stores (for example :func:`manage_orphans` before :func:`orphan_dicts`)
    so the classification does not re-read them.
    """
    import os
    import unicodedata

    from rebrew.catalog.loaders import load_function_structure
    from rebrew.metadata.bindings import FUNCTION_KINDS
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import (
        detect_source_encoding,
        posix_dir_prefix,
        read_source_text,
        resolved_parent_str,
        resolved_path,
    )

    # known_vas is the safety net that keeps unreversed-but-real functions
    # from looking like orphans.  An unreadable inventory must fail closed:
    # treating it as empty would make every metadata-only block look prunable
    # and ``orphans prune`` / ``verify --prune-orphans`` would delete earned STATUS.
    known_vas: set[int] = set()
    structure_path = inventory_path_for(cfg.reversed_dir, cfg)
    # A missing inventory is not an empty one, but only prune is guarded
    # by split_prunable; `list` may still show candidates. They are
    # unmeasured: known_vas is empty, so a live-but-unbound function
    # looks orphaned. The CLI names this on every list verdict (see
    # manage_orphans) rather than letting the count read as measured.
    try:
        if structure_path.is_file():
            known_vas.update(func.va for func in load_function_structure(structure_path))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise OrphanInventoryError(
            f"Cannot read function inventory {structure_path.name}: {exc}. "
            "Refusing to classify orphans — a corrupt inventory would make "
            "every unreversed function look like an orphan and pruning "
            "would delete earned STATUS."
        ) from exc
    export_vas: set[int] = set()
    for va in getattr(cfg, "dll_exports", {}) or {}:
        parsed = try_parse_int(va)
        if parsed is not None:
            export_vas.add(parsed)
    known_vas |= export_vas

    target_module_name = target_module(cfg)
    target_key = preset_module_key(target_module_name) if target_module_name else None
    mod_keys: dict[str, str] = {}

    def _matches_target(module: str) -> bool:
        if target_key is None:
            return True
        if module == target_module_name:
            return True
        mkey = mod_keys.get(module)
        if mkey is None:
            mkey = preset_module_key(module)
            mod_keys[module] = mkey
        return mkey == target_key

    if fn_entries is None:
        fn_entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    if data_entries is None:
        data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)

    has_fn_cand = any(
        va not in known_vas
        and (target_key is None or module == target_module_name or _matches_target(module))
        for (module, va) in fn_entries
    )
    has_data_cand = any(
        va not in export_vas
        and (target_key is None or module == target_module_name or _matches_target(module))
        and str(row.get("section") or "") not in (".idata", ".edata")
        for (module, va), row in data_entries.items()
    )
    if not has_fn_cand and not has_data_cand:
        return [], []

    from rebrew.source.discovery import (
        iter_library_header_strs,
        iter_source_strs,
        scan_file_strs,
    )

    metadata_root_str = os.fspath(resolved_path(cfg.metadata_dir))
    project_root = getattr(cfg, "root", None)
    project_root_str = (
        os.fspath(resolved_path(project_root)) if project_root is not None else metadata_root_str
    )
    same_roots = project_root_str == metadata_root_str
    dir_cache: dict[str, str] = {}
    meta_rel_cache: dict[str, str] = {}
    proj_rel_cache: dict[str, str] = {}
    _norm_nfc = unicodedata.normalize

    def _path_rels_str(path_str: str) -> tuple[str, str]:
        res_parent, fname = resolved_parent_str(path_str, dir_cache)
        fname_nfc = fname if fname.isascii() else _norm_nfc("NFC", fname)
        meta_rel = posix_dir_prefix(res_parent, metadata_root_str, meta_rel_cache) + fname_nfc
        if same_roots:
            return meta_rel, meta_rel
        proj_rel = posix_dir_prefix(res_parent, project_root_str, proj_rel_cache) + fname_nfc
        return meta_rel, proj_rel

    def _norm_stored(raw: Any) -> str:
        if not raw or type(raw) is not str:
            return ""
        norm = raw if "\\" not in raw else raw.replace("\\", "/")
        return norm if norm.isascii() else _norm_nfc("NFC", norm)

    _str_type = str
    scanned_strs: list[str] | None = (
        [os.fspath(p) for p in scanned] if scanned is not None else None
    )
    if scanned_strs is None and has_fn_cand:
        scanned_strs = scan_file_strs(cfg.reversed_dir) if cfg.reversed_dir.exists() else []

    source_strs = list(iter_source_strs(cfg.reversed_dir, cfg, scanned=scanned_strs))
    src_meta_rels: set[str] = set()
    src_proj_rels: set[str] = set()
    src_meta_add = src_meta_rels.add
    src_proj_add = src_proj_rels.add
    for p_str in source_strs:
        mrel, prel = _path_rels_str(p_str)
        src_meta_add(mrel)
        if not same_roots:
            src_proj_add(prel)
    if same_roots:
        src_proj_rels = src_meta_rels

    lib_meta_rels: set[str] = set()
    lib_proj_rels: set[str] = set()
    if has_fn_cand:
        lib_meta_add = lib_meta_rels.add
        lib_proj_add = lib_proj_rels.add
        for h_str in iter_library_header_strs(cfg.reversed_dir, cfg, scanned=scanned_strs):
            mrel, prel = _path_rels_str(h_str)
            lib_meta_add(mrel)
            if not same_roots:
                lib_proj_add(prel)
        if same_roots:
            lib_proj_rels = lib_meta_rels

    fn_remaining: set[tuple[str, int]] = set()
    if has_fn_cand:
        fn_rem_add = fn_remaining.add
        for key, row in fn_entries.items():
            module, va = key
            if va in known_vas:
                continue
            if (
                target_key is not None
                and module != target_module_name
                and not _matches_target(module)
            ):
                continue
            raw_f = row.get("file")
            if not raw_f or type(raw_f) is not _str_type:
                fn_rem_add(key)
                continue
            stored = _norm_stored(raw_f) if "\\" in raw_f or not raw_f.isascii() else raw_f
            if row.get("kind") == "LIBRARY":
                if stored in src_proj_rels or stored in lib_proj_rels or stored in lib_meta_rels:
                    continue
            elif stored in src_meta_rels:
                continue
            fn_rem_add(key)

    data_remaining: set[tuple[str, int]] = set()
    if has_data_cand:
        data_rem_add = data_remaining.add
        fn_get = fn_entries.get
        for key, row in data_entries.items():
            module, va = key
            if va in export_vas:
                continue
            if (
                target_key is not None
                and module != target_module_name
                and not _matches_target(module)
            ):
                continue
            sec = row.get("section")
            if sec and str(sec) in (".idata", ".edata"):
                continue
            fn_row = fn_get(key)
            if fn_row is not None and fn_row.get("kind", "") not in FUNCTION_KINDS:
                raw_f = fn_row.get("file")
                if raw_f and type(raw_f) is _str_type:
                    stored = raw_f if "\\" not in raw_f and raw_f.isascii() else _norm_stored(raw_f)
                    if stored in src_meta_rels:
                        continue
            d_raw = row.get("file")
            if d_raw and type(d_raw) is _str_type:
                d_stored = d_raw if "\\" not in d_raw and d_raw.isascii() else _norm_stored(d_raw)
                if d_stored in src_meta_rels:
                    continue
            data_rem_add(key)

    if fn_remaining:
        from rebrew.function_providers import compiled_source_annotations

        live_fn: set[tuple[str, int]] = set()
        for entry in compiled_source_annotations(cfg, metadata=fn_entries, include_evidence=False):
            key = (getattr(entry, "module", "") or "", int(entry.va))
            if key in fn_remaining:
                live_fn.add(key)
        if live_fn:
            fn_remaining -= live_fn

    sources = [Path(s) for s in source_strs] if (fn_remaining or data_remaining) else []
    any_remaining = fn_remaining | data_remaining
    if any_remaining:
        from rebrew.config.address_comments import (
            DEFAULT_ADDRESS_COMMENTS,
            address_comment_layout,
            project_toml,
        )
        from rebrew.metadata.anchors import ADDRESS_BYTES_MODULE_VA_RE, parse_address_anchors

        cfg_syntax = getattr(cfg, "address_comments", None)
        custom_syntax = cfg_syntax is not None and cfg_syntax != DEFAULT_ADDRESS_COMMENTS
        if not custom_syntax and project_root is not None:
            toml_path = Path(project_root) / "rebrew-project.toml"
            if toml_path.is_file():
                try:
                    layout = address_comment_layout(Path(project_root), project_toml(toml_path))
                    custom_syntax = layout.project_comments != DEFAULT_ADDRESS_COMMENTS or any(
                        t.comments != DEFAULT_ADDRESS_COMMENTS for t in layout.targets
                    )
                except OSError, ValueError:
                    custom_syntax = True

        remaining_by_va: dict[int, set[str]] = {}
        for mod, va in any_remaining:
            remaining_by_va.setdefault(va, set()).add(mod)

        fn_pending = set(fn_remaining)
        data_pending = set(data_remaining)
        for path in sources:
            if not fn_pending and not data_pending:
                break
            if not custom_syntax:
                try:
                    raw = path.read_bytes()
                except OSError as exc:
                    # Fail closed like a corrupt inventory: this scan is the
                    # last claim check before prune deletes rows, so an
                    # unreadable source's anchors are invisible here and its
                    # live rows would classify as orphans and be pruned.
                    raise OrphanInventoryError(
                        f"Cannot read source {path}: {exc}. Refusing to classify "
                        "orphans — its ADDRESS anchors cannot be checked, so a "
                        "live row would look orphaned and pruning would delete it."
                    ) from exc
                if b"ADDRESS:" not in raw:
                    continue
                hit = False
                for match in ADDRESS_BYTES_MODULE_VA_RE.finditer(raw):
                    va_val = int(match.group(2), 16)
                    mods = remaining_by_va.get(va_val)
                    if mods is not None:
                        mod_str = match.group(1).decode("utf-8", errors="replace")
                        if mod_str in mods:
                            hit = True
                            break
                if not hit:
                    continue
                # Decode the bytes already in hand; read_source_text would
                # re-open the file (its memo is cold for this path).
                encoding = detect_source_encoding(raw)
                text = raw.decode(encoding, errors="replace")
                syntax = DEFAULT_ADDRESS_COMMENTS
            else:
                try:
                    text, _encoding = read_source_text(path)
                except OSError as exc:
                    raise OrphanInventoryError(
                        f"Cannot read source {path}: {exc}. Refusing to classify "
                        "orphans — its ADDRESS anchors cannot be checked, so a "
                        "live row would look orphaned and pruning would delete it."
                    ) from exc
                syntax = address_comments_for_file(path, project_root=cfg.root)
            for anchor in parse_address_anchors(text, syntax=syntax):
                key = (anchor.module, anchor.va)
                if key in fn_pending:
                    fn_pending.discard(key)
                if anchor.kind == "DATA" and key in data_pending:
                    data_pending.discard(key)
        fn_remaining = fn_pending
        data_remaining = data_pending

    fn_orphans = [(module, va, "rebrew-functions.toml") for (module, va) in sorted(fn_remaining)]
    data_orphans = [(module, va, "rebrew-data.toml") for (module, va) in sorted(data_remaining)]
    return fn_orphans, data_orphans


def support_orphans(cfg: Any) -> list[dict[str, str]]:
    """Support-file purposes of the target's module whose file no longer exists."""
    from rebrew.metadata.source_provenance import load_source_files

    root = Path(cfg.metadata_dir).resolve()
    module = target_module(cfg)
    module_key = preset_module_key(module) if module else ""
    return [
        {"file": record.file, "module": record.module, "purpose": record.purpose}
        for record in load_source_files(cfg.metadata_dir)
        if (not module_key or preset_module_key(record.module) == module_key)
        and not (root / record.file).is_file()
    ]


def split_prunable(
    cfg: Any,
    fn_orphans: list[tuple[str, int, str]],
    data_orphans: list[tuple[str, int, str]],
    *,
    include_matched: bool = False,
    orphan_rows: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Split orphans into the prunable subset (held-back matched excluded).

    Shared by the ``orphans prune`` path and ``verify --prune-orphans`` so
    both hold back earned function results and byte-verified data unless
    *include_matched*.

    Pass *orphan_rows* when the caller already built :func:`orphan_dicts`
    output for the same triples, so prune does not reload metadata and
    rebuild the rows a second time.

    Raises :class:`OrphanInventoryError` when the target has no function
    inventory: :func:`find_orphans` reads a missing one as empty, which
    makes every unbound row of a real function look orphaned.
    """
    structure_path = inventory_path_for(cfg.reversed_dir, cfg)
    if not structure_path.is_file():
        raise OrphanInventoryError(
            f"Function inventory {structure_path} is missing. Refusing to prune: "
            "without it every unreversed function's metadata row looks orphaned. "
            "Write it with rebrew intake, or point the target's inventory_file at it."
        )
    # Historical transitions survive source retirement; explicit drop is the
    # operation for intentionally discarding that evidence.
    rows = orphan_rows if orphan_rows is not None else orphan_dicts(cfg, fn_orphans, data_orphans)
    orphans = [row for row in rows if not row.get("history_count")]
    if include_matched:
        return orphans
    return [
        o
        for o in orphans
        if o["status"] not in EARNED_STATUSES
        and not (o["store"] == "rebrew-data.toml" and o["status"] == DATA_STATUS_VERIFIED)
    ]


def orphan_dicts(
    cfg: Any,
    fn_orphans: list[tuple[str, int, str]],
    data_orphans: list[tuple[str, int, str]],
    *,
    fn_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Render orphan tuples as ``{module, va, store, status}`` dicts.

    *store* names the metadata file the VA would be deleted from, and
    *status* is looked up in that store (empty string when the block carries
    none), so a caller can hold back earned statuses without re-reading the
    metadata itself.

    Pass *fn_entries* / *data_entries* when already loaded for the same
    call path so status and history are not fetched a second time.
    """
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata

    if fn_entries is None:
        fn_entries = load_metadata(cfg.metadata_dir, deepcopy=False) if fn_orphans else {}
    if data_entries is None:
        data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False) if data_orphans else {}
    dicts = []
    for module, va, store in fn_orphans + data_orphans:
        entry = (data_entries if store == "rebrew-data.toml" else fn_entries).get((module, va), {})
        row: dict[str, Any] = {
            "module": module,
            "va": f"0x{va:x}",
            "store": store,
            "status": str(entry.get("status") or ""),
        }
        history_count = len(entry.get("status_history", ())) + len(entry.get("binding_history", ()))
        if history_count:
            row["history_count"] = history_count
        dicts.append(row)
    return dicts


def manage_orphans(
    prune: bool = False,
    include_matched: bool = False,
    dry_run: bool = False,
    json_output: bool = False,
    target: str | None = None,
    *,
    offset: int = 0,
    limit: int | None = None,
    selected_fields: tuple[str, ...] = (),
) -> None:
    """List orphaned metadata blocks (VA with no source binding); prune=True deletes them."""
    cfg = require_config(target=target, json_mode=json_output)
    # Load slim first: find_orphans only needs identity fields, and healthy
    # repos have zero fn_orphans. Only reload full metadata when fn_orphans
    # is non-empty so orphan_dicts gets status_history/binding_history for
    # exact history_count (2.81x faster / -40.5 MiB RSS at 100k when clean).
    from rebrew.metadata.data import load_data_metadata
    from rebrew.metadata.functions import load_metadata

    fn_entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
    data_entries = load_data_metadata(cfg.metadata_dir, deepcopy=False)
    try:
        fn_orphans, data_orphans = find_orphans(
            cfg, fn_entries=fn_entries, data_entries=data_entries
        )
    except OrphanInventoryError as exc:
        error_exit(str(exc), json_mode=json_output)
    total = len(fn_orphans) + len(data_orphans)
    support = support_orphans(cfg)
    # Without the inventory, known_vas is empty and every unbound real
    # function reads as an orphan. Prune refuses via split_prunable, but
    # the list verdict must say it decides nothing measured.
    inventory_missing = not inventory_path_for(cfg.reversed_dir, cfg).is_file()
    inventory_note = (
        "function inventory missing; orphan classification is unmeasured "
        "(prune refuses until it exists)"
        if inventory_missing
        else None
    )

    if fn_orphans:
        fn_entries = load_metadata(cfg.metadata_dir, deepcopy=False)
    orphans = orphan_dicts(
        cfg, fn_orphans, data_orphans, fn_entries=fn_entries, data_entries=data_entries
    )
    if not prune:
        paged = orphans[offset:]
        if limit is not None:
            paged = paged[:limit]
        truncated = page_truncated(total, offset, len(paged))
        if json_output:
            page = (
                [{key: row[key] for key in selected_fields} for row in paged]
                if selected_fields
                else paged
            )
            payload: dict[str, Any] = {
                "items": page,
                "total": total,
                "count": total,
                "offset": offset,
                "limit": limit,
                "truncated": truncated,
                "orphans": page,
                "support_files": support,
                "pruned": 0,
            }
            if inventory_note is not None:
                payload["inventory_missing"] = True
                payload["warning"] = inventory_note
            json_print(payload)
            return
        if inventory_note is not None:
            console.print(f"[yellow]warning:[/yellow] {inventory_note}")
        if total == 0 and not support:
            console.print("[green]No orphaned metadata blocks.[/green]")
            return
        print_truncated_if(truncated, len(paged), total, offset, limit)
        for o in paged:
            flag = f" [red]{o['status']}[/red]" if o["status"] in EARNED_STATUSES else ""
            console.print(f"  [yellow]orphan[/yellow] {o['module']} {o['va']} ({o['store']}){flag}")
        for s in support:
            console.print(f"  [yellow]orphan support file[/yellow] {s['file']} ({s['module']})")
        console.print(
            f"\n{total} orphaned block(s), {len(support)} support file purpose(s) — "
            "re-run with [bold]rebrew orphans prune[/bold] to delete them"
        )
        return

    # Earned orphans (EXACT/RELOC/PROVEN with no source binding) are held back:
    # split_prunable is the shared gate with verify --prune-orphans.
    try:
        doomed = split_prunable(
            cfg,
            fn_orphans,
            data_orphans,
            include_matched=include_matched,
            orphan_rows=orphans,
        )
    except OrphanInventoryError as exc:
        error_exit(str(exc), json_mode=json_output)
    held_count = total - len(doomed)
    doomed_keys = {(o["module"], o["va"]) for o in doomed}
    doomed_dicts = [o for o in orphans if (o["module"], o["va"]) in doomed_keys]

    def _emit_prune(pruned_count: int, pruned_support_count: int) -> None:
        if json_output:
            payload: dict[str, Any] = {
                "orphans": doomed_dicts,
                "support_files": support,
                "pruned": pruned_count,
                "pruned_support_files": pruned_support_count,
                "held_back": held_count,
            }
            if dry_run:
                payload["dry_run"] = True
            json_print(payload)
        elif dry_run:
            suffix = (
                f" ({held_count} earned held back)" if held_count and not include_matched else ""
            )
            console.print(
                f"\n[yellow]Dry run:[/yellow] {len(doomed)} orphaned block(s) and "
                f"{len(support)} support file purpose(s) would be deleted{suffix}"
            )
        else:
            console.print(
                f"\n[green]Pruned:[/green] deleted {pruned_count} orphaned block(s) and "
                f"{pruned_support_count} support file purpose(s)"
            )

    if dry_run:
        _emit_prune(0, 0)
        return
    if held_count and not include_matched and not json_output:
        console.print(
            f"[yellow]Holding back {held_count} earned orphan(s)[/yellow] "
            "(EXACT/RELOC/PROVEN with no source binding — restore the binding or pass "
            "[bold]--include-matched[/bold])"
        )

    from rebrew.metadata.data import delete_data_entries_batch
    from rebrew.metadata.functions import delete_entries_batch
    from rebrew.metadata.source_provenance import remove_source_files

    # Snapshot before any delete: a mistaken prune must be recoverable
    # even where git cannot help (SQLite/PGSQL backends).
    if doomed or support:
        snapshot_prune_targets(cfg, [o["store"] for o in doomed] + ["rebrew-functions.toml"])
    pruned = delete_entries_batch(
        cfg.metadata_dir,
        [(o["module"], int(o["va"], 16)) for o in doomed if o["store"] == "rebrew-functions.toml"],
    )
    pruned += delete_data_entries_batch(
        cfg.metadata_dir,
        [(o["module"], int(o["va"], 16)) for o in doomed if o["store"] == "rebrew-data.toml"],
    )
    pruned_support = remove_source_files(
        Path(cfg.metadata_dir), [(s["file"], s["module"]) for s in support]
    )
    _emit_prune(pruned, pruned_support)


@app.command(
    "list",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew orphans list --json\n\n"
        "  rebrew orphans list --offset 20 --limit 10 --json\n\n"
        "Read-only inventory. Preview removals with rebrew orphans prune --dry-run."
    ),
)
def list_orphans(
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum orphans to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many orphans before listing"),
    fields: str | None = typer.Option(None, "--fields", help="Comma-separated JSON fields"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """List metadata entries without a source identity."""
    selected = select_output_fields(
        fields, ("module", "va", "store", "status"), json_mode=json_output
    )
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)
    manage_orphans(
        json_output=json_output,
        target=target,
        offset=offset_val,
        limit=limit_val,
        selected_fields=selected,
    )


@app.command(
    "prune",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew orphans prune --dry-run --json\n\n"
        "Inspect orphaned records before pruning; --dry-run previews removals."
    ),
)
def prune(
    include_matched: bool = typer.Option(
        False,
        "--include-matched",
        help="Also prune orphans claiming EXACT/RELOC/PROVEN or VERIFIED data",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Remove orphaned entries, preserving earned results by default."""
    manage_orphans(
        include_matched=include_matched,
        dry_run=dry_run,
        json_output=json_output,
        target=target,
        prune=True,
    )


@app.command(
    "drop",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew orphans drop 0x401000 --dry-run --json\n\n"
        "  # Drop a support-file purpose\n"
        "  rebrew orphans drop src/shim.c --support --dry-run\n\n"
        "  # Drop a library-family row that no target lists\n"
        "  rebrew orphans drop 0x5eb22b --module D3DX8 --dry-run\n\n"
        "Explicitly selects one row for deletion, even if bound, or with --support the target "
        "module's support-file purpose of FILE, whether or not FILE exists. Remove --dry-run to "
        "delete it. A retry succeeds with dropped: 0 only when a pre-delete snapshot holds the "
        "row; a row never stored exits 2."
    ),
)
def drop(
    function: str = typer.Argument(..., help=SOURCE_HELP),
    va_override: str | None = typer.Option(
        None, "--va", help="Disambiguate VA in a multi-function file (hex)"
    ),
    support: bool = typer.Option(
        False, "--support", help="Drop FILE's support-file purpose for the target's module"
    ),
    module_override: str | None = typer.Option(
        None,
        "--module",
        help="Select the row under this metadata module instead of the target's "
        "(e.g. a library family such as D3DX8); FUNCTION must be a VA",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Delete one VA's metadata block from rebrew-functions.toml / rebrew-data.toml."""
    from rebrew.blocker import resolve_function

    cfg = require_config(target=target, json_mode=json_output)
    if support:
        if va_override is not None:
            error_exit("--support selects a file; --va does not apply", json_mode=json_output)
        if module_override is not None:
            error_exit(
                "--support uses the target's module; --module does not apply", json_mode=json_output
            )
        _drop_support(cfg, function, dry_run=dry_run, json_output=json_output)
        return
    if module_override is not None:
        # A file or symbol resolves through the target's source bindings, which
        # never name another module.
        if va_override is not None or not function.strip().lower().startswith("0x"):
            error_exit("--module selects a row by bare VA (0x...)", json_mode=json_output)
        module, va_int = module_override, parse_va(function, json_mode=json_output)
    else:
        module, va_int = resolve_function(cfg, function, va_override, json_output)

    from rebrew.metadata.data import delete_data_entries_batch, get_data_entry
    from rebrew.metadata.functions import delete_entries_batch, get_entry

    fn_hit = bool(get_entry(cfg.metadata_dir, va_int, module))
    data_hit = bool(get_data_entry(cfg.metadata_dir, va_int, module))

    def _emit_drop(
        stores_str: str, dropped_val: int | bool, msg: str, *, include_dry_run: bool = False
    ) -> None:
        if json_output:
            payload: dict[str, Any] = {
                "module": module,
                "va": f"0x{va_int:x}",
                "stores": stores_str,
                "dropped": dropped_val,
                "changed": dropped_val is True
                or (isinstance(dropped_val, int) and dropped_val > 0)
                or include_dry_run,
            }
            if include_dry_run:
                payload["dry_run"] = True
            json_print(payload)
        else:
            console.print(msg)

    if not fn_hit and not data_hit:
        # A retry succeeds with ``dropped: 0`` only when a snapshot proves the
        # block was stored; a mistyped VA must not report success.
        if not _block_was_stored(cfg, module, va_int):
            error_exit(
                f"No metadata block for {module} 0x{va_int:x} — nothing to drop",
                json_mode=json_output,
            )
        _emit_drop(
            "", 0, f"[dim]Already dropped:[/dim] {module} 0x{va_int:x} block (nothing to drop)"
        )
        return
    stores = "/".join(
        s for s, hit in (("rebrew-functions.toml", fn_hit), ("rebrew-data.toml", data_hit)) if hit
    )
    if dry_run:
        _emit_drop(
            stores,
            False,
            f"  [dim]Would drop[/dim] {module} 0x{va_int:x} block ({stores})",
            include_dry_run=True,
        )
        return
    # Snapshot before deleting, mirroring prune: a mistaken drop must be
    # recoverable (SQLite rows exist nowhere else without the snapshot).
    snapshot_prune_targets(cfg, ["rebrew-functions.toml", "rebrew-data.toml"])
    dropped = (delete_entries_batch(cfg.metadata_dir, [(module, va_int)]) if fn_hit else 0) + (
        delete_data_entries_batch(cfg.metadata_dir, [(module, va_int)]) if data_hit else 0
    )
    _emit_drop(stores, dropped, f"[green]Dropped:[/green] {module} 0x{va_int:x} block ({stores})")


def _drop_support(cfg: Any, file: str, *, dry_run: bool, json_output: bool) -> None:
    """Remove the target module's support-file purpose of *file*, previewed with *dry_run*."""
    from rebrew.metadata.functions import identity_file
    from rebrew.metadata.source_provenance import load_source_files, remove_source_files

    module = target_module(cfg)
    module_key = preset_module_key(module)
    stored = identity_file(Path(file).absolute(), cfg.metadata_dir)
    record = next(
        (
            r
            for r in load_source_files(cfg.metadata_dir)
            if stored_file_matches(r.file, stored) and preset_module_key(r.module) == module_key
        ),
        None,
    )
    if record is None:
        # Same retry contract as the VA drop above.
        if not _support_was_stored(cfg, stored, module):
            error_exit(
                f"No support-file purpose for {stored} in {module} — nothing to drop",
                json_mode=json_output,
            )
        if json_output:
            json_print(
                {
                    "file": stored,
                    "module": module,
                    "purpose": "",
                    "dropped": 0,
                    "changed": False,
                    "dry_run": dry_run,
                }
            )
        else:
            lead = "  " if dry_run else ""
            console.print(
                f"{lead}[dim]Already dropped:[/dim] support file {stored} ({module}, nothing to drop)"
            )
        return
    if not dry_run:
        snapshot_prune_targets(cfg, ["rebrew-functions.toml"])
    dropped = (
        0
        if dry_run
        else remove_source_files(Path(cfg.metadata_dir), [(record.file, record.module)])
    )
    if json_output:
        json_print(
            {
                "file": record.file,
                "module": record.module,
                "purpose": record.purpose,
                "dropped": dropped,
                "changed": not dry_run and dropped > 0,
                "dry_run": dry_run,
            }
        )
    else:
        verb = "  [dim]Would drop[/dim]" if dry_run else "[green]Dropped:[/green]"
        console.print(f"{verb} support file {record.file} ({record.module})")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
