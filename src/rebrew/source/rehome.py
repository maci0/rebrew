"""rehome.py - Point function and data rows at the source file that now defines them.

Moving a function's definition between multi-function files (restoring the
original translation-unit layout) leaves its row's ``file`` naming the old
file, and ``rebrew test`` then looks for the symbol in the wrong object.
Use this command to retarget rows after moving definitions by hand.
A renamed or moved file (``git mv``) leaves every function and data row that
names it stale; ``--from OLD --to NEW`` retargets them all at once.
"""

lazy import unicodedata
lazy from collections.abc import Sequence
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
lazy from rebrew.utils import is_library_header_name, try_parse_int, untrusted_ident

app = typer.Typer(
    help="Point function and data rows at the source file that now defines them.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew source rehome 0x1000ca90=src/game/command.c  # Re-home one function\n\n"
        "  rebrew source rehome 0x1000ca90=a.c 0x1000cb20=a.c --dry-run\n\n"
        "  # Join a shared definition\n"
        "  rebrew source rehome 0x4f13a0=src/game/ahm.c:ahm_CountBusyWorkers -t TL\n\n"
        "  rebrew source rehome --from src/a/x.c --to src/b/y.c  # After git mv\n\n"
        "[dim]The destination must define each moved function (or NAME after a colon, which also renames the row); the definition text is not moved. A LIBRARY row may move to a library_*.h header, which declares no bodies. A support-file reason of the old path stays: delete it from the project root with rebrew orphans drop OLD --support.[/dim]"
    ),
)


def _source(cfg: Any, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = cfg.root / path
    if not path.is_file():
        raise ValueError(f"{value} is not a file")
    return path


def _row_name(entry: dict[str, Any]) -> str:
    return str(entry.get("name") or str(entry.get("symbol") or "").lstrip("_"))


def _defines(path: Path, defined: set[str], name: str, entry: dict[str, Any]) -> bool:
    """Whether *path* can own the row: it defines *name*, or it is a library header.

    A ``library_*.h`` header declares no bodies (the linker supplies them), so a
    LIBRARY row moves to one without a definition check.
    """
    library_header = is_library_header_name(path.name)
    return name in defined or (entry.get("kind") == "LIBRARY" and library_header)


def _defined_names(path: Path) -> set[str]:
    from rebrew.c_syntax.parser import find_c_function_definitions
    from rebrew.utils import read_source_text

    text, _encoding = read_source_text(path)
    return {fn for fn, _ in find_c_function_definitions(text)}


def _rows_naming(
    cfg: Any,
    path: Path,
    *,
    stored: dict[tuple[str, int], dict[str, Any]] | None = None,
    data_index: dict[str, list[tuple[str, int, dict[str, Any]]]] | None = None,
) -> tuple[list[tuple[str, int, dict[str, Any]]], list[tuple[str, int, dict[str, Any]]]]:
    """Function rows and data rows, across every module, whose ``file`` names *rel*."""
    from rebrew.metadata.bindings import function_rows_for_file
    from rebrew.metadata.data import data_file_index
    from rebrew.metadata.functions import identity_file, load_metadata

    metadata_dir = cfg.metadata_dir
    rel = identity_file(path, metadata_dir)
    if stored is None:
        stored = load_metadata(metadata_dir, deepcopy=False, slim=True)
    if data_index is None:
        data_index = data_file_index(metadata_dir, copy=False)
    rel_norm = rel.replace("\\", "/") if "\\" in rel else rel
    if not rel_norm.isascii():
        rel_norm = unicodedata.normalize("NFC", rel_norm)
    return (
        sorted(
            function_rows_for_file(
                path,
                metadata_dir,
                stored,
                project_root=cfg.root,
            )
        ),
        sorted(data_index.get(rel_norm, ())),
    )


def _split_bind(value: str) -> tuple[str, str | None]:
    """``PATH:NAME`` -> (PATH, NAME); a plain ``PATH`` binds no new name."""
    from rebrew.utils import is_safe_c_ident

    path, sep, name = value.rpartition(":")
    if sep and path and is_safe_c_ident(name):
        return path, name
    return value, None


def _check_definition_ownership(
    cfg: Any,
    rows: list[dict[str, Any]],
    *,
    stored: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> None:
    """Refuse a source definition already claimed at another VA in its target."""
    from rebrew.metadata.binding_history import retired_binding
    from rebrew.metadata.bindings import function_rows_for_file
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import preset_module_key

    if not rows:
        return
    # The property probes the stores for every ancestor; read it once.
    metadata_dir = cfg.metadata_dir
    if stored is None:
        stored = load_metadata(metadata_dir, deepcopy=False, slim=True)
    changes = {
        (row["module"], row["va"]): stored.get((row["module"], row["va"]), {}) | row["identity"]
        for row in rows
    }
    if len(changes) != len(rows):
        raise ValueError("rehome repeats a function address")
    # Providers come from the stored index (identity-keyed, built once);
    # the pending changes overlay those provider lists. Index non-retired
    # providers per destination once so bulk moves stay O(P + K) instead of
    # O(K * (P + K)).
    by_dest: dict[Path, list[tuple[str, int, dict[str, Any]]]] = {}
    for (module, va), entry in changes.items():
        root = cfg.root if entry.get("kind") == "LIBRARY" else metadata_dir
        by_dest.setdefault(root / entry["file"], []).append((module, va, entry))
    _mod_key = preset_module_key
    mod_key_cache: dict[str, str] = {}
    dest_index_cache: dict[
        Path,
        tuple[
            dict[tuple[str, str], list[tuple[int, str, int]]],
            dict[tuple[str, str], list[tuple[int, str, int]]],
        ],
    ] = {}
    for (module, va), entry in changes.items():
        root = cfg.root if entry.get("kind") == "LIBRARY" else metadata_dir
        dest = root / entry["file"]
        dest_idx = dest_index_cache.get(dest)
        if dest_idx is None:
            providers = function_rows_for_file(dest, metadata_dir, stored, project_root=cfg.root)
            moved_list = by_dest[dest]
            moved = {(m, v) for m, v, _e in moved_list}
            effective_providers = [p for p in providers if (p[0], p[1]) not in moved]
            effective_providers.extend(moved_list)
            by_name: dict[tuple[str, str], list[tuple[int, str, int]]] = {}
            by_sym: dict[tuple[str, str], list[tuple[int, str, int]]] = {}
            for pos, (other_module, other_va, other) in enumerate(effective_providers):
                if retired_binding(other):
                    continue
                omk = mod_key_cache.get(other_module)
                if omk is None:
                    omk = mod_key_cache[other_module] = _mod_key(other_module)
                oname = _row_name(other)
                by_name.setdefault((omk, oname), []).append((pos, other_module, other_va))
                osym = other.get("symbol")
                if osym:
                    by_sym.setdefault((omk, osym), []).append((pos, other_module, other_va))
            dest_idx = dest_index_cache[dest] = (by_name, by_sym)
        by_name, by_sym = dest_idx
        module_key = mod_key_cache.get(module)
        if module_key is None:
            module_key = mod_key_cache[module] = _mod_key(module)
        hit: tuple[int, str, int] | None = None
        for cand in by_name.get((module_key, _row_name(entry)), ()):
            if cand[2] != va:
                hit = cand
                break
        sym = entry.get("symbol")
        if sym:
            for cand in by_sym.get((module_key, sym), ()):
                if cand[2] != va:
                    if hit is None or cand[0] < hit[0]:
                        hit = cand
                    break
        if hit is not None:
            raise ValueError(
                f"replacement definition/symbol already belongs to {hit[1]}.0x{hit[2]:x}"
            )


def rehome_functions(cfg: Any, specs: list[str], *, dry_run: bool = False) -> list[dict[str, Any]]:
    """Set each ``0xVA=PATH`` function row's ``file`` to PATH after checking PATH defines it.

    ``0xVA=PATH:NAME`` binds the row to the definition NAME in PATH instead of
    its current name: the row's ``name`` becomes NAME and its ``symbol`` keeps
    its decoration around NAME. This is how a second module's row joins an
    existing shared definition.

    A row whose file actually changes records ``moved_from`` naming the file
    it left, the dedup token a replayed ``source rehome --from OLD`` checks
    (see :func:`retarget_file`, which stamps the same token). A rerun naming
    the file the row already names keeps the earlier stamp and writes no
    stamp of its own, so the token still names the true origin.
    """
    from rebrew.config import target_module
    from rebrew.metadata.functions import (
        identity_file,
        load_metadata,
        record_function_rows,
        validate_identity_file,
    )
    from rebrew.source.c_rename import redecorated_symbol

    module = target_module(cfg) or ""
    metadata_dir = cfg.metadata_dir
    if not module:
        raise ValueError("no target module configured to address the function metadata")
    # One snapshot for every spec: a get_entry per spec re-fingerprints and
    # re-hashes the whole store each time.  Entries are only read here.
    stored = load_metadata(metadata_dir, deepcopy=False, slim=True)
    module_key = unicodedata.normalize("NFC", module)
    source_by_value: dict[str, Path] = {}
    defined_by_path: dict[Path, set[str]] = {}
    identity_by_dest: dict[tuple[Path, bool], str] = {}
    rows: list[dict[str, Any]] = []
    updates: list[dict[str, Any]] = []
    evidence_moves: list[tuple[Path, Path, str, str]] = []
    for spec in specs:
        va_s, sep, value = spec.partition("=")
        value = value.strip()
        if not sep or not value:
            raise ValueError(f"rehome wants 0xVA=PATH or 0xVA=PATH:NAME, got {spec!r}")
        va = try_parse_int(va_s, base=16)
        if va is None or va < 0:
            raise ValueError(f"rehome wants 0xVA=PATH or 0xVA=PATH:NAME, got {spec!r}")
        entry = stored.get((module_key, va), {})
        old_name = _row_name(entry)
        if not old_name:
            raise ValueError(f"no function row at {module}.0x{va:x}")
        value, bind = _split_bind(value)
        name = bind or old_name
        path = source_by_value.get(value)
        if path is None:
            path = source_by_value[value] = _source(cfg, value)
        # Specs often name one destination file for many rows; parse it once.
        defined = defined_by_path.get(path)
        if defined is None:
            defined = defined_by_path[path] = _defined_names(path)
        if not _defines(path, defined, name, entry):
            raise ValueError(f"{value} does not define {name}")
        is_library = entry.get("kind") == "LIBRARY"
        owner_root = cfg.root if is_library else metadata_dir
        dest_key = (path, is_library)
        identity = identity_by_dest.get(dest_key)
        if identity is None:
            identity = identity_by_dest[dest_key] = validate_identity_file(
                identity_file(path, owner_root)
            )
        old_file = str(entry.get("file") or "")
        if old_file and old_file != identity and name == old_name:
            evidence_moves.append((owner_root / old_file, path, name, module))
        row: dict[str, Any] = {
            "va": f"0x{va:x}",
            "name": name,
            "old_file": old_file,
            "file": identity,
        }
        update_identity: dict[str, Any] = {"file": identity}
        if bind is not None and bind != old_name:
            old_symbol = str(entry.get("symbol") or f"_{old_name}")
            new_symbol = redecorated_symbol(old_symbol, bind)
            row["old_name"] = old_name
            row["symbol"] = new_symbol
            update_identity["name"] = name
            update_identity["symbol"] = new_symbol
        rows.append(row)
        updates.append(
            {
                "module": module,
                "va": va,
                "identity": update_identity,
                # Dedup token for a replayed bulk rehome from the old file; a row
                # already at its destination keeps the origin an earlier move
                # stamped, so only an actual file change (re)stamps it.
                "fields": {"moved_from": old_file} if old_file != identity else {},
            }
        )
    _check_definition_ownership(cfg, updates, stored=stored)
    _follow_assembly_evidence(cfg, definitions=evidence_moves, dry_run=True)
    if not dry_run:
        record_function_rows(metadata_dir, updates, overwrite_name=True, updated_by="rehome")
        _follow_assembly_evidence(cfg, definitions=evidence_moves)
    return rows


def retarget_file(
    cfg: Any, old: str, new: str, *, dry_run: bool = False
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Point every function and data row naming *old* at *new*, in every module.

    *new* must exist and define each moved function by name; data rows only
    need *new* to exist. *old* may already be gone. Each store takes one
    locked write, functions first. Returns the function rows and data rows.

    Every moved row records ``moved_from`` naming *old*: that stamp is the
    dedup token (the same device ``rebrew data move`` uses), so a rerun
    after the move already landed converges on the rows at *new* without
    writing, while a mistyped *old* aimed at rows another move stamped
    still refuses. A partial first pass (functions moved, data not yet)
    still has rows naming *old* and completes normally.
    """
    from rebrew.metadata.data import data_file_index, set_data_fields_batch
    from rebrew.metadata.functions import (
        identity_file,
        load_metadata,
        record_function_rows,
        stored_file_matches,
        validate_identity_file,
    )

    metadata_dir = cfg.metadata_dir
    old_path = Path(old) if Path(old).is_absolute() else cfg.root / old
    old_rel = validate_identity_file(identity_file(old_path, metadata_dir))
    new_path = _source(cfg, new)
    new_rel = validate_identity_file(identity_file(new_path, metadata_dir))
    if old_rel == new_rel:
        raise ValueError(f"--from and --to name the same file: {new_rel}")
    stored = load_metadata(metadata_dir, deepcopy=False, slim=True)
    data_index = data_file_index(metadata_dir, copy=False)
    functions, data = _rows_naming(cfg, old_path, stored=stored, data_index=data_index)
    if not functions and not data:
        # Replay only when a row at *new* records this move as its origin;
        # an unstamped (or differently stamped) occupant is a mistype.
        landed_functions, landed_data = _rows_naming(
            cfg, new_path, stored=stored, data_index=data_index
        )
        replay_functions = [
            {
                "module": module,
                "va": f"0x{va:x}",
                "name": _row_name(entry),
                "old_file": old_rel,
                "file": str(entry.get("file") or ""),
                "changed": False,
            }
            for module, va, entry in landed_functions
            if stored_file_matches(str(entry.get("moved_from") or ""), old_rel)
        ]
        replay_data = [
            {
                "module": module,
                "va": f"0x{va:x}",
                "name": str(entry.get("name") or ""),
                "old_file": old_rel,
                "file": str(entry.get("file") or ""),
                "changed": False,
            }
            for module, va, entry in landed_data
            if stored_file_matches(str(entry.get("moved_from") or ""), old_rel)
        ]
        if replay_functions or replay_data:
            return replay_functions, replay_data
        raise ValueError(f"no function or data row names {old_rel}")
    defined = _defined_names(new_path) if functions else set()
    new_lib_rel: str | None = None
    function_rows: list[dict[str, Any]] = []
    updates: list[dict[str, Any]] = []
    for module, va, entry in functions:
        name = _row_name(entry)
        if not name:
            raise ValueError(f"function row {module}.0x{va:x} has no name to check in {new}")
        if not _defines(new_path, defined, name, entry):
            raise ValueError(f"{new} does not define {name} ({module}.0x{va:x})")
        if entry.get("kind") == "LIBRARY":
            if new_lib_rel is None:
                new_lib_rel = validate_identity_file(identity_file(new_path, cfg.root))
            dest_rel = new_lib_rel
        else:
            dest_rel = new_rel
        function_rows.append(
            {
                "module": module,
                "va": f"0x{va:x}",
                "name": name,
                "old_file": str(entry.get("file") or ""),
                "file": dest_rel,
            }
        )
        updates.append(
            {
                "module": module,
                "va": va,
                "identity": {"file": dest_rel},
                # Dedup token a replayed run checks; see the docstring.
                "fields": {"moved_from": old_rel},
            }
        )
    data_rows = [
        {
            "module": module,
            "va": f"0x{va:x}",
            "name": str(entry.get("name") or ""),
            "old_file": str(entry.get("file") or ""),
            "file": new_rel,
        }
        for module, va, entry in data
    ]
    _check_definition_ownership(cfg, updates, stored=stored)
    _follow_assembly_evidence(cfg, [(old_path, new_path)], dry_run=True)
    if not dry_run:
        if updates:
            record_function_rows(metadata_dir, updates, updated_by="rehome")
        if data:
            set_data_fields_batch(
                metadata_dir,
                [
                    {
                        "module": module,
                        "va": va,
                        "fields": {"file": new_rel, "moved_from": old_rel},
                        "updated_by": "rehome",
                    }
                    for module, va, _entry in data
                ],
            )
        _follow_assembly_evidence(cfg, [(old_path, new_path)])
    return function_rows, data_rows


def _follow_assembly_evidence(
    cfg: Any,
    files: Sequence[tuple[Path, Path]] = (),
    *,
    definitions: Sequence[tuple[Path, Path, str, str]] = (),
    dry_run: bool = False,
) -> None:
    """Keep documented original-assembly records filed under the live paths.

    Assembly provenance is keyed by source path, so a moved file would lose its
    reviewed evidence and fall back to "whole-function asm is not allowed".
    Every move goes into one locked write, in order.  A move the evidence
    cannot follow, or an invalid store, raises :class:`ValueError`; callers
    run it with *dry_run* first, before writing any row.
    """
    if not definitions and not files:
        return
    from rebrew.metadata.source_provenance import move_definition_provenance, move_source_provenance

    directory = cfg.metadata_dir.resolve()
    if definitions:
        move_definition_provenance(directory, definitions, dry_run=dry_run)
    elif files:
        move_source_provenance(directory, files, dry_run=dry_run)


@app.callback(invoke_without_command=True)
def main(
    specs: list[str] | None = typer.Argument(
        None,
        metavar="0xVA=PATH[:NAME]",
        help="Function VA and its new file; :NAME binds the row to that definition",
    ),
    from_file: str | None = typer.Option(
        None,
        "--from",
        help="Retarget every row naming this old source path; requires --to; excludes positional specs",
        metavar="<path>",
    ),
    to_file: str | None = typer.Option(
        None,
        "--to",
        help="New source path; requires --from; excludes positional specs",
        metavar="<path>",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Point function and data rows at the source file that now defines them."""
    bulk = from_file is not None or to_file is not None
    if bulk and (from_file is None or to_file is None):
        error_exit("--from and --to go together", json_mode=json_output)
    if bulk == bool(specs):
        error_exit("give 0xVA=PATH specs or --from OLD --to NEW", json_mode=json_output)
    cfg = require_config(target=target, json_mode=json_output)
    data: list[dict[str, Any]] = []
    try:
        if from_file is not None and to_file is not None:
            rows, data = retarget_file(cfg, from_file, to_file, dry_run=dry_run)
        else:
            rows = rehome_functions(cfg, specs or [], dry_run=dry_run)
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        # A converged rerun reports the landed rows with ``changed: false``
        # per row; live rows carry no such key and read as changed.
        payload: dict[str, Any] = {
            "rows": rows,
            "dry_run": dry_run,
            "changed": any(r.get("changed", True) for r in rows)
            or any(r.get("changed", True) for r in data),
        }
        if bulk:
            payload["data"] = data
        json_print(payload)
        return
    for r in rows:
        console.print(
            f"{untrusted_ident(r['va'])} {untrusted_ident(r['name'])}:"
            f" {untrusted_ident(r['old_file'] or '-')} -> {untrusted_ident(r['file'])}"
        )
    for r in data:
        console.print(
            f"data {untrusted_ident(r['va'])} {untrusted_ident(r['name'] or '-')}:"
            f" {untrusted_ident(r['old_file'])} -> {untrusted_ident(r['file'])}"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
