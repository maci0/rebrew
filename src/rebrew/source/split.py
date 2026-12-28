"""split.py – Split a multi-function C file into single-function files.

Resolves each C definition through its managed function row in
``rebrew-functions.toml`` and writes one output file per function, preserving
the shared preamble in every output file.  With ``--va``, a single function
can be extracted into its own file while its definition is removed from the
original source.  File-scope storage stays in the original; no legacy
annotation block is read.
"""

from __future__ import annotations

lazy import bisect
lazy import logging
lazy import os
lazy import shutil
lazy import tempfile
lazy import unicodedata
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    TargetOption,
    confirm_abort,
    console,
    error_exit,
    json_print,
    refusal_kind,
    require_config,
)
lazy from rebrew.c_syntax.parser import (
    declares_function as declares_function,
)
lazy from rebrew.c_syntax.parser import (
    find_function_name_in_node as find_function_name_in_node,
)
lazy from rebrew.c_syntax.parser import (
    find_variable_roles,
)
lazy from rebrew.c_syntax.parser import (
    node_text as node_text,
)
lazy from rebrew.c_syntax.parser import (
    parse_c_structure as parse_c_structure,
)
lazy from rebrew.metadata.bindings import (
    FUNCTION_KINDS,
)
lazy from rebrew.metadata.functions import (
    identity_file,
    load_metadata,
    record_function_rows,
    stored_file_matches,
    validate_identity_file,
)
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import (
    fold_suffix,
    source_exts,
)
lazy from rebrew.source.layout import (
    SourceSpan as SourceSpan,
)
lazy from rebrew.source.layout import (
    decode_span,
    gap_is_blank,
)
lazy from rebrew.source.layout import (
    source_layout as source_layout,
)
lazy from rebrew.source.layout import (
    span_extent as span_extent,
)
lazy from rebrew.source.paths import rebase_includes
lazy from rebrew.utils import (
    atomic_write_bytes,
    atomic_write_text,
    counted,
    preset_module_key,
    read_source_text,
    rel_display_path,
    remove_tree,
    source_newline,
    try_parse_int,
    untrusted_ident,
)

app = typer.Typer(
    help="Split multi-function C files into single-function files.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  # Split all functions into individual files\n"
        "  rebrew source split src/game/funcs.c\n\n"
        "  # Extract one function by VA\n"
        "  rebrew source split src/game/funcs.c --va 0x10003da0\n\n"
        "  # Pick the second definition when a VA has multiple candidates\n"
        "  rebrew source split src/game/funcs.c --va 0x10003da0 --occurrence 2\n\n"
        "  # Preview without writing files\n"
        "  rebrew source split src/game/funcs.c --dry-run\n\n"
        "  # Custom output directory\n"
        "  rebrew source split src/game/funcs.c --output out\n\n"
        "  # Overwrite existing output files\n"
        "  rebrew source split src/game/funcs.c --force\n\n"
        "[dim]Each output file gets the shared preamble (includes, typedefs) plus one function. With --va, the function is extracted and removed from the original source.[/dim]"
    ),
)


def _build_output_name(symbol: str, va: int, ext: str) -> str:
    """Generate output filename from the C name or a fallback VA.

    Callers pass the definition's identifier, so a leading ``_`` is part of
    the name. Stripping every ``_`` stored both ``_foo`` and ``__foo`` as
    ``foo.c``.
    """
    stem = unicodedata.normalize("NFC", symbol).strip()
    if not stem:
        stem = f"func_{va:08x}"
    # Sanitize: keep only ASCII filename-safe characters so a hostile symbol
    # (e.g. "../../x") cannot escape the output directory and non-ASCII
    # letters (NFC vs NFD spellings, DOS 8.3 toolchains) never reach a filename.
    stem = "".join(
        c if ((c.isascii() and c.isalnum()) or c in "_$?.-") else "_" for c in stem
    ).strip(".")
    if not stem:
        stem = f"func_{va:08x}"
    return f"{stem}{ext}"


# --- Definition split --------------------------------------------------------
# Extents come from the tree-sitter spans of the original text, so the slice
# keeps the file's bytes, encoding, and newlines.  Storage definitions are not
# copied: a non-static object the extracted function uses becomes an extern,
# and a static or a preprocessor wrapped dependency is refused.


def row_labels(entry: dict[str, Any]) -> set[str]:
    """Linker symbols and C names on one row.

    The symbol is also stored as its C name. ``hook@@12`` matches
    ``hook``, and ``__foo`` matches ``_foo``. Stripping one ``_`` from
    the name turned the C function ``_foo`` into ``foo``.
    """
    names: set[str] = set()
    raw_symbol = entry.get("symbol")
    symbol = raw_symbol.strip() if type(raw_symbol) is str else str(raw_symbol or "").strip()
    if symbol:
        names.add(symbol)
        c_name = c_name_from_symbol(symbol)
        if c_name:
            names.add(c_name)
    raw_name = entry.get("name")
    name = raw_name.strip() if type(raw_name) is str else str(raw_name or "").strip()
    if name:
        names.add(name)
    return names


def _uses_at(raw: bytes, span: SourceSpan) -> set[str]:
    """Read this definition's uses without including file-scope initializers."""
    _, _, uses = find_variable_roles(decode_span(raw, span.start, span.end))
    return uses


def _overlaps(start: int, end: int, sorted_extents: list[tuple[int, int]]) -> bool:
    """True when ``[start, end)`` hits any extent in *sorted_extents* (by start)."""
    # Extents with start >= end cannot overlap; stop once the sorted run passes.
    for ext_start, ext_end in sorted_extents:
        if ext_start >= end:
            return False
        if start < ext_end:
            return True
    return False


def shared_preamble(raw: bytes, spans: list[SourceSpan], extents: list[tuple[int, int]]) -> str:
    """Shared includes, macros, typedefs, and externs, in source order.

    Comments attached to a function or object stay with that owner.
    Optional addresses move with the declaration they precede.
    """
    attached = {index for span in spans for index in span.attached}
    copyable = [
        span
        for index, span in enumerate(spans)
        if span.kind == "preamble" or (span.kind == "comment" and index not in attached)
    ]
    # Next span start at or after a position, in O(log n); the per-piece
    # generator scan over every span was quadratic on comment-heavy files.
    starts = sorted(span.start for span in spans)
    # Sort once so each copyable piece can stop at the first extent past it.
    sorted_extents = sorted(extents)
    pieces: list[str] = []
    for index, span in enumerate(copyable):
        end = span.end
        following_index = bisect.bisect_left(starts, span.end)
        following = starts[following_index] if following_index < len(starts) else len(raw)
        nxt = copyable[index + 1].start if index + 1 < len(copyable) else following
        boundary = min(nxt, following)
        if gap_is_blank(raw, end, boundary):
            end = boundary
        if _overlaps(span.start, end, sorted_extents):
            continue
        pieces.append(decode_span(raw, span.start, end))
    return "".join(pieces)


def _rows_by_label(
    entries: dict[tuple[str, int], dict[str, Any]], rel: str
) -> dict[str, list[tuple[str, int, dict[str, Any]]]]:
    """Function rows for *rel* indexed by label; built once per split.

    Lookup was a full entries scan per function definition (O(functions x
    rows), each step re-normalizing the stored file and rebuilding the
    label set); one pass here answers every definition.
    """
    by_label: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    for (module, va), entry in entries.items():
        kind = str(entry.get("kind") or "FUNCTION")
        if kind not in FUNCTION_KINDS:
            continue
        if not stored_file_matches(str(entry.get("file") or ""), rel):
            continue
        for label in row_labels(entry):
            by_label.setdefault(label, []).append((module, va, entry))
    return by_label


def _split_definitions(
    *,
    cfg: Any,
    source_path: Path,
    text: str,
    encoding: str,
    va: str | None,
    output_dir: str | None,
    dry_run: bool,
    force: bool,
    json_output: bool,
    out_ext: str,
    occurrence: int | None = None,
) -> None:
    """Split a pure-C file from its function rows.  ``error_exit`` does not return."""
    meta = getattr(cfg, "metadata_dir", None)
    if meta is None:
        error_exit("No metadata directory configured", json_mode=json_output)
    rel = os.path.relpath(source_path, meta).replace(os.sep, "/")
    if occurrence is not None and va is None:
        error_exit("--occurrence requires --va", json_mode=json_output, kind="usage")
    try:
        raw, spans = source_layout(text)
    except ImportError as exc:
        error_exit(str(exc), json_mode=json_output)
    functions = [span for span in spans if span.kind == "function"]
    stores = [span for span in spans if span.kind == "storage"]
    entries = load_metadata(meta, deepcopy=False, slim=True)
    by_label = _rows_by_label(entries, rel)
    eol = source_newline(text)

    selected: list[SourceSpan]
    requested: int | None = None
    if va is not None:
        # Bare int(..., 16) reads ``-1``/``1_000``/non-ASCII digits as a VA
        # nobody wrote; refuse anything but a non-negative hex spelling.
        target_va = try_parse_int(va, base=16)
        if target_va is None or target_va < 0:
            error_exit(f"Invalid VA (must be hex): {va}", json_mode=json_output, kind="usage")
        target_module_name = preset_module_key(cfg.module) if cfg.module else ""
        matched = [
            (module, row_va, entry)
            for (module, row_va), entry in entries.items()
            if row_va == target_va
            and (not target_module_name or preset_module_key(module) == target_module_name)
            and str(entry.get("kind") or "FUNCTION") in FUNCTION_KINDS
        ]
        if not matched:
            error_exit(
                f"No function row for VA 0x{target_va:08x} in {source_path.name}",
                json_mode=json_output,
                kind="usage",
            )
        if len(matched) > 1:
            error_exit(
                f"Ambiguous function row for VA 0x{target_va:08x}",
                json_mode=json_output,
                kind="usage",
            )
        _module, _row_va, entry = matched[0]
        requested = target_va
        if not stored_file_matches(str(entry.get("file") or ""), rel):
            error_exit(
                f"Function row 0x{target_va:08x} names {entry.get('file') or 'no file'}, not {rel}",
                json_mode=json_output,
                kind="usage",
            )
        names = row_labels(entry)
        found = sorted(
            (span for span in functions if span.name in names),
            key=lambda span: span.start,
        )
        if not found:
            error_exit(
                f"No C definition for VA 0x{target_va:08x} in {source_path.name}",
                json_mode=json_output,
                kind="usage",
            )
        function_names = {span.name for span in functions}
        if len(found) > 1 or len(names & function_names) > 1:
            if occurrence is None:
                error_exit(
                    f"Ambiguous C definition for VA 0x{target_va:08x} in {source_path.name}; "
                    "select one with --occurrence N",
                    json_mode=json_output,
                    kind="usage",
                )
            if not 1 <= occurrence <= len(found):
                error_exit(
                    f"--occurrence {occurrence} is outside the {counted(len(found), 'definition')} "
                    f"for VA 0x{target_va:08x} in {source_path.name}",
                    json_mode=json_output,
                    kind="usage",
                )
            found = [found[occurrence - 1]]
        selected = found
    else:
        grouped: list[SourceSpan] = []
        target_module_name = preset_module_key(cfg.module) if cfg.module else ""
        for span in functions:
            rows = [
                row
                for row in by_label.get(span.name, [])
                if not target_module_name or preset_module_key(row[0]) == target_module_name
            ]
            if rows:
                grouped.append(span)
        if len(grouped) < 2:
            error_exit(
                "Input must contain at least two function definitions to split, "
                "or two function rows for this file. "
                "Use --va to extract a single function instead.",
                json_mode=json_output,
                kind="usage",
            )
        selected = grouped

    extents = {id(span): span_extent(raw, span, spans) for span in selected}
    problems: list[str] = []
    uses_cache: dict[int, set[str]] = {}
    global_uses = (
        find_variable_roles(text, function_filter=lambda _: False)[2]
        if any(span.static for span in selected)
        else set()
    )

    def _uses(span: SourceSpan) -> set[str]:
        key = id(span)
        if key not in uses_cache:
            uses_cache[key] = _uses_at(raw, span)
        return uses_cache[key]

    static_functions = [other for other in functions if other.static]
    bad_stores = [
        store for store in stores if store.static or store.inside_pp or not store.extern_line
    ]
    bad_store_names = {store.name for store in bad_stores}
    for span in selected:
        if span.inside_pp or not span.proto:
            problems.append(f"{span.name} is inside a preprocessor conditional or did not parse")
            continue
        if span.static and span.name in global_uses:
            problems.append(f"static {span.name} is used at file scope in {source_path.name}")
        direct = _uses(span)
        for other in static_functions:
            if other is not span and other.name in direct:
                problems.append(f"{span.name} depends on static {other.name}")
        if span.static:
            for other in functions:
                if other is not span and span.name in _uses(other):
                    problems.append(f"static {span.name} is used by {other.name}")
        if bad_store_names and not bad_store_names.isdisjoint(direct):
            for store in bad_stores:
                if store.name in direct:
                    problems.append(
                        f"{span.name} depends on {store.name}, which stays in {source_path.name}"
                    )
    if problems:
        error_exit(problems[0], json_mode=json_output, kind="usage")

    out_parent = Path(output_dir).resolve() if output_dir else source_path.parent.resolve()
    resolved_source = source_path.resolve()
    plans: list[dict[str, Any]] = []
    seen_paths: dict[Path, str] = {}
    claimed: dict[tuple[str, int], str] = {}
    for span in selected:
        rows = list(by_label.get(span.name, []))
        if requested is not None:
            rows.sort(key=lambda item: item[1] != requested)
        if not rows:
            error_exit(
                f"No function row for {span.name} in {source_path.name}",
                json_mode=json_output,
                kind="usage",
            )
        own_va = rows[0][1]
        out_name = _build_output_name(span.name, own_va, out_ext)
        if va is not None and output_dir is None:
            stem = source_path.stem + source_path.suffix.replace(".", "_")
            dest_dir = source_path.parent / stem
        else:
            dest_dir = out_parent
        out_path = dest_dir / out_name
        if out_path.resolve() == resolved_source:
            error_exit(
                f"Output path is the source file: {out_path}", json_mode=json_output, kind="usage"
            )
        prior = seen_paths.get(out_path)
        if prior is not None:
            error_exit(
                f"Duplicate output filename '{out_name}': {prior} and {span.name} "
                "both map to it. Nothing was written.",
                json_mode=json_output,
                kind="usage",
            )
        seen_paths[out_path] = span.name
        for module, row_va, _entry in rows:
            previous = claimed.get((module, row_va))
            if previous is not None:
                error_exit(
                    f"Row {module}.0x{row_va:08x} matches {previous} and {span.name}. "
                    "Nothing was written.",
                    json_mode=json_output,
                    kind="usage",
                )
            claimed[module, row_va] = span.name
        try:
            new_file = validate_identity_file(identity_file(out_path, meta))
        except ValueError as exc:
            error_exit(str(exc), json_mode=json_output, kind="usage")
        plans.append(
            {
                "span": span,
                "rows": rows,
                "path": out_path,
                "file": new_file,
                "dir": dest_dir,
            }
        )

    conflicts = [plan["path"] for plan in plans if not force and plan["path"].exists()]
    if conflicts:
        error_exit(
            f"Output file already exists: {conflicts[0]} "
            f"({counted(len(conflicts), 'conflict')} total, nothing was written; "
            "re-run with --force to overwrite)",
            json_mode=json_output,
            kind="usage",
        )

    preamble = shared_preamble(raw, spans, list(extents.values()))
    rendered: list[tuple[dict[str, Any], str]] = []
    for plan in plans:
        span = plan["span"]
        direct = _uses_at(raw, span)
        extras: list[str] = [
            store.extern_line for store in stores if store.name in direct and store.extern_line
        ]
        for other in functions:
            if other is span or other.name not in direct or not other.proto:
                continue
            proto = other.proto.strip()
            if proto.startswith("static"):
                continue
            if not proto.endswith(";"):
                proto += ";"
            extras.append(proto)
        start, end = extents[id(span)]
        body = decode_span(raw, start, end)
        parts = [preamble]
        if extras:
            if parts[-1] and not parts[-1].endswith(("\n", "\r")):
                parts.append(eol)
            parts.append(eol.join(extras) + eol)
        if parts[-1] and not parts[-1].endswith("\n"):
            parts.append(eol)
        parts.append(body)
        content = rebase_includes("".join(parts), source_path.parent, plan["path"].parent)
        if not content.endswith("\n"):
            content += eol
        rendered.append((plan, content))

    remove_ranges = sorted(extents[id(plan["span"])] for plan in plans)
    parts_rem: list[bytes] = []
    pos = 0
    for start, end in remove_ranges:
        if start < pos:
            continue
        parts_rem.append(raw[pos:start])
        pos = end
    parts_rem.append(raw[pos:])
    remainder = b"".join(parts_rem).decode("utf-8", errors="surrogateescape")
    leftover_functions = [span for span in functions if id(span) not in extents]
    drop_source = not leftover_functions and not stores

    files_json = []
    for plan, _content in rendered:
        files_json.append(
            {
                "source": rel_display_path(source_path, cfg.reversed_dir),
                "va": f"0x{plan['rows'][0][1]:08x}",
                "symbol": plan["span"].name,
                "output": rel_display_path(plan["path"], plan["dir"]),
                "retargeted": [
                    f"{module}.0x{row_va:08x}" for module, row_va, _entry in plan["rows"]
                ],
            }
        )

    if not dry_run and not force:
        if json_output:
            error_exit(
                "Split removes the extracted function from the source file. "
                "Pass --force to apply it in --json mode, or use --dry-run to preview.",
                json_mode=True,
                kind="confirmation_required",
                hint="Pass --force to skip the prompt.",
            )
        confirm_abort(
            f"Split will remove {counted(len(selected), 'function')} from {source_path.name}. Continue?"
        )

    if not dry_run:
        # Same project lock as skeleton/inline-strings: without it two splits
        # (or a split racing a rename) both read the source, both pass the
        # unlocked exists() check, and the later atomic rename / remainder
        # write silently drops the earlier extract while both retarget rows.
        from rebrew.metadata.locking import file_transaction

        # Prefer project root; fall back to metadata_dir when a test fixture
        # omits ``root`` (require_config always supplies it in production).
        lock_root = getattr(cfg, "root", None)
        if lock_root is None:
            lock_root = getattr(cfg, "metadata_dir", None) or source_path.parent
        with file_transaction(Path(lock_root).resolve(), "rebrew-project.toml"):
            try:
                current_text, _current_encoding = read_source_text(source_path)
            except (OSError, UnicodeError) as exc:
                error_exit(str(exc), json_mode=json_output)
            if current_text != text:
                error_exit(
                    "split source changed; review a new preview (nothing was written)",
                    json_mode=json_output,
                )
            if not force:
                locked_conflicts = [
                    plan["path"] for plan, _content in rendered if plan["path"].exists()
                ]
                if locked_conflicts:
                    error_exit(
                        f"Output file already exists: {locked_conflicts[0]} "
                        f"({counted(len(locked_conflicts), 'conflict')} total, nothing was written; "
                        "re-run with --force to overwrite)",
                        json_mode=json_output,
                        kind="usage",
                    )
            written: dict[Path, Path | None] = {}
            backups: Path | None = None
            keep_backups = True
            source_bytes = source_path.read_bytes()
            source_mode = source_path.stat().st_mode & 0o777
            bak_path = source_path.with_suffix(source_path.suffix + ".bak")
            bak_created = False
            try:
                for plan, content in rendered:
                    plan["dir"].mkdir(parents=True, exist_ok=True)
                    path = plan["path"]
                    backup = None
                    if path.is_symlink() or path.is_file():
                        if not force:
                            raise FileExistsError(f"Output file already exists: {path}")
                        if backups is None:
                            backups = Path(
                                tempfile.mkdtemp(prefix=".rebrew-split-", dir=path.parent)
                            )
                        backup = backups / path.name
                        shutil.copy2(path, backup, follow_symlinks=False)
                    # Register a backup before publishing: a failed
                    # publish still owns it, and rollback must not let
                    # the finally cleanup delete the only previous copy.
                    # A new file needs no registration until published:
                    # a failed atomic write leaves its target untouched.
                    if backup is not None:
                        written[path] = backup
                    atomic_write_text(path, content, encoding=encoding)
                    written[path] = backup
                if drop_source:
                    if not bak_path.exists():
                        shutil.copy2(source_path, bak_path)
                        bak_created = True
                    source_path.unlink()
                else:
                    atomic_write_text(source_path, remainder, encoding=encoding)
                identity_rows = [
                    {"module": module, "va": row_va, "identity": {"file": plan["file"]}}
                    for plan, _content in rendered
                    for module, row_va, _entry in plan["rows"]
                ]
                record_function_rows(meta, identity_rows)
                keep_backups = False
            except Exception as exc:
                # Restore atomically: the source is read by other commands while
                # this runs, and a crash mid-restore must not leave it truncated.
                # A restore failure must not mask the original error, and the
                # created outputs must still be cleaned up.
                restore_exc: Exception | None = None
                try:
                    atomic_write_bytes(source_path, source_bytes, mode=source_mode)
                except OSError as error:
                    restore_exc = error
                    logging.getLogger(__name__).warning(
                        "split: could not restore %s after failure: %s", source_path, error
                    )
                else:
                    if bak_created:
                        try:
                            bak_path.unlink(missing_ok=True)
                        except OSError as error:
                            logging.getLogger(__name__).warning("split: %s", error)
                output_errors = []
                for path, backup in reversed(written.items()):
                    try:
                        if backup is None:
                            path.unlink(missing_ok=True)
                        else:
                            backup.replace(path)
                    except OSError as output_exc:
                        output_errors.append(str(output_exc))
                keep_backups = bool(output_errors)
                if restore_exc is not None:
                    detail = (
                        f" The source could not be restored ({restore_exc}); "
                        f"its pre-split bytes are not on disk"
                    )
                else:
                    detail = " The source was restored."
                if output_errors:
                    detail += f" Output rollback failed: {', '.join(output_errors)}."
                    if backups is not None:
                        detail += f" Previous outputs remain in {backups}."
                error_exit(
                    f"Split did not finish ({exc}).{detail}",
                    json_mode=json_output,
                )
            finally:
                if backups is not None and not keep_backups:
                    # Only reached when rollback succeeded (or never ran):
                    # a failed delete must never strand the only copies of
                    # previous outputs silently.
                    try:
                        remove_tree(backups)
                    except OSError as exc:
                        logging.getLogger(__name__).warning(
                            "split: could not remove backup dir %s: %s", backups, exc
                        )

    if json_output:
        json_print(
            {
                "source": str(source_path),
                "output_dir": str(rendered[0][0]["dir"] if rendered else out_parent),
                "count": len(rendered),
                "dry_run": dry_run,
                "files": files_json,
            }
        )
        return

    action = "Dry run: would split" if dry_run else "Split"
    console.print(
        f"{action} {counted(len(rendered), 'function')} from {untrusted_ident(source_path.name)}"
    )
    for item in files_json:
        console.print(f"  {item['output']} ← {item['va']} {untrusted_ident(item['symbol'])}")
    if drop_source and not dry_run:
        kept = (
            f"it is kept as {untrusted_ident(bak_path.name)}"
            if bak_created
            else f"it was removed, and the older {untrusted_ident(bak_path.name)} stays as it was"
        )
        console.print(f"{untrusted_ident(source_path.name)} has no function left; {kept}.")


def _already_split_va(
    cfg: Any, source_path: Path, va: str | None, output_dir: str | None
) -> tuple[Path, str] | None:
    """(output path, symbol) when *va* was already extracted from *source_path*.

    A split consumes its source file, so re-running the same extraction —
    a scripted rerun, or a retry after a crash past the metadata retarget —
    must converge on the existing output instead of failing with "Source
    file not found" or an anchor-binding conflict.  Converges only when the
    function row already names the exact output this command would write
    and that file still defines the function; anything else falls through
    to the normal checks and errors as before.
    """
    if va is None:
        return None
    meta = getattr(cfg, "metadata_dir", None)
    if meta is None:
        return None
    target_va = try_parse_int(va, base=16)
    if target_va is None or target_va < 0:
        return None
    target_module_name = preset_module_key(cfg.module) if cfg.module else ""
    matched = [
        (module, entry)
        for (module, row_va), entry in load_metadata(meta, deepcopy=False, slim=True).items()
        if row_va == target_va
        and (not target_module_name or preset_module_key(module) == target_module_name)
        and str(entry.get("kind") or "FUNCTION") in FUNCTION_KINDS
    ]
    if len(matched) != 1:
        return None
    _module, entry = matched[0]
    symbol = str(entry.get("name") or "").strip()
    exts = source_exts(cfg) or [".c"]
    out_name = _build_output_name(symbol, target_va, source_path.suffix or exts[0])
    if output_dir is not None:
        dest_dir = Path(output_dir).resolve()
    else:
        dest_dir = source_path.parent / (source_path.stem + source_path.suffix.replace(".", "_"))
    out_path = dest_dir / out_name
    if not stored_file_matches(str(entry.get("file") or ""), identity_file(out_path, meta)):
        return None
    if out_path.resolve() == source_path.resolve() or not out_path.is_file():
        return None
    names = row_labels(entry)
    if not _defines_function(out_path, names):
        return None
    # The default output directory is named after the source, which ties the
    # output to it; an explicit one does not, so then only the backup a split
    # leaves of a consumed source shows that this source held the function.
    if output_dir is not None and not _defines_function(
        source_path.with_suffix(source_path.suffix + ".bak"), names
    ):
        return None
    return out_path, symbol


def _defines_function(path: Path, names: set[str]) -> bool:
    """Whether *path* is a readable source defining a function named in *names*."""
    if not path.is_file():
        return False
    try:
        text, _encoding = read_source_text(path)
        _raw, spans = source_layout(text)
    except OSError, ValueError, ImportError:
        # WARNING, not DEBUG (dropped by default): answering False for an
        # unreadable .bak would read as "already split did not consume it"
        # and divert a rerun into the wrong error. The False answer stands.
        logging.getLogger(__name__).warning(
            "could not read split backup %s; treating as not defining %s",
            path,
            sorted(names),
            exc_info=True,
        )
        return False
    return any(span.kind == "function" and span.name in names for span in spans)


def _already_split_all(
    cfg: Any, source_path: Path, output_dir: str | None
) -> tuple[Path, list[dict[str, Any]]] | None:
    """(dest dir, file rows) when a whole-file split already consumed its source.

    The split backs the consumed source up to ``<source>.bak`` and retargets
    every row to its output, so a rerun can converge from the backup: every
    function parsed from it must already name the exact output this command
    would write, and that output must still define it.  Anything less falls
    through to the normal "Source file not found" error.
    """
    meta = getattr(cfg, "metadata_dir", None)
    if meta is None:
        return None
    bak_path = source_path.with_suffix(source_path.suffix + ".bak")
    if not bak_path.is_file():
        return None
    try:
        text, _encoding = read_source_text(bak_path)
        _raw, spans = source_layout(text)
    except OSError, ValueError, ImportError:
        # WARNING, not DEBUG (dropped by default): falling through to the
        # normal path would report "Source file not found" for a backup that
        # exists but is unreadable, hiding the real cause. None still stands.
        logging.getLogger(__name__).warning(
            "could not read split backup %s; already-split rerun check skipped",
            bak_path,
            exc_info=True,
        )
        return None
    functions = [span for span in spans if span.kind == "function"]
    if len(functions) < 2:
        return None
    entries = load_metadata(meta, deepcopy=False, slim=True)
    target_module_name = preset_module_key(cfg.module) if cfg.module else ""
    exts = source_exts(cfg) or [".c"]
    ext = source_path.suffix or exts[0]
    if output_dir is not None:
        dest_dir = Path(output_dir).resolve()
    else:
        # A whole-file split writes beside the source (only --va extraction
        # defaults to the ``<stem>_<ext>`` subdirectory).
        dest_dir = source_path.parent.resolve()
    # One label index over the store, built once (not O(functions x entries)).
    # Unlike _rows_by_label, rows are NOT filtered by stored file: the check
    # below validates the retargeted output file per row.
    by_label: dict[str, list[tuple[str, int, dict[str, Any]]]] = {}
    for (module, row_va), entry in entries.items():
        if target_module_name and preset_module_key(module) != target_module_name:
            continue
        if str(entry.get("kind") or "FUNCTION") not in FUNCTION_KINDS:
            continue
        for label in row_labels(entry):
            by_label.setdefault(label, []).append((module, row_va, entry))
    files: list[dict[str, Any]] = []
    # Output paths repeat when spans share a stem: read and lay out each
    # distinct output once, not once per span naming it.
    out_functions: dict[Path, frozenset[str] | None] = {}
    for span in functions:
        matched = by_label.get(span.name, [])
        if len(matched) != 1:
            return None
        _module, row_va, entry = matched[0]
        out_path = dest_dir / _build_output_name(span.name, row_va, ext)
        if not stored_file_matches(str(entry.get("file") or ""), identity_file(out_path, meta)):
            return None
        if out_path not in out_functions:
            if not out_path.is_file():
                out_functions[out_path] = None
            else:
                try:
                    out_text, _enc = read_source_text(out_path)
                    _out_raw, out_spans = source_layout(out_text)
                    out_functions[out_path] = frozenset(
                        s.name for s in out_spans if s.kind == "function"
                    )
                except OSError, ValueError, ImportError:
                    out_functions[out_path] = None
        defined = out_functions[out_path]
        if defined is None or span.name not in defined:
            return None
        files.append(
            {
                "source": rel_display_path(source_path, cfg.reversed_dir),
                "va": f"0x{row_va:08x}",
                "symbol": span.name,
                "output": rel_display_path(out_path, dest_dir),
                "retargeted": [],
            }
        )
    return dest_dir, files


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(
        ...,
        help="Path to a multi-function source file",
    ),
    va: str | None = typer.Option(
        None, "--va", help="Extract a single function by VA (hex) into its own file"
    ),
    occurrence: int | None = typer.Option(
        None,
        "--occurrence",
        min=1,
        help=(
            "1-based C definition to pick when a VA has several definitions; requires --va. "
            "Definitions inside preprocessor conditionals are refused"
        ),
    ),
    output_dir: str | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Output directory",
        metavar="<path>",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    force: bool = typer.Option(
        False,
        "--force",
        help="Overwrite existing output files; also skips the --va extraction prompt",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Split a multi-function C file into one file per function definition.

    With --va, extract a single function into its own file (preamble included). Without --va, split ALL functions into individual files.
    """
    cfg = require_config(target=target, json_mode=json_output)
    source_path = Path(source)
    already = _already_split_va(cfg, source_path, va, output_dir)
    if already is None and va is None and not source_path.is_file():
        already_all = _already_split_all(cfg, source_path, output_dir)
        if already_all is not None:
            dest_dir, files = already_all
            if json_output:
                json_print(
                    {
                        "source": str(source_path),
                        "output_dir": str(dest_dir),
                        "count": len(files),
                        "dry_run": dry_run,
                        "already_split": True,
                        "files": files,
                    }
                )
            else:
                console.print(
                    f"Already split {counted(len(files), 'function')} "
                    f"from {source_path.name} (no changes)"
                )
            return
    if already is not None:
        out_path, symbol = already
        dest_dir = out_path.parent
        if json_output:
            json_print(
                {
                    "source": str(source_path),
                    "output_dir": str(dest_dir),
                    "count": 1,
                    "dry_run": dry_run,
                    "already_split": True,
                    "files": [
                        {
                            "source": rel_display_path(source_path, cfg.reversed_dir),
                            "va": f"0x{(try_parse_int(va or '', base=16) or 0):08x}",
                            "symbol": symbol,
                            "output": rel_display_path(out_path, dest_dir),
                            "retargeted": [],
                        }
                    ],
                }
            )
        else:
            console.print(
                f"Already split {symbol} from {source_path.name} → {out_path.name} (no changes)"
            )
        return
    if not source_path.is_file():
        error_exit(f"Source file not found: {source_path}", json_mode=json_output, kind="usage")

    expected_exts = set(source_exts(cfg)) or {".c"}
    # iter_sources matches extensions case-insensitively (FOO.C counts as .c,
    # documented), so the explicit-file check must too.
    if fold_suffix(source_path.suffix) not in {fold_suffix(e) for e in expected_exts}:
        error_exit(
            f"Source must match configured extensions '{','.join(sorted(expected_exts))}': {source_path.name}",
            json_mode=json_output,
            kind="usage",
        )

    exts = source_exts(cfg) or [".c"]
    try:
        text, encoding = read_source_text(source_path)
        from rebrew.metadata.bindings import source_bindings

        source_bindings(text, source_path, None, None, cfg.metadata_dir)
    except (OSError, ValueError) as exc:
        error_exit(
            str(exc),
            json_mode=json_output,
            kind=refusal_kind(exc),
        )
    _split_definitions(
        cfg=cfg,
        source_path=source_path,
        text=text,
        encoding=encoding,
        va=va,
        occurrence=occurrence,
        output_dir=output_dir,
        dry_run=dry_run,
        force=force,
        json_output=json_output,
        out_ext=source_path.suffix or exts[0],
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
