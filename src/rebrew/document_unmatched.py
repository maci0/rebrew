"""rebrew source document-unmatched — document every not-yet-reversed function.

Standalone version of the "document-unmatched" step that ``rebrew intake``
runs during onboarding.  For an existing project this is the re-discovery
workflow: new functions added to the function list get a STUB ``.c`` skeleton
plus a BLOCKER + STATUS=STUB in ``rebrew-functions.toml``, without re-running
init/toolchain-link/rizin.

Already-documented functions are left untouched: a VA is considered
documented when a ``fcn_<va>.c`` file exists in the reversed dir or any
source file carries a FUNCTION/STUB binding for it (covers renamed files).

This command selects unmatched addresses. ``rebrew.intake.classify_all``
writes their stubs and metadata using text from ``blocker_reason``.
"""

from __future__ import annotations

lazy import re
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.catalog import cached_function_list
lazy from rebrew.config import target_module
lazy from rebrew.intake import classify_all
lazy from rebrew.metadata.bindings import iter_source_bindings
lazy from rebrew.metadata.document import nfc_module
lazy from rebrew.source.discovery import files_with_ext, iter_sources, scan_files
lazy from rebrew.utils import try_parse_int

app = typer.Typer(
    help="Document unmatched functions as STUB skeletons + blockers.",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  # Preview how many functions are undocumented\n"
        "  rebrew source document-unmatched --dry-run\n\n"
        "  # Write STUB .c + blocker for every unmatched function\n"
        "  rebrew source document-unmatched\n\n"
        "[dim]Skips VAs that already have a fcn_<va>.c file or a bound function metadata row. Idempotent: re-running after documenting reports zero unmatched.[/dim]"
    ),
)

#: Trailing ``fcn_<8 hex>`` in a stub file stem. Case-insensitive: a
#: ``FCN_*.C`` file from a case-insensitive volume is the same stub.
_FCN_STEM_RE = re.compile(r"fcn_([0-9a-fA-F]{8})$", re.IGNORECASE)

#: compiler profile -> blocker family ("" = generic application code).
_PROFILE_FAMILY: dict[str, str] = {
    "mingw-16.2.0": "mingw",
    "delphi": "delphi",
}


def _documented_vas(src_dir: Path, cfg: Any) -> set[int]:
    """VAs already covered by a stub file or a FUNCTION/STUB binding."""
    documented: set[int] = set()
    # Binding scan and stub-stem scan share one walk of *src_dir*.
    tree = scan_files(src_dir)
    for _path, anns in iter_source_bindings(
        iter_sources(src_dir, cfg, scanned=tree),
        target=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    ):
        for ann in anns:
            documented.add(ann["va"])
    # Intake's stub convention also covers files the source binding parser
    # could not read (e.g. a stale/corrupt source) so we never double-write.
    # A tree that names its files per target (``GOLDTL.fcn_0040e920.c``) must
    # count too, so match the trailing ``fcn_<8 hex>`` in either shape.
    # files_with_ext folds suffix case/NFD; glob("fcn_*.c") misses FCN_*.C
    # on case-sensitive filesystems.
    for stub in files_with_ext(src_dir, {".c"}, scanned=tree):
        if "fcn_" not in stub.name.casefold():
            continue
        m = _FCN_STEM_RE.search(stub.stem)
        if m:
            documented.add(int(m.group(1), 16))
    return documented


@app.callback(invoke_without_command=True)
def main(
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    backfill_blockers: bool = typer.Option(
        False,
        "--backfill-blockers",
        help="Backfill missing STUB blockers (lint W005) and record available function sizes",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Run the document-unmatched step in the current project."""
    cfg = require_config(target=target, json_mode=json_output)

    funcs = cached_function_list(cfg)
    if not funcs:
        # cached_function_list collapses "unset", "missing" and "corrupt" into
        # []. Documenting nothing because the inventory could not be read would
        # report success for an unreadable target, so fail the command instead.
        error_exit(
            "No function inventory (unreadable or absent) — run `rebrew intake` or "
            "`rebrew binary functions` first",
            json_mode=json_output,
        )
    src_dir = cfg.reversed_dir
    if not src_dir.is_dir():
        error_exit(f"reversed dir not found: {src_dir}", json_mode=json_output)

    family = _PROFILE_FAMILY.get(cfg.compiler_profile, "")

    if backfill_blockers:
        from rebrew.intake import blocker_reason
        from rebrew.metadata.functions import load_metadata, set_fields_batch
        from rebrew.naming import load_data

        _ghidra, existing, _covered = load_data(cfg)
        backfilled = 0
        sizes_written = 0
        updates: list[dict[str, Any]] = []
        # One read-only metadata table for the whole backfill. get_entry()
        # deep-copies its entry, so calling it per function copied one
        # function's fields thousands of times to read two scalars.
        metadata = load_metadata(cfg.metadata_dir, deepcopy=False)
        for va, info in existing.items():
            module = info.get("module") or cfg.module
            entry = metadata.get((nfc_module(module), va)) or {}
            if info.get("status") == "STUB" and not entry.get("blocker"):
                # try_parse_int: bare int() truncates 12.9->12 / True->1 and
                # raises OverflowError on inf; a corrupt size is unknown.
                # ``or 0`` keeps a negative (truthy) size; clamp so a
                # corrupt catalog row does not seed a negative SIZE write.
                parsed_size = try_parse_int(info.get("size"))
                size = max(parsed_size, 0) if parsed_size is not None else 0
                fields: dict[str, Any] = {"blocker": blocker_reason(family, size, "")}
                # Same self-heal as classify_all: a blocker for a size-less
                # stub is incomplete; record the binary-derived size so
                # rebrew test can run on it.
                if size > 0 and not entry.get("size"):
                    fields["size"] = size
                    if not dry_run:
                        sizes_written += 1
                updates.append(
                    {
                        "module": module,
                        "va": va,
                        "fields": fields,
                        "updated_by": "document-unmatched",
                    }
                )
                backfilled += 1
        if not dry_run:
            # One TOML rewrite for the whole backfill, not one per STUB.
            set_fields_batch(cfg.metadata_dir, updates)
        payload = {
            "functions": len(funcs),
            "backfilled_blockers": backfilled,
            "sizes_written": sizes_written,
            "dry_run": dry_run,
        }
        if json_output:
            json_print(payload)
        else:
            action = "Would backfill" if dry_run else "Backfilled"
            console.print(
                f"{action} BLOCKER for {backfilled} STUB function(s) "
                f"({len(existing)} total documented)"
            )
        return

    documented = _documented_vas(src_dir, cfg)
    unmatched = [
        (f["va"], f["size"], f.get("name", "")) for f in funcs if f["va"] not in documented
    ]

    if dry_run:
        payload = {
            "functions": len(funcs),
            "documented": len(funcs) - len(unmatched),
            "unmatched": len(unmatched),
            "written": 0,
            "dry_run": True,
        }
        if json_output:
            json_print(payload)
        else:
            console.print(
                f"[dim]Would document {len(unmatched)} unmatched function(s) "
                f"({len(funcs) - len(unmatched)} already documented)[/dim]"
            )
        return

    written = classify_all(
        cfg.root,
        src_dir,
        cfg.module,
        unmatched,
        family,
        "",
        metadata_dir=cfg.metadata_dir,
    )

    payload = {
        "functions": len(funcs),
        "documented": len(funcs) - len(unmatched),
        "unmatched": len(unmatched),
        "written": written,
        "dry_run": False,
    }
    if json_output:
        json_print(payload)
    else:
        console.print(
            f"[green]Documented {written} unmatched function(s)[/green] "
            f"({len(funcs) - len(unmatched)} already documented)"
        )
        if written:
            console.print("  next: rebrew doctor && rebrew status --json")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
