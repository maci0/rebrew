"""Typer-free runner for ``rebrew data list --json``."""

from typing import Any
lazy from pathlib import Path

lazy from rebrew.data.ownership import enrich_library_owners
lazy from rebrew.data.scan import (
    enrich_with_sections,
    scan_data_annotations,
    scan_globals,
)
lazy from rebrew.formats.binary_loader import cache_pe_layouts
lazy from rebrew.source.discovery import scan_files
lazy from rebrew.utils import console, counted, error_text, untrusted_ident

_MISSING = "missing"
_SCAN_FAILED = "scan_failed"


def run_data_list_json(cfg: Any) -> dict[str, Any]:
    """Return the exact ``rebrew data list --json`` payload for *cfg* without importing Typer."""
    src_dir: Path = cfg.reversed_dir
    bin_path: Path | None = cfg.target_binary
    bin_exists = bin_path is not None and bin_path.exists()

    with cache_pe_layouts():
        tree = scan_files(src_dir) if src_dir.exists() else []
        data_files: list[Path] = []
        scan = scan_globals(src_dir, cfg=cfg, scanned=tree, data_annotation_files=data_files)

        sections: dict[str, dict[str, Any]] = {}
        sections_unread: str | None = None if bin_exists else _MISSING
        if bin_exists and bin_path is not None:
            try:
                from rebrew.binary.sections import sections_from_info
                from rebrew.formats.binary_loader import load_binary

                bin_info = load_binary(bin_path)
                sections = sections_from_info(bin_info)
            except (ImportError, OSError, KeyError, ValueError) as exc:
                console.print(
                    f"[yellow]warning:[/yellow] cannot read sections from "
                    f"{untrusted_ident(bin_path)} ({error_text(untrusted_ident(exc))}); "
                    "global sections, the out-of-range VA check and the BSS layout "
                    "report are omitted"
                )
                sections = {}
                sections_unread = _SCAN_FAILED
            enrich_with_sections(scan, sections)
            if any(s.get("va") is not None and s.get("size") for s in sections.values()):
                out_of_range = [
                    (name, g.va)
                    for name, g in scan.globals.items()
                    if g.has_address and not g.section
                ]
                if out_of_range:
                    console.print(
                        f"[yellow]warning:[/yellow] {counted(len(out_of_range), 'annotated global')} "
                        "fall outside every PE section range: "
                        + ", ".join(f"{untrusted_ident(n)}@0x{va:x}" for n, va in out_of_range[:8])
                    )

        enrich_library_owners(scan, cfg, None)
        scan.data_annotations = scan_data_annotations(src_dir, cfg=cfg, scanned=data_files)
        sections_json = (
            None
            if sections_unread is not None
            else {
                name: {"va": f"0x{s['va']:08x}", "size": s["size"]} for name, s in sections.items()
            }
        )
        unread_json = (
            [] if sections_unread is None else [{"section": "sections", "reason": sections_unread}]
        )
        globals_map = scan.globals
        filtered_keys = sorted(globals_map)
        annotated = 0
        multiple_definitions = 0
        library_owned = 0
        for g in globals_map.values():
            if g.annotated:
                annotated += 1
            if len(g.defined_in) > 1:
                multiple_definitions += 1
            if g.library_owners:
                library_owned += 1
        total = len(filtered_keys)
        globals_out = {k: globals_map[k].to_dict() for k in filtered_keys}
        return {
            "globals": globals_out,
            "data_annotations": scan.data_annotations,
            "type_conflicts": scan.type_conflicts,
            "summary": {
                "total": total,
                "annotated": annotated,
                "unannotated": total - annotated,
                "data_entries": len(scan.data_annotations),
                "conflicts": len(scan.type_conflicts),
                "multiple_definitions": multiple_definitions,
                "library_owned": library_owned,
            },
            "sections": sections_json,
            "unread": unread_json,
            "count": total,
            "offset": 0,
            "limit": None,
            "truncated": False,
            "items": list(globals_out.values()),
            "total": total,
        }
