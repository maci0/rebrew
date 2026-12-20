"""catalog/pipeline.py — Build catalog scan/registry/coverage data.

Domain orchestration shared by ``rebrew coverage catalog`` and
``rebrew coverage export --output snapshots/``.  Lives outside ``cli.py`` so
library callers do not import the Typer entry module.
"""

from __future__ import annotations

lazy import math
lazy from typing import Any

lazy from rebrew.binary.sections import get_text_section_size
lazy from rebrew.catalog.grid import build_coverage_data
lazy from rebrew.catalog.loaders import (
    cached_function_list,
    load_function_structure,
    scan_reversed_dir,
    trusted_function_list,
)
lazy from rebrew.catalog.registry import build_function_registry, count_inventory
lazy from rebrew.config import inventory_path_for
lazy from rebrew.utils import console
lazy from rebrew.workspace.status import TrustedCoverage


def build_catalog_data(
    cfg: Any,
    *,
    with_data: bool = True,
    progress: bool = True,
    trusted: TrustedCoverage | None = None,
    bin_info: Any = None,
    scanned: Any = None,
) -> dict[str, Any]:
    """Build scan, registry, and coverage-grid data without changing canonical metadata.

    Reads may refresh the metadata-doc and data-scan-roles disk caches.
    Shared by ``run_catalog`` (which then writes the requested artifacts)
    and ``rebrew coverage export --output snapshots/`` (which renders the dict into
    ``snapshots/coverage-<target>.toml``).  With *with_data* False the (expensive)
    grid generation is skipped and the ``data`` value is None.
    """
    bin_path = cfg.target_binary
    reversed_dir = cfg.reversed_dir
    inventory_path = inventory_path_for(reversed_dir, cfg)

    if progress:
        console.print(f"Scanning {reversed_dir}...", style="dim")
    entries = (
        scan_reversed_dir(
            reversed_dir,
            cfg=cfg,
            inventory_only=True,
            similarity=(trusted is None),
            scanned=scanned,
            slim_metadata=True,
        )
        if scanned is not None
        else scan_reversed_dir(
            reversed_dir,
            cfg=cfg,
            inventory_only=True,
            similarity=(trusted is None),
            slim_metadata=True,
        )
    )

    funcs = cached_function_list(cfg) if trusted is None else trusted_function_list(cfg)
    if trusted is not None:
        entries = trusted.bind(cfg, entries, funcs)

    # .text size is the coverage denominator; with no binary, report 0
    # (coverage_pct -> 0.0) and say so. A caller-supplied *bin_info* serves
    # both text_size and the grid parse (get_text_section_size without a
    # layout package parses the whole binary).
    # cache_pe_layouts(): the text-size read, the grid parse, and the import
    # stub scan each load the target; the on-disk PE layout cache (the same
    # scope status/todo enable) lets repeat runs skip the LIEF parse.
    from rebrew.formats.binary_loader import cache_pe_layouts

    with cache_pe_layouts():
        binary_missing = bin_path is None or not bin_path.is_file()
        if binary_missing:
            if progress:
                console.print(
                    f"[yellow]warning:[/yellow] target binary missing ({bin_path}) — "
                    "text_size=0, identified bytes reported as 0%",
                    style="dim",
                )
            text_size = 0
        elif bin_info is not None:
            text_size = bin_info.text_size
        else:
            text_size = get_text_section_size(bin_path)

        if not funcs and inventory_path.is_file():
            # cached_function_list reads a corrupt inventory as empty; re-read it
            # for the error a coverage export needs.
            try:
                load_function_structure(inventory_path)
            except ValueError as exc:
                raise ValueError(f"Corrupt {inventory_path}: {exc}") from exc
        registry = build_function_registry(funcs, cfg, bin_path)

        unique_vas = {e["va"] for e in entries}
        inventory_count, thunk_count = count_inventory(registry)
        if progress:
            console.print(
                f"Found {len(entries)} annotations ({len(unique_vas)} unique VAs); "
                f"inventory: {inventory_count} functions (thunks: {thunk_count})",
                style="dim",
            )
        data = (
            build_coverage_data(
                entries,
                funcs,
                text_size,
                bin_path,
                registry,
                reversed_dir,
                cfg.root,
                metadata_dir=cfg.metadata_dir,
                cfg=cfg,
                trusted=trusted is not None,
                bin_info=bin_info,
            )
            if with_data
            else None
        )
    if data is not None and trusted is None:
        for entry in entries:
            function = data["functions"].get(f"0x{entry.va:08x}")
            if function is not None and entry.similarity is not None:
                # entry.similarity is a 0-100 percent; the grid stores the
                # unit interval. Guard the division: a non-finite/bool/huge
                # value (corrupt row, test double) would put NaN/Infinity in
                # JSON or raise OverflowError, aborting the catalog build.
                _sim = entry.similarity
                if isinstance(_sim, bool) or not isinstance(_sim, (int, float)):
                    continue
                if isinstance(_sim, float) and not math.isfinite(_sim):
                    continue
                if not 0 <= _sim <= 100:
                    continue
                try:
                    function["similarity"] = _sim / 100.0
                except OverflowError:
                    continue
    return {
        "target": cfg.target_name,
        "entries": entries,
        "funcs": funcs,
        "registry": registry,
        "text_size": text_size,
        "binary_missing": binary_missing,
        "counts": {"inventory": inventory_count, "thunks": thunk_count},
        "data": data,
    }
