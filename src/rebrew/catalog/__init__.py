"""catalog - Unified function catalog and reporting package.

Re-exports the library API so that ``from rebrew.catalog import X`` works
without loading the Typer command in ``rebrew.catalog.cli``.
"""

lazy from rebrew.catalog.grid import build_coverage_data
lazy from rebrew.catalog.loaders import (
    cached_function_by_va,
    cached_function_list,
    cached_function_vas,
    cached_sorted_function_vas,
    load_function_structure,
    load_ghidra_data_labels,
    parse_rizin_afl,
    scan_reversed_dir,
)
lazy from rebrew.catalog.models import FunctionEntry, GhidraDataLabel
lazy from rebrew.catalog.pipeline import build_catalog_data
lazy from rebrew.catalog.registry import (
    RegistryEntry,
    build_function_registry,
    count_inventory,
    is_jump_table,
    lookup_registry_entry,
    scan_summary,
)

__all__ = [
    "FunctionEntry",
    "GhidraDataLabel",
    "RegistryEntry",
    "build_catalog_data",
    "build_coverage_data",
    "build_function_registry",
    "cached_function_by_va",
    "cached_function_list",
    "cached_function_vas",
    "cached_sorted_function_vas",
    "count_inventory",
    "is_jump_table",
    "load_function_structure",
    "load_ghidra_data_labels",
    "lookup_registry_entry",
    "parse_rizin_afl",
    "scan_reversed_dir",
    "scan_summary",
]
