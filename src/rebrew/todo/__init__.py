"""Prioritized action dashboard for rebrew projects.

Synthesizes verify results, coverage data, and function catalog into a single
ranked list of "what to work on next" by affected extent, then estimated effort.

Usage:

    rebrew todo                     Top 20 actions by overall impact
    rebrew todo --limit 50          Show top 50
    rebrew todo --category fix-delta        Filter by category
    rebrew todo --stats             Show coverage stats header
    rebrew todo --json              Machine-readable output
"""

from typing import TYPE_CHECKING, Any
lazy import json as json
lazy from collections.abc import Sequence
lazy from pathlib import Path

if TYPE_CHECKING:
    from rebrew.catalog import FunctionEntry
    from rebrew.config import ProjectConfig

lazy from rebrew.cli import (
    AllTargetsOption as AllTargetsOption,
)
lazy from rebrew.cli import (
    TargetOption as TargetOption,
)
lazy from rebrew.cli import (
    all_targets_run as all_targets_run,
)
lazy from rebrew.cli import (
    console as console,
)
lazy from rebrew.cli import (
    error_exit as error_exit,
)
lazy from rebrew.cli import (
    json_print as json_print,
)
lazy from rebrew.cli import (
    option_default as option_default,
)
lazy from rebrew.cli import (
    require_config as require_config,
)
lazy from rebrew.cli import (
    require_non_negative as require_non_negative,
)
lazy from rebrew.cli import (
    select_output_fields as select_output_fields,
)
lazy from rebrew.config import ProjectConfig as ProjectConfig
lazy from rebrew.naming import (
    external_vas as external_vas,
)
lazy from rebrew.naming import (
    inside_annotated_vas as inside_annotated_vas,
)
lazy from rebrew.naming import (
    load_data as load_data,
)
lazy from rebrew.naming import (
    scope_to_target as scope_to_target,
)
lazy from rebrew.todo.collectors import collect_all as _collect_all_impl
lazy from rebrew.todo.models import (
    CAT_COMPILE_ERROR,
    CAT_DATA_DRIFT,
    CAT_DOCUMENTED,
    CAT_EXACT_ONLY,
    CAT_EXTRACT_ERROR,
    CAT_FIX_DELTA,
    CAT_IDENTIFY_LIBRARY,
    CAT_IMPROVE_MATCH,
    CAT_MISSING_ANNOTATION,
    CAT_NAKED,
    CAT_POSTLINK,
    CAT_RUN_PROVER,
    CAT_SETUP,
    CAT_START_DATA,
    CAT_START_FUNCTION,
    DATA_CATEGORIES,
    EXTERN_CACHE,
    EXTERN_CACHE_LOCK,
    EXTERN_CACHE_MAX,
    EXTERN_CACHE_VERSION,
    NON_TARGET_MARKERS,
    PROVE_MAX_DIFF_BYTES,
    PROVE_MAX_FUNC_BYTES,
    TODO_FIELDS,
    TodoItem,
    begin_extern_cache,
    calculate_roi,
    caller_boost,
    caller_boost_for_count,
    caller_count,
    caller_counts,
    caller_suffix,
    comparable_roi,
    coverage_counts,
    coverage_json_payload,
    display_path,
    extern_cache_dir,
    extern_cache_remember,
    extern_entry,
    extern_path_key,
    extern_source_stamp,
    flush_extern_cache,
    item_domain,
    load_verify_entries,
    rank_by_impact,
    select_item_fields,
)
lazy from rebrew.todo.render import (
    CATEGORY_COLORS,
    LETTER_STATUSES,
    coverage_status_markup,
)
lazy from rebrew.todo.render import (
    render_matched_headline as _render_matched_headline_impl,
)
lazy from rebrew.todo.render import (
    render_stats_header as render_stats_header,
)
lazy from rebrew.todo.render import (
    render_todo_panel as render_todo_panel,
)
lazy from rebrew.utils import floor_pct as floor_pct


def collect_all(
    cfg: ProjectConfig,
    ghidra_funcs: list[FunctionEntry],
    existing: dict[int, dict[str, str]],
    covered_vas: dict[int, str],
    exclude_vas: set[int] | None = None,
    *,
    scanned: Sequence[Path] | None = None,
    metadata: dict[tuple[str, int], dict[str, Any]] | None = None,
) -> list[TodoItem]:
    """Collect and rank actions by affected bytes, using effort to break ties."""
    import sys

    from rebrew.workspace.status import effective_status

    def _probe_angr() -> bool:
        from rebrew.angr_analysis import angr_available

        return bool(angr_available())

    _infer_mod_fn: Any = None

    def _infer_module(name: str, mod: str) -> str:
        nonlocal _infer_mod_fn
        if _infer_mod_fn is None:
            if "rebrew.library.identify" not in sys.modules:
                bare = name.lstrip("_")
                if not bare or bare.startswith(("FUN_", "sub_", "fcn.", "LAB_", "DAT_", "UNK_")):
                    return mod
            from rebrew.library.identify import infer_module

            _infer_mod_fn = infer_module
        return _infer_mod_fn(name, mod)

    def _copied_ranges(target_cfg: ProjectConfig) -> list[tuple[int, int]]:
        if "rebrew.status.collect" not in sys.modules and "rebrew.status" not in sys.modules:
            raw_link = getattr(target_cfg, "raw_link", None)
            if not raw_link or not Path(raw_link).is_file():
                return []
        from rebrew.status.collect import postlink_copied_ranges

        return postlink_copied_ranges(target_cfg)

    _span_is_copied_fn: Any = None

    def _span_is_copied(va: int, size: int, copied: list[tuple[int, int]]) -> bool:
        nonlocal _span_is_copied_fn
        if _span_is_copied_fn is None:
            if (
                not copied
                and "rebrew.status.collect" not in sys.modules
                and "rebrew.status" not in sys.modules
            ):
                return False
            from rebrew.status.collect import span_is_copied

            _span_is_copied_fn = span_is_copied
        return _span_is_copied_fn(va, size, copied)

    def _find_built_image(
        root: Path, binary_name: str, explicit: Path | None = None
    ) -> Path | None:
        from rebrew.status.collect import find_built_image

        return find_built_image(root, binary_name, explicit)

    stock_lib_fns: tuple[Any, Any, Any, Any] | None = None
    if "rebrew.library.match" in sys.modules or (Path(cfg.root) / ".scratch").is_dir():
        from rebrew.library.match import (
            index_library,
            match_bytes,
            stock_lib_cache,
            stock_lib_valid,
        )

        stock_lib_fns = (stock_lib_cache, stock_lib_valid, index_library, match_bytes)

    return _collect_all_impl(
        cfg,
        ghidra_funcs,
        existing,
        covered_vas,
        exclude_vas,
        scanned=scanned,
        metadata=metadata,
        effective_status_fn=effective_status,
        prover_available_fn=_probe_angr,
        infer_module_fn=_infer_module,
        stock_lib_fns=stock_lib_fns,
        copied_ranges_fn=_copied_ranges,
        span_is_copied_fn=_span_is_copied,
        find_built_image_fn=_find_built_image,
    )


def render_matched_headline(
    matched: int, total: int, *, accounted_bytes: int = 0, text_bytes: int = 0
) -> None:
    """Print the same progress line ``rebrew status`` prints."""
    from rebrew.status.collect import CODE_ACCOUNT_CAPTION, code_account_headline

    _render_matched_headline_impl(
        matched,
        total,
        accounted_bytes=accounted_bytes,
        text_bytes=text_bytes,
        out_console=console,
        code_account_caption=CODE_ACCOUNT_CAPTION,
        code_account_headline_fn=code_account_headline,
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.todo.cli import main_entry as _cli_main_entry

    _cli_main_entry()


if __name__ == "__main__":
    main_entry()


__all__ = [
    "CATEGORY_COLORS",
    "CAT_COMPILE_ERROR",
    "CAT_DATA_DRIFT",
    "CAT_DOCUMENTED",
    "CAT_EXACT_ONLY",
    "CAT_EXTRACT_ERROR",
    "CAT_FIX_DELTA",
    "CAT_IDENTIFY_LIBRARY",
    "CAT_IMPROVE_MATCH",
    "CAT_MISSING_ANNOTATION",
    "CAT_NAKED",
    "CAT_POSTLINK",
    "CAT_RUN_PROVER",
    "CAT_SETUP",
    "CAT_START_DATA",
    "CAT_START_FUNCTION",
    "DATA_CATEGORIES",
    "EXTERN_CACHE",
    "EXTERN_CACHE_LOCK",
    "EXTERN_CACHE_MAX",
    "EXTERN_CACHE_VERSION",
    "LETTER_STATUSES",
    "NON_TARGET_MARKERS",
    "PROVE_MAX_DIFF_BYTES",
    "PROVE_MAX_FUNC_BYTES",
    "TODO_FIELDS",
    "TodoItem",
    "begin_extern_cache",
    "calculate_roi",
    "caller_boost",
    "caller_boost_for_count",
    "caller_count",
    "caller_counts",
    "caller_suffix",
    "collect_all",
    "comparable_roi",
    "coverage_counts",
    "coverage_json_payload",
    "coverage_status_markup",
    "display_path",
    "extern_cache_dir",
    "extern_cache_remember",
    "extern_entry",
    "extern_path_key",
    "extern_source_stamp",
    "flush_extern_cache",
    "item_domain",
    "load_verify_entries",
    "main_entry",
    "rank_by_impact",
    "render_matched_headline",
    "select_item_fields",
]
