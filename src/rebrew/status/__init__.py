"""status – At-a-glance reversing progress overview.

Aggregates coverage data from annotations, function structure, and verify
cache into a concise project health dashboard.  No compilation is performed.

Usage:

    rebrew status                   Quick project overview
    rebrew status --json            Machine-readable JSON output
    rebrew status --target client_exe     Status for a specific target
"""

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
    json_print as json_print,
)
lazy from rebrew.cli import (
    option_default as option_default,
)
lazy from rebrew.cli import (
    require_config as require_config,
)
lazy from rebrew.config import ProjectConfig as ProjectConfig
lazy from rebrew.formats.binary_model import BinaryInfo as BinaryInfo
lazy from rebrew.source.discovery import iter_sources as iter_sources
lazy from rebrew.status.cli import app as app
lazy from rebrew.status.cli import main as main
lazy from rebrew.status.collect import CODE_ACCOUNT_CAPTION as CODE_ACCOUNT_CAPTION
lazy from rebrew.status.collect import SourceData as SourceData
lazy from rebrew.status.collect import StatusReport as StatusReport
lazy from rebrew.status.collect import VerifyInfo as VerifyInfo
lazy from rebrew.status.collect import attach_file_similarity as attach_file_similarity
lazy from rebrew.status.collect import classify_text_gaps as classify_text_gaps
lazy from rebrew.status.collect import classify_unattributed_ranges as classify_unattributed_ranges
lazy from rebrew.status.collect import code_account_headline as code_account_headline
lazy from rebrew.status.collect import code_account_parts as code_account_parts
lazy from rebrew.status.collect import collect_status as collect_status
lazy from rebrew.status.collect import compare_file_bytes as compare_file_bytes
lazy from rebrew.status.collect import compute_text_size as compute_text_size
lazy from rebrew.status.collect import copied_span_index as copied_span_index
lazy from rebrew.status.collect import data_byte_coverage as data_byte_coverage
lazy from rebrew.status.collect import effective_status as effective_status
lazy from rebrew.status.collect import find_built_image as find_built_image
lazy from rebrew.status.collect import initialized_data_ranges as initialized_data_ranges
lazy from rebrew.status.collect import linker_produced_match as linker_produced_match
lazy from rebrew.status.collect import load_cache_raw as load_cache_raw
lazy from rebrew.status.collect import load_verify_details as load_verify_details
lazy from rebrew.status.collect import load_verify_info as load_verify_info
lazy from rebrew.status.collect import load_verify_statuses as load_verify_statuses
lazy from rebrew.status.collect import native_tail_span as native_tail_span
lazy from rebrew.status.collect import postlink_copied_ranges as postlink_copied_ranges
lazy from rebrew.status.collect import span_is_copied as span_is_copied
lazy from rebrew.status.collect import target_binary as target_binary
lazy from rebrew.status.render import render_terminal as render_terminal

__all__ = [
    "CODE_ACCOUNT_CAPTION",
    "AllTargetsOption",
    "BinaryInfo",
    "ProjectConfig",
    "SourceData",
    "StatusReport",
    "TargetOption",
    "VerifyInfo",
    "all_targets_run",
    "app",
    "attach_file_similarity",
    "classify_text_gaps",
    "classify_unattributed_ranges",
    "code_account_headline",
    "code_account_parts",
    "collect_status",
    "compare_file_bytes",
    "compute_text_size",
    "console",
    "copied_span_index",
    "data_byte_coverage",
    "effective_status",
    "find_built_image",
    "initialized_data_ranges",
    "iter_sources",
    "json_print",
    "linker_produced_match",
    "load_cache_raw",
    "load_verify_details",
    "load_verify_info",
    "load_verify_statuses",
    "main",
    "main_entry",
    "native_tail_span",
    "option_default",
    "postlink_copied_ranges",
    "render_terminal",
    "require_config",
    "span_is_copied",
    "target_binary",
]


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
