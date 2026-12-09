"""status – At-a-glance reversing progress overview.

Aggregates coverage data from annotations, function structure, and verify
cache into a concise project health dashboard.  No compilation is performed.

Usage:

    rebrew status                   Quick project overview
    rebrew status --json            Machine-readable JSON output
    rebrew status --target client_exe     Status for a specific target
"""

import typer

from rebrew.cli import AllTargetsOption, TargetOption
lazy from rebrew.cli import all_targets_run, json_print, option_default, require_config
lazy from rebrew.cli import console as console
lazy from rebrew.config import ProjectConfig as ProjectConfig
lazy from rebrew.formats.binary_model import BinaryInfo as BinaryInfo
lazy from rebrew.source.discovery import iter_sources as iter_sources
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

# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew status  # Quick project overview\n\n"
    "  rebrew status --json  # Machine-readable JSON output\n\n"
    "  rebrew status --target client_exe  # Status for a specific target\n\n"
    "[dim]Reads source bindings, metadata, and function structure (no compilation needed). "
    "Run 'rebrew verify' first for verify stats, or 'rebrew coverage catalog' for function data.[/dim]"
)

app = typer.Typer(
    help="At-a-glance reversing progress overview.", rich_markup_mode="rich", epilog=_EPILOG
)


@app.callback(invoke_without_command=True)
def main(
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
    all_targets: bool = AllTargetsOption,
) -> None:
    """Show reversing progress overview for the current project."""
    all_targets = option_default(all_targets, False)
    if all_targets_run(
        target=target,
        all_targets=all_targets,
        json_mode=json_output,
        run_one=lambda n: main(json_output=json_output, target=n, all_targets=False),
    ):
        return
    cfg = require_config(target=target, json_mode=json_output)
    sidecar = cfg.root / ".rebrew" / "include-closures.json"
    if sidecar.is_file():
        from rebrew.compiler.cache import include_closure_cache
        from rebrew.formats.binary_loader import cache_pe_layouts

        with cache_pe_layouts(), include_closure_cache(sidecar):
            report = collect_status(cfg)
    elif getattr(cfg, "target_binary", None) and cfg.target_binary.is_file():
        from rebrew.formats.binary_loader import cache_pe_layouts

        with cache_pe_layouts():
            report = collect_status(cfg)
    else:
        report = collect_status(cfg)

    if json_output:
        json_print(report.to_dict())
        return

    render_terminal(report)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
