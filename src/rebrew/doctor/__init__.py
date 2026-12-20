"""doctor – Diagnostic command for rebrew project health.

Environment/setup health plus source/record binding conflicts. It does not
run lint's full corpus audit; metadata placement, VA-vs-function-list
consistency and per-function settings remain in ``rebrew lint``. Doctor
checks config, target binary, arch/format, toolchain alignment, compiler
image/executable, runner, include/lib paths, function-list existence,
source-dir existence, metadata-file existence, integration tooling, and
whether source bindings disagree with stored function identities.

Usage:

    rebrew doctor
    rebrew doctor --target client_exe
    rebrew doctor --json
"""

lazy import shutil as shutil
lazy from typing import Any

lazy from rebrew.cli import EXIT_ERROR as EXIT_ERROR
lazy from rebrew.cli import TargetOption as TargetOption
lazy from rebrew.cli import console as console
lazy from rebrew.cli import json_print as json_print
lazy from rebrew.config import ProjectConfig as ProjectConfig
lazy from rebrew.config import load_config as load_config
lazy from rebrew.doctor.checks import CheckResult as CheckResult
lazy from rebrew.doctor.checks import DoctorReport as DoctorReport
lazy from rebrew.doctor.checks import LibIndexUnavailable as LibIndexUnavailable
lazy from rebrew.doctor.checks import check_arch_format as check_arch_format
lazy from rebrew.doctor.checks import check_backup_readiness as check_backup_readiness
lazy from rebrew.doctor.checks import check_bin_dir as check_bin_dir
lazy from rebrew.doctor.checks import check_cache_backend as check_cache_backend
lazy from rebrew.doctor.checks import check_compiler as check_compiler
lazy from rebrew.doctor.checks import check_config_parse as check_config_parse
lazy from rebrew.doctor.checks import check_external_libs as check_external_libs
lazy from rebrew.doctor.checks import check_function_bindings as check_function_bindings
lazy from rebrew.doctor.checks import check_function_list as check_function_list
lazy from rebrew.doctor.checks import check_includes as check_includes
lazy from rebrew.doctor.checks import check_layout_package as check_layout_package
lazy from rebrew.doctor.checks import check_libs as check_libs
lazy from rebrew.doctor.checks import check_metadata_files as check_metadata_files
lazy from rebrew.doctor.checks import check_objconv as check_objconv
lazy from rebrew.doctor.checks import check_runner as check_runner
lazy from rebrew.doctor.checks import check_shared_sources as check_shared_sources
lazy from rebrew.doctor.checks import check_source_files as check_source_files
lazy from rebrew.doctor.checks import check_target_binary as check_target_binary
lazy from rebrew.doctor.checks import check_toolchain_alignment as base_check_toolchain_alignment
lazy from rebrew.doctor.checks import check_toolchain_backed as check_toolchain_backed
lazy from rebrew.doctor.checks import image_toolchain_check as image_toolchain_check
lazy from rebrew.doctor.cli import app as app
lazy from rebrew.doctor.cli import main as main
lazy from rebrew.doctor.integrations import check_binsync_state as check_binsync_state
lazy from rebrew.doctor.integrations import check_crt_linkage as check_crt_linkage
lazy from rebrew.doctor.integrations import check_decompilers as check_decompilers
lazy from rebrew.doctor.integrations import check_flirt_sigs as base_check_flirt_sigs
lazy from rebrew.doctor.integrations import check_ghidra_sync as check_ghidra_sync
lazy from rebrew.doctor.integrations import check_opt_level as base_check_opt_level
lazy from rebrew.doctor.integrations import check_optional_tools as base_check_optional_tools
lazy from rebrew.doctor.integrations import libcmt_index as base_libcmt_index
lazy from rebrew.doctor.integrations import library_site_counts as base_library_site_counts
lazy from rebrew.doctor.integrations import render_doctor as render_doctor
lazy from rebrew.doctor.integrations import run_doctor as run_doctor
lazy from rebrew.errors import RebrewError as RebrewError


def _match_helpers() -> tuple[Any, ...]:
    from rebrew.library.match import (
        PREFIX_BYTES,
        ensure_stock_lib,
        index_library,
        match_bytes,
        match_leading_body,
        stock_lib_cache,
    )

    return (
        ensure_stock_lib,
        index_library,
        stock_lib_cache,
        PREFIX_BYTES,
        match_bytes,
        match_leading_body,
    )


def _external_ranges(cfg: Any) -> list[tuple[int, int]]:
    """The project's library bands as ``[(lo, hi)]`` (empty without a project)."""
    out: list[tuple[int, int]] = []
    for entry in getattr(cfg, "external_ranges", None) or ():
        if isinstance(entry, (tuple, list)) and len(entry) == 2:
            out.append((int(entry[0]), int(entry[1])))
            continue
        text = str(entry).strip()
        if "-" in text:
            lo, _, hi = text.partition("-")
            try:
                out.append((int(lo, 16), int(hi.strip(), 16)))
            except ValueError:
                continue
    return out


def check_toolchain_alignment(cfg: ProjectConfig) -> CheckResult:
    """Check that the configured compiler profile aligns with the binary."""
    return base_check_toolchain_alignment(cfg, exclude_ranges_fn=_external_ranges)


def check_optional_tools() -> CheckResult:
    """Check angr and its bundled Claripy solver for symbolic proving."""
    import importlib.util
    import sys

    def _angr_available() -> bool:
        if "angr" in sys.modules:
            return sys.modules["angr"] is not None
        return importlib.util.find_spec("angr") is not None

    return base_check_optional_tools(angr_available_fn=_angr_available)


def check_flirt_sigs(cfg: ProjectConfig) -> CheckResult:
    """Check FLIRT signatures and optional python-flirt parser availability."""

    def _parse_signature(path: Any) -> Any:
        from rebrew.library.flirt import parse_signature_file

        return parse_signature_file(path)

    return base_check_flirt_sigs(cfg, parse_signature_fn=_parse_signature)


def libcmt_index(cfg: Any) -> Any:
    """Indexed stock LIBCMT archive."""
    return base_libcmt_index(cfg, match_helpers=_match_helpers())


def library_site_counts(cfg: Any, info: Any) -> tuple[int, int] | None:
    """How many wrapper sites sit in a statically linked stock LIBCMT body."""
    return base_library_site_counts(cfg, info, match_helpers=_match_helpers())


def check_opt_level(cfg: ProjectConfig) -> CheckResult:
    """Check the project's optimization flag against the binary's detected one."""
    return base_check_opt_level(cfg, exclude_ranges_fn=_external_ranges)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.doctor.cli import main_entry as _main_entry

    _main_entry()


if __name__ == "__main__":
    main_entry()
