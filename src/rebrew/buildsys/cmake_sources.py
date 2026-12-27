"""Emit the per-target source list a CMake build must compile.

``rebrew build cmake-sources`` selects sources for the configured target
and writes a CMake include setting ``<VAR>`` to that list. It includes
the selected module's bound files and eligible unbound helpers. A glob
such as ``src/shared/*.c`` can also pick up files bound only to another
target, adding foreign bytes or duplicate symbols.

For example::

    execute_process(COMMAND ${REBREW} build cmake-sources -o ${CMAKE_BINARY_DIR}/rebrew-sources.cmake)
    include(${CMAKE_BINARY_DIR}/rebrew-sources.cmake)
    add_library(server_dll SHARED ${REBREW_SOURCES})

``--var`` sets the output variable (default ``REBREW_SOURCES``). ``--target``
selects a configured target, whose module determines binding ownership.
Source-purpose scopes, foreign anchors and retired bindings can exclude a file.
"""

from __future__ import annotations

from pathlib import Path
lazy import os

import typer

from rebrew.buildsys.cmake_sources_collect import HEADER as HEADER
from rebrew.cli import TargetOption
lazy from rebrew.buildsys.cmake_sources_collect import external_lib_specs, render_cmake_sources
lazy from rebrew.cli import console, error_exit, json_print, require_config
lazy from rebrew.config import target_module
lazy from rebrew.source.selection import collect_target_sources
lazy from rebrew.utils import agree, atomic_write_text, counted, posix_child

#: Keep RST design notes out of help: Rich displays their double backticks and emphasis markers
#: literally.
app = typer.Typer(
    add_completion=False,
    help="Emit the per-target source list a CMake build must compile.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  # Write the source list\n"
        "  rebrew build cmake-sources -o build/rebrew-sources.cmake\n\n"
        "  # Set a different CMake variable\n"
        "  rebrew build cmake-sources --var TARGET_SOURCES\n\n"
        "  rebrew build cmake-sources --dry-run  # Print the list without writing\n\n"
        "  rebrew build cmake-sources --target server --json\n\n"
        "[dim]From CMakeLists.txt:[/dim]\n\n"
        "  set(sources_file ${CMAKE_BINARY_DIR}/rebrew-sources.cmake)\n"
        "  execute_process(COMMAND ${REBREW} build cmake-sources -o ${sources_file})\n"
        "  include(${sources_file})\n\n"
        "[dim]Canonical identities and source-purpose metadata select each target's translation units. A glob over src/ would link another target's TUs in.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    output: Path = typer.Option(
        Path("build/rebrew-sources.cmake"), "--output", "-o", help="CMake include to write"
    ),
    var: str = typer.Option(
        "REBREW_SOURCES", "--var", help="CMake variable to set with the source list"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Write the target's source list as a CMake include."""
    cfg = require_config(target=target, json_mode=json_output)
    target_module_name = target_module(cfg) or cfg.target_name
    try:
        own, foreign = collect_target_sources(cfg, target_module_name)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)

    root_str = os.fspath(cfg.root)
    rels = [
        child
        if (child := posix_child(os.fspath(p), root_str)) is not None
        else p.relative_to(cfg.root).as_posix()
        for p in own
    ]
    external = external_lib_specs(cfg)
    text = render_cmake_sources(cfg, var, rels, external=external)

    if not json_output and foreign and not dry_run:
        console.print(
            f"[dim]cmake-sources: {counted(len(foreign), 'file')} {agree(len(foreign), 'carries', 'carry')} no {target_module_name} binding "
            f"and are excluded from the build[/dim]"
        )
    if dry_run:
        if not json_output:
            print(text)
    else:
        atomic_write_text(output, text)
    if json_output:
        json_print(
            {
                "target": cfg.target_name,
                "module": target_module_name,
                "variable": var,
                "written": None if dry_run else str(output),
                "files": rels,
                "external_libs": external,
                "excluded": [
                    child
                    if (child := posix_child(os.fspath(p), root_str)) is not None
                    else p.relative_to(cfg.root).as_posix()
                    for p in foreign
                ],
            }
        )
    elif not dry_run:
        console.print(f"[bold]cmake-sources:[/bold] wrote {output} ({len(rels)} source files)")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
