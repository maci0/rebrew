"""Emit the per-file CFLAGS a CMake build must compile with.

Lint rejects inline ``// CFLAGS:`` comments (E024). In guild-rebrew, compiling
``gm_AllocSpieler`` with stale inline ``/O2 /Gd /Oa`` instead of metadata
``/Oa /Ow`` left it 363 linked bytes behind the recorded result.

``rebrew build cmake-flags`` resolves per-function metadata, the nearest
``rebrew-libraries.toml``, module presets, and ``[compiler].cflags`` in
precedence order. The include sets ``COMPILE_FLAGS`` and carries toolchain
pins as ``/REBREW_TOOLCHAIN:<name>``. It omits per-function define flags and
emits the selected target's ``defines`` as ``COMPILE_DEFINITIONS``.
Distinct effective code-generation settings within one translation unit
are reported as a conflict naming the functions and their flags.

Use ``--cmake-target`` for each table when build targets share source files.
Include each table after declaring its CMake target.

A CMake project can generate and include the table at configure time::

    execute_process(COMMAND ${REBREW} build cmake-flags -o ${CMAKE_BINARY_DIR}/rebrew-cflags.cmake)
    include(${CMAKE_BINARY_DIR}/rebrew-cflags.cmake)

Add ``rebrew-functions.toml`` to ``CMAKE_CONFIGURE_DEPENDS`` so editing the
metadata reconfigures the build.
"""

from __future__ import annotations

from pathlib import Path
lazy import os
lazy from collections.abc import Mapping

import typer

from rebrew.buildsys.cmake_flags_collect import (
    CMAKE_TARGET_RE as _CMAKE_TARGET_RE,
)
from rebrew.buildsys.cmake_flags_collect import (
    CODE_KINDS as CODE_KINDS,
)
from rebrew.buildsys.cmake_flags_collect import (
    HEADER as HEADER,
)
from rebrew.buildsys.cmake_flags_collect import (
    collect as collect,
)
from rebrew.buildsys.cmake_flags_collect import (
    collect_str as _collect_str,
)
from rebrew.buildsys.cmake_flags_collect import (
    extract_defines,
)
from rebrew.buildsys.cmake_flags_collect import (
    render_cmake_flags as _render_cmake_flags,
)
from rebrew.cli import TargetOption
lazy from rebrew.cli import (
    EXIT_ERROR,
    console,
    error_exit,
    json_print,
    require_config,
)
lazy from rebrew.compiler.overrides import (
    batch_override_scope as batch_override_scope,
)
lazy from rebrew.compiler.overrides import resolve_compile_overrides_cached
lazy from rebrew.config import ProjectConfig as ProjectConfig
lazy from rebrew.lint.cflags import codegen_cflags_key as codegen_cflags_key
lazy from rebrew.metadata.bindings import iter_source_bindings as iter_source_bindings
lazy from rebrew.metadata.functions import load_metadata as load_metadata
lazy from rebrew.source.discovery import iter_sources as iter_sources
lazy from rebrew.utils import (
    atomic_write_text,
    posix_child,
)
lazy from rebrew.utils import (
    preset_module_key as preset_module_key,
)
lazy from rebrew.utils import (
    resolved_path as resolved_path,
)
lazy from rebrew.workspace.config import config_path

_defines = extract_defines

#: Keep RST design notes out of help: Rich displays their double backticks and emphasis markers
#: literally.
app = typer.Typer(
    add_completion=False,
    help="Emit the per-file CFLAGS a CMake build must compile with.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  # Write the flag table\n"
        "  rebrew build cmake-flags -o build/rebrew-cflags.cmake\n\n"
        "  rebrew build cmake-flags --dry-run  # Print the table without writing\n\n"
        "  rebrew build cmake-flags --json  # Machine-readable result\n\n"
        "  rebrew build cmake-flags --target server  # Flags for one target\n\n"
        "[dim]From CMakeLists.txt:[/dim]\n\n"
        "  set(flags_file ${CMAKE_BINARY_DIR}/rebrew-cflags.cmake)\n"
        "  execute_process(COMMAND ${REBREW} build cmake-flags -o ${flags_file})\n"
        "  include(${flags_file})\n\n"
        "[dim]Add rebrew-functions.toml to CMAKE_CONFIGURE_DEPENDS so editing the metadata reconfigures the build instead of reusing stale flags.[/dim]"
    ),
)


def _emit_json(
    written: str | None,
    emit: Mapping[str, str],
    problems: list[str],
    notes: list[str],
    defines: list[str],
    cmake_target: str | None,
) -> None:
    """Print the result payload shared by the success and problem paths.

    ``written`` is the output path, or ``None`` when nothing was written (a
    rejected run) or a dry run.
    """
    json_print(
        {
            "written": written,
            "files": dict(emit),
            "problems": problems,
            "notes": notes,
            "defines": defines,
            "cmake_target": cmake_target,
        }
    )


@app.callback(invoke_without_command=True)
def main(
    output: Path = typer.Option(
        Path("build/rebrew-cflags.cmake"), "--output", "-o", help="CMake include to write"
    ),
    sources_file: Path = typer.Option(
        None,
        "--sources-file",
        help="Restrict to this build source list: one project-relative path per line. Emits resolved metadata "
        "flags or project defaults for every listed source, including files without bindings",
    ),
    cmake_target: str | None = typer.Option(
        None,
        "--cmake-target",
        help="CMake build target receiving these flags. Required when targets share sources "
        "in one build tree; include the table after declaring that target",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Write the per-file CFLAGS table as a CMake include."""
    cfg = require_config(target=target, json_mode=json_output)
    if cmake_target is not None and _CMAKE_TARGET_RE.fullmatch(cmake_target) is None:
        error_exit("--cmake-target must be a CMake build target name", json_mode=json_output)
    requested: dict[str, Path] = {}
    if sources_file is not None:
        for line in sources_file.read_text(encoding="utf-8-sig").splitlines():
            rel = config_path(line.strip()).as_posix()
            if rel and (cfg.root / rel).is_file():
                requested[rel] = (cfg.root / rel).resolve()
    selected_str = {os.fspath(p) for p in requested.values()} if sources_file is not None else None
    files_str, problems, notes = _collect_str(cfg, cfg.module, source_paths_str=selected_str)

    # The table is keyed by the path spelling CMake knows: a listed source
    # keeps the spelling the build gave it (references/zlib-1.1.3 is a symlink
    # to references/zlib, so a resolved path would not match the target's
    # source entry).
    emit: dict[str, str] = {}
    for rel, path in requested.items():
        path_str = os.fspath(path)
        if path_str in files_str:
            emit[rel] = files_str[path_str]
        else:
            # Un-annotated build inputs still need their resolved defaults.
            _tc, flags = resolve_compile_overrides_cached(cfg, path.parent, None, None, "")
            emit[rel] = flags
    root_str = os.fspath(cfg.root)
    root_prefix = (
        (root_str if root_str.endswith("/") else f"{root_str}/")
        if os.sep == "/" and root_str.startswith("/")
        else ""
    )
    root_prefix_len = len(root_prefix)
    for path_str, flags in files_str.items():
        if selected_str is not None and path_str in selected_str:
            continue
        if root_prefix and path_str.startswith(root_prefix) and "\\" not in path_str:
            emit[path_str[root_prefix_len:]] = flags
        else:
            child = posix_child(path_str, root_str)
            emit[
                child
                if child is not None
                else os.path.relpath(path_str, root_str).replace(os.sep, "/")
            ] = flags

    if not json_output:
        for line in notes:
            console.print(f"[yellow]note:[/] {line}")
        for line in problems:
            console.print(
                f"[red]error:[/] functions in one file resolve to different "
                f"flags — split the file or align the metadata:\n  {line}"
            )

    text = _render_cmake_flags(emit, cfg.defines, cmake_target=cmake_target)

    if problems:
        if json_output:
            _emit_json(None, emit, problems, notes, cfg.defines, cmake_target)
        raise typer.Exit(code=EXIT_ERROR)

    written: str | None = None
    if dry_run:
        if not json_output:
            print(text)
    else:
        atomic_write_text(output, text)
        written = str(output)

    if json_output:
        # Report the same table the include uses (emit), including
        # --sources-file entries that lack annotations, not collect()'s
        # annotated-only map.
        _emit_json(written, emit, problems, notes, cfg.defines, cmake_target)
    elif not dry_run:
        console.print(f"[green]cmake-flags:[/] wrote {output} ({len(emit)} source files)")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
