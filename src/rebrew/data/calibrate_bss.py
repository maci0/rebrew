"""Size a BSS tail pad so the raw link's .data VirtualSize matches.

MSVC LINK's ``.data`` VirtualSize from zero-init stub globals + a tail pad
is not exactly predictable (per-symbol alignment, obj ``.bss`` interleaving,
the CRT <common> tail), so the tail size is calibrated empirically:

1. relink the project raw (reusing the CMake link command, ``/out``
   redirected to a scratch file);
2. measure the raw ``.data`` VirtualSize;
3. adjust the tail array in the stub file by the delta;
4. recompile the stub object and repeat until VS == the target.

The target VS defaults to the reference's ``.data`` VirtualSize from the
project's layout package (``layout/<target>/rebrew-layout.toml``).

Usage:
    rebrew build calibrate-bss [--stub src/link_stubs.c] [--target-vs 0x174059c] [--max-iters 8]
"""

from __future__ import annotations

from pathlib import Path
lazy import contextlib
lazy import os
lazy import re
lazy import subprocess
lazy import tempfile

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, untrusted_ident
lazy from rebrew.config import project_default_target, read_project_toml
lazy from rebrew.errors import ConfigError
lazy from rebrew.formats.pe_headers import find_section
lazy from rebrew.utils import (
    atomic_write_text,
    link_command_template,
    read_source_text,
    run_process_group,
    safe_shlex_split,
    tail_text,
)
lazy from rebrew.workspace import walk_up_to_root

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew build calibrate-bss --dry-run  # Preview symbol and target size\n\n"
    "  # Target the TU the linker compiles\n"
    "  rebrew build calibrate-bss --stub src/link_stubs.c\n\n"
    "  # Pin the reference .data size\n"
    "  rebrew build calibrate-bss --target-vs 0x1A40 --max-iters 8\n"
)


app = typer.Typer(
    help="Calibrate a BSS tail pad so the raw link's .data VirtualSize matches the reference.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


#: Header window for ``read_data_vs``; covers e_lfanew + optional header +
#: section table for any stock-linked PE, with an EOF fallback (see there).
_PE_HEADER_READ_BYTES = 64 * 1024


def _layout_data_vs(root: Path, target: str | None = None) -> int | None:
    """Reference ``.data`` VirtualSize from the layout package.

    *target* selects its ``layout/<target>/`` package; without it the
    project's ``default_target`` applies (falling back to a package scan).
    A ``rebrew-project.toml`` that does not parse or has the wrong shape
    raises :class:`~rebrew.errors.ConfigError`.
    """
    from rebrew.buildsys.layout_meta import read_layout_geometry

    if target:
        targets = [target]
    else:
        toml = root / "rebrew-project.toml"
        default = project_default_target(read_project_toml(toml)) if toml.is_file() else None
        targets = [default] if default else []
        targets += [
            p.parent.name
            for p in sorted((root / "layout").glob("*/rebrew-layout.toml"))
            if p.parent.name not in targets
        ]
    # Default target first; the first scanned .data VS may be the wrong binary's.
    for candidate in targets:
        with contextlib.suppress(ValueError):
            base, _raw_end, section_end = read_layout_geometry(root, candidate)
            return section_end - base
    return None


def find_link_cmd(
    root: Path, target: str | None = None, *, json_mode: bool = False
) -> tuple[Path, str, Path]:
    """(link cwd, link template, target dir) from build/CMakeFiles/*/link.txt.

    A build tree with several links takes the one whose ``/out:`` is *target*,
    else the project's default target, as :func:`rebrew.data.layout.link_objects` does.
    """
    from rebrew.data.layout import cmake_link_dir

    hits = sorted((root / "build/CMakeFiles").glob("*/link.txt"))
    if not hits:
        error_exit(
            "no build/CMakeFiles/*/link.txt found; build the project first",
            json_mode=json_mode,
        )
    link_txt = hits[0]
    if len(hits) > 1:
        try:
            wanted = target or project_default_target(
                read_project_toml(root / "rebrew-project.toml")
            )
            if not wanted:
                raise ValueError("several CMake links and no --target or default target")
            link_txt = cmake_link_dir([hit.parent for hit in hits], wanted) / "link.txt"
        except (ConfigError, ValueError) as exc:
            error_exit(f"cannot pick the link to calibrate: {exc}", json_mode=json_mode)
    try:
        # surrogateescape: CMake writes link.txt in the host locale encoding,
        # so a non-UTF-8 path byte (e.g. cp1252) round-trips losslessly to
        # the re-spawned link command instead of failing the decode.
        txt = link_command_template(
            link_txt.read_text(encoding="utf-8", errors="surrogateescape").strip()
        )
    except ValueError as exc:
        error_exit(str(exc), json_mode=json_mode)
    return root / "build", txt, link_txt.parent


def read_data_vs(path: Path) -> int:
    """The ``.data`` section VirtualSize of a PE file.

    Header-only read: ``find_section`` parses just the DOS/PE headers and
    section table, so reading the whole image (tens of MB) per calibration
    iteration to answer a 4-byte field was pure waste. Read a bounded
    header window instead: ``e_lfanew`` sits at 0x3C, the section table
    follows the optional header, and stock linkers place it well inside
    64 KiB. Read to EOF only if that window proves too small, so a PE
    with an unusually large DOS stub still parses.
    """
    with path.open("rb") as fh:
        data = fh.read(_PE_HEADER_READ_BYTES)
        # pe_layout clips (never raises) on a truncated window, so a short
        # section list or a missing PE signature means the window may not
        # hold the table: only then pay for the rest of the file.
        from rebrew.formats.pe_headers import pe_layout

        layout = pe_layout(data)
        incomplete = layout is None or len(layout.sections) < layout.number_of_sections
        if incomplete and fh.read(1):
            fh.seek(0)
            data = fh.read()
    section = find_section(data, ".data")
    if section is None:
        raise ValueError("no .data section in the linked binary")
    return section.virtual_size


def _tail_stderr(exc: subprocess.CalledProcessError) -> str:
    """Return the last 400 chars of a subprocess error's stderr."""
    return (
        tail_text(exc.stderr.decode("utf-8", errors="replace"), 400).strip() if exc.stderr else ""
    )


@app.callback(invoke_without_command=True)
def main(
    stub: Path = typer.Option(Path("src/link_stubs.c"), "--stub", help="Stub TU holding the tail"),
    symbol: str = typer.Option("g_bss_tail", "--symbol", help="Tail array symbol name"),
    target_vs: str | None = typer.Option(
        None, "--target-vs", help="Target .data VirtualSize (default: the layout metadata's)"
    ),
    max_iters: int = typer.Option(8, "--max-iters", help="Max calibration iterations"),
    compile_cmd: str = typer.Option(
        "rebrew build driver cl --", "--compile-cmd", help="Command to recompile the stub TU"
    ),
    cflags: str = typer.Option("/O2 /Gd", "--cflags", help="Flags for the stub compile"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Calibrate symbol in stub so the raw link's .data VirtualSize == target_vs."""
    root = walk_up_to_root(Path.cwd())
    if root is None:
        error_exit("no rebrew-project.toml found above the cwd", json_mode=json_output)
    stub = stub if stub.is_absolute() else root / stub
    if not stub.exists():
        error_exit(f"stub file not found: {stub}; pass --stub FILE", json_mode=json_output)
    if target_vs is None:
        try:
            target_vs_int = _layout_data_vs(root, target=target)
        except ConfigError as exc:
            error_exit(f"Config error: {exc}", json_mode=json_output)
        if target_vs_int is None:
            error_exit(
                "no target VS given and no .data vs in the layout metadata", json_mode=json_output
            )
        target_vs_int = int(target_vs_int)
    else:
        try:
            from rebrew.utils import parse_int_literal

            target_vs_int = parse_int_literal(target_vs)
        except ValueError:
            error_exit(
                f"--target-vs must be an integer-like value (got {target_vs!r})",
                json_mode=json_output,
            )

    if max_iters < 1:
        error_exit("--max-iters must be at least 1", json_mode=json_output)

    tail_re = re.compile(rf"{re.escape(symbol)}\[\s*0x([0-9A-Fa-f]+)\s*\]")
    # Shared encoding detection keeps CP1252/Shift-JIS comments intact (UTF-8-only would U+FFFD them).
    stub_text, stub_encoding = read_source_text(stub)
    if not tail_re.search(stub_text):
        error_exit(f"{symbol}[0x..] not found in {stub}", json_mode=json_output)

    if dry_run:
        if json_output:
            json_print(
                {
                    "target_vs": hex(target_vs_int),
                    "symbol": symbol,
                    "stub": str(stub),
                    "dry_run": True,
                }
            )
        else:
            console.print(
                f"Dry run: would calibrate {untrusted_ident(symbol)} in {untrusted_ident(stub)} "
                f"to .data VS=0x{target_vs_int:x}"
            )
        return

    link_cwd, cmd_tpl, target_dir = find_link_cmd(root, target, json_mode=json_output)
    # CMake object is <source name>.obj (src/link_stubs.c -> link_stubs.c.obj):
    # rebrew's toolchain sets CMAKE_C_OUTPUT_EXTENSION without the replace flag.
    rel = stub.relative_to(root)
    obj = target_dir / rel.with_name(rel.name + ".obj")
    if not obj.is_file():
        error_exit(
            f"{obj} not found: the raw link reuses the build's objects, so build the "
            "project first (a stub outside the CMake target is not relinked)",
            json_mode=json_output,
        )
    # Unpredictable scratch name: a fixed one in the shared temp dir could be
    # pre-created or symlinked by any local user.
    original_stub = stub_text
    fd, scratch_name = tempfile.mkstemp(prefix="rebrew-calibrate-bss-", suffix=".dll")
    os.close(fd)
    scratch = Path(scratch_name)

    try:
        iters: list[dict[str, int]] = []
        for it in range(max_iters):
            # MSVC-quote and parse with safe_shlex_split like the compile
            # splits (POSIX shlex ate Windows backslashes). shell=True stays
            # refused so link.txt metacharacters cannot execute.
            cmd = cmd_tpl.format(out=subprocess.list2cmdline([str(scratch)]), options="")
            try:
                # Group kill: a wrapper's linker must not outlive a timeout.
                run_process_group(
                    safe_shlex_split(cmd), cwd=link_cwd, capture_output=True, timeout=600
                ).check_returncode()
            except subprocess.TimeoutExpired:
                error_exit(
                    f"raw link timed out after 600 s in iteration {it}: {cmd}",
                    json_mode=json_output,
                )
            except subprocess.CalledProcessError as exc:
                # Surface the captured linker stderr as the diagnostic.
                error_exit(
                    f"raw link failed in iteration {it} (exit code {exc.returncode}): {_tail_stderr(exc)}",
                    json_mode=json_output,
                )
            vs = read_data_vs(scratch)
            delta = target_vs_int - vs
            iters.append({"iter": it, "vs": vs, "delta": delta})
            if delta == 0:
                break
            text, stub_encoding = read_source_text(stub)
            m = tail_re.search(text)
            if m is None:
                error_exit(f"{symbol}[0x..] not found in {stub}", json_mode=json_output)
            new_tail = int(m.group(1), 16) + delta
            if new_tail <= 0:
                error_exit(
                    f"tail would go non-positive ({new_tail:#x}); manual fix needed",
                    json_mode=json_output,
                )
            atomic_write_text(
                stub,
                text[: m.start(1)] + f"{new_tail:x}" + text[m.end(1) :],
                encoding=stub_encoding,
            )
            try:
                run_process_group(
                    [
                        *safe_shlex_split(compile_cmd),
                        "/nologo",
                        "/c",
                        *safe_shlex_split(cflags),
                        f"/Fo{obj}",
                        str(stub),
                    ],
                    cwd=root,
                    capture_output=True,
                    timeout=300,
                ).check_returncode()
            except subprocess.TimeoutExpired:
                error_exit(
                    f"stub compile timed out after 300 s: {compile_cmd}", json_mode=json_output
                )
            except subprocess.CalledProcessError as exc:
                error_exit(
                    f"stub compile failed (exit code {exc.returncode}): {_tail_stderr(exc)}",
                    json_mode=json_output,
                )
        else:
            error_exit(
                f"did not converge in {max_iters} iterations (last delta {iters[-1]['delta']:+d})",
                json_mode=json_output,
            )
    except BaseException:
        # The real stub was mutated in place. A failing restore must not mask
        # the original error: name the stranded file and value, then re-raise.
        try:
            atomic_write_text(stub, original_stub, encoding=stub_encoding)
        except OSError as exc:
            console.print(
                f"[red bold]error:[/red bold] could not restore {untrusted_ident(stub)} to its "
                f"pre-calibration text: {exc}. It holds the last calibrated tail; "
                "restore it by hand before editing."
            )
        raise
    finally:
        scratch.unlink(missing_ok=True)

    if json_output:
        json_print({"target_vs": hex(target_vs_int), "symbol": symbol, "iters": iters})
    else:
        for row in iters:
            console.print(
                f"Iteration {row['iter']}: .data has 0x{row['vs']:x} bytes, "
                + (f"{row['delta']:+,} to the target" if row["delta"] else "as the target")
            )
        console.print(f"Calibrated: .data has the 0x{target_vs_int:x} bytes of the target")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
