"""Unpack LZEXE 0.90/0.91 compressed DOS executables.

Many DOS games shipped LZEXE-packed (the header's CS:IP points at a
decompressor stub appended to the file).  ``rebrew binary unpack-lzexe`` restores
the original MZ executable: rebuilt header, standard relocation table, and
the decompressed image — the first step for any static analysis of a packed
DOS binary.

Usage:
    rebrew binary unpack-lzexe packed.exe [--output original.exe] [--json]
"""

from __future__ import annotations

lazy import struct
lazy from pathlib import Path
lazy from typing import Any

import typer

lazy from rebrew.cli import console, error_exit, json_print, refuse_reference_binary_output
lazy from rebrew.formats.lzexe import NotLzexeError, unpack_lzexe
lazy from rebrew.utils import atomic_write_bytes

app = typer.Typer(
    help="Unpack an LZEXE 0.90/0.91 compressed DOS executable.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary unpack-lzexe packed.exe  # Unpack to packed.exe.unpacked.exe\n\n"
        "  # Write to a specific path\n"
        "  rebrew binary unpack-lzexe packed.exe --output original.exe\n\n"
        "  rebrew binary unpack-lzexe packed.exe --json  # Machine-readable result\n\n"
        "[dim]LZEXE (Fabrice Bellard, 1989-91) compressed many DOS games; the format is documented only by its own decompressor stub.  Detection matches the stub byte-for-byte, so merely patching the 'LZ91' magic does not fool it.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    binary: Path = typer.Argument(..., help="Path to the LZEXE-packed executable"),
    output: Path | None = typer.Option(
        None, "--output", "-o", help="Output path for the unpacked file"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Unpack an LZEXE-compressed DOS executable into a loadable MZ file."""
    if not binary.exists():
        msg = f"binary not found: {binary}"
        error_exit(msg, json_mode=json_output)
    out = output if output is not None else Path(str(binary) + ".unpacked.exe")
    if out.resolve() == binary.resolve():
        error_exit("--output must differ from the packed input", json_mode=json_output)
    refuse_reference_binary_output(out, json_mode=json_output)

    try:
        # unpack_lzexe runs detection internally — derive the version from
        # its result instead of probing the file twice.
        unpacked = unpack_lzexe(binary)
        version = unpacked.version
        atomic_write_bytes(out, unpacked.to_bytes())
    except NotLzexeError as exc:
        error_exit(str(exc), json_mode=json_output)
    except (OSError, ValueError, struct.error, IndexError) as exc:
        error_exit(f"unpack failed for {binary}: {exc}", json_mode=json_output)

    result: dict[str, Any] = {
        "packed": str(binary),
        "version": f"0.{version}",
        "output": str(out),
        "size": out.stat().st_size,
    }
    if json_output:
        json_print(result)
    else:
        console.print(
            f"[green]unpacked[/green] LZEXE 0.{version}: [bold]{out}[/bold] "
            f"({result['size']} bytes)"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
