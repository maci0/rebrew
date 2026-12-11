"""``rebrew binary resource compare`` / ``extract`` — PE resource (``.rsrc``) work for byte-identical builds.

Compare or extract the raw ``.rsrc`` section when investigating resource
differences. Use ``rebrew verify --whole-binary`` for the full image check.
"""

from __future__ import annotations

from pathlib import Path
lazy import hashlib
lazy from typing import Any

import typer

lazy from rebrew.cli import (
    EXIT_ERROR,
    EXIT_MISMATCH,
    console,
    error_exit,
    json_print,
    refuse_reference_binary_output,
)
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.utils import atomic_write_bytes

app = typer.Typer(
    help="Compare / extract PE resource (.rsrc) sections.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary resource compare np_recompiled.exe original/notepad.exe\n"
        "  rebrew binary resource compare built.exe original.exe --json\n"
        "  rebrew binary resource extract np_recompiled.exe --output out/notepad.rsrc\n"
    ),
)

#: XOR window for the differing-section scan: bounds the big-int temporaries
#: to one chunk instead of a whole-section copy (same bound as
#: ``binary.gate.compare_bytes``).
_DIFF_CHUNK_BYTES = 1 << 20


def _rsrc_bytes(path: Path) -> tuple[bytes | None, dict[str, Any]]:
    """Return (.rsrc raw bytes, section info) for *path*, or (None, {})."""
    info = load_binary(path)
    sec = info.sections.get(".rsrc")
    if sec is None:
        return None, {}
    raw = info.data[sec.file_offset : sec.file_offset + sec.raw_size]
    # File-alignment padding may be absent; the mapped resource payload must fit.
    if len(raw) < min(sec.size or sec.raw_size, sec.raw_size):
        raise ValueError(f"{path}: truncated .rsrc section")
    return raw, {
        "va": sec.va,
        "size": sec.size,
        "raw_size": sec.raw_size,
        "file_offset": sec.file_offset,
    }


@app.command(
    "compare",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary resource compare build/game.exe original/game.exe --json\n\n"
        "Compares raw resource bytes without modifying either binary. Returns 1 when they differ."
    ),
)
def compare(
    recompiled: Path = typer.Argument(..., help="Recompiled PE (e.g. np_recompiled.exe)"),
    original: Path = typer.Argument(..., help="Original PE (e.g. original/notepad.exe)"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Byte-compare the .rsrc sections of two PEs; exit 1 when they differ."""
    try:
        a_bytes, a_info = _rsrc_bytes(recompiled)
        b_bytes, b_info = _rsrc_bytes(original)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)

    recompiled_info: dict[str, Any] = {"present": a_bytes is not None, **a_info}
    original_info: dict[str, Any] = {"present": b_bytes is not None, **b_info}
    report: dict[str, Any] = {
        "recompiled": str(recompiled),
        "original": str(original),
        "match": False,
        "recompiled_rsrc": recompiled_info,
        "original_rsrc": original_info,
    }
    if a_bytes is not None and b_bytes is not None:
        recompiled_info["sha256"] = hashlib.sha256(a_bytes).hexdigest()
        original_info["sha256"] = hashlib.sha256(b_bytes).hexdigest()
        report["match"] = a_bytes == b_bytes
        if not report["match"]:
            # One chunked XOR pass yields both numbers the old code got from
            # two per-byte Python walks: the first nonzero XOR byte is the
            # first diff, and its nonzero count is the diff count. Chunked
            # (same bound as ``binary.gate.compare_bytes``) so a large .rsrc
            # pins one window of temporaries, not whole-section copies.
            limit = min(len(a_bytes), len(b_bytes))
            first_diff = limit
            diff_bytes = 0
            for base in range(0, limit, _DIFF_CHUNK_BYTES):
                end = min(base + _DIFF_CHUNK_BYTES, limit)
                a_chunk = a_bytes[base:end]
                b_chunk = b_bytes[base:end]
                if a_chunk == b_chunk:
                    continue
                width = end - base
                xor_bytes = (
                    int.from_bytes(a_chunk, "little") ^ int.from_bytes(b_chunk, "little")
                ).to_bytes(width, "little")
                diff_bytes += width - xor_bytes.count(0)
                if diff_bytes and first_diff == limit:
                    first_diff = base + width - len(xor_bytes.lstrip(b"\0"))
            report["first_diff_offset"] = first_diff
            report["diff_bytes"] = diff_bytes
            report["size_delta"] = len(a_bytes) - len(b_bytes)
    elif a_bytes is None or b_bytes is None:
        report["match"] = False

    if json_output:
        json_print(report)
    else:
        a_present = report["recompiled_rsrc"]["present"]
        b_present = report["original_rsrc"]["present"]
        if not a_present and not b_present:
            console.print("[yellow]Neither PE has a .rsrc section.[/yellow]")
        elif report["match"]:
            console.print(
                f"[green].rsrc sections are byte-identical[/green] ({len(a_bytes or b'')} bytes)"
            )
        else:
            console.print("[red].rsrc sections differ:[/red]")
            console.print(
                f"  recompiled: {len(a_bytes) if a_bytes else 'missing'} bytes"
                f" ({recompiled_info.get('sha256', '')[:12]})"
            )
            console.print(
                f"  original:   {len(b_bytes) if b_bytes else 'missing'} bytes"
                f" ({original_info.get('sha256', '')[:12]})"
            )
            if "first_diff_offset" in report:
                console.print(
                    f"  first diff at offset 0x{report['first_diff_offset']:x}, "
                    f"{report['diff_bytes']} differing bytes, "
                    f"size delta {report['size_delta']:+d}"
                )

    if not report["match"]:
        raise typer.Exit(code=EXIT_MISMATCH)


@app.command(
    "extract",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary resource extract game.exe -o game.rsrc --json\n\n"
        "Writes the raw resource section into the selected output file."
    ),
)
def extract(
    pe: Path = typer.Argument(..., help="PE to extract the .rsrc section from"),
    output: Path = typer.Option(Path("resource.rsrc"), "--output", "-o", help="Output file"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Extract the .rsrc section raw bytes to output."""
    if output.resolve() == pe.resolve():
        error_exit("--output must differ from the input PE", json_mode=json_output)
    refuse_reference_binary_output(output, json_mode=json_output)
    try:
        raw, info = _rsrc_bytes(pe)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if raw is None:
        if json_output:
            json_print({"pe": str(pe), "present": False, "output": None})
        else:
            console.print(f"[yellow]{pe} has no .rsrc section.[/yellow]")
        raise typer.Exit(code=EXIT_ERROR)
    output.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(output, raw)
    if json_output:
        json_print(
            {
                "pe": str(pe),
                "present": True,
                "output": str(output),
                "bytes": len(raw),
                "va": info.get("va"),
                "raw_size": info.get("raw_size"),
            }
        )
        return
    console.print(
        f"Wrote {len(raw)} bytes of .rsrc from {pe} to {output} "
        f"(va=0x{info['va']:x}, raw_size=0x{info['raw_size']:x})"
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
