"""Inspect and verify Delphi 1 form streams in NE images or standalone form data."""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import EXIT_ERROR, TargetOption, console, error_exit, json_print, resolve_binary_arg
lazy from rebrew.formats.dfm import encode, render, scan_forms
lazy from rebrew.formats.win16_res import encode_resource
lazy from rebrew.utils import atomic_write_bytes, counted

app = typer.Typer(
    help="Decode Delphi 1 form streams and verify lossless re-encoding.",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary forms --json\n\n"
        "  rebrew binary forms original/holiday.exe\n\n"
        "  rebrew binary forms recovered.DFM --json\n\n"
        "  rebrew binary forms original/holiday.exe --pack-res build/forms.RES\n\n"
        "Unsupported candidate streams are reported explicitly; event names do not prove event bodies."
    ),
)


def _report(binary: Path, data: bytes) -> dict[str, Any]:
    forms, errors = scan_forms(data)
    return {
        "binary": str(binary),
        "forms": [
            {
                "offset": offset,
                "end": end,
                "class": root.cls,
                "name": root.name,
                "roundtrip": encode(root) == data[offset + 4 : end],
                "events": [
                    {"component": component.name, "event": event, "handler": handler}
                    for component in root.walk()
                    for event, handler in component.events()
                ],
                "text": render(root),
            }
            for offset, root, end in forms
        ],
        "unsupported_candidates": errors,
    }


@app.callback(invoke_without_command=True)
def main(
    binary: Path | None = typer.Argument(None, help="NE executable or standalone form stream"),
    pack_res: Path | None = typer.Option(
        None, "--pack-res", help="Write verified form streams as a Win16 .RES"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Decode supported forms; fail when a candidate or round trip is incomplete."""
    path = resolve_binary_arg(binary, target=target, json_mode=json_output)
    try:
        data = path.read_bytes()
        report = _report(path, data)
        if pack_res is not None:
            if pack_res.resolve() == path.resolve() or (
                pack_res.exists() and pack_res.samefile(path)
            ):
                raise ValueError("resource output must differ from the form input")
            forms = report["forms"]
            if (
                report["unsupported_candidates"]
                or not forms
                or not all(f["roundtrip"] for f in forms)
            ):
                raise ValueError("packing requires at least one form and a complete round trip")
            names = [f["class"].upper() for f in forms]
            if len(names) != len(set(names)):
                raise ValueError("form resource names must be unique")
            resources = b"".join(
                encode_resource(name, data[form["offset"] : form["end"]])
                for name, form in zip(names, forms, strict=True)
            )
            atomic_write_bytes(pack_res, resources)
            report["resource_output"] = str(pack_res)
            report["resource_bytes"] = len(resources)
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    failed = (
        not report["forms"]
        or bool(report["unsupported_candidates"])
        or any(not form["roundtrip"] for form in report["forms"])
    )
    if json_output:
        json_print(report)
    elif not report["forms"] and not report["unsupported_candidates"]:
        console.print("[red bold]error:[/red bold] no Delphi 1 form in this file")
    else:
        console.print(
            f"{counted(len(report['forms']), 'form')}, {counted(len(report['unsupported_candidates']), 'unsupported candidate')}"
        )
        for form in report["forms"]:
            console.print(f"0x{form['offset']:x}: {form['class']} {form['name']}", markup=False)
            console.print(form["text"], markup=False)
        for item in report["unsupported_candidates"]:
            console.print(f"0x{item['offset']:x}: {item['error']}", markup=False)
    if failed:
        raise typer.Exit(EXIT_ERROR)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
