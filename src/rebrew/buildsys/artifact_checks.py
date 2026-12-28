"""Compare build artifacts and inspect linked symbol providers."""

from __future__ import annotations

lazy import re
lazy import shutil
lazy import subprocess
lazy import tempfile
lazy from pathlib import Path
lazy from typing import Any

import typer

lazy from rebrew.cli import EXIT_MISMATCH, error_exit, json_print
lazy from rebrew.data.ownership import cached_parse_link_map
lazy from rebrew.formats.binary_loader import decode_binary_name, load_binary
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.source.discovery import is_folded_suffix
lazy from rebrew.utils import (
    TerminalTable,
    console,
    counted,
    process_env_snapshot,
    run_process_group,
    untrusted_ident,
)


def coff_object_view(path: Path) -> dict[str, Any]:
    """Return link-relevant COFF content independent of symbol indices and debug info."""
    loaded = load_coff(path.read_bytes())
    if loaded is None:
        raise ValueError(f"could not parse COFF object {path}")
    binary, symbols, names = loaded
    identities = {}
    index = 0
    for symbol, name in zip(symbols, names, strict=True):
        identities[index] = name
        index += 1 + len(symbol.auxiliary_symbols)
    sections = []
    section_ordinals: dict[int, int] = {}
    for index, section in enumerate(binary.sections, 1):
        section_name = decode_binary_name(section.name)
        if section_name.startswith(".debug"):
            continue
        section_ordinals[index] = len(section_ordinals) + 1
        relocations = tuple(
            (reloc.address, int(reloc.type), identities.get(reloc.symbol_idx, ""))
            for reloc in section.relocations
        )
        if any(not name for _, _, name in relocations):
            raise ValueError(f"could not name a COFF relocation in {path}")
        sections.append(
            (
                section_name,
                section.size,
                int(section.characteristics),
                bytes(section.content),
                relocations,
            )
        )
    # A linker-visible symbol can change without any section-byte change.
    public_symbols = sorted(
        (
            name,
            section_ordinals.get(sym.section_idx, sym.section_idx),
            sym.value,
            int(sym.storage_class),
        )
        for sym, name in zip(symbols, names, strict=True)
        if name
        and sym.is_external
        and (sym.section_idx <= 0 or sym.section_idx in section_ordinals)
    )
    return {
        "machine": int(binary.header.machine),
        "sections": sections,
        "public_symbols": public_symbols,
    }


def compare_objects(
    before: Path = typer.Argument(..., help="Build directory to compare from"),
    after: Path = typer.Argument(..., help="Build directory to compare with"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Compare COFF objects at the same relative path across two build directories."""
    try:
        for root in (before, after):
            if not root.is_dir():
                raise ValueError(f"build directory does not exist: {root}")
        # Suffix first: rglob yields every build-tree entry, and is_file()
        # stats each path before the suffix test could skip it.
        old = {
            p.relative_to(before)
            for p in before.rglob("*")
            if is_folded_suffix(p, ".obj") and p.is_file()
        }
        new = {
            p.relative_to(after)
            for p in after.rglob("*")
            if is_folded_suffix(p, ".obj") and p.is_file()
        }
        if not old or not new:
            raise ValueError("compare-objects requires at least one .obj on each side")
        items = []
        for path in sorted(old | new):
            if path not in old:
                state = "added"
            elif path not in new:
                state = "removed"
            elif coff_object_view(before / path) != coff_object_view(after / path):
                state = "changed"
            else:
                continue
            items.append({"file": path.as_posix(), "state": state})
        report = {
            "items": items,
            "total": len(items),
            "same": len(old & new) - sum(row["state"] == "changed" for row in items),
        }
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    if json_output:
        json_print(report)
    else:
        for row in items:
            console.print(f"{row['state']:<8} {row['file']}", markup=False)
        console.print(f"{report['same']:,} unchanged, {counted(report['total'], 'difference')}")
    if items:
        raise typer.Exit(EXIT_MISMATCH)


def link_providers(
    link_map: Path = typer.Argument(..., help="MSVC link map to read"),
    scaffold: list[str] | None = typer.Option(
        None, "--scaffold-object", help="Object basename to count as scaffold"
    ),
    symbols: list[str] | None = typer.Option(
        None, "--symbol", help="Public symbol or glob to check"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Report providers named in an MSVC link map."""
    from fnmatch import translate as fnmatch_translate

    try:
        rows = cached_parse_link_map(link_map)[0]
        if not rows:
            raise ValueError(f"no symbols found in link map {link_map}")
    except (OSError, ValueError) as exc:
        error_exit(str(exc), json_mode=json_output)
    scaffold_names = set(scaffold or ())
    selectors = symbols or []
    # Partition exact literals (O(1) dict lookup) from glob selectors (compiled
    # once); fnmatchcase re-translates patterns on every call.
    exact_selectors: dict[str, list[int]] = {}
    glob_res: list[tuple[int, re.Pattern[str]]] = []
    for idx, pattern in enumerate(selectors):
        if "*" in pattern or "?" in pattern or "[" in pattern:
            glob_res.append((idx, re.compile(fnmatch_translate(pattern))))
        else:
            exact_selectors.setdefault(pattern, []).append(idx)
    items = []
    matched_selectors: set[int] = set()
    scaffold_count = 0
    has_scaffold = bool(scaffold_names)
    for row in rows:
        is_scaffold = has_scaffold and (
            (
                row.object.rsplit("/", 1)[-1]
                if "\\" not in row.object
                else row.object.replace("\\", "/").rsplit("/", 1)[-1]
            )
            in scaffold_names
        )
        selected = False
        row_name = row.name
        if is_scaffold or not selectors:
            selected = True
            if selectors:
                # A scaffold row still satisfies every selector it matches.
                exact_hits = exact_selectors.get(row_name)
                if exact_hits is not None:
                    matched_selectors.update(exact_hits)
                for idx, pattern_re in glob_res:
                    if pattern_re.match(row_name):
                        matched_selectors.add(idx)
        else:
            exact_hits = exact_selectors.get(row_name)
            first_exact = exact_hits[0] if exact_hits is not None else None
            matched_idx: int | None = first_exact
            for idx, pattern_re in glob_res:
                if first_exact is not None and idx > first_exact:
                    break
                if pattern_re.match(row_name):
                    matched_idx = idx
                    break
            if matched_idx is not None:
                matched_selectors.add(matched_idx)
                selected = True
        if selected:
            origin = row.object or (f"{row.library}:{row.member}" if row.library else "<common>")
            if is_scaffold:
                scaffold_count += 1
            items.append(
                {
                    "symbol": row_name,
                    "va": f"0x{row.va:x}",
                    "provider": origin,
                    "scaffold": is_scaffold,
                }
            )
    missing = [pattern for idx, pattern in enumerate(selectors) if idx not in matched_selectors]
    report = {
        "items": items,
        "total": len(items),
        "scaffold_symbols": scaffold_count,
        "missing": missing,
    }
    if json_output:
        json_print(report)
    else:
        table = TerminalTable()
        table.add_column("Symbol")
        table.add_column("Provider")
        for item in items:
            table.add_row(untrusted_ident(item["symbol"]), untrusted_ident(item["provider"]))
        if items:
            console.print(table)
        else:
            console.print("The link map names no provider.")
        for pattern in missing:
            console.print(f"no symbol matches {pattern}", markup=False)
    if missing:
        raise typer.Exit(EXIT_MISMATCH)


# The loader resolves entry points without calling them. Windows still calls DllMain.
_WINE_LOADER = """\
#include <stdio.h>
#include <windows.h>
int main(int argc, char **argv)
{
    HMODULE library = LoadLibraryA("target.dll");
    int missing = 0;
    if (!library) {
        printf("LoadLibrary failed: %lu\\n", GetLastError());
        return 1;
    }
    for (int i = 1; i < argc; ++i) {
        FARPROC address = GetProcAddress(library, argv[i]);
        printf("%s %s\\n", address ? "resolved" : "missing", argv[i]);
        missing |= !address;
    }
    return missing;
}
"""


def wine_load(
    binary: Path = typer.Argument(..., help="DLL to load"),
    exports: list[str] = typer.Argument(..., help="Export names to resolve"),
    timeout: int = typer.Option(
        60, "--timeout", min=1, help="Timeout per compiler or Wine call, in seconds"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
) -> None:
    """Load a trusted PE DLL under Wine and resolve named exports."""
    try:
        info = load_binary(binary)
        compilers = {"x86_32": "i686-w64-mingw32-gcc", "x86_64": "x86_64-w64-mingw32-gcc"}
        if info.format != "pe" or info.arch not in compilers:
            raise ValueError("Wine load requires a 32-bit or 64-bit x86 PE DLL")
        compiler = compilers[info.arch]
        for tool in (compiler, "wine"):
            if not shutil.which(tool):
                raise ValueError(f"{tool} is not on PATH; install it to load a DLL")
        # The short relative DLL name works even for host paths Wine cannot open directly.
        with tempfile.TemporaryDirectory(prefix="rebrew-wine-load-") as directory:
            root = Path(directory)
            (root / "load.c").write_text(_WINE_LOADER, encoding="ascii", newline="")
            shutil.copyfile(binary, root / "target.dll")
            build = run_process_group(
                [compiler, "-o", "load.exe", "load.c"],
                cwd=root,
                timeout=timeout,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            if build.returncode:
                raise ValueError(f"loader build failed: {build.stderr.strip()}")
            env = {**process_env_snapshot(), "WINEDEBUG": "-all"}
            env.setdefault("WINEPREFIX", str(root / "wineprefix"))
            run = run_process_group(
                ["wine", "./load.exe", *exports],
                cwd=root,
                env=env,
                timeout=timeout,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        error_exit(str(exc), json_mode=json_output)
    lines = run.stdout.splitlines()
    resolved = {line.removeprefix("resolved ") for line in lines if line.startswith("resolved ")}
    missing = [name for name in exports if name not in resolved]
    if json_output:
        json_print(
            {
                "loaded": bool(resolved or any(line.startswith("missing ") for line in lines)),
                "resolved": [name for name in exports if name in resolved],
                "missing": missing,
                "detail": run.stdout.strip(),
            }
        )
    else:
        console.print(
            run.stdout.strip()
            or run.stderr.strip()
            or f"Wine exited {run.returncode} without a loader result",
            markup=False,
        )
    if run.returncode or missing:
        raise typer.Exit(EXIT_MISMATCH)
