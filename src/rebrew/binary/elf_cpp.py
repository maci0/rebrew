"""rebrew binary elf-cpp — extract C++, Qt 4, TU, and DWARF metadata from ELF binaries.

Provides five subcommands over unstripped (or partially DWARF-annotated) ELF
targets:

- ``summary`` — Combined inventory of ``STT_FILE`` TUs, Itanium ABI classes,
  Qt 4 ``QMetaObject``s, and DWARF ``.debug_info``.
- ``tus`` — ``STT_FILE`` translation-unit coverage map (with ARM/AArch64
  mapping-symbol and DWARF attribution for global/weak symbols) and optional
  format-3 ``.cpp`` skeleton scaffolding.
- ``classes`` — Itanium C++ ABI RTTI (``_ZTI*``), vtables (``_ZTV*``),
  demangled ``.symtab`` methods, and optional ``.h`` class header scaffolding.
- ``qt-meta`` — Qt 4 ``QMetaObject`` (``*16staticMetaObjectE``) decoder.
- ``dwarf`` — DWARF ``.debug_info`` struct and function extractor with optional
  C header emission.
"""

from __future__ import annotations

from dataclasses import asdict
lazy from pathlib import Path

import typer
lazy from elftools.common.exceptions import DWARFError, ELFError

lazy from rebrew.cli import console, error_exit, json_print, untrusted_ident
lazy from rebrew.config import load_config
lazy from rebrew.formats.elf_cpp import (
    DwarfInfo,
    ELFImage,
    emit_class_headers,
    emit_dwarf_header,
    emit_tu_skeletons,
    extract_classes,
    extract_dwarf,
    extract_qt4_metaobjects,
    extract_tus,
)
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.utils import TerminalTable, byte_size, counted

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # High-level inventory of the active project's ELF target\n"
    "  rebrew binary elf-cpp summary\n\n"
    "  # Top 20 remaining translation units by unmatched bytes\n"
    "  rebrew binary elf-cpp tus --top 20\n\n"
    "  # Inspect RTTI, vtable slots, and scaffold class headers\n"
    "  rebrew binary elf-cpp classes --class '^MainWindow$' --emit-headers hdrs\n\n"
    "  # Decode Qt 4 QMetaObject signals/slots/properties/enums\n"
    "  rebrew binary elf-cpp qt-meta --class '^MainWindow$'\n\n"
    "  # Extract DWARF struct layouts into a C header\n"
    "  rebrew binary elf-cpp dwarf --emit-header include/dwarf_types.h\n"
)

app = typer.Typer(
    help="Extract C++ RTTI, vtables, Qt 4 QMetaObject, STT_FILE TUs, and DWARF metadata from ELF binaries.",
    epilog=_EPILOG,
)


def _resolve_elf_and_statuses(
    binary: str | None,
    target: str | None,
    json_output: bool,
) -> tuple[Path, dict[int, str], str]:
    """Resolve ELF binary path, optional Rebrew VA->status map, and module name."""
    statuses: dict[int, str] = {}
    module_name = ""
    bin_path: Path | None = Path(binary) if binary else None

    try:
        cfg = load_config(target=target)
    except FileNotFoundError:
        cfg = None  # standalone: no project, the binary argument is required

    if cfg is not None:
        module_name = cfg.module or ""
        if bin_path is None and cfg.target_binary is not None:
            bin_path = cfg.target_binary
        meta = load_metadata(cfg.metadata_dir, deepcopy=False)
        for (mod, va), entry in meta.items():
            if module_name and mod and mod != module_name:
                continue
            status = entry.get("status")
            if isinstance(status, str):
                statuses[va] = status

    if bin_path is None:
        error_exit(
            "no ELF binary specified and no active Rebrew project target found",
            json_mode=json_output,
        )
    if not bin_path.is_file():
        error_exit(f"ELF binary not found: {bin_path}", json_mode=json_output)
    return bin_path, statuses, module_name


def _open_elf(bin_path: Path, json_output: bool) -> ELFImage:
    try:
        return ELFImage(bin_path)
    except Exception as exc:
        error_exit(f"failed to parse ELF binary {bin_path}: {exc}", json_mode=json_output)


def _read_dwarf(bin_path: Path, img: ELFImage, json_output: bool) -> DwarfInfo:
    try:
        return extract_dwarf(bin_path, is_arm=img.is_arm)
    except (DWARFError, ELFError) as exc:
        error_exit(f"failed to parse DWARF in {bin_path}: {exc}", json_mode=json_output)


def _dwarf_tu_map(dw: DwarfInfo) -> dict[int, str]:
    return {fn.low_pc: fn.cu_file for fn in dw.functions if fn.low_pc and fn.cu_file}


@app.command(
    "summary",
    epilog="[bold]Examples:[/bold]\n\n  rebrew binary elf-cpp summary original/firmwareExe --json",
)
def summary(
    binary: str | None = typer.Argument(
        None,
        help="Path to the ELF binary (defaults to the active project target)",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None, "--target", "-t", help="Target name from rebrew-project.toml"
    ),
) -> None:
    """Show a combined summary of TUs, C++ classes, Qt 4 QMetaObjects, and DWARF info."""
    bin_path, statuses, _ = _resolve_elf_and_statuses(binary, target, json_output)
    img = _open_elf(bin_path, json_output)
    dw = _read_dwarf(bin_path, img, json_output)
    tus = extract_tus(img, statuses, demangle=False, dwarf_func_tu_map=_dwarf_tu_map(dw))
    classes = extract_classes(img)
    qt_metas = extract_qt4_metaobjects(img)

    total_funcs = sum(len(t.functions) for t in tus)
    matched_funcs = sum(t.matched_count for t in tus)
    out = {
        "elf": str(bin_path),
        "tus": len(tus),
        "functions": total_funcs,
        "matched_functions": matched_funcs,
        "classes": len(classes),
        "vtables": sum(1 for c in classes if c.vtable_va),
        "rtti": sum(1 for c in classes if c.rtti_va),
        "qt4_metaobjects": len(qt_metas),
        "qt4_signals": sum(sum(1 for m in q.methods if m.kind == "signal") for q in qt_metas),
        "qt4_slots": sum(sum(1 for m in q.methods if m.kind == "slot") for q in qt_metas),
        "dwarf_cus": len(dw.cus),
        "dwarf_structs": len(dw.structs),
        "dwarf_functions": len(dw.functions),
    }
    if json_output:
        json_print(out)
        return
    console.print(f"[bold]{untrusted_ident(bin_path.name)}[/bold]")
    table = TerminalTable()
    table.add_column("Source")
    table.add_column("Found", justify="right")
    table.add_column("Contents", ratio=1)
    table.add_row(
        "Source files (STT_FILE)",
        f"{out['tus']:,}",
        f"{counted(out['functions'], 'function')}, {out['matched_functions']:,} matched",
    )
    table.add_row(
        "C++ classes",
        f"{out['classes']:,}",
        f"{out['rtti']:,} with RTTI (_ZTI), {counted(out['vtables'], 'vtable')} (_ZTV)",
    )
    table.add_row(
        "Qt 4 meta objects",
        f"{out['qt4_metaobjects']:,}",
        f"{counted(out['qt4_signals'], 'signal')}, {counted(out['qt4_slots'], 'slot')}",
    )
    table.add_row(
        "DWARF compile units",
        f"{out['dwarf_cus']:,}",
        f"{counted(out['dwarf_structs'], 'struct')}, {counted(out['dwarf_functions'], 'function')}",
    )
    console.print(table)


@app.command(
    "tus",
    epilog="[bold]Examples:[/bold]\n\n  rebrew binary elf-cpp tus --top 20 --emit-skeletons skeletons/",
)
def tus_cmd(
    binary: str | None = typer.Argument(
        None,
        help="Path to the ELF binary (defaults to the active project target)",
    ),
    file_filter: str | None = typer.Option(None, "--filter", help="Regex filter on STT_FILE path"),
    top: int = typer.Option(30, "--top", help="Show top N TUs by remaining bytes (0 = all)"),
    emit_skeletons: Path | None = typer.Option(
        None, "--emit-skeletons", help="Directory to write per-TU format-3 .cpp skeletons"
    ),
    module: str | None = typer.Option(
        None, "--module", help="Module prefix for emitted // ADDRESS: comments"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None, "--target", "-t", help="Target name from rebrew-project.toml"
    ),
) -> None:
    """Group functions by STT_FILE translation unit and optionally scaffold .cpp stubs."""
    bin_path, statuses, proj_mod = _resolve_elf_and_statuses(binary, target, json_output)
    img = _open_elf(bin_path, json_output)
    dw = _read_dwarf(bin_path, img, json_output)
    tus = extract_tus(
        img,
        statuses,
        file_filter=file_filter,
        demangle=bool(emit_skeletons or json_output),
        dwarf_func_tu_map=_dwarf_tu_map(dw),
    )
    tus.sort(key=lambda t: -(t.total_bytes - t.matched_bytes))
    show = tus[:top] if top > 0 else tus

    written = 0
    if emit_skeletons is not None:
        written = emit_tu_skeletons(tus, emit_skeletons, module=module or proj_mod)
        if not json_output:
            console.print(
                f"Wrote {counted(written, 'TU skeleton file')} to {untrusted_ident(str(emit_skeletons))}"
            )

    if json_output:
        json_print(
            [
                {
                    "file": t.file,
                    "total_funcs": len(t.functions),
                    "matched_funcs": t.matched_count,
                    "total_bytes": t.total_bytes,
                    "matched_bytes": t.matched_bytes,
                    "functions": [asdict(f) for f in t.functions],
                }
                for t in show
            ]
        )
        return

    console.print(f"{'Matched':>11}  {'Rem Bytes':>10}  {'Tot Bytes':>10}  STT_FILE")
    console.print("-" * 78)
    for t in show:
        rem = t.total_bytes - t.matched_bytes
        console.print(
            f"{t.matched_count:5d}/{len(t.functions):<5d}  {rem:10,d}  {t.total_bytes:10,d}  {untrusted_ident(t.file)}"
        )


@app.command(
    "classes",
    epilog="[bold]Examples:[/bold]\n\n  rebrew binary elf-cpp classes --class '^MainWindow$' --emit-headers hdrs",
)
def classes_cmd(
    binary: str | None = typer.Argument(
        None,
        help="Path to the ELF binary (defaults to the active project target)",
    ),
    class_filter: str | None = typer.Option(
        None, "--class", help="Regex filter on demangled class name"
    ),
    top: int = typer.Option(
        30, "--top", help="Show top N classes when --class is omitted (0 = all)"
    ),
    emit_headers: Path | None = typer.Option(
        None, "--emit-headers", help="Directory to write scaffolded C++ .h class headers"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None, "--target", "-t", help="Target name from rebrew-project.toml"
    ),
) -> None:
    """Extract Itanium C++ ABI RTTI inheritance, vtables, and class methods."""
    bin_path, _, _ = _resolve_elf_and_statuses(binary, target, json_output)
    img = _open_elf(bin_path, json_output)
    classes = extract_classes(img, class_filter=class_filter)

    if emit_headers is not None:
        qt_map = {m.class_name: m for m in extract_qt4_metaobjects(img, class_filter=class_filter)}
        written = emit_class_headers(classes, emit_headers, qt_metas=qt_map)
        if not json_output:
            console.print(
                f"Wrote {counted(written, 'C++ header scaffold')} to {untrusted_ident(str(emit_headers))}"
            )

    if json_output:
        json_print([asdict(c) for c in classes])
        return

    show = classes[:top] if (not class_filter and top > 0) else classes
    for c in show:
        bases = (
            ", ".join(
                f"{'virtual ' if b.is_virtual else ''}{b.name}(+0x{b.offset:x})" for b in c.bases
            )
            or "(none)"
        )
        console.print(
            f"class {untrusted_ident(c.name)}  [bases: {untrusted_ident(bases)}]  "
            f"rtti=0x{c.rtti_va:08x} vtable=0x{c.vtable_va:08x} "
            f"({len(c.vtable_slots)} slots, {len(c.methods)} methods)"
        )
        if class_filter:
            for sl in c.vtable_slots:
                console.print(
                    f"  vtable[{sl.index:2d}] @ 0x{sl.target_va:08x}: {untrusted_ident(sl.demangled)}"
                )


@app.command(
    "qt-meta",
    epilog="[bold]Examples:[/bold]\n\n  rebrew binary elf-cpp qt-meta --class '^MainWindow$' --json",
)
def qt_meta_cmd(
    binary: str | None = typer.Argument(
        None,
        help="Path to the ELF binary (defaults to the active project target)",
    ),
    class_filter: str | None = typer.Option(None, "--class", help="Regex filter on Qt class name"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None, "--target", "-t", help="Target name from rebrew-project.toml"
    ),
) -> None:
    """Decode Qt 4 QMetaObject tables (signals, slots, properties, enums)."""
    bin_path, _, _ = _resolve_elf_and_statuses(binary, target, json_output)
    img = _open_elf(bin_path, json_output)
    metas = extract_qt4_metaobjects(img, class_filter=class_filter)

    if json_output:
        json_print([asdict(m) for m in metas])
        return

    for m in metas:
        sigs = [x for x in m.methods if x.kind == "signal"]
        slots = [x for x in m.methods if x.kind == "slot"]
        console.print(
            f"{untrusted_ident(m.class_name)} : {untrusted_ident(m.super_class or '<root>')}  "
            f"(rev={m.revision}, {len(sigs)} signals, {len(slots)} slots, "
            f"{len(m.properties)} props, {len(m.enums)} enums)"
        )
        if class_filter:
            for s in sigs:
                console.print(f"  signal: {untrusted_ident(s.signature)}")
            for s in slots:
                console.print(f"  slot  : {untrusted_ident(s.signature)}")
            for p in m.properties:
                console.print(f"  prop  : {untrusted_ident(p.type_name)} {untrusted_ident(p.name)}")
            for e in m.enums:
                vals = ", ".join(f"{k}={v}" for k, v in e.values[:8])
                console.print(f"  enum  : {untrusted_ident(e.name)} {{ {untrusted_ident(vals)} }}")


@app.command(
    "dwarf",
    epilog="[bold]Examples:[/bold]\n\n  rebrew binary elf-cpp dwarf --emit-header include/dwarf_types.h",
)
def dwarf_cmd(
    binary: str | None = typer.Argument(
        None,
        help="Path to the ELF binary (defaults to the active project target)",
    ),
    emit_header: Path | None = typer.Option(
        None, "--emit-header", help="Path to write extracted DWARF C struct header"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = typer.Option(
        None, "--target", "-t", help="Target name from rebrew-project.toml"
    ),
) -> None:
    """Extract DWARF .debug_info compile units, struct layouts, and function ranges."""
    bin_path, _, _ = _resolve_elf_and_statuses(binary, target, json_output)
    img = _open_elf(bin_path, json_output)
    dw = _read_dwarf(bin_path, img, json_output)

    if emit_header is not None:
        count = emit_dwarf_header(dw, emit_header)
        if not json_output:
            console.print(
                f"Wrote {counted(count, 'DWARF struct')} to {untrusted_ident(str(emit_header))}"
            )

    if json_output:
        json_print(
            {
                "has_dwarf": dw.has_dwarf,
                "cus": dw.cus,
                "structs": [asdict(s) for s in dw.structs],
                "functions": [asdict(f) for f in dw.functions],
            }
        )
        return

    console.print(
        f"DWARF: {counted(len(dw.cus), 'compile unit')}, {counted(len(dw.structs), 'struct')}, "
        f"{counted(len(dw.functions), 'function')}"
    )
    for st in dw.structs[:20]:
        console.print(
            f"  struct {untrusted_ident(st.name)} ({byte_size(st.byte_size)}, {counted(len(st.fields), 'field')})"
        )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_cli

    run_cli(app)


if __name__ == "__main__":
    main_entry()
