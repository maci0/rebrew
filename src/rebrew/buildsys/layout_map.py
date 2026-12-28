"""Measure the reference binary's layout.

The manifest includes section geometry, the ``.text`` function-start
alignment histogram, inter-function gap classes, ``.reloc`` HIGHLOW
density per 4K page, IAT slot order, export rows, the Rich-header toolchain
guess, linker version and key header flags.

The default prints a human summary to stderr. ``--json`` emits the manifest.
``--output DIR`` also writes ``sections.txt``, ``gaps.txt``, ``iat.txt`` and
``exports.txt`` in the text style of the layout package (``#`` comment
headers and hex values). The usual destination is ``layout/<target>/text-map/``.

Usage:

    rebrew build layout-map --target game.dll
    rebrew build layout-map --target game.dll --output layout/game.dll/text-map/
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any
lazy from pathlib import Path

if TYPE_CHECKING:
    import lief

import typer

from rebrew.cli import TargetOption, console, error_exit, json_print, require_config
lazy from rebrew.catalog.loaders import cached_function_list
lazy from rebrew.catalog.registry import JumpTableProbe, RegistryEntry, build_function_registry
lazy from rebrew.config import ProjectConfig
lazy from rebrew.cu_map import classify_gap
lazy from rebrew.formats.binary_loader import (
    extract_bytes_at_va,
    load_binary,
    pe_section_names,
    section_at_va,
)
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.present import field_list
lazy from rebrew.utils import (
    TerminalTable,
    atomic_write_text,
    byte_size,
    counted,
    format_name,
    try_parse_int,
    untrusted_ident,
)

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew build layout-map  # Dump sections, gaps, IAT, and exports\n\n"
    "  # Write measurement text files into a directory\n"
    "  rebrew build layout-map --output output/layout/\n\n"
    "  rebrew build layout-map --target win16 --json\n"
)


app = typer.Typer(
    help="Dump reference-side layout measurements (sections, gaps, IAT, exports).",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)

log = logging.getLogger(__name__)

#: JSON manifest type.
Manifest = dict[str, Any]

#: Gap classes, in stable histogram order (cu_map's four plus the degenerate cases).
_GAP_CLASSES: tuple[str, ...] = (
    "padding",
    "jump_table",
    "small_nonpadding",
    "large_nonpadding",
    "overlap",
    "adjacent",
)

#: IMAGE_REL_BASED_HIGHLOW, the only relocation type the linker emits for
#: absolute 32-bit addresses in a 32-bit PE.
_RELOC_HIGHLOW = 3


# ---------------------------------------------------------------------------
# Binary access
# ---------------------------------------------------------------------------


def _lief_pe(path: Path) -> lief.PE.Binary | None:
    """The LIEF PE object for *path*, or ``None`` for non-PE binaries."""
    from rebrew.formats.binary_loader import lief

    try:
        parsed = lief.parse(str(path))
    except Exception as exc:
        # None means "no relocations" downstream, so a parse failure would
        # report a wrong layout rather than a failed one.
        log.warning("LIEF cannot parse %s: %s", path, exc)
        return None
    if isinstance(parsed, lief.PE.Binary):
        return parsed
    return None


def _lief_str(raw: str | bytes | None) -> str | None:
    """A LIEF name (``str`` or ``bytes``) as ``str``, or ``None`` when empty."""
    if raw is None:
        return None
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    return text or None


# ---------------------------------------------------------------------------
# Measurements
# ---------------------------------------------------------------------------


def _section_rows(info: BinaryInfo, pe: lief.PE.Binary | None) -> list[dict[str, Any]]:
    """Section geometry rows; characteristics come from the LIEF parse."""
    chars: dict[str, int] = {}
    if pe is not None:
        for sec in pe.sections:
            chars[pe_section_names(sec)[0]] = int(sec.characteristics)
    return [
        {
            "name": name,
            "va": sec.va,
            "virtual_size": sec.size,
            "raw_size": sec.raw_size,
            "file_offset": sec.file_offset,
            "characteristics": chars.get(name, 0),
        }
        for name, sec in info.sections.items()
    ]


def _catalog_vas(cfg: ProjectConfig) -> dict[int, RegistryEntry]:
    """Function VAs from the catalog registry (inventory + exports)."""
    funcs = cached_function_list(cfg)
    return build_function_registry(funcs, cfg, bin_path=cfg.target_binary)


def _text_functions(registry: dict[int, RegistryEntry], info: BinaryInfo) -> list[tuple[int, int]]:
    """``(va, canonical_size)`` for registry functions inside ``.text``."""
    lo = info.text_va
    hi = info.text_va + info.text_size if info.text_size > 0 else (1 << 64) - 1
    out: list[tuple[int, int]] = []
    out_append = out.append
    for va, entry in sorted(registry.items()):
        if not lo <= va < hi:
            continue
        if entry.get("is_thunk"):
            continue
        raw_sz = entry.get("canonical_size", 0)
        if type(raw_sz) is int:
            out_append((va, max(0, raw_sz)))
        else:
            parsed_size = try_parse_int(raw_sz)
            out_append((va, parsed_size if parsed_size is not None and parsed_size > 0 else 0))
    return out


def _alignment_histogram(vas: list[int]) -> dict[int, int]:
    """Count of function-start VAs per ``va % 16`` bucket."""
    hist = dict.fromkeys(range(16), 0)
    for va in vas:
        # A negative VA is corrupt, not aligned: Python ``-16 % 16 == 0``
        # would count it as a 16-aligned function start.
        if va >= 0:
            hist[va & 15] += 1
    return hist


def _fmt_gap_length(length: int) -> str:
    """Render a gap length as hex, keeping an overlap's sign outside the digits.

    ``f"{-32:x}"`` is ``"-20"``, which the ``0x`` prefix turns into the
    unreadable ``0x-20``; an overlap row is a real negative extent and has to
    say so.
    """
    return f"-0x{-length:x}" if length < 0 else f"0x{length:x}"


def _gap_rows(
    info: BinaryInfo, funcs: list[tuple[int, int]]
) -> tuple[dict[str, int], list[dict[str, Any]]]:
    """Classify every inter-function gap; sizeless entries carry no extent."""
    hist = dict.fromkeys(_GAP_CLASSES, 0)
    rows: list[dict[str, Any]] = []
    rows_append = rows.append

    text_va = info.text_va
    text_size = info.text_size
    arch = getattr(info, "arch", "") or "x86_32"
    endian = getattr(info, "endian", "") or ""

    import rebrew.formats.binary_loader as _bl
    from rebrew import cu_map as _cm

    use_fast_extract = extract_bytes_at_va is _bl.extract_bytes_at_va
    use_fast_classify = classify_gap is _cm.classify_gap
    sec = section_at_va(info, text_va) if use_fast_extract else None
    raw_data: bytes = b""
    raw_len = 0
    sec_va = 0
    sec_end = 0
    sec_file_off = 0
    sec_raw_size = 0
    if sec is not None:
        raw_data = info.data
        raw_len = len(raw_data)
        sec_va = sec.va
        sec_end = sec_va + (sec.size if sec.size > 0 else sec.raw_size)
        sec_file_off = sec.file_offset
        sec_raw_size = sec.raw_size
    jt_probe = JumpTableProbe(arch, endian) if use_fast_classify else None
    pad_strip = b"\xcc\x90"

    has_prev = False
    prev_va = 0
    prev_size = 0
    for next_va, next_size in funcs:
        if next_size <= 0:
            continue
        if not has_prev:
            prev_va = next_va
            prev_size = next_size
            has_prev = True
            continue
        start = prev_va + prev_size
        length = next_va - start
        prev_va = next_va
        prev_size = next_size
        if length < 0:
            cls = "overlap"
        elif length == 0:
            cls = "adjacent"
        else:
            data: bytes | None
            if sec is not None and sec_va <= start < sec_end:
                offset = start - sec_va
                avail = sec_raw_size - offset
                if avail <= 0:
                    data = b""
                else:
                    max_read = min(avail, length)
                    file_pos = sec_file_off + offset
                    if file_pos < 0 or file_pos + max_read > raw_len:
                        data = None
                    else:
                        data = raw_data[file_pos : file_pos + max_read]
            else:
                data = extract_bytes_at_va(info, start, length, trim_padding=False)
            if data is None:
                cls = "large_nonpadding"
            elif jt_probe is not None:
                if not data or not data.strip(pad_strip):
                    cls = "padding"
                elif jt_probe(data, text_va, text_size):
                    cls = "jump_table"
                elif len(data) <= 64:
                    cls = "small_nonpadding"
                else:
                    cls = "large_nonpadding"
            else:
                cls = classify_gap(data, text_va, text_size, arch=arch, endian=endian)
        hist[cls] += 1
        rows_append({"start": start, "end": next_va, "length": length, "class": cls})
    return hist, rows


def _reloc_pages(pe: lief.PE.Binary | None, image_base: int) -> tuple[list[dict[str, int]], int]:
    """HIGHLOW counts per 4K page (keyed by page RVA) plus the total."""
    counts: dict[int, int] = {}
    total = 0
    if pe is not None:
        highlow = _RELOC_HIGHLOW
        for block in pe.relocations:
            page_count = 0
            for entry in block.entries:
                if entry.type == highlow:
                    page_count += 1
            if page_count:
                page = int(block.virtual_address) & ~0xFFF
                counts[page] = counts.get(page, 0) + page_count
                total += page_count
    pages = [
        {
            "page_rva": rva,
            # HIGHLOW exists only on PE32; page_va stays in the 32-bit space.
            "page_va": (image_base + rva) & 0xFFFFFFFF,
            "highlow": count,
        }
        for rva, count in sorted(counts.items())
    ]
    return pages, total


def _iat_rows(pe: lief.PE.Binary | None, image_base: int) -> list[dict[str, Any]]:
    """IAT slots in descriptor order as ``dll`` / ``name`` / ``slot_va`` rows."""
    rows: list[dict[str, Any]] = []
    if pe is None:
        return rows
    for lib in pe.imports:
        dll = _lief_str(lib.name) or "?"
        for imp in lib.entries:
            name = _lief_str(imp.name)
            rows.append(
                {
                    "dll": dll,
                    "name": name,
                    "ordinal": int(imp.ordinal) if name is None else None,
                    # Full VA: a PE32+ image base (e.g. 0x140000000) must not
                    # be truncated to 32 bits the way HIGHLOW page_va is.
                    "slot_va": image_base + int(imp.iat_address),
                }
            )
    return rows


def _export_rows(pe: lief.PE.Binary | None, image_base: int) -> list[dict[str, Any]]:
    """Export directory rows as ``name`` / ``ordinal`` / ``va``."""
    rows: list[dict[str, Any]] = []
    if pe is None:
        return rows
    exp = pe.get_export()
    if exp is None:
        return rows
    for entry in exp.entries:
        rows.append(
            {
                "name": _lief_str(entry.name),
                "ordinal": int(entry.ordinal),
                # Same full-width VA as layout_meta.extract_layout exports.
                "va": image_base + int(entry.address),
            }
        )
    return rows


def _pe_header(pe: lief.PE.Binary | None) -> dict[str, Any]:
    """Linker version plus the key linker-stamped header flags (PE only)."""
    if pe is None:
        return {}
    oh = pe.optional_header
    return {
        "machine": int(pe.header.machine),
        "characteristics": int(pe.header.characteristics),
        # PE TimeDateStamp is a DWORD; mask so a signed binding's high-bit
        # stamp (post-2038) stays in the PE calendar range, same policy as
        # pe_info._pe_identity / _timestamp_iso.
        "timestamp": int(pe.header.time_date_stamps) & 0xFFFFFFFF,
        "checksum": int(oh.checksum),
        "linker_version": f"{int(oh.major_linker_version)}.{int(oh.minor_linker_version)}",
        "section_alignment": int(oh.section_alignment),
        "file_alignment": int(oh.file_alignment),
        "size_of_image": int(oh.sizeof_image),
        "subsystem": int(oh.subsystem),
        "dll_characteristics": int(oh.dll_characteristics),
    }


def _toolchain_row(path: Path) -> dict[str, Any]:
    """The Rich-header toolchain guess for *path*."""
    from rebrew.toolchain_detect import detect_toolchain  # deferred: ~6 ms of startup

    info = detect_toolchain(path)
    return {
        "family": info.family,
        "version_hint": info.version_hint,
        "confidence": info.confidence,
        "detected_by": info.detected_by,
        "suggested_profiles": list(info.suggested_profiles),
        "evidence": list(info.evidence),
    }


def build_manifest(cfg: ProjectConfig, info: BinaryInfo) -> Manifest:
    """Measure the reference binary and return the layout manifest."""
    pe = _lief_pe(info.path)
    funcs = _text_functions(_catalog_vas(cfg), info)
    align = _alignment_histogram([va for va, _ in funcs])
    gap_hist, gap_rows = _gap_rows(info, funcs)
    pages, total_highlow = _reloc_pages(pe, info.image_base)
    return {
        "target": cfg.target_name,
        "binary": str(cfg.target_binary),
        "format": info.format,
        "arch": info.arch,
        "image_base": info.image_base,
        "functions": len(funcs),
        "sections": _section_rows(info, pe),
        "alignment": {"histogram": align, "total": sum(align.values())},
        "gaps": {
            "histogram": gap_hist,
            "total": sum(gap_hist.values()),
            "rows": gap_rows,
        },
        "reloc_density": {"pages": pages, "total_highlow": total_highlow},
        "iat": _iat_rows(pe, info.image_base),
        "exports": _export_rows(pe, info.image_base),
        "toolchain": _toolchain_row(info.path),
        "pe_header": _pe_header(pe),
    }


# ---------------------------------------------------------------------------
# Text-map package (write mode)
# ---------------------------------------------------------------------------


def write_text_map(manifest: Manifest, out_dir: Path) -> list[str]:
    """Write ``sections.txt`` / ``gaps.txt`` / ``iat.txt`` / ``exports.txt``."""
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    target = manifest["target"]

    def _write(name: str, text: str) -> None:
        path = out_dir / name
        atomic_write_text(path, text)
        written.append(str(path))

    head = f"# {target} - {{what}}\n# generated by rebrew build layout-map; do not hand-edit\n"
    _write(
        "sections.txt",
        head.format(
            what="section table: 'name va virtual_size raw_size file_offset characteristics'"
        )
        + "".join(
            [
                f"{s['name']} 0x{s['va']:x} 0x{s['virtual_size']:x} "
                f"0x{s['raw_size']:x} 0x{s['file_offset']:x} 0x{s['characteristics']:08x}\n"
                for s in manifest["sections"]
            ]
        ),
    )
    gaps = manifest["gaps"]
    gap_lines = [
        f"0x{g['start']:x} 0x{g['end']:x} -0x{-ln:x} {g['class']}\n"
        if (ln := g["length"]) < 0
        else f"0x{g['start']:x} 0x{g['end']:x} 0x{ln:x} {g['class']}\n"
        for g in gaps["rows"]
    ]
    _write(
        "gaps.txt",
        head.format(what="inter-function gaps: 'start_va end_va length class'")
        + "# histogram: "
        + " ".join(f"{cls}={gaps['histogram'][cls]}" for cls in _GAP_CLASSES)
        + "\n"
        + "".join(gap_lines),
    )
    _write(
        "iat.txt",
        head.format(what="IAT slots in descriptor order: 'slot_va dll!symbol'")
        + "".join(
            [
                f"0x{s['slot_va']:x} {s['dll']}!{s['name'] if s['name'] else '#' + str(s['ordinal'])}\n"
                for s in manifest["iat"]
            ]
        ),
    )
    _write(
        "exports.txt",
        head.format(what="exports: 'name @ordinal va'")
        + "".join(
            [
                f"{e['name'] or 'ORDINAL_' + str(e['ordinal'])} @{e['ordinal']} 0x{e['va']:x}\n"
                for e in manifest["exports"]
            ]
        ),
    )
    return written


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _print_summary(manifest: Manifest) -> None:
    """Human summary of the manifest on stderr."""
    align = manifest["alignment"]
    gaps = manifest["gaps"]
    reloc = manifest["reloc_density"]
    toolchain = manifest["toolchain"]
    console.print(
        f"[bold]{untrusted_ident(manifest['target'])}[/bold]  {format_name(manifest['format'])}/{manifest['arch']}, "
        f"{counted(len(manifest['sections']), 'section')}, {counted(manifest['functions'], 'function')}"
    )
    table = TerminalTable()
    table.add_column("Section", justify="left")
    # Only a PE section carries characteristics.
    flagged = any(s["characteristics"] for s in manifest["sections"])
    table.add_column("VA", no_wrap=True)
    for col in ("Size", "Raw size", *(["Characteristics"] if flagged else [])):
        table.add_column(col, justify="right")
    for s in manifest["sections"]:
        table.add_row(
            untrusted_ident(s["name"]),
            f"0x{s['va']:08x}",
            byte_size(s["virtual_size"]),
            byte_size(s["raw_size"]),
            *([f"0x{s['characteristics']:08x}"] if flagged else []),
        )
    console.print(table)
    hist = align["histogram"]
    starts = ", ".join(f"{hist[rest]} at {rest}" for rest in (0, 4, 8, 12))
    gap_kinds = ", ".join(
        f"{gaps['histogram'][cls]} {cls.replace('_', ' ').replace('nonpadding', 'non-padding')}"
        for cls in _GAP_CLASSES
        if gaps["histogram"][cls]
    )
    toolchain_text = "not identified"
    if toolchain["family"] != "unknown":
        from rebrew.toolchain_detect import backend_display_name, compiler_name

        detected_by = toolchain["detected_by"]
        source = f", from {backend_display_name(detected_by)}" if detected_by else ""
        toolchain_text = (
            f"{compiler_name(toolchain['family'], toolchain['version_hint'])} "
            f"({toolchain['confidence']} confidence{source})"
        )
    fields = [
        ("Function starts mod 16", starts),
        ("Gaps", f"{gaps['total']:,}" + (f": {gap_kinds}" if gap_kinds else "")),
        (
            "HIGHLOW relocations",
            f"{reloc['total_highlow']:,} on {counted(len(reloc['pages']), 'page')}",
        ),
        ("IAT slots", f"{len(manifest['iat']):,}"),
        ("Exports", f"{len(manifest['exports']):,}"),
        ("Toolchain", untrusted_ident(toolchain_text)),
    ]
    header = manifest["pe_header"]
    if header:
        fields.append(
            (
                "PE header",
                (
                    f"linker {header['linker_version']}, machine 0x{header['machine']:x}, "
                    f"subsystem {header['subsystem']}, "
                    f"characteristics 0x{header['characteristics']:04x}"
                ),
            )
        )
    console.print()
    console.print(field_list(fields))


@app.callback(invoke_without_command=True)
def main(
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write text-map files (sections.txt, gaps.txt, iat.txt, exports.txt) into DIR",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Dump reference-side layout measurements for the target binary."""
    cfg = require_config(target=target, json_mode=json_output)
    if not cfg.target_binary.exists():
        error_exit(f"binary not found: {cfg.target_binary}", json_mode=json_output)
    try:
        info = load_binary(cfg.target_binary)
    except (FileNotFoundError, ValueError) as exc:
        error_exit(f"cannot parse {cfg.target_binary}: {exc}", json_mode=json_output)
    manifest = build_manifest(cfg, info)
    written: list[str] = []
    if output is not None:
        written = write_text_map(manifest, output)
        manifest["written"] = written
    if json_output:
        json_print(manifest)
        return
    _print_summary(manifest)
    for w in written:
        console.print(f"  wrote {w}")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
