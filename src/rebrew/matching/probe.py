"""probe.py — measure ONE function after editing its source.

Edit the source, re-run, compare: the fast read-only measurement a source
or flag probe needs.  For *why* two functions differ, use ``rebrew
diagnose near``; for *where length drifts*, ``rebrew diagnose gap``.

Unlike ``rebrew test`` this never writes STATUS metadata — it is the
no-side-effect ruler.  Reports the strict masked match, the generous
reloc count (``matched-reloc``, which accepts either side's relocation),
the aligned instruction count (the gradient to climb on large
functions), and the COMDAT span vs trimmed code length (two different
rulers — never compare them across tools).

Generalized from guild-rebrew's ``scripts/probe_function.py`` (MSVC6/x86-32
campaign).  Arch-neutral: compile/extract/compare go through the project's
configured toolchain and format handlers.
"""

from __future__ import annotations

lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import CFLAGS_HELP, SIZE_HELP, SOURCE_HELP, TargetOption
lazy from rebrew.cli import (
    console,
    error_exit,
    json_print,
    require_config,
    require_positive_size,
    select_annotation,
)
lazy from rebrew.compiler.compile import compile_to_obj
lazy from rebrew.formats.binary_loader import extract_raw_bytes, load_binary
lazy from rebrew.present import field_list
lazy from rebrew.utils import byte_size, floor_pct, untrusted_ident

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  # Measure one function, write no metadata\n"
    "  rebrew diagnose probe src/game_dll/my_func.c\n\n"
    "  # Override VA and size\n"
    "  rebrew diagnose probe f.c --va 0x10009310 --size 42\n\n"
    '  rebrew diagnose probe f.c --cflags "/O1 /Gd" --json\n'
)


app = typer.Typer(
    help="Measure one function against the reference without writing metadata.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


def matched_reloc_count(ref_raw: bytes, cand: bytes, relocs: set[int], size: int) -> int:
    """Bytes where either side's relocation suffices (the historical count).

    Bounded by the overlap of *size*, *cand* and *ref_raw*: an annotation
    whose SIZE runs past the target section's raw bytes (into the BSS tail)
    or past EOF yields a short *ref_raw*, and indexing it at the candidate's
    offsets raised ``IndexError`` instead of reporting the overlap that does
    exist.

    Equal bytes are the zero bytes of the XOR, counted in C words; reloc
    positions that differ still count, so the XOR total gains back the
    differing reloc slots. Relocs outside ``[0, limit)`` are ignored, as
    the per-byte walk ignored them.
    """
    limit = min(size, len(cand), len(ref_raw))
    if limit <= 0:
        return 0
    ref_slice = ref_raw[:limit]
    cand_slice = cand[:limit]
    if ref_slice == cand_slice:
        return limit
    xor = int.from_bytes(ref_slice, "little") ^ int.from_bytes(cand_slice, "little")
    equal = xor.to_bytes(limit, "little").count(0)
    if not relocs:
        return equal
    differing_relocs = 0
    for i in relocs:
        if 0 <= i < limit and ref_slice[i] != cand_slice[i]:
            differing_relocs += 1
    return equal + differing_relocs


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(..., help=SOURCE_HELP),
    va: str | None = typer.Option(None, "--va", help="Target VA in hex (default: from metadata)"),
    size: int | None = typer.Option(None, "--size", help=SIZE_HELP),
    cflags: str | None = typer.Option(None, "--cflags", help=CFLAGS_HELP),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Compile SOURCE and report matched/aligned against the reference bytes."""
    cfg = require_config(target=target, json_mode=json_output)
    path, sel, va_int = select_annotation(cfg, source, va, json_mode=json_output)
    size_val = size or sel.size
    sym = sel.symbol
    if va_int is None or not size_val or not sym:
        error_exit(
            "Need symbol, VA and SIZE (from the annotation or --va/--size)", json_mode=json_output
        )
    size_val = require_positive_size(size_val, json_mode=json_output)

    from rebrew.binary.analysis import disasm_insns
    from rebrew.compare.coff_reloc import (
        CatalogScanError,
        build_iat_region,
        build_name_to_va,
        smart_reloc_compare,
    )
    from rebrew.compare.near_analysis import align_and_classify
    from rebrew.compiler.overrides import resolve_compile_overrides
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    load_binary(cfg.target_binary)
    try:
        name_to_va = build_name_to_va(cfg)
    except CatalogScanError as exc:
        error_exit(f"Catalog scan failed: {exc}", json_mode=json_output)
    ref_raw = extract_raw_bytes(cfg.target_binary, va_int, size_val)

    # Same fallback chain as test, verify, and diagnose near so module presets
    # and library overrides cannot make probe disagree with those tools.
    toolchain_name, cflags_str = resolve_compile_overrides(
        cfg, path.resolve().parent, sel.toolchain, cflags or sel.cflags or None, sel.module
    )
    flags = cflags_str.split()
    workdir = Path(cfg.root) / ".rebrew" / "probe"
    workdir.mkdir(parents=True, exist_ok=True)
    obj_path, err = compile_to_obj(
        cfg, path, flags, workdir, use_cache=False, toolchain=toolchain_name
    )
    if obj_path is None:
        error_exit(f"Compile failed: {err}", json_mode=json_output)

    obj_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, sym)
    if obj_bytes is None:
        error_exit(f"EXTRACT_ERROR: Symbol '{sym}' not found in .obj", json_mode=json_output)
    coff_relocs = full_relocs if full_relocs else reloc_dict

    n = size_val
    cb = obj_bytes[:n]
    # Strict: both sides relocate or neither does and bytes agree.
    # Generous (matched-reloc): either side's reloc suffices; historical.
    _, strict_count, _, valid, _ = smart_reloc_compare(
        cb,
        ref_raw[: len(cb)],
        coff_relocs,
        name_to_va=name_to_va,
        section_va=va_int,
        iat_region=build_iat_region(cfg),
    )
    obj_rels = set(valid)
    # Typed records can describe fields narrower or wider than a pointer.
    ptr_size = getattr(cfg, "pointer_size", 4) or 4
    if not isinstance(ptr_size, int) or isinstance(ptr_size, bool) or ptr_size < 1:
        ptr_size = 4
    widths = {record.offset: record.width for record in full_relocs if record.width}
    relocated_bytes = {offset + i for offset in valid for i in range(widths.get(offset, ptr_size))}
    generous = matched_reloc_count(ref_raw, cb, relocated_bytes, n)

    ref_insns = disasm_insns(ref_raw, va_int, cfg.capstone_arch, cfg.capstone_mode)
    obj_insns = disasm_insns(cb, va_int, cfg.capstone_arch, cfg.capstone_mode)
    counts, _ = align_and_classify(ref_insns, obj_insns, obj_rels)
    aligned = counts.get("match", 0)
    total_cls = sum(counts.values()) or 1

    span = len(obj_bytes)
    code_len = len(cb.rstrip(b"\x90"))

    payload: dict[str, Any] = {
        "va": hex(va_int),
        "symbol": sym,
        "size": size_val,
        "matched": strict_count,
        "matched_reloc": generous,
        "total": n,
        "percent": floor_pct(strict_count, n),
        "reference_insns": len(ref_insns),
        "compiled_insns": len(obj_insns),
        # align_and_classify reports BYTES per category, not instructions:
        # a 12-instruction function of 42 matching bytes reports 42.
        "aligned_bytes": aligned,
        "aligned_bytes_total": total_cls,
        "comdat_span": span,
        "code_len": code_len,
        "object": obj_path,
    }
    if json_output:
        json_print(payload)
        return
    console.print(f"[bold]0x{va_int:08x}  {byte_size(size_val)}[/bold]")
    console.print(
        field_list(
            (
                ("Same bytes", f"{strict_count:,} of {n:,} ({payload['percent']:.1f}%)"),
                ("Without relocations", f"{generous:,} of {n:,}"),
                (
                    "Aligned bytes",
                    f"{aligned:,} of {total_cls:,} ({floor_pct(aligned, total_cls):.1f}%)",
                ),
                ("Instructions", f"{len(obj_insns):,} built, {len(ref_insns):,} in the target"),
                (
                    "COMDAT span",
                    byte_size(span)
                    + (f", {byte_size(code_len)} of it code" if code_len != span else ""),
                ),
                ("Object", untrusted_ident(obj_path)),
            )
        )
    )


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
