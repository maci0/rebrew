"""near_diag.py — the ``rebrew diagnose near`` command.

Compiles the C source, extracts the target bytes, and hands the pair to
:mod:`rebrew.compare.near_analysis`, which classifies the delta.  This module owns the
CLI surface: argument parsing, the Rich output, BLOCKER metadata writes, and
``--catalog``.  The analysis itself lives in the library so the GA engine and
``probe`` can reach it without importing a command.
"""

from __future__ import annotations

lazy import re
lazy from pathlib import Path
lazy from typing import Any

import typer
lazy from rich.console import Console

from rebrew.cli import (
    SIZE_HELP,
    SOURCE_HELP,
    TargetOption,
    all_items_option,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
)
lazy from rebrew.binary.analysis import DEFAULT_CS_ARCH, DEFAULT_CS_MODE
lazy from rebrew.compare.near_analysis import (
    analyze,
    blocker_text,
    catalog_markdown,
    first_sentence,
)
lazy from rebrew.metadata.bindings import find_source_binding_by_symbol
lazy from rebrew.utils import (
    TerminalTable,
    counted,
    error_text,
    resolved_path,
    truncate_text,
    untrusted_ident,
)
lazy from rebrew.workspace.status import NEAR_MATCH_CANDIDATE_STATUSES

_HEX_VA_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")


class _DiagnoseError(RuntimeError):
    """Raised when a single function cannot be diagnosed (extract/compile/parse)."""


def _diagnose_one(
    cfg: Any,
    source_path: Path,
    ann: Any,
    va_int: int,
    size_val: int,
    fix_blocker: bool,
    dry_run: bool = False,
    name_to_va: dict[str, int] | None = None,
    pending: list[dict[str, Any]] | None = None,
    *,
    iat_region: frozenset[int] | None = None,
    explain_defs: bool = False,
    function_entries: dict[tuple[str, int], dict[str, Any]] | None = None,
    batch_workdir: Path | None = None,
    compiled_objs: dict[tuple[Path, str | None, str], str] | None = None,
) -> dict[str, Any]:
    """Compile and classify ONE function; returns the analysis result.

    *name_to_va* is the ``build_name_to_va`` map; batch mode builds it once
    and passes it in, since building it rescans every source.

    *iat_region* is the ``build_iat_region`` set; batch mode builds it once
    too. Each call otherwise re-stats the binary for the cache key even when
    the memo hits.

    *function_entries* is the preloaded ``load_metadata`` table; batch mode
    passes the same map it already used for bindings so a GA_CEILING check
    does not call ``get_entry`` (and re-touch the store) per candidate.

    When *pending* is given, a BLOCKER verdict appends one STATUS update
    carrying the blocker field instead of writing the store; the caller
    flushes them in one read-modify-write, so a batch pass does not pay two
    full store rewrites per function.

    When *batch_workdir* and *compiled_objs* are given (batch mode), successful
    compilations are reused across candidate functions that share the same
    ``(source_path, toolchain, cflags)`` translation unit without creating a
    fresh temp directory per function.

    The result dict gains a ``blocker_written`` key (bool).  Raises
    :class:`_DiagnoseError` when the target bytes cannot be extracted or the
    source does not compile — single mode turns that into an error_exit,
    batch mode records it per-function and keeps going.
    """

    from rebrew.compare.coff_reloc import build_iat_region, build_name_to_va, smart_reloc_compare
    from rebrew.compiler.compile import compile_to_obj
    from rebrew.compiler.overrides import resolve_compile_overrides_cached
    from rebrew.formats.binary_loader import extract_raw_bytes
    from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

    target_bytes = extract_raw_bytes(cfg.target_binary, va_int, size_val)
    if not target_bytes:
        raise _DiagnoseError(f"Failed to extract target bytes at 0x{va_int:08x}")

    toolchain, cflags = resolve_compile_overrides_cached(
        cfg,
        resolved_path(Path(source_path)).parent,
        getattr(ann, "toolchain", ""),
        getattr(ann, "cflags", ""),
        getattr(ann, "module", ""),
    )
    symbol = ann.symbol or ""
    if batch_workdir is not None and compiled_objs is not None:
        obj_key = (source_path, toolchain, cflags)
        obj_path: str | None = compiled_objs.get(obj_key)
        if obj_path is None:
            tu_dir = batch_workdir / f"tu_{len(compiled_objs)}"
            tu_dir.mkdir(exist_ok=True)
            obj_path, err = compile_to_obj(
                cfg, source_path, cflags.split(), tu_dir, toolchain=toolchain
            )
            if obj_path is None:
                raise _DiagnoseError(f"Compile error: {err}")
            compiled_objs[obj_key] = obj_path
        compiled_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, symbol)
        if compiled_bytes is None:
            raise _DiagnoseError(f"Symbol '{symbol or '(none)'}' not found in compiled .obj")
    else:
        from rebrew.compiler.temp_dirs import writable_temp_dir

        workdir = writable_temp_dir("rebrew_near_diag_")
        try:
            obj_path, err = compile_to_obj(
                cfg, source_path, cflags.split(), workdir, toolchain=toolchain
            )
            if obj_path is None:
                raise _DiagnoseError(f"Compile error: {err}")
            compiled_bytes, reloc_dict, full_relocs = parse_obj_symbol_and_relocs(obj_path, symbol)
            if compiled_bytes is None:
                raise _DiagnoseError(f"Symbol '{symbol or '(none)'}' not found in compiled .obj")
        finally:
            from rebrew.compiler.temp_dirs import remove_temp_dir

            try:
                remove_temp_dir(workdir)
            except OSError as exc:
                console.print(
                    f"[yellow]warning:[/yellow] could not remove temp dir {workdir} "
                    f"(leaving for stale sweep): {error_text(str(exc))}"
                )

    # Mask ONLY reloc sites passing the DIR32/REL32 validation `rebrew test` /
    # `rebrew verify` apply: an invalid reloc (wrong call target or global
    # address) is a REAL byte delta, and a blanket mask could hide others.
    reloc_offsets: set[int] = set()
    coff_relocs = full_relocs if full_relocs else reloc_dict
    if coff_relocs:
        if name_to_va is None:
            name_to_va = build_name_to_va(cfg)
        if iat_region is None:
            iat_region = build_iat_region(cfg)
        cmp_obj = compiled_bytes
        cmp_tgt = target_bytes
        if len(cmp_obj) > len(cmp_tgt):
            cmp_obj = cmp_obj[: len(cmp_tgt)]
        else:
            cmp_tgt = cmp_tgt[: len(cmp_obj)]
        if cmp_obj:
            _matched, _mc, _tot, valid_relocs, _invalid = smart_reloc_compare(
                cmp_obj,
                cmp_tgt,
                coff_relocs,
                name_to_va=name_to_va,
                section_va=va_int,
                iat_region=iat_region,
            )
            reloc_offsets = set(valid_relocs)

    result = analyze(
        target_bytes,
        compiled_bytes,
        reloc_offsets,
        va_int,
        cs_arch=getattr(cfg, "capstone_arch", DEFAULT_CS_ARCH),
        cs_mode=getattr(cfg, "capstone_mode", DEFAULT_CS_MODE),
        explain_defs=explain_defs,
    )
    blocker_written = False
    if fix_blocker and not result["verdict"].startswith("MATCH"):
        from rebrew.metadata.document import nfc_module
        from rebrew.metadata.functions import (
            GA_CEILING_PREFIX,
            get_entry,
            update_field,
            update_source_status,
        )

        # Batch already holds the slim metadata table; look the blocker up
        # there instead of get_entry (which re-enters load_metadata) once per
        # candidate. Single-function mode still uses get_entry so tests that
        # mock only that helper keep working.
        if function_entries is not None:
            existing_blocker = (function_entries.get((nfc_module(ann.module), va_int)) or {}).get(
                "blocker", ""
            ) or ""
        else:
            existing_blocker = (get_entry(cfg.metadata_dir, va_int, ann.module) or {}).get(
                "blocker", ""
            ) or ""
        if existing_blocker.startswith(GA_CEILING_PREFIX):
            # GA_CEILING is terminal (register- or encoding-only delta, not
            # reproducible from C, written when the GA exhausted). Replacing it
            # would silently reopen the GA loop; keep it and say so.
            result["blocker_skipped_ceiling"] = True
        elif dry_run:
            blocker_written = True  # would write, but --dry-run skips it
        elif pending is not None:
            # BLOCKER and implied NEAR_MATCHING in one update: one store write.
            pending.append(
                {
                    "module": ann.module,
                    "va": va_int,
                    "new_status": "NEAR_MATCHING",
                    "clear_blockers": False,
                    "updated_by": "near-diag",
                    "fields": {"blocker": blocker_text(result)},
                }
            )
            blocker_written = True
        else:
            update_field(
                cfg.metadata_dir,
                va_int,
                "blocker",
                blocker_text(result),
                module=ann.module,
                updated_by="near-diag",
            )
            # A blocker implies NEAR_MATCHING, so status counts it as
            # documented, not a bare STUB.
            update_source_status(
                cfg.metadata_dir, "NEAR_MATCHING", ann.module, va_int, clear_blockers=False
            )
            blocker_written = True
    result["blocker_written"] = blocker_written
    return result


def _print_first_mismatch(
    console: Console, first: dict[str, Any] | None, indent: str = "  "
) -> None:
    """Render the decisive first-mismatch diagnosis (dtk ``dol diff`` style).

    The earliest differing instruction is the one to look at first — the
    category it carries is usually the dominant one, and fixing it often
    fixes the whole function.
    """
    if not first:
        return
    offset = f"0x{first['offset']:08x}"
    cat = first["category"]
    if not first["target"]:
        console.print(
            f"{indent}[dim]first mismatch:[/dim] {offset} ({cat})  "
            f"compiled has extra instruction: {untrusted_ident(first['compiled'])}"
        )
    elif first["compiled"]:
        console.print(
            f"{indent}[dim]first mismatch:[/dim] {offset} ({cat})  "
            f"target: {untrusted_ident(first['target'])}  "
            f"vs  compiled: {untrusted_ident(first['compiled'])}"
        )
    else:
        console.print(
            f"{indent}[dim]first mismatch:[/dim] {offset} ({cat})  "
            f"target has extra instruction: {untrusted_ident(first['target'])}"
        )


def _run_all_batch(cfg: Any, fix_blocker: bool, json_output: bool, dry_run: bool = False) -> None:
    """Classify known-size NEAR_MATCHING and SIZE_MISMATCH functions (--all).

    Per-function failures are recorded in the results list so the batch
    can continue.
    """
    from rebrew.config import target_module
    from rebrew.metadata.bindings import iter_source_bindings, read_source_bindings
    from rebrew.metadata.functions import load_metadata
    from rebrew.source.discovery import iter_sources

    sources = list(iter_sources(cfg.reversed_dir, cfg))
    tm = target_module(cfg)
    metadata_dir = cfg.metadata_dir
    project_root = getattr(cfg, "root", None)
    # Read the store once per walk. Otherwise read_source_bindings repeats
    # resolution and fingerprinting per source.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    candidates: list[tuple[Path, Any]] = []
    all_annos: list[Any] = []
    skipped_files: list[str] = []
    batched: list[tuple[Path, list[Any]]] | None = None
    if getattr(read_source_bindings, "__module__", "") == "rebrew.metadata.bindings":
        try:
            # Share store/data indexes and syntax cache across all sources and
            # skip cloning nested evidence dicts that --all never reads.
            batched = iter_source_bindings(
                sources,
                target=tm,
                metadata_dir=metadata_dir,
                project_root=project_root,
                function_entries=function_entries,
                include_evidence=False,
            )
        except Exception:
            batched = None
    if batched is not None:
        for src, annos in batched:
            all_annos.extend(annos)
            for a in annos:
                # As prove --all: SIZE_MISMATCH functions also get blocker notes,
                # not only NEAR_MATCHING.
                if a.status in NEAR_MATCH_CANDIDATE_STATUSES and a.size:
                    candidates.append((src, a))
    else:
        for src in sources:
            try:
                annos = read_source_bindings(
                    src,
                    target_name=tm,
                    metadata_dir=metadata_dir,
                    project_root=project_root,
                    function_entries=function_entries,
                )
            except Exception as exc:  # continue the batch on file failure
                skipped_files.append(f"{src.name}: {exc}")
                continue
            all_annos.extend(annos)
            for a in annos:
                # As prove --all: SIZE_MISMATCH functions also get blocker notes,
                # not only NEAR_MATCHING.
                if a.status in NEAR_MATCH_CANDIDATE_STATUSES and a.size:
                    candidates.append((src, a))

    if not candidates:
        if json_output:
            json_print(
                {
                    "total": 0,
                    "classified": 0,
                    "failed": 0,
                    "skipped_files": skipped_files,
                    "results": [],
                }
            )
        else:
            console.print("[dim]No NEAR_MATCHING/SIZE_MISMATCH functions found to diagnose.[/dim]")
            for skip in skipped_files:
                console.print(f"[yellow]  skipped:[/yellow] {untrusted_ident(skip)}")
        return

    if not json_output:
        console.print(
            f"\n[bold]Diagnosing {counted(len(candidates), 'candidate function')}[/bold]\n"
        )

    from rebrew.compare.coff_reloc import build_iat_region, build_name_to_va
    from rebrew.compiler.temp_dirs import remove_temp_dir, writable_temp_dir

    name_to_va = build_name_to_va(cfg, annotations=all_annos)
    # One IAT set for the batch: build_iat_region otherwise re-stats the
    # binary on every candidate for the lru_cache key.
    iat_region = build_iat_region(cfg)
    classified = 0
    failed = 0
    results: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    batch_workdir = writable_temp_dir("rebrew_near_diag_")
    compiled_objs: dict[tuple[Path, str | None, str], str] = {}
    try:
        for i, (src, ann) in enumerate(candidates, 1):
            symbol = ann.symbol or src.name
            if not json_output:
                console.print(
                    f"[bold][{i}/{len(candidates)}][/bold] {untrusted_ident(symbol)} (0x{ann.va:08x})"
                )
            entry: dict[str, Any] = {
                "source": str(src),
                "symbol": symbol,
                "va": f"0x{ann.va:08x}",
                "verdict": None,
                "suggestion": None,
                "mutations": [],
                "blocker_written": False,
                "error": None,
            }
            try:
                result = _diagnose_one(
                    cfg,
                    src,
                    ann,
                    ann.va,
                    ann.size,
                    fix_blocker,
                    dry_run,
                    name_to_va=name_to_va,
                    pending=pending,
                    iat_region=iat_region,
                    function_entries=function_entries,
                    batch_workdir=batch_workdir,
                    compiled_objs=compiled_objs,
                )
            except _DiagnoseError as e:
                failed += 1
                if not json_output:
                    console.print(f"  [yellow]Not diagnosed:[/yellow] {e}")
                entry["error"] = str(e)
                results.append(entry)
                continue
            classified += 1
            if not json_output:
                console.print(
                    f"  [bold]{result['verdict']}[/bold]: {untrusted_ident(truncate_text(first_sentence(result['suggestion']), 200, mark='…'))}"
                )
                _print_first_mismatch(console, result.get("first_mismatch"), indent="    ")
                if result.get("mutations"):
                    console.print(
                        "    [dim]GA mutations to try:[/dim] " + ", ".join(result["mutations"])
                    )
            entry.update(
                {
                    "verdict": result["verdict"],
                    "suggestion": result["suggestion"],
                    "mutations": result.get("mutations", []),
                    "first_mismatch": result.get("first_mismatch"),
                    "blocker_written": result["blocker_written"],
                }
            )
            results.append(entry)
    finally:
        try:
            remove_temp_dir(batch_workdir)
        except OSError as exc:
            console.print(
                f"[yellow]warning:[/yellow] could not remove temp dir {batch_workdir} "
                f"(leaving for stale sweep): {error_text(str(exc))}"
            )

    if pending:
        # One read-modify-write for every BLOCKER + STATUS; the per-function
        # path would rewrite the store twice per candidate.
        from rebrew.metadata.functions import update_statuses_batch

        update_statuses_batch(metadata_dir, pending)

    if json_output:
        json_print(
            {
                "total": len(candidates),
                "classified": classified,
                "failed": failed,
                "skipped_files": skipped_files,
                "results": results,
            }
        )
        return

    console.print()
    if skipped_files:
        console.print(
            f"[yellow]  {counted(len(skipped_files), 'source file')} skipped (unparseable):[/yellow]"
        )
        for skip in skipped_files[:5]:
            console.print(f"    {untrusted_ident(skip)}")
    console.print("\n[bold]Summary[/bold]")
    console.print(f"  [bold]{classified}[/bold] classified")
    if failed:
        console.print(f"  [yellow bold]{failed}[/yellow bold] failed")
    if fix_blocker:
        written = sum(1 for r in results if r["blocker_written"])
        verb = "would be set" if dry_run else "set"
        console.print(f"  {counted(written, 'BLOCKER')} {verb}")


app = typer.Typer(
    help="Classify why a NEAR_MATCHING function does not byte-match.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew diagnose near src/game/func.c  # Classify the delta\n\n"
        "  rebrew diagnose near src/game/func.c --json\n\n"
        "  # Document NEAR_MATCHING and SIZE_MISMATCH functions with known sizes\n"
        "  rebrew diagnose near --all --fix-blocker\n\n"
        "--all checks known-size functions in NEAR_MATCHING or SIZE_MISMATCH.\n\n"
        "[dim]Categories include register allocation, instruction encoding, equivalent instruction selection, relocation masks, and structural differences.[/dim]"
    ),
)


@app.callback(invoke_without_command=True)
def main(
    source: str = typer.Argument(None, help=SOURCE_HELP + " (omit with --all)"),
    all_funcs: bool = all_items_option("NEAR_MATCHING function"),
    va: str | None = typer.Option(None, "--va", help="Target VA in hex (default: from metadata)"),
    size: int | None = typer.Option(None, "--size", help=SIZE_HELP),
    fix_blocker: bool = typer.Option(
        False,
        "--fix-blocker",
        help="Write the verdict as BLOCKER metadata for the function (skipped on a match)",
    ),
    catalog: bool = typer.Option(
        False,
        "--catalog",
        help="Print the symptom index (delta category → suggestion → GA mutations)",
    ),
    explain_defs: bool = typer.Option(
        False,
        "--explain-defs",
        help="Trace x86 register and memory definitions at the first mismatch (requires the prove extra)",
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Compile SOURCE and classify its byte delta against the target function."""
    if explain_defs and (catalog or all_funcs or fix_blocker):
        error_exit(
            "--explain-defs requires a single function and excludes --catalog and --fix-blocker",
            json_mode=json_output,
        )
    if catalog:
        if json_output:
            json_print({"catalog": catalog_markdown()})
        else:
            print(catalog_markdown(), end="")
        return

    from rebrew.config import target_module
    from rebrew.metadata.bindings import read_source_bindings

    cfg = require_config(target=target, json_mode=json_output)

    if all_funcs:
        if source:
            error_exit(
                "A SOURCE argument cannot be combined with --all",
                json_mode=json_output,
                kind="usage",
            )
        if va:
            error_exit("--va cannot be combined with --all", json_mode=json_output, kind="usage")
        _run_all_batch(cfg, fix_blocker, json_output, dry_run)
        return

    if not source:
        error_exit(
            "A SOURCE argument is required (or pass --all to classify functions with known sizes "
            "in NEAR_MATCHING or SIZE_MISMATCH)",
            json_mode=json_output,
        )

    from rebrew.cli import require_source_arg

    # Accept a .c path, hex VA, or symbol like `rebrew diff`/`prove`/`test`;
    # a VA resolves to its source via the catalog.
    raw_source = source  # keep the original positional (may itself be a VA)
    source = str(require_source_arg(cfg, source, json_mode=json_output))
    source_path = Path(source).resolve()

    annos = read_source_bindings(
        source_path,
        target_name=target_module(cfg),
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    if not annos:
        error_exit(f"No annotations found in {source}", json_mode=json_output)
    va_from_flag = bool(va)  # explicit --va: user override, annotation optional
    va_int = parse_va(va, json_mode=json_output) if va else None
    if va_int is None and _HEX_VA_RE.match(raw_source):
        # The positional argument itself was a hex VA.
        va_int = parse_va(raw_source, json_mode=json_output)
    if va_int is None and not Path(raw_source).exists():
        matched = find_source_binding_by_symbol(annos, raw_source)
        if matched is not None:
            va_int = matched.va
    if va_int is None:
        va_int = annos[0].va
    # Pick the annotation matching the requested VA, not the first. When the
    # VA was DERIVED (positional/file) and none matches, refuse instead of
    # diagnosing the wrong function. An explicit --va overrides and keeps the
    # file's compile settings.
    ann = annos[0]
    matched_annotation = False
    for candidate in annos:
        if candidate.va == va_int:
            ann = candidate
            matched_annotation = True
            break
    if not matched_annotation and not va_from_flag:
        error_exit(
            f"No annotation for VA 0x{va_int:08x} in {source_path.name}; "
            "the resolved file covers different functions",
            json_mode=json_output,
        )
    size_val = size or ann.size
    if va_int is None or not size_val:
        error_exit(
            "Cannot determine target VA/size; pass --va and --size or add them to the annotation",
            json_mode=json_output,
        )

    try:
        result = _diagnose_one(
            cfg, source_path, ann, va_int, size_val, fix_blocker, dry_run, explain_defs=explain_defs
        )
    except _DiagnoseError as e:
        error_exit(str(e), json_mode=json_output)
    blocker_written = result["blocker_written"]

    if json_output:
        json_print(result)
        return

    table = TerminalTable(title=f"Differences at 0x{va_int:08x}")
    table.add_column("Category", style="bold")
    table.add_column("Bytes", justify="right")
    table.add_column("Share", justify="right")
    for cat, data in result["categories"].items():
        if data["bytes"]:
            table.add_row(cat, str(data["bytes"]), f"{data['percent']:.1f}%")
    console.print(table)
    console.print(f"\n[bold]{result['verdict']}[/bold]")
    console.print(untrusted_ident(result["suggestion"]))
    _print_first_mismatch(console, result.get("first_mismatch"))
    if explain_defs:
        trace = result["reaching_definitions"]
        console.print(trace["scope"], markup=False)
        for side in ("target", "compiled"):
            row = trace.get(side, {})
            if row.get("reason"):
                console.print(f"  {side}: {untrusted_ident(row['reason'])}")
                continue
            if row:
                console.print(f"  {side} +{row['offset']:#x}: {row['instruction']}", markup=False)
                for label in ("origins", "effects"):
                    for item in row[label]:
                        kind = item.get("kind", "input")
                        console.print(
                            f"    {kind}: +{item['offset']:#x} {item['instruction']}", markup=False
                        )
    if result.get("mutations"):
        console.print("[dim]GA mutations to try:[/dim] " + ", ".join(result["mutations"]))
    if blocker_written:
        # `blocker_written` is also True under --dry-run (the caller previews
        # the write), so the wording must follow the mode — the batch path in
        # this module already prints "would write".
        verb = "Dry run: would set BLOCKER:" if dry_run else "Set BLOCKER:"
        console.print(f"{verb} {untrusted_ident(blocker_text(result))}")


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
