"""analyze.py — one-shot intelligence dossier for a target binary.

Combines the per-tool recon pieces into a single report: binary metadata
and sections, toolchain detection (diec -> PDB -> PE metadata -> heuristics), string census
with cross-references, import table + IAT stubs, a code-reference profile,
reversed-function coverage, dispatch-table detection, and (when the project
has FLIRT signatures) library identification.

Best-effort by design: every section is independently optional.  A binary
without PDB/flirt_sigs/function list still yields the sections that apply,
and one broken backend (e.g. diec missing) never aborts the others.

    rebrew binary analyze                       # project target
    rebrew binary analyze other.exe             # any binary on disk
    rebrew binary analyze --json                # machine-readable dossier
"""

from __future__ import annotations

import logging
lazy from collections import Counter
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import MIN_STRING_LEN_HELP, TargetOption, console, json_print, untrusted_ident
lazy from rebrew.config import load_config
lazy from rebrew.utils import TerminalTable, truncate_text

logger = logging.getLogger(__name__)


app = typer.Typer(
    help="One-shot intelligence dossier for a target binary.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary analyze  # Analyze the project target\n\n"
        "  rebrew binary analyze other.exe  # Analyze a specific binary\n\n"
        "  rebrew binary analyze --json  # Machine-readable dossier\n\n"
        "[bold]Sections:[/bold]\n\n"
        "  Binary layout (format/sections) · toolchain detection\n"
        "  Strings + references · imports + IAT stubs · reference profile\n"
        "  Reversed-function coverage · dispatch tables · FLIRT (when sigs exist)\n\n"
        "[dim]Best-effort: a missing PDB, diec, or flirt_sigs/ only skips that section.[/dim]"
    ),
)


def _section_dicts(info: Any) -> dict[str, dict[str, int]]:
    """Convert BinaryInfo sections into the {name: {va, size, ...}} dict shape."""
    return {
        s.name: {
            "va": s.va,
            "size": s.size,
            "file_offset": s.file_offset,
            "raw_size": s.raw_size,
        }
        for s in info.sections.values()
    }


def _collect_binary_meta(info: Any) -> dict[str, Any]:
    """Format-agnostic binary metadata: format, base, sections."""
    return {
        "format": info.format,
        "image_base": info.image_base,
        "text_va": info.text_va,
        "text_size": info.text_size,
        "sections": [
            {
                "name": s.name,
                "va": f"0x{s.va:08x}",
                "size": s.size,
                "file_offset": s.file_offset,
                "raw_size": s.raw_size,
            }
            for s in info.sections.values()
        ],
    }


def _collect_toolchain(binary: Path) -> dict[str, Any] | None:
    """Run the layered toolchain detector; None when it fails entirely."""
    from rebrew.toolchain_detect import detect_toolchain

    try:
        info = detect_toolchain(binary)
    except Exception:  # best-effort dossier section
        logger.debug("toolchain detection failed for %s", binary, exc_info=True)
        return None
    return {
        "family": info.family,
        "version_hint": info.version_hint,
        "confidence": info.confidence,
        "detected_by": info.detected_by,
        "flags": info.flags,
        "opt_level": info.opt_level,
        "evidence": info.evidence,
    }


def _collect_strings(
    info: Any, min_len: int, top_n: int, all_refs: list[Any] | None = None
) -> dict[str, Any]:
    """String census: count + the most-referenced strings.

    *all_refs* is the dossier's already-computed ``scan_references`` result;
    passing it keeps this section from re-disassembling every code section.
    """
    from rebrew.binary.analysis import iter_strings, string_refs

    strings = iter_strings(info, min_len=min_len)
    if not strings:
        return {"count": 0, "top": []}
    refs = string_refs(info, strings, all_refs)
    ref_counts = {s.va: len(refs.get(s.va, [])) for s in strings}
    top = sorted(strings, key=lambda s: (ref_counts.get(s.va, 0), s.size), reverse=True)[:top_n]
    return {
        "count": len(strings),
        "top": [
            {
                "va": f"0x{s.va:08x}",
                "size": s.size,
                "kind": s.kind,
                "section": s.section,
                "refs": ref_counts.get(s.va, 0),
                "text": truncate_text(s.text, 120),
            }
            for s in top
        ],
    }


def _collect_imports(binary: Path) -> dict[str, Any]:
    """Summarize imported APIs and stubs, or imported module counts for NE."""
    from rebrew.formats.binary_loader import is_ne, load_binary
    from rebrew.formats.import_table import find_import_stubs, parse_imports

    # 16-bit NE: the loader parses the module reference + imported names
    # tables directly (Borland Delphi/Turbo Pascal Windows targets).  The
    # dossier reports the imported module blocks (each a separate
    # ordinal-import group) so the DLL set is visible.
    if is_ne(binary):
        info = load_binary(binary)
        dlls = Counter[str]()
        for mod in info.ne_imports:
            dlls[mod.module] += 1
        return {
            "count": sum(dlls.values()),
            "dlls": [{"dll": d, "count": c} for d, c in dlls.most_common()],
            "iat_stubs": 0,
            "entries": [],
        }

    imports = parse_imports(binary)
    dlls = Counter[str]()
    for rec in imports:
        dlls[str(rec.get("dll", ""))] += 1
    try:
        stubs = find_import_stubs(binary)
    except Exception:  # stub scan is best-effort
        logger.debug("IAT stub scan failed for %s", binary, exc_info=True)
        stubs = {}
    return {
        "count": len(imports),
        "dlls": [{"dll": d, "count": c} for d, c in dlls.most_common()],
        "iat_stubs": len(stubs),
        "entries": [
            {
                "dll": rec.get("dll", ""),
                "name": rec.get("name", ""),
                # .get(..., 0) — a record without iat_va must not KeyError
                # and abort the whole dossier (the caller treats any raise
                # as "Analyze failed", violating the module's one-broken-
                # backend-never-aborts-the-others contract).
                "iat_va": f"0x{int(rec.get('iat_va', 0)):08x}",
            }
            for rec in imports
        ],
    }


def _collect_references(info: Any, all_refs: list[Any] | None = None) -> dict[str, Any]:
    """Code-reference profile: total references broken down by kind."""
    from rebrew.binary.analysis import scan_references

    try:
        refs = all_refs if all_refs is not None else scan_references(info)
    except Exception:  # disassembly is best-effort
        logger.debug("reference scan failed for %s", getattr(info, "path", "?"), exc_info=True)
        return {"total": 0, "by_kind": {}}
    kinds = Counter(r.kind for r in refs)
    return {"total": len(refs), "by_kind": dict(kinds.most_common())}


def _collect_far_calls(binary: Path) -> list[dict[str, Any]] | None:
    """Catalog distinct 16-bit far-call targets (16-bit NE only).

    Delphi 1.0 code calls the RTL and other segments with ``lcall seg:off``.
    Selectors ≤ the segment count map to segment indices (Borland's index
    marker convention); higher selectors are loader-assigned (system/RTL)
    and reported unmapped.  Returns ``[{selector, offset, count, segment}]``
    sorted by count, or None for non-NE binaries.
    """
    from collections import Counter

    from rebrew.binary.analysis import extract_bytes, ne_code_segments, section_range
    from rebrew.formats.binary_loader import is_ne, load_binary

    if not is_ne(binary):
        return None
    try:
        info = load_binary(binary)
    except Exception:  # best-effort dossier section
        logger.debug("NE load failed for %s", binary, exc_info=True)
        return None
    if info.ne_header is None:
        return None

    seg_count = info.ne_header.segment_count
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    md.detail = True
    targets: Counter[tuple[int, int]] = Counter()
    for name in ne_code_segments(info):
        rng = section_range(info, name)
        if rng is None:
            continue
        va, size = rng
        raw = extract_bytes(info, va, size)
        for insn in md.disasm(raw[2:], va + 2):  # skip Borland marker
            if insn.mnemonic == "lcall" and len(insn.operands) >= 2:
                seg = int(insn.operands[0].imm)
                off = int(insn.operands[1].imm)
                targets[(seg, off)] += 1
    out = []
    for (seg, off), count in targets.most_common(60):
        out.append(
            {
                "selector": f"0x{seg:04x}",
                "offset": f"0x{off:04x}",
                "count": count,
                # Selectors at or below the segment count follow Borland's
                # index convention (the segment's own \\xNN\\x00 marker).
                "segment": seg if 1 <= seg <= seg_count else None,
            }
        )
    return out


def _function_list_stats(cfg: Any) -> tuple[int, int]:
    """``(count, total_bytes)`` from the discovery inventory
    (function_structure.json) — the fallback when the project has no Ghidra export."""
    from rebrew.catalog import cached_function_list

    funcs = cached_function_list(cfg)
    return len(funcs), sum(int(f.get("size") or 0) for f in funcs)


def _collect_functions(cfg: Any) -> dict[str, Any] | None:
    """Report coverage against the Ghidra inventory, or discovery totals and source counts."""
    from rebrew.naming import load_data

    try:
        ghidra_funcs, existing, _covered = load_data(cfg)
    except Exception:  # coverage needs the function list
        logger.debug("coverage load failed for %s", getattr(cfg, "name", "?"), exc_info=True)
        return None
    if ghidra_funcs:
        total = len(ghidra_funcs)
        total_bytes = sum(getattr(f, "size", 0) or 0 for f in ghidra_funcs)
        # Count only bindings present in the Ghidra inventory, as status does.
        # An omitted address may still correspond to a real function.
        covered = len(existing.keys() & {f.va for f in ghidra_funcs})
    else:
        # The discovery inventory supplies the totals when Ghidra is unavailable.
        total, total_bytes = _function_list_stats(cfg)
        covered = len(existing)
    return {
        "total": total,
        "covered": covered,
        "total_bytes": total_bytes,
    }


def _collect_near_match(cfg: Any) -> list[dict[str, Any]] | None:
    """NEAR_MATCHING functions with their blocker guidance.

    The blocker text (written by ``rebrew diagnose near --fix-blocker`` / ``diff
    --fix-blocker``) carries the dominant verdict + the GA mutation
    operators to try.
    """
    metadata_dir = getattr(cfg, "metadata_dir", None)
    if metadata_dir is None:
        return None
    from rebrew.metadata.functions import canonical_status, load_metadata

    items: list[dict[str, Any]] = []
    try:
        for (_module, va), entry in load_metadata(metadata_dir, deepcopy=False).items():
            # Canonicalize so legacy NEAR_MATCH (and mixed case) still lands
            # in the NEAR_MATCHING dossier section.
            if canonical_status(str(entry.get("status") or "")) == "NEAR_MATCHING":
                items.append(
                    {
                        "va": f"0x{va:08x}",
                        "blocker": entry.get("blocker", ""),
                    }
                )
    except Exception:  # best-effort dossier section
        logger.debug("metadata load failed for %s", metadata_dir, exc_info=True)
        return None
    items.sort(key=lambda i: i["va"])
    return items


def _collect_dispatch(info: Any, cfg: Any, *, strict: bool = False) -> list[dict[str, Any]]:
    """Dispatch-table / vtable detection in the data sections.

    *cfg* supplies the known-function names, so each table reports how many of
    its entries resolve to an annotated/relisted function (the same map
    ``rebrew data dispatch`` uses — passing ``{}`` made every ``resolved``
    count 0).
    """
    from rebrew.data.scan import build_dispatch_known_functions, find_dispatch_tables

    try:
        sections = _section_dicts(info)
        if strict:
            if info.format != "ne" and ".text" not in sections:
                raise ValueError("dispatch scan has no code section")
            names = {".text", ".data", ".rdata"}
            if info.format == "ne":
                names = {f"SEG{s.index}" for s in info.ne_segments}
                if not names or not names.issubset(sections):
                    raise ValueError("dispatch scan has missing segments")
            for name in names & sections.keys():
                section = sections[name]
                offset, size = section["file_offset"], section["raw_size"]
                if offset < 0 or size < 0 or offset + size > len(info.data):
                    raise ValueError("dispatch scan has invalid section bounds")
        known = build_dispatch_known_functions(cfg, cfg.reversed_dir, strict=strict)
        tables = find_dispatch_tables(
            info.data, sections, known, ptr_size=None, min_entries=3, info=info
        )
    except Exception:  # best-effort dossier section
        if strict:
            raise
        logger.debug("dispatch-table scan failed", exc_info=True)
        return []
    return [
        {
            "va": f"0x{t.va:08x}",
            "section": t.section,
            "entries": t.num_entries,
            "resolved": t.resolved,
        }
        for t in tables
    ]


def _collect_flirt(
    cfg: Any, info: Any, *, include_unknown_architecture: bool = False
) -> dict[str, Any] | None:
    """FLIRT library identification over the project's signature roots, as a scan reads them.

    Returns None (section skipped) outside a project, when no signature file is
    selected, the scan finds no code, or anything in the pipeline fails — a
    dossier never aborts over missing optional data.
    """
    if not getattr(cfg, "root", None):
        return None

    import warnings

    import flirt

    from rebrew.formats.binary_loader import load_binary
    from rebrew.library.flirt import (
        ARCH_FAMILIES,
        code_regions,
        load_signatures_for,
        match_text,
        signature_roots,
        unstated_matchers,
    )

    try:
        info = load_binary(cfg.target_binary)
        # Filter to the target's architecture family first: python-flirt builds
        # one matcher for everything loaded, so loading a mixed-arch flirt_sigs/
        # is the documented out-of-memory case and probes far slower.
        arch = ARCH_FAMILIES.get(getattr(info, "arch", "") or "", "")
        unstated: list[tuple[Path, str]] = []
        sigs = load_signatures_for(signature_roots(cfg.root), arch, unstated=unstated)
        matchers = [(flirt.compile(sigs), "")] if sigs else []
        if include_unknown_architecture:
            matchers += unstated_matchers(unstated)
        if not matchers:
            return None
        regions = code_regions(info)
        if not regions:
            return None
        matches: list[dict[str, Any]] = []
        names_seen: set[tuple[str, str]] = set()
        zero_fill: list[int] = []
        same_name: list[int] = []
        for matcher, source in matchers:
            for base_va, code_data, _name in regions:
                for m in match_text(
                    matcher,
                    code_data,
                    base_va,
                    arch=getattr(info, "arch", ""),
                    endian=getattr(info, "endian", ""),
                    zero_fill=zero_fill,
                    same_name=same_name,
                    source=source,
                ):
                    if not m["name"] or (source, m["name"]) not in names_seen:
                        names_seen.add((source, m["name"]))
                        matches.append({**m, "va": f"0x{m['va']:08x}"})
        return {
            "signature_count": len(sigs),
            "skipped_zero_fill": len(zero_fill),
            "skipped_same_name_overlap": len(same_name),
            "skipped_unknown_architecture": 0 if include_unknown_architecture else len(unstated),
            "matches": matches,
        }
    except Exception as exc:
        warnings.warn(f"FLIRT section skipped: {exc}", stacklevel=2)
        return None


def _collect_library(
    cfg: Any, *, include_unknown_architecture: bool = False
) -> list[dict[str, Any]]:
    """Library-glue view: which VAs are library functions (identify-library)."""
    from rebrew.library.identify import collect_candidates

    try:
        candidates = collect_candidates(
            cfg, include_unknown_architecture=include_unknown_architecture
        )
    except Exception:  # best-effort section
        logger.debug("library candidate scan failed", exc_info=True)
        return []
    return [candidate.as_dict() for candidate in candidates]


def _match_label(match: dict[str, Any]) -> str:
    """A single known name or the ordered alternatives for an unresolved hit."""
    return str(match["name"]) or "candidates: " + ", ".join(match.get("names", ()))


def _library_label(candidate: dict[str, Any]) -> str:
    """The candidate's library, or the libraries that declare its name when there are several."""
    if candidate["module"]:
        return str(candidate["module"])
    more = candidate.get("more_modules", 0)
    return (
        "one of " + ", ".join(candidate.get("modules", ())) + (f" and {more} more" if more else "")
    )


def _is_exec_section(sec: Any) -> bool:
    """Code-section predicate using explicit flags before conventional names."""
    resolved = getattr(sec, "is_code_section", None)
    if resolved is not None:
        return bool(resolved)
    return bool(getattr(sec, "is_code", False)) or sec.name in (".text", "text")


def _collect_vtordisp(info: Any) -> list[dict[str, Any]]:
    """vtordisp (MI thunk) detection in the code sections (reccmp-adapted)."""
    from rebrew.c_syntax.vtordisp import find_vtordisps
    from rebrew.formats.binary_loader import va_to_file_offset

    try:
        found: list[Any] = []
        for sec in info.sections.values():
            if not _is_exec_section(sec):
                continue
            start = va_to_file_offset(info, sec.va)
            code = info.data[start : start + sec.raw_size]
            found.extend(find_vtordisps(code, sec.va))
    except Exception:  # best-effort
        logger.debug("vtordisp scan failed", exc_info=True)
        return []
    return [
        {
            "va": f"0x{t.addr:08x}",
            "target": f"0x{t.func_addr:08x}",
            "disp": t.disp,
            "addend": t.addend,
            "size": t.size,
        }
        for t in sorted(found, key=lambda t: t.addr)
    ]


def _collect_float_consts(info: Any) -> list[dict[str, Any]]:
    """Float constant pool referenced from code (reccmp-adapted)."""
    from rebrew.c_syntax.float_const import find_float_consts
    from rebrew.formats.binary_loader import va_to_file_offset

    code_regions: list[tuple[int, bytes]] = []
    const_regions: list[tuple[int, int]] = []
    for sec in info.sections.values():
        start = va_to_file_offset(info, sec.va)
        raw = info.data[start : start + sec.raw_size]
        if _is_exec_section(sec):
            code_regions.append((sec.va, raw))
        elif sec.name in (".rdata", ".rodata", "rdata", ".sdata"):
            const_regions.append((sec.va, sec.va + sec.raw_size))
    if not code_regions:
        return []
    try:
        from rebrew.config import arch_byte_order

        order = arch_byte_order(
            str(getattr(info, "arch", "") or ""), getattr(info, "endian", "") or ""
        )
        consts = list(
            find_float_consts(
                code_regions,
                const_regions,
                lambda va, size: info.data[va_to_file_offset(info, va) :][:size],
                byte_order=order,
            )
        )
    except Exception:  # best-effort
        logger.debug("float-const scan failed", exc_info=True)
        return []
    return [{"va": f"0x{c.address:08x}", "size": c.size, "value": repr(c.value)} for c in consts]


def standalone_config(binary: Path) -> Any:
    """The stand-in config :func:`build_dossier` reads for *binary* outside a project.

    No root, metadata or reversed sources, so the project-scoped dossier
    sections (FLIRT sigs, library headers, near-match metadata) come back empty.
    """
    from types import SimpleNamespace

    return SimpleNamespace(
        root=None,
        target_binary=binary,
        metadata_dir=None,
        module="",
        target_name=binary.stem,
        crt_sources={},
        dll_exports={},
        reversed_dir=Path("/nonexistent"),  # no sources -> no CRT/library annotations
        source_ext=".c",
    )


def build_dossier(
    cfg: Any,
    binary: Path,
    *,
    min_len: int = 4,
    top_n: int = 10,
    strict_dispatch: bool = False,
    include_unknown_architecture: bool = False,
) -> dict[str, Any]:
    """Assemble the full intelligence dossier for *binary*.

    Every section is independently collected; failures degrade to a
    documented null/empty value instead of raising.  This is the single
    testable entry point (mirrors ``collect_status``).
    """
    from rebrew.formats.binary_loader import load_binary

    info = load_binary(binary)
    # One full code-section disassembly feeds both the string census and the
    # reference profile; scanned twice, it doubled the dossier's slowest step.
    try:
        from rebrew.binary.analysis import scan_references

        all_refs: list[Any] | None = scan_references(info)
    except Exception:  # disassembly is best-effort; sections degrade to empty
        logger.debug("reference scan failed for %s", binary, exc_info=True)
        all_refs = None
    dossier: dict[str, Any] = {
        "binary": str(binary),
        "meta": _collect_binary_meta(info),
        "toolchain": _collect_toolchain(binary),
        "strings": _collect_strings(info, min_len, top_n, all_refs),
        "imports": _collect_imports(binary),
        "references": _collect_references(info, all_refs),
        "far_calls": _collect_far_calls(binary),
        "functions": _collect_functions(cfg),
        "near_match": _collect_near_match(cfg),
        "dispatch_tables": _collect_dispatch(info, cfg, strict=strict_dispatch),
        "vtordisp": _collect_vtordisp(info),
        "float_consts": _collect_float_consts(info),
        "flirt": _collect_flirt(
            cfg, info, include_unknown_architecture=include_unknown_architecture
        ),
        "library": _collect_library(cfg, include_unknown_architecture=include_unknown_architecture),
    }
    if strict_dispatch:
        dossier["dispatch_name_context"] = "unavailable"
        dossier["dispatch_scan_status"] = "partial"
    return dossier


# ---------------------------------------------------------------------------
# Per-function drill (--function) and Markdown report (--output)
# ---------------------------------------------------------------------------


#: Sections of the per-function dossier, as ``(markdown label, key)``.
#: The terminal and Markdown renderers walk the same list.
_DRILL_SECTIONS: tuple[tuple[str, str], ...] = (
    ("Callers", "callers"),
    ("Callees", "callees"),
    ("Strings", "strings"),
    ("Globals", "globals"),
    ("Imports", "imports"),
)


def _render_function_terminal(fn: dict[str, Any]) -> None:
    """Render the --function drill as rich terminal output."""
    console.print(
        f"\n[bold]Function:[/bold] {untrusted_ident(fn['name'])} ([cyan]0x{fn['va']:08x}[/cyan], "
        f"{fn['size'] or '?'} bytes, {untrusted_ident(fn['status'] or 'no status')})"
    )
    if fn.get("cflags"):
        console.print(f"  [dim]cflags: {untrusted_ident(fn['cflags'])}[/dim]")
    if fn.get("blocker"):
        console.print(f"  [yellow]blocker: {untrusted_ident(fn['blocker'])}[/yellow]")
    if fn.get("note"):
        console.print(f"  [dim]note: {untrusted_ident(fn['note'])}[/dim]")

    for label, key in _DRILL_SECTIONS:
        rows = fn.get(key) or []
        console.print(f"[bold]{label}:[/bold]")
        if not rows:
            console.print("  [dim]none[/dim]")
        for r in rows[:12]:
            console.print(f"  {untrusted_ident(r)}")
        if len(rows) > 12:
            console.print(f"  [dim]... and {len(rows) - 12} more[/dim]")


def _render_markdown(dossier: dict[str, Any], fn: dict[str, Any] | None) -> str:
    """Render the full dossier as a Markdown report (for --output)."""
    meta = dossier["meta"]
    out: list[str] = [
        f"# Rebrew Analysis — `{dossier['binary']}`",
        "",
        f"- Format: `{meta['format']}`, image base `0x{meta['image_base']:x}`",
        f"- .text: `0x{meta['text_va']:x}` ({meta['text_size']} bytes)",
        "",
        "## Sections",
        "",
        "| Name | VA | Size | Raw size | File offset |",
        "|---|---|---|---|---|",
    ]
    for sec in meta["sections"]:
        out.append(
            f"| {sec['name']} | {sec['va']} | {sec['size']} | "
            f"{sec['raw_size']} | {sec['file_offset']} |"
        )

    tc = dossier["toolchain"]
    out += ["", "## Toolchain"]
    if tc and tc["family"] != "unknown":
        from rebrew.toolchain_detect import backend_display_name

        out.append(
            f"- Family: `{tc['family']}` ({tc['version_hint'] or 'unknown version'}, {tc['confidence']} confidence)"
        )
        if tc["flags"]:
            out.append(f"- Flags: `{' '.join(tc['flags'])}`")
        if tc.get("opt_level"):
            out.append(f"- Optimization: `{tc['opt_level']}` (codegen fingerprint)")
        out.append(
            f"- Detected by: `{backend_display_name(tc.get('detected_by') or 'heuristics')}`"
        )
        for e in tc["evidence"]:
            out.append(f"  - {e}")
    else:
        out.append("- Not identified")

    strings = dossier["strings"]
    out += ["", "## Strings", "", f"{strings['count']} found.", ""]
    if strings["top"]:
        out += ["| VA | Size | Kind | Refs | Text |", "|---|---|---|---|---|"]
        for s in strings["top"]:
            out.append(f"| {s['va']} | {s['size']} | {s['kind']} | {s['refs']} | `{s['text']}` |")

    imports = dossier["imports"]
    out += ["", "## Imports", "", f"{imports['count']} APIs."]
    if imports["dlls"]:
        out += ["", "| DLL | Count |", "|---|---|"]
        for d in imports["dlls"]:
            out.append(f"| {d['dll']} | {d['count']} |")

    refs = dossier["references"]
    out += ["", "## References", "", f"{refs['total']} total."]
    if refs["by_kind"]:
        out.append("")
        for kind, count in refs["by_kind"].items():
            out.append(f"- {kind}: {count}")

    funcs = dossier["functions"]
    if funcs:
        out += [
            "",
            "## Reversed functions",
            "",
            f"{funcs['covered']}/{funcs['total']} covered ({funcs['total_bytes']} bytes).",
        ]

    near_match = dossier.get("near_match") or []
    if near_match:
        out += ["", "## NEAR_MATCHING", ""]
        for nm in near_match:
            blocker = nm["blocker"] or "(no blocker documented)"
            out.append(f"- `{nm['va']}` — {blocker[:100]}")

    dispatch = dossier["dispatch_tables"]
    if dispatch:
        out += ["", "## Dispatch tables", ""]
        for t in dispatch:
            out.append(
                f"- `{t['va']}` ({t['section']}) — {t['entries']} entries, {t['resolved']} resolved"
            )

    library = dossier.get("library") or []
    if library:
        out += ["", "## Library functions", ""]
        for lib in library:
            out.append(
                f"- `{lib['va']}` — {_match_label(lib)} ({_library_label(lib)}, {lib['kind']}, "
                f"conf {lib['confidence']:.2f})"
            )

    flirt_result = dossier["flirt"]
    out += ["", "## FLIRT"]
    if flirt_result is not None:
        out.append(
            f"{len(flirt_result['matches'])} library function(s) from {flirt_result['signature_count']} signatures."
        )
        if flirt_result["skipped_zero_fill"]:
            out.append(f"{flirt_result['skipped_zero_fill']} match(es) on zero fill skipped.")
        if flirt_result["skipped_same_name_overlap"]:
            out.append(
                f"{flirt_result['skipped_same_name_overlap']} match(es) of a name "
                "matched just before skipped."
            )
        for m in flirt_result["matches"][:50]:
            out.append(f"- `{m['va']}` — {_match_label(m)} ({m['size']}B)")
    else:
        out.append("Skipped (no `flirt_sigs/` in project).")

    if fn is not None:
        out += [
            "",
            "## Function drill",
            "",
            f"### `{fn['name']}` — `0x{fn['va']:08x}` ({fn['size'] or '?'}B, {fn['status'] or 'no status'})",
        ]
        if fn.get("cflags"):
            out.append(f"- cflags: `{fn['cflags']}`")
        if fn.get("blocker"):
            out.append(f"- blocker: {fn['blocker']}")
        if fn.get("note"):
            out.append(f"- note: {fn['note']}")
        for label, key in _DRILL_SECTIONS:
            rows = fn.get(key) or []
            out += ["", f"### {label}", ""]
            if not rows:
                out.append("_none_")
            for r in rows[:30]:
                out.append(f"- {r}")

    out.append("")
    return "\n".join(out)


@app.callback(invoke_without_command=True)
def main(
    binary: Path | None = typer.Argument(
        None,
        help="Binary path (required when no project is present; default: project target binary)",
    ),
    min_len: int = typer.Option(4, "--min-len", help=MIN_STRING_LEN_HELP),
    top_strings: int = typer.Option(
        10, "--top-strings", help="How many most-referenced strings to list"
    ),
    function_va: str | None = typer.Option(
        None,
        "--function",
        help="Drill into one function (hex VA): callers, callees, strings, imports",
    ),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Write a Markdown report to this path (mutually exclusive with --json)",
    ),
    include_unknown_architecture: bool = typer.Option(
        False,
        "--with-unknown-arch",
        help=(
            "Also load signature files whose architecture is not stated; on a test "
            "program they added 5,525 matches, 2 of them right"
        ),
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """One-shot intelligence dossier for a target binary."""
    from rebrew.cli import error_exit, option_default, require_non_negative

    top_strings = require_non_negative(
        option_default(top_strings, 10),
        "--top-strings",
        json_mode=option_default(json_output, False),
    )

    cfg: Any
    try:
        cfg = load_config(target=target)
    except FileNotFoundError:
        # Standalone mode: no project — the binary argument is required and
        # project-scoped dossier sections (FLIRT sigs, library headers,
        # near-match metadata) are skipped automatically (build_dossier
        # guards every cfg access).
        if binary is None:
            error_exit(
                "No rebrew-project.toml found and no binary given. "
                "Run inside a project or pass a binary path.",
                json_mode=json_output,
            )
        cfg = standalone_config(binary)
    else:
        if binary is None:
            binary = cfg.target_binary

    if json_output and output is not None:
        error_exit("--output cannot be combined with --json", json_mode=True)

    fn_dossier: dict[str, Any] | None = None
    try:
        dossier = build_dossier(
            cfg,
            binary,
            min_len=min_len,
            top_n=top_strings,
            include_unknown_architecture=include_unknown_architecture,
        )
        if function_va is not None:
            from rebrew.binary.describe import build_dossier as build_function_dossier
            from rebrew.cli import parse_va
            from rebrew.formats.binary_loader import load_binary

            va = parse_va(function_va, json_mode=json_output)
            info = load_binary(binary)
            fn_dossier = build_function_dossier(cfg, info, va)
    except (OSError, KeyError, ValueError) as e:
        from rebrew.cli import error_exit

        error_exit(f"Analyze failed: {e}", json_mode=json_output)

    if json_output:
        if fn_dossier is not None:
            dossier["function"] = fn_dossier
        json_print(dossier)
        return

    if output is not None:
        from rebrew.utils import atomic_write_text

        atomic_write_text(output, _render_markdown(dossier, fn_dossier))
        console.print(f"[green]Wrote {untrusted_ident(output)}[/green]")
        if fn_dossier is not None:
            console.print(f"[green]Included function drill for 0x{fn_dossier['va']:08x}[/green]")
        return

    # --- Rich terminal rendering ---
    meta = dossier["meta"]
    console.print(
        f"[bold]{untrusted_ident(dossier['binary'])}[/bold] ([cyan]{meta['format']}[/cyan], "
        f"image base [cyan]0x{meta['image_base']:x}[/cyan])"
    )

    table = TerminalTable(title="Sections", box=None)
    table.add_column("Name")
    table.add_column("VA", justify="right")
    table.add_column("Size", justify="right")
    table.add_column("Raw size", justify="right")
    table.add_column("File offset", justify="right")
    for sec in meta["sections"]:
        table.add_row(
            untrusted_ident(sec["name"]),
            sec["va"],
            f"{sec['size']:,}",
            f"{sec['raw_size']:,}",
            str(sec["file_offset"]),
        )
    console.print(table)

    tc = dossier["toolchain"]
    if tc and tc["family"] != "unknown":
        console.print(
            f"[bold]Toolchain:[/bold] {tc['family']} ({tc['version_hint'] or 'unknown version'}, "
            f"{tc['confidence']} confidence)"
            + (f", flags: {' '.join(tc['flags'])}" if tc["flags"] else "")
            + (f", opt: {tc['opt_level']}" if tc.get("opt_level") else "")
        )
    else:
        console.print("[dim]Toolchain: not identified[/dim]")

    strings = dossier["strings"]
    console.print(f"[bold]Strings:[/bold] {strings['count']} found")
    for s in strings["top"]:
        console.print(f"  [dim]{s['va']}[/dim] ({s['refs']} refs): {s['text']!r}")

    imports = dossier["imports"]
    console.print(
        f"[bold]Imports:[/bold] {imports['count']} APIs from {len(imports['dlls'])} DLLs"
        + (f", {imports['iat_stubs']} IAT stubs" if imports["iat_stubs"] else "")
    )
    for d in imports["dlls"]:
        console.print(f"  {untrusted_ident(d['dll'])} ({d['count']})")

    refs = dossier["references"]
    if refs["total"]:
        kinds = ", ".join(f"{k}={c}" for k, c in refs["by_kind"].items())
        console.print(f"[bold]References:[/bold] {refs['total']} ({kinds})")

    funcs = dossier["functions"]
    if funcs:
        console.print(
            f"[bold]Reversed:[/bold] {funcs['covered']}/{funcs['total']} functions "
            f"({funcs['total_bytes']:,} bytes in function list)"
        )

    near_match = dossier.get("near_match") or []
    if near_match:
        console.print(f"[bold]NEAR_MATCHING:[/bold] {len(near_match)} function(s)")
        for nm in near_match[:10]:
            console.print(f"  [dim]{nm['va']}[/dim] {untrusted_ident(nm['blocker'][:70])}")
        if len(near_match) > 10:
            console.print(f"  [dim]... and {len(near_match) - 10} more[/dim]")

    dispatch = dossier["dispatch_tables"]
    if dispatch:
        console.print(f"[bold]Dispatch tables:[/bold] {len(dispatch)} detected")
        for t in dispatch[:10]:
            console.print(
                f"  [dim]{t['va']}[/dim] ({untrusted_ident(t['section'])}, {t['entries']} entries, "
                f"{t['resolved']} resolved)"
            )

    library = dossier.get("library") or []
    if library:
        console.print(f"[bold]Library functions:[/bold] {len(library)} identified")
        for lib in library[:10]:
            console.print(
                f"  [dim]{lib['va']}[/dim] {untrusted_ident(_match_label(lib))} "
                f"({untrusted_ident(_library_label(lib))}, {lib['kind']}, conf {lib['confidence']:.2f})"
            )

    flirt_result = dossier["flirt"]
    if flirt_result is not None:
        console.print(
            f"[bold]FLIRT:[/bold] {len(flirt_result['matches'])} library function(s) "
            f"identified from {flirt_result['signature_count']} signatures"
        )
        for match in flirt_result["matches"]:
            if match.get("names"):
                console.print(f"  [dim]{match['va']}[/dim] {untrusted_ident(_match_label(match))}")
    else:
        console.print("[dim]FLIRT: skipped (no flirt_sigs/ in project)[/dim]")

    if fn_dossier is not None:
        _render_function_terminal(fn_dossier)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
