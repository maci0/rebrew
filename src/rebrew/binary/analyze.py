"""analyze.py — one-shot intelligence dossier for a target binary.

Combines the per-tool recon pieces into a single report: binary metadata
and sections, toolchain detection (diec -> PDB -> PE metadata -> heuristics), string census
with cross-references, import table + IAT stubs, a code-reference profile,
reversed-function coverage, dispatch-table detection, and (when the project
has FLIRT signatures) library identification.

Best-effort by design: every section is independently optional.  A binary
without PDB/flirt_sigs/function list still yields the sections that apply,
and one broken backend (e.g. diec missing) never aborts the others: its
section is null and ``unread`` names it.

    rebrew binary analyze                       # project target
    rebrew binary analyze other.exe             # any binary on disk
    rebrew binary analyze --json                # machine-readable dossier
"""

from __future__ import annotations

import logging
lazy import heapq
lazy import math
lazy import re
lazy import struct
lazy from collections import Counter
lazy from collections.abc import Callable, Sequence
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import MIN_STRING_LEN_HELP, TargetOption, console, json_print, untrusted_ident
lazy from rebrew.binary.analysis import SCAN_FAILED, STRING_KIND_NAMES
lazy from rebrew.cache_scope import PERSISTENT_CACHES
lazy from rebrew.config import load_config
lazy from rebrew.fact_cache import command_facts, image_key
lazy from rebrew.formats.binary_loader import is_ne
lazy from rebrew.utils import (
    TerminalTable,
    byte_size,
    clamped_nonneg_int,
    counted,
    floor_places,
    truncate_text,
    try_parse_int,
    visible_line,
)

logger = logging.getLogger(__name__)

app = typer.Typer(
    help="Print a binary's sections, compiler, strings, imports, coverage and library functions.",
    rich_markup_mode="rich",
    epilog=(
        "[bold]Examples:[/bold]\n\n"
        "  rebrew binary analyze  # Analyze the project target\n\n"
        "  rebrew binary analyze other.exe  # Analyze a specific binary\n\n"
        "  rebrew binary analyze --json\n\n"
        "Without a PDB, diec or flirt_sigs/ the part that needs it is left out."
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
    """Run the layered toolchain detector."""
    from rebrew.toolchain_detect import detect_toolchain

    info = detect_toolchain(binary)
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
    info: Any,
    min_len: int,
    top_n: int,
    all_refs: list[Any] | None = None,
    *,
    inventory_out: list[Any] | None = None,
) -> dict[str, Any]:
    """String census: count + the most-referenced strings.

    *all_refs* is the dossier's already-computed ``scan_references`` result;
    passing it keeps this section from re-disassembling every code section.
    *inventory_out*, when given, receives the scanned inventory so a later
    consumer (the per-function drill) does not rescan the data sections.
    """
    from rebrew.binary.analysis import iter_strings, string_refs

    strings = iter_strings(info, min_len=min_len)
    if inventory_out is not None:
        inventory_out.extend(strings)
    if not strings:
        return {"count": 0, "top": []}
    refs = string_refs(info, strings, all_refs)
    ref_counts = {s.va: len(refs.get(s.va, [])) for s in strings}
    # Only top_n survive; heapq.nlargest avoids sorting every string in a
    # large binary (O(n log k) vs O(n log n)). Ties keep sorted() order.
    top = (
        sorted(strings, key=lambda s: (ref_counts.get(s.va, 0), s.size), reverse=True)[:top_n]
        if top_n <= 0 or top_n >= len(strings)
        else heapq.nlargest(top_n, strings, key=lambda s: (ref_counts.get(s.va, 0), s.size))
    )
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


def _collect_imports(binary: Path, info: Any | None = None) -> dict[str, Any]:
    """Summarize imported APIs and stubs, or imported module counts for NE.

    *info* is the dossier's already-loaded :class:`BinaryInfo`; when omitted the
    NE path loads once.  Reusing it avoids a second full parse of the same NE.
    """
    from rebrew.formats.binary_loader import load_binary
    from rebrew.formats.import_table import find_import_stubs, read_imports

    # 16-bit NE (Borland Delphi/Turbo Pascal Windows): the loader parses the
    # module reference + imported names tables; the dossier reports each
    # imported module block (an ordinal-import group) so the DLL set shows.
    if (info is not None and info.format == "ne") or (info is None and is_ne(binary)):
        loaded = info if info is not None and info.format == "ne" else load_binary(binary)
        dlls = Counter[str]()
        for mod in loaded.ne_imports:
            dlls[mod.module] += 1
        return {
            "count": sum(dlls.values()),
            "dlls": [{"dll": d, "count": c} for d, c in dlls.most_common()],
            "iat_stubs": 0,
            "entries": [],
        }

    imports = read_imports(binary)
    if imports is None:
        raise ValueError("the import table could not be read")
    dlls = Counter[str]()
    for rec in imports:
        dlls[str(rec.get("dll", ""))] += 1
    stubs = find_import_stubs(binary)
    return {
        "count": len(imports),
        "dlls": [{"dll": d, "count": c} for d, c in dlls.most_common()],
        "iat_stubs": len(stubs),
        "entries": [
            {
                "dll": rec.get("dll", ""),
                "name": rec.get("name", ""),
                # .get(..., 0): a record without iat_va must not KeyError;
                # any raise reads as "Analyze failed", breaking the contract
                # that one broken backend never aborts the others.
                "iat_va": f"0x{(try_parse_int(rec.get('iat_va', 0)) or 0):08x}",
            }
            for rec in imports
        ],
    }


def _functions_by_library(imports: dict[str, Any]) -> list[tuple[str, int]]:
    """Each library of the imports section with its imported functions.

    ``dlls`` counts records, and an ELF library has one for itself, without a name.
    """
    entries = imports.get("entries", [])
    named = Counter(str(e["dll"]) for e in entries if e["name"])
    return [(d["dll"], named[d["dll"]] if entries else d["count"]) for d in imports["dlls"]]


def _collect_references(refs: list[Any]) -> dict[str, Any]:
    """Code-reference profile of *refs* (``scan_references``): total and count by kind."""
    kinds = Counter(r.kind for r in refs)
    return {"total": len(refs), "by_kind": dict(kinds.most_common())}


def _collect_far_calls(binary: Path, info: Any | None = None) -> list[dict[str, Any]] | None:
    """Catalog distinct 16-bit far-call targets (16-bit NE only).

    Delphi 1.0 code calls the RTL and other segments with ``lcall seg:off``.
    Selectors ≤ the segment count map to segment indices (Borland's index
    marker convention); higher selectors are loader-assigned (system/RTL)
    and reported unmapped.  Returns ``[{selector, offset, count, segment}]``
    sorted by count, or None for non-NE binaries.

    *info* is the dossier's already-loaded :class:`BinaryInfo`; when omitted a
    fresh load is used.  Reusing it avoids a second full parse of the same NE.
    """
    from rebrew.binary.analysis import extract_bytes, ne_code_segments, section_range
    from rebrew.formats.binary_loader import load_binary

    if info is not None:
        if info.format != "ne":
            return None
        loaded = info
    else:
        if not is_ne(binary):
            return None
        loaded = load_binary(binary)
    if loaded.ne_header is None:
        return None

    seg_count = loaded.ne_header.segment_count
    import capstone

    from rebrew.binary.analysis import capstone_handle

    md = capstone_handle(capstone.CS_ARCH_X86, capstone.CS_MODE_16, detail=False)
    targets: Counter[tuple[int, int]] = Counter()
    for name in ne_code_segments(loaded):
        rng = section_range(loaded, name)
        if rng is None:
            continue
        va, size = rng
        raw = extract_bytes(loaded, va, size)
        for _addr, _size, mnem, op_str in md.disasm_lite(raw[2:], va + 2):  # skip Borland marker
            if mnem == "lcall" and "," in op_str:
                seg_s, off_s = op_str.split(",", 1)
                try:
                    seg = int(seg_s.strip(), 0)
                    off = int(off_s.strip(), 0)
                except ValueError:
                    continue
                targets[seg, off] += 1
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
    return len(funcs), sum(clamped_nonneg_int(f.get("size") or 0) for f in funcs)


def _collect_functions(cfg: Any) -> dict[str, Any] | None:
    """Report coverage against the Ghidra inventory, or discovery totals and source counts.

    None outside a project: there is no function list to cover.
    """
    from rebrew.naming import load_data

    if getattr(cfg, "metadata_dir", None) is None:
        return None
    ghidra_funcs, existing, _covered = load_data(cfg)
    if ghidra_funcs:
        total = len(ghidra_funcs)
        total_bytes = sum(getattr(f, "size", 0) or 0 for f in ghidra_funcs)
        # A share counts only bindings present in the Ghidra inventory; the others
        # are counted beside it, since the reports list them as functions too.
        covered = len(existing.keys() & {f.va for f in ghidra_funcs})
        unlisted = len(existing) - covered
    else:
        # The discovery inventory supplies the totals when Ghidra is unavailable.
        total, total_bytes = _function_list_stats(cfg)
        covered = len(existing)
        unlisted = 0
    return {
        "total": total,
        "covered": covered,
        "unlisted": unlisted,
        "total_bytes": total_bytes,
    }


def _collect_near_match(cfg: Any) -> list[dict[str, Any]] | None:
    """The target's NEAR_MATCHING functions with their blocker guidance.

    The blocker text (written by ``rebrew diagnose near --fix-blocker`` / ``diff
    --fix-blocker``) carries the dominant verdict + the GA mutation
    operators to try.
    """
    metadata_dir = getattr(cfg, "metadata_dir", None)
    if metadata_dir is None:
        return None
    from rebrew.config.schema import target_module
    from rebrew.metadata.functions import canonical_status, load_metadata
    from rebrew.utils import preset_module_key

    # The targets of a project share one metadata file.
    wanted = preset_module_key(target_module(cfg))
    items: list[dict[str, Any]] = []
    for (module, va), entry in load_metadata(metadata_dir, deepcopy=False, slim=True).items():
        if wanted and preset_module_key(module) != wanted:
            continue
        # Canonicalize so legacy NEAR_MATCH (and mixed case) still lands
        # in the NEAR_MATCHING dossier section.
        if canonical_status(str(entry.get("status") or "")) == "NEAR_MATCHING":
            items.append(
                {
                    "va": f"0x{va:08x}",
                    "blocker": entry.get("blocker", ""),
                }
            )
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
    selected, or the scan finds no code.  *info* is the dossier's already-loaded
    binary; a second ``load_binary`` of the same path is not paid again.
    """
    if not getattr(cfg, "root", None):
        return None

    from rebrew.library.flirt import (
        ARCH_FAMILIES,
        code_regions,
        compile_signatures,
        load_signatures_for,
        match_text,
        signature_roots,
        unstated_matchers,
    )

    # Filter to the target's arch family first: python-flirt builds one
    # matcher for everything loaded, so a mixed-arch flirt_sigs/ is the
    # documented out-of-memory case and probes far slower.
    arch = ARCH_FAMILIES.get(getattr(info, "arch", "") or "", "")
    unstated: list[tuple[Path, str]] = []
    sigs = load_signatures_for(signature_roots(cfg.root), arch, unstated=unstated)
    matchers = [(compile_signatures(sigs), "")] if sigs else []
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


def _collect_library(
    cfg: Any, *, include_unknown_architecture: bool = False
) -> list[dict[str, Any]]:
    """Library-glue view: which VAs are library functions (identify-library).

    It reads the signature files :func:`_collect_flirt` read, which named those it left out.
    """
    from rebrew.library.identify import collect_candidates

    candidates = collect_candidates(
        cfg, include_unknown_architecture=include_unknown_architecture, quiet=True
    )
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
    return bool(getattr(sec, "is_code", False) or sec.name in (".text", "text"))


def _collect_vtordisp(info: Any) -> list[dict[str, Any]]:
    """vtordisp (MI thunk) detection in the code sections (reccmp-adapted)."""
    from rebrew.c_syntax.vtordisp import find_vtordisps

    found: list[Any] = []
    data = info.data
    for sec in info.sections.values():
        if not _is_exec_section(sec):
            continue
        # sec.va is inside its own section, so the file offset is the section's
        # own file_offset; no containment scan needed.
        code = data[sec.file_offset : sec.file_offset + sec.raw_size]
        found.extend(find_vtordisps(code, sec.va))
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


def _float_const_text(value: float, size: int) -> str:
    """Shortest text that re-parses to the same stored bytes.

    ``repr`` of a float32 widened to double spells the exact binary value
    (``0.1f`` reads ``0.10000000149011612``), which a reader recompiling
    the literal as a double gets wrong bytes for.  The shortest ``.Ng``
    spelling that packs back to the same 4/8 bytes is the constant the
    binary actually holds.  Non-finite values keep ``repr`` (``inf`` /
    ``nan`` have no shorter packing-stable spelling).
    """
    if not math.isfinite(value):
        return repr(value)
    fmt = "<f" if size == 4 else "<d"
    packed = struct.pack(fmt, value)
    for prec in range(1, 18):
        text = format(value, f".{prec}g")
        try:
            if struct.pack(fmt, float(text)) == packed:
                return text
        except OverflowError:
            continue
    return repr(value)


def _collect_float_consts(info: Any) -> list[dict[str, Any]]:
    """Float constant pool referenced from code (reccmp-adapted), kept per image."""
    from rebrew.formats.binary_loader import va_to_file_offset

    if not PERSISTENT_CACHES.get():
        return _scan_float_consts(info)
    facts = command_facts("float-constants", __file__, va_to_file_offset.__code__.co_filename)
    found: list[dict[str, Any]] = facts.get(image_key(info), lambda: _scan_float_consts(info))
    return found


def _scan_float_consts(info: Any) -> list[dict[str, Any]]:
    from rebrew.c_syntax.float_const import find_float_consts
    from rebrew.formats.binary_loader import va_to_file_offset

    code_regions: list[tuple[int, bytes]] = []
    const_regions: list[tuple[int, int]] = []
    data = info.data
    for sec in info.sections.values():
        # sec.va is inside its own section: the file offset is sec.file_offset.
        raw = data[sec.file_offset : sec.file_offset + sec.raw_size]
        if _is_exec_section(sec):
            code_regions.append((sec.va, raw))
        elif sec.name in (".rdata", ".rodata", "rdata", ".sdata"):
            const_regions.append((sec.va, sec.va + sec.raw_size))
    if not code_regions:
        return []
    from rebrew.config import arch_byte_order

    order = arch_byte_order(str(getattr(info, "arch", "") or ""), getattr(info, "endian", "") or "")

    def _read_const(va: int, size: int) -> bytes:
        off = va_to_file_offset(info, va)
        return data[off : off + size] if off >= 0 else data[off:][:size]

    consts = list(
        find_float_consts(
            code_regions,
            const_regions,
            _read_const,
            byte_order=order,
        )
    )
    return [
        {"va": f"0x{c.address:08x}", "size": c.size, "value": _float_const_text(c.value, c.size)}
        for c in consts
    ]


def standalone_config(binary: Path) -> Any:
    """The stand-in config :func:`build_dossier` reads for *binary* outside a project.

    No root, metadata or reversed sources, so the project-scoped dossier
    sections (functions, near-match metadata, FLIRT) are null and ``library``
    is left out.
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
    info: Any | None = None,
    shared: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the full intelligence dossier for *binary*.

    Every section is collected on its own.  A section whose scan raised is
    null and named in ``unread`` (reason :data:`SCAN_FAILED`); the others
    are kept.  A null section ``unread`` does not name does not apply (no
    project, or not an NE binary).  ``library`` needs a project and is left
    out without one.  This is the single testable entry point (mirrors
    ``collect_status``).
    """
    from rebrew.binary.analysis import scan_references
    from rebrew.formats.binary_loader import load_binary

    # Shared load serves both the dossier and a function's drill (a second
    # load_binary re-entered the cache for the same image).
    info = info if info is not None else load_binary(binary)
    unread: list[dict[str, str]] = []

    def read(name: str, collect: Callable[[], Any]) -> Any:
        try:
            return collect()
        except Exception:  # one failed scan never aborts the dossier; ``unread`` names it
            logger.debug("%s scan failed for %s", name, binary, exc_info=True)
            unread.append({"section": name, "reason": SCAN_FAILED})
            return None

    # One full code-section disassembly feeds both the string census and the
    # reference profile; scanned twice, it doubled the dossier's slowest step.
    # *shared*, when given, publishes that scan and the string inventory so
    # a per-function drill appended below reuses them instead of rescanning.
    inventory: list[Any] = []
    all_refs: list[Any] | None = read("references", lambda: scan_references(info))
    if shared is not None:
        shared["all_refs"] = all_refs
    dispatch = (
        _collect_dispatch(info, cfg, strict=True)
        if strict_dispatch
        else read("dispatch_tables", lambda: _collect_dispatch(info, cfg))
    )
    dossier: dict[str, Any] = {
        "binary": str(binary),
        "meta": _collect_binary_meta(info),
        "toolchain": read("toolchain", lambda: _collect_toolchain(binary)),
        "strings": read(
            "strings",
            lambda: _collect_strings(
                info,
                min_len,
                top_n,
                all_refs,
                inventory_out=inventory if shared is not None else None,
            ),
        ),
        "imports": read("imports", lambda: _collect_imports(binary, info)),
        "references": None if all_refs is None else _collect_references(all_refs),
        "far_calls": read("far_calls", lambda: _collect_far_calls(binary, info)),
        "functions": read("functions", lambda: _collect_functions(cfg)),
        "near_match": read("near_match", lambda: _collect_near_match(cfg)),
        "dispatch_tables": dispatch,
        "vtordisp": read("vtordisp", lambda: _collect_vtordisp(info)),
        "float_consts": read("float_consts", lambda: _collect_float_consts(info)),
        "flirt": read(
            "flirt",
            lambda: _collect_flirt(
                cfg, info, include_unknown_architecture=include_unknown_architecture
            ),
        ),
    }
    if getattr(cfg, "root", None) is not None:
        dossier["library"] = read(
            "library",
            lambda: _collect_library(
                cfg, include_unknown_architecture=include_unknown_architecture
            ),
        )
    # Only a completed census is reusable: a failed/empty read leaves the
    # drill to scan (its .text fallback differs from the census).
    if shared is not None and dossier["strings"] is not None and dossier["strings"].get("count"):
        shared["strings"] = inventory
    dossier["unread"] = unread
    if strict_dispatch:
        dossier["dispatch_name_context"] = "unavailable"
        dossier["dispatch_scan_status"] = "partial"
    return dossier


# ---------------------------------------------------------------------------
# Per-function drill (--function) and Markdown report (--output)
# ---------------------------------------------------------------------------

#: Sections of the per-function dossier: label, key, then the columns as
#: ``(head, field)``. The terminal and Markdown renderers walk the same list.
_DRILL_SECTIONS: tuple[tuple[str, str, tuple[tuple[str, str], ...]], ...] = (
    ("Callers", "callers", (("Call site", "from_va"), ("Name", "name"))),
    ("Callees", "callees", (("Address", "to_va"), ("Name", "name"), ("Kind", "kind"))),
    ("Strings", "strings", (("Address", "va"), ("Text", "text"))),
    ("Globals", "globals", (("Address", "va"), ("Kind", "kind"))),
    ("Imports", "imports", (("IAT slot", "slot"), ("Name", "name"))),
)

#: Fields of a drill row that hold an address.
_DRILL_ADDRESSES = frozenset({"from_va", "to_va", "va", "slot"})


def _drill_cells(row: dict[str, Any], columns: tuple[tuple[str, str], ...]) -> list[str]:
    """One drill row as text, addresses in hex."""
    return [
        f"0x{row[field]:08x}" if field in _DRILL_ADDRESSES else str(row[field] or "")
        for _head, field in columns
    ]


def _render_function_terminal(fn: dict[str, Any]) -> None:
    """Render the --function drill as rich terminal output."""
    console.print(
        f"\n[bold]Function:[/bold] {untrusted_ident(fn['name'])} (0x{fn['va']:08x}, "
        f"{byte_size(fn['size'] or '?')}, {untrusted_ident(fn['status'] or 'no status')})"
    )
    if fn.get("cflags"):
        console.print(f"  [dim]cflags: {untrusted_ident(fn['cflags'])}[/dim]")
    if fn.get("blocker"):
        console.print(f"  [yellow]blocker:[/yellow] {untrusted_ident(fn['blocker'])}")
    if fn.get("note"):
        console.print(f"  [dim]note: {untrusted_ident(fn['note'])}[/dim]")

    unread = {u["section"] for u in fn.get("unread") or []}
    for label, key, columns in _DRILL_SECTIONS:
        rows = fn.get(key) or []
        console.print(f"[bold]{label}:[/bold]")
        if not rows:
            missing = "not read (its scan failed)" if key in unread else "none"
            console.print(f"  [dim]{missing}[/dim]")
        for r in rows[:12]:
            console.print("  " + "  ".join(map(untrusted_ident, _drill_cells(r, columns))).rstrip())
        if len(rows) > 12:
            console.print(f"  [dim]… and {len(rows) - 12:,} more[/dim]")


def _md_text(value: object) -> str:
    """*value* as one line of Markdown prose: no HTML, link or emphasis starts in it."""
    return re.sub(r"[<*|]|(?<=\])\(", lambda m: "\\" + m[0], visible_line(value))


def _md_code(value: object) -> str:
    """*value* as a code span that a table cell can hold, or "" for no text."""
    text = visible_line(value)
    if not text:
        return ""
    # GitHub reads an escaped pipe in a cell before it reads the code span.
    text = text.replace("|", "\\|")
    fence = "`" * (max(map(len, re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text[0] in "` " or text[-1] in "` " else ""
    return f"{fence}{pad}{text}{pad}{fence}"


def _md_table(
    heads: Sequence[str], rows: Sequence[Sequence[str]], *, intro: str = "", once: str = ""
) -> list[str]:
    """*intro* and a table, a head that starts with ``>`` right-aligned.

    A column named in *once* that would repeat one value in every row is said
    after *intro* instead. Cells are padded, so the source reads as a table too.
    """
    said = [intro] if intro else []
    keep = list(range(len(heads)))
    for index, head in enumerate(heads):
        values = {row[index] for row in rows}
        if head.lstrip(">") in once.split(", ") and len(rows) > 1 and len(values) == 1:
            keep.remove(index)
            if value := values.pop():
                said.append(f"{head.lstrip('>')}: {value}.")
    right = [heads[i].startswith(">") for i in keep]
    lines = [[heads[i].lstrip(">") for i in keep], *([row[i] for i in keep] for row in rows)]
    # One long cell must not pad every other row.
    widths = [min(40, max(3, *map(len, column))) for column in zip(*lines, strict=True)]
    drawn = [
        "| "
        + " | ".join(
            cell.rjust(width) if side else cell.ljust(width)
            for cell, width, side in zip(cells, widths, right, strict=True)
        )
        + " |"
        for cells in lines
    ]
    # A head without a colon is centered on GitHub, above cells that are not.
    rule = "|".join(
        ("-" if side else ":") + "-" * width + (":" if side else "-")
        for width, side in zip(widths, right, strict=True)
    )
    return [*([" ".join(said), ""] if said else []), drawn[0], f"|{rule}|", *drawn[1:]]


def _md_function(fn: dict[str, Any]) -> list[str]:
    """The --function drill as the last section of the Markdown report."""
    out = ["", f"## Function {_md_code(fn['name'])}", "", f"- Address: `0x{fn['va']:08x}`"]
    if fn["size"]:
        out.append(f"- Size: {counted(fn['size'], 'byte')}")
    out.append(f"- Status: {_md_text(fn['status'] or 'none recorded')}")
    if fn.get("cflags"):
        out.append(f"- CFLAGS: {_md_code(fn['cflags'])}")
    out += [
        f"- {label}: {_md_text(fn[key])}"
        for label, key in (("Blocker", "blocker"), ("Note", "note"))
        if fn.get(key)
    ]
    unread = [u["section"] for u in fn.get("unread") or []]
    empty: list[str] = []
    for label, key, columns in _DRILL_SECTIONS:
        rows = fn.get(key) or []
        if not rows:
            empty += [key] if key not in unread else []
            continue
        cells = [[_md_code(cell) for cell in _drill_cells(row, columns)] for row in rows]
        out += ["", f"### {label}", "", *_md_table([head for head, _field in columns], cells)]
    if empty:
        out += ["", f"This function has no {' and no '.join(empty)}."]
    if unread:
        out += ["", f"Not read, the scan failed: {', '.join(unread)}."]
    return out


def _render_markdown(
    dossier: dict[str, Any], fn: dict[str, Any] | None, *, root: Path | None = None
) -> str:
    """Render the full dossier as a Markdown report (for --output).

    The binary is named by its path from *root*, or by its file name: the report
    leaves the machine that wrote it.
    """
    meta = dossier["meta"]
    binary = Path(dossier["binary"])
    out: list[str] = [f"# {_md_text(binary.name)}", ""]
    if root is not None and binary.is_relative_to(root):
        out.append(f"- File: {_md_code(binary.relative_to(root).as_posix())}")
    out += [
        f"- Format: {_md_text(meta['format']).upper()}, image base `0x{meta['image_base']:08x}`",
        f"- Code: {counted(meta['text_size'], 'byte')} at `0x{meta['text_va']:08x}`",
        "",
        "## Sections",
        "",
        *_md_table(
            ("Name", "Address", ">Bytes", ">Bytes in file", ">File offset"),
            [
                (
                    _md_code(sec["name"]),
                    f"`{sec['va']}`",
                    f"{sec['size']:,}",
                    f"{sec['raw_size']:,}",
                    f"`0x{sec['file_offset']:x}`",
                )
                for sec in meta["sections"]
            ],
        ),
    ]

    unread = sorted(u["section"] for u in dossier["unread"])
    tc = dossier["toolchain"]
    if "toolchain" not in unread:
        out += ["", "## Toolchain", ""]
        if tc and tc["family"] != "unknown":
            from rebrew.toolchain_detect import backend_display_name, compiler_name

            compiler = compiler_name(tc["family"], tc["version_hint"])
            out.append(f"- Compiler: {_md_text(compiler)} ({tc['confidence']} confidence)")
            if tc["flags"]:
                out.append(f"- Flags: {_md_code(' '.join(tc['flags']))}")
            if tc.get("opt_level"):
                out.append(f"- Optimization, from the generated code: {_md_code(tc['opt_level'])}")
            detector = backend_display_name(tc.get("detected_by") or "heuristics")
            out.append(f"- Detected by: {_md_text(detector)}")
            if tc["evidence"]:
                out += ["- Evidence:", *(f"  - {_md_text(e)}" for e in tc["evidence"])]
        else:
            out.append("Not identified.")

    strings = dossier["strings"]
    if strings:
        top = strings["top"]
        intro = counted(strings["count"], "string") + "."
        if 0 < len(top) < strings["count"]:
            intro += f" The table has the {len(top):,} with the most references."
        rows = [
            (
                f"`{s['va']}`",
                f"{s['size']:,}",
                STRING_KIND_NAMES.get(s["kind"], s["kind"]),
                f"{s['refs']:,}",
                _md_code(s["text"]),
            )
            for s in top
        ]
        heads = ("Address", ">Bytes", "Encoding", ">References", "Text")
        out += ["", "## Strings", ""]
        out += _md_table(heads, rows, intro=intro, once="Encoding") if rows else [intro]

    imports = dossier["imports"]
    if imports:
        dlls = imports["dlls"]
        library = "DLL" if meta["format"] in ("pe", "ne") else "Library"
        out += ["", "## Imports", ""]
        if meta["format"] == "ne":
            # An NE module table names modules; its functions are not counted.
            out += [
                counted(len(dlls), "module") + ".",
                *([""] if dlls else []),
                *(f"- {_md_code(d['dll'])}" for d in dlls),
            ]
        else:
            stubs = imports.get("iat_stubs", 0)
            libraries = _functions_by_library(imports)
            out.append(
                counted(sum(count for _, count in libraries), "function")
                + (f" and {counted(stubs, 'import stub')}" if stubs else "")
                + "."
            )
            if dlls:
                out += [
                    "",
                    *_md_table(
                        (library, ">Functions"),
                        [
                            (_md_code(name) or "not recorded", f"{count:,}")
                            for name, count in libraries
                        ],
                    ),
                ]

    refs = dossier["references"]
    if refs:
        out += ["", "## References", "", f"{counted(refs['total'], 'reference')} from code."]
        if refs["by_kind"]:
            out += [
                "",
                *_md_table(
                    ("Kind", ">Count"),
                    [(_md_code(kind), f"{count:,}") for kind, count in refs["by_kind"].items()],
                ),
            ]

    funcs = dossier["functions"]
    if funcs and (funcs["covered"] or funcs["total"]):
        out += ["", "## Functions", ""]
        if funcs["total"]:
            unlisted = funcs.get("unlisted", 0)
            size = counted(funcs["total_bytes"], "byte")
            out += [
                f"- Function list: {counted(funcs['total'], 'function')}, {size}",
                f"- With source: {funcs['covered']:,} of {funcs['total']:,}"
                + (f", and {counted(unlisted, 'function')} outside the list" if unlisted else ""),
            ]
        else:
            out.append(f"- With source: {funcs['covered']:,}. The project has no function list.")

    near_match = dossier.get("near_match") or []
    if near_match:
        rows = [(f"`{nm['va']}`", _md_text(nm["blocker"] or "")) for nm in near_match]
        out += ["", "## NEAR_MATCHING", "", f"{counted(len(rows), 'function')}.", ""]
        if any(blocker for _va, blocker in rows):
            out += _md_table(("Address", "Blocker"), rows)
        else:
            out.append(", ".join(va for va, _blocker in rows))

    dispatch = dossier["dispatch_tables"]
    if dispatch:
        out += [
            "",
            "## Dispatch tables",
            "",
            *_md_table(
                ("Address", "Section", ">Entries", ">Resolved"),
                [
                    (
                        f"`{t['va']}`",
                        _md_code(t["section"]),
                        f"{t['entries']:,}",
                        f"{t['resolved']:,}",
                    )
                    for t in dispatch
                ],
            ),
        ]

    library_rows = dossier.get("library") or []
    if library_rows:
        out += [
            "",
            "## Library functions",
            "",
            *_md_table(
                ("Address", "Name", "Library", "Kind", ">Confidence"),
                [
                    (
                        f"`{lib['va']}`",
                        _md_code(_match_label(lib)),
                        _md_text(_library_label(lib)),
                        lib["kind"],
                        f"{floor_places(lib['confidence'], 2):.2f}",
                    )
                    for lib in library_rows
                ],
                intro=f"{counted(len(library_rows), 'function')}.",
                once="Library, Kind, Confidence",
            ),
        ]

    flirt_result = dossier["flirt"]
    if flirt_result is not None:
        matches = flirt_result["matches"]
        intro = (
            f"{counted(len(matches), 'function')} from "
            f"{counted(flirt_result['signature_count'], 'signature')}."
        )
        if skipped := flirt_result["skipped_zero_fill"]:
            intro += f" Left out: {counted(skipped, 'match')} on zero fill."
        if skipped := flirt_result["skipped_same_name_overlap"]:
            intro += f" Left out: {counted(skipped, 'match')} of a name matched just before."
        out += ["", "## FLIRT", "", intro]
        if matches:
            out += [
                "",
                *_md_table(
                    ("Address", ">Bytes", "Name"),
                    [
                        (f"`{m['va']}`", f"{m['size']:,}", _md_code(_match_label(m)))
                        for m in matches
                    ],
                ),
            ]
    elif "flirt" not in unread:
        out += ["", "## FLIRT", "", "Not run: no signature file applies to this binary."]

    if unread:
        out += ["", "## Not read", "", "The scans of these parts failed:", ""]
        out += [f"- `{name}`" for name in unread]

    if fn is not None:
        out += _md_function(fn)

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
        rich_help_panel="Signature files",
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Print a binary's sections, compiler, strings, imports, coverage and library functions."""
    from rebrew.cli import error_exit, option_default, require_non_negative

    top_strings = require_non_negative(
        option_default(top_strings, 10),
        "--top-strings",
        json_mode=option_default(json_output, False),
    )
    min_len = require_non_negative(
        option_default(min_len, 4),
        "--min-len",
        json_mode=option_default(json_output, False),
    )

    cfg: Any
    try:
        cfg = load_config(target=target)
    except FileNotFoundError:
        # Standalone (no project): the binary argument is required; build_dossier
        # guards every cfg access, skipping project sections (FLIRT sigs,
        # library headers, near-match metadata).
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
        error_exit("--output cannot be combined with --json", json_mode=True, kind="usage")

    fn_dossier: dict[str, Any] | None = None
    try:
        # One load serves the dossier and the function drill (was two).
        shared_info = None
        if function_va is not None:
            from rebrew.formats.binary_loader import load_binary

            shared_info = load_binary(binary)
        # The drill below reuses this dossier's reference scan and string
        # census instead of disassembling .text and rescanning sections.
        shared_scans: dict[str, Any] = {}
        dossier = build_dossier(
            cfg,
            binary,
            min_len=min_len,
            top_n=top_strings,
            include_unknown_architecture=include_unknown_architecture,
            info=shared_info,
            shared=shared_scans if function_va is not None else None,
        )
        if function_va is not None:
            from rebrew.binary.describe import build_dossier as build_function_dossier
            from rebrew.cli import parse_va

            va = parse_va(function_va, json_mode=json_output)
            # function_va is not None here, so the load above already ran and
            # shared_info holds its BinaryInfo; assert narrows None for ty.
            assert shared_info is not None
            fn_dossier = build_function_dossier(
                cfg,
                shared_info,
                va,
                all_refs=shared_scans.get("all_refs"),
                strings=shared_scans.get("strings"),
            )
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

        atomic_write_text(
            output,
            _render_markdown(dossier, fn_dossier, root=getattr(cfg, "root", None)),
            encoding="utf-8",
        )
        console.print(f"Wrote {untrusted_ident(output)}")
        if fn_dossier is not None:
            console.print(f"The report has a section on the function at 0x{fn_dossier['va']:08x}")
        return

    meta = dossier["meta"]
    console.print(
        f"[bold]{untrusted_ident(dossier['binary'])}[/bold] ({meta['format']}, "
        f"image base 0x{meta['image_base']:08x})"
    )

    console.print()
    table = TerminalTable(title="Sections")
    table.add_column("Name")
    table.add_column("VA")
    table.add_column("Size", justify="right")
    table.add_column("Raw size", justify="right")
    table.add_column("File offset")
    for sec in meta["sections"]:
        table.add_row(
            untrusted_ident(sec["name"]),
            sec["va"],
            byte_size(sec["size"]),
            byte_size(sec["raw_size"]),
            f"0x{sec['file_offset']:08x}",
        )
    console.print(table)
    console.print()

    tc = dossier["toolchain"]
    if tc and tc["family"] != "unknown":
        from rebrew.toolchain_detect import compiler_name

        console.print(
            f"[bold]Toolchain:[/bold] {compiler_name(tc['family'], tc['version_hint'])} "
            f"({tc['confidence']} confidence)"
            + (f", flags: {' '.join(tc['flags'])}" if tc["flags"] else "")
            + (f", opt: {tc['opt_level']}" if tc.get("opt_level") else "")
        )
    else:
        console.print("[dim]Toolchain: not identified[/dim]")

    unread = {u["section"] for u in dossier["unread"]}
    strings = dossier["strings"]
    if strings:
        console.print(f"[bold]Strings:[/bold] {strings['count']:,}")
        for s in strings["top"]:
            console.print(
                f"  [dim]{s['va']}[/dim] ({counted(s['refs'], 'reference')}): "
                f"{untrusted_ident(repr(s['text']))}"
            )

    imports = dossier["imports"]
    if imports:
        libraries = _functions_by_library(imports)
        console.print(
            f"[bold]Imports:[/bold] {sum(count for _, count in libraries):,} "
            f"from {counted(sum(1 for name, _ in libraries if name), 'library')}"
            + (f", {counted(imports['iat_stubs'], 'import stub')}" if imports["iat_stubs"] else "")
        )
        for name, count in libraries:
            console.print(f"  {untrusted_ident(name) or 'library not recorded'} ({count:,})")

    refs = dossier["references"]
    if refs and refs["total"]:
        kinds = ", ".join(f"{c} {k}" for k, c in refs["by_kind"].items())
        console.print(f"[bold]References:[/bold] {refs['total']:,} ({kinds})")

    funcs = dossier["functions"]
    if funcs:
        console.print(
            f"[bold]Reversed:[/bold] {funcs['covered']} of {funcs['total']} functions "
            f"({byte_size(funcs['total_bytes'])} in the function list)"
        )

    near_match = dossier.get("near_match") or []
    if near_match:
        console.print(f"[bold]NEAR_MATCHING:[/bold] {counted(len(near_match), 'function')}")
        for nm in near_match[:10]:
            console.print(
                f"  [dim]{nm['va']}[/dim] {untrusted_ident(truncate_text(nm['blocker'], 70, mark='…'))}"
            )
        if len(near_match) > 10:
            console.print(f"  [dim]… and {len(near_match) - 10:,} more[/dim]")

    dispatch = dossier["dispatch_tables"]
    if dispatch:
        console.print(f"[bold]Dispatch tables:[/bold] {len(dispatch)}")
        for t in dispatch[:10]:
            console.print(
                f"  [dim]{t['va']}[/dim] ({untrusted_ident(t['section'])}, {t['entries']} entries, "
                f"{t['resolved']} resolved)"
            )

    library = dossier.get("library") or []
    if library:
        console.print(f"[bold]Library functions:[/bold] {len(library)}")
        for lib in library[:10]:
            console.print(
                f"  [dim]{lib['va']}[/dim] {untrusted_ident(_match_label(lib))} "
                f"({untrusted_ident(_library_label(lib))}, {lib['kind']}, confidence {floor_places(lib['confidence'], 2):.2f})"
            )

    flirt_result = dossier["flirt"]
    if flirt_result is not None:
        console.print(
            f"[bold]FLIRT:[/bold] {counted(len(flirt_result['matches']), 'library function')} "
            f"identified from {flirt_result['signature_count']} signatures"
        )
        for match in flirt_result["matches"]:
            if match.get("names"):
                console.print(f"  [dim]{match['va']}[/dim] {untrusted_ident(_match_label(match))}")
    elif "flirt" not in unread:
        console.print("[dim]FLIRT: not run (no signature file applies to this binary)[/dim]")

    for name in sorted(unread):
        console.print(f"[yellow]Not read:[/yellow] {name} (its scan failed)")

    if fn_dossier is not None:
        _render_function_terminal(fn_dossier)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
