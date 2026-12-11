"""symbolize.py - Rewrite raw data addresses in a C source to the globals the reference relocates.

A source that spells an operand as a bare address (``*(int *) 0x10034618``)
can match the instruction bytes while the image lacks the base relocation the
reference has at that operand: the original code named a symbol there. For
each of the file's functions, the reference's base relocations are compared
with the raw link's at the same function offsets. A site the build lacks whose
target lies inside a named data row the link defines becomes ``&name``, or
``((char *) &name + 0xOFF)`` for an interior address.

The CLI presentation lives in ``rebrew.c_syntax.symbolize_cli``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
lazy import bisect
lazy from pathlib import Path, PureWindowsPath

lazy from rebrew.config import target_module
lazy from rebrew.metadata.bindings import read_source_bindings
lazy from rebrew.source.rename_ops import c_name_from_symbol
lazy from rebrew.utils import fold_ident, resolved_path, try_parse_int

# ---------------------------------------------------------------------------
# Relocation sites
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DataRow:
    """A named data row the link defines: reference VA, extent, and its C name."""

    va: int
    size: int
    name: str


def defined_data_rows(cfg: Any, link_symbols: set[str], *, unique: bool = False) -> list[DataRow]:
    """Named data rows whose native symbol the link defines, sorted by VA.

    ``link_symbol`` wins over ``_`` + ``name``. Layout spans and import slots
    are skipped: neither is a symbol the source can name.
    """
    from rebrew.metadata.data import load_data_metadata, module_visible_to_target
    from rebrew.utils import is_safe_c_ident

    rows: list[DataRow] = []
    module_visible: dict[str, bool] = {}
    for (module, va), fields in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        name = str(fields.get("name") or "")
        if not name:
            continue
        visible = module_visible.get(module)
        if visible is None:
            visible = bool(module_visible_to_target(module, cfg))
            module_visible[module] = visible
        if (
            not visible
            or fields.get("storage_kind") in ("span", "import")
            or (unique and (fields.get("storage_kind") == "alias" or not fields.get("size")))
        ):
            continue
        symbol = str(fields.get("link_symbol") or f"_{name}")
        c_name = symbol[1:]
        if symbol not in link_symbols or not symbol.startswith("_") or not is_safe_c_ident(c_name):
            continue
        rows.append(DataRow(va, max(try_parse_int(fields.get("size") or 1) or 1, 1), c_name))
    return sorted(rows, key=lambda row: (row.va, row.name))


def symbolic_expression(
    value: int,
    rows: list[DataRow],
    starts: list[int],
    ends_prefix_max: list[int] | None = None,
) -> str | None:
    """``&name`` or ``((char *) &name + 0xOFF)`` for *value*, from the nearest row containing it.

    With *ends_prefix_max* (prefix-max of row ends, as in :func:`_containing_rows`)
    the backward scan stops once every earlier row ends at or before *value*,
    instead of walking all rows starting before *value* on a gap miss.
    """
    for index in range(bisect.bisect_right(starts, value) - 1, -1, -1):
        if ends_prefix_max is not None and ends_prefix_max[index] <= value:
            break
        row = rows[index]
        if value < row.va + row.size:
            offset = value - row.va
            return f"&{row.name}" if offset == 0 else f"((char *) &{row.name} + {offset:#x})"
    return None


def _containing_rows(
    value: int, rows: list[DataRow], starts: list[int], ends_prefix_max: list[int]
) -> int:
    """How many rows contain *value* (rows sorted by VA), capped at 2.

    Only rows starting at or before *value* can contain it.  The prefix-max
    end list bounds that prefix's reach in one probe: if even the furthest
    end does not cover *value*, no row does.  Otherwise the backward scan
    stops at the first start whose prefix-max end is at or before *value* —
    every earlier row also ends at or before *value* — so overlapping rows
    are counted exactly without scanning rows that cannot match.
    """
    hi = bisect.bisect_right(starts, value)
    if hi == 0 or ends_prefix_max[hi - 1] <= value:
        return 0
    count = 0
    for index in range(hi - 1, -1, -1):
        if ends_prefix_max[index] <= value:
            break
        row = rows[index]
        if value < row.va + row.size:
            count += 1
            if count > 1:
                break
    return count


def _sites_in(spans: list[tuple[int, int]], starts: list[int], va: int, size: int) -> set[int]:
    """Offsets from *va* of the fixups inside ``[va, va + size)``."""
    lo, hi = bisect.bisect_left(starts, va), bisect.bisect_left(starts, va + size)
    return {spans[i][0] - va for i in range(lo, hi)}


def object_names(source: Path) -> set[str]:
    """Object file names a build gives *source*: ``net.c.obj`` (CMake) and ``net.obj``."""
    return {fold_ident(f"{source.name}.obj"), fold_ident(f"{source.stem}.obj")}


@dataclass(slots=True)
class SiteReport:
    """What the reference relocates in a file's functions and the build does not."""

    targets: dict[str, dict[int, str]]  # function -> target value -> expression
    unresolved: list[dict[str, Any]]
    unlinked: list[str]


@dataclass(slots=True)
class RelocationImages:
    """Binary/map state shared across :func:`missing_relocations` for one build.

    ``findings`` and other multi-file callers load this once per target so each
    source does not re-read the link map and both PE images.
    """

    symbols: list[Any]
    rows: list[DataRow]
    row_starts: list[int]
    row_ends_prefix_max: list[int]
    reference: Any
    ref_spans: list[tuple[int, int]]
    got_spans: list[tuple[int, int]]
    ref_starts: list[int]
    got_starts: list[int]
    widths: dict[int, int]


def relocation_images(
    cfg: Any, built: Path, link_map: Path, *, unique: bool = False
) -> RelocationImages:
    """Load the link map and PE images once for many per-source relocation scans."""
    from rebrew.data.ownership import decode_link_map, parse_link_map
    from rebrew.formats.binary_loader import load_binary
    from rebrew.formats.relocations import relocation_spans

    symbols = parse_link_map(decode_link_map(link_map.read_bytes()), image=built)
    rows = defined_data_rows(
        cfg, {sym.name for sym in symbols if not sym.is_function}, unique=unique
    )
    row_starts = [row.va for row in rows]
    # Prefix-max of row ends: the unique-site check bisects for containment
    # instead of scanning every row per site.
    row_ends_prefix_max: list[int] = []
    furthest_end = 0
    for row in rows:
        furthest_end = max(furthest_end, row.va + row.size)
        row_ends_prefix_max.append(furthest_end)

    reference = load_binary(Path(cfg.target_binary))
    ref_spans = relocation_spans(reference)
    got_spans = relocation_spans(load_binary(built))
    return RelocationImages(
        symbols=symbols,
        rows=rows,
        row_starts=row_starts,
        row_ends_prefix_max=row_ends_prefix_max,
        reference=reference,
        ref_spans=ref_spans,
        got_spans=got_spans,
        ref_starts=[address for address, _ in ref_spans],
        got_starts=[address for address, _ in got_spans],
        widths=dict(ref_spans),
    )


def missing_relocations(
    cfg: Any,
    source: Path,
    built: Path,
    link_map: Path,
    *,
    unique: bool = False,
    images: RelocationImages | None = None,
    image_cache: dict[tuple[str, str, bool], RelocationImages] | None = None,
) -> SiteReport:
    """Reference-relocated operands the raw link lacks in *source*'s functions.

    A function counts when its row names *source* and the map places its
    symbol in *source*'s object. Fixups are compared by offset from each
    function's start, so a build whose layout drifted is compared correctly.

    Pass *images* from :func:`relocation_images`, or an *image_cache* dict that
    this function fills, when scanning many sources against the same build;
    otherwise the map and PE images load here.
    """
    from rebrew.formats.binary_loader import extract_bytes_at_va

    if images is None and image_cache is not None:
        key = (str(built), str(link_map), unique)
        images = image_cache.get(key)
        if images is None:
            images = relocation_images(cfg, built, link_map, unique=unique)
            image_cache[key] = images
    cache = images if images is not None else relocation_images(cfg, built, link_map, unique=unique)
    objects = object_names(source)
    built_functions = {
        sym.name: sym.va
        for sym in cache.symbols
        if sym.is_function and fold_ident(PureWindowsPath(sym.object).name) in objects
    }
    rows = cache.rows
    row_starts = cache.row_starts
    row_ends_prefix_max = cache.row_ends_prefix_max
    reference = cache.reference
    ref_spans = cache.ref_spans
    got_spans = cache.got_spans
    ref_starts = cache.ref_starts
    got_starts = cache.got_starts
    widths = cache.widths

    report = SiteReport({}, [], [])
    claimed: set[tuple[str, int]] = set()
    annotations = read_source_bindings(
        source,
        target_name=target_module(cfg),
        base_dir=cfg.root,
        metadata_dir=cfg.metadata_dir,
        project_root=getattr(cfg, "root", None),
    )
    for ann in annotations:
        if not ann.is_function or ann.size <= 0:
            continue
        symbol = ann.symbol or (f"_{ann.name}" if ann.name else "")
        built_va = built_functions.get(symbol)
        if built_va is None:
            report.unlinked.append(symbol or f"0x{ann.va:08x}")
            continue
        function = c_name_from_symbol(symbol)
        missing = _sites_in(ref_spans, ref_starts, ann.va, ann.size) - _sites_in(
            got_spans, got_starts, built_va, ann.size
        )
        for offset in sorted(missing):
            site = ann.va + offset
            raw = extract_bytes_at_va(reference, site, widths[site], trim_padding=False)
            if raw is None:
                continue
            value = int.from_bytes(raw, "little")
            expression = symbolic_expression(value, rows, row_starts, row_ends_prefix_max)
            if unique:
                key = function, value
                if (
                    key in claimed
                    or _containing_rows(value, rows, row_starts, row_ends_prefix_max) != 1
                ):
                    report.targets.get(function, {}).pop(value, None)
                    expression = None
                claimed.add(key)
            if expression is None:
                report.unresolved.append(
                    {"function": function, "site": f"0x{site:08x}", "value": f"0x{value:08x}"}
                )
                continue
            report.targets.setdefault(function, {})[value] = expression
    return report


# ---------------------------------------------------------------------------
# Source rewrite
# ---------------------------------------------------------------------------


def symbolize_file(
    cfg: Any,
    source: Path,
    *,
    skip: list[str],
    declare: list[str],
    dry_run: bool = False,
) -> dict[str, Any]:
    """Rewrite *source*'s raw relocated addresses; returns the report row."""
    from rebrew.c_syntax.parser import find_c_function_definitions
    from rebrew.utils import atomic_write_text, is_safe_c_ident, rel_display_path

    raw_link = getattr(cfg, "raw_link", None)
    if raw_link is None:
        raise ValueError("no raw_link configured for this target; symbolize reads its .map")
    built = Path(raw_link)
    link_map = built.with_suffix(".map")
    for path, what in ((built, "raw link"), (link_map, "link map")):
        if not path.is_file():
            raise ValueError(f"{what} {path} not found; build the target first")
    bad = [name for name in declare if not is_safe_c_ident(name)]
    if bad:
        raise ValueError(f"--declare wants C identifiers, got {', '.join(bad)}")
    text = source.read_text(encoding="utf-8", errors="surrogateescape")
    if skip:
        defined = {name for name, _ in find_c_function_definitions(text)}
        unknown = sorted(set(skip) - defined)
        if unknown:
            raise ValueError(
                f"--skip names no function defined in {source.name}: {', '.join(unknown)}"
            )

    sites = missing_relocations(cfg, source, built, link_map)
    from rebrew.c_syntax.cast_rewrite import declare_externs, rewrite_casts

    text, rewrites = rewrite_casts(text, sites.targets, set(skip))
    text, declared = declare_externs(text, declare) if declare else (text, [])
    changed = sum(row["count"] for row in rewrites)
    if not dry_run and (changed or declared):
        # Publish atomically: a concurrent `verify --watch` or source scan
        # would otherwise read a truncated body and cache verdicts for bytes
        # that never matched.
        atomic_write_text(source, text, encoding="utf-8", errors="surrogateescape")
    return {
        "file": rel_display_path(source, cfg.root),
        "dry_run": dry_run,
        "changed": changed,
        "rewrites": rewrites,
        "declared": declared,
        "unresolved": sites.unresolved,
        "unlinked": sites.unlinked,
    }


def symbolize_code(
    cfg: Any, source: Path, kind: str, skip: list[str], *, dry_run: bool
) -> dict[str, Any]:
    """Replace evidenced code addresses or IAT calls using active C declarations."""
    from rebrew.c_syntax.operand_rewrite import rewrite_code_operands
    from rebrew.c_syntax.parser import (
        declares_function,
        find_c_function_definitions,
        find_function_name_in_node,
        mask_msvc_syntax,
        parse_c_source,
    )
    from rebrew.compiler.compile import preprocess_source
    from rebrew.compiler.overrides import resolve_compile_overrides_cached
    from rebrew.formats.import_table import parse_imports
    from rebrew.metadata.functions import load_metadata
    from rebrew.utils import atomic_write_text, is_safe_c_ident, read_source_text, rel_display_path

    source = resolved_path(source)
    if not source.is_relative_to(resolved_path(cfg.root)):
        raise ValueError("source must be inside the project")
    built = cfg.raw_link
    if built is None:
        raise ValueError("symbolizing code and imports requires the raw link and its map")
    link_map = built.with_suffix(".map")
    # relocation_images loads the target image once; reuse its .arch check
    # instead of a second full load_binary of the same PE.
    images = relocation_images(cfg, built, link_map)
    if images.reference.arch != "x86_32":
        raise ValueError("symbolizing code and imports currently requires a 32-bit x86 target")
    report = missing_relocations(cfg, source, built, link_map, images=images)
    module = target_module(cfg) or ""
    bindings = read_source_bindings(
        source, target_name=module, metadata_dir=cfg.metadata_dir, project_root=cfg.root
    )
    contexts = {
        resolve_compile_overrides_cached(cfg, source.parent, row.toolchain, row.cflags, module)
        for row in bindings
        if row.is_function
    }
    if len(contexts) != 1:
        raise ValueError("source must have one compiler context")
    toolchain, flags = contexts.pop()
    text, encoding = read_source_text(source)
    if skip:
        unknown = set(skip) - {name for name, _ in find_c_function_definitions(text)}
        if unknown:
            raise ValueError(
                f"--skip names functions not defined in the file: {', '.join(sorted(unknown))}"
            )
    if kind == "imports":
        names = {
            entry["iat_va"]: c_name_from_symbol(entry["name"])
            for entry in parse_imports(cfg.target_binary)
            if entry["iat_va"] and entry["ordinal"] is None
        }
    else:
        names = {
            va: row["name"]
            for (row_module, va), row in load_metadata(
                cfg.metadata_dir, deepcopy=False, slim=True
            ).items()
            if row_module == module and row.get("kind") == "FUNCTION" and row.get("name")
        }
    tree, raw = parse_c_source(
        mask_msvc_syntax(
            preprocess_source(cfg, source, flags, toolchain=toolchain, include_headers=True)
        )
    )
    declared: dict[str, int] = {}
    defined: dict[str, int] = {}
    for node in tree.root_node.named_children:
        if node.type not in {"declaration", "function_definition"}:
            continue
        for child in node.children_by_field_name("declarator"):
            if not declares_function(child):
                continue
            name = find_function_name_in_node(child, raw)
            if name:
                declared.setdefault(name, node.start_byte)
                if node.type == "function_definition":
                    defined[name] = node.start_byte
    targets: dict[str, dict[int, str]] = {}
    skipped = set(skip)
    for item in report.unresolved:
        function, value = item["function"], int(item["value"], 16)
        name = names.get(value)
        if (
            function not in skipped
            and function in defined
            and name
            and is_safe_c_ident(name)
            and name in declared
            and declared[name] <= defined[function]
        ):
            targets.setdefault(function, {})[value] = name
    rewritten, items = rewrite_code_operands(
        text, targets, imports=kind == "imports", skipped=skipped
    )
    rewritten_sites = {(item["function"], int(item["value"], 16)) for item in items}
    unresolved = []
    for item in report.unresolved:
        function, value = item["function"], int(item["value"], 16)
        if function not in skipped and (function, value) not in rewritten_sites:
            reason = "no eligible declaration before this function"
            if value in targets.get(function, {}):
                reason = "no unshadowed source operand matched this relocation"
            unresolved.append({**item, "reason": reason})
    if rewritten != text and not dry_run:
        if read_source_text(source) != (text, encoding):
            raise ValueError(f"source changed during review: {source}")
        atomic_write_text(source, rewritten, encoding=encoding)
    return {
        "file": rel_display_path(source, cfg.root),
        "dry_run": dry_run,
        "changed": len(items),
        "rewrites": items,
        "declared": [],
        "unresolved": unresolved,
        "unlinked": report.unlinked,
    }
