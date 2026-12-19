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
lazy from rebrew.source.c_rename import c_name_from_symbol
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
    safe_ident = is_safe_c_ident
    for (module, va), fields in load_data_metadata(cfg.metadata_dir, deepcopy=False).items():
        visible = module_visible.get(module)
        if visible is None:
            visible = bool(module_visible_to_target(module, cfg))
            module_visible[module] = visible
        if not visible:
            continue
        raw_name = fields.get("name")
        if not raw_name:
            continue
        storage_kind = fields.get("storage_kind")
        if storage_kind in {"span", "import"}:
            continue
        raw_size = fields.get("size")
        if unique and (storage_kind == "alias" or not raw_size):
            continue
        raw_link_sym = fields.get("link_symbol")
        symbol = str(raw_link_sym) if raw_link_sym else f"_{raw_name}"
        if symbol not in link_symbols or not symbol.startswith("_"):
            continue
        c_name = symbol[1:]
        if not safe_ident(c_name):
            continue
        if isinstance(raw_size, int) and not isinstance(raw_size, bool):
            size = max(1, raw_size)
        else:
            size = max(1, try_parse_int(raw_size or 1) or 1)
        rows.append(DataRow(va, size, c_name))
    rows.sort(key=lambda row: (row.va, row.name))
    return rows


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
    hi = bisect.bisect_right(starts, value)
    if hi == 0 or (ends_prefix_max is not None and ends_prefix_max[hi - 1] <= value):
        return None
    for index in range(hi - 1, -1, -1):
        if ends_prefix_max is not None and ends_prefix_max[index] <= value:
            break
        row = rows[index]
        if value < row.va + row.size:
            offset = value - row.va
            return f"&{row.name}" if offset == 0 else f"((char *) &{row.name} + {offset:#x})"
    return None


def _unique_symbolic_expression(
    value: int, rows: list[DataRow], starts: list[int], ends_prefix_max: list[int]
) -> str | None:
    """Return the symbolic expression for *value* only when exactly one row contains it."""
    hi = bisect.bisect_right(starts, value)
    if hi == 0 or ends_prefix_max[hi - 1] <= value:
        return None
    match: DataRow | None = None
    for index in range(hi - 1, -1, -1):
        if ends_prefix_max[index] <= value:
            break
        row = rows[index]
        if value < row.va + row.size:
            if match is not None:
                return None
            match = row
    if match is None:
        return None
    offset = value - match.va
    return f"&{match.name}" if offset == 0 else f"((char *) &{match.name} + {offset:#x})"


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


def _index_functions_by_object(symbols: list[Any]) -> dict[str, dict[str, int]]:
    """Group function symbol VAs by folded object basename once per link map."""
    by_object: dict[str, dict[str, int]] = {}
    obj_key_cache: dict[str, str] = {}
    for sym in symbols:
        if not sym.is_function:
            continue
        raw_obj = sym.object
        key = obj_key_cache.get(raw_obj)
        if key is None:
            key = obj_key_cache[raw_obj] = fold_ident(PureWindowsPath(raw_obj).name)
        bucket = by_object.get(key)
        if bucket is None:
            by_object[key] = {sym.name: sym.va}
        else:
            bucket[sym.name] = sym.va
    return by_object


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
    functions_by_object: dict[str, dict[str, int]] | None = None


def relocation_images(
    cfg: Any, built: Path, link_map: Path, *, unique: bool = False
) -> RelocationImages:
    """Load the link map and PE images once for many per-source relocation scans."""
    from rebrew.data.ownership import cached_parse_link_map
    from rebrew.formats.binary_loader import load_binary
    from rebrew.formats.relocations import relocation_spans

    symbols = list(cached_parse_link_map(link_map, image=built)[0])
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
        functions_by_object=_index_functions_by_object(symbols),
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
    annotations: list[Any] | None = None,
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
    by_obj = cache.functions_by_object
    if by_obj is None:
        by_obj = cache.functions_by_object = _index_functions_by_object(cache.symbols)
    objects = object_names(source)
    matched_buckets = [bucket for name in objects if (bucket := by_obj.get(name)) is not None]
    if not matched_buckets:
        built_functions: dict[str, int] = {}
    elif len(matched_buckets) == 1:
        built_functions = matched_buckets[0]
    else:
        # Both net.c.obj and net.obj present in one map: preserve exact last-wins symbol order.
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
    if annotations is None:
        annotations = read_source_bindings(
            source,
            target_name=target_module(cfg),
            base_dir=cfg.root,
            metadata_dir=cfg.metadata_dir,
            project_root=getattr(cfg, "root", None),
        )
    bisect_left = bisect.bisect_left
    for ann in annotations:
        if not ann.is_function or ann.size <= 0:
            continue
        symbol = ann.symbol or (f"_{ann.name}" if ann.name else "")
        built_va = built_functions.get(symbol)
        if built_va is None:
            report.unlinked.append(symbol or f"0x{ann.va:08x}")
            continue
        ref_lo = bisect_left(ref_starts, ann.va)
        ref_hi = bisect_left(ref_starts, ann.va + ann.size)
        if ref_lo == ref_hi:
            continue
        function = c_name_from_symbol(symbol)
        ref_offsets = {ref_spans[i][0] - ann.va for i in range(ref_lo, ref_hi)}
        got_lo = bisect_left(got_starts, built_va)
        got_hi = bisect_left(got_starts, built_va + ann.size)
        if got_lo < got_hi:
            missing = ref_offsets - {got_spans[i][0] - built_va for i in range(got_lo, got_hi)}
        else:
            missing = ref_offsets
        if not missing:
            continue
        for offset in sorted(missing):
            site = ann.va + offset
            raw = extract_bytes_at_va(reference, site, widths[site], trim_padding=False)
            if raw is None:
                continue
            value = int.from_bytes(raw, "little")
            if unique:
                claim_key = (function, value)
                if claim_key in claimed:
                    report.targets.get(function, {}).pop(value, None)
                    expression = None
                else:
                    claimed.add(claim_key)
                    expression = _unique_symbolic_expression(
                        value, rows, row_starts, row_ends_prefix_max
                    )
            else:
                expression = symbolic_expression(value, rows, row_starts, row_ends_prefix_max)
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
    module = target_module(cfg) or ""
    bindings = read_source_bindings(
        source,
        target_name=module,
        base_dir=cfg.root,
        metadata_dir=cfg.metadata_dir,
        project_root=cfg.root,
    )
    report = missing_relocations(cfg, source, built, link_map, images=images, annotations=bindings)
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
        node_type = node.type
        if node_type == "declaration":
            # A function_declarator always carries a parameter list `(...)`;
            # skip struct/typedef/variable declarations from included headers.
            if raw.find(b"(", node.start_byte, node.end_byte) < 0:
                continue
        elif node_type != "function_definition":
            continue
        for child in node.children_by_field_name("declarator"):
            if not declares_function(child):
                continue
            name = find_function_name_in_node(child, raw)
            if name:
                declared.setdefault(name, node.start_byte)
                if node_type == "function_definition":
                    defined[name] = node.start_byte
    targets: dict[str, dict[int, str]] = {}
    skipped = set(skip)
    parsed_unresolved = [
        (item, item["function"], int(item["value"], 16)) for item in report.unresolved
    ]
    for _item, function, value in parsed_unresolved:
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
    for item, function, value in parsed_unresolved:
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
