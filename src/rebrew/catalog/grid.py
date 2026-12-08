"""catalog/grid.py - Coverage grid and coverage-document construction.

Builds cell-level coverage maps for binary sections, handling jump table
detection, gap absorption, padding classification, and thunk identification.
"""

import logging
from typing import TYPE_CHECKING, Any, NotRequired, TypedDict
lazy import bisect
lazy import hashlib
lazy from collections.abc import Mapping, Sequence
lazy from pathlib import Path

if TYPE_CHECKING:
    from rebrew.formats.binary_model import BinaryInfo

lazy from rebrew.binary.sections import (
    get_globals,
    has_back_jumps,
    sections_from_info,
    trim_trailing_padding,
)
lazy from rebrew.catalog.loaders import load_ghidra_data_labels
lazy from rebrew.catalog.models import GhidraDataLabel
lazy from rebrew.catalog.registry import RegistryEntry, is_jump_table
lazy from rebrew.formats.import_table import IMPORT_THUNK_SIZE, find_import_stubs
lazy from rebrew.metadata.bindings import SourceBinding
lazy from rebrew.metadata.data import DATA_STATUS_UNCHECKED
lazy from rebrew.utils import floor_pct, merged_span_bytes, try_parse_int
lazy from rebrew.workspace.status import MATCHED_STATUSES, STATUS_ALIASES

log = logging.getLogger(__name__)

# Maximum trailing gap (in bytes) that can be absorbed into the preceding function
_MAX_TAIL_ABSORB = 64

# Grid cell sizes per section type (bytes per cell unit)
_TEXT_CELL_BYTES = 64
_BSS_CELL_BYTES = 4096
_DEFAULT_CELL_BYTES = 16
_GRID_COLUMNS = 64

#: Largest zero-fill extent one section may claim: the 2 GiB image limit LINK
#: enforces (LNK1248) and the 32-bit user address space.  The walk over a
#: zero-fill extent has no file bytes to bound it.
_MAX_ZERO_FILL_BYTES = 0x80000000


class _GridItem(TypedDict):
    size: int
    status: str
    name: str
    verified_extent: NotRequired[int]


class _GridFunction(TypedDict):
    name: Any
    vaStart: str
    size: int
    status: str
    module: Any
    markerType: Any
    cflags: Any
    symbol: Any
    fileOffset: int
    textOffset: int
    sha256: str
    files: list[str]
    detected_by: Any
    size_by_tool: Any
    ghidra_name: str
    list_name: Any
    is_thunk: Any
    is_export: Any
    blocker: Any
    blockerDelta: Any
    size_reason: Any
    updated_by: str
    updated_at: str


def _walk_extent(
    sec_name: str, sec_data: dict[str, Any], info: BinaryInfo | None
) -> tuple[int, bool]:
    """``(bytes the cell walk covers, whether they are zero-fill)`` for one section.

    A section that claims file bytes is walked only over the bytes the file
    holds for it: a forged VirtualSize or SizeOfRawData would otherwise step a
    cell at a time across gigabytes the file never backs.  A section that
    claims none (the ``.data`` tail split off as ``.bss``, a raw-size-0 or
    NOBITS section, or any section when no binary loaded) is zero-fill and is
    walked over its full size, which may not pass :data:`_MAX_ZERO_FILL_BYTES`.

    Raises ``ValueError`` for a zero-fill extent past that limit.
    """
    size = int(sec_data["size"])
    source = info.sections.get(sec_name) if info is not None else None
    if info is None or sec_name == ".bss" or (source is not None and source.raw_size == 0):
        if size > _MAX_ZERO_FILL_BYTES:
            raise ValueError(
                f"section {sec_name} claims {size:#x} zero-fill bytes, past the "
                f"{_MAX_ZERO_FILL_BYTES:#x}-byte image limit"
            )
        return size, True
    claimed = min(size, source.raw_size) if source is not None else size
    held = len(info.data) - int(sec_data["fileOffset"])
    return max(0, min(claimed, held)), False


# Highest-priority status group per VA (first matching group wins).
# Only EXACT/RELOC are byte-identical; PROVEN (semantically equivalent,
# bytes differ) has its own bucket below them.  Legacy alias spellings
# (e.g. NEAR_MATCH for NEAR_MATCHING) are accepted via STATUS_ALIASES.
_STATUS_PRIORITY = (
    ("EXACT",),
    ("RELOC",),
    ("PROVEN",),
    ("NEAR_MATCHING", *STATUS_ALIASES),
    ("STUB",),
)
_STATUS_COUNTERS = {status: group[0] for group in _STATUS_PRIORITY for status in group}


def count_statuses(by_va: dict[int, list[SourceBinding]]) -> dict[str, int]:
    """Count function VAs by highest-priority status present.

    GLOBAL/DATA bindings are excluded.  Returns a dict keyed by the five
    status groups: EXACT, RELOC, PROVEN, NEAR_MATCHING, STUB.
    """
    counters = dict.fromkeys((group[0] for group in _STATUS_PRIORITY), 0)
    for vas in by_va.values():
        if not any(e.get("is_function", True) for e in vas):
            continue
        if len(vas) == 1:
            counter = _STATUS_COUNTERS.get(vas[0]["status"])
            if counter is not None:
                counters[counter] += 1
            continue
        statuses = {e["status"] for e in vas}
        for status_group in _STATUS_PRIORITY:
            if not statuses.isdisjoint(status_group):
                counters[status_group[0]] += 1
                break
    return counters


def covered_bytes(
    by_va: dict[int, list[SourceBinding]],
    sizes: dict[int, int],
    section: tuple[int, int] | None = None,
) -> int:
    """Bytes of *section* claimed by at least one annotated function.

    Uses the *sizes* lookup (registry canonical sizes in the CLI, the
    disassembler inventory in `rebrew coverage export --output snapshots/`) when the VA is present,
    falling back to the annotation's own size.  Each caller passes the map its
    own view uses, so the summary and report agree.  GLOBAL/DATA bindings are
    excluded.

    The ranges are merged and clipped to *section* (``(va, size)``) rather
    than summed.  Both steps are load-bearing on real projects: summing
    double-counts the overlapping sizes a function list carries, and counting
    a size that runs past the section reports coverage above 100% (measured
    197% for one target whose list spans more than its ``.text``).  Callers
    that do not know the section base pass ``None`` and get the merged total.
    """
    ranges: list[tuple[int, int]] = []
    for va, vas in by_va.items():
        if not any(e.get("is_function", True) for e in vas):
            continue
        canonical = sizes.get(va)
        if not canonical:
            canonical = vas[0]["size"]
        if not canonical or canonical < 0:
            continue
        ranges.append((va, va + canonical))
    if not ranges:
        return 0
    return merged_span_bytes(ranges, section)


def _build_section_index(
    sections: dict[str, Any],
) -> tuple[list[int], list[tuple[str, int, int, int]]]:
    """Build sorted section boundaries for O(log n) VA → section lookup.

    Returns (sorted_starts, section_info) where section_info[i] is
    (name, va_start, va_end, file_offset) for the section whose start is
    sorted_starts[i].
    """
    starts: list[int] = []
    info: list[tuple[str, int, int, int]] = []
    for sname, sdata in sections.items():
        s = sdata["va"]
        starts.append(s)
        info.append((sname, s, s + sdata["size"], sdata["fileOffset"]))
    paired = sorted(zip(starts, info, strict=True))
    return [p[0] for p in paired], [p[1] for p in paired]


def _lookup_section(
    va: int,
    sorted_starts: list[int],
    section_info: list[tuple[str, int, int, int]],
) -> tuple[str, int, int] | None:
    """O(log n) section lookup via bisect.

    Returns (section_name, file_offset, text_offset) or None.
    """
    idx = bisect.bisect_right(sorted_starts, va) - 1
    # A shorter section nested in a longer one must not hide the outer tail.
    while idx >= 0:
        sname, s_va, s_end, s_file_off = section_info[idx]
        if s_va <= va < s_end:
            return sname, s_file_off + (va - s_va), va - s_va
        idx -= 1
    return None


def _build_label_index(
    data_labels: dict[int, GhidraDataLabel],
) -> tuple[list[int], list[tuple[int, GhidraDataLabel]], list[int]]:
    """Build sorted label boundaries for O(log n) lookup.

    Returns ``(sorted_starts, label_info, prefix_max_end)`` where
    ``prefix_max_end[i]`` is the highest ``va + size`` over labels ``0..i``.
    """
    items = sorted(data_labels.items())
    starts = [va for va, _ in items]
    info = [(va, dl) for va, dl in items]
    prefix_max_end: list[int] = []
    running = 0
    for va, dl in items:
        running = max(running, va + dl.size)
        prefix_max_end.append(running)
    return starts, info, prefix_max_end


def _find_ghidra_data_label(
    va: int,
    _label_index: tuple[list[int], list[tuple[int, GhidraDataLabel]], list[int]] | None,
) -> tuple[int, GhidraDataLabel] | None:
    """Return ``(label_va, label)`` when *va* falls inside a known Ghidra data label region.

    Bisect the sorted starts, then scan backward while the prefix maximum
    end can still cover *va*. Pass ``None`` when no labels exist.
    """
    if _label_index is None:
        return None
    starts, info, prefix_max_end = _label_index
    idx = bisect.bisect_right(starts, va) - 1
    # A shorter label nested in a longer one must not hide the outer tail, so
    # the back-scan stays — but the prefix max bounds it.  A VA past every
    # earlier extent (before the first label, or in a hole) rejects at once
    # instead of walking the whole index, which the cell walk and the
    # absorption loop each do once per gap and per function end.
    while idx >= 0:
        if prefix_max_end[idx] <= va:
            return None
        dl_va, dl_info = info[idx]
        if dl_va <= va < dl_va + dl_info.size:
            return dl_va, dl_info
        idx -= 1
    return None


def _build_cells(
    segments: list[tuple[int, int, str, list[Any], str | None, str | None]],
    unit_bytes: int,
    columns: int,
) -> list[dict[str, Any]]:
    """Walk *segments* into coverage cells, wrapping at *columns* per row.

    Invariants (property-tested): cells are contiguous and gap-free over the
    section span, each cell's ``span`` is ``ceil((end - start) / unit_bytes)``
    with ``span <= columns``, and ``end`` never passes the segment end.
    """
    cells: list[dict[str, Any]] = []
    if unit_bytes <= 0 or columns <= 0:
        return cells
    col = 0
    for seg_start, seg_end, state, seg_fns, seg_label, seg_parent in segments:
        remaining = seg_end - seg_start
        if remaining <= 0:
            continue
        seg_cols = (remaining + unit_bytes - 1) // unit_bytes
        cur = seg_start
        cols_left = seg_cols

        while cols_left > 0:
            take_cols = min(cols_left, columns - col)
            take_bytes = min(seg_end - cur, take_cols * unit_bytes)
            span = (take_bytes + unit_bytes - 1) // unit_bytes
            cell_end = cur + take_bytes
            cell_dict: dict[str, Any] = {
                "start": cur,
                "end": cell_end,
                "span": span,
                "state": state,
                "functions": seg_fns,
            }
            if seg_label:
                cell_dict["label"] = seg_label
            if seg_parent:
                cell_dict["parent_function"] = seg_parent
            cells.append(cell_dict)
            col = (col + span) % columns
            cols_left -= span
            cur = cell_end
    return cells


def build_coverage_data(
    entries: list[SourceBinding],
    funcs: Sequence[Mapping[str, Any]],
    text_size: int,
    bin_path: Path | None = None,
    registry: dict[int, RegistryEntry] | None = None,
    src_dir: Path | None = None,
    root_dir: Path | None = None,
    metadata_dir: Path | None = None,
    cfg: Any = None,
    trusted: bool = False,
    bin_info: BinaryInfo | None = None,
) -> dict[str, Any]:
    """Build the coverage dict ``rebrew coverage export --output snapshots/`` renders into a document.

    Builds function coverage maps, cell-level grids per section, and gap
    classification from annotations and the target binary.  Includes
    absorption of jump tables and out-of-line code into parent functions.

    A section's cells cover only the bytes the binary holds for it (see
    :func:`_walk_extent`); its ``size`` keeps the header's claim.  Raises
    ``ValueError`` for a zero-fill section larger than the 2 GiB image limit.
    """
    by_va: dict[int, list[SourceBinding]] = {}
    for e in entries:
        # GLOBAL/DATA bindings describe data globals, not code functions
        if e.is_data:
            continue
        by_va.setdefault(e.va, []).append(e)

    unique_vas = set(by_va)
    funcs_by_va: dict[int, Mapping[str, Any]] = {f["va"]: f for f in funcs}

    sections: dict[str, Any] = {}
    # Single lazy parse: sections, layout, and raw bytes all come from
    # one BinaryInfo. A caller-supplied *bin_info* (already parsed for
    # validation/text-size) is reused instead of re-parsing.
    _bin_info: BinaryInfo | None = bin_info
    if _bin_info is None and bin_path and bin_path.is_file():
        from rebrew.formats.binary_loader import load_binary

        try:
            _bin_info = load_binary(bin_path)
        except (OSError, KeyError, ValueError) as exc:
            _bin_info = None
            # A degraded catalog (no sections/hashes/thunks) must not look
            # identical to a good one — surface the load failure.
            log.warning(
                "Failed to load binary %s; sections/hashes/thunks omitted: %s", bin_path, exc
            )
    if _bin_info is not None:
        sections.update(sections_from_info(_bin_info))
    elif bin_path and not bin_path.is_file():
        log.warning("Configured binary not found; sections/hashes/thunks omitted: %s", bin_path)
    # Pass cfg so global discovery matches the annotation scan: without it
    # iter_sources falls back to ".c" only and never appends cfg.shared_dir, so
    # every global in a .cpp or shared source vanishes from the coverage document.
    globals_dict = get_globals(src_dir, cfg) if src_dir else {}
    if trusted:
        for value in globals_dict.values():
            value.pop("status", None)
    embedded_labels: dict[int, GhidraDataLabel] = {}
    if metadata_dir is not None and not trusted:
        from rebrew.metadata.data import (
            load_data_metadata,
            module_visible_in_scope,
            target_scope,
        )

        try:
            data_entries = load_data_metadata(metadata_dir, deepcopy=False)
        except OSError as exc:
            # A degraded grid (every global back to "no status") must not be
            # written as if it were the real one — say so, the way the binary
            # load above does.
            log.warning(
                "Failed to load data metadata from %s; global STATUS omitted: %s", metadata_dir, exc
            )
            data_entries = {}
        scope = target_scope(cfg)
        for (module, va), fields in data_entries.items():
            if not module_visible_in_scope(module, scope):
                continue
            extent = fields.get("size")
            text_section = _bin_info.sections.get(".text") if _bin_info else None
            if (
                text_section is not None
                and fields.get("section") == ".text"
                and fields.get("storage_kind") in {"span", "literal", "object"}
                and isinstance(extent, int)
                and text_section.va
                <= va
                < va + extent
                <= text_section.va + min(text_section.size, text_section.raw_size)
            ):
                embedded_labels[va] = GhidraDataLabel(va, extent, str(fields.get("name") or ""))
            if va in globals_dict and fields.get("status"):
                globals_dict[va]["status"] = str(fields["status"])
    embedded_index = _build_label_index(embedded_labels) if embedded_labels else None
    ghidra_data_labels = load_ghidra_data_labels(src_dir)
    label_index = _build_label_index(ghidra_data_labels) if ghidra_data_labels else None

    thunk_offsets: dict[int, str] = {}
    if registry:
        for va, reg_entry in registry.items():
            if reg_entry.get("is_thunk"):
                name = reg_entry.get("list_name") or ""
                thunk_offsets[va] = name
    # The binary's import thunks (`jmp [iat slot]`) are imports: each is a
    # boundary no function absorbs across, and paints as a thunk gap.
    import_thunks = (
        find_import_stubs(bin_path) if _bin_info is not None and bin_path is not None else {}
    )
    for va, name in import_thunks.items():
        thunk_offsets.setdefault(va, name)

    # Detect binary layout for fallback section computation (same parse above)
    image_base = 0
    text_raw_offset = 0
    text_data: bytes | None = None
    _bin_data: bytes | None = None  # Full binary bytes for batch function extraction
    # Target identity for the jump-table probe below.  The image header's own
    # byte order wins over the arch default, so a little-endian MIPS build is
    # not probed as big-endian.
    jump_arch = "x86_32"
    jump_endian = ""
    if _bin_info is not None:
        jump_arch = _bin_info.arch or jump_arch
        jump_endian = _bin_info.endian
        image_base = _bin_info.image_base
        text_raw_offset = _bin_info.text_raw_offset
        _bin_data = _bin_info.data  # Cache full binary for O(1) function byte extraction
        # Capture raw .text section bytes for padding detection
        if ".text" in _bin_info.sections:
            sec = _bin_info.sections[".text"]
            text_data = _bin_data[sec.file_offset : sec.file_offset + sec.raw_size]

    # Fallback if LIEF fails to populate .text section
    if ".text" not in sections:
        sections[".text"] = {
            "va": image_base + text_raw_offset,
            "size": text_size,
            "fileOffset": text_raw_offset,
        }

    # Pre-build section index for O(log n) VA lookups
    sec_sorted_starts, sec_info = _build_section_index(sections)
    walk_extents = {name: _walk_extent(name, data, _bin_info) for name, data in sections.items()}
    function_starts = sorted(
        unique_vas | funcs_by_va.keys() | (registry or {}).keys() | thunk_offsets.keys()
    )

    # Count emitted functions so the summary excludes fn_vas without a
    # section or resolvable size.
    emitted_fn_count = 0
    emitted_matched = 0
    # Count omissions for missing or unloadable binaries. Without sections,
    # all annotated VAs fall outside the fallback section.
    layout_omitted = 0

    functions: dict[str, _GridFunction] = {}
    emitted_by_va: dict[int, list[SourceBinding]] = {}
    # Filtering the sorted superset above keeps order: one sort serves the
    # next-start bisect and this emission walk.
    for va in [start for start in function_starts if start in unique_vas]:
        elist = by_va[va]
        e = next(
            (entry for group in _STATUS_PRIORITY for entry in elist if entry["status"] in group),
            elist[0],
        )

        sec_name = ".text"
        file_off = 0
        text_off = 0
        sec_result = _lookup_section(va, sec_sorted_starts, sec_info)
        found_in_section = sec_result is not None
        if sec_result is not None:
            sec_name, file_off, text_off = sec_result

        # Fallback if not found in any section.  A VA outside every section has
        # no meaningful file offsets: emitting negative values would violate
        # the retired SQLite schema's CHECK constraints (aborting the whole
        # rebuild) and slicing the binary from a negative index reads from the
        # file END.  Skip it.
        if not found_in_section:
            if _bin_info is None:
                layout_omitted += 1
                continue
            file_off = va - image_base
            text_off = file_off - text_raw_offset
            if file_off < 0 or text_off < 0:
                continue

        reg = registry.get(va, {}) if registry else {}
        canonical_size = reg.get("canonical_size", 0)
        if not canonical_size:
            canonical_size = funcs_by_va[va]["size"] if va in funcs_by_va else e["size"]
        elif e["status"] in MATCHED_STATUSES and e["size"] > canonical_size:
            # A matched annotation's size was measured by `rebrew test` against
            # the binary; a sweep size that a jump-table split truncated
            # (srv_LogWinsockError: 40 of 768) must not shorten the cell, or
            # the case bodies fall through to gap cells as "none".
            canonical_size = e["size"]

        # Skip entries with no resolvable size (e.g. library header markers
        # not present in the function list or registry)
        if canonical_size <= 0:
            continue

        fn_hash = ""
        if _bin_info is not None and sec_result is not None and sec_name in _bin_info.sections:
            backed_size, zero_fill = walk_extents[sec_name]
            if not zero_fill and file_off >= 0 and text_off < backed_size:
                hash_size = min(canonical_size, backed_size - text_off)
                next_index = bisect.bisect_right(function_starts, va)
                if next_index < len(function_starts):
                    hash_size = min(hash_size, function_starts[next_index] - va)
                raw = _bin_info.data[file_off : file_off + hash_size]
                raw = raw[: trim_trailing_padding(raw)]
                if raw:
                    fn_hash = hashlib.sha256(raw).hexdigest()

        functions[f"0x{va:08x}"] = {
            "name": e["name"],
            "vaStart": f"0x{va:08x}",
            "size": canonical_size,
            "status": e["status"],
            "module": e["module"],
            "markerType": e["kind"],
            "cflags": e["cflags"],
            "symbol": e["symbol"],
            "fileOffset": file_off,
            "textOffset": text_off,
            "sha256": fn_hash,
            "files": [x.filepath for x in elist],
            "detected_by": reg.get("detected_by", []),
            "size_by_tool": reg.get("size_by_tool", {}),
            # The registry has one source (the inventory, list_name); the
            # document keeps the field, empty, for its readers.
            "ghidra_name": "",
            "list_name": reg.get("list_name", ""),
            "is_thunk": reg.get("is_thunk", False),
            "is_export": reg.get("is_export", False),
            "blocker": e.get("blocker", ""),
            "blockerDelta": e.get("blocker_delta"),
            "size_reason": reg.get("size_reason", ""),
            "updated_by": getattr(e, "updated_by", ""),
            "updated_at": getattr(e, "updated_at", ""),
        }
        emitted_fn_count += 1
        emitted_by_va[va] = elist
        if e["status"] in MATCHED_STATUSES:
            emitted_matched += 1

    if layout_omitted:
        log.warning(
            "%d annotated function%s omitted from the coverage grid — no binary "
            "layout (missing or unloadable target binary)",
            layout_omitted,
            "s" if layout_omitted != 1 else "",
        )

    for sec_name, sec_data in sections.items():
        sec_va = sec_data["va"]
        # The walk bound, not the claimed size: sec_data["size"] keeps the claim.
        sec_size, zero_fill = walk_extents[sec_name]
        if zero_fill:
            unit_bytes = _BSS_CELL_BYTES
        elif sec_name == ".text":
            unit_bytes = _TEXT_CELL_BYTES
        else:
            unit_bytes = _DEFAULT_CELL_BYTES
        columns = _GRID_COLUMNS

        items_by_off: dict[int, _GridItem] = {}
        if sec_name == ".text":
            for fname, fdata in functions.items():
                off = int(fdata["vaStart"], 16) - sec_va
                if 0 <= off < sec_size:
                    items_by_off[off] = {
                        "size": fdata["size"],
                        "status": fdata["status"],
                        "name": fname,
                    }
        else:
            for va, gdata in globals_dict.items():
                off = va - sec_va
                # A zero-length declaration (`extern char g_pad[0];` ->
                # estimate_type_size 0) would emit a zero-length cell: `e == off`
                # never advances the segment loop below, so the grid build spun
                # forever appending empty segments.  No byte evidence, no item.
                # The converted int is what gets stored: a numeric string would
                # otherwise pass the guard and reach the cell arithmetic below.
                # try_parse_int: bare int() truncates 12.9->12 and OverflowErrors on inf.
                size = try_parse_int(gdata.get("size", 4)) or 0
                if size <= 0:
                    continue
                if 0 <= off < sec_size:
                    items_by_off[off] = {
                        "size": size,
                        # rebrew-data.toml verdict (DRIFT/VERIFIED/UNCHECKED).
                        # Absent status is UNCHECKED — never EXACT: that made
                        # never-verified globals count as exactMatches in the
                        # retired writer's per-section stats.
                        "status": str(gdata.get("status") or DATA_STATUS_UNCHECKED),
                        "name": gdata["name"],
                    }  # Estimated from the declaration type (pointer-sized default)

        item_starts = sorted(items_by_off)
        segments: list[tuple[int, int, str, list[str], str | None, str | None]] = []
        off = 0
        idx = 0

        # Reverse lookup: function end offset → name (for absorption detection).
        # Repopulated from scratch in each absorption round below.
        func_end_to_name: dict[int, str] = {}

        # All function starts in this section: the annotated items above plus
        # unannotated registry functions (from the disassembler's function
        # list / ghidra).  Absorption must stop at a real function's start
        # even when it has no .c annotation yet — otherwise the predecessor's
        # span silently swallows un-reversed functions and the coverage
        # document hides them (reported: `time` 220B inflated to 282B, two list
        # functions invisible).
        boundary_starts = list(item_starts)
        embedded_starts = (
            sorted(va - sec_va for va in embedded_labels) if sec_name == ".text" else []
        )
        boundary_starts.extend(embedded_starts)
        if sec_name == ".text" and registry:
            for va in registry:
                reg_off = va - sec_va
                # Include every known function start, even when the canonical
                # size is unresolved (0) — a start the disassembler/ghidra
                # detected is a real boundary regardless of its size.
                if 0 <= reg_off < sec_size:
                    boundary_starts.append(reg_off)
        boundary_starts.extend(va - sec_va for va in import_thunks if 0 <= va - sec_va < sec_size)
        boundary_starts = sorted(set(boundary_starts))

        # Iteratively absorb jump tables and out-of-line code into parent functions.
        # Each round only absorbs bytes strictly between a function end and the
        # next start, so ends never move past starts and the loop terminates
        # once every gap is settled.
        if sec_name == ".text" and text_data is not None:
            # Build end -> (parent_name, parent_off) once and process only
            # endpoints that actually grow.  Because boundary_starts never
            # changes, absorbing bytes at one function's tail cannot alter any
            # other function's gap.
            end_to_parent: dict[int, tuple[str, int]] = {}
            for item_off, item_data in items_by_off.items():
                end_off = item_off + item_data["size"]
                end_to_parent[end_off] = (item_data["name"], item_off)

            worklist = sorted(end_to_parent)
            while worklist:
                next_worklist: list[int] = []
                for func_end_off in worklist:
                    if func_end_off >= sec_size:
                        continue
                    parent_info = end_to_parent.get(func_end_off)
                    if parent_info is None:
                        continue
                    parent_name, parent_off = parent_info
                    # Find next function start after this end (O(log n) via
                    # bisect).  Uses ALL known starts (incl. unannotated
                    # registry functions) so absorption never crosses one.
                    # bisect_left so an end exactly touching the next function's
                    # start yields an empty gap instead of skipping past it (which
                    # would re-absorb the next function's body on later rounds).
                    bis_idx = bisect.bisect_left(boundary_starts, func_end_off)
                    next_func_off = (
                        boundary_starts[bis_idx] if bis_idx < len(boundary_starts) else sec_size
                    )

                    if _find_ghidra_data_label(sec_va + func_end_off, embedded_index) is not None:
                        continue
                    gap_bytes = text_data[func_end_off:next_func_off]
                    if not gap_bytes:
                        continue

                    absorb_size = 0

                    # trim_trailing_padding is a byte scan — compute once per
                    # gap and reuse (was recomputed up to 4x on the same slice).
                    pad_len = trim_trailing_padding(gap_bytes)

                    dl_result = _find_ghidra_data_label(sec_va + func_end_off, label_index)
                    is_switch_data = False
                    if dl_result is not None:
                        label_va, dl_info = dl_result
                        if dl_info.state == "data":
                            is_switch_data = True
                    elif is_jump_table(gap_bytes, sec_va, sec_size, jump_arch, jump_endian):
                        is_switch_data = True

                    if is_switch_data:
                        # Absorb entire gap up to next function, trimming
                        # only trailing NOP/INT3 padding (switch tables include
                        # both pointer arrays and index/lookup tables)
                        absorb_size = pad_len

                    # Out-of-line code jumps back into the function body.
                    if (
                        absorb_size == 0
                        and pad_len > 0
                        and has_back_jumps(
                            gap_bytes, parent_off, func_end_off, base_offset=func_end_off
                        )
                    ):
                        absorb_size = pad_len

                    # Catch-all: small non-padding gaps that follow a function
                    # and weren't detected as separate functions by any tool,
                    # typically out-of-line epilogues or switch index tables.  A
                    # gap that opens with padding follows a function the compiler
                    # ended: what comes after the padding is not its code (Win2k
                    # notepad's `xor eax, eax; ret` and `ret` functions).
                    if (
                        absorb_size == 0
                        and len(gap_bytes) <= _MAX_TAIL_ABSORB
                        and pad_len > 0
                        and trim_trailing_padding(gap_bytes[:1]) > 0
                    ):
                        absorb_size = pad_len

                    if absorb_size > 0 and parent_off in items_by_off:
                        if trusted:
                            items_by_off[parent_off].setdefault(
                                "verified_extent", items_by_off[parent_off]["size"]
                            )
                        items_by_off[parent_off]["size"] += absorb_size
                        if not trusted and parent_name in functions:
                            functions[parent_name]["size"] += absorb_size
                        del end_to_parent[func_end_off]
                        new_end_off = func_end_off + absorb_size
                        end_to_parent[new_end_off] = (parent_name, parent_off)
                        next_worklist.append(new_end_off)

                # next_worklist holds one new end per absorbed gap; sorting
                # it whole each round re-sorts ends the previous round already
                # ordered. insort keeps it sorted in O(n) shifts per insert.
                worklist = []
                for new_end in next_worklist:
                    bisect.insort(worklist, new_end)
            # Absorption only grows sizes; item starts (keys) never change,
            # so item_starts stays sorted and needs no re-sort here.

        # Rebuild func_end_to_name after absorption
        func_end_to_name.clear()
        if sec_name == ".text":
            for item_off, item_data in items_by_off.items():
                end_off = item_off + item_data["size"]
                func_end_to_name[end_off] = item_data["name"]

        while off < sec_size:
            while idx < len(item_starts) and item_starts[idx] < off:
                idx += 1

            if idx < len(item_starts) and item_starts[idx] == off:
                item = items_by_off[off]
                s = off
                # Clamp to the next item's start: an overlapping (r2/rizin)
                # size that reaches past the neighbor would otherwise swallow
                # the neighbor's cell and miscredit its bytes.
                next_start = item_starts[idx + 1] if idx + 1 < len(item_starts) else sec_size
                end = min(sec_size, off + item["size"], next_start)
                state = item["status"].lower()
                verified_end = min(end, s + item.get("verified_extent", item["size"]))
                segments.append((s, verified_end, state, [item["name"]], None, None))
                if verified_end < end:
                    segments.append((verified_end, end, "unknown", [item["name"]], None, None))
                off = end
                continue

            next_off = item_starts[idx] if idx < len(item_starts) else sec_size
            gap_end = min(sec_size, off + unit_bytes, next_off)
            # Classify gap: padding, ghidra label, thunk, jump table, or unclassified
            gap_state = "none"
            gap_label: str | None = None
            gap_parent: str | None = None
            if sec_name == ".text" and text_data is not None:
                next_label = bisect.bisect_right(embedded_starts, off)
                if next_label < len(embedded_starts):
                    gap_end = min(gap_end, embedded_starts[next_label])
                embedded_label = _find_ghidra_data_label(sec_va + off, embedded_index)
                gap_bytes = text_data[off:gap_end]
                if embedded_label is not None:
                    label_va, label_info = embedded_label
                    gap_end = min(next_off, sec_size, label_va + label_info.size - sec_va)
                    gap_state = "data"
                    gap_label = label_info.label or None
                elif gap_bytes and trim_trailing_padding(gap_bytes) == 0:
                    gap_state = "padding"
                else:
                    dl_result = _find_ghidra_data_label(sec_va + off, label_index)
                    if dl_result is not None:
                        label_va, dl_info = dl_result
                        gap_state = dl_info.state
                        gap_label = dl_info.label or None
                        # Extend gap to cover full label region (merge into one segment)
                        label_end_off = (label_va + dl_info.size) - sec_va
                        gap_end = min(sec_size, label_end_off, next_off)
                    elif (sec_va + off) in thunk_offsets:
                        gap_state = "thunk"
                        gap_label = thunk_offsets[sec_va + off] or None
                        # Extend to thunk's canonical size from registry
                        thunk_size = (
                            registry[sec_va + off].get("canonical_size", 0)
                            if registry and (sec_va + off) in registry
                            else 0
                        )
                        if (sec_va + off) in import_thunks:
                            thunk_size = IMPORT_THUNK_SIZE
                        if thunk_size > 0:
                            gap_end = min(sec_size, off + thunk_size, next_off)
                    elif is_jump_table(gap_bytes, sec_va, sec_size, jump_arch, jump_endian):
                        gap_state = "data"

                # Auto-detect parent function (gap starts where a function ends)
                if (
                    embedded_label is None
                    and gap_state in ("data", "thunk")
                    and off in func_end_to_name
                ):
                    gap_parent = func_end_to_name[off]

            # Merge consecutive same-state heuristic gaps
            if (
                segments
                and segments[-1][2] == gap_state
                and gap_state != "none"
                and not segments[-1][3]  # prev has no functions
                and segments[-1][4] == gap_label  # same label (both None for heuristic)
            ):
                prev = segments[-1]
                segments[-1] = (prev[0], gap_end, gap_state, [], gap_label, gap_parent or prev[5])
            else:
                segments.append((off, gap_end, gap_state, [], gap_label, gap_parent))
            off = gap_end

        cells = _build_cells(segments, unit_bytes, columns)

        sec_data["cells"] = cells
        sec_data["unitBytes"] = unit_bytes
        sec_data["columns"] = columns

    # Data globals whose VA falls outside every section are silently dropped
    # by the placement loop above — the catalog then looks complete while the
    # global is missing from the coverage document.  Surface it (R4: data VAs not
    # cross-checked against section ranges).
    if globals_dict:
        sec_ranges = sorted(
            (sec_data["va"], sec_data["va"] + sec_data["size"])
            for sec_data in sections.values()
            if sec_data["size"] > 0
        )
        sec_starts = [start for start, _ in sec_ranges]
        unplaced: list[int] = []
        for va in globals_dict:
            idx = bisect.bisect_right(sec_starts, va) - 1
            if idx < 0 or va >= sec_ranges[idx][1]:
                unplaced.append(va)
        unplaced.sort()
        if unplaced:
            log.warning(
                "Catalog: %d annotated global(s) fall outside every section and "
                "are omitted from the coverage document (check rebrew-data.toml VAs): %s",
                len(unplaced),
                ", ".join(f"0x{va:08x}" for va in unplaced[:10])
                + ("…" if len(unplaced) > 10 else ""),
            )

    # Count padding and thunk bytes from .text section cells
    padding_bytes = 0
    thunk_bytes = 0
    data_bytes = 0
    func_cell_bytes = 0
    text_sec = sections.get(".text", {})
    for cell in text_sec.get("cells", []):
        cell_state = cell.get("state")
        cell_size = cell["end"] - cell["start"]
        if cell_state == "padding":
            padding_bytes += cell_size
        elif cell_state == "data":
            data_bytes += cell_size
        elif cell_state == "thunk":
            thunk_bytes += cell_size
        elif cell_state != "none":
            func_cell_bytes += cell_size

    # Coverage = all accounted-for bytes (functions + padding + data + thunks)
    adjusted_covered = func_cell_bytes + padding_bytes + data_bytes + thunk_bytes
    # Floored, like every other coverage figure: to nearest, one unaccounted
    # byte in a 150 KB .text reads 100.0% while the CLI beside it says 99.99.
    adjusted_pct = floor_pct(adjusted_covered, text_size, 2)

    original_dll_path = ""
    if bin_path and root_dir:
        try:
            original_dll_path = f"/{bin_path.relative_to(root_dir).as_posix()}"
        except ValueError:
            original_dll_path = f"/{bin_path.name}"

    # Publish the project-relative reversed-source root as sourceRoot.
    # A source directory outside the project uses its basename.
    # Without both directories, sourceRoot is empty.
    source_root = ""
    if src_dir and root_dir:
        try:
            source_root = f"/{src_dir.relative_to(root_dir).as_posix()}"
        except ValueError:
            source_root = "/" + src_dir.name

    # Status buckets tally the EMITTED functions only: entries dropped
    # above (no section, no resolvable size) must not be counted, or the
    # buckets exceed totalFunctions.
    _counters = count_statuses(emitted_by_va)
    exact_count, reloc_count, proven_count, near_match_count, stub_count = (
        _counters["EXACT"],
        _counters["RELOC"],
        _counters["PROVEN"],
        _counters["NEAR_MATCHING"],
        _counters["STUB"],
    )

    return {
        "sections": sections,
        "globals": globals_dict,
        "paths": {
            "originalDll": original_dll_path,
            "sourceRoot": source_root,
        },
        "summary": {
            "totalFunctions": emitted_fn_count,
            # Only byte-identical EXACT/RELOC functions are matched.  The
            # old len(fn_vas) - stub_count formula counted COMPILE_ERROR,
            # SIZE_MISMATCH and MISSING_* functions as "matched", inflating
            # the headline coverage stat for every broken/error entry.
            "matchedFunctions": emitted_matched,
            "exactMatches": exact_count,
            "relocMatches": reloc_count,
            # PROVEN is its own bucket: semantically equivalent, bytes differ,
            # so it is neither a byte match nor a near miss.
            "provenMatches": proven_count,
            "nearMatchCount": near_match_count,
            "stubCount": stub_count,
            "coveredBytes": adjusted_covered,
            "paddingBytes": padding_bytes,
            "dataBytes": data_bytes,
            "thunkBytes": thunk_bytes,
            "coveragePercent": adjusted_pct,
            "textSize": text_size,
        },
        "functions": functions,
    }
