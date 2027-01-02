"""catalog/grid.py - Coverage grid and coverage-document construction.

Builds cell-level coverage maps for binary sections, handling jump table
detection, gap absorption, padding classification, and thunk identification.
"""

import logging
from typing import TYPE_CHECKING, Any, NotRequired, TypedDict
lazy import bisect
lazy import hashlib
lazy from collections.abc import Iterable, Iterator, Mapping, Sequence
lazy from pathlib import Path

if TYPE_CHECKING:
    from rebrew.formats.binary_model import BinaryInfo

lazy from rebrew.binary.sections import (
    get_globals,
    has_back_jumps,
    sections_from_info,
)
lazy from rebrew.binary.sections import (
    trim_trailing_padding as trim_trailing_padding,
)
lazy from rebrew.catalog.loaders import function_size, load_ghidra_data_labels
lazy from rebrew.catalog.models import GhidraDataLabel
lazy from rebrew.catalog.registry import JumpTableProbe, RegistryEntry
lazy from rebrew.formats.import_table import IMPORT_THUNK_SIZE, find_import_stubs
lazy from rebrew.metadata.bindings import SourceBinding
lazy from rebrew.metadata.data import DATA_STATUS_UNCHECKED
lazy from rebrew.utils import counted, floor_pct, merged_span_bytes, try_parse_int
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
    size = try_parse_int(sec_data.get("size"))
    if size is None or size < 0:
        size = 0
    source = info.sections.get(sec_name) if info is not None else None
    if info is None or sec_name == ".bss" or (source is not None and source.raw_size == 0):
        if size > _MAX_ZERO_FILL_BYTES:
            raise ValueError(
                f"section {sec_name} claims {size:#x} zero-fill bytes, past the "
                f"{_MAX_ZERO_FILL_BYTES:#x}-byte image limit"
            )
        return size, True
    claimed = min(size, source.raw_size) if source is not None else size
    file_off = try_parse_int(sec_data.get("fileOffset"))
    if file_off is None or file_off < 0:
        file_off = 0
    held = len(info.data) - file_off
    return max(0, min(claimed, held)), False


# Highest-priority status group per VA (first match wins).  Only EXACT/RELOC
# are byte-identical; PROVEN (equivalent, bytes differ) has its own bucket
# below them.  STATUS_ALIASES accepts legacy spellings (NEAR_MATCH for
# NEAR_MATCHING).
_STATUS_PRIORITY = (
    ("EXACT",),
    ("RELOC",),
    ("PROVEN",),
    ("NEAR_MATCHING", *STATUS_ALIASES),
    ("STUB",),
)
_STATUS_COUNTERS = {status: group[0] for group in _STATUS_PRIORITY for status in group}
#: Lower rank wins when several bindings share a VA; unknown statuses sort last.
_STATUS_RANK = {status: index for index, group in enumerate(_STATUS_PRIORITY) for status in group}
_STATUS_RANK_UNKNOWN = len(_STATUS_PRIORITY)


def count_statuses(by_va: dict[int, list[SourceBinding]]) -> dict[str, int]:
    """Count function VAs by highest-priority status present.

    GLOBAL/DATA bindings are excluded.  Returns a dict keyed by the five
    status groups: EXACT, RELOC, PROVEN, NEAR_MATCHING, STUB.
    """
    counters = dict.fromkeys((group[0] for group in _STATUS_PRIORITY), 0)
    status_counters_get = _STATUS_COUNTERS.get
    status_rank_get = _STATUS_RANK.get
    for vas in by_va.values():
        if len(vas) == 1:
            e = vas[0]
            if type(e) is dict:
                if not e.get("is_function", True):
                    continue
                st = e["status"]
            else:
                if not e.is_function:
                    continue
                st = e.status
            counter = status_counters_get(st)
            if counter is not None:
                counters[counter] += 1
            continue
        has_fn = False
        best_rank = _STATUS_RANK_UNKNOWN
        for e in vas:
            if type(e) is dict:
                if e.get("is_function", True):
                    has_fn = True
                status = e["status"]
            else:
                if e.is_function:
                    has_fn = True
                status = e.status
            if best_rank and (rank := status_rank_get(status, _STATUS_RANK_UNKNOWN)) < best_rank:
                best_rank = rank
        if has_fn and best_rank < _STATUS_RANK_UNKNOWN:
            counters[_STATUS_PRIORITY[best_rank][0]] += 1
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
    if section is not None:
        section_start, section_size = section
        if section_size <= 0:
            return 0
        section_end = section_start + section_size
    else:
        section_start = section_end = None
    sizes_get = sizes.get
    for va, vas in by_va.items():
        if section_end is not None and va >= section_end:
            continue
        if len(vas) == 1:
            e0 = vas[0]
            if type(e0) is dict:
                if not e0.get("is_function", True):
                    continue
                e0_size = e0["size"]
            else:
                if not e0.is_function:
                    continue
                e0_size = e0.size
        else:
            if not any(
                (e.get("is_function", True) if type(e) is dict else e.is_function) for e in vas
            ):
                continue
            e0 = vas[0]
            e0_size = e0["size"] if type(e0) is dict else e0.size
        registry_size = sizes_get(va)
        parsed = registry_size if type(registry_size) is int else try_parse_int(registry_size)
        if parsed is None or parsed <= 0:
            parsed = e0_size if type(e0_size) is int else try_parse_int(e0_size)
        if parsed is None or parsed <= 0:
            continue
        end = va + parsed
        if section_start is None or end > section_start:
            ranges.append((va, end))
    if not ranges:
        return 0
    return merged_span_bytes(ranges, section)


def _visible_runs[T](spans: Iterable[tuple[int, int, T]]) -> Iterator[tuple[int, T]]:
    """Yield owner changes for positive half-open spans in start/priority order.

    The last covering span wins. Active ends decrease down to the top
    of the stack. A new span permanently hides any top it outlasts.
    Each span enters and leaves the stack once.
    """
    active: list[tuple[int, T]] = []
    for start, end, owner in spans:
        if end <= start:
            continue
        while active and active[-1][0] <= start:
            stop, _ = active.pop()
            if active and stop < start:
                yield stop, active[-1][1]
        while active and active[-1][0] <= end:
            active.pop()
        active.append((end, owner))
        yield start, owner
    while len(active) > 1:
        stop, _ = active.pop()
        yield stop, active[-1][1]


def _build_section_index(
    sections: dict[str, Any],
) -> tuple[list[int], list[tuple[str, int, int, int]]]:
    """Index visible runs while retaining each section's original VA and file offset."""
    starts: list[int] = []
    info: list[tuple[str, int, int, int]] = []
    # Equal starts prefer the lexicographically last covering name.
    spans = (
        (va, va + section["size"], (name, va, va + section["size"], section["fileOffset"]))
        for va, name in sorted((s["va"], name) for name, s in sections.items())
        for section in (sections[name],)
    )
    for start, owner in _visible_runs(spans):
        starts.append(start)
        info.append(owner)
    return starts, info


def _lookup_section(
    va: int, sorted_starts: list[int], section_info: list[tuple[str, int, int, int]]
) -> tuple[str, int, int] | None:
    """Return section name, file offset and section offset with one binary search."""
    idx = bisect.bisect_right(sorted_starts, va) - 1
    if idx < 0:
        return None
    name, start, end, file_offset = section_info[idx]
    if va >= end:
        return None
    offset = va - start
    return name, file_offset + offset, offset


def _build_label_index(
    data_labels: dict[int, GhidraDataLabel],
) -> tuple[list[int], list[tuple[int, GhidraDataLabel]], list[int]]:
    """Index visible label runs. Drop invalid sizes so gap walks always advance."""
    starts: list[int] = []
    info: list[tuple[int, GhidraDataLabel]] = []
    ends: list[int] = []
    spans = (
        (va, va + dl.size, (va, dl))
        for va, dl in sorted(data_labels.items())
        if va > 0 and type(dl.size) is int and dl.size > 0
    )
    for start, owner in _visible_runs(spans):
        starts.append(start)
        info.append(owner)
        ends.append(owner[0] + owner[1].size)
    return starts, info, ends


def _find_ghidra_data_label(
    va: int, _label_index: tuple[list[int], list[tuple[int, GhidraDataLabel]], list[int]] | None
) -> tuple[int, GhidraDataLabel] | None:
    """Return the original label start and label, including after a nested run."""
    if _label_index is None:
        return None
    starts, info, ends = _label_index
    idx = bisect.bisect_right(starts, va) - 1
    return info[idx] if idx >= 0 and va < ends[idx] else None


# A missing functions list marks a run of individual, unclassified gap cells.
type _Segment = tuple[int, int, str, list[Any] | None, str | None, str | None]


def _build_cells(
    segments: Sequence[_Segment],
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
    unit_m1 = unit_bytes - 1
    cells_append = cells.append
    for seg_start, seg_end, state, seg_fns, seg_label, seg_parent in segments:
        remaining = seg_end - seg_start
        if remaining <= 0:
            continue
        cols_left = (remaining + unit_m1) // unit_bytes
        cur = seg_start
        if seg_fns is None:
            # Keep one independently mutable cell per unit, including a partial tail.
            col = (col + cols_left) % columns
            for cell_end in range(cur + unit_bytes, seg_end, unit_bytes):
                cells_append(
                    {"start": cur, "end": cell_end, "span": 1, "state": state, "functions": []}
                )
                cur = cell_end
            cells_append({"start": cur, "end": seg_end, "span": 1, "state": state, "functions": []})
            continue

        while cols_left > 0:
            avail = columns - col
            take_cols = min(avail, cols_left)
            cell_end = min(cur + take_cols * unit_bytes, seg_end)
            cell_dict: dict[str, Any] = {
                "start": cur,
                "end": cell_end,
                "span": take_cols,
                "state": state,
                "functions": seg_fns,
            }
            if seg_label:
                cell_dict["label"] = seg_label
            if seg_parent:
                cell_dict["parent_function"] = seg_parent
            cells_append(cell_dict)
            col += take_cols
            if col == columns:
                col = 0
            cols_left -= take_cols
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
    by_va_get = by_va.get
    for e in entries:
        # GLOBAL/DATA bindings describe data globals, not code functions
        if e.is_data:
            continue
        va = e.va
        bucket = by_va_get(va)
        if bucket is None:
            by_va[va] = [e]
        else:
            bucket.append(e)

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
            # identical to a good one: surface the load failure.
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
        from rebrew.metadata.data import load_data_metadata, module_visible_in_scope, target_scope

        try:
            data_entries = load_data_metadata(metadata_dir, deepcopy=False)
        except OSError as exc:
            # A degraded grid (every global back to "no status") must not be
            # written as if it were the real one: say so, the way the binary
            # load above does.
            log.warning(
                "Failed to load data metadata from %s; global STATUS omitted: %s", metadata_dir, exc
            )
            data_entries = {}
        scope = target_scope(cfg)
        text_section = _bin_info.sections.get(".text") if _bin_info else None
        for (module, va), fields in data_entries.items():
            if not module_visible_in_scope(module, scope):
                continue
            extent = fields.get("size")
            if (
                text_section is not None
                and fields.get("section") == ".text"
                and fields.get("storage_kind") in {"span", "literal", "object"}
                # type() rejects bool: isinstance(True, int) invents a 1-byte span.
                and type(extent) is int
                and extent > 0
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
    # not probed as big-endian. Resolved once for the whole section walk:
    # every gap probe otherwise re-derives the pointer width, byte order,
    # and pair unpacker for the same fixed (arch, endian) pair.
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
    is_jump_table = JumpTableProbe(jump_arch, jump_endian)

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
        by_va.keys() | funcs_by_va.keys() | (registry or {}).keys() | thunk_offsets.keys()
    )

    # Count emitted functions so the summary excludes fn_vas without a
    # section or resolvable size.
    emitted_fn_count = 0
    emitted_matched = 0
    # Count omissions for missing or unloadable binaries. Without sections,
    # all annotated VAs fall outside the fallback section.
    layout_omitted = 0

    functions: dict[str, _GridFunction] = {}
    emitted_fn_vas: list[tuple[int, str, _GridFunction]] = []
    emitted_fn_vas_append = emitted_fn_vas.append
    _counters = dict.fromkeys((group[0] for group in _STATUS_PRIORITY), 0)
    # Filtering the sorted superset above keeps order: one sort serves the
    # next-start lookup and this emission walk.
    n_starts = len(function_starts)
    bin_data = _bin_info.data if _bin_info is not None else None
    bin_sections = _bin_info.sections if _bin_info is not None else None
    reg_get = registry.get if registry else None
    funcs_by_va_get = funcs_by_va.get
    matched_statuses = MATCHED_STATUSES
    sha256_fn = hashlib.sha256
    # Cache last matched section bounds across sorted VAs (99%+ stay in .text).
    cached_sec_lo = 0
    cached_sec_hi = -1
    cached_sec_name = ".text"
    cached_sec_file_base = 0
    cached_sec_text_base = 0
    cached_sec_in_bin = False
    cached_sec_backed = 0
    cached_sec_zero_fill = True
    sec_meta_by_name = {
        name: (data["va"], data["va"] + data["size"], data["fileOffset"], data.get("textOffset", 0))
        for name, data in sections.items()
    }
    for start_idx, va in enumerate(function_starts):
        elist = by_va_get(va)
        if elist is None:
            continue
        if len(elist) == 1:
            e = elist[0]
        else:
            # One pass over the VA's bindings: nested group×entry scans used to
            # re-read every status for each priority bucket.
            e = elist[0]
            best_rank = _STATUS_RANK.get(
                e["status"] if type(e) is dict else e.status, _STATUS_RANK_UNKNOWN
            )
            status_rank_get = _STATUS_RANK.get
            for entry in elist[1:]:
                rank = status_rank_get(
                    entry["status"] if type(entry) is dict else entry.status,
                    _STATUS_RANK_UNKNOWN,
                )
                if rank < best_rank:
                    e = entry
                    best_rank = rank

        if cached_sec_lo <= va < cached_sec_hi:
            found_in_section = True
            sec_name = cached_sec_name
            file_off = cached_sec_file_base + (va - cached_sec_lo)
            text_off = cached_sec_text_base + (va - cached_sec_lo)
        else:
            sec_name = ".text"
            file_off = 0
            text_off = 0
            sec_result = _lookup_section(va, sec_sorted_starts, sec_info)
            found_in_section = sec_result is not None
            if sec_result is not None:
                sec_name, file_off, text_off = sec_result
                sm = sec_meta_by_name.get(sec_name)
                if sm is not None:
                    s_lo, s_hi, _s_foff, _s_toff = sm
                    cached_sec_lo = s_lo
                    cached_sec_hi = s_hi
                    cached_sec_name = sec_name
                    cached_sec_file_base = file_off - (va - s_lo)
                    cached_sec_text_base = text_off - (va - s_lo)
                    cached_sec_in_bin = bin_sections is not None and sec_name in bin_sections
                    if cached_sec_in_bin:
                        cached_sec_backed, cached_sec_zero_fill = walk_extents[sec_name]
                    else:
                        cached_sec_backed, cached_sec_zero_fill = 0, True

        # Skip a VA outside every section: it has no file offset, and a
        # negative one would violate the retired SQLite schema's CHECK
        # constraints (aborting the rebuild) and slice from the file END.
        if not found_in_section:
            if _bin_info is None:
                layout_omitted += 1
                continue
            file_off = va - image_base
            text_off = file_off - text_raw_offset
            if file_off < 0 or text_off < 0:
                continue

        if type(e) is dict:
            e_status = e["status"]
            e_size = e["size"]
            e_name = e["name"]
            e_module = e["module"]
            e_kind = e["kind"]
            e_cflags = e["cflags"]
            e_symbol = e["symbol"]
            e_blocker = e.get("blocker", "")
            e_blocker_delta = e.get("blocker_delta")
            e_updated_by = e.get("updated_by", "")
            e_updated_at = e.get("updated_at", "")
        else:
            e_status = e.status
            e_size = e.size
            e_name = e.name
            e_module = e.module
            e_kind = e.kind
            e_cflags = e.cflags
            e_symbol = e.symbol
            e_blocker = e.blocker
            e_blocker_delta = e.blocker_delta
            e_updated_by = e.updated_by
            e_updated_at = e.updated_at

        reg = reg_get(va) if reg_get is not None else None
        if reg is not None:
            reg_field = reg.get
            raw_cs = reg_field("canonical_size", 0)
            canonical_size = raw_cs if type(raw_cs) is int else try_parse_int(raw_cs)
        else:
            reg_field = None
            canonical_size = 0
        parsed_e_size = e_size if type(e_size) is int else try_parse_int(e_size)
        if canonical_size is None or canonical_size <= 0:
            f_entry = funcs_by_va_get(va)
            if f_entry is not None:
                raw_fs = f_entry["size"]
                canonical_size = raw_fs if type(raw_fs) is int else try_parse_int(raw_fs)
            else:
                canonical_size = parsed_e_size
        elif not trusted:
            # A matched SIZE past the list's extent (srv_LogWinsockError: 768, not 40)
            # keeps the case bodies from becoming "none" gaps.
            canonical_size = function_size(
                parsed_e_size or 0,
                canonical_size,
                matched=e_status in matched_statuses,
                library=e_kind == "LIBRARY",
            )
        elif (
            parsed_e_size is not None
            and e_status in matched_statuses
            and parsed_e_size > canonical_size
        ):
            canonical_size = parsed_e_size

        # Skip entries with no resolvable size (e.g. library header markers
        # not present in the function list or registry)
        if canonical_size is None or canonical_size <= 0:
            continue

        fn_hash = ""
        if (
            bin_data is not None
            and found_in_section
            and (
                cached_sec_in_bin
                if cached_sec_lo <= va < cached_sec_hi
                else (bin_sections is not None and sec_name in bin_sections)
            )
        ):
            if cached_sec_lo <= va < cached_sec_hi:
                backed_size, zero_fill = cached_sec_backed, cached_sec_zero_fill
            else:
                backed_size, zero_fill = walk_extents[sec_name]
            if not zero_fill and file_off >= 0 and text_off < backed_size:
                rem_backed = backed_size - text_off
                hash_size = min(rem_backed, canonical_size)
                next_index = start_idx + 1
                if next_index < n_starts:
                    gap_to_next = function_starts[next_index] - va
                    hash_size = min(hash_size, gap_to_next)
                raw = bin_data[file_off : file_off + hash_size].rstrip(b"\x90\xcc")
                if raw:
                    fn_hash = sha256_fn(raw).hexdigest()

        va_hex = f"0x{va:08x}"
        fn_dict: _GridFunction = {
            "name": e_name,
            "vaStart": va_hex,
            "size": canonical_size,
            "status": e_status,
            "module": e_module,
            "markerType": e_kind,
            "cflags": e_cflags,
            "symbol": e_symbol,
            "fileOffset": file_off,
            "textOffset": text_off,
            "sha256": fn_hash,
            "files": [e.filepath] if len(elist) == 1 else [x.filepath for x in elist],
            "detected_by": reg_field("detected_by", []) if reg_field is not None else [],
            "size_by_tool": reg_field("size_by_tool", {}) if reg_field is not None else {},
            # The registry has one source (the inventory, list_name); the
            # document keeps the field, empty, for its readers.
            "ghidra_name": "",
            "list_name": reg_field("list_name", "") if reg_field is not None else "",
            "is_thunk": reg_field("is_thunk", False) if reg_field is not None else False,
            "is_export": reg_field("is_export", False) if reg_field is not None else False,
            "blocker": e_blocker,
            "blockerDelta": e_blocker_delta,
            "size_reason": reg_field("size_reason", "") if reg_field is not None else "",
            "updated_by": e_updated_by,
            "updated_at": e_updated_at,
        }
        functions[va_hex] = fn_dict
        emitted_fn_vas_append((va, va_hex, fn_dict))
        emitted_fn_count += 1
        counter = _STATUS_COUNTERS.get(e_status)
        if counter is not None and (
            (e.get("is_function", True) if type(e) is dict else e.is_function)
            or (
                len(elist) > 1
                and any(
                    entry.get("is_function", True) if type(entry) is dict else entry.is_function
                    for entry in elist
                )
            )
        ):
            _counters[counter] += 1
        if e_status in matched_statuses:
            emitted_matched += 1

    if layout_omitted:
        log.warning(
            "%d annotated function%s omitted from the coverage grid; no binary "
            "layout (missing or unloadable target binary)",
            layout_omitted,
            "s" if layout_omitted != 1 else "",
        )

    # Positive-size data globals sorted by VA once: each non-.text section then
    # takes its [sec_va, sec_va+walk) slice in O(log n + hits) instead of
    # rescanning the whole map (O(sections × globals)).
    placed_globals: list[tuple[int, Mapping[str, Any], int]] = []
    for va, gdata in globals_dict.items():
        # A zero-length declaration (`extern char g_pad[0];` ->
        # estimate_type_size 0) has no byte evidence, so no item: `e ==
        # off` never advances the segment loop, spinning forever.
        # Store the converted int so a numeric string cannot pass the
        # guard into the cell arithmetic.
        raw_gsize = gdata.get("size", 4)
        size = (raw_gsize if type(raw_gsize) is int else try_parse_int(raw_gsize)) or 0
        if size > 0:
            placed_globals.append((va, gdata, size))
    placed_globals.sort(key=lambda item: item[0])
    placed_global_vas = [item[0] for item in placed_globals]

    bisect_left = bisect.bisect_left
    bisect_right = bisect.bisect_right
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
            for va_int, fname, fdata in emitted_fn_vas:
                off = va_int - sec_va
                if 0 <= off < sec_size:
                    items_by_off[off] = {
                        "size": fdata["size"],
                        "status": fdata["status"],
                        "name": fname,
                    }
        else:
            lo = bisect_left(placed_global_vas, sec_va)
            hi = bisect_left(placed_global_vas, sec_va + sec_size)
            for va, gdata, size in placed_globals[lo:hi]:
                off = va - sec_va
                items_by_off[off] = {
                    "size": size,
                    # rebrew-data.toml verdict (DRIFT/VERIFIED/UNCHECKED).
                    # Absent is UNCHECKED, never EXACT (which counted
                    # never-verified globals as exactMatches in the retired
                    # writer's per-section stats).
                    "status": str(gdata.get("status") or DATA_STATUS_UNCHECKED),
                    "name": gdata["name"],
                }  # Estimated from the declaration type (pointer-sized default)

        item_starts = sorted(items_by_off)
        n_items = len(item_starts)
        segments: list[_Segment] = []
        segments_append = segments.append
        off = 0
        idx = 0

        # Reverse lookup: function end offset → name (for absorption detection).
        # Repopulated from scratch in each absorption round below.
        func_end_to_name: dict[int, str] = {}

        # All function starts in this section: annotated items plus unannotated
        # registry functions (disassembler list / ghidra).  Absorption stops at
        # every real start, annotated or not, or the predecessor swallows
        # un-reversed functions and the coverage document hides them (reported:
        # `time` 220B inflated to 282B, two list functions invisible).
        boundary_starts = list(item_starts)
        embedded_starts = (
            sorted(va - sec_va for va in embedded_labels) if sec_name == ".text" else []
        )
        boundary_starts.extend(embedded_starts)
        if sec_name == ".text" and registry:
            for va in registry:
                reg_off = va - sec_va
                # Include every known function start, even when the canonical
                # size is unresolved (0): a start the disassembler/ghidra
                # detected is a real boundary regardless of its size.
                if 0 <= reg_off < sec_size:
                    boundary_starts.append(reg_off)
        boundary_starts.extend(va - sec_va for va in import_thunks if 0 <= va - sec_va < sec_size)
        boundary_starts = sorted(set(boundary_starts))
        n_boundaries = len(boundary_starts)

        # Iteratively absorb jump tables and out-of-line code into parents. Each
        # round absorbs only bytes strictly between an end and the next start,
        # so ends never pass starts and the loop ends once gaps settle.
        if sec_name == ".text" and text_data is not None:
            # Build end -> (parent_name, parent_off) once; process only growing
            # endpoints.  boundary_starts is fixed, so one tail's absorption
            # cannot alter another function's gap.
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
                    # Next start after this end (bisect, O(log n)) over ALL
                    # known starts (incl. unannotated registry functions), so
                    # absorption never crosses one.  bisect_left: an end
                    # touching the next start yields an empty gap rather than
                    # skipping it and re-absorbing that body later.
                    bis_idx = bisect_left(boundary_starts, func_end_off)
                    next_func_off = boundary_starts[bis_idx] if bis_idx < n_boundaries else sec_size

                    if (
                        embedded_index is not None
                        and _find_ghidra_data_label(sec_va + func_end_off, embedded_index)
                        is not None
                    ):
                        continue
                    gap_bytes = text_data[func_end_off:next_func_off]
                    if not gap_bytes:
                        continue

                    absorb_size = 0

                    # Pure NOP/INT3 padding gaps contribute 0 bytes to absorb:
                    # skip data-label and jump-table checks entirely.
                    pad_len = len(gap_bytes.rstrip(b"\x90\xcc"))
                    if pad_len == 0:
                        continue

                    dl_result = (
                        _find_ghidra_data_label(sec_va + func_end_off, label_index)
                        if label_index is not None
                        else None
                    )
                    is_switch_data = False
                    if dl_result is not None:
                        label_va, dl_info = dl_result
                        if dl_info.state == "data":
                            is_switch_data = True
                    elif is_jump_table(gap_bytes, sec_va, sec_size):
                        is_switch_data = True

                    if is_switch_data:
                        # Absorb entire gap up to next function, trimming
                        # only trailing NOP/INT3 padding (switch tables include
                        # both pointer arrays and index/lookup tables)
                        absorb_size = pad_len

                    # Out-of-line code jumps back into the function body.
                    if absorb_size == 0 and has_back_jumps(
                        gap_bytes, parent_off, func_end_off, base_offset=func_end_off
                    ):
                        absorb_size = pad_len

                    # Catch-all: small non-padding gaps after a function that no
                    # tool split out, typically out-of-line epilogues or switch
                    # index tables.  A gap opening with padding follows an ended
                    # function; what follows is not its code (Win2k notepad's
                    # `xor eax, eax; ret` and `ret` functions).
                    if (
                        absorb_size == 0
                        and len(gap_bytes) <= _MAX_TAIL_ABSORB
                        and gap_bytes[0] not in (0x90, 0xCC)
                    ):
                        absorb_size = pad_len

                    if absorb_size > 0 and parent_off in items_by_off:
                        if trusted:
                            items_by_off[parent_off].setdefault(
                                "verified_extent", items_by_off[parent_off]["size"]
                            )
                        # The cell grows. The function's size stays what was compared.
                        items_by_off[parent_off]["size"] += absorb_size
                        del end_to_parent[func_end_off]
                        new_end_off = func_end_off + absorb_size
                        end_to_parent[new_end_off] = (parent_name, parent_off)
                        next_worklist.append(new_end_off)

                # next_worklist holds one new end per absorbed gap in nearly
                # sorted order; Timsort runs in O(n) on already-ordered runs
                # instead of O(n^2) list shifts from repeated bisect.insort.
                worklist = sorted(next_worklist)
            # Absorption only grows sizes; item starts (keys) never change,
            # so item_starts stays sorted and needs no re-sort here.

        # Rebuild func_end_to_name after absorption
        func_end_to_name.clear()
        if sec_name == ".text":
            for item_off, item_data in items_by_off.items():
                end_off = item_off + item_data["size"]
                func_end_to_name[end_off] = item_data["name"]

        is_text_with_data = sec_name == ".text" and text_data is not None
        has_embedded_starts = bool(embedded_starts)
        n_embedded_starts = len(embedded_starts)
        has_thunks = bool(thunk_offsets)

        while off < sec_size:
            while idx < n_items and item_starts[idx] < off:
                idx += 1

            if idx < n_items and item_starts[idx] == off:
                item = items_by_off[off]
                s = off
                # Clamp to the next item's start: an overlapping (r2/rizin)
                # size that reaches past the neighbor would otherwise swallow
                # the neighbor's cell and miscredit its bytes.
                next_start = item_starts[idx + 1] if idx + 1 < n_items else sec_size
                item_size = item["size"]
                end = off + item_size
                end = min(end, sec_size)
                end = min(end, next_start)
                state = item["status"].lower()
                ver_ext = item.get("verified_extent", item_size)
                verified_end = s + ver_ext
                verified_end = min(verified_end, end)
                segments_append((s, verified_end, state, [item["name"]], None, None))
                if verified_end < end:
                    segments_append((verified_end, end, "unknown", [item["name"]], None, None))
                off = end
                continue

            next_off = item_starts[idx] if idx < n_items else sec_size
            if sec_name != ".text":
                # No classification probes in data sections. Store the whole gap once.
                segments_append((off, next_off, "none", None, None, None))
                off = next_off
                continue
            gap_end = off + unit_bytes
            gap_end = min(gap_end, sec_size)
            gap_end = min(gap_end, next_off)
            # Classify gap: padding, ghidra label, thunk, jump table, or unclassified
            gap_state = "none"
            gap_label: str | None = None
            gap_parent: str | None = None
            if is_text_with_data and text_data is not None:
                if has_embedded_starts:
                    next_label = bisect_right(embedded_starts, off)
                    if next_label < n_embedded_starts and embedded_starts[next_label] < gap_end:
                        gap_end = embedded_starts[next_label]
                cur_va = sec_va + off
                embedded_label = (
                    _find_ghidra_data_label(cur_va, embedded_index)
                    if embedded_index is not None
                    else None
                )
                gap_bytes = text_data[off:gap_end]
                if embedded_label is not None:
                    label_va, label_info = embedded_label
                    gap_end = min(next_off, sec_size, label_va + label_info.size - sec_va)
                    gap_state = "data"
                    gap_label = label_info.label or None
                elif gap_bytes and not gap_bytes.rstrip(b"\x90\xcc"):
                    gap_state = "padding"
                else:
                    dl_result = (
                        _find_ghidra_data_label(cur_va, label_index)
                        if label_index is not None
                        else None
                    )
                    if dl_result is not None:
                        label_va, dl_info = dl_result
                        gap_state = dl_info.state
                        gap_label = dl_info.label or None
                        # Extend gap to cover full label region (merge into one segment)
                        label_end_off = (label_va + dl_info.size) - sec_va
                        gap_end = min(sec_size, label_end_off, next_off)
                    elif has_thunks and cur_va in thunk_offsets:
                        gap_state = "thunk"
                        gap_label = thunk_offsets[cur_va] or None
                        # Extend to thunk's canonical size from registry.
                        raw_thunk = (
                            registry[cur_va].get("canonical_size", 0)
                            if registry and cur_va in registry
                            else 0
                        )
                        thunk_size = (
                            raw_thunk if type(raw_thunk) is int else try_parse_int(raw_thunk)
                        )
                        if thunk_size is None or thunk_size <= 0:
                            thunk_size = 0
                        if cur_va in import_thunks:
                            thunk_size = IMPORT_THUNK_SIZE
                        if thunk_size > 0:
                            gap_end = min(sec_size, off + thunk_size, next_off)
                    elif is_jump_table(gap_bytes, sec_va, sec_size):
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
                segments_append((off, gap_end, gap_state, [], gap_label, gap_parent))
            off = gap_end

        cells = _build_cells(segments, unit_bytes, columns)

        sec_data["cells"] = cells
        sec_data["unitBytes"] = unit_bytes
        sec_data["columns"] = columns

    # The placement loop drops data globals outside every section, so the
    # catalog looks complete while the coverage document lacks them.  Surface
    # them (R4: data VAs not cross-checked against section ranges).
    if globals_dict:
        sec_ranges = sorted(
            (sec_data["va"], sec_data["va"] + sec_data["size"])
            for sec_data in sections.values()
            if sec_data["size"] > 0
        )
        sec_starts = [start for start, _ in sec_ranges]
        unplaced: list[int] = []
        for va in globals_dict:
            idx = bisect_right(sec_starts, va) - 1
            if idx < 0 or va >= sec_ranges[idx][1]:
                unplaced.append(va)
        unplaced.sort()
        if unplaced:
            log.warning(
                "Catalog: %s fall outside every section and "
                "are omitted from the coverage document (check rebrew-data.toml VAs): %s",
                counted(len(unplaced), "annotated global"),
                ", ".join(f"0x{va:08x}" for va in unplaced[:10])
                + ("…" if len(unplaced) > 10 else ""),
            )

    # Count padding and thunk bytes from .text section cells
    padding_bytes = 0
    thunk_bytes = 0
    data_bytes = 0
    func_cell_bytes = 0
    text_sec = sections.get(".text")
    if text_sec is not None:
        for cell in text_sec.get("cells", ()):
            cell_state = cell["state"]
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

    def _web_rel(path: Path | None) -> str:
        if not path or not root_dir:
            return ""
        try:
            return f"/{path.relative_to(root_dir).as_posix()}"
        except ValueError:
            return f"/{path.name}"

    original_dll_path = _web_rel(bin_path)
    source_root = _web_rel(src_dir)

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
        "paths": {"originalDll": original_dll_path, "sourceRoot": source_root},
        "summary": {
            "totalFunctions": emitted_fn_count,
            # Only byte-identical EXACT/RELOC count as matched; the old
            # len(fn_vas) - stub_count formula also counted COMPILE_ERROR,
            # SIZE_MISMATCH and MISSING_*, inflating headline coverage.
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
