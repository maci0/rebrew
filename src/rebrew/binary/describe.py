"""describe.py - Per-function recon dossier (callers, callees, strings, globals, imports).

Builds a one-screen intelligence summary for a single target function by
merging source annotations with whole-binary cross-references:

* Identity - source annotations (metadata-merged), or native-only managed
  names/notes/extents without implying a source provider or comparison status.
* Callers  - direct ``call``/``jmp`` sites targeting the function.
* Callees  - direct calls, direct jumps out of the body, and IAT calls/jumps,
  resolved to known function or import names when available.
* Strings  - printable runs referenced from inside the function.
* Globals  - absolute data references (reads/writes/address-takes) leaving .text.
* Imports  - IAT slots referenced from inside the function.

Every section is best-effort: a failure in one analysis step degrades that
section to empty rather than aborting the whole command.

Usage:
    rebrew binary function 0x401000
    rebrew binary function 0x401000 --json
"""

from __future__ import annotations

import logging
from typing import Any, NamedTuple
lazy import bisect
lazy import heapq
lazy from collections.abc import Callable
lazy from operator import attrgetter

import typer

from rebrew.cli import (
    TargetOption,
    console,
    error_exit,
    json_print,
    parse_va,
    require_config,
    untrusted_ident,
)
lazy from rebrew.binary.analysis import (
    SCAN_FAILED,
    StringEntry,
    Xref,
    is_inside,
    iter_decoded,
    iter_strings,
    scan_references,
    section_range,
    string_refs,
)
lazy from rebrew.binary.analysis import (
    iter_instructions as iter_instructions,
)
lazy from rebrew.catalog import cached_function_list
lazy from rebrew.config import ProjectConfig, target_module
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.formats.import_table import read_imports
lazy from rebrew.metadata.bindings import SourceBinding, read_source_bindings
lazy from rebrew.metadata.functions import as_metadata_int, get_entry, load_metadata
lazy from rebrew.present import field_list
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import iter_sources
lazy from rebrew.status_style import STATUS_COLORS
lazy from rebrew.utils import TerminalTable, byte_size, try_parse_int

logger = logging.getLogger(__name__)

# Xref kinds that count as a caller of the probe function.
_CALLER_KINDS = frozenset({"call", "jmp"})

# Xref kinds that go through an IAT slot (``call [slot]`` / ``jmp [slot]``).
_IAT_KINDS = frozenset({"iat_call", "iat_jmp"})

# Cap for the fallback disassembly window when the function size is unknown.
_MAX_FALLBACK_SIZE = 4096

# Keys of the JSON contract.  ``blocker``/``note`` are terminal-only.
JSON_KEYS = (
    "va",
    "name",
    "status",
    "size",
    "cflags",
    "pattern",
    "convention",
    "callers",
    "callees",
    "strings",
    "globals",
    "imports",
    "unread",
)

# ---------------------------------------------------------------------------
# Lookups
# ---------------------------------------------------------------------------


def _collect_annotations(
    cfg: ProjectConfig,
    *,
    function_entries: dict[tuple[str, int], Any] | None = None,
    data_entries: dict[tuple[str, int], Any] | None = None,
) -> list[SourceBinding]:
    """Parse every function annotation under ``cfg.reversed_dir``.

    Callers that also need the function store (``_build_lookup``) pass the
    already-loaded *function_entries* / *data_entries* so the walk does not
    fingerprint the same store a second time.
    """
    annos: list[SourceBinding] = []
    metadata_dir = cfg.metadata_dir
    target = target_module(cfg)
    project_root = getattr(cfg, "root", None)
    # Load once read-only. Otherwise read_source_bindings fingerprints the same store per file.
    from rebrew.metadata.data import load_data_metadata

    if function_entries is None:
        function_entries = (
            load_metadata(metadata_dir, deepcopy=False, slim=True)
            if metadata_dir is not None
            else None
        )
    if data_entries is None:
        data_entries = (
            load_data_metadata(metadata_dir, deepcopy=False) if metadata_dir is not None else None
        )
    for cfile in iter_sources(cfg.reversed_dir, cfg):
        try:
            annos.extend(
                read_source_bindings(
                    cfile,
                    target_name=target,
                    metadata_dir=metadata_dir,
                    project_root=project_root,
                    function_entries=function_entries,
                    data_entries=data_entries,
                )
            )
        except (OSError, KeyError, ValueError, TypeError) as exc:
            # Dropping the file makes its functions read as unannotated, which
            # is indistinguishable from a file that genuinely carries no
            # annotations. Name it so a parse failure is visible.
            logger.warning("describe: skipping %s: %s", cfile, exc)
            continue
    return annos


def _build_lookup(
    cfg: ProjectConfig,
) -> tuple[dict[int, SourceBinding], dict[int, str], list[tuple[int, int, str]]]:
    """Build VA lookups from source annotations and the function list.

    Returns a ``(annotations, names, ranges)`` tuple: *annotations* maps
    VA to ``SourceBinding`` for the probe function's own metadata, *names*
    maps VA to display name for every known function, and *ranges* is a
    sorted list of ``(start, end, name)`` tuples for resolving which known
    function contains an arbitrary address (e.g. a call site).
    """
    annotations: dict[int, SourceBinding] = {}
    names: dict[int, str] = {}
    ranges: list[tuple[int, int, str]] = []
    # One store read for the source walk and the metadata-only name fill;
    # _collect_annotations used to load, then this path loaded again.
    function_entries: dict[tuple[str, int], Any] | None = None
    data_entries: dict[tuple[str, int], Any] | None = None
    if cfg is not None:
        from rebrew.metadata.data import load_data_metadata

        metadata_dir = cfg.metadata_dir
        function_entries = (
            load_metadata(metadata_dir, deepcopy=False, slim=True)
            if metadata_dir is not None
            else None
        )
        data_entries = (
            load_data_metadata(metadata_dir, deepcopy=False) if metadata_dir is not None else None
        )
    # Positional-only when cfg is None: unit tests stub
    # ``_collect_annotations`` as ``lambda cfg: []``.
    collected = (
        _collect_annotations(cfg)
        if cfg is None
        else _collect_annotations(cfg, function_entries=function_entries, data_entries=data_entries)
    )
    for ann in collected:
        annotations[ann.va] = ann
        # A missing C name uses the symbol. ``hook@@12`` is ``hook``,
        # ``@keeps@4`` is ``keeps``, and ``__foo`` is ``_foo``.
        name = ann.name or c_name_from_symbol(ann.symbol)
        if name:
            names[ann.va] = name
            if ann.size > 0:
                ranges.append((ann.va, ann.va + ann.size, name))
    if cfg is not None and function_entries is not None:
        target_module_name = target_module(cfg)
        for (module, va), entry in function_entries.items():
            if module != target_module_name or va in annotations:
                continue
            name = entry.get("name") or c_name_from_symbol(entry.get("symbol", ""))
            if name:
                names[va] = name
                size = as_metadata_int(entry.get("size", 0))
                if size > 0:
                    ranges.append((va, va + size, name))
    inventory = cached_function_list(cfg)
    for index, f in enumerate(inventory):
        try:
            # try_parse_int, not bare int(): a float size (12.9) must read
            # as malformed here, not truncate to a 12-byte range.
            parsed_va = try_parse_int(f["va"])
            parsed_size = try_parse_int(f["size"])
            if parsed_va is None or parsed_size is None:
                raise ValueError(f"malformed va/size: {f!r}")
            va, size = parsed_va, parsed_size
            name = str(f["name"])
        except TypeError, ValueError, KeyError:
            # ``cached_function_list`` warns on an unreadable file, so here the
            # inventory parsed with a malformed entry. Containing-function
            # resolution then degrades to annotation ranges, visibly; name the
            # entry and the skipped rest at a level the default config shows.
            logger.warning(
                "describe: function inventory entry %d is malformed (%r); skipped the "
                "remaining %d entries, so dossier ranges are limited to annotations",
                index,
                f,
                len(inventory) - index,
            )
            break
        names.setdefault(va, name)
        if size > 0:
            ranges.append((va, va + size, names[va]))
    ranges.sort(key=lambda r: r[0])
    return annotations, names, ranges


class _FunctionRangeIndex(NamedTuple):
    """Smallest covering name for each half-open address span."""

    starts: tuple[int, ...]
    ends: tuple[int, ...]
    names: tuple[str, ...]

    def covering(self, va: int) -> str | None:
        """Name of the shortest range containing *va*, if one does."""
        if not self.starts:
            return None
        index = bisect.bisect_right(self.starts, va) - 1
        if index < 0 or va >= self.ends[index]:
            return None
        return self.names[index]


def _scan_function_ranges(ranges: list[tuple[int, int, str]]) -> _FunctionRangeIndex:
    """Index *ranges* in one pass.

    A range replaces another at an address only when its extent is strictly
    shorter, so an oversized annotation does not hide the function inside it.
    Equal lengths keep the earlier entry. Empty extents match nothing.
    """
    active: dict[int, str] = {}
    heap: list[tuple[int, int]] = []
    events: list[tuple[int, int, int, int, str]] = []
    for order, (start, end, name) in enumerate(ranges):
        if end <= start:
            continue
        events.append((start, 0, end - start, order, name))
        events.append((end, 1, 0, order, name))
    events.sort()

    starts: list[int] = []
    ends: list[int] = []
    names: list[str] = []
    prev_pos: int | None = None
    prev_name: str | None = None

    def winner() -> str | None:
        while heap and heap[0][1] not in active:
            heapq.heappop(heap)
        if not heap:
            return None
        return active[heap[0][1]]

    cursor = 0
    while cursor < len(events):
        pos = events[cursor][0]
        if prev_pos is not None and prev_name is not None and pos > prev_pos:
            if ends and ends[-1] == prev_pos and names[-1] == prev_name:
                ends[-1] = pos
            else:
                starts.append(prev_pos)
                ends.append(pos)
                names.append(prev_name)
        while cursor < len(events) and events[cursor][0] == pos:
            _pos, kind, length, order, name = events[cursor]
            if kind == 0:
                active[order] = name
                heapq.heappush(heap, (length, order))
            else:
                active.pop(order, None)
            cursor += 1
        prev_pos = pos
        prev_name = winner()
    return _FunctionRangeIndex(tuple(starts), tuple(ends), tuple(names))


def _name_from_index(va: int, names: dict[int, str], index: _FunctionRangeIndex) -> str:
    """Resolve *va* from an exact start, else the indexed range, else ``fcn_``."""
    name = names.get(va)
    if name:
        return name
    found = index.covering(va)
    if found is not None:
        return found
    return f"fcn_{va:08x}"


# ---------------------------------------------------------------------------
# Dossier sections
# ---------------------------------------------------------------------------


def _function_range(info: BinaryInfo, va: int, size: int | None) -> tuple[int, int]:
    """Return ``(start, end)`` covering the function body at *va*.

    Uses the annotated size when known; otherwise disassembles forward from
    *va* until the first ``ret`` (capped at ``_MAX_FALLBACK_SIZE`` bytes).
    """
    if size and size > 0:
        return va, va + size
    end = va
    try:
        for insn_va, insn_size, mnem, _op_str in iter_decoded(info, va, _MAX_FALLBACK_SIZE):
            end = insn_va + insn_size
            if mnem == "ret":
                break
    except Exception:  # best-effort fallback sizing
        logger.debug("extent fallback walk failed at 0x%08x", va, exc_info=True)
    return va, end


def _dossier_strings(info: BinaryInfo) -> list[StringEntry]:
    """Printable strings from data sections, falling back to .text.

    ``analysis.iter_strings`` skips .text by default because embedded
    immediates are noise; binaries with no data sections (e.g. single-section
    test PEs) would otherwise report zero strings.  .text is scanned only
    when the data-ish sections produced nothing.
    """
    strings = iter_strings(info, min_len=4)
    if not strings and section_range(info, ".text") is not None:
        strings = iter_strings(info, min_len=4, section_names=[".text"])
    return strings


def _import_table(cfg: ProjectConfig) -> dict[int, str] | None:
    """``{iat_slot_va: api_name}`` for the target binary, None when its import table cannot be read."""
    records = read_imports(cfg.target_binary)
    return None if records is None else {rec["iat_va"]: rec["name"] for rec in records}


def _compute_callers(
    refs: list[Xref],
    va: int,
    names: dict[int, str],
    index: _FunctionRangeIndex,
) -> list[dict[str, Any]]:
    """Direct call/jmp sites targeting *va*."""
    out: list[dict[str, Any]] = []
    seen: set[int] = set()
    for xref in refs:
        if xref.kind not in _CALLER_KINDS or xref.to_va != va or xref.from_va in seen:
            continue
        seen.add(xref.from_va)
        out.append({"from_va": xref.from_va, "name": _name_from_index(xref.from_va, names, index)})
    out.sort(key=lambda c: c["from_va"])
    return out


def _compute_callees(
    refs: list[Xref],
    start: int,
    end: int,
    names: dict[int, str],
    import_table: dict[int, str],
    index: _FunctionRangeIndex,
) -> list[dict[str, Any]]:
    """Direct calls, jumps out of the function, and IAT calls/jumps from the body."""
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for xref in refs:
        if not (start <= xref.from_va < end):
            continue
        if xref.kind not in _CALLER_KINDS and xref.kind not in _IAT_KINDS:
            continue
        if xref.kind == "jmp" and start <= xref.to_va < end:
            continue
        key = (xref.to_va, xref.kind)
        if key in seen:
            continue
        seen.add(key)
        # Resolve the target like the caller side does; an exact function
        # start wins, otherwise the enclosing function range (thunks /
        # mid-function targets would otherwise show name=None).
        name = (
            import_table.get(xref.to_va)
            if xref.kind in _IAT_KINDS
            else _name_from_index(xref.to_va, names, index)
        )
        out.append({"to_va": xref.to_va, "name": name, "kind": xref.kind})
    out.sort(key=lambda c: (c["to_va"], c["kind"]))
    return out


def _compute_strings(
    info: BinaryInfo,
    start: int,
    end: int,
    all_refs: list[Xref] | None = None,
    *,
    strings: list[StringEntry] | None = None,
) -> list[dict[str, Any]]:
    """Strings referenced from inside the function range.

    *all_refs* is the dossier's already-computed ``scan_references`` result;
    when provided, string-target refs are filtered from it instead of running
    a second full ``.text`` disassembly. *strings* is the caller's already
    extracted inventory (the whole-binary analyze dossier); ``None`` scans.
    """
    if strings is None:
        strings = _dossier_strings(info)
    # _dossier_strings returns VA-sorted entries (iter_strings order), so
    # filtering in place keeps the output sorted without a re-sort.
    if all_refs is not None:
        referenced = {xref.to_va for xref in all_refs if start <= xref.from_va < end}
        return [{"va": s.va, "text": s.text} for s in strings if s.va in referenced]
    refs = string_refs(info, strings)
    return [
        {"va": s.va, "text": s.text}
        for s in strings
        if any(start <= r.from_va < end for r in refs.get(s.va, []))
    ]


def _compute_globals(
    info: BinaryInfo, refs: list[Xref], start: int, end: int
) -> list[dict[str, Any]]:
    """Absolute data references (to non-.text addresses) inside the range."""
    text = section_range(info, ".text")
    out: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for xref in refs:
        if not (start <= xref.from_va < end):
            continue
        if xref.kind in _CALLER_KINDS or xref.kind in _IAT_KINDS:
            continue
        if text is not None and text[0] <= xref.to_va < text[0] + text[1]:
            continue
        key = (xref.to_va, xref.kind)
        if key in seen:
            continue
        seen.add(key)
        out.append({"va": xref.to_va, "kind": xref.kind})
    out.sort(key=lambda g: (g["va"], g["kind"]))
    return out


def _compute_imports(
    refs: list[Xref], start: int, end: int, import_table: dict[int, str]
) -> list[dict[str, Any]]:
    """IAT slots referenced from inside the function range."""
    out: list[dict[str, Any]] = []
    seen: set[int] = set()
    for xref in refs:
        if not (start <= xref.from_va < end):
            continue
        if xref.kind not in _IAT_KINDS:
            continue
        name = import_table.get(xref.to_va)
        if name is None or xref.to_va in seen:
            continue
        seen.add(xref.to_va)
        out.append({"slot": xref.to_va, "name": name})
    out.sort(key=lambda i: i["slot"])
    return out


def build_dossier(
    cfg: ProjectConfig,
    info: BinaryInfo,
    va: int,
    *,
    all_refs: list[Xref] | None = None,
    strings: list[StringEntry] | None = None,
) -> dict[str, Any]:
    """Compute the recon dossier for the function at *va*.

    *all_refs* / *strings* reuse a caller's already-computed whole-image
    ``scan_references`` / string inventory (the analyze dossier's drill),
    so the combined command disassembles and scans each image once;
    ``None`` computes them here.

    Returns the dossier dict: the JSON contract keys plus terminal-only
    ``blocker``/``note`` entries (``JSON_KEYS`` names the JSON subset).
    A section whose computation raised is null and named in ``unread``
    (reason :data:`rebrew.binary.analysis.SCAN_FAILED`). When the reference
    scan raises, ``callers``, ``callees``, ``globals`` and ``imports`` are
    unread and ``strings`` runs its own scan. An import table that cannot be
    read leaves ``imports`` unread; IAT callees then carry no name.
    """
    try:
        annotations, names, ranges = _build_lookup(cfg)
    except Exception:  # lookup failures degrade to empty lookups
        logger.debug(
            "annotation lookup build failed for %s", getattr(cfg, "target_name", "?"), exc_info=True
        )
        annotations, names, ranges = {}, {}, []
    # Callers and callees share this index.
    range_index = _scan_function_ranges(ranges)
    ann = annotations.get(va)
    if ann is None:
        target_module_name = target_module(cfg)
        entry = get_entry(cfg.metadata_dir, va, target_module_name) if target_module_name else {}
        name = entry.get("name") or c_name_from_symbol(entry.get("symbol", "")) or f"fcn_{va:08x}"
        size: int | None = as_metadata_int(entry.get("size", 0)) or None
        status: str | None = None
        cflags: str | None = None
        blocker: str | None = entry.get("blocker") or None
        note: str | None = entry.get("note") or None
    else:
        name = ann.name or f"fcn_{va:08x}"
        size = ann.size if ann.size > 0 else None
        status = ann.status or None
        cflags = ann.cflags or None
        blocker = ann.blocker or None
        note = ann.note or None
    if size is None:
        # Discovery can include late branches after an early return. Reuse
        # exact-start extents already collected for reference attribution.
        size = min(
            (end - start for start, end, _name in ranges if start == va and end > start),
            default=None,
        )
    start, end = _function_range(info, va, size)

    unread: list[dict[str, str]] = []

    def read(
        section: str, compute: Callable[[], list[dict[str, Any]]]
    ) -> list[dict[str, Any]] | None:
        try:
            return compute()
        except Exception:  # one failed section never aborts the dossier; ``unread`` names it
            logger.debug("dossier section %s failed at 0x%08x", section, va, exc_info=True)
            unread.append({"section": section, "reason": SCAN_FAILED})
            return None

    refs_from_scan = all_refs is None
    if all_refs is None:
        try:
            all_refs = scan_references(info)
        except Exception:  # the sections built on it are named in ``unread``
            logger.debug("reference scan failed for 0x%08x", va, exc_info=True)
            all_refs = None
    window_refs: list[Xref] | None = None
    if all_refs is not None:
        if (
            refs_from_scan
            and getattr(scan_references, "__module__", "") == "rebrew.binary.analysis"
        ):
            lo = bisect.bisect_left(all_refs, start, key=attrgetter("from_va"))
            hi = bisect.bisect_left(all_refs, end, lo=lo, key=attrgetter("from_va"))
            window_refs = all_refs[lo:hi]
        else:
            window_refs = [xref for xref in all_refs if start <= xref.from_va < end]
    import_table = _import_table(cfg)

    def from_refs(
        section: str,
        compute: Callable[[list[Xref]], list[dict[str, Any]]],
        source: list[Xref] | None = None,
    ) -> list[dict[str, Any]] | None:
        refs = all_refs if source is None else source
        if refs is None:
            unread.append({"section": section, "reason": SCAN_FAILED})
            return None
        return read(section, lambda: compute(refs))

    def from_imports(
        compute: Callable[[list[Xref], dict[int, str]], list[dict[str, Any]]],
    ) -> list[dict[str, Any]] | None:
        table = import_table
        if table is None:
            unread.append({"section": "imports", "reason": SCAN_FAILED})
            return None
        return from_refs("imports", lambda refs: compute(refs, table), window_refs)

    # Function-level pattern + calling convention (rebrew binary asm show's inference);
    # the skip-vs-decompile decision at a glance. One extent-window
    # disassembly feeds both (pattern_and_convention_at).
    pattern: str | None = None
    convention: str | None = None
    if getattr(cfg, "arch", "") == "x86_32":
        try:
            from rebrew.binary.asm import pattern_and_convention_at

            pattern, convention = pattern_and_convention_at(cfg, va)
            convention = convention or None
        except Exception:  # best-effort tag
            logger.debug("pattern/convention inference failed at 0x%08x", va, exc_info=True)
            pattern = None
            convention = None

    dossier: dict[str, Any] = {
        "va": va,
        "name": name,
        "status": status,
        "size": size,
        "cflags": cflags,
        "blocker": blocker,
        "note": note,
        "pattern": pattern,
        "convention": convention,
        "callers": from_refs(
            "callers", lambda refs: _compute_callers(refs, va, names, range_index)
        ),
        "callees": from_refs(
            "callees",
            lambda refs: _compute_callees(refs, start, end, names, import_table or {}, range_index),
            window_refs,
        ),
        "strings": read(
            "strings", lambda: _compute_strings(info, start, end, window_refs, strings=strings)
        ),
        "globals": from_refs(
            "globals", lambda refs: _compute_globals(info, refs, start, end), window_refs
        ),
        "imports": from_imports(lambda refs, table: _compute_imports(refs, start, end, table)),
    }
    dossier["unread"] = unread
    return dossier


# ---------------------------------------------------------------------------
# Terminal rendering
# ---------------------------------------------------------------------------


def _print_section(
    title: str,
    columns: tuple[str, ...],
    rows: list[tuple[Any, ...]] | None,
    *,
    after_table: bool,
) -> bool:
    """Print one dossier section: a table, or a "none" or "not read" line. True for a table."""
    if rows or after_table:
        console.print()
    if not rows:
        console.print(
            f"[yellow]{title}:[/yellow] not read (scan failed)"
            if rows is None
            else f"[dim]{title}: none[/]"
        )
        return False
    table = TerminalTable(title=title)
    for column in columns:
        table.add_column(column)
    for row in rows:
        table.add_row(*(str(cell) for cell in row))
    console.print(table)
    return True


def _print_terminal(dossier: dict[str, Any]) -> None:
    """Print the function's fields, then one table per section, on stderr."""
    va = try_parse_int(dossier["va"])
    if va is None:
        va = 0
    size = dossier.get("size")
    status = untrusted_ident(dossier.get("status") or "")
    console.print(f"[bold]{untrusted_ident(dossier['name'])}[/]")
    console.print(
        field_list(
            (
                ("VA", f"0x{va:08x}"),
                ("Status", f"[{STATUS_COLORS.get(status, 'none')}]{status}[/]" if status else ""),
                ("Size", byte_size(size) if size is not None else "unknown"),
                ("CFLAGS", untrusted_ident(dossier.get("cflags") or "")),
                ("Blocker", untrusted_ident(dossier.get("blocker") or "")),
                ("Note", untrusted_ident(dossier.get("note") or "")),
            )
        )
    )

    def rows(name: str, row: Callable[[dict[str, Any]], tuple[Any, ...]]) -> Any:
        section = dossier[name]
        return None if section is None else [row(entry) for entry in section]

    sections: tuple[tuple[str, tuple[str, ...], list[tuple[Any, ...]] | None], ...] = (
        (
            "Callers",
            ("From VA", "Name"),
            rows("callers", lambda c: (f"0x{c['from_va']:08x}", untrusted_ident(c["name"]))),
        ),
        (
            "Callees",
            ("Target VA", "Name", "Kind"),
            rows(
                "callees",
                lambda c: (f"0x{c['to_va']:08x}", untrusted_ident(c["name"] or "-"), c["kind"]),
            ),
        ),
        (
            "Strings",
            ("VA", "Text"),
            rows("strings", lambda s: (f"0x{s['va']:08x}", untrusted_ident(s["text"]))),
        ),
        ("Globals", ("VA", "Kind"), rows("globals", lambda g: (f"0x{g['va']:08x}", g["kind"]))),
        (
            "Imports",
            ("Slot VA", "Name"),
            rows("imports", lambda i: (f"0x{i['slot']:08x}", untrusted_ident(i["name"]))),
        ),
    )
    after_table = True
    for title, columns, entries in sections:
        after_table = _print_section(title, columns, entries, after_table=after_table)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew binary function 0x401000\n\n"
    "  rebrew binary function 0x401000 --json  # Machine-readable dossier"
)

app = typer.Typer(
    help="Print a function's callers, callees, strings, globals and imports.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    va: str = typer.Argument(..., help="Function address in hex (0x prefix optional)"),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Build a per-function recon dossier (callers, callees, strings, globals, imports)."""
    cfg = require_config(target=target, json_mode=json_output)
    bin_path = cfg.target_binary
    if not bin_path.exists():
        error_exit(f"Binary not found at {bin_path}", json_mode=json_output)
    va_int = parse_va(va, json_mode=json_output)
    try:
        info = load_binary(bin_path)
    except Exception as exc:  # LIEF parse errors are fatal here
        error_exit(f"Failed to load binary: {exc}", json_mode=json_output)
    if not is_inside(info, va_int):
        error_exit(f"VA 0x{va_int:08x} is outside the binary image", json_mode=json_output)
    dossier = build_dossier(cfg, info, va_int)
    if json_output:
        json_print({key: dossier[key] for key in JSON_KEYS})
        return
    _print_terminal(dossier)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
