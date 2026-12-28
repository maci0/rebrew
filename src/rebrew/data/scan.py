"""Global data scanning library behind ``rebrew data list``.

Joins dedicated data metadata with optional ADDRESS anchors and AST-derived
``extern`` declarations, detects dispatch
tables / vtables in data sections, and verifies ``.bss`` layout.  Holds no CLI
code, so compile-time callers (``coff_reloc``) and analysis commands import it
without pulling in the ``rebrew data list`` Typer app (``rebrew.data.cli``).
"""

import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Any
lazy import hashlib
lazy import os
lazy import struct
lazy import warnings
lazy from bisect import bisect_right
lazy from collections import defaultdict
lazy from collections.abc import Callable, Sequence
lazy from itertools import combinations
lazy from operator import attrgetter
lazy from pathlib import Path

lazy import msgspec

lazy from rebrew.config import (
    ProjectConfig,
    arch_byte_order,
    arch_pointer_size,
    target_module,
)
lazy from rebrew.metadata.bindings import read_source_bindings
lazy from rebrew.metadata.data import module_visible_in_scope, target_scope
lazy from rebrew.metadata.document import nfc_module
lazy from rebrew.metadata.functions import load_metadata
lazy from rebrew.source.discovery import is_folded_suffix, iter_sources_and_headers
lazy from rebrew.utils import (
    agree,
    atomic_write_text,
    counted,
    floor_pct,
    is_racy_stat,
    numpy_module,
    read_source_text,
    rel_display_path,
    replace_lone_surrogates,
    resolved_path,
    source_stamp,
    try_parse_int,
    untrusted_ident,
)
lazy from rebrew.utils import merged_span_bytes as merged_span_bytes
lazy from rebrew.workspace.config import walk_up_to_root

log = logging.getLogger(__name__)

#: struct code per pointer width, for the dispatch-table scan.
_PTR_FMT = {2: "H", 4: "I", 8: "Q"}

#: Width assumed for a pointer-sized table slot when the loader says nothing.
_DEFAULT_PTR_SIZE = 4


def _target_pointer_size(info: Any) -> int:
    """Pointer width for a target's data sections, from *info* when it carries one.

    An NE far pointer is always 4 bytes (segment:offset), whatever the
    segment model's nominal word size, so NE falls back to 4 rather than to
    the arch preset.
    """
    if info is None:
        return _DEFAULT_PTR_SIZE
    if getattr(info, "format", "") == "ne":
        return 4
    # try_parse_int: bare int() truncates 8.9 to 8 and turns True into 1,
    # inventing a 1-byte pointer width that is not in _PTR_FMT and then
    # silently falling through to the arch preset.
    size = try_parse_int(getattr(info, "pointer_size", 0)) or 0
    if size in _PTR_FMT:
        return size
    arch = str(getattr(info, "arch", "") or "")
    return arch_pointer_size(arch) if arch else _DEFAULT_PTR_SIZE


@dataclass(slots=True)
class GlobalEntry:
    """A single discovered global variable."""

    name: str
    va: int = 0  # Unbound declarations use 0 and leave annotated false.
    type_str: str = ""
    section: str = ""  # .data, .rdata, .bss, or ""
    declared_in: list[str] = field(default_factory=list)
    defined_in: list[str] = field(default_factory=list)
    referenced_in: list[str] = field(default_factory=list)
    library_owners: list[dict[str, str]] = field(default_factory=list)
    annotated: bool = False  # True if bound through canonical metadata or an address
    module: str = ""
    declaration: str = ""
    storage_kind: str = "object"
    size: int | None = None
    backing: str = ""
    link_symbol: str = ""
    generated_owners: list[str] = field(default_factory=list)
    conflict: bool = False  # True if files declare this name with different types
    _declared: set[str] = field(default_factory=set, repr=False, compare=False)

    def __post_init__(self) -> None:
        """Align the O(1) membership set with ``declared_in`` after construction.

        Callers (and tests) may pass ``declared_in=[...]`` without ``_declared``.
        Membership probes use ``_declared``; an empty set there would treat every
        constructed declarer as absent and skip associations the list still shows.
        """
        if self.declared_in:
            self._declared = set(self.declared_in)

    def declare(self, fname: str) -> None:
        """Record *fname* as a declarer, once, in first-seen order.

        ``declared_in`` stays a list (it is indexed and serialized in order);
        the companion set keeps the membership test O(1) so a global declared
        in N files costs N appends instead of N² scans.
        """
        if fname not in self._declared:
            self._declared.add(fname)
            self.declared_in.append(fname)

    @property
    def has_address(self) -> bool:
        """A stored binding can explicitly name address zero."""
        return self.annotated or self.va != 0

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of this global; address-bearing keys appear only when set."""
        va = self.va
        annotated = self.annotated
        has_addr = annotated or va != 0
        section = self.section
        if has_addr and section:
            d: dict[str, Any] = {
                "name": self.name,
                "type": self.type_str,
                "va": f"0x{va:08x}",
                "section": section,
                "declared_in": self.declared_in,
                "defined_in": self.defined_in,
                "referenced_in": self.referenced_in,
                "library_owners": self.library_owners,
                "storage_kind": self.storage_kind,
                "size": self.size,
                "backing": self.backing,
                "link_symbol": self.link_symbol,
                "generated_owners": self.generated_owners,
                "annotated": annotated,
            }
        elif has_addr:
            d = {
                "name": self.name,
                "type": self.type_str,
                "va": f"0x{va:08x}",
                "declared_in": self.declared_in,
                "defined_in": self.defined_in,
                "referenced_in": self.referenced_in,
                "library_owners": self.library_owners,
                "storage_kind": self.storage_kind,
                "size": self.size,
                "backing": self.backing,
                "link_symbol": self.link_symbol,
                "generated_owners": self.generated_owners,
                "annotated": annotated,
            }
        elif section:
            d = {
                "name": self.name,
                "type": self.type_str,
                "section": section,
                "declared_in": self.declared_in,
                "defined_in": self.defined_in,
                "referenced_in": self.referenced_in,
                "library_owners": self.library_owners,
                "storage_kind": self.storage_kind,
                "size": self.size,
                "backing": self.backing,
                "link_symbol": self.link_symbol,
                "generated_owners": self.generated_owners,
                "annotated": annotated,
            }
        else:
            d = {
                "name": self.name,
                "type": self.type_str,
                "declared_in": self.declared_in,
                "defined_in": self.defined_in,
                "referenced_in": self.referenced_in,
                "library_owners": self.library_owners,
                "storage_kind": self.storage_kind,
                "size": self.size,
                "backing": self.backing,
                "link_symbol": self.link_symbol,
                "generated_owners": self.generated_owners,
                "annotated": annotated,
            }
        if self.module:
            d["module"] = self.module
        if self.declaration:
            d["declaration"] = self.declaration
        if self.conflict:
            d["conflict"] = True
        return d


@dataclass(slots=True)
class ScanResult:
    """Aggregated global scan results."""

    globals: dict[str, GlobalEntry] = field(default_factory=dict)
    data_annotations: list[dict[str, Any]] = field(default_factory=list)  # data bindings
    type_conflicts: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of the scan, with per-category counts in ``summary``."""
        annotated_count = 0
        multiple_definitions = 0
        library_owned = 0
        globals_map = self.globals
        globals_out: dict[str, Any] = dict.fromkeys(sorted(globals_map))
        entry_cls = GlobalEntry
        for k, g in globals_map.items():
            annotated = g.annotated
            defined_in = g.defined_in
            library_owners = g.library_owners
            if annotated:
                annotated_count += 1
            if len(defined_in) > 1:
                multiple_definitions += 1
            if library_owners:
                library_owned += 1
            if type(g) is entry_cls:
                va = g.va
                section = g.section
                if annotated or va != 0:
                    if section:
                        d: dict[str, Any] = {
                            "name": g.name,
                            "type": g.type_str,
                            "va": f"0x{va:08x}",
                            "section": section,
                            "declared_in": g.declared_in,
                            "defined_in": defined_in,
                            "referenced_in": g.referenced_in,
                            "library_owners": library_owners,
                            "storage_kind": g.storage_kind,
                            "size": g.size,
                            "backing": g.backing,
                            "link_symbol": g.link_symbol,
                            "generated_owners": g.generated_owners,
                            "annotated": annotated,
                        }
                    else:
                        d = {
                            "name": g.name,
                            "type": g.type_str,
                            "va": f"0x{va:08x}",
                            "declared_in": g.declared_in,
                            "defined_in": defined_in,
                            "referenced_in": g.referenced_in,
                            "library_owners": library_owners,
                            "storage_kind": g.storage_kind,
                            "size": g.size,
                            "backing": g.backing,
                            "link_symbol": g.link_symbol,
                            "generated_owners": g.generated_owners,
                            "annotated": annotated,
                        }
                elif section:
                    d = {
                        "name": g.name,
                        "type": g.type_str,
                        "section": section,
                        "declared_in": g.declared_in,
                        "defined_in": defined_in,
                        "referenced_in": g.referenced_in,
                        "library_owners": library_owners,
                        "storage_kind": g.storage_kind,
                        "size": g.size,
                        "backing": g.backing,
                        "link_symbol": g.link_symbol,
                        "generated_owners": g.generated_owners,
                        "annotated": annotated,
                    }
                else:
                    d = {
                        "name": g.name,
                        "type": g.type_str,
                        "declared_in": g.declared_in,
                        "defined_in": defined_in,
                        "referenced_in": g.referenced_in,
                        "library_owners": library_owners,
                        "storage_kind": g.storage_kind,
                        "size": g.size,
                        "backing": g.backing,
                        "link_symbol": g.link_symbol,
                        "generated_owners": g.generated_owners,
                        "annotated": annotated,
                    }
                if g.module:
                    d["module"] = g.module
                if g.declaration:
                    d["declaration"] = g.declaration
                if g.conflict:
                    d["conflict"] = True
                globals_out[k] = d
            else:
                globals_out[k] = g.to_dict()
        total = len(globals_map)
        return {
            "globals": globals_out,
            "data_annotations": self.data_annotations,
            "type_conflicts": self.type_conflicts,
            "summary": {
                "total": total,
                "annotated": annotated_count,
                "unannotated": total - annotated_count,
                "data_entries": len(self.data_annotations),
                "conflicts": len(self.type_conflicts),
                "multiple_definitions": multiple_definitions,
                "library_owned": library_owned,
            },
        }


@dataclass(slots=True)
class DispatchEntry:
    """A single entry in a dispatch table."""

    target_va: int
    name: str = ""  # resolved function name, or ""
    status: str = ""  # EXACT / RELOC / NEAR_MATCHING / STUB / UNKNOWN / ""


@dataclass(slots=True)
class DispatchTable:
    """A dispatch table (run of function pointers) in a data section."""

    va: int
    section: str
    entries: list[DispatchEntry] = field(default_factory=list)

    @property
    def num_entries(self) -> int:
        """Total number of entries in this dispatch table."""
        return len(self.entries)

    @property
    def resolved(self) -> int:
        """Number of entries with a resolved function name."""
        return sum(1 for e in self.entries if e.name)

    @property
    def coverage(self) -> float:
        """Fraction of entries that have been resolved (0.0–1.0).

        Floored in integers like :meth:`to_dict` and verify coverage: a float
        share of 199/200 can round up to 1.0 and claim a fully resolved table.
        """
        total = self.num_entries
        if not total:
            return 0.0
        return (self.resolved * 1_000_000 // total) / 1_000_000

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of the table; ``coverage`` is floored, never rounded up."""
        return {
            "va": f"0x{self.va:08x}",
            "section": self.section,
            "num_entries": self.num_entries,
            "resolved": self.resolved,
            # Floored, like every other coverage figure: 199 of 200 resolved
            # is 99.5%, which rounds to a "100%" that claims a full table.
            "coverage": f"{floor_pct(self.resolved, self.num_entries, 0):.0f}%",
            "entries": [
                {
                    "target_va": f"0x{e.target_va:08x}",
                    "name": e.name,
                    "status": e.status,
                }
                for e in self.entries
            ],
        }


# ---------------------------------------------------------------------------
# Section classification
# ---------------------------------------------------------------------------


def _section_ranges(sections: dict[str, dict[str, Any]]) -> list[tuple[int, int, str]]:
    """``(start, end, name)`` section intervals sorted by start for bisect lookup.

    Empty and non-positive extents are dropped: they never contain a VA and
    would only push :func:`bisect_right` onto a zero-width neighbour. Bool
    extents are refused (``True`` is an ``int`` subclass of 1).
    """
    ranges: list[tuple[int, int, str]] = []
    for sec_name, sec in sections.items():
        va = sec.get("va", 0)
        size = sec.get("size", 0)
        if type(va) is not int or type(size) is not int or size <= 0:
            continue
        ranges.append((va, va + size, sec_name))
    ranges.sort(key=lambda item: item[0])
    return ranges


def _classify_in_ranges(
    va: int,
    ranges: list[tuple[int, int, str]],
    *,
    starts: list[int] | None = None,
) -> str:
    """Return the section name whose ``[start, end)`` contains *va*, or ``""``.

    *ranges* must be sorted by start (as from :func:`_section_ranges`). *starts*
    is the matching start list; pass it from a multi-VA caller so each probe
    does not rebuild the bisect keys. Overlapping extents walk left from the
    rightmost start ``<= va`` (same rule as :func:`rebrew.ghidra.commands.pull_data`).
    """
    if not ranges:
        return ""
    keys = starts if starts is not None else [start for start, _end, _name in ranges]
    idx = bisect_right(keys, va) - 1
    while idx >= 0:
        start, end, sec_name = ranges[idx]
        if start <= va < end:
            return sec_name
        if idx == 0 or ranges[idx - 1][1] <= va:
            break
        idx -= 1
    return ""


def classify_section(va: int, sections: dict[str, dict[str, Any]]) -> str:
    """Determine which binary section a VA belongs to."""
    ranges = _section_ranges(sections)
    return _classify_in_ranges(va, ranges, starts=[start for start, _end, _name in ranges])


class SectionClassifier:
    """``classify_section`` with the section ranges built once for many probes.

    A per-site :func:`classify_section` call rebuilt and re-sorted the
    ranges on every probe; a caller classifying thousands of VAs builds
    this once and reuses the bisect keys.
    """

    __slots__ = ("_ranges", "_starts")

    def __init__(self, sections: dict[str, dict[str, Any]]) -> None:
        self._ranges = _section_ranges(sections)
        self._starts = [start for start, _end, _name in self._ranges]

    def __call__(self, va: int) -> str:
        """Section containing *va*, or ``""`` when no section covers it."""
        ranges = self._ranges
        if not ranges:
            return ""
        idx = bisect_right(self._starts, va) - 1
        while idx >= 0:
            start, end, sec_name = ranges[idx]
            if start <= va < end:
                return sec_name
            if idx == 0 or ranges[idx - 1][1] <= va:
                break
            idx -= 1
        return ""


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------


def _source_visible_to_target(
    text: str, cfg: ProjectConfig | None, stored_modules: tuple[str, ...] = ()
) -> bool:
    """Target visibility follows stored identities and address-only source bindings.

    *text* is the source as read, so the anchors come from the cache the
    source's bindings filled.
    """
    from rebrew.metadata.anchors import parse_address_anchors

    modules = {
        *stored_modules,
        *(
            a.module
            for a in parse_address_anchors(text, syntax=getattr(cfg, "address_comments", None))
        ),
    }
    if cfg is None or not modules:
        return True
    scope = target_scope(cfg)
    return any(module_visible_in_scope(m, scope) for m in modules)


def _append_type_file(
    type_by_name: dict[str, dict[str, list[str]]], name: str, type_str: str, fname: str
) -> None:
    """Append *fname* to ``type_by_name[name][type_str]`` using plain dicts."""
    bucket = type_by_name.get(name)
    if bucket is None:
        type_by_name[name] = {type_str: [fname]}
    else:
        flist = bucket.get(type_str)
        if flist is None:
            bucket[type_str] = [fname]
        else:
            flist.append(fname)


def _bind_stored_data_rows(
    *,
    cfg: ProjectConfig | None,
    bindings: list[Any],
    data_entries: dict[tuple[str, int], dict[str, Any]],
    fname: str,
    is_header: bool,
    extern_vars: dict[str, Any],
    annotated_names: set[str],
    by_key: dict[tuple[str, int | None], GlobalEntry],
    remember: Any,
    type_by_name: dict[str, dict[str, list[str]]],
    mark: Any,
    scope: Any = None,
) -> None:
    """Attach ``rebrew-data.toml`` rows for the bindings scanned from this file.

    Called only when the source has no address-bound data declaration.  Names are added
    to *annotated_names* before the extern pass so a ``(name, None)`` entry is
    not created for a global the store already placed.  An existing
    ``(name, None)`` entry is adopted.  A header does not take a ``.c`` row,
    and it does not become the reference type.
    """
    if scope is None and cfg is not None:
        scope = target_scope(cfg)
    data_get = data_entries.get
    by_key_get = by_key.get
    by_key_pop = by_key.pop
    extern_get = extern_vars.get
    annotated_add = annotated_names.add
    for binding in bindings:
        if not binding.is_data:
            continue
        module = binding.module
        va = binding.va
        if scope is not None and not module_visible_in_scope(module, scope):
            continue
        raw_row = data_get((module, va))
        b_name = binding.name
        name = b_name if type(b_name) is str else str(b_name or "")
        declared = extern_get(name) if name else None
        if raw_row is not None:
            stored_name = raw_row.get("name")
            name_mismatch = stored_name not in (None, "", name)
            if name_mismatch:
                raw_size = None
                has_size = False
                type_str = declared.type_str if declared is not None else ""
            else:
                has_size = "size" in raw_row
                raw_size = raw_row.get("size") if has_size else None
                raw_type = raw_row.get("type")
                type_str = raw_type if type(raw_type) is str else str(raw_type or "")
            raw_sk = raw_row.get("storage_kind")
            storage_kind = (raw_sk if type(raw_sk) is str else str(raw_sk)) if raw_sk else "object"
            raw_backing = raw_row.get("backing")
            backing = raw_backing if type(raw_backing) is str else str(raw_backing or "")
            raw_ls = raw_row.get("link_symbol")
            link_symbol = raw_ls if type(raw_ls) is str else str(raw_ls or "")
        else:
            has_size = False
            raw_size = None
            type_str = ""
            storage_kind = "object"
            backing = ""
            link_symbol = ""
        if not type_str and declared is not None and declared.type_str:
            type_str = declared.type_str
        if not name:
            warnings.warn(
                f"{fname}: data row {module}.0x{va:08x} matches this file but has no name",
                stacklevel=3,
            )
            name = "unknown"
        annotated_add(name)
        key = (name, va)
        bound = by_key_get(key)
        if bound is None:
            bound = by_key_pop((name, None), None)
            if bound is not None:
                bound.va = va
                bound.annotated = True
                remember(bound, key)
            else:
                bound = GlobalEntry(name=name, va=va, type_str=type_str, annotated=True)
                remember(bound, key)
        else:
            bound.annotated = True
        bound.declare(fname)
        bound.module = module
        if has_size:
            # type() rejects bool: isinstance(True, int) would store size 1.
            # Negatives are refused on write; a hand-edited/corrupt row must
            # not reach BSS gap math as a back-facing frontier.
            bound.size = raw_size if type(raw_size) is int and raw_size >= 0 else None
        bound.storage_kind = storage_kind
        bound.backing = backing
        bound.link_symbol = link_symbol
        if declared is not None and declared.declaration:
            bound.declaration = declared.declaration
        if type_str and not bound.type_str:
            bound.type_str = type_str
        if type_str:
            bucket = type_by_name.get(name)
            if bucket is None:
                type_by_name[name] = {type_str: [fname]}
            else:
                flist = bucket.get(type_str)
                if flist is None:
                    bucket[type_str] = [fname]
                else:
                    flist.append(fname)
            if not is_header:
                mark(name, type_str)


def _usable_scan_fact(facts: object) -> bool:
    """True when *facts* is a per-file parse record this scan can apply."""
    if type(facts) is not dict:
        return False
    apply_flag = facts.get("apply")
    if type(apply_flag) is not bool:
        return False
    if not apply_flag:
        return "fname" not in facts or type(facts.get("fname")) is str
    return (
        type(facts.get("fname")) is str
        and type(facts.get("header")) is bool
        and type(facts.get("bindings")) is list
        and type(facts.get("externs")) is list
    )


_ADDRESS_VA_RE = re.compile(r"ADDRESS:\s+(\S+)\s+(0x[0-9a-fA-F]+)")


def _store_names_the_file(
    text: str,
    cfile: Path,
    rows: list[tuple[str, int, dict[str, Any]]],
    function_entries: dict[tuple[str, int], dict[str, Any]],
) -> bool:
    """True when the stores already name every address this file can add.

    The reloc name map only needs those names. A file with no address comment
    and no data row contributes none. A comment whose address is already
    stored does not need another C parse to repeat the name. *rows* are the
    file's data rows.
    """
    from rebrew.config import DEFAULT_ADDRESS_COMMENT_REGEX, address_comments_for_file

    if address_comments_for_file(cfile).regex != DEFAULT_ADDRESS_COMMENT_REGEX:
        return False

    if any(not (entry.get("name") or entry.get("link_symbol")) for _, _, entry in rows):
        return False
    # Every row is named (gate above); probe (module, va) in O(1) per ADDRESS.
    row_keys = {(row_module, row_va) for row_module, row_va, _ in rows}
    for module, hex_va in _ADDRESS_VA_RE.findall(text):
        try:
            va = int(hex_va, 16)
        except ValueError:
            return False
        module_name = nfc_module(module)
        stored = function_entries.get((module_name, va))
        if isinstance(stored, dict) and (stored.get("name") or stored.get("symbol")):
            continue
        if (module_name, va) in row_keys:
            continue
        return False
    return True


# Process-local cover of files whose stored names already answer the reloc
# map. The disk file is what the next process reads; this dict only avoids
# parsing that JSON again inside one process. Bounded: each entry keeps one
# stat per source, so a process that visits many roots must not retain them all.
_NAME_COVER_CACHE: dict[str, dict[str, Any]] = {}
_NAME_COVER_CACHE_MAX = 8
#: Guarded: one process can scan several targets at once (parallel ``match``
#: targets, the batch catalog built for a GA pool), and the bounded insert is a
#: multi-step next(iter)+pop on the shared dict.
_NAME_COVER_CACHE_LOCK = threading.Lock()
#: Bump when the cover rule or the recorded shape changes.  The store
#: fingerprint only says the metadata did not change; a cache written by older
#: coverage semantics must not keep a source out of the reloc-name parse.
_NAME_COVER_VERSION = 3


def _path_key(path: Path) -> str:
    # Surrogateescape bytes (non-UTF-8 filename) become U+FFFD: the key is
    # persisted in JSON caches msgspec encodes strictly, and the stamp check
    # (inode/mtime/size) still separates two names that sanitize alike.
    try:
        return replace_lone_surrogates(str(path.resolve()))
    except OSError:
        return replace_lone_surrogates(str(path))


_IS_POSIX = os.name == "posix"


def _fast_path_key_and_stamp(path: Path, dir_cache: dict[str, str]) -> tuple[str, list[int] | None]:
    """Resolve *path* key and stat stamp in one ``lstat`` for regular files."""
    raw = os.fspath(path)
    try:
        lst = os.lstat(raw)
    except OSError:
        return _path_key(path), None
    if (lst.st_mode & 0o170000) == 0o120000:
        return _path_key(path), _source_stamp(path)
    stamp = [lst.st_mtime_ns, lst.st_size, lst.st_ino, lst.st_ctime_ns]
    if _IS_POSIX:
        parent_raw, sep, name_raw = raw.rpartition("/")
        if sep:
            parent_key = parent_raw or "/"
            parent_str = dir_cache.get(parent_key)
            if parent_str is None:
                parent_path = Path(parent_key)
                try:
                    parent_str = replace_lone_surrogates(os.fspath(parent_path.resolve()))
                except OSError:
                    parent_str = replace_lone_surrogates(parent_key)
                dir_cache[parent_key] = parent_str
            name = name_raw if name_raw.isascii() else replace_lone_surrogates(name_raw)
            key = f"/{name}" if parent_str == "/" else f"{parent_str}/{name}"
            return key, stamp
    return _path_key(path), stamp


_source_stamp = source_stamp


def _stamp_list(value: object) -> list[int] | None:
    if not isinstance(value, list) or len(value) != 4:
        return None
    v0, v1, v2, v3 = value
    if type(v0) is not int or type(v1) is not int or type(v2) is not int or type(v3) is not int:
        return None
    return [v0, v1, v2, v3]


def _store_stamp(metadata_dir: Path) -> list[list[object]]:
    """Fingerprint both stores, including drop-in fragments."""
    from rebrew.config import METADATA_FILENAME
    from rebrew.metadata.data import DATA_METADATA_FILENAME
    from rebrew.metadata.storage import metadata_store

    stamp: list[list[object]] = []
    for name in (METADATA_FILENAME, DATA_METADATA_FILENAME):
        for part in metadata_store(metadata_dir / name).fingerprint():
            # ``metadata_fingerprint`` carries ``str(path)`` verbatim: a
            # non-UTF-8 directory name arrives as surrogateescape code
            # points that ``msgspec`` refuses at the cache flush.  The stamp
            # is an identity token compared for equality, never reopened, so
            # sanitizing here (like ``_path_key``) is safe.
            stamp.append([replace_lone_surrogates(part[0]), *part[1:]])
    root = walk_up_to_root(metadata_dir)
    if root is not None:
        stamp.append(
            [
                replace_lone_surrogates(str(root / "rebrew-project.toml")),
                _source_stamp(root / "rebrew-project.toml"),
            ]
        )
    return stamp


def _begin_json_cache(
    metadata_dir: Path,
    *,
    key: str,
    cache_store: dict[str, dict[str, Any]],
    cache_max: int,
    cache_lock: threading.Lock,
    filename: str,
    label: str,
    version: int,
    parse_entry: Callable[[object], Any],
    identity: str | None = None,
) -> dict[str, Any]:
    """Load a versioned JSON scan cache when the store fingerprint still matches."""
    stamp = _store_stamp(metadata_dir)

    def _matches(rec: dict[str, Any] | None) -> bool:
        if rec is None or rec.get("stamp") != stamp:
            return False
        if identity is None:
            return True
        return rec.get("identity") == identity and rec.get("version") == version

    def _retain(rec: dict[str, Any]) -> dict[str, Any]:
        # Pin an in-use record so bounded insert cannot evict it under a scan
        # that still mutates or flushes the map.  ``cache_key`` / store / lock
        # ride along so a flush can refuse a write if this handle was somehow
        # dropped from the store (belt-and-suspenders with the refcount).
        with cache_lock:
            rec["cache_key"] = key
            rec["cache_store"] = cache_store
            rec["cache_lock"] = cache_lock
            # try_parse_int: bare int() truncates 12.9 -> 12 and turns
            # True into 1, inventing a refcount for a corrupt record.
            rec["refs"] = (try_parse_int(rec.get("refs", 0)) or 0) + 1
        return rec

    with cache_lock:
        cached = cache_store.get(key)
    if _matches(cached):
        assert cached is not None
        return _retain(cached)
    files: dict[str, Any] = {}
    cache_path = metadata_dir / ".rebrew" / filename
    raw_bytes: bytes | None = None
    try:
        raw_bytes = cache_path.read_bytes()
    except OSError as exc:
        if cache_path.exists():
            log.warning("Ignoring unreadable %s %s: %s", label, cache_path, exc)
    payload: Any = None
    if raw_bytes is not None:
        # Nested with metadata-doc sidecar decodes: an unlocked disable/enable
        # raced a peer's pause and re-enabled GC mid-decode (or left it off).
        from rebrew.metadata.document import pause_cyclic_gc, resume_cyclic_gc

        pause_cyclic_gc()
        try:
            try:
                payload = msgspec.json.decode(raw_bytes)
            except (ValueError, TypeError) as exc:
                log.warning("Ignoring unreadable %s %s: %s", label, cache_path, exc)
                payload = None
            stored_files = payload.get("files") if isinstance(payload, dict) else None
            if (
                isinstance(payload, dict)
                and payload.get("version") == version
                and payload.get("stamp") == stamp
                and (identity is None or payload.get("identity") == identity)
                and isinstance(stored_files, dict)
            ):
                for path_key, raw in stored_files.items():
                    parsed = parse_entry(raw)
                    if isinstance(path_key, str) and parsed is not None:
                        files[path_key] = parsed
        finally:
            resume_cyclic_gc()
    # One lock per record: concurrent scans of one metadata root share this
    # object, and its file map is mutated by a scan while its flush serializes
    # it.  The outer dict lock only guards the bounded insert and the
    # re-check: a caller that missed the first lookup left the lock to read the
    # same cache file, and publishing its own record would replace the map a
    # peer is already filling, so both scans would flush a different partial
    # map.  In-use records keep ``refs > 0`` so eviction cannot orphan a scan
    # mid-fill; a flush still refuses to write when the store entry is no
    # longer this record.
    record: dict[str, Any] = {
        "dir": metadata_dir,
        "stamp": stamp,
        "files": files,
        "dirty": False,
        "lock": threading.Lock(),
        "cache_key": key,
        "cache_store": cache_store,
        "cache_lock": cache_lock,
        "refs": 0,
    }
    if identity is not None:
        record["identity"] = identity
        record["version"] = version
    with cache_lock:
        existing = cache_store.get(key)
        if _matches(existing):
            assert existing is not None
            existing["cache_key"] = key
            existing["cache_store"] = cache_store
            existing["cache_lock"] = cache_lock
            existing["refs"] = (try_parse_int(existing.get("refs", 0)) or 0) + 1
            return existing
        if len(cache_store) >= cache_max:
            # Prefer an unreferenced entry so an in-use scan keeps filling the
            # live map. If every slot is pinned (overlapping scans of many
            # roots), fall back to the oldest entry: the orphaned scan's flush
            # refuses to write once it is no longer the store entry.
            victim_key = next(
                (k for k, v in cache_store.items() if (try_parse_int(v.get("refs", 0)) or 0) <= 0),
                next(iter(cache_store)),
            )
            cache_store.pop(victim_key, None)
        cache_store[key] = record
        record["refs"] = 1
    return record


def _begin_name_cover(metadata_dir: Path) -> dict[str, Any]:
    """Load the cover for *metadata_dir* when the store fingerprint matches."""
    return _begin_json_cache(
        metadata_dir,
        key=_path_key(metadata_dir),
        cache_store=_NAME_COVER_CACHE,
        cache_max=_NAME_COVER_CACHE_MAX,
        cache_lock=_NAME_COVER_CACHE_LOCK,
        filename="name-map-cover.json",
        label="name-map cover cache",
        version=_NAME_COVER_VERSION,
        parse_entry=_stamp_list,
    )


def _name_cover_hit(
    cover: dict[str, Any],
    cfile: Path,
    *,
    path_key: str | None = None,
    stamp: list[int] | None = None,
) -> bool:
    """True when *cfile*'s recorded stamp in the name cover still matches.

    *path_key* and *stamp* come from :func:`_fast_path_key_and_stamp` when
    the caller already has them; both are computed here otherwise.
    """
    if path_key is None:
        stamp = _source_stamp(cfile)
    # Racily fresh: a same-size rewrite can share the stamp, so a hit
    # would skip a changed source.  Re-parse until the file ages out.
    if stamp is None or is_racy_stat(stamp[0]):
        return False
    with cover["lock"]:
        return cover["files"].get(path_key or _path_key(cfile)) == stamp


def _name_cover_remember(cover: dict[str, Any], cfile: Path, stamp: list[int] | None) -> None:
    if stamp is None or stamp != _source_stamp(cfile) or is_racy_stat(stamp[0]):
        return
    key = _path_key(cfile)
    with cover["lock"]:
        if cover["files"].get(key) == stamp:
            return
        cover["files"][key] = stamp
        cover["dirty"] = True


def _flush_json_cache(
    record: dict[str, Any],
    filename: str,
    keys: Sequence[str],
    label: str,
    *,
    version: int | None = None,
) -> None:
    """Write a locked JSON cache if dirty. A failure leaves the scan result."""
    with record["lock"]:
        if not record.get("dirty"):
            return
        # Refcounting keeps in-use records in the store; if this handle is
        # still somehow absent (manual clear, pre-refcount record), refuse the
        # write so an orphaned flush cannot clobber a peer's on-disk cache.
        cache_store = record.get("cache_store")
        cache_key = record.get("cache_key")
        cache_lock = record.get("cache_lock")
        if (
            isinstance(cache_store, dict)
            and isinstance(cache_key, str)
            and isinstance(cache_lock, threading.Lock)
        ):
            with cache_lock:
                if cache_store.get(cache_key) is not record:
                    return
        payload: dict[str, Any] = {
            "version": record["version"] if version is None else version,
            **{key: record[key] for key in keys},
        }
        cache_path = Path(record["dir"]) / ".rebrew" / filename
        try:
            # A cache needs no fsync: the rename keeps it whole, and a copy a crash loses or garbles
            # is refused by its stamp check and rebuilt.
            atomic_write_text(
                cache_path,
                msgspec.json.encode(payload).decode("utf-8"),
                encoding="utf-8",
                durable=False,
            )
        except (OSError, UnicodeError) as exc:
            log.debug("%s write skipped for %s: %s", label, cache_path, exc)
            return
        record["dirty"] = False


def _release_json_cache(record: dict[str, Any]) -> None:
    """Drop one :func:`_begin_json_cache` retain so eviction may reclaim *record*."""
    cache_lock = record.get("cache_lock")
    if not isinstance(cache_lock, threading.Lock):
        return
    with cache_lock:
        record["refs"] = max(0, (try_parse_int(record.get("refs", 0)) or 0) - 1)


def _flush_name_cover(cover: dict[str, Any]) -> None:
    _flush_json_cache(
        cover,
        "name-map-cover.json",
        ("stamp", "files"),
        "name-map cover",
        version=_NAME_COVER_VERSION,
    )


def _role_cache_filename(identity: str) -> str:
    """Name one target identity's role cache below ``.rebrew/``.

    One file per identity: a single shared file thrashed whenever commands
    alternated targets, and every miss re-parsed every source.
    """
    digest = hashlib.sha256(identity.encode("utf-8", "surrogatepass")).hexdigest()[:16]
    return f"{_ROLE_FACT_DIR}/{digest}.json"


def _prune_role_cache_files(metadata_dir: Path, keep: str) -> None:
    """Delete the least recently written role caches past :data:`_ROLE_FACT_FILES_MAX`.

    Also deletes the single-file cache that rebrew 6.180.0 and earlier wrote.
    """
    legacy = metadata_dir / ".rebrew" / "data-scan-roles.json"
    try:
        legacy.unlink(missing_ok=True)
    except OSError as exc:
        log.debug("data-scan role cache prune skipped for %s: %s", legacy, exc)
    directory = metadata_dir / ".rebrew" / _ROLE_FACT_DIR
    try:
        entries = [
            (entry.stat().st_mtime_ns, entry.path)
            for entry in os.scandir(directory)
            if entry.name.endswith(".json") and entry.is_file(follow_symlinks=False)
        ]
    except OSError as exc:
        log.debug("data-scan role cache prune skipped for %s: %s", directory, exc)
        return
    if len(entries) <= _ROLE_FACT_FILES_MAX:
        return
    kept = str(metadata_dir / ".rebrew" / keep)
    entries.sort()
    for _, path in entries[: len(entries) - _ROLE_FACT_FILES_MAX]:
        if path == kept:
            continue
        try:
            Path(path).unlink()
        except OSError as exc:
            log.debug("data-scan role cache prune skipped for %s: %s", path, exc)


def _flush_role_cache(cache: dict[str, Any]) -> None:
    filename = _role_cache_filename(cache["identity"])
    if not cache.get("dirty"):
        return
    _flush_json_cache(cache, filename, ("stamp", "identity", "files"), "data-scan role cache")
    _prune_role_cache_files(Path(cache["dir"]), filename)


# Bump when the recorded fact shape or the parser inputs change.
_ROLE_FACT_VERSION = 4
# Bounded: one entry holds per-file parse facts for every source under one
# target identity, so `data list --all-targets` must not retain every target's
# facts until the process exits.
_ROLE_FACT_CACHE: dict[str, dict[str, Any]] = {}
_ROLE_FACT_CACHE_MAX = 8
#: Role caches live one file per target identity in this ``.rebrew/`` subdirectory.
_ROLE_FACT_DIR = "data-scan-roles"
#: Identities kept on disk; older files are deleted after a write.
_ROLE_FACT_FILES_MAX = 32
#: Same bounded-insert hazard as :data:`_NAME_COVER_CACHE_LOCK`.
_ROLE_FACT_CACHE_LOCK = threading.Lock()


def _role_identity(cfg: ProjectConfig | None) -> str:
    """Target identity baked into cached visibility. An unconfigured scan is empty."""
    if cfg is None:
        return ""
    module = str(getattr(cfg, "module", "") or "")
    target = str(getattr(cfg, "target_name", "") or "")
    return f"{module}\n{target}"


def _usable_role_facts(facts: object) -> bool:
    """True when *facts* can rebuild definitions, declarations, and uses."""
    if not _usable_scan_fact(facts):
        return False
    assert isinstance(facts, dict)
    if not facts["apply"]:
        return True
    roles = facts.get("roles")
    if type(roles) is not list or len(roles) != 3:
        return False
    for part in roles:
        if type(part) is not list:
            return False
        for name in part:
            if type(name) is not str:
                return False
    return True


def _role_file_record(raw: Any) -> dict[str, Any] | None:
    if type(raw) is not dict:
        return None
    stamp = raw.get("stamp")
    if type(stamp) is not list or len(stamp) != 4:
        return None
    v0, v1, v2, v3 = stamp
    if type(v0) is not int or type(v1) is not int or type(v2) is not int or type(v3) is not int:
        return None
    facts = raw.get("facts")
    if type(facts) is not dict:
        return None
    apply = facts.get("apply")
    if type(apply) is not bool:
        return None
    if not apply:
        return raw if ("fname" not in facts or type(facts.get("fname")) is str) else None
    if (
        type(facts.get("header")) is not bool
        or type(facts.get("fname")) is not str
        or type(facts.get("bindings")) is not list
        or type(facts.get("externs")) is not list
    ):
        return None
    roles = facts.get("roles")
    if type(roles) is not list or len(roles) != 3:
        return None
    for part in roles:
        if type(part) is not list:
            return None
        for name in part:
            if type(name) is not str:
                return None
    return raw


def _begin_role_cache(metadata_dir: Path, cfg: ProjectConfig | None) -> dict[str, Any]:
    """Load role facts when the store fingerprint and target identity still match."""
    identity = _role_identity(cfg)
    return _begin_json_cache(
        metadata_dir,
        key=_path_key(metadata_dir) + "\n" + identity,
        cache_store=_ROLE_FACT_CACHE,
        cache_max=_ROLE_FACT_CACHE_MAX,
        cache_lock=_ROLE_FACT_CACHE_LOCK,
        filename=_role_cache_filename(identity),
        label="data-scan role cache",
        version=_ROLE_FACT_VERSION,
        parse_entry=_role_file_record,
        identity=identity,
    )


def _role_cache_facts(
    cache: dict[str, Any],
    cfile: Path,
    *,
    path_key: str | None = None,
    stamp: list[int] | None = None,
) -> dict[str, Any] | None:
    if stamp is None:
        stamp = _source_stamp(cfile)
    if stamp is None or is_racy_stat(stamp[0]):
        return None
    key = path_key if path_key is not None else _path_key(cfile)
    with cache["lock"]:
        record = cache["files"].get(key)
        if type(record) is not dict or record.get("stamp") != stamp:
            return None
        facts = record.get("facts")
        return facts if type(facts) is dict else None


def _restore_roles(
    facts: dict[str, Any], file_roles: dict[str, tuple[set[str], set[str], set[str]]]
) -> bool:
    """Rebuild the role side table from cached facts. False means the record is unusable."""
    if not facts.get("apply"):
        return True
    roles = facts.get("roles")
    fname = facts.get("fname")
    if type(fname) is not str or type(roles) is not list or len(roles) != 3:
        return False
    file_roles[fname] = (set(roles[0]), set(roles[1]), set(roles[2]))
    return True


def _role_cache_remember(
    cache: dict[str, Any],
    cfile: Path,
    facts: dict[str, Any],
    stamp: list[int] | None,
    *,
    path_key: str | None = None,
) -> None:
    if (
        stamp is None
        or stamp != _source_stamp(cfile)
        or is_racy_stat(stamp[0])
        or not _usable_role_facts(facts)
    ):
        return
    key = path_key if path_key is not None else _path_key(cfile)
    with cache["lock"]:
        current = cache["files"].get(key)
        if (
            isinstance(current, dict)
            and current.get("stamp") == stamp
            and current.get("facts") == facts
        ):
            return
        cache["files"][key] = {"stamp": stamp, "facts": facts}
        cache["dirty"] = True


def _collect_scan_file_facts(
    cfile: Path,
    src_dir: Path,
    cfg: ProjectConfig | None,
    *,
    metadata_dir: Path,
    function_entries: dict[tuple[str, int], dict[str, Any]],
    data_entries: dict[tuple[str, int], dict[str, Any]],
    data_index: dict[str, list[tuple[str, int, dict[str, Any]]]],
    inactive_sources: set[Path],
    record_roles: bool,
    file_roles: dict[str, tuple[set[str], set[str], set[str]]],
    declarations: bool = True,
    name_cover: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Parse *cfile* into the facts :func:`_apply_scan_file_facts` replays.

    ``None`` means the file could not be read. Callers retry that file next
    time instead of remembering an empty contribution. *function_entries*,
    *data_entries* and *data_index* are the scan's store snapshot.
    """
    is_header = is_folded_suffix(cfile, ".h")
    # The reloc name map already has this file's names. A later process
    # stats the file instead of reading it while the store fingerprint holds.
    if name_cover is not None and _name_cover_hit(name_cover, cfile):
        return {
            "apply": False,
            "fname": rel_display_path(cfile, src_dir),
            "header": is_header,
        }
    from rebrew.c_syntax.parser import (
        find_c_function_definitions,
        find_extern_variables,
        find_variable_roles,
    )
    from rebrew.metadata.bindings import binding_conflicts, function_rows_for_file, source_bindings
    from rebrew.metadata.data import data_rows_for_path

    cover_stamp = _source_stamp(cfile) if name_cover is not None else None
    try:
        # Tolerant read: a legacy-encoded source must not have its
        # non-ASCII bytes silently deleted, which would corrupt string
        # literals, comments, and address-binding scans.
        text, _ = read_source_text(cfile)
    except OSError as exc:
        # The scan still returns an inventory, just one missing every
        # binding in this file, so say which file and why rather than
        # reporting a short list as the whole tree.
        log.warning("skipping unreadable source %s: %s", cfile, exc)
        return None

    fname = rel_display_path(cfile, src_dir)
    data_rows = data_rows_for_path(metadata_dir, cfile, index=data_index)
    if not declarations and _store_names_the_file(text, cfile, data_rows, function_entries):
        if name_cover is not None:
            _name_cover_remember(name_cover, cfile, cover_stamp)
        return {"apply": False, "fname": fname, "header": is_header}
    stored_modules = tuple(
        module
        for module, _, _ in (
            function_rows_for_file(
                cfile,
                metadata_dir,
                function_entries,
                project_root=getattr(cfg, "root", None),
            )
            + data_rows
        )
    )
    # resolved_path() serves repeats from its lstat memo; inactive_sources
    # holds _resolve_validated_rel outputs (resolved_path-based), so the
    # membership test compares like with like.
    if (
        not stored_modules
        and not is_header
        and inactive_sources
        and resolved_path(cfile) in inactive_sources
    ):
        return {"apply": False}
    try:
        visible = _source_visible_to_target(text, cfg, stored_modules)
    except ValueError as exc:
        display = rel_display_path(cfile, getattr(cfg, "root", None) or src_dir)
        raise ValueError(f"{display}: {exc}") from exc
    if not visible:
        return {"apply": False, "fname": fname, "header": is_header}

    with binding_conflicts() as skipped:
        bindings = source_bindings(
            text,
            cfile,
            None,
            None,
            metadata_dir,
            with_prototypes=False,
            project_root=getattr(cfg, "root", None),
            function_entries=function_entries,
            preloaded_data_rows=data_rows,
            data_entries=data_entries,
        )
    function_modules: dict[str, set[str]] = defaultdict(set)
    data_modules: dict[str, set[str]] = defaultdict(set)
    anchored_data_names: set[str] = set()
    for binding in bindings:
        if binding.is_data:
            # Migrated data identities have no source line, but still scope declarations.
            data_modules[binding.name].add(binding.module)
            if binding.line:
                anchored_data_names.add(binding.name)
        else:
            function_modules[binding.name].add(binding.module)

    # One scope for every visibility probe in this file; rebuilding the memo
    # key and lock per module was pure overhead on multi-target trees.
    scope = target_scope(cfg) if cfg is not None else None
    has_hidden_function = scope is not None and any(
        modules and not any(module_visible_in_scope(m, scope) for m in modules)
        for modules in function_modules.values()
    )
    function_filter_cb: Any = None
    if has_hidden_function:
        by_line = {line: name for name, line in find_c_function_definitions(text)}

        def function_visible(
            line: int,
            *,
            names: dict[int, str] = by_line,
            modules_by_name: dict[str, set[str]] = function_modules,
            visible_scope: Any = scope,
        ) -> bool:
            modules = modules_by_name.get(names.get(line, ""), set())
            return (
                visible_scope is None
                or not modules
                or any(module_visible_in_scope(m, visible_scope) for m in modules)
            )

        function_filter_cb = function_visible

    parsed_vars = find_extern_variables(
        text, include_definitions=True, function_filter=function_filter_cb
    )

    def variable_visible(
        name: str,
        is_definition: bool,
        *,
        modules_by_name: dict[str, set[str]] = data_modules,
        anchored_names: set[str] = anchored_data_names,
        visible_scope: Any = scope,
    ) -> bool:
        modules = modules_by_name.get(name, set())
        return (
            visible_scope is None
            or not modules
            or not (is_definition or name in anchored_names)
            or any(module_visible_in_scope(m, visible_scope) for m in modules)
        )

    roles: tuple[set[str], set[str], set[str]] | None = None
    if record_roles:
        roles = find_variable_roles(
            text, function_filter=function_filter_cb, variable_filter=variable_visible
        )
        file_roles[fname] = roles

    visible_vars = [v for v in parsed_vars if variable_visible(v.name, v.is_definition)]
    facts: dict[str, Any] = {
        "apply": True,
        "fname": fname,
        "header": is_header,
        "bindings": [
            {
                "data": bool(binding.is_data),
                "name": binding.name,
                "module": binding.module,
                "va": int(binding.va),
                "line": int(binding.line or 0),
            }
            for binding in bindings
        ],
        "externs": [
            {
                "name": ev.name,
                "type": ev.type_str,
                "definition": bool(ev.is_definition),
                "declaration": ev.declaration,
            }
            for ev in visible_vars
        ],
    }
    if skipped:
        # Records the bindings skipped; a cached replay reports them again.
        facts["skipped"] = sorted([module, va] for module, va in skipped)
    if roles is not None:
        facts["roles"] = [sorted(part) for part in roles]
    return facts


@dataclass(slots=True)
class _CachedBinding:
    is_data: bool
    name: str
    module: str
    va: int
    line: int


@dataclass(slots=True)
class _CachedExtern:
    name: str
    type_str: str
    is_definition: bool
    declaration: str


def _apply_scan_file_facts(
    facts: dict[str, Any],
    *,
    cfg: ProjectConfig | None,
    data_entries: dict[tuple[str, int], dict[str, Any]],
    by_key: dict[tuple[str, int | None], GlobalEntry],
    by_name: dict[str, GlobalEntry],
    entries_by_name: dict[str, list[GlobalEntry]],
    remember: Any,
    type_by_name: dict[str, dict[str, list[str]]],
    mark: Any,
    header_files: set[str],
    scope: Any = None,
) -> None:
    """Apply one file's cached parse facts to the running global inventory."""
    raw_bindings = facts["bindings"]
    raw_externs = facts["externs"]
    if not raw_bindings and not raw_externs:
        return
    raw_fname = facts["fname"]
    fname = raw_fname if type(raw_fname) is str else str(raw_fname)
    has_data_b = False
    if raw_bindings:
        for _rb in raw_bindings:
            if type(_rb) is dict and _rb.get("data"):
                has_data_b = True
                break
    if not has_data_b:
        # Fast path: no data bindings in this file (function-only bindings are
        # ignored by _bind_stored_data_rows), so skip _CachedBinding,
        # _CachedExtern, annotated_names, and target_scope entirely.
        if not raw_externs:
            return
        if len(raw_externs) == 1:
            row0 = raw_externs[0]
            if type(row0) is dict:
                ev_name_raw = row0.get("name")
                ev_type_raw = row0.get("type")
                ev_name = ev_name_raw if type(ev_name_raw) is str else str(ev_name_raw or "")
                ev_type = ev_type_raw if type(ev_type_raw) is str else str(ev_type_raw or "")
                key = (ev_name, None)
                entry = by_key.get(key)
                if entry is None:
                    entry = by_name.get(ev_name)
                if entry is None:
                    entry = GlobalEntry(name=ev_name, type_str=ev_type)
                    remember(entry, key)
                entry.declare(fname)
                if ev_type:
                    tb = type_by_name.get(ev_name)
                    if tb is not None:
                        lst = tb.get(ev_type)
                        if lst is not None:
                            lst.append(fname)
                        else:
                            tb[ev_type] = [fname]
                    else:
                        _append_type_file(type_by_name, ev_name, ev_type, fname)
            return
        seen_externs: dict[str, str] = {}
        for row in raw_externs:
            if type(row) is dict:
                ev_name_raw = row.get("name")
                ev_type_raw = row.get("type")
                seen_externs[
                    ev_name_raw if type(ev_name_raw) is str else str(ev_name_raw or "")
                ] = ev_type_raw if type(ev_type_raw) is str else str(ev_type_raw or "")
        by_key_get = by_key.get
        by_name_get = by_name.get
        type_by_name_get = type_by_name.get
        for ev_name, ev_type in seen_externs.items():
            key = (ev_name, None)
            entry = by_key_get(key)
            if entry is None:
                entry = by_name_get(ev_name)
            if entry is None:
                entry = GlobalEntry(name=ev_name, type_str=ev_type)
                remember(entry, key)
            entry.declare(fname)
            if ev_type:
                tb = type_by_name_get(ev_name)
                if tb is not None:
                    lst = tb.get(ev_type)
                    if lst is not None:
                        lst.append(fname)
                    else:
                        tb[ev_type] = [fname]
                else:
                    _append_type_file(type_by_name, ev_name, ev_type, fname)
        return
    is_header = bool(facts["header"])
    bindings: list[_CachedBinding] = []
    bindings_append = bindings.append
    for row in raw_bindings:
        if type(row) is not dict or not row.get("data"):
            continue
        raw_va = row.get("va")
        address = raw_va if type(raw_va) is int else try_parse_int(raw_va)
        if address is None:
            continue
        raw_line = row.get("line")
        line = (
            raw_line
            if type(raw_line) is int
            else (0 if raw_line is None else try_parse_int(raw_line))
        )
        if line is None:
            continue
        b_name = row.get("name")
        b_mod = row.get("module")
        bindings_append(
            _CachedBinding(
                True,
                b_name if type(b_name) is str else str(b_name or ""),
                b_mod if type(b_mod) is str else str(b_mod or ""),
                address,
                line,
            )
        )
    extern_vars: dict[str, _CachedExtern] = {}
    for row in raw_externs:
        if type(row) is not dict:
            continue
        ev_n = row.get("name")
        ev_t = row.get("type")
        ev_d = row.get("declaration")
        ev_name = ev_n if type(ev_n) is str else str(ev_n or "")
        extern_vars[ev_name] = _CachedExtern(
            ev_name,
            ev_t if type(ev_t) is str else str(ev_t or ""),
            bool(row.get("definition")),
            ev_d if type(ev_d) is str else str(ev_d or ""),
        )
    annotated_names: set[str] = set()
    if bindings:
        _bind_stored_data_rows(
            cfg=cfg,
            bindings=bindings,
            data_entries=data_entries,
            fname=fname,
            is_header=is_header,
            extern_vars=extern_vars,
            annotated_names=annotated_names,
            by_key=by_key,
            remember=remember,
            type_by_name=type_by_name,
            mark=mark,
            scope=scope,
        )
    for ev_name, ev in extern_vars.items():
        if ev_name in annotated_names:
            # The binding already named it. Keep that spelling when it
            # parsed a type: a second form in the same file (`[88]` and
            # `[0x58]`) is one object. Fill the type only when no bound
            # declaration spelled one, so a header's `T[]` cannot become the
            # size.
            if not is_header and ev.type_str:
                known = type_by_name.get(ev_name, {})
                c_known = [
                    t
                    for t, files in known.items()
                    if any(path not in header_files for path in files)
                ]
                if not c_known:
                    _append_type_file(type_by_name, ev_name, ev.type_str, fname)
                    mark(ev_name, ev.type_str)
                    for typed_entry in entries_by_name.get(ev_name, ()):
                        if not typed_entry.type_str:
                            typed_entry.type_str = ev.type_str
            continue

        key = (ev_name, None)
        entry = by_key.get(key)
        if entry is None:
            # An earlier file may already hold this name as an annotated
            # entry whose VA is known. Reuse it: creating a duplicate
            # ``(name, None)`` key would make the final pass overwrite the
            # annotated entry with the valueless one (order-dependent:
            # an extern-only file sorted after the annotated one lost it).
            entry = by_name.get(ev_name)
        if entry is None:
            entry = GlobalEntry(name=ev_name, type_str=ev.type_str)
            remember(entry, key)

        entry.declare(fname)

        if ev.type_str:
            _append_type_file(type_by_name, ev_name, ev.type_str, fname)


def scan_globals(
    src_dir: Path,
    cfg: ProjectConfig | None = None,
    *,
    record_roles: bool = True,
    declarations: bool = True,
    fact_cache: dict[str, dict[str, Any]] | None = None,
    facts_out: dict[str, dict[str, Any]] | None = None,
    scanned: Sequence[Path] | None = None,
    data_annotation_files: list[Path] | None = None,
) -> ScanResult:
    """Scan reversed source files for global declarations.

    Join canonical data identities with declarations and optional ADDRESS
    anchors. Externs are declarations; definitions and linked-library owners
    are recorded separately. Target filtering excludes identities and source
    contexts belonging only to a different configured target.

    Returns a ScanResult with discovered globals and type conflicts;
    every entry of a conflicting name has ``conflict`` set.

    Headers are scanned after sources. A header redeclaration does not
    conflict with a ``.c`` declaration of the same name, and the ``.c``
    type is the one kept for size: ``extern int g[]`` in a header beside
    ``unsigned int g[4]`` in a source is one global. Two headers that
    disagree, with no ``.c`` declaration, still conflict, and so do two
    ``.c`` bindings that spell the same global differently.

    *record_roles* fills ``defined_in`` and ``referenced_in``. The reloc
    name map only reads names and VAs, so it passes False and skips that walk.
    """
    from rebrew.c_syntax.parser import array_type_shape
    from rebrew.metadata.bindings import replay_binding_conflicts

    result = ScanResult()
    type_by_name: dict[str, dict[str, list[str]]] = {}
    # Globals key by (name, va): the same name bound at two VAs in two
    # files is two globals (a TU-local collision), not one entry whose
    # second binding is skipped.
    by_key: dict[tuple[str, int | None], GlobalEntry] = {}
    # Name → one entry with that name (same as former linear scan over values).
    by_name: dict[str, GlobalEntry] = {}
    # Name → every entry (for conflict marking without rescanning by_key).
    entries_by_name: dict[str, list[GlobalEntry]] = {}
    # Identity set per name (allocated only once a name has >1 entry).
    entries_by_name_ids: dict[str, set[int]] = {}
    _entries_by_name_get = entries_by_name.get
    _entries_by_name_ids_get = entries_by_name_ids.get

    if not src_dir.exists():
        return result

    def _remember(entry: GlobalEntry, key: tuple[str, int | None]) -> None:
        by_key[key] = entry
        ename = entry.name
        by_name[ename] = entry
        bucket = _entries_by_name_get(ename)
        if bucket is None:
            entries_by_name[ename] = [entry]
            return
        eid = id(entry)
        seen = _entries_by_name_ids_get(ename)
        if seen is None:
            if bucket[0] is entry:
                return
            seen = {id(bucket[0]), eid}
            entries_by_name_ids[ename] = seen
            bucket.append(entry)
        elif eid not in seen:
            seen.add(eid)
            bucket.append(entry)

    # Types spelled on a .c data binding's own declaration line, in file
    # order.  These are the reference descriptions of the global, and the first
    # is the one the size ruler uses.  A spelling from a declaration with no
    # binding (a link stand-in, or a header's incomplete redeclaration) is not
    # compared against them: it is not a second description of the object.
    marked_types: dict[str, list[str]] = {}
    marked_get = marked_types.get
    scan_scope = target_scope(cfg) if cfg is not None else None

    def _mark(name: str, type_str: str) -> None:
        spelled = marked_get(name)
        if spelled is None:
            marked_types[name] = [type_str]
        elif type_str not in spelled:
            spelled.append(type_str)

    header_files: set[str] = set()
    file_roles: dict[str, tuple[set[str], set[str], set[str]]] = {}
    metadata_dir = getattr(cfg, "metadata_dir", None) or src_dir
    from rebrew.metadata.data import data_file_index, load_data_metadata

    # One read-only snapshot of both stores for the whole walk.  The scan
    # merges rows into its own result, so it needs no clone, and every source
    # joins against it: each store read fingerprints the store, which opens a
    # SQLite database.
    data_entries = load_data_metadata(metadata_dir, deepcopy=False)
    # Read-only whole-tree snapshot: rows join per file below without
    # mutation, and the copy=True default would clone every data row.
    data_index = data_file_index(metadata_dir, copy=False, data_entries=data_entries)
    function_entries = (
        load_metadata(metadata_dir, deepcopy=False, slim=True) if metadata_dir else {}
    )
    inactive_sources: set[Path] | None = None

    def _get_inactive_sources() -> set[Path]:
        nonlocal inactive_sources
        if inactive_sources is None:
            from rebrew.metadata.binding_history import historical_source_paths

            project_root = (
                getattr(cfg, "root", None) or walk_up_to_root(metadata_dir) or metadata_dir
            )
            inactive_sources = historical_source_paths(function_entries, metadata_dir, project_root)
        return inactive_sources

    # The reloc name map passes record_roles False and reuses declaration
    # facts. Role scans keep their own stamped cache, which stores the roles.
    use_facts = not record_roles
    cached_facts = fact_cache if use_facts else None
    recorded_facts = facts_out if use_facts else None
    # declarations=False is the reloc name map. It records files the stores
    # already name so the next process does not read them again.
    name_cover = _begin_name_cover(metadata_dir) if not declarations else None
    # The data inventory records roles. A later process with the same store
    # fingerprint, target, and source stamp replays those facts and does not
    # parse the file again. The reloc map keeps its own name cover.
    role_cache = _begin_role_cache(metadata_dir, cfg) if record_roles else None
    role_files_get: Any = None
    if role_cache is not None:
        with role_cache["lock"]:
            role_files_snapshot = dict(role_cache["files"])
        role_files_get = role_files_snapshot.get
    dir_cache: dict[str, str] = {}
    by_key_get = by_key.get
    by_name_get = by_name.get
    type_by_name_get = type_by_name.get
    seen_externs: dict[str, str] = {}
    try:
        for cfile in iter_sources_and_headers(src_dir, cfg, scanned=scanned):
            fact_key, file_stamp = _fast_path_key_and_stamp(cfile, dir_cache)
            # A cover hit has no names to add. Callers that keep per-file facts
            # still take the collect path; verify preparation does not.
            if (
                name_cover is not None
                and cached_facts is None
                and recorded_facts is None
                and _name_cover_hit(name_cover, cfile, path_key=fact_key, stamp=file_stamp)
            ):
                continue
            from_role_cache = False
            facts: dict[str, Any] | None = None
            if (
                role_files_get is not None
                and file_stamp is not None
                and not is_racy_stat(file_stamp[0])
            ):
                record = role_files_get(fact_key)
                if type(record) is dict and record.get("stamp") == file_stamp:
                    cand_facts = record.get("facts")
                    if type(cand_facts) is dict:
                        if not cand_facts.get("apply"):
                            facts = cand_facts
                            from_role_cache = True
                        else:
                            roles = cand_facts.get("roles")
                            rfname = cand_facts.get("fname")
                            if type(rfname) is str and type(roles) is list and len(roles) == 3:
                                file_roles[rfname] = (
                                    set(roles[0]),
                                    set(roles[1]),
                                    set(roles[2]),
                                )
                                facts = cand_facts
                                from_role_cache = True
            if facts is None:
                facts = cached_facts.get(fact_key) if cached_facts is not None else None
            if not from_role_cache and not _usable_scan_fact(facts):
                role_stamp = file_stamp if role_cache is not None else None
                facts = _collect_scan_file_facts(
                    cfile,
                    src_dir,
                    cfg,
                    metadata_dir=metadata_dir,
                    function_entries=function_entries,
                    data_entries=data_entries,
                    data_index=data_index,
                    inactive_sources=_get_inactive_sources(),
                    record_roles=record_roles,
                    file_roles=file_roles,
                    declarations=declarations,
                    name_cover=name_cover,
                )
                if role_cache is not None and facts is not None:
                    _role_cache_remember(role_cache, cfile, facts, role_stamp, path_key=fact_key)
            if facts is None:
                continue
            skipped_keys = facts.get("skipped")
            if skipped_keys:
                replay_binding_conflicts(skipped_keys)
            if recorded_facts is not None:
                recorded_facts[fact_key] = facts
            if facts.get("header") and type(facts.get("fname")) is str:
                header_files.add(facts["fname"])
            raw_b = facts.get("bindings")
            has_data_b = False
            if raw_b:
                for row in raw_b:
                    if type(row) is dict and row.get("data"):
                        has_data_b = True
                        break
            if has_data_b and data_annotation_files is not None:
                data_annotation_files.append(cfile)
            if not facts["apply"]:
                continue
            if not has_data_b:
                raw_e = facts["externs"]
                if not raw_e:
                    continue
                raw_fn = facts["fname"]
                fn = raw_fn if type(raw_fn) is str else str(raw_fn)
                if len(raw_e) == 1:
                    row0 = raw_e[0]
                    if type(row0) is dict:
                        ev_n0 = row0.get("name")
                        ev_t0 = row0.get("type")
                        ev_name = ev_n0 if type(ev_n0) is str else str(ev_n0 or "")
                        ev_type = ev_t0 if type(ev_t0) is str else str(ev_t0 or "")
                        ekey = (ev_name, None)
                        ent = by_key_get(ekey)
                        if ent is None:
                            ent = by_name_get(ev_name)
                        if ent is None:
                            ent = GlobalEntry(name=ev_name, type_str=ev_type)
                            _remember(ent, ekey)
                        ent_decl = ent._declared
                        if fn not in ent_decl:
                            ent_decl.add(fn)
                            ent.declared_in.append(fn)
                        if ev_type:
                            tb = type_by_name_get(ev_name)
                            if tb is not None:
                                lst = tb.get(ev_type)
                                if lst is not None:
                                    lst.append(fn)
                                else:
                                    tb[ev_type] = [fn]
                            else:
                                _append_type_file(type_by_name, ev_name, ev_type, fn)
                    continue
                seen_externs.clear()
                for row in raw_e:
                    if type(row) is dict:
                        ev_nr = row.get("name")
                        ev_tr = row.get("type")
                        seen_externs[ev_nr if type(ev_nr) is str else str(ev_nr or "")] = (
                            ev_tr if type(ev_tr) is str else str(ev_tr or "")
                        )
                for ev_name, ev_type in seen_externs.items():
                    ekey = (ev_name, None)
                    ent = by_key_get(ekey)
                    if ent is None:
                        ent = by_name_get(ev_name)
                    if ent is None:
                        ent = GlobalEntry(name=ev_name, type_str=ev_type)
                        _remember(ent, ekey)
                    ent_decl = ent._declared
                    if fn not in ent_decl:
                        ent_decl.add(fn)
                        ent.declared_in.append(fn)
                    if ev_type:
                        tb = type_by_name_get(ev_name)
                        if tb is not None:
                            lst = tb.get(ev_type)
                            if lst is not None:
                                lst.append(fn)
                            else:
                                tb[ev_type] = [fn]
                        else:
                            _append_type_file(type_by_name, ev_name, ev_type, fn)
                continue
            _apply_scan_file_facts(
                facts,
                cfg=cfg,
                data_entries=data_entries,
                by_key=by_key,
                by_name=by_name,
                entries_by_name=entries_by_name,
                remember=_remember,
                type_by_name=type_by_name,
                mark=_mark,
                header_files=header_files,
                scope=scan_scope,
            )
    finally:
        if name_cover is not None:
            _flush_name_cover(name_cover)
            _release_json_cache(name_cover)
        if role_cache is not None:
            _flush_role_cache(role_cache)
            _release_json_cache(role_cache)

    for (name, va), entry in by_key.items():
        if va is not None and name in result.globals and result.globals[name] is not entry:
            result.globals[f"{name}@0x{va:x}"] = entry
        else:
            result.globals[name] = entry

    # An annotation and an extern are address/declaration facts, not owners.
    # Only actual source definitions contribute owners. Linked archive ownership
    # requires separate link evidence and is deliberately not guessed here.
    for fname, (definitions, _declarations, uses) in file_roles.items():
        for name in definitions | uses:
            for entry in entries_by_name.get(name, ()):
                # For TU-local names at distinct VAs, associate only that TU's facts.
                # Membership uses ``_declared`` (O(1)); ``declared_in`` stays ordered.
                if len(entries_by_name[name]) > 1 and fname not in entry._declared:
                    continue
                if name in definitions and fname in entry._declared:
                    entry.defined_in.append(fname)
                if name in uses:
                    entry.referenced_in.append(fname)

    # Metadata is keyed by VA, so its relationship may describe an alternate
    # label at the allocation's first byte. One explicit annotated source
    # definition owns that identity; the other annotated names are views.
    owners_by_va: dict[int, list[GlobalEntry]] = defaultdict(list)
    for entry in result.globals.values():
        if entry.has_address and entry.defined_in:
            owners_by_va[entry.va].append(entry)
    for entry in result.globals.values():
        owners = owners_by_va.get(entry.va, [])
        if len(owners) != 1:
            continue
        owner = owners[0]
        if entry is owner:
            if entry.storage_kind in {"alias", "span"}:
                entry.storage_kind = "object"
                entry.backing = ""
        elif entry.annotated:
            from rebrew.data.layout import data_symbol_size

            entry.storage_kind = "alias"
            entry.backing = owner.name
            # A field at offset zero does not acquire the backing array's
            # complete extent merely because they share a metadata key.
            arch = getattr(cfg, "arch", "x86_32")
            entry.size = data_symbol_size({"type": entry.type_str}, arch=arch) or None

    # Compare type shapes; preserve the source spellings in each report.
    int_bits = 16 if arch_pointer_size(getattr(cfg, "arch", "x86_32")) == 2 else 32

    for name, types in type_by_name.items():
        # A header is a redeclaration. It must not invent a conflict against
        # the .c definition, and it must not replace that definition's type.
        # The same goes for an unbound definition: the ADDRESS-bound
        # declaration is the reference description, the other file is often a
        # link stand-in with a different bound.  Two .c bindings that disagree
        # are a real conflict, and the first one in file order is the reported
        # type.
        marked = marked_types.get(name)
        if marked:
            for entry in entries_by_name.get(name, ()):
                entry.type_str = marked[0]
            compared = {type_str: types.get(type_str, []) for type_str in marked}
        else:
            c_types = {
                t: files
                for t, files in types.items()
                if not all(path in header_files for path in files)
            }
            compared = c_types or types
            if c_types:
                for entry in entries_by_name.get(name, ()):
                    if entry.type_str not in c_types:
                        entry.type_str = next(iter(c_types))
        if len(compared) > 1:
            shapes = []
            for t in compared:
                shape: tuple[str, tuple[int | str | None, ...]] | None = None
                if "[" in t and t.endswith("]"):
                    base_part, _sep, dim_part = t[:-1].partition("[")
                    base_s = base_part.strip()
                    dim_s = dim_part.strip()
                    if (
                        base_s
                        and base_s.isidentifier()
                        and "[" not in dim_s
                        and base_s
                        not in {
                            "const",
                            "volatile",
                            "restrict",
                            "struct",
                            "union",
                            "enum",
                            "signed",
                            "unsigned",
                        }
                    ):
                        if dim_s == "":
                            shape = (base_s, (None,))
                        elif dim_s.isascii() and dim_s.isdigit() and len(dim_s) <= 9:
                            val = int(dim_s)
                            if val > 0:
                                shape = (base_s, (val,))
                        elif dim_s.startswith(("0x", "0X")) and 2 < len(dim_s) <= 10:
                            try:
                                val = int(dim_s, 16)
                            except ValueError:
                                val = 0
                            if val > 0:
                                shape = (base_s, (val,))
                shapes.append(
                    shape if shape is not None else array_type_shape(t, int_bits=int_bits)
                )
        else:
            shapes = []
        if any(
            left_base != right_base
            or len(left_dims) != len(right_dims)
            or any(
                a != b and (i != 0 or (a is not None and b is not None))
                for i, (a, b) in enumerate(zip(left_dims, right_dims, strict=True))
            )
            for (left_base, left_dims), (right_base, right_dims) in combinations(shapes, 2)
        ):
            conflict = {
                "name": name,
                "types": dict(compared),
            }
            result.type_conflicts.append(conflict)
            for entry in entries_by_name.get(name, ()):
                entry.conflict = True

    return result


def scan_data_annotations(
    src_dir: Path,
    cfg: ProjectConfig | None = None,
    *,
    scanned: Sequence[Path] | None = None,
) -> list[dict[str, Any]]:
    """Scan for data bindings (ADDRESS anchors + ``rebrew-data.toml`` rows).

    These describe standalone global data objects for tracking in the catalog.
    SIZE/SECTION/NOTE are overlaid from ``rebrew-data.toml`` metadata if present.
    Returns a list of dicts with: va, name, size, section, note, filepath.
    """
    from rebrew.metadata.bindings import iter_source_bindings
    from rebrew.metadata.data import load_data_metadata, merge_into_data_binding

    entries: list[dict[str, Any]] = []
    if not src_dir.exists():
        return entries
    # The store root does not move while the scan runs. ``metadata_dir``
    # probes the ancestors for the store on every access, and this loop
    # visits every source and header twice.
    metadata_dir = cfg.metadata_dir if cfg else src_dir
    target = target_module(cfg)
    project_root = getattr(cfg, "root", None)
    # One read-only load for the whole walk: the per-annotation lookup below
    # otherwise re-stats and deep-copies the row for every data binding.
    data_entries = load_data_metadata(metadata_dir, deepcopy=False)
    # Same for the function store: iter_source_bindings re-uses this snapshot
    # across the whole batch instead of re-reading and re-fingerprinting it.
    function_entries = load_metadata(metadata_dir, deepcopy=False, slim=True)
    sources = iter_sources_and_headers(src_dir, cfg, scanned=scanned)
    for cfile, annos in iter_source_bindings(
        sources,
        target=target,
        metadata_dir=metadata_dir,
        project_root=project_root,
        base_dir=None,
        inventory_only=True,
        function_entries=function_entries,
        include_evidence=False,
    ):
        rel_name: str | None = None
        for ann in annos:
            if ann.is_data:
                if rel_name is None:
                    rel_name = rel_display_path(cfile, src_dir)
                # Metadata root is cfg.metadata_dir; cfile.parent would
                # silently no-op the overlay when the two dirs differ.
                merge_into_data_binding(ann, metadata_dir, entries=data_entries)
                entries.append(
                    {
                        "va": f"0x{ann.va:08x}",
                        "name": ann.name or cfile.stem,
                        "size": ann.size,
                        "section": ann.section,
                        "note": ann.note,
                        "filepath": ann.filepath or rel_name,
                    }
                )
    return entries


def enrich_with_sections(scan: ScanResult, sections: dict[str, dict[str, Any]]) -> None:
    """Classify each annotated global into its binary section."""
    ranges = _section_ranges(sections)
    if not ranges:
        for entry in scan.globals.values():
            if entry.annotated or entry.va:
                entry.section = ""
        return
    starts = [start for start, _end, _name in ranges]
    br = bisect_right
    for entry in scan.globals.values():
        va = entry.va
        if not (entry.annotated or va):
            continue
        idx = br(starts, va) - 1
        sec = ""
        while idx >= 0:
            start, end, sec_name = ranges[idx]
            if start <= va < end:
                sec = sec_name
                break
            if idx == 0 or ranges[idx - 1][1] <= va:
                break
            idx -= 1
        entry.section = sec


#: Globals one warning names before it counts the rest.
_OUTSIDE_NAMES = 8


def outside_sections_text(scan: ScanResult, sections: dict[str, dict[str, Any]]) -> str:
    """Name the annotated globals of an enriched *scan* that no section holds.

    Empty when every global has a section, and when no section range is known.
    """
    if not any(s.get("va") is not None and s.get("size") for s in sections.values()):
        return ""
    outside = [(name, g.va) for name, g in scan.globals.items() if g.has_address and not g.section]
    if not outside:
        return ""
    names = [f"{untrusted_ident(name)} (0x{va:08x})" for name, va in outside[:_OUTSIDE_NAMES]]
    if len(outside) > _OUTSIDE_NAMES:
        names.append(f"{len(outside) - _OUTSIDE_NAMES:,} more")
    return (
        f"{counted(len(outside), 'annotated global')} {agree(len(outside), 'lies', 'lie')} "
        f"outside every section of the binary: {', '.join(names)}"
    )


# ---------------------------------------------------------------------------
# Dispatch table detection
# ---------------------------------------------------------------------------


def build_source_known_functions(cfg: ProjectConfig, src_dir: Path) -> dict[int, dict[str, str]]:
    """Map VA -> {"name", "status"} from the reversed source files under *src_dir*.

    A source with no name falls back to its path relative to *src_dir*, so
    every annotation is named even before the catalog fills the gaps.
    """
    from rebrew.metadata.data import load_data_metadata
    from rebrew.source.discovery import iter_sources

    known_functions: dict[int, dict[str, str]] = {}
    metadata_dir = getattr(cfg, "metadata_dir", None)
    target = target_module(cfg)
    project_root = getattr(cfg, "root", None)
    # One read-only load for the walk, as in the other whole-tree scans here.
    function_entries = (
        load_metadata(metadata_dir, deepcopy=False, slim=True) if metadata_dir is not None else None
    )
    data_entries = (
        load_data_metadata(metadata_dir, deepcopy=False) if metadata_dir is not None else None
    )
    for cfile in iter_sources(src_dir, cfg):
        for entry in read_source_bindings(
            cfile,
            target_name=target,
            metadata_dir=metadata_dir,
            project_root=project_root,
            function_entries=function_entries,
            data_entries=data_entries,
        ):
            known_functions[entry.va] = {
                "name": entry.name or rel_display_path(cfile, src_dir),
                "status": entry.status,
            }
    return known_functions


def build_dispatch_known_functions(
    cfg: ProjectConfig, src_dir: Path, *, strict: bool = False
) -> dict[int, dict[str, str]]:
    """Map VA -> {"name", "status"} for dispatch-table naming.

    Source-file annotations take precedence; the function list / Ghidra
    structure registry then fills in targets no source file covers (e.g.
    FLIRT-identified CRT functions).  A "0% resolved" table is misleading
    when the catalog already knows the names.

    Shared by ``rebrew data dispatch`` and ``rebrew binary analyze``'s dossier, so
    both report the same resolution count.
    """
    known_functions = build_source_known_functions(cfg, src_dir)

    try:
        from rebrew.catalog import build_function_registry, cached_function_list

        funcs = cached_function_list(cfg)
        registry = build_function_registry(funcs, cfg, cfg.target_binary)
        for va, reg_entry in registry.items():
            name = reg_entry.get("list_name")
            if name and va not in known_functions:
                known_functions[va] = {"name": name, "status": ""}
    except (OSError, ValueError, KeyError, AttributeError) as exc:
        if strict:
            raise
        # Registry is best-effort enrichment (function names from the catalog
        # list); a failure must be visible so a name-less data scan is not
        # mistaken for a complete one.
        log.warning("Function registry unavailable; names/dispatch context omitted: %s", exc)
    return known_functions


def find_dispatch_tables(
    binary_data: bytes,
    sections: dict[str, dict[str, Any]],
    known_functions: dict[int, dict[str, str]],
    ptr_size: int | None = None,
    min_entries: int = 3,
    max_stride: int | None = None,
    info: Any = None,
) -> list[DispatchTable]:
    """Detect dispatch tables / vtables in data sections.

    Scan ``.data`` and ``.rdata`` for pointers into ``.text``, or the corresponding
    NE segments. Group pointers into runs, allowing gaps up to *max_stride*.

    Entries are read at the target's own pointer width, so a 64-bit table is
    not mis-strided at 4 bytes.

    For 16-bit NE binaries (*info* provided, ``format == "ne"``), the code
    sections are the code segments (probe-classified) and the data sections
    the rest; a far pointer ``seg:off`` stored little-endian as 4 bytes
    decodes to the synthetic flat VA ``((seg - 1) << 16) | off``, which is
    the format the NE loader assigns in the zero-based VA space, so the
    pointer-into-code check works unchanged.  This finds Borland Delphi VMTs
    (arrays of far pointers to methods).

    Args:
        binary_data: Raw binary file bytes.
        sections: Section dict from binary_loader ({name: {va, size, file_offset, raw_size}}).
        known_functions: Map of VA -> {"name": str, "status": str} for reversed funcs.
        ptr_size: Pointer size in bytes.  ``None`` (default) takes it from
            *info* (its ``pointer_size``, else ``arch_pointer_size(info.arch)``)
            and falls back to 4 for NE far pointers or when *info* is absent.
        min_entries: Minimum entries to qualify as a dispatch table.
        max_stride: Maximum byte distance between consecutive pointer-sized slots to still
            be considered part of the same table.  ``None`` (default) uses the
            resolved *ptr_size* (contiguous).
        info: Optional BinaryInfo; enables NE-aware section selection, sets the
            pointer width, and decodes pointers in the image's byte order
            (``info.endian``), falling back to the architecture's default when
            the header does not say.

    """
    if ptr_size is None or type(ptr_size) is not int or ptr_size not in _PTR_FMT:
        # An explicit width outside _PTR_FMT (0, negative, bool, 3, ...)
        # would divide by zero or unpack at a wrong stride below; the
        # ``None`` path already resolves through the same table.
        ptr_size = _target_pointer_size(info)
    stride = max_stride if max_stride is not None else ptr_size

    is_ne = info is not None and info.format == "ne"
    if is_ne:
        ne_segs = info.ne_segments
        code_names = [f"SEG{s.index}" for s in ne_segs if s.is_code]
        data_names = [f"SEG{s.index}" for s in ne_segs if not s.is_code]
        code_ranges = [
            (sections[n]["va"], sections[n]["va"] + sections[n]["size"])
            for n in code_names
            if n in sections
        ]
        data_sections = [(n, sections[n]) for n in data_names if n in sections]
    else:
        text_sec = sections.get(".text")
        if not text_sec:
            return []
        code_ranges = [(text_sec["va"], text_sec["va"] + text_sec["size"])]
        data_sections = [
            (name, sec) for name, sec in sections.items() if name in (".data", ".rdata")
        ]
    # Searched per slot: the file sets the NE code segment count. The ranges are disjoint (one
    # ``.text``, or NE segments in their own 64 KiB windows), so the last start at or below a
    # pointer names the only range that can hold it.
    code_ranges.sort()
    code_starts = [lo for lo, _ in code_ranges]
    # No code extent: every slot fails the in-range test.  Return before the
    # numpy path indexes an empty ``ends_arr`` (scalar short-circuits; lanes do not).
    if not code_ranges:
        return []

    # The image header's own byte order wins; an unknown one falls back to the
    # arch default, so a big-endian target is not read little-endian.
    image_endian = getattr(info, "endian", "") or "" if info is not None else ""
    byte_order = arch_byte_order(str(getattr(info, "arch", "") or ""), image_endian)
    fmt = byte_order + _PTR_FMT.get(ptr_size, "Q")
    tables: list[DispatchTable] = []

    for sec_name, sec in data_sections:
        sec_offset = sec.get("file_offset", 0)
        sec_raw_size = sec.get("raw_size", sec.get("size", 0))
        sec_va = sec["va"]
        # Negative or non-int extents slice from the end of the file in
        # Python (``data[-10:90]``) and invent false pointer runs. Refuse
        # them the same way zero-width sections are skipped above.
        if (
            type(sec_offset) is not int
            or type(sec_raw_size) is not int
            or type(sec_va) is not int
            or sec_offset < 0
            or sec_raw_size <= 0
        ):
            continue

        # Borland NE data segments carry the 2-byte [index\x00] marker
        # before their content; the VMT far pointers start after it.  MSVC
        # 16-bit NE segments (e.g. the 1991 SkiFree) have no marker, so the
        # skip is applied only when the marker is actually present.
        if info is not None and info.format == "ne":
            from rebrew.formats.ne_loader import has_borland_marker

            seg_index = int(sec_name[3:]) if sec_name.startswith("SEG") else 0
            if has_borland_marker(binary_data, sec_offset, seg_index):
                sec_offset += 2
                sec_raw_size = max(0, sec_raw_size - 2)
                sec_va += 2

        if sec_raw_size <= 0 or sec_offset + sec_raw_size > len(binary_data):
            continue

        sec_bytes = binary_data[sec_offset : sec_offset + sec_raw_size]

        # Walk every pointer-sized slot.  *stride* bounds the maximum allowed
        # gap between consecutive entries of one table; it must not be the
        # scan step: advancing by `stride` on a miss skipped past valid
        # pointers (0/8/16 with garbage at 4/12 were never visited).
        current_entries: list[DispatchEntry] = []
        current_start_va = 0
        last_ptr_i: int | None = None

        def _flush_run(sec_name: str = sec_name) -> None:
            nonlocal current_entries, current_start_va
            if len(current_entries) >= min_entries:
                tables.append(
                    DispatchTable(
                        va=current_start_va,
                        section=sec_name,
                        entries=list(current_entries),
                    )
                )
            current_entries = []
            current_start_va = 0

        hit_pairs: list[tuple[int, int]] = []
        n_slots = len(sec_bytes) // ptr_size
        # Prefer numpy lanes on large sections; fall back to the scalar walk when
        # the shared probe has no numpy so intake still matches the scalar
        # reference.  Route through ``numpy_module`` (not a per-call import) so
        # tests can force each lane the same way as ``ne_compare`` /
        # ``fingerprints`` and a missing import is probed once.
        np = numpy_module() if len(sec_bytes) >= 16384 and ptr_size in (2, 4, 8) else None
        # ``code_ranges`` come from untrusted section headers: a range end at
        # or past 2**64 (or a negative start) overflows the uint64 lanes
        # (values wrap, ``np.array(..., dtype=np.uint64)`` raises), while the
        # scalar walk compares unbounded Python ints. Keep those on the
        # scalar lane so both forms agree bit-for-bit.
        if np is not None and not all(
            type(lo) is int and type(hi) is int and 0 <= lo < 1 << 64 and 0 <= hi < 1 << 64
            for lo, hi in code_ranges
        ):
            np = None
        if np is not None:
            np_dtype = f"{byte_order}u{ptr_size}"
            chunk_slots = 4_000_000
            single_range = len(code_ranges) == 1
            c_lo, c_hi = code_ranges[0]
            starts_arr = np.array(code_starts, dtype=np.uint64)
            ends_arr = np.array([e for _, e in code_ranges], dtype=np.uint64)

            mv = memoryview(sec_bytes)
            for base_slot in range(0, n_slots, chunk_slots):
                count = min(chunk_slots, n_slots - base_slot)
                vals = np.frombuffer(mv, dtype=np_dtype, count=count, offset=base_slot * ptr_size)
                if is_ne:
                    far_seg = vals >> np.uint32(16)
                    valid_seg = far_seg != 0
                    rebased = ((far_seg - np.uint32(1)) << np.uint32(16)) | (
                        vals & np.uint32(0xFFFF)
                    )
                    if single_range:
                        mask = valid_seg & (rebased >= c_lo) & (rebased < c_hi)
                    else:
                        idx = np.searchsorted(starts_arr, rebased, side="right") - 1
                        safe_idx = np.maximum(idx, 0)
                        mask = valid_seg & (idx >= 0) & (rebased < ends_arr[safe_idx])
                    vals_out = rebased
                elif single_range:
                    mask = (vals >= c_lo) & (vals < c_hi)
                    vals_out = vals
                else:
                    idx = np.searchsorted(starts_arr, vals, side="right") - 1
                    safe_idx = np.maximum(idx, 0)
                    mask = (idx >= 0) & (vals < ends_arr[safe_idx])
                    vals_out = vals

                hit_indices = np.flatnonzero(mask)
                if hit_indices.size:
                    hit_vals = vals_out[hit_indices].tolist()
                    hit_pairs.extend(
                        ((base_slot + rel_slot) * ptr_size, int(target_va))
                        for rel_slot, target_va in zip(hit_indices.tolist(), hit_vals, strict=True)
                    )
        else:
            i = 0
            while i + ptr_size <= len(sec_bytes):
                val = struct.unpack_from(fmt, sec_bytes, i)[0]
                if is_ne:
                    # the stored word is a far pointer with NE's one-based
                    # segment number; rebase it into the loader's zero-based
                    # flat space, and reject a zero segment word (zero tails
                    # in data segments are not pointers)
                    far_segment = val >> 16
                    rebased = ((far_segment - 1) << 16) | (val & 0xFFFF)
                    val = rebased if far_segment else -1

                at = bisect_right(code_starts, val) - 1
                if at >= 0 and val < code_ranges[at][1]:
                    hit_pairs.append((i, val))
                # else: not a text pointer; do NOT flush.  Non-pointer slots
                # within stride of the last pointer are tolerated (sparse tables);
                # the next pointer's gap check decides whether the run continues.
                i += ptr_size  # always advance by ptr_size; stride only bounds gaps

        for slot_off, target_va in hit_pairs:
            gap = (slot_off - last_ptr_i) if last_ptr_i is not None else 0
            if current_entries and gap > stride:
                # Gap exceeds the stride: the table ended; start a new run.
                _flush_run()
            if not current_entries:
                current_start_va = sec_va + slot_off
            func_info = known_functions.get(target_va, {})
            current_entries.append(
                DispatchEntry(
                    target_va=target_va,
                    name=func_info.get("name", ""),
                    status=func_info.get("status", ""),
                )
            )
            last_ptr_i = slot_off

        _flush_run()

    tables.sort(key=lambda t: t.va)
    return tables


# ---------------------------------------------------------------------------
# BSS layout verification
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class BssEntry:
    """A known global in the .bss section."""

    name: str
    va: int
    size_hint: int = 0  # from type heuristic
    source_file: str = ""

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of this known BSS global."""
        return {
            "name": self.name,
            "va": f"0x{self.va:08x}",
            "size_hint": self.size_hint,
            "source_file": self.source_file,
        }


@dataclass(slots=True)
class BssGap:
    """A gap between known BSS globals: likely an undeclared variable."""

    offset: int
    size: int
    before: str  # name of global before the gap
    after: str  # name of global after the gap

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of this gap; neighbours ride under ``between``."""
        return {
            "offset": f"0x{self.offset:08x}",
            "size": self.size,
            "between": [self.before, self.after],
        }


@dataclass(slots=True)
class BssReport:
    """BSS layout verification report."""

    bss_va: int = 0
    bss_size: int = 0
    known_entries: list[BssEntry] = field(default_factory=list)
    gaps: list[BssGap] = field(default_factory=list)
    coverage_bytes: int = 0

    @property
    def coverage_pct(self) -> float:
        """BSS coverage as a percentage."""
        return floor_pct(self.coverage_bytes, self.bss_size)

    def to_dict(self) -> dict[str, Any]:
        """JSON shape of the report, with gap totals in ``summary``."""
        return {
            "bss_va": f"0x{self.bss_va:08x}",
            "bss_size": self.bss_size,
            "known_entries": [e.to_dict() for e in self.known_entries],
            "gaps": [g.to_dict() for g in self.gaps],
            "coverage_bytes": self.coverage_bytes,
            "coverage_pct": f"{self.coverage_pct:.1f}%",
            "summary": {
                "total_globals": len(self.known_entries),
                "gaps": len(self.gaps),
                "total_gap_bytes": sum(g.size for g in self.gaps),
            },
        }


# Smaller BSS gaps are alignment padding, not an undeclared global.
_BSS_GAP_BYTES_MIN = 4


def verify_bss_layout(
    scan: ScanResult,
    sections: dict[str, dict[str, Any]],
) -> BssReport:
    """Verify BSS layout by checking globals placement and detecting gaps.

    Collects all globals annotated with a .bss VA, sorts them by address,
    and identifies gaps between consecutive entries that may indicate
    missing extern declarations.
    """
    bss = sections.get(".bss", {})
    bss_va = bss.get("va")
    bss_size = bss.get("size", 0)

    # Same int/bool gate as ``_section_ranges``: ``True`` is an int subclass of
    # 1 and a float extent would skew ``bss_end`` and gap sizes.
    if type(bss_va) is not int or type(bss_size) is not int or bss_size <= 0:
        return BssReport(
            bss_va=bss_va if type(bss_va) is int else 0,
            bss_size=bss_size if type(bss_size) is int and bss_size > 0 else 0,
        )

    report = BssReport(bss_va=bss_va, bss_size=bss_size)
    bss_end = bss_va + bss_size

    # The shared type-size model in rebrew.data.layout is the same table that sizes
    # materialized definitions, so coverage estimates cannot drift.
    from rebrew.data.layout import estimate_type_size

    # Collect BSS globals (those with VAs in the .bss range)
    bss_entries: list[BssEntry] = []
    append_entry = bss_entries.append
    type_sizes: dict[str, int] = {}
    type_sizes_get = type_sizes.get
    bss_entry_cls = BssEntry
    unpatched_est = (
        getattr(getattr(estimate_type_size, "__wrapped__", estimate_type_size), "__module__", "")
        == "rebrew.data.layout"
    )
    for entry in scan.globals.values():
        va = entry.va
        if bss_va <= va < bss_end and (va or entry.annotated):
            size = entry.size
            if type(size) is int and size >= 0:
                size_hint = size
            else:
                tstr = entry.type_str
                if tstr:
                    cached = type_sizes_get(tstr)
                    if cached is None:
                        if (
                            unpatched_est
                            and "[" in tstr
                            and tstr[-1] == "]"
                            and "(" not in tstr
                            and ")" not in tstr
                        ):
                            b_idx = tstr.find("[")
                            base = tstr[:b_idx].strip()
                            pos = b_idx
                            n_tstr = len(tstr)
                            count = 1
                            ok = bool(base)
                            while ok and pos < n_tstr:
                                ch = tstr[pos]
                                if ch in (" ", "\t"):
                                    pos += 1
                                    continue
                                if ch != "[":
                                    ok = False
                                    break
                                close = tstr.find("]", pos + 1)
                                if close < 0:
                                    ok = False
                                    break
                                dim_s = tstr[pos + 1 : close].strip()
                                if (
                                    not dim_s
                                    or dim_s[0] == "0"
                                    or len(dim_s) > 9
                                    or not (dim_s.isascii() and dim_s.isdigit())
                                ):
                                    ok = False
                                    break
                                count *= int(dim_s)
                                if count > 0x7FFFFFFF:
                                    ok = False
                                    break
                                pos = close + 1
                            if ok:
                                elem = type_sizes_get(base)
                                if elem is None:
                                    raw_elem = estimate_type_size(base)
                                    elem = (
                                        raw_elem if type(raw_elem) is int and raw_elem >= 0 else 0
                                    )
                                    type_sizes[base] = elem
                                prod = elem * count
                                if prod <= 0x7FFFFFFF:
                                    cached = prod
                        if cached is None:
                            raw = estimate_type_size(tstr)
                            cached = raw if type(raw) is int and raw >= 0 else 0
                        type_sizes[tstr] = cached
                    size_hint = cached
                else:
                    size_hint = 4
            decl = entry.declared_in
            append_entry(bss_entry_cls(entry.name, va, size_hint, decl[0] if decl else ""))

    bss_entries.sort(key=attrgetter("va"))
    report.known_entries = bss_entries

    if not bss_entries:
        return report

    entries = iter(bss_entries)
    first = next(entries)
    if first.va > bss_va:
        gap_size = first.va - bss_va
        if gap_size >= _BSS_GAP_BYTES_MIN:
            report.gaps.append(BssGap(bss_va, gap_size, "<bss_start>", first.name))

    frontier = first.va + first.size_hint
    frontier_name = first.name
    # Subtract every interior hole, even padding too small to report.
    # No later entry can expose a gap once the frontier covers the section.
    uncovered = 0
    gaps_append = report.gaps.append
    bss_gap_cls = BssGap
    for bss_entry in entries:
        if frontier >= bss_end:
            break
        ev = bss_entry.va
        gap_size = ev - frontier
        if gap_size > 0:
            uncovered += gap_size
            if gap_size >= _BSS_GAP_BYTES_MIN:
                gaps_append(bss_gap_cls(frontier, gap_size, frontier_name, bss_entry.name))
        end = ev + bss_entry.size_hint
        if end > frontier:
            frontier, frontier_name = end, bss_entry.name

    report.coverage_bytes = min(frontier, bss_end) - first.va - uncovered
    return report
