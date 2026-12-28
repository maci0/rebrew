"""Match functions of the binary to C runtime source files.

Searches configured reference source directories (CRT, zlib, etc.) for
functions matching reversed binary functions. Uses name matching, function
extraction from C source, and known ASM-only function detection.

Usage:
    rebrew library crt-match 0x10006c00              Match a single VA
    rebrew library crt-match --all                   Match all LIBRARY metadata entries
    rebrew library crt-match --fix-source --all      Record library source provenance in metadata
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Self, SupportsIndex, override
lazy import math
lazy import threading
lazy import unicodedata
lazy from collections.abc import Mapping
lazy from pathlib import Path
lazy from typing import Any

import typer

from rebrew.cli import (
    TargetOption,
    all_items_option,
    console,
    error_exit,
    json_print,
    page_truncated,
    page_window,
    parse_va,
    print_truncated_if,
    require_config,
    select_output_fields,
)
from rebrew.naming import normalize_name
lazy from rebrew.c_syntax.parser import find_c_function_definitions
lazy from rebrew.config import ProjectConfig
lazy from rebrew.metadata.bindings import (
    SourceBinding,
    iter_source_bindings,
)
lazy from rebrew.metadata.bindings import (
    read_source_bindings as read_source_bindings,
)
lazy from rebrew.source.discovery import fold_suffix, iter_library_headers, iter_sources, scan_files
lazy from rebrew.utils import (
    TerminalTable,
    counted,
    floor_places,
    fold_ident,
    library_module_keys,
    preset_module_key,
    read_source_text,
    try_parse_int,
    untrusted_ident,
)

log = logging.getLogger(__name__)


@dataclass(slots=True)
class CrtSourceEntry:
    """A function found in a reference source file.

    Attributes:
        name: Function name.
        file: Source file path containing this function.
        line: Line number where function is defined.
        is_asm: True if function is ASM-only (cannot be compiled from C).
        module: Origin module name (e.g. ``'MSVCRT'``, ``'zlib'``).

    The normalized forms (``name_raw``/``name_norm``/``module_upper``) are
    derived once at construction — matching walks the whole index per
    binary function, so re-normalizing per visit would dominate the run.
    ``module_upper`` is :func:`rebrew.utils.preset_module_key`
    (NFC, then upper), the same spelling as ``cflags_presets`` keys.

    """

    name: str
    file: str
    line: int
    is_asm: bool
    module: str
    name_raw: str = ""
    name_norm: str = ""
    module_upper: str = ""

    def __post_init__(self) -> None:
        if not self.name_raw:
            self.name_raw = fold_ident(self.name.strip())
        if not self.name_norm:
            self.name_norm = normalize_name(self.name)
        if not self.module_upper:
            self.module_upper = preset_module_key(self.module)


@dataclass(slots=True)
class CrtMatch:
    """A match between a binary function and a reference source.

    Attributes:
        va: Virtual address in the target binary.
        binary_name: Name in the binary (from annotations or Ghidra).
        binary_size: Function size in the binary.
        source: Matching CrtSourceEntry.
        confidence: Confidence score 0.0–1.0.
        reason: Human-readable explanation (e.g. ``'name_match'``).
        is_asm_only: True if matched to an ASM-only reference function.

    """

    va: int
    binary_name: str
    binary_size: int
    source: CrtSourceEntry
    confidence: float
    reason: str
    is_asm_only: bool


# MSVC6 CRT functions implemented in hand-written ASM (from VC98/CRT/SRC/PLATFORM/).
# These CANNOT be matched from C source: they use x86 string/memory instructions.
_MSVC6_ASM_FUNCTIONS: set[str] = {
    # Memory operations
    "memcpy",
    "memmove",
    "memset",
    "memcmp",
    "memchr",
    "memccpy",
    "_memicmp",
    "memicmp",
    # String operations
    "strlen",
    "strcat",
    "strchr",
    "strcmp",
    "_stricmp",
    "stricmp",
    "strncmp",
    "strncpy",
    "strncat",
    "_strnicmp",
    "strnicmp",
    "_strnset",
    "strnset",
    "strpbrk",
    "strrchr",
    "_strrev",
    "strrev",
    "_strset",
    "strset",
    "strspn",
    "strstr",
    "strcspn",
    # 64-bit integer helpers
    "__allmul",
    "__alldiv",
    "__allrem",
    "__allshl",
    "__allshr",
    "__aulldiv",
    "__aullrem",
    "__aullshr",
    # Compiler support
    "__chkstk",
    "_chkstk",
    "_alloca_probe",
    "_enable",
    "_disable",
    "_inp",
    "_inpw",
    "_inpd",
    "_outp",
    "_outpw",
    "_outpd",
}

# MSVC's VC98 PLATFORM/*.ASM spells the CRT helpers with their real decoration
# (`__allmul PROC`, `_memcpy PROC`).  The old `_?(\w+)` swallowed one leading
# underscore into the group, so `__allmul` indexed as `_allmul`: `normalize_name`
# preserves a double underscore, so the entry could never equal the binary's
# `__allmul` and the whole `_MSVC6_ASM_FUNCTIONS` set was unmatchable.  Capture
# the name verbatim and let `normalize_name` do the decoration stripping.
_ASM_PROC_RE = re.compile(r"^\s*(\w+)\s+PROC\b", re.MULTILINE)


class CrtIndex(list[CrtSourceEntry]):
    """A CRT source index with name lookups.

    ``match_function`` asks for one binary name. Walking every entry to find
    it repeated the whole directory for every library function.
    """

    def __init__(self, entries: list[CrtSourceEntry] | None = None) -> None:
        super().__init__(entries or [])
        self._raw: dict[tuple[str, str], tuple[CrtSourceEntry, ...]] | None = None
        self._norm: dict[tuple[str, str], tuple[CrtSourceEntry, ...]] | None = None
        self._built_for = -1
        # Guards the (_raw, _norm, _built_for) triple and list mutations:
        # publishing _raw before _norm / _built_for let a peer answer from a
        # torn pair, and an unlocked append during a hits() rebuild resized
        # the list under the iterator (missed/duplicate entries or
        # RuntimeError). Build, read, and mutate share one section. RLock:
        # hits() rebuilds by iterating self while holding it.
        self._hits_lock = threading.RLock()

    def _invalidate_hits_locked(self) -> None:
        """Drop the name maps; caller holds ``_hits_lock``."""
        self._raw = None
        self._norm = None
        self._built_for = -1

    def hits(
        self, module_upper: str, binary_raw: str, binary_norm: str
    ) -> tuple[tuple[CrtSourceEntry, ...], tuple[CrtSourceEntry, ...]]:
        """Entries of *module_upper* whose raw or normalized name matches."""
        with self._hits_lock:
            if self._raw is None or self._built_for != len(self):
                raw: dict[tuple[str, str], list[CrtSourceEntry]] = {}
                norm: dict[tuple[str, str], list[CrtSourceEntry]] = {}
                for entry in self:
                    raw.setdefault((entry.module_upper, entry.name_raw), []).append(entry)
                    norm.setdefault((entry.module_upper, entry.name_norm), []).append(entry)
                self._raw = {key: tuple(items) for key, items in raw.items()}
                self._norm = {key: tuple(items) for key, items in norm.items()}
                self._built_for = len(self)
            assert self._norm is not None
            assert self._raw is not None
            return (
                self._raw.get((module_upper, binary_raw), ()),
                self._norm.get((module_upper, binary_norm), ()),
            )

    @override
    def append(self, entry: CrtSourceEntry) -> None:
        with self._hits_lock:
            super().append(entry)
            self._invalidate_hits_locked()

    @override
    def extend(self, entries: Any) -> None:
        with self._hits_lock:
            super().extend(entries)
            self._invalidate_hits_locked()

    @override
    def insert(self, index: SupportsIndex, entry: CrtSourceEntry) -> None:
        with self._hits_lock:
            super().insert(index, entry)
            self._invalidate_hits_locked()

    @override
    def clear(self) -> None:
        with self._hits_lock:
            super().clear()
            self._invalidate_hits_locked()

    @override
    def pop(self, index: SupportsIndex = -1) -> CrtSourceEntry:
        with self._hits_lock:
            entry = super().pop(index)
            self._invalidate_hits_locked()
            return entry

    @override
    def remove(self, entry: CrtSourceEntry) -> None:
        with self._hits_lock:
            super().remove(entry)
            self._invalidate_hits_locked()

    @override
    def __iadd__(self, other: Any) -> Self:
        with self._hits_lock:
            super().__iadd__(other)
            self._invalidate_hits_locked()
        return self

    @override
    def __setitem__(self, index: Any, entry: Any) -> None:
        with self._hits_lock:
            super().__setitem__(index, entry)
            self._invalidate_hits_locked()

    @override
    def __delitem__(self, index: Any) -> None:
        with self._hits_lock:
            super().__delitem__(index)
            self._invalidate_hits_locked()

    @override
    def __add__(self, other: list[Any], /) -> CrtIndex:
        if isinstance(other, list):
            with self._hits_lock:
                snapshot = list(self)
            return CrtIndex([*snapshot, *other])
        return NotImplemented

    # ``sort``/``reverse``/``__imul__`` bypass the mutators above: under
    # ``hits()`` a concurrent sort raises (list modified during sort) and
    # leaves the maps stale, and ``*=`` duplicates entries with no
    # invalidation. Guard them the same way.
    @override
    def sort(
        self,
        *,
        key: Any = None,
        reverse: bool = False,
    ) -> None:
        with self._hits_lock:
            super().sort(key=key, reverse=reverse)
            self._invalidate_hits_locked()

    @override
    def reverse(self) -> None:
        with self._hits_lock:
            super().reverse()
            self._invalidate_hits_locked()

    @override
    def __imul__(self, n: Any) -> Self:
        with self._hits_lock:
            super().__imul__(n)
            self._invalidate_hits_locked()
        return self

    @override
    def __iter__(self) -> Any:
        # Snapshot under the lock so iteration never observes a concurrent
        # resize (missed/duplicate entries). Copy via the base iterator so
        # this does not recurse through ``list(self)``.
        with self._hits_lock:
            return iter(list(super().__iter__()))


def build_crt_index(source_dir: Path, module: str) -> CrtIndex:
    """Build an index of C and ASM functions from a reference source directory."""
    if not source_dir.exists() or not source_dir.is_dir():
        return CrtIndex()

    entries: list[CrtSourceEntry] = []
    module_upper = preset_module_key(module)

    for file_path in sorted(source_dir.rglob("*")):
        if not file_path.is_file():
            continue

        suffix = fold_suffix(file_path.suffix)
        if suffix not in {".c", ".cpp", ".asm"}:
            continue

        rel_file = file_path.relative_to(source_dir).as_posix()

        try:
            text = read_source_text(file_path)[0]
        except OSError:
            continue

        if suffix in {".c", ".cpp"}:
            for func_name, func_line in find_c_function_definitions(text):
                entries.append(
                    CrtSourceEntry(
                        name=func_name,
                        file=rel_file,
                        line=func_line,
                        is_asm=False,
                        module=module,
                        module_upper=module_upper,
                    )
                )

            stem_name = fold_ident(file_path.stem)
            entries.append(
                CrtSourceEntry(
                    name=stem_name,
                    file=rel_file,
                    line=0,
                    is_asm=False,
                    module=module,
                    name_raw=stem_name,
                    module_upper=module_upper,
                )
            )
        else:
            # PROC matches are monotonic, so count newlines from the previous
            # one instead of rescanning the whole prefix per procedure.
            last_pos = 0
            line = 1
            for match in _ASM_PROC_RE.finditer(text):
                line += text.count("\n", last_pos, match.start())
                last_pos = match.start()
                entries.append(
                    CrtSourceEntry(
                        name=match.group(1),
                        file=rel_file,
                        line=line,
                        is_asm=True,
                        module=module,
                        module_upper=module_upper,
                    )
                )

    return CrtIndex(entries)


_ASM_FUNCTIONS_NORMALIZED = {normalize_name(name) for name in _MSVC6_ASM_FUNCTIONS}


def is_asm_only(name: str) -> bool:
    """Return True when a function is known to be ASM-only in MSVC6 CRT."""
    return normalize_name(name) in _ASM_FUNCTIONS_NORMALIZED


def _match_reason(base_reason: str, asm_only: bool) -> str:
    if asm_only:
        return f"{base_reason}; known ASM-only CRT function"
    return base_reason


def match_function(
    name: str, size: int, module: str, index: list[CrtSourceEntry], *, va: int = 0
) -> list[CrtMatch]:
    """Match a single binary function name against a source index."""
    binary_raw = fold_ident(name.strip())
    binary_norm = normalize_name(name)
    asm_only = binary_norm in _ASM_FUNCTIONS_NORMALIZED
    module_upper = preset_module_key(module)

    matches: list[CrtMatch] = []
    # A real function definition (line != 0) that exactly matches is the
    # strongest signal.  Filename-derived entries (line == 0) cap at the
    # weaker "filename-based" confidence below: the name came from the
    # file name, not a parsed function.
    if isinstance(index, CrtIndex):
        raw_hits, norm_hits = index.hits(module_upper, binary_raw, binary_norm)
    else:
        raw_hits = tuple(
            entry
            for entry in index
            if entry.module_upper == module_upper and entry.name_raw == binary_raw
        )
        norm_hits = tuple(
            entry
            for entry in index
            if entry.module_upper == module_upper and entry.name_norm == binary_norm
        )

    def _add(source_entry: CrtSourceEntry, confidence: float, base_reason: str) -> None:
        matches.append(
            CrtMatch(
                va=va,
                binary_name=name,
                binary_size=size,
                source=source_entry,
                confidence=confidence,
                reason=_match_reason(base_reason, asm_only),
                is_asm_only=asm_only,
            )
        )

    for source_entry in raw_hits:
        if source_entry.line != 0:
            _add(source_entry, 0.95, "exact name match")
    for source_entry in norm_hits:
        if source_entry.line != 0:
            if source_entry.name_raw == binary_raw:
                continue
            _add(source_entry, 0.90, "normalized name match")
        else:
            _add(source_entry, 0.85, "filename-based source match")

    if len(matches) > 1:
        matches.sort(key=lambda item: (item.confidence, item.source.line), reverse=True)
    return matches


def collect_library_annotations(cfg: ProjectConfig) -> list[tuple[Path, SourceBinding]]:
    """Collect LIBRARY bindings from source files.

    ``reversed_dir`` is per-target (``src/<module>``), so the module filter
    here — not the parser's ``target_name`` filter — decides what counts as a
    library function.  Passing ``target_name=None`` keeps cross-module
    ``LIBRARY`` rows (the documented ``library_modules`` convention); only
    FUNCTION/LIBRARY bindings are collected, so GLOBAL/DATA annotations never
    match against the CRT index.
    """
    annotations: list[tuple[Path, SourceBinding]] = []
    library_modules = {
        key for name in getattr(cfg, "library_modules", []) for key in library_module_keys(name)
    }
    from rebrew.metadata.functions import load_metadata

    # Read the store once per walk and batch via iter_source_bindings so
    # large trees do not re-index or re-fingerprint metadata per source.
    metadata_dir = getattr(cfg, "metadata_dir", None)
    function_entries = (
        load_metadata(metadata_dir, deepcopy=False, slim=True) if metadata_dir is not None else None
    )
    project_root = getattr(cfg, "root", None)

    # Library functions live in `library_*.h` headers as well as .c files;
    # iter_sources only globs cfg.source_ext, so iterate both over one walk.
    tree = scan_files(cfg.reversed_dir)
    sources = iter_sources(cfg.reversed_dir, cfg, scanned=tree) + iter_library_headers(
        cfg.reversed_dir, cfg, scanned=tree
    )
    for source_path, bindings in iter_source_bindings(
        sources,
        target=None,
        metadata_dir=metadata_dir,
        project_root=project_root,
        inventory_only=True,
        function_entries=function_entries,
        include_evidence=False,
    ):
        for ann in bindings:
            if ann.kind not in ("FUNCTION", "LIBRARY"):
                continue
            if ann.kind != "LIBRARY" and library_modules.isdisjoint(
                library_module_keys(ann.module or "")
            ):
                continue
            annotations.append((source_path, ann))

    return annotations


def _build_indexes(cfg: ProjectConfig) -> dict[str, list[CrtSourceEntry]]:
    indexes: dict[str, list[CrtSourceEntry]] = {}
    crt_sources = getattr(cfg, "crt_sources", None) or {}
    for module_name, rel_path in crt_sources.items():
        source_dir = Path(rel_path)
        if not source_dir.is_absolute():
            root = getattr(cfg, "root", None)
            if root is None:
                continue
            source_dir = root / source_dir
        key = preset_module_key(module_name)
        indexes[key] = build_crt_index(source_dir, key)
    return indexes


def _load_canonical_size_inventory(cfg: ProjectConfig) -> Mapping[int, Any]:
    """Load the discovery inventory once; log and return empty dict on failure."""
    from rebrew.catalog import cached_function_by_va

    try:
        return cached_function_by_va(cfg)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        path = ""
        reversed_dir = getattr(cfg, "reversed_dir", "") or ""
        if reversed_dir:
            from rebrew.config import inventory_path_for

            path = str(inventory_path_for(reversed_dir, cfg))
        log.warning("canonical size inventory unreadable (%s: %s); reporting size 0", path, exc)
        return {}


def _canonical_size(
    cfg: ProjectConfig, va: int, *, inventory: Mapping[int, Any] | None = None
) -> int:
    """Best-effort canonical size for *va* from the discovery inventory.

    LIBRARY-header annotations often lack a SIZE, so crt-match reported
    ``binary_size: 0`` for e.g. _malloc (real size 252).  Falls back to the
    inventory size; returns 0 when unavailable. The inventory cache keys the
    rewrite (mtime, size, inode), so a replaced ``function_structure.json``
    is read again instead of serving the first snapshot.
    """
    table = _load_canonical_size_inventory(cfg) if inventory is None else inventory
    entry = table.get(va)
    if entry is None:
        return 0
    # try_parse_int, not int(): int(12.9) truncates the reported extent,
    # int(inf) raises OverflowError.
    size = try_parse_int(entry["size"])
    return size if size is not None and size > 0 else 0


def _match_annotations(
    cfg: ProjectConfig,
    annotations: list[tuple[Path, SourceBinding]],
    indexes: dict[str, list[CrtSourceEntry]],
) -> list[CrtMatch]:
    all_matches: list[CrtMatch] = []
    inventory: Mapping[int, Any] | None = None
    all_candidates = list(indexes.items())

    for _, ann in annotations:
        module_key = preset_module_key(ann.module or "")
        # Prefer the annotated name: for LIBRARY headers the name is the
        # mangled hint (e.g. `// _free`) and the derived symbol double-
        # underscores it (``__free``), which never matches the CRT index.
        binary_name = ann.name or ann.symbol
        if not binary_name:
            continue

        # LIBRARY metadata entries often carry the TARGET's module (e.g. a row
        # under SERVER) rather than the library's module, so that module may
        # not own an index.  Fall back to every configured library index; the
        # library identity is decided by the name match, not the row's module.
        if module_key in indexes:
            candidates: list[tuple[str, list[CrtSourceEntry]]] = [
                (ann.module or "", indexes[module_key])
            ]
        else:
            candidates = all_candidates

        # Resolve the size once per annotation, loading the inventory once per
        # pass instead of re-stating function_structure.json per library row.
        binary_size = ann.size
        if not binary_size:
            if inventory is None:
                inventory = _load_canonical_size_inventory(cfg)
            binary_size = _canonical_size(cfg, ann.va, inventory=inventory)
        for idx_module, index in candidates:
            matches = match_function(binary_name, binary_size, idx_module, index, va=ann.va)
            all_matches.extend(matches)

    return all_matches


def match_all(
    cfg: ProjectConfig,
    indexes: dict[str, list[CrtSourceEntry]] | None = None,
) -> list[CrtMatch]:
    """Match all LIBRARY metadata entries against configured CRT source indices.

    *indexes* reuses a caller-built map (``crt-match --all`` already built one
    for the optional single-VA pass); omitting it builds the indexes once here.
    """
    if indexes is None:
        indexes = _build_indexes(cfg)
    return _match_annotations(cfg, collect_library_annotations(cfg), indexes)


def _safe_confidence(confidence: float) -> float:
    """Finite confidence floored to 2dp for display/JSON, else ``0.0``.

    A non-finite confidence (a corrupt row) must not reach ``json_print``
    (``allow_nan=False`` raises) or the ``>= 0.85`` auto-write gate
    (``inf`` passes it). Floor, not round: ``0.8499`` must not display as
    ``0.85`` beside a gate it did not meet — same rule as
    ``identify.LibCandidate.as_dict``. A huge-int confidence past float
    range reads as unmeasured instead of raising ``OverflowError``.
    """
    try:
        if not math.isfinite(confidence):
            return 0.0
    except OverflowError:
        return 0.0
    return floor_places(confidence, 2)


def _match_to_dict(match: CrtMatch) -> dict[str, Any]:
    return {
        "va": f"0x{match.va:08x}",
        "binary_name": match.binary_name,
        "binary_size": match.binary_size,
        "module": match.source.module,
        "source_file": match.source.file,
        "source_line": match.source.line,
        "source_is_asm": match.source.is_asm,
        "confidence": _safe_confidence(match.confidence),
        "reason": match.reason,
        "is_asm_only": match.is_asm_only,
    }


def source_ref(entry: CrtSourceEntry) -> str:
    """``FILE:LINE`` for a located definition, bare ``FILE`` for asm or unknown line."""
    if entry.is_asm or entry.line <= 0:
        return entry.file
    return f"{entry.file}:{entry.line}"


#: Minimum confidence for ``--fix-source`` SOURCE auto-writes.
SOURCE_AUTO_WRITE_MIN_CONFIDENCE = 0.85


def source_auto_writable(match: CrtMatch) -> bool:
    """True when *match* may auto-write a SOURCE annotation.

    Filename-derived index entries (``line == 0`` — the name came from the
    file stem, not a parsed definition) never qualify, however high their
    confidence: filename-only evidence is a hint, not an attribution.
    A non-finite confidence never qualifies: ``inf >= 0.85`` is true, so an
    unguarded comparison would auto-write SOURCE from a corrupt row.
    """
    try:
        finite = math.isfinite(match.confidence)
    except OverflowError:
        finite = False
    return (
        finite and match.confidence >= SOURCE_AUTO_WRITE_MIN_CONFIDENCE and match.source.line != 0
    )


def best_matches_by_va(matches: list[CrtMatch]) -> dict[int, CrtMatch]:
    """Highest-confidence match per VA.

    Comparable confidence only: NaN ``>`` x is always false, so a NaN row
    first would pin the slot and a later finite 0.95 never wins
    (``0.95 > nan`` is false); ``inf`` likewise ranks a corrupt row first.
    Non-finite reads as 0.0 for ranking, matching :func:`source_auto_writable`.
    """
    best_by_va: dict[int, CrtMatch] = {}
    for match in matches:
        best = best_by_va.get(match.va)
        ranked = match.confidence if math.isfinite(match.confidence) else 0.0
        best_ranked = (
            best.confidence if best is not None and math.isfinite(best.confidence) else 0.0
        )
        if best is None or ranked > best_ranked:
            best_by_va[match.va] = match
    return best_by_va


def _render_index_table(entries: list[CrtSourceEntry]) -> None:
    table = TerminalTable(title="CRT source index")
    table.add_column("Module")
    table.add_column("Name")
    table.add_column("File")
    table.add_column("Line", justify="right")
    table.add_column("Assembly", justify="center")

    for entry in entries:
        table.add_row(
            entry.module,
            untrusted_ident(entry.name),
            untrusted_ident(entry.file),
            str(entry.line),
            "yes" if entry.is_asm else "no",
        )

    console.print(table)


def _render_match_table(matches: list[CrtMatch]) -> None:
    table = TerminalTable(title="CRT matches")
    table.add_column("VA")
    table.add_column("Binary")
    table.add_column("Module")
    table.add_column("Source")
    table.add_column("Confidence", justify="right")
    table.add_column("Reason")

    for match in matches:
        src = source_ref(match.source)
        table.add_row(
            f"0x{match.va:08x}",
            untrusted_ident(match.binary_name),
            match.source.module,
            untrusted_ident(src),
            f"{_safe_confidence(match.confidence):.2f}",
            untrusted_ident(match.reason),
        )

    console.print(table)


_EPILOG = (
    "[bold]Examples:[/bold]\n\n"
    "  rebrew library crt-match 0x10006c00  # Match a single VA\n\n"
    "  rebrew library crt-match --all  # Match all LIBRARY metadata entries\n\n"
    "  # Record library source provenance in metadata\n"
    "  rebrew library crt-match --fix-source --all\n\n"
    "  rebrew library crt-match --index  # Show CRT source index\n\n"
    "  rebrew library crt-match --index --offset 20 --limit 10 --json\n\n"
    "  rebrew library crt-match --all --json"
)

app = typer.Typer(
    help="Match functions of the binary to C runtime source files.",
    rich_markup_mode="rich",
    epilog=_EPILOG,
)


@app.callback(invoke_without_command=True)
def main(
    va: str | None = typer.Argument(None, help="Virtual address to match (hex, e.g. 0x10006c00)"),
    all_funcs: bool = all_items_option("LIBRARY metadata entry"),
    fix_source: bool = typer.Option(
        False, "--fix-source", help="Record library source provenance in metadata"
    ),
    index_only: bool = typer.Option(
        False, "--index", help="Show CRT source index without matching"
    ),
    dry_run: bool = typer.Option(False, "--dry-run", help="Preview changes without writing"),
    limit: int | None = typer.Option(
        None, "--limit", help="Maximum index entries to list (0 = none; omitted = unlimited)"
    ),
    offset: int = typer.Option(0, "--offset", help="Skip this many index entries before listing"),
    fields: str | None = typer.Option(
        None, "--fields", help="Comma-separated JSON fields (with --index)"
    ),
    json_output: bool = typer.Option(False, "--json", help="Output results as JSON"),
    target: str | None = TargetOption,
) -> None:
    """Match functions of the binary to C runtime source files."""
    selected = select_output_fields(
        fields, ("module", "name", "file", "line", "is_asm"), json_mode=json_output
    )
    cfg = require_config(target=target, json_mode=json_output)
    offset_val, limit_val = page_window(offset, limit, json_mode=json_output)

    if not cfg.crt_sources:
        error_exit(
            "No crt_sources configured. Add entries like "
            'crt_sources.MSVCRT = "toolchain/msvc/6.0-win32/VC98/CRT/SRC" in rebrew-project.toml.',
            json_mode=json_output,
        )

    indexes = _build_indexes(cfg)
    flat_index = [entry for entries in indexes.values() for entry in entries]

    if index_only:
        total = len(flat_index)
        paged = flat_index[offset_val:]
        if limit_val is not None:
            paged = paged[:limit_val]
        truncated = page_truncated(total, offset_val, len(paged))
        if json_output:
            json_print(
                {
                    "count": total,
                    "offset": offset_val,
                    "limit": limit_val,
                    "truncated": truncated,
                    "entries": (
                        [
                            {
                                key: {
                                    "module": entry.module,
                                    "name": entry.name,
                                    "file": entry.file,
                                    "line": entry.line,
                                    "is_asm": entry.is_asm,
                                }[key]
                                for key in selected
                            }
                            for entry in paged
                        ]
                        if selected
                        else [
                            {
                                "module": entry.module,
                                "name": entry.name,
                                "file": entry.file,
                                "line": entry.line,
                                "is_asm": entry.is_asm,
                            }
                            for entry in paged
                        ]
                    ),
                }
            )
        else:
            print_truncated_if(truncated, len(paged), total, offset_val, limit_val)
            _render_index_table(paged)
        return

    if va is None and not all_funcs:
        error_exit("Provide a VA or use --all", json_mode=json_output)

    collected_annotations = collect_library_annotations(cfg)
    annotation_map = {ann.va: (source_path, ann) for source_path, ann in collected_annotations}

    matches: list[CrtMatch] = []
    if va is not None:
        va_int = parse_va(va, json_mode=json_output)
        pair = annotation_map.get(va_int)
        if pair is None:
            error_exit(f"No library binding found for VA 0x{va_int:08x}", json_mode=json_output)

        _, ann = pair
        # Same name preference as match_all: the annotated name (LIBRARY
        # header hints are already mangled; the derived symbol double-
        # underscores them and never matches the index).
        function_name = ann.name or ann.symbol
        if not function_name:
            error_exit(f"Entry at 0x{va_int:08x} has no symbol/name", json_mode=json_output)

        module_key = preset_module_key(ann.module or "")
        # Same fallback as match_all: the binding's module (e.g. "SERVER") may
        # not own an index; the library identity is decided by the name
        # match, not that module.  Try every configured library index.
        if module_key in indexes:
            index_candidates: list[tuple[str, list[CrtSourceEntry]]] = [
                (ann.module or "", indexes[module_key])
            ]
        else:
            index_candidates = list(indexes.items())

        binary_size = ann.size or _canonical_size(cfg, va_int)
        for idx_module, index in index_candidates:
            matches.extend(match_function(function_name, binary_size, idx_module, index, va=va_int))

    if all_funcs:
        all_matches = _match_annotations(cfg, collected_annotations, indexes)
        seen_keys: set[tuple[int, str, float]] = {
            (m.va, m.source.file, m.confidence) for m in matches
        }
        for m in all_matches:
            key = (m.va, m.source.file, m.confidence)
            if key not in seen_keys:
                matches.append(m)
                seen_keys.add(key)

    if fix_source:
        # Read the function store once: a get_entry per match re-reads and
        # re-hashes the whole store (the doc cache validates its fingerprint
        # by content digest).  The annotations already carry each row's
        # module, so writes go through one batch instead of a
        # set_binding_field per match (each re-read its source file to
        # resolve the module and rewrote the whole store).
        from rebrew.metadata.functions import load_metadata, set_fields_batch

        function_entries = load_metadata(cfg.metadata_dir, deepcopy=False, slim=True)
        best_by_va = best_matches_by_va(matches)

        batch: list[dict[str, Any]] = []
        updates = 0
        for match in sorted(best_by_va.values(), key=lambda m: m.va):
            if not source_auto_writable(match):
                continue
            pair = annotation_map.get(match.va)
            if pair is None:
                continue
            _source_path, ann = pair
            ref = source_ref(match.source)
            current = function_entries.get(
                (unicodedata.normalize("NFC", ann.module), match.va), {}
            ).get("source", "")
            if current == ref:
                continue
            updates += 1
            if not dry_run:
                batch.append({"module": ann.module, "va": match.va, "fields": {"source": ref}})
        if batch:
            set_fields_batch(cfg.metadata_dir, batch)

        verb = "Dry run: would update" if dry_run else "Updated"
        if not json_output:
            console.print(f"{verb} {counted(updates, 'SOURCE annotation')}")

    if json_output:
        json_print(
            {"match_count": len(matches), "matches": [_match_to_dict(match) for match in matches]}
        )
        return

    if not matches:
        console.print("No matches found.")
        return

    _render_match_table(matches)


def main_entry() -> None:
    """Run the Typer CLI application."""
    from rebrew.cli import run_standalone

    run_standalone(main)


if __name__ == "__main__":
    main_entry()
