"""formats/pe_symbols.py: name a PE's data directories as symbol records.

A PE's loader metadata names addresses the disassembly alone cannot: the entry
point, the export table, every import-address-table slot, delay-load slots, TLS
callbacks, SafeSEH handlers, ``/guard:cf`` targets, and the load config's
security cookie.

Two public entry points:

- :func:`pe_directories` dumps those structures as typed records
  (:class:`PeImport`, :class:`PeExport`).  It is the shared reader: ``rebrew
  binary pe`` reports the same records it does.
- :func:`pe_symbols` turns them into named :class:`PeSymbol` records, which
  :mod:`rebrew.symbol_addrs` folds into its splat-style export.

LIEF supplies the entry point, exports, imports, TLS callbacks, and load
configuration, including SafeSEH handlers and Control Flow Guard targets.
The delay-import reader handles VA-based descriptors directly because LIEF
0.17 interpreted those descriptor fields as RVAs.

Every reader is guarded: a directory that is present but unreadable
contributes no record and appends a note to ``PeDirectories.notes`` instead of
raising, so one malformed structure never costs the whole symbol set.

Scope: rebrew builds 32-bit PE targets, so PE32+ ``.pdata`` unwind records
(``RUNTIME_FUNCTION`` / ``UNWIND_INFO``) and the CLR (``.NET``) header are out
of scope, as is the COFF symbol table.  A PE32+ image still parses, its
delay-load name tables read as 8-byte thunks; its unwind records are ignored,
and its IAT and cookie symbols keep the 32-bit ``u32`` kind and size.

Determinism: the same image yields the same records in the same order (sorted
by address, then name).  Nothing here reads the clock or the environment.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
lazy import bisect
lazy import itertools
lazy from collections.abc import Iterable, Iterator
lazy from operator import attrgetter
lazy from pathlib import Path, PureWindowsPath
lazy from typing import Any

lazy from rebrew.formats.binary_loader import decode_binary_name, extract_bytes_at_va, load_binary
lazy from rebrew.formats.binary_model import BinaryInfo
lazy from rebrew.formats.pe_headers import PE32_PLUS_MAGIC
lazy from rebrew.utils import ascii_fold_preserve_case, ascii_slug, try_parse_int

# ---------------------------------------------------------------------------
# Named constants
# ---------------------------------------------------------------------------

#: ``PeSymbol.origin`` values, one per source directory.
ORIGIN_ENTRYPOINT = "entrypoint"
ORIGIN_EXPORT = "export"
ORIGIN_FORWARDER = "forwarder"
ORIGIN_IMPORT = "import"
ORIGIN_DELAY_IMPORT = "delay_import"
ORIGIN_TLS_CALLBACK = "tls_callback"
ORIGIN_SAFESEH = "safeseh"
ORIGIN_CFG_TARGET = "cfg_target"
ORIGIN_SECURITY_COOKIE = "security_cookie"

#: ``PeSymbol.kind`` values, named the way splat's ``symbol_addrs`` types are.
KIND_FUNC = "func"
KIND_U32 = "u32"
KIND_FORWARDER = "forwarder"

#: Bytes of one IAT slot (a 32-bit image's pointer).
_SLOT_SIZE = 4

#: ``IMAGE_DELAYLOAD_DESCRIPTOR`` is eight dwords; ``dlattrRva`` (bit 0) in the
#: ``Attributes`` word says whether its fields are RVAs or VAs.
_DELAY_DESCRIPTOR_SIZE = 32
_DELAY_ATTR_RVA = 0x1
_DELAY_DESCRIPTOR = struct.Struct("<II4xII").unpack_from

#: Cap on entries read from one directory (large system ``/guard:cf`` tables
#: reach tens of thousands), so a corrupt count cannot force an unbounded read.
_MAX_TABLE_ENTRIES = 65536

#: Bytes of one import name-table entry in a PE32+ image (``IMAGE_THUNK_DATA64``).
_PE32_PLUS_THUNK_SIZE = 8

#: Low 31 bits of a name-table entry: the hint/name RVA.  The entry's top bit
#: (bit 31, or bit 63 in a PE32+ image) says it is an ordinal instead.
_IMPORT_NAME_MASK = 0x7FFFFFFF

#: Cap on a hint/name or DLL-name string read.  The hint/name length byte is a
#: WORD, but a real entry is far shorter; the cap only bounds a corrupt one.
_MAX_NAME_BYTES = 512

#: Characters kept in a symbol name; anything else becomes ``_`` so the name is
#: a valid GAS/m2c label.
_LABEL_SAFE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
_LABEL_TRANS = {code: "_" for code in range(128) if chr(code) not in _LABEL_SAFE}


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PeImport:
    """One imported slot.

    ``va`` is the absolute address of the slot (the IAT entry, or the
    delay-load IAT entry).  ``name`` is empty for an ordinal-only import, where
    ``ordinal`` carries the ordinal instead.
    """

    dll: str
    name: str
    ordinal: int | None
    va: int


@dataclass(frozen=True, slots=True)
class PeExport:
    """One exported symbol.

    A forwarded export has no address in this image: ``va`` is ``None`` and
    ``forwarder`` names the ``DLL.Function`` it forwards to.
    """

    name: str
    ordinal: int | None
    va: int | None
    forwarder: str | None = None


@dataclass(frozen=True, slots=True)
class PeDirectories:
    """Everything the PE data directories of one image state.

    ``notes`` is the module's note channel: a directory that is present but
    unreadable contributes no records and one note here, never an exception.
    """

    entrypoint: int | None = None
    exports: tuple[PeExport, ...] = ()
    imports: tuple[PeImport, ...] = ()
    delay_imports: tuple[PeImport, ...] = ()
    tls_callbacks: tuple[int, ...] = ()
    safe_seh_handlers: tuple[int, ...] = ()
    cfg_targets: tuple[int, ...] = ()
    security_cookie: int | None = None
    notes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PeSymbol:
    """One symbol named from a PE data directory.

    ``va`` is absolute, or ``None`` for a forwarded export (which lives in
    another module; ``forwarder`` names its target).  ``kind`` is the splat
    symbol type.  ``size`` is the known byte size, or ``None`` when the
    structure does not state one.  ``detail`` is the short provenance note the
    ``symbol_addrs`` writer appends to the symbol's trailing comment.
    """

    va: int | None
    name: str
    kind: str
    origin: str
    size: int | None = None
    forwarder: str | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class PeSymbolTable:
    """The symbols one image yields plus the notes explaining what was skipped."""

    symbols: tuple[PeSymbol, ...] = field(default_factory=tuple)
    notes: tuple[str, ...] = field(default_factory=tuple)


# ---------------------------------------------------------------------------
# Section math and pointer resolution
# ---------------------------------------------------------------------------


def _merged_span_ends(spans: list[tuple[int, int]]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    """Non-overlapping ``[start, end)`` spans sorted by start for bisect probes.

    Overlapping and abutting sections collapse so a single bisect answers
    membership. SafeSEH / ``/guard:cf`` tables probe once per entry (up to
    :data:`_MAX_TABLE_ENTRIES`), so linear scans over the section list dominate.
    """
    if not spans:
        return (), ()
    ordered = sorted(spans)
    starts: list[int] = []
    ends: list[int] = []
    cur_start, cur_end = ordered[0]
    for start, end in ordered[1:]:
        if start <= cur_end:
            cur_end = max(cur_end, end)
            continue
        starts.append(cur_start)
        ends.append(cur_end)
        cur_start, cur_end = start, end
    starts.append(cur_start)
    ends.append(cur_end)
    return tuple(starts), tuple(ends)


def _inside(starts: tuple[int, ...], ends: tuple[int, ...], va: int) -> bool:
    """Whether *va* falls inside one of the merged section spans."""
    index = bisect.bisect_right(starts, va) - 1
    return index >= 0 and va < ends[index]


def _image_contains(image: Any, va: int) -> bool:
    """Whether *va* falls inside *image*'s section spans.

    Real :class:`_Image` instances expose merged ``span_starts`` /
    ``span_ends`` for O(log n) probes. Test doubles may still supply a
    linear ``spans`` list of ``(start, end)`` pairs.
    """
    starts = getattr(image, "span_starts", None)
    if starts is not None:
        return _inside(starts, image.span_ends, va)
    return any(start <= va < end for start, end in image.spans)


class _Image:
    """A parsed PE's section spans and image base, for pointer resolution."""

    def __init__(
        self,
        info: BinaryInfo | None,
        image_base: int,
        thunk_size: int,
        *,
        sections: Iterable[Any] | None = None,
        path: Path | None = None,
    ) -> None:
        self.image_base = image_base
        self.thunk_size = thunk_size
        # File-content spans for pointer resolution span raw bytes too;
        # distinct from the mapped extent (``size or raw_size``).
        # Merged once: every delay-import slot and CFG/SafeSEH VA probes these.
        if info is not None:
            raw_spans = [
                (sec.va, sec.va + max(sec.size, sec.raw_size))
                for sec in info.sections.values()
                if max(sec.size, sec.raw_size) > 0
            ]
        elif sections is not None:
            raw_spans = []
            for sec in sections:
                va = _int_or_none(getattr(sec, "virtual_address", None))
                vsize = _int_or_none(getattr(sec, "virtual_size", None)) or 0
                raw_size = _int_or_none(getattr(sec, "sizeof_raw_data", None)) or 0
                extent = max(vsize, raw_size)
                if va is not None and extent > 0:
                    start = image_base + va
                    raw_spans.append((start, start + extent))
        else:
            raw_spans = []
        self.span_starts, self.span_ends = _merged_span_ends(raw_spans)
        self._info = info
        self._path = path

    def resolve(self, value: int | None) -> int | None:
        """Canonical absolute VA for a pointer stored in a PE structure."""
        if not value:
            return None
        rva_reading = self.image_base + value
        if _image_contains(self, rva_reading):
            return rva_reading
        if _image_contains(self, value):
            return value
        return None

    def read(self, va: int, size: int) -> bytes:
        """File bytes at *va*, empty when the address is unmapped."""
        if size <= 0:
            return b""
        if self._info is None:
            if self._path is None:
                return b""
            self._info = load_binary(self._path)
        return extract_bytes_at_va(self._info, va, size, trim_padding=False) or b""


# ---------------------------------------------------------------------------
# Byte-level directory readers
# ---------------------------------------------------------------------------


def _read_delay_imports(image: _Image, directory_rva: int) -> tuple[list[PeImport], list[str]]:
    """Delay-import slots from the delay-load directory at *directory_rva*.

    The descriptor's fields are RVAs when ``Attributes`` sets ``dlattrRva`` and
    VAs otherwise.  LIEF 0.17 reads them as RVAs unconditionally, so every
    MSVC ``__delayLoadHelper2`` descriptor (which leaves ``Attributes`` 0 and
    stores VAs) parses as garbage there.  Each slot's name table is the
    ordinary import name table, where a high-bit entry is an ordinal.
    """
    notes: list[str] = []
    records: list[PeImport] = []
    base_va = image.image_base + directory_rva
    for index in range(_MAX_TABLE_ENTRIES):
        descriptor = image.read(base_va + index * _DELAY_DESCRIPTOR_SIZE, _DELAY_DESCRIPTOR_SIZE)
        if len(descriptor) < _DELAY_DESCRIPTOR_SIZE:
            break
        attributes, name_field, iat_field, int_field = _DELAY_DESCRIPTOR(descriptor)
        if not any((attributes, name_field, iat_field, int_field)):
            break
        rva_based = bool(attributes & _DELAY_ATTR_RVA)
        module = PureWindowsPath(_read_c_string(image, name_field, rva_based)).name
        iat_va = _resolve_field(image, iat_field, rva_based)
        int_va = _resolve_field(image, int_field, rva_based)
        if not module or iat_va is None or int_va is None:
            notes.append(
                f"delay-import descriptor {index} is unreadable "
                f"(dll={module or '?'}, iat={iat_field:#x}, names={int_field:#x})"
            )
        else:
            for record in _delay_slots(image, module, iat_va, int_va):
                # One directory budget prevents repeated DLL tables multiplying work.
                if len(records) >= _MAX_TABLE_ENTRIES:
                    notes.append(f"delay-import directory capped at {_MAX_TABLE_ENTRIES} slots")
                    return records, notes
                records.append(record)
    else:
        # Exhausted the shared table cap without a null terminator, same
        # corrupt-count defence _read_rva_array / _iter_name_table use.
        notes.append(
            f"delay-import directory capped at {_MAX_TABLE_ENTRIES} descriptors "
            "(missing null terminator)"
        )
    return records, notes


def _delay_slots(image: _Image, module: str, iat_va: int, int_va: int) -> Iterator[PeImport]:
    """One record per delay-import slot named by the *int_va* name table.

    The name table's entries follow the descriptor's own encoding, so each is
    resolved through the section table rather than assumed to be one form.
    """
    ordinal_flag = 1 << (image.thunk_size * 8 - 1)
    for slot, entry in enumerate(_iter_name_table(image, int_va)):
        va = iat_va + slot * image.thunk_size
        if not _image_contains(image, va):
            break
        if entry & ordinal_flag:
            yield PeImport(dll=module, name="", ordinal=entry & 0xFFFF, va=va)
            continue
        entry_va = image.resolve(entry & _IMPORT_NAME_MASK)
        name = _read_hint_name(image, entry_va) if entry_va is not None else ""
        if not name:
            break
        yield PeImport(dll=module, name=name, ordinal=None, va=va)


def _iter_name_table(image: _Image, table_va: int) -> Iterator[int]:
    """Yield name entries of the image's thunk size, including one beyond the caller's slot limit."""
    size = image.thunk_size
    for index in range(_MAX_TABLE_ENTRIES + 1):
        raw = image.read(table_va + index * size, size)
        if len(raw) < size:
            return
        entry = int.from_bytes(raw, "little")
        if entry == 0:
            return
        yield entry


def _read_hint_name(image: _Image, entry_va: int) -> str:
    """The name of a hint/name table entry (a WORD hint then the name).

    The name is raw bytes in the toolchain's codepage, so it goes through
    :func:`decode_binary_name`: decoding as ASCII with ``errors="replace"``
    turned a CP1252 ``Caf\\xe9`` into ``Caf\\ufffd``, a name that then matches
    nothing in the source or the metadata that names it.
    """
    raw = image.read(entry_va, _MAX_NAME_BYTES)
    if len(raw) < 3:
        return ""
    terminator = raw.find(b"\x00", 2)
    body = raw[2:] if terminator < 0 else raw[2:terminator]
    return decode_binary_name(body)


def _read_c_string(image: _Image, field: int, rva_based: bool) -> str:
    """A name string at a descriptor field, empty when unmapped."""
    va = _resolve_field(image, field, rva_based)
    if va is None:
        return ""
    return decode_binary_name(image.read(va, _MAX_NAME_BYTES).split(b"\x00")[0])


def _resolve_field(image: _Image, field: int, rva_based: bool) -> int | None:
    """Resolve a descriptor field, honoring the descriptor's ``dlattrRva`` bit."""
    if not field:
        return None
    return image.image_base + field if rva_based else image.resolve(field)


def _read_load_config_table(
    image: _Image, label: str, table: int | None, count: int | None, rvas: Iterable[int]
) -> tuple[list[int], list[str]]:
    """Resolve and validate a load-config VA table, returning ``(entries, notes)``."""
    if not count:
        return [], []
    table_va = image.resolve(table)
    if table_va is None:
        return [], [f"{label} address ({_pointer_text(table)}) is not mapped"]
    base = image.image_base
    starts = getattr(image, "span_starts", None)
    if starts is not None:
        ends = image.span_ends
        bisect_right = bisect.bisect_right
        entries: list[int] = []
        entries_append = entries.append
        for rva in rvas:
            va = base + rva
            idx = bisect_right(starts, va) - 1
            if idx >= 0 and va < ends[idx]:
                entries_append(va)
    else:
        entries = [va for rva in rvas if _image_contains(image, va := base + rva)]
    if len(entries) < count:
        return entries, [
            f"{label} at {table_va:#010x} is unreadable ({len(entries)} of {count} entries read)"
        ]
    return entries, []


def _read_safe_seh_entries(
    image: _Image, config: Any, table: int | None, count: int | None
) -> tuple[list[int], list[str]]:
    """Handler VAs from the load config's SafeSEH table via LIEF 1.0."""
    raw_rvas = itertools.islice(getattr(config, "seh_functions", ()), _MAX_TABLE_ENTRIES)
    # Same as /guard:cf: bare int() truncates a non-integral float RVA
    # (12.9 → 12) and turns True into 1; skip unusable entries instead.
    rvas = (rva for raw in raw_rvas if (rva := _int_or_none(raw)) is not None)
    return _read_load_config_table(image, "SafeSEH handler table", table, count, rvas)


def _read_cfg_targets(
    image: _Image, config: Any, table: int | None, count: int | None
) -> tuple[list[int], list[str]]:
    """Target VAs from the load config's ``/guard:cf`` function table via LIEF 1.0."""
    raw_funcs = itertools.islice(getattr(config, "guard_cf_functions", ()), _MAX_TABLE_ENTRIES)
    rvas = (rva for fn in raw_funcs if (rva := _int_or_none(getattr(fn, "rva", None))) is not None)
    return _read_load_config_table(image, "/guard:cf target table", table, count, rvas)


def _pointer_text(value: int | None) -> str:
    """A pointer field for a note: its hex value, or ``none``."""
    return f"{value:#x}" if value else "none"


# ---------------------------------------------------------------------------
# LIEF-backed readers
# ---------------------------------------------------------------------------


def _read_exports(pe: Any, image_base: int) -> tuple[list[PeExport], list[str]]:
    """Export records, code and forwarded alike."""
    table = export_table(pe)
    if table is None:
        return [], []
    exports: list[PeExport] = []
    for entry in as_list(table, "entries"):
        original = str(getattr(entry, "name", "") or "")
        ordinal = _int_or_none(getattr(entry, "ordinal", None))
        name = original or (f"export_{ordinal}" if ordinal is not None else "")
        if not name:
            continue
        if getattr(entry, "is_forwarded", False):
            exports.append(
                PeExport(name=name, ordinal=ordinal, va=None, forwarder=forwarder_target(entry))
            )
            continue
        address = _int_or_none(getattr(entry, "address", None))
        if address is None:
            continue
        exports.append(PeExport(name=name, ordinal=ordinal, va=image_base + address))
    return exports, []


def export_table(pe: Any) -> Any | None:
    """The PE export table, or ``None`` when LIEF cannot expose one."""
    get_export = getattr(pe, "get_export", None)
    if get_export is None:
        return None
    try:
        return get_export()
    except AttributeError, TypeError, ValueError, RuntimeError:
        return None


def forwarder_target(entry: Any) -> str | None:
    """The ``DLL.Function`` an export forwards to, or ``None``."""
    info = getattr(entry, "forward_information", None)
    if info is None:
        return None
    library = getattr(info, "library", None)
    function = getattr(info, "function", None)
    if isinstance(library, str) and isinstance(function, str) and library and function:
        return f"{library}.{function}"
    return None


def _read_tls_callbacks(pe: Any) -> tuple[list[int], list[str]]:
    """Absolute VAs of the TLS callbacks, plus notes on unreadable ones.

    LIEF already resolves the callback array to absolute VAs.  The TLS
    *directory* being present is not enough: a linker may leave
    ``AddressOfCallbacks`` pointing outside the image, which yields no
    callbacks and one note.
    """
    tls = getattr(pe, "tls", None)
    if tls is None:
        return [], []
    callbacks = [_int_or_none(va) for va in as_list(tls, "callbacks")]
    resolved = [va for va in callbacks if va is not None]
    if resolved:
        return resolved, []
    pointer = _int_or_none(getattr(tls, "addressof_callbacks", None))
    if pointer:
        return [], [f"TLS callback array at {pointer:#010x} yields no callbacks"]
    return [], []


def _read_imports_from_pe(pe: Any, image_base: int) -> list[PeImport]:
    """The image's import table as records (absolute slot VAs), from an already-parsed LIEF PE."""
    records: list[PeImport] = []
    for imp in as_list(pe, "imports"):
        dll = PureWindowsPath(decode_binary_name(getattr(imp, "name", "") or "")).name
        for entry in as_list(imp, "entries"):
            iat_rva = _int_or_none(getattr(entry, "iat_address", None)) or 0
            if not iat_rva:
                continue
            va = image_base + iat_rva
            is_ord = bool(getattr(entry, "is_ordinal", False))
            if is_ord:
                ordinal = _int_or_none(getattr(entry, "ordinal", None))
                records.append(PeImport(dll=dll, name="", ordinal=ordinal, va=va))
            else:
                name = decode_binary_name(getattr(entry, "name", "") or "")
                records.append(PeImport(dll=dll, name=name, ordinal=None, va=va))
    return records


def _read_load_config(image: _Image, pe: Any) -> tuple[list[int], list[int], int | None, list[str]]:
    """SafeSEH handlers, CFG targets, and the security cookie from the load config."""
    config = getattr(pe, "load_configuration", None)
    if config is None:
        return [], [], None, []
    handlers, handler_notes = _read_safe_seh_entries(
        image,
        config,
        _int_or_none(getattr(config, "se_handler_table", None)),
        _int_or_none(getattr(config, "se_handler_count", None)),
    )
    targets, target_notes = _read_cfg_targets(
        image,
        config,
        _int_or_none(getattr(config, "guard_cf_function_table", None)),
        _int_or_none(getattr(config, "guard_cf_function_count", None)),
    )
    cookie = image.resolve(_int_or_none(getattr(config, "security_cookie", None)))
    return handlers, targets, cookie, handler_notes + target_notes


# ---------------------------------------------------------------------------
# Public readers
# ---------------------------------------------------------------------------


def pe_directories(path: str | Path, *, pe: Any | None = None) -> PeDirectories:
    """The PE data directories of the image at *path*, as typed records.

    Never raises for a missing, non-PE, or malformed image: those return an
    empty ``PeDirectories`` whose notes say why.  This is the reader
    ``rebrew binary pe`` reports, and :func:`pe_symbols` names it.
    """
    target = Path(path)
    if not target.exists():
        return PeDirectories(notes=(f"binary not found: {target}",))
    if pe is None:
        from rebrew.formats.binary_loader import lief

        try:
            is_pe = lief.is_pe(str(target))
        except (OSError, ValueError, RuntimeError) as exc:
            return PeDirectories(notes=(f"cannot identify {target.name}: {exc}",))
        if not is_pe:
            return PeDirectories(notes=(f"not a PE image: {target.name}",))
        try:
            parser_cfg = lief.PE.ParserConfig()
            parser_cfg.parse_exports = True
            parser_cfg.parse_imports = True
            parser_cfg.parse_rsrc = False
            parser_cfg.parse_reloc = False
            parser_cfg.parse_signature = False
            parser_cfg.parse_exceptions = False
            parser_cfg.parse_arm64x_binary = False
            pe = lief.PE.parse(str(target), parser_cfg)
        except (OSError, ValueError, RuntimeError) as exc:
            return PeDirectories(notes=(f"cannot parse {target.name}: {exc}",))
        if pe is None:
            return PeDirectories(notes=(f"cannot parse {target.name}",))

    optional_header = getattr(pe, "optional_header", None)
    image_base = _int_or_none(getattr(optional_header, "imagebase", 0)) or 0
    pe32_plus = _int_or_none(getattr(optional_header, "magic", None)) == PE32_PLUS_MAGIC
    # Build section spans directly from the already-parsed LIEF PE; only call
    # load_binary lazily inside _Image.read when a delay-import directory is present.
    image = _Image(
        None,
        image_base,
        _PE32_PLUS_THUNK_SIZE if pe32_plus else _SLOT_SIZE,
        sections=as_list(pe, "sections"),
        path=target,
    )

    exports, export_notes = _read_exports(pe, image_base)
    callbacks, callback_notes = _read_tls_callbacks(pe)
    handlers, targets, cookie, config_notes = _read_load_config(image, pe)

    delay_records: list[PeImport] = []
    delay_notes: list[str] = []
    for directory in as_list(pe, "data_directories"):
        if str(getattr(directory, "type", "")).endswith("DELAY_IMPORT_DESCRIPTOR"):
            rva = _int_or_none(getattr(directory, "rva", None))
            if rva:
                try:
                    delay_records, delay_notes = _read_delay_imports(image, rva)
                except (OSError, ValueError, KeyError) as exc:
                    delay_notes = [f"cannot load {target.name}: {exc}"]
            break

    entry_rva = _int_or_none(getattr(optional_header, "addressof_entrypoint", None))
    entrypoint = image_base + entry_rva if entry_rva else None

    notes = list(dict.fromkeys(export_notes + callback_notes + delay_notes + config_notes))
    return PeDirectories(
        entrypoint=entrypoint,
        exports=tuple(exports),
        imports=tuple(_read_imports_from_pe(pe, image_base)),
        delay_imports=tuple(delay_records),
        tls_callbacks=tuple(callbacks),
        safe_seh_handlers=tuple(handlers),
        cfg_targets=tuple(targets),
        security_cookie=cookie,
        notes=tuple(notes),
    )


# ---------------------------------------------------------------------------
# Symbol naming
# ---------------------------------------------------------------------------

_DLL_TOKEN_CACHE: dict[str, str] = {}
_DLL_TOKEN_CACHE_MAX = 256


def _sanitize_identifier(text: str) -> str:
    """*text* as a GAS/m2c-safe label.

    Characters outside ``[A-Za-z0-9_]`` become ``_`` and a leading digit gains
    a ``_`` prefix (a label may not start with one).  An empty result becomes
    ``sym`` so a name is never the empty string.

    Import *names* (the part after the DLL stem) keep their case, so the fold
    applied to the DLL token in :func:`iat_symbol_name` does not live here:
    non-ASCII is folded through
    :func:`rebrew.utils.ascii_fold_preserve_case` (NFKD, then drop
    non-ASCII), so the NFC ``café`` and the NFD ``cafe\\u0301`` spellings of
    one name land as ``Cafe`` without lower-casing ASCII import names such
    as ``Sleep``.  The fold keeps the base letter of ``é``; the plain
    substitution below would delete it (``caf_``).
    """
    if text.isascii():
        if text.isidentifier():
            return text
        folded = text
    else:
        folded = ascii_fold_preserve_case(text)
    sanitized = folded.translate(_LABEL_TRANS)
    if not sanitized:
        return "sym"
    if "0" <= sanitized[0] <= "9":
        return "_" + sanitized
    return sanitized


def _dll_token(dll: str) -> str:
    """Normalized DLL stem for :func:`iat_symbol_name`, cached across imports."""
    cached = _DLL_TOKEN_CACHE.get(dll)
    if cached is not None:
        return cached
    token = PureWindowsPath(dll).name
    if "." in token:
        token = token.rsplit(".", 1)[0]
    token = token.lower() if token.isascii() else ascii_slug(token).lower()
    token = _sanitize_identifier(token)
    if len(_DLL_TOKEN_CACHE) >= _DLL_TOKEN_CACHE_MAX:
        _DLL_TOKEN_CACHE.clear()
    _DLL_TOKEN_CACHE[dll] = token
    return token


def iat_symbol_name(dll: str, name: str, ordinal: int | None) -> str:
    """Symbol name for one import IAT slot: ``__imp_<dll>_<name>``.

    The DLL token loses its directory, extension and case, matching how the
    MSVC linker writes ``__imp_`` symbols.  An ordinal-only import (MFC imports
    by ordinal almost exclusively) is named ``__imp_<dll>_ord<N>`` because it
    has no name to use.
    """
    token = _dll_token(dll)
    if ordinal is not None:
        return f"__imp_{token}_ord{ordinal}"
    if name:
        return f"__imp_{token}_{_sanitize_identifier(name)}"
    return f"__imp_{token}"


def delay_import_symbol_name(dll: str, name: str, ordinal: int | None) -> str:
    """Symbol name for one delay-load slot: ``__dimp_<dll>_<name>``.

    A distinct ``__dimp_`` prefix keeps a delay-load slot from colliding with a
    same-named static ``__imp_`` slot in a binary that uses both.
    """
    return "__dimp_" + iat_symbol_name(dll, name, ordinal).removeprefix("__imp_")


def pe_symbols(path: str | Path) -> PeSymbolTable:
    """Named symbols for the PE data directories of the image at *path*.

    Never raises for a missing, non-PE, or malformed image: those return an
    empty table whose notes say why.  The record set is deterministic (sorted
    by address, then name, then origin).
    """
    directories = pe_directories(path)
    symbols: list[PeSymbol] = []
    forwarders: list[PeSymbol] = []

    if directories.entrypoint is not None:
        symbols.append(PeSymbol(directories.entrypoint, "entrypoint", KIND_FUNC, ORIGIN_ENTRYPOINT))
    for export in directories.exports:
        sanitized = _sanitize_identifier(export.name)
        is_fwd = export.va is None
        bucket = forwarders if is_fwd else symbols
        bucket.append(
            PeSymbol(
                va=export.va,
                name=sanitized,
                kind=KIND_FORWARDER if is_fwd else KIND_FUNC,
                origin=ORIGIN_FORWARDER if is_fwd else ORIGIN_EXPORT,
                forwarder=export.forwarder if is_fwd else "",
                detail=export.name if export.name != sanitized else "",
            )
        )
    for records, namer, origin, prefix in (
        (directories.imports, iat_symbol_name, ORIGIN_IMPORT, "import from"),
        (
            directories.delay_imports,
            delay_import_symbol_name,
            ORIGIN_DELAY_IMPORT,
            "delay-loaded import from",
        ),
    ):
        details: dict[str, str] = {}
        for record in records:
            dll = record.dll
            detail = details.get(dll)
            if detail is None:
                detail = details[dll] = f"{prefix} {dll}"
            symbols.append(
                PeSymbol(
                    record.va,
                    namer(dll, record.name, record.ordinal),
                    KIND_U32,
                    origin,
                    size=_SLOT_SIZE,
                    detail=detail,
                )
            )
    for vas, prefix, origin in (
        (directories.tls_callbacks, "tls_callback", ORIGIN_TLS_CALLBACK),
        (directories.safe_seh_handlers, "safeseh", ORIGIN_SAFESEH),
        (directories.cfg_targets, "cfg_target", ORIGIN_CFG_TARGET),
    ):
        for index, va in enumerate(vas):
            symbols.append(PeSymbol(va=va, name=f"{prefix}_{index}", kind=KIND_FUNC, origin=origin))
    if directories.security_cookie is not None:
        symbols.append(
            PeSymbol(
                directories.security_cookie,
                "security_cookie",
                KIND_U32,
                ORIGIN_SECURITY_COOKIE,
                size=_SLOT_SIZE,
            )
        )

    symbols.sort(key=attrgetter("va", "name", "origin"))
    forwarders.sort(key=attrgetter("name", "origin"))
    symbols.extend(forwarders)
    return PeSymbolTable(tuple(symbols), directories.notes)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def as_list(obj: Any, attr: str) -> list[Any]:
    """``obj.attr`` as a list, or ``[]`` when missing or not iterable."""
    try:
        value = getattr(obj, attr, None)
    except AttributeError, TypeError, ValueError, RuntimeError:
        return []
    if value is None:
        return []
    try:
        return list(value)
    except TypeError:
        return []


def _int_or_none(value: Any) -> int | None:
    """*value* as an int, or ``None`` when it is not integer-like.

    Delegates to :func:`rebrew.utils.try_parse_int` so the bool/float/str
    rules cannot drift from the shared parse: bools and non-integral or
    past-``2**53`` floats are rejected instead of inventing an RVA/size.
    LIEF enum fields (``optional_header.magic``) fall back to ``int()``:
    an ``IntEnum`` formats its name, not its number, through
    ``try_parse_int``'s string path, so unwrapping ``.value`` first
    recovers the numeric field the old local copy read via ``int()``.
    """
    if type(value) is int:
        return value
    parsed = try_parse_int(value)
    if parsed is not None:
        return parsed
    inner = getattr(value, "value", None)
    return try_parse_int(inner) if inner is not None and inner is not value else None
