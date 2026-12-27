"""formats/import_table.py — Import-table parsing and import-stub detection.

Parses an import table via LIEF (a PE's DLL name → API name → IAT slot VA, or
an ELF's DT_NEEDED libraries and undefined dynamic symbols) and detects the
classic MSVC import stubs in ``.text``: ``jmp [iat]`` sequences (``FF 25``,
an absolute slot VA on PE32 and a RIP-relative displacement on PE32+).
Library layer under the ``rebrew binary imports list`` command
(:mod:`rebrew.binary.imports`) and every analysis pass that names imported APIs.
"""

from __future__ import annotations

import logging
import struct
import threading
lazy import hashlib
lazy import importlib.metadata
lazy import io
lazy import os
lazy from pathlib import Path
lazy from typing import Any

lazy import msgspec

lazy from rebrew.formats.binary_loader import (
    capstone_config_for,
    capstone_handle,
    lief,
    persistent_pe_caches,
)
lazy from rebrew.utils import (
    atomic_write_bytes,
    counted,
    resolved_path,
    try_parse_int,
    xdg_cache_home,
)

log = logging.getLogger(__name__)

#: Bytes of an import thunk, ``FF 25`` and its 32-bit operand: the whole stub.
IMPORT_THUNK_SIZE = 6

#: Bytes of a direct ``call rel32`` (``E8`` and its displacement).
_CALL_SIZE = 5

#: Bytes that may end the code before a stub: int3 and nop padding, ``ret``.
_STUB_PRECEDERS = frozenset({0xCC, 0x90, 0xC3})

#: Parsed import tables by file identity. A run has one target; the bound
#: guards long-lived processes walking many images.
_IMPORTS_CACHE_MAX = 8
_imports_cache: dict[str, list[dict[str, Any]]] = {}
_imports_lock = threading.Lock()


def parse_imports(binary_path: Path) -> list[dict[str, Any]]:
    """Parse the import table of *binary_path* — the PE import table or the
    ELF dynamic imports via LIEF, or the 16-bit NE module/name imports via the
    native NE loader.

    Returns a list of ``{"dll": str, "name": str, "iat_va": int, "ordinal":
    int | None, "hint_name_rva": int | None}`` records, one per imported API
    (``name`` is ``ordinal_<N>`` and ``ordinal`` is N for a PE import by ordinal), or one
    per referenced module with an empty ``name`` when a 16-bit NE carries no
    classic import table, or for an ELF's DT_NEEDED library entries, which
    precede its symbols.  ``iat_va`` is 0 for NE imports (Win16 uses
    per-segment thunks, not an IAT).  Empty list for unrecognized files or
    parse failures; :func:`read_imports` tells those apart.

    ``hint_name_rva`` is the PE named import's hint/name entry RVA, not its
    IAT slot or the hint value. It is None for ordinal imports and non-PE
    records. Physical hint/name order does not establish linker load order.

    Memoized per ``(resolved path, mtime_ns, size, ino, ctime_ns)`` (bounded
    dict + lock, mirroring ``rebrew.formats.binary_loader.iat_slot_vas``): one
    run parses the target from the report, the binary gate, the
    decompiler dossier and the toolchain detector, and each miss re-ran a full
    LIEF parse of the same multi-megabyte image.  A rebuild at the same path
    invalidates via mtime/size/inode, and change time catches an in-place
    rewrite whose mtime was restored.  The caller gets fresh dicts, so a
    consumer that annotates a record cannot poison the cache.
    """
    records = read_imports(binary_path)
    return [] if records is None else records


def read_imports(binary_path: Path) -> list[dict[str, Any]] | None:
    """:func:`parse_imports`, but ``None`` when the import table could not be read."""
    key = _cache_key(binary_path)
    if key is not None:
        with _imports_lock:
            cached = _imports_cache.get(key)
            if cached is not None:
                _imports_cache[key] = _imports_cache.pop(key)
                return [dict(record) for record in cached]
    stored = _stored_imports_key(binary_path) if persistent_pe_caches() else None
    records = _read_stored_imports(*stored[:2]) if stored is not None else None
    if records is None and stored is not None:
        # Parse the bytes the key hashed, so a rewrite during the read cannot
        # store another image's table under this digest.
        entry, stored_key, image = stored
        records = _parse_imports(binary_path, image=image)
        if records is not None:
            _store_imports(entry, stored_key, records)
    elif records is None:
        records = _parse_imports(binary_path)
    if key is not None and records is not None:
        with _imports_lock:
            _imports_cache[key] = [dict(record) for record in records]
            if len(_imports_cache) > _IMPORTS_CACHE_MAX:
                _imports_cache.pop(next(iter(_imports_cache)))
    return records


def _cache_key(binary_path: Path) -> str | None:
    """Identity of *binary_path* for the import memo, or None if unstattable.

    Change time is part of the identity: an in-place rewrite that restores
    the old mtime keeps the inode and size, and the cached import table would
    then describe bytes the image no longer has.  Inside the racily-clean
    window the stat identity cannot tell a same-size rewrite apart, so the
    content hash joins the key (the ``binary_fingerprint`` rule): a digest
    minted fresh differs from its aged form, which is a miss, never a
    wrong hit.
    """
    try:
        st = binary_path.stat()
    except OSError:
        return None
    from rebrew.utils import is_racy_stat, resolved_path, sha256_file

    key = f"{resolved_path(binary_path)}:{st.st_mtime_ns}:{st.st_size}:{st.st_ino}:{st.st_ctime_ns}"

    if is_racy_stat(st.st_mtime_ns):
        try:
            key += f":{sha256_file(binary_path)}"
        except OSError as exc:
            # No hash suffix would read exactly like an aged key, so a
            # same-tick rewrite could hit the cached import table for
            # other bytes. The marker keeps the key distinct.
            log.debug("import-table cache key: cannot hash %s: %s", binary_path, exc)
            key += ":unreadable"
    return key


# ---------------------------------------------------------------------------
# Persistent PE import tables
# ---------------------------------------------------------------------------

#: Entry size bound, as for the PE layout cache; a larger table is not stored.
_STORED_IMPORTS_LIMIT = 1 << 20
_RECORD_KEYS = frozenset({"dll", "name", "iat_va", "ordinal", "hint_name_rva"})
_source_digest: str | None = None
_source_digest_lock = threading.Lock()


def _source_identity() -> str:
    """Digest of this module's source: a development install keeps one release."""
    global _source_digest
    with _source_digest_lock:
        if _source_digest is None:
            _source_digest = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        return _source_digest


def _stored_imports_key(binary_path: Path) -> tuple[Path, list[str], bytes] | None:
    """Cache entry, key and image bytes for *binary_path*'s import table, or None.

    None for anything but a PE (``MZ``, not NE) image or an unusable cache
    home. The key holds the image's SHA-256, the LIEF and Rebrew versions and
    this module's source, so a changed image, parser or extractor misses.
    """
    try:
        with binary_path.open("rb") as stream:
            image = stream.read()
        cache_home = xdg_cache_home()
    except OSError:
        return None
    lfanew = int.from_bytes(image[0x3C:0x40], "little") if len(image) >= 0x40 else 0
    if image[:2] != b"MZ" or (lfanew and image[lfanew : lfanew + 2] == b"NE"):
        return None
    try:
        lief_version = importlib.metadata.version("lief")
    except importlib.metadata.PackageNotFoundError:
        return None
    from rebrew import __version__

    name = hashlib.sha256(os.fsencode(resolved_path(binary_path))).hexdigest() + ".cache"
    entry = cache_home / "rebrew" / "pe-imports" / name
    sha = hashlib.sha256(image).hexdigest()
    return entry, [sha, lief_version, __version__, _source_identity()], image


def _read_stored_imports(entry: Path, key: list[str]) -> list[dict[str, Any]] | None:
    """Records from a complete, checksummed entry for *key*, else None."""
    try:
        with entry.open("rb") as stream:
            blob = stream.read(_STORED_IMPORTS_LIMIT + 1)
        checksum, payload = blob[:32], blob[32:]
        if len(blob) > _STORED_IMPORTS_LIMIT or checksum != hashlib.sha256(payload).digest():
            return None
        stored_key, records = msgspec.json.decode(payload)
    except OSError, ValueError, TypeError, msgspec.DecodeError:
        return None
    if stored_key != key or not isinstance(records, list):
        return None
    for record in records:
        if (
            not isinstance(record, dict)
            or record.keys() != _RECORD_KEYS
            or not isinstance(record["dll"], str)
            or not isinstance(record["name"], str)
            or type(record["iat_va"]) is not int
            or not (record["ordinal"] is None or type(record["ordinal"]) is int)
            or not (record["hint_name_rva"] is None or type(record["hint_name_rva"]) is int)
        ):
            return None
    return records


def _store_imports(entry: Path, key: list[str], records: list[dict[str, Any]]) -> None:
    """Write *records*, parsed from the bytes *key* hashes, to *entry*."""
    payload = msgspec.json.encode([key, records])
    if len(payload) + 32 <= _STORED_IMPORTS_LIMIT:
        try:
            atomic_write_bytes(
                entry, hashlib.sha256(payload).digest() + payload, mode=0o600, durable=False
            )
        except OSError as exc:
            log.debug("import-table cache: cannot write %s: %s", entry, exc)


_pe_imports_cfg: Any = None
_elf_imports_cfg: Any = None
_elf_dyn_only_cfg: Any = None


def _parse_pe_for_imports(path_str: str | io.BytesIO) -> Any:
    """Parse only the PE headers and import table (skip exports/relocs/rsrc/sig)."""
    global _pe_imports_cfg
    if _pe_imports_cfg is None:
        cfg = lief.PE.ParserConfig()
        cfg.parse_imports = True
        cfg.parse_exports = False
        cfg.parse_reloc = False
        cfg.parse_rsrc = False
        cfg.parse_signature = False
        cfg.parse_exceptions = False
        cfg.parse_arm64x_binary = False
        _pe_imports_cfg = cfg
    try:
        return lief.PE.parse(path_str, _pe_imports_cfg)
    except TypeError:
        return lief.PE.parse(path_str)


def _parse_elf_for_imports(path_str: str, *, relocations: bool = True) -> Any:
    """Parse only the ELF dynamic/import tables (skip symtab/notes/overlay)."""
    global _elf_imports_cfg, _elf_dyn_only_cfg
    if relocations:
        if _elf_imports_cfg is None:
            cfg = lief.ELF.ParserConfig()
            cfg.parse_dyn_symbols = True
            cfg.parse_relocations = True
            cfg.parse_symbol_versions = True
            cfg.parse_symtab_symbols = False
            cfg.parse_notes = False
            cfg.parse_overlay = False
            _elf_imports_cfg = cfg
        cfg = _elf_imports_cfg
    else:
        if _elf_dyn_only_cfg is None:
            cfg = lief.ELF.ParserConfig()
            cfg.parse_dyn_symbols = False
            cfg.parse_relocations = False
            cfg.parse_symbol_versions = False
            cfg.parse_symtab_symbols = False
            cfg.parse_notes = False
            cfg.parse_overlay = False
            _elf_dyn_only_cfg = cfg
        cfg = _elf_dyn_only_cfg
    try:
        return lief.ELF.parse(path_str, cfg)
    except TypeError:
        return lief.ELF.parse(path_str)


def _parse_imports(binary_path: Path, *, image: bytes | None = None) -> list[dict[str, Any]] | None:
    """Uncached import-table parse; see :func:`parse_imports` for the shape.

    Returns ``None`` when the image could not be parsed at all, which is not
    the same answer as an image with no imports: the toolchain detector picks
    a different, confident-looking profile from a zero-import target.  A
    failure is never memoized, so a later call in the same run retries it.
    """
    from rebrew.formats.binary_loader import is_ne, load_binary

    if is_ne(binary_path):
        try:
            info = load_binary(binary_path)
        except (OSError, KeyError, ValueError) as exc:
            log.warning("NE import parse failed for %s: %s", binary_path, exc)
            return None
        ne_out: list[dict[str, Any]] = []
        for mod in getattr(info, "ne_imports", []) or []:
            if mod.imports:
                for imp in mod.imports:
                    name = imp.name if imp.name is not None else f"ordinal_{imp.ordinal}"
                    ne_out.append(
                        {
                            "dll": mod.module,
                            "name": name,
                            "iat_va": 0,
                            "ordinal": imp.ordinal if imp.name is None else None,
                            "hint_name_rva": None,
                        }
                    )
            else:
                # No per-API detail (many Win16 binaries lack a classic import
                # table): report the module so the DLL set stays visible.
                ne_out.append(
                    {
                        "dll": mod.module,
                        "name": "",
                        "iat_va": 0,
                        "ordinal": None,
                        "hint_name_rva": None,
                    }
                )
        return ne_out

    path_str = str(binary_path)
    if lief.is_elf(path_str):
        try:
            elf = _parse_elf_for_imports(path_str)
        except Exception as exc:  # LIEF raises on a malformed image
            log.warning("ELF import parse failed for %s: %s", binary_path, exc)
            return None
        if elf is None:
            log.warning("ELF import parse returned nothing for %s", binary_path)
            return None
        return elf_import_records(elf)

    try:
        pe = _parse_pe_for_imports(path_str if image is None else io.BytesIO(image))
    except Exception as exc:
        log.warning("PE import parse failed for %s: %s", binary_path, exc)
        return None
    if pe is None:
        log.warning("PE import parse returned nothing for %s", binary_path)
        return None
    opt = getattr(pe, "optional_header", None)
    if opt is None:
        log.warning("PE image base unavailable for %s", binary_path)
        return None
    # LIEF parses an image whose optional header is neither PE32 nor PE32+ and lists no
    # imports; the loader refuses that magic, so the table is unread, not empty.
    if opt.magic not in (lief.PE.PE_TYPE.PE32, lief.PE.PE_TYPE.PE32_PLUS):
        log.warning("PE import parse of %s: unsupported optional-header magic", binary_path)
        return None
    raw_base = getattr(opt, "imagebase", None)
    imagebase = raw_base if type(raw_base) is int else try_parse_int(raw_base)
    if imagebase is None or imagebase < 0:
        log.warning("PE image base unreadable for %s", binary_path)
        return None
    out: list[dict[str, Any]] = []
    append = out.append
    try:
        for entry in pe.imports:
            dll_name = str(entry.name or "")
            for fn in entry.entries:
                # Ordinal-only imports (nearly all of MFC's) have no hint/name
                # entry; ``ordinal_<N>`` keeps the IAT slot visible, and
                # ``ordinal`` lets callers re-derive the linker's
                # ``__imp_<dll>_ord<N>``. 0 means a named import.
                raw_ordinal = getattr(fn, "ordinal", None)
                if raw_ordinal is None:
                    ordinal = 0
                elif type(raw_ordinal) is int:
                    if raw_ordinal < 0:
                        continue
                    ordinal = raw_ordinal
                else:
                    parsed_ordinal = try_parse_int(raw_ordinal)
                    if parsed_ordinal is None or parsed_ordinal < 0:
                        continue
                    ordinal = parsed_ordinal
                raw_iat = getattr(fn, "iat_address", None)
                iat_address = raw_iat if type(raw_iat) is int else try_parse_int(raw_iat)
                if iat_address is None or iat_address < 0:
                    continue
                hint_name_rva: int | None
                if fn.is_ordinal:
                    hint_name_rva = None
                else:
                    raw_data = getattr(fn, "data", None)
                    hint_name_rva = raw_data if type(raw_data) is int else try_parse_int(raw_data)
                    if hint_name_rva is None or hint_name_rva < 0:
                        continue
                fn_name = fn.name
                append(
                    {
                        "dll": dll_name,
                        "name": str(fn_name) if fn_name else f"ordinal_{ordinal}",
                        "iat_va": iat_address + imagebase,
                        "ordinal": ordinal or None,
                        "hint_name_rva": hint_name_rva,
                    }
                )
    except Exception as exc:  # LIEF raises on a malformed image
        # Truncated IAT mid-table: returning the partial set would make the
        # toolchain detector trust it and parse_imports memoize it. Fail the
        # read so callers degrade to "unknown" and a later call retries.
        log.warning(
            "PE import enumeration of %s failed after %s: %s: %s",
            binary_path,
            counted(len(out), "record"),
            type(exc).__name__,
            exc,
        )
        return None
    return out


def elf_import_records(elf: Any) -> list[dict[str, Any]]:
    """Build the import records of a parsed LIEF ELF binary.

    One record per DT_NEEDED library in declaration order (``name`` empty, the
    module reference), then one per undefined dynamic symbol.  A symbol's
    ``dll`` is the library whose version requirement covers the version the
    symbol asks for; an image that declares none for a symbol leaves it
    unattributed rather than guessing, because DT_NEEDED names the libraries
    but never says which of them exports which symbol.
    """

    libraries = [
        str(entry.name)
        for entry in elf.dynamic_entries
        if entry.tag == lief.ELF.DynamicEntry.TAG.NEEDED
    ]
    out: list[dict[str, Any]] = [
        {"dll": library, "name": "", "iat_va": 0, "ordinal": None, "hint_name_rva": None}
        for library in libraries
    ]
    slots = _elf_import_slots(elf)
    versions = _elf_version_libraries(elf)
    for symbol in elf.imported_symbols:
        name = str(symbol.name or "")
        if not name:
            continue
        out.append(
            {
                "dll": versions.get(_elf_symbol_version(symbol), ""),
                "name": name,
                "iat_va": slots.get(name, 0),
                "ordinal": None,
                "hint_name_rva": None,
            }
        )
    return out


def _elf_symbol_version(symbol: Any) -> str:
    """The version name an ELF symbol requires, or ``""`` when it requires none."""
    version = getattr(symbol, "symbol_version", None)
    if version is None or not getattr(version, "has_auxiliary_version", False):
        return ""
    auxiliary = getattr(version, "symbol_version_auxiliary", None)
    return str(getattr(auxiliary, "name", "") or "")


def _elf_version_libraries(elf: Any) -> dict[str, str]:
    """Map every declared version name to the library that declares it.

    ``.gnu.version_r`` groups its version names by library, the only place an
    image states which library a versioned symbol comes from.
    """
    out: dict[str, str] = {}
    for requirement in getattr(elf, "symbols_version_requirement", None) or []:
        library = str(getattr(requirement, "name", "") or "")
        try:
            version_names = [str(aux.name or "") for aux in requirement.get_auxiliary_symbols()]
        except Exception:  # a malformed version table must not cost the import list
            log.debug(
                "ELF version requirement %r auxiliary symbols unreadable; its version names are skipped",
                library,
                exc_info=True,
            )
            continue
        for version_name in version_names:
            if version_name:
                out.setdefault(version_name, library)
    return out


def _elf_import_slots(elf: Any) -> dict[str, int]:
    """Map each imported symbol to the lowest address a relocation references it at.

    A dynamic image resolves an imported symbol through one GOT (or PLT) slot
    per reference; the lowest address is the slot an xref will reach, and the
    address is link-time, so a PIE's values are image-relative.
    """
    out: dict[str, int] = {}
    for relocation in getattr(elf, "relocations", None) or []:
        if not getattr(relocation, "has_symbol", False):
            continue
        name = str(relocation.symbol.name or "")
        if not name:
            continue
        raw_addr = getattr(relocation, "address", None)
        address = raw_addr if type(raw_addr) is int else try_parse_int(raw_addr)
        if address is None or address < 0:
            continue
        prev = out.get(name)
        if prev is None or address < prev:
            out[name] = address
    return out


def parse_import_table(binary_path: Path) -> dict[int, str]:
    """Return ``{iat_va: api_name}`` for *binary_path* (convenience view)."""
    if parse_imports is _ORIG_PARSE_IMPORTS and read_imports is _ORIG_READ_IMPORTS:
        key = _cache_key(binary_path)
        if key is not None:
            with _imports_lock:
                cached = _imports_cache.get(key)
                if cached is not None:
                    _imports_cache[key] = _imports_cache.pop(key)
                    return {rec["iat_va"]: rec["name"] for rec in cached}
    return {rec["iat_va"]: rec["name"] for rec in parse_imports(binary_path)}


def find_import_stubs(
    binary_path: Path,
    *,
    table: dict[int, str] | None = None,
    info: Any = None,
) -> dict[int, str]:
    """``{stub_va: api_name}`` for the import stubs :func:`find_import_stub_slots` finds.

    *table*/*info* let a caller that already parsed the import table and the
    binary share both parses instead of re-copying every record and
    re-entering ``load_binary``; omitted values are parsed here.
    """
    # Share one table parse with the slot scan: each ``parse_imports`` copies
    # every record, which on a multi-MB image with hundreds of imports was
    # paid twice per call (plus once in ``parse_import_table``).
    if table is None:
        table = parse_import_table(binary_path)
    return {
        va: table[slot]
        for va, slot in _find_import_stub_slots_with_table(binary_path, table, info=info).items()
    }


def find_import_stub_slots(binary_path: Path) -> dict[int, int]:
    """Detect ``jmp [iat]`` import stubs in ``.text``.

    Returns ``{stub_va: iat_va}`` for every ``FF 25`` sequence whose target
    resolves to an import-table slot and that stands alone as a stub: it opens
    the section, follows a padding (``CC``/``90``) or ``ret`` (``C3``) byte, is
    the target of a direct ``call`` (``E8 rel32``) in the section, or sits
    next to another stub.  These stubs are what the linker generates for each
    imported API, so the VA maps 1:1 to an import.  A ``jmp [slot]`` that only
    follows other code is a tail call inside a function (MSVC's getSystemCP
    ends two branches with ``jmp [GetOEMCP]`` and ``jmp [GetACP]``), not a
    stub.  The test reads bytes, not decoded instructions: a stub after an
    instruction that happens to end in one of those bytes counts as a stub.

    The operand is 32 bits either way but means different things: a PE32 stub
    carries the slot's absolute VA (``jmp dword ptr [iat_va]``), a PE32+ stub a
    RIP-relative displacement (``jmp qword ptr [rip + disp32]``, resolved from
    the address of the following instruction).  A PE32+ read as absolute finds
    nothing, which is how x64 images silently reported zero stubs.

    The slot, not the name, identifies the import: every import by ordinal
    is named ``ordinal_<N>``, so ordinal N of two DLLs shares one name.
    """
    return _find_import_stub_slots_with_table(binary_path, parse_import_table(binary_path))


_UNPACK_I32 = struct.Struct("<i").unpack_from


def _find_import_stub_slots_with_table(
    binary_path: Path, table: dict[int, str], *, info: Any = None
) -> dict[int, int]:
    """``find_import_stub_slots`` over a caller-parsed import *table*."""
    if not table:
        return {}
    if info is None:
        from rebrew.formats.binary_loader import load_binary

        try:
            info = load_binary(binary_path)
        except (OSError, KeyError, ValueError) as exc:
            log.warning(
                "import stub scan: cannot load %s (%s); no stubs reported", binary_path, exc
            )
            return {}
    if info.format == "elf":
        return _find_elf_import_stub_slots(binary_path, info, table)
    text = info.sections.get(".text")
    if text is None or text.file_offset < 0 or text.size <= 0:
        return {}
    rip_relative = info.pointer_size == 8
    stub_va = text.va
    data = info.data
    base = text.file_offset
    end = min(len(data), base + text.size)
    sec_len = end - base
    if sec_len < IMPORT_THUNK_SIZE:
        return {}
    va_delta = stub_va - base
    stubs: dict[int, int] = {}
    unpack_i32 = _UNPACK_I32
    find = data.find
    limit = base + max(0, sec_len - 4)
    pos = base
    while (i := find(b"\xff\x25", pos, limit)) != -1:
        pos = i + 1
        # ``<i`` is signed (RIP-relative disp32), but a PE32 operand is an
        # absolute VA: mask to 32 bits so images based at >= 0x80000000 do
        # not look up a negative key.
        operand = unpack_i32(data, i + 2)[0]
        target = (
            (va_delta + i + IMPORT_THUNK_SIZE + operand) & 0xFFFFFFFFFFFFFFFF
            if rip_relative
            else operand & 0xFFFFFFFF
        )
        if target in table:
            stubs[va_delta + i] = target
    if not stubs:
        return {}
    # Seed ``alone`` from section-start / preceder bytes and flood-fill through
    # adjacent stubs first: when every stub is already in a preceder-rooted run
    # (the standard MSVC import thunk table), the full-section ``E8`` call scan
    # cannot add anything and is skipped completely.
    alone = {va for va in stubs if va == stub_va or data[va - va_delta - 1] in _STUB_PRECEDERS}
    pending = list(alone)
    while pending:
        va = pending.pop()
        for neighbour in (va - IMPORT_THUNK_SIZE, va + IMPORT_THUNK_SIZE):
            if neighbour in stubs and neighbour not in alone:
                alone.add(neighbour)
                pending.append(neighbour)
    if len(alone) == len(stubs):
        return stubs
    remaining = stubs.keys() - alone
    pos = base
    while (i := find(b"\xe8", pos, limit)) != -1:
        pos = i + 1
        callee = va_delta + i + _CALL_SIZE + unpack_i32(data, i + 1)[0]
        if callee in remaining:
            alone.add(callee)
            remaining.discard(callee)
            pending = [callee]
            while pending:
                va = pending.pop()
                for neighbour in (va - IMPORT_THUNK_SIZE, va + IMPORT_THUNK_SIZE):
                    if neighbour in remaining:
                        alone.add(neighbour)
                        remaining.discard(neighbour)
                        pending.append(neighbour)
            if not remaining:
                return stubs
    return {va: slot for va, slot in stubs.items() if va in alone}


def _elf_gp_value(binary_path: Path, info: Any) -> int | None:
    """Resolve the ELF ``$gp`` base for MIPS stub GOT offsets, if available."""

    try:
        elf = _parse_elf_for_imports(str(binary_path), relocations=False)
    except Exception as exc:
        log.debug("ELF $gp parse failed for %s (%s); MIPS stubs may be missed", binary_path, exc)
        return None
    if elf is None:
        return None
    for entry in getattr(elf, "dynamic_entries", None) or []:
        if entry.tag == lief.ELF.DynamicEntry.TAG.MIPS_GP_VALUE:
            return try_parse_int(getattr(entry, "value", None))
    got_sec = info.sections.get(".got")
    if got_sec is not None:
        got_va = try_parse_int(getattr(got_sec, "va", None))
        if got_va is not None:
            return got_va + 0x7FF0
    return None


def _parse_plt_jmp_target(
    op_str: str, next_va: int, got_base: int | None
) -> tuple[bool, int | None]:
    """Fast-path target address for an indirect ``jmp`` PLT operand.

    Returns ``(handled, target)``; when *handled* is False, the caller falls
    back to single-instruction Capstone ``detail=True`` decoding.
    """
    lb = op_str.find("[")
    if lb < 0 or not op_str.endswith("]") or ":" in op_str:
        return False, None
    inner = op_str[lb + 1 : -1]
    if inner.startswith(("rip + ", "rip - ")):
        sign = 1 if inner[4] == "+" else -1
        tail = inner[6:]
        if " " in tail or "*" in tail:
            return False, None
        try:
            return True, (next_va + sign * int(tail, 0)) & 0xFFFFFFFFFFFFFFFF
        except ValueError:
            return False, None
    if inner == "rip":
        return True, next_va & 0xFFFFFFFFFFFFFFFF
    if inner.startswith(("ebx + ", "ebx - ")):
        if got_base is None:
            return True, None
        sign = 1 if inner[4] == "+" else -1
        tail = inner[6:]
        if " " in tail or "*" in tail:
            return False, None
        try:
            return True, (got_base + sign * int(tail, 0)) & 0xFFFFFFFF
        except ValueError:
            return False, None
    if inner == "ebx":
        return True, (got_base & 0xFFFFFFFF) if got_base is not None else None
    if " " not in inner and "+" not in inner and "-" not in inner and "*" not in inner:
        try:
            return True, int(inner, 0) & 0xFFFFFFFF
        except ValueError:
            return False, None
    return False, None


def _disasm_x86_plt_stubs(
    info: Any, blob: bytes, sec_va: int, valid_slots: set[int], got_base: int | None
) -> dict[int, int]:
    """Disassemble an x86/x86-64 PLT section and resolve ``jmp``/``bnd jmp`` GOT slots."""
    import capstone

    if info.arch:
        cs_arch, cs_mode = capstone_config_for(info)
    else:
        cs_arch = capstone.CS_ARCH_X86
        cs_mode = capstone.CS_MODE_64 if info.pointer_size == 8 else capstone.CS_MODE_32
    cs_lite = capstone_handle(cs_arch, cs_mode, detail=False)
    cs_det: Any = None
    x86_ins_jmp = 0
    x86_op_mem = 0
    x86_reg_ebx = 0
    x86_reg_rip = 0
    stubs: dict[int, int] = {}
    endbr_va: int | None = None
    endbr_end = 0
    for address, size, mnemonic, op_str in cs_lite.disasm_lite(blob, sec_va):
        if mnemonic in ("endbr64", "endbr32"):
            endbr_va = address
            endbr_end = address + size
            continue
        if mnemonic in ("jmp", "bnd jmp") and "[" in op_str:
            handled, target = _parse_plt_jmp_target(op_str, address + size, got_base)
            if not handled:
                if cs_det is None:
                    from capstone.x86 import X86_INS_JMP, X86_OP_MEM, X86_REG_EBX, X86_REG_RIP

                    cs_det = capstone_handle(cs_arch, cs_mode, detail=True)
                    x86_ins_jmp = X86_INS_JMP
                    x86_op_mem = X86_OP_MEM
                    x86_reg_ebx = X86_REG_EBX
                    x86_reg_rip = X86_REG_RIP
                off = address - sec_va
                insn = next(cs_det.disasm(blob[off : off + size], address, count=1), None)
                if (
                    insn is not None
                    and insn.id == x86_ins_jmp
                    and len(insn.operands) == 1
                    and insn.operands[0].type == x86_op_mem
                ):
                    mem = insn.operands[0].mem
                    if mem.base == x86_reg_rip:
                        target = (insn.address + insn.size + mem.disp) & 0xFFFFFFFFFFFFFFFF
                    elif mem.base == 0 and mem.index == 0:
                        target = mem.disp & 0xFFFFFFFF
                    elif mem.base == x86_reg_ebx and got_base is not None:
                        target = (got_base + mem.disp) & 0xFFFFFFFF
            if target is not None and target in valid_slots:
                stub_va = endbr_va if endbr_va is not None and endbr_end == address else address
                stubs[stub_va] = target
        endbr_va = None
    return stubs


def _disasm_mips_plt_stubs(
    binary_path: Path, info: Any, blob: bytes, sec_va: int, valid_slots: set[int]
) -> dict[int, int]:
    """Disassemble a MIPS ``.MIPS.stubs`` / ``.plt`` section for GOT slot targets."""
    cs_arch, cs_mode = capstone_config_for(info)
    cs_lite = capstone_handle(cs_arch, cs_mode, detail=False)
    gp_val = _elf_gp_value(binary_path, info)
    stubs: dict[int, int] = {}
    hi_regs: dict[str, tuple[int, int]] = {}
    for address, _size, mnemonic, op_str in cs_lite.disasm_lite(blob, sec_va):
        if mnemonic == "lui":
            dst, sep, imm_s = op_str.partition(",")
            if sep:
                try:
                    imm = int(imm_s.strip(), 0)
                except ValueError:
                    continue
                hi_regs[dst.strip()] = (address, (imm & 0xFFFF) << 16)
        elif mnemonic == "lw":
            _dst, sep, mem_s = op_str.partition(",")
            if sep:
                lp = mem_s.find("(")
                rp = mem_s.find(")", lp + 1) if lp >= 0 else -1
                if lp >= 0 and rp > lp:
                    base = mem_s[lp + 1 : rp].strip()
                    disp_s = mem_s[:lp].strip()
                    try:
                        disp = int(disp_s, 0) if disp_s else 0
                    except ValueError:
                        continue
                    hi_entry = hi_regs.get(base)
                    if hi_entry is not None:
                        lui_va, hi_val = hi_entry
                        candidate = (hi_val + disp) & 0xFFFFFFFF
                        if candidate in valid_slots:
                            stubs[lui_va] = candidate
                    elif base == "$gp" and gp_val is not None:
                        candidate = (gp_val + disp) & 0xFFFFFFFF
                        if candidate in valid_slots:
                            stubs[address] = candidate
        elif mnemonic == "addiu":
            parts = op_str.split(",")
            if len(parts) == 3:
                hi_entry = hi_regs.get(parts[1].strip())
                if hi_entry is not None:
                    try:
                        imm = int(parts[2].strip(), 0)
                    except ValueError:
                        continue
                    lui_va, hi_val = hi_entry
                    candidate = (hi_val + imm) & 0xFFFFFFFF
                    if candidate in valid_slots:
                        stubs[lui_va] = candidate
        elif mnemonic in ("jr", "jalr"):
            hi_regs.clear()
    return stubs


def _find_elf_import_stub_slots(
    binary_path: Path, info: Any, table: dict[int, str]
) -> dict[int, int]:
    """Detect ELF PLT/MIPS import stubs ``{stub_va: got_slot_va}``."""
    valid_slots = {slot for slot, name in table.items() if name}
    if not valid_slots:
        return {}
    got_sec = info.sections.get(".got.plt") or info.sections.get(".got")
    got_base = got_sec.va if got_sec is not None else None
    arch = str(getattr(info, "arch", "") or "")
    stubs: dict[int, int] = {}

    for sec_name in (".plt.sec", ".plt", ".plt.got", ".MIPS.stubs"):
        sec = info.sections.get(sec_name)
        if sec is None or sec.file_offset < 0 or sec.raw_size <= 0:
            continue
        blob = info.data[sec.file_offset : sec.file_offset + sec.raw_size]
        if not blob:
            continue
        if arch in ("", "x86_32", "x86_64"):
            stubs.update(_disasm_x86_plt_stubs(info, blob, sec.va, valid_slots, got_base))
        elif arch.startswith("mips"):
            stubs.update(_disasm_mips_plt_stubs(binary_path, info, blob, sec.va, valid_slots))

    mapped_slots = set(stubs.values())
    if valid_slots.issubset(mapped_slots):
        return stubs

    try:
        elf = _parse_elf_for_imports(str(binary_path))
    except Exception as exc:
        log.debug("ELF PLT parse failed for %s (%s); stub scan may be incomplete", binary_path, exc)
        elf = None
    if elf is None:
        return stubs

    pltgot_slots: list[int] = []
    for r in getattr(elf, "pltgot_relocations", None) or []:
        if not getattr(r, "has_symbol", False):
            continue
        raw_addr = getattr(r, "address", None)
        address = raw_addr if type(raw_addr) is int else try_parse_int(raw_addr)
        if address is None or address not in valid_slots:
            continue
        pltgot_slots.append(address)
    if not pltgot_slots:
        return stubs
    plt_layout = (
        (".plt.sec", 0, 16),
        (
            ".plt",
            20 if arch in ("arm32", "arm32-thumb", "thumb") else 32 if arch == "arm64" else 16,
            12 if arch in ("arm32", "arm32-thumb", "thumb") else 16,
        ),
        (".MIPS.stubs", 0, 16),
    )
    for sec_name, hdr_size, entry_size in plt_layout:
        sec = info.sections.get(sec_name)
        if sec is None:
            continue
        if sec.file_offset >= 0 and sec.raw_size >= hdr_size + len(pltgot_slots) * entry_size:
            for idx, slot in enumerate(pltgot_slots):
                if slot in mapped_slots:
                    continue
                stubs.setdefault(sec.va + hdr_size + idx * entry_size, slot)
        break
    return stubs


_ORIG_PARSE_IMPORTS = parse_imports
_ORIG_READ_IMPORTS = read_imports
