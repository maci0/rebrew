"""Library data ownership from MSVC link maps and selected COFF archive members.

Map symbol names identify the linked build's storage even when its addresses
have drifted from the reference. An archive definition alone is only a candidate;
COMMON storage needs a member independently selected by the link map.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import TYPE_CHECKING
lazy import hashlib
lazy import io
lazy import os
lazy import stat
lazy from pathlib import Path, PureWindowsPath

lazy import lief
lazy import msgspec

lazy from rebrew.formats.binary_loader import decode_binary_name
lazy from rebrew.utils import (
    BoundedLRU,
    detect_source_encoding,
    fold_ident,
    is_racy_stat,
    read_json_text,
    sha256_file,
)

if TYPE_CHECKING:
    from rebrew.config import ProjectConfig
    from rebrew.data.scan import GlobalEntry, ScanResult

log = logging.getLogger(__name__)


_MAP_ROW = re.compile(
    r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8,16})\s+(\S+)\s+([0-9a-fA-F]{8,16})\s+(.+)$"
)
# Segment table row: ` 0003:00000030 0000d5dcH .data  DATA`.
_MAP_SEGMENT_ROW = re.compile(
    r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8,16})\s+([0-9a-fA-F]+)H\s+(\S+)\s+\S+\s*$"
)

# Borland TLINK32 /m map: a segment table row ` 0001:00000000 000000402H _TEXT  CODE`
# and ``Publics by Value`` rows ` 0001:0000007C  Idle _name`, relative to a PE
# section. The map has no absolute addresses and no object or library origins.
_TLINK_SEGMENT_ROW = re.compile(
    r"^\s*([0-9a-fA-F]{4}):[0-9a-fA-F]{8}\s+[0-9a-fA-F]+H\s+\S+\s+(\S+)\s*$"
)
_TLINK_PUBLIC_ROW = re.compile(r"^\s*([0-9a-fA-F]{4}):([0-9a-fA-F]{8})\s+(?:Idle\s+)?(\S.*?)\s*$")
_TLINK_PUBLICS = "Publics by Value"

#: Name prefixes of MSVC compiler-generated literal COMDATs: ``??_C@`` string
#: literals and ``__real@`` floating-point constants.
COMPILER_LITERAL_PREFIXES = ("??_C@", "__real@")


def is_compiler_literal(name: str) -> bool:
    """True for a linker symbol MSVC emits for a string or floating-point literal."""
    return name.startswith(COMPILER_LITERAL_PREFIXES)


@dataclass(frozen=True, slots=True)
class LinkSymbol:
    """One public or static data/code symbol in an MSVC map.

    ``section`` is the map segment-table contribution holding the symbol,
    without its ``$`` grouping suffix (``.data``, ``.rdata``, ``.bss``), or ""
    when the map has no segment table row covering it.
    """

    name: str
    va: int
    library: str = ""
    member: str = ""
    common: bool = False
    is_function: bool = False
    object: str = ""
    section: str = ""


def _map_sections_lines(lines: list[str]) -> dict[int, list[tuple[int, int, str]]]:
    """Segment number -> ``(start, end, section)`` rows from split map lines."""
    segments: dict[int, list[tuple[int, int, str]]] = {}
    seg_match = _MAP_SEGMENT_ROW.match
    row_match = _MAP_ROW.match
    for line in lines:
        if ("H " not in line and "H\t" not in line) or ":" not in line:
            continue
        match = seg_match(line)
        # A symbol row named like a hex length (``1H``) fits both patterns;
        # its hex address column marks it a symbol, never a segment row.
        if match is None or row_match(line) is not None:
            continue
        segment, start, length, name = match.groups()
        begin = int(start, 16)
        segments.setdefault(int(segment, 16), []).append(
            (begin, begin + int(length, 16), name.split("$", 1)[0])
        )
    return segments


#: Stat-fingerprint memo for :func:`cached_parse_link_map`, mirroring the
#: source-text memo: one command that symbolizes many sources (or verifies
#: and then resolves library providers) re-read and re-parsed the same
#: multi-MB map for every file. Keyed on
#: ``(map resolved path, include_imports, image spelling, ino, mtime_ns,
#: ctime_ns, size)`` — an atomic-rename rewrite (new inode) or any in-place
#: edit (ctime/size change) misses. Inside the racily-clean window
#: (:func:`is_racy_stat`) a same-size rewrite can share the fingerprint, so
#: hits are neither served nor published there (reparse every call).
#: ``LinkSymbol`` is a frozen dataclass, so sharing the parsed rows is safe:
#: every consumer only reads rows (verify's ``_map_rows`` already shares one
#: parse across its data and text passes). Bounded LRU so a long-lived
#: process retains at most a handful of parsed maps.
_LinkMapKey = tuple[str, bool, str, int, int, int, int]
_LINK_MAP_CACHE: BoundedLRU[_LinkMapKey, tuple[tuple[LinkSymbol, ...], str]] = BoundedLRU(8)


def clear_link_map_cache() -> None:
    """Drop every memoized link-map parse; next loads re-read the map file."""
    _LINK_MAP_CACHE.clear()


def _link_map_key(
    map_path: Path, include_imports: bool, image: Path | None
) -> tuple[_LinkMapKey, bool] | None:
    """``(cache key, racy)`` for *map_path*, or None when it cannot be stat'ed.

    The map spelling is resolved first (memoized in ``utils``), so the same
    map reached as ``build/x.dll.map`` and ``./build/x.dll.map`` shares one
    entry. *image* contributes only its spelling: a TLINK32 parse places
    symbols from the image's sections, and that image parse is itself
    memoized by ``load_binary``.
    """
    from rebrew.utils import resolved_path

    try:
        st = map_path.stat()
    except OSError:
        return None
    key: _LinkMapKey = (
        str(resolved_path(map_path)),
        include_imports,
        str(image) if image is not None else "",
        st.st_ino,
        st.st_mtime_ns,
        st.st_ctime_ns,
        st.st_size,
    )
    return key, is_racy_stat(st.st_mtime_ns)


def cached_parse_link_map(
    map_path: Path,
    *,
    include_imports: bool = False,
    image: Path | None = None,
) -> tuple[tuple[LinkSymbol, ...], str]:
    """Parsed rows for *map_path* plus its SHA-256, memoized on stat identity.

    Returns ``(rows, map_hash)`` where *rows* is the parse shared (frozen
    dataclasses, read-only consumers) and *map_hash* is the digest of the
    bytes the rows came from — ``enrich_library_owners`` stamps it as
    evidence, so a hit must never pair new rows with a stale digest.
    Unreadable maps raise ``OSError`` from the read, as the direct
    ``read_bytes`` + :func:`parse_link_map` sequence did. Inside the
    racily-clean window the map is re-read and re-parsed every call and
    never published, so a same-stat rewrite cannot serve stale rows.
    A caller that already holds the map bytes should parse them directly
    instead of paying a second read here.
    """
    keyed = _link_map_key(map_path, include_imports, image)
    if keyed is None:
        raw = map_path.read_bytes()
        rows = parse_link_map(decode_link_map(raw), include_imports=include_imports, image=image)
        return tuple(rows), hashlib.sha256(raw).hexdigest()
    key, racy = keyed
    if not racy:
        hit = _LINK_MAP_CACHE.get(key)
        if hit is not None:
            return hit
    raw = map_path.read_bytes()
    rows = tuple(parse_link_map(decode_link_map(raw), include_imports=include_imports, image=image))
    digest = hashlib.sha256(raw).hexdigest()
    if not racy:
        # Publish only when the file still carries the fingerprint we read
        # (a concurrent rewrite must not pin stale rows), and never inside
        # the racy window.
        after = _link_map_key(map_path, include_imports, image)
        if after is not None and after == (key, False):
            _LINK_MAP_CACHE.put(key, (rows, digest))
    return rows, digest


def decode_link_map(raw: bytes) -> str:
    """Decode linker-map bytes with the same detection as legacy sources.

    A CP1252/CP932 map decoded as UTF-8 with ``errors="replace"`` turns a
    symbol name into U+FFFD, which then never matches the source spelling.
    """
    return raw.decode(detect_source_encoding(raw))


def _pe_map_segments(image: Path) -> dict[int, tuple[int, str]]:
    """Segment number -> ``(VA, section name)`` of a linked PE, for TLINK32 maps."""
    from rebrew.formats.binary_loader import load_binary

    seen: set[tuple[int, int]] = set()
    out: dict[int, tuple[int, str]] = {}
    for name, section in load_binary(image).sections.items():
        if (section.va, section.size) in seen:  # the loader's ``.text`` alias
            continue
        seen.add((section.va, section.size))
        out[len(out) + 1] = (section.va, name)
    return out


def _parse_tlink_map(text: str, segments: dict[int, tuple[int, str]]) -> list[LinkSymbol]:
    """Publics of a TLINK32 map placed at their image section addresses."""
    head, _sep, publics = text.partition(_TLINK_PUBLICS)
    code_segments = {
        int(match.group(1), 16)
        for line in head.splitlines()
        if (match := _TLINK_SEGMENT_ROW.match(line)) and match.group(2) == "CODE"
    }
    symbols: list[LinkSymbol] = []
    for line in publics.splitlines()[1:]:
        match = _TLINK_PUBLIC_ROW.match(line)
        if match is None:
            continue
        segment, offset, name = int(match.group(1), 16), int(match.group(2), 16), match.group(3)
        if segment not in segments:
            raise ValueError(f"TLINK32 map names segment {segment}, which the image lacks")
        base, section = segments[segment]
        symbols.append(
            LinkSymbol(name, base + offset, "", "", False, segment in code_segments, "", section)
        )
    return symbols


def parse_link_map(
    text: str,
    *,
    include_imports: bool = False,
    image: Path | None = None,
) -> list[LinkSymbol]:
    """Read MSVC Publics/Static symbols; optionally retain linker-owned imports.

    A Borland TLINK32 map is read too. Its rows are section-relative, so it
    needs the linked *image* for section addresses.
    """
    if _TLINK_PUBLICS in text and "Rva+Base" not in text:
        if image is None:
            raise ValueError("a TLINK32 map gives section offsets only; pass its linked image")
        return _parse_tlink_map(text, _pe_map_segments(image))
    from bisect import bisect_right

    lines = text.splitlines()
    msvc_segments = _map_sections_lines(lines)
    symbols: list[LinkSymbol] = []
    symbols_append = symbols.append
    # Per segment number (int): (starts, ends, names) parallel tuples for
    # bisect, or empty tuples when unmapped. Single-range segments skip bisect.
    seg_cache: dict[str, tuple[tuple[int, ...], tuple[int, ...], tuple[str, ...]]] = {}
    seg_cache_get = seg_cache.get
    # Maps raw origin column -> (library, member, is_common, is_function, obj_name) or None (skip).
    origin_cache: dict[str, tuple[str, str, bool, bool, str] | None] = {}
    origin_cache_get = origin_cache.get
    link_symbol = LinkSymbol
    for line in lines:
        if ":" not in line:
            continue
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        seg_off, name, address, raw_origin = parts
        if not (13 <= len(seg_off) <= 21 and seg_off[4] == ":"):
            continue
        if not (8 <= len(address) <= 16):
            continue
        if (
            "_" in seg_off
            or "_" in address
            or seg_off[0] in "+-"
            or seg_off[5] in "+-"
            or address[0] in "+-"
            or seg_off[1] in "xX"
            or seg_off[6] in "xX"
            or address[1] in "xX"
        ):
            continue
        try:
            va = int(address, 16)
            offset_value = int(seg_off[5:], 16)
        except ValueError:
            continue
        segment = seg_off[:4]
        indexed = seg_cache_get(segment)
        if indexed is None:
            try:
                seg_num = int(segment, 16)
            except ValueError:
                continue
            raw_rows = msvc_segments.get(seg_num)
            if raw_rows:
                seg_rows = sorted(raw_rows, key=lambda row: row[0])
                indexed = (
                    tuple(row[0] for row in seg_rows),
                    tuple(row[1] for row in seg_rows),
                    tuple(row[2] for row in seg_rows),
                )
            else:
                indexed = ((), (), ())
            seg_cache[segment] = indexed

        parsed_origin = origin_cache_get(raw_origin)
        if parsed_origin is None and raw_origin not in origin_cache:
            words = raw_origin.split()
            is_function = False
            is_import = False
            first_path_word = 0
            n_words = len(words)
            while first_path_word < n_words:
                word = words[first_path_word]
                if word == "f":
                    is_function = True
                elif word == "i":
                    is_import = True
                else:
                    break
                first_path_word += 1
            if is_import:
                origin_cache[raw_origin] = None
                continue
            origin = " ".join(words[first_path_word:])
            library = member = ""
            if ":" in origin:
                archive, obj = origin.rsplit(":", 1)
                # A drive-qualified project object (C:\\src\\game.obj) is not a lib.
                if not (len(archive) == 1 and archive.isalpha()):
                    library = PureWindowsPath(archive.strip('"')).name
                    member = PureWindowsPath(obj.strip('"')).name
            # DLL import slots are emitted by the linker, not a static archive member.
            if member.casefold().endswith(".dll") and not include_imports:
                origin_cache[raw_origin] = None
                continue
            is_common = origin == "<common>"
            parsed_origin = (
                library,
                member,
                is_common,
                is_function,
                origin if not library and not is_common else "",
            )
            origin_cache[raw_origin] = parsed_origin
        if parsed_origin is None:
            continue

        starts, ends, names = indexed
        n_seg = len(starts)
        if n_seg == 1:
            section = names[0] if starts[0] <= offset_value < ends[0] else ""
        elif n_seg > 1:
            idx = bisect_right(starts, offset_value) - 1
            section = names[idx] if idx >= 0 and offset_value < ends[idx] else ""
        else:
            section = ""
        library, member, is_common, is_function, obj_name = parsed_origin
        symbols_append(
            link_symbol(
                name,
                va,
                library,
                member,
                is_common,
                is_function,
                obj_name,
                section,
            )
        )
    return symbols


def library_key(name: str) -> str:
    """Archive identity of a library spec or map library name: its stem, NFC-folded."""
    return fold_ident(PureWindowsPath(name).stem)


def _external_lib_candidates(cfg: ProjectConfig, spec: str) -> tuple[bool, tuple[Path, ...]]:
    """Return ``(is_explicit_path, candidate_paths)`` for one ``external_libs`` entry."""
    from rebrew.formats.archives import stock_lib_cache

    if "/" in spec or "\\" in spec:
        path = Path(spec.replace("\\", "/"))
        return True, (path if path.is_absolute() else cfg.root / path,)
    return False, (
        stock_lib_cache(cfg.root, spec, cfg.compiler_profile),
        stock_lib_cache(cfg.root, spec.upper(), cfg.compiler_profile),
    )


def ownership_inputs(cfg: ProjectConfig) -> set[Path]:
    """Paths that can change link-map storage attribution, including absent inputs."""
    paths: set[Path] = set()
    for spec in (getattr(cfg, "external_libs", None) or {}).values():
        if spec:
            paths.update(_external_lib_candidates(cfg, spec)[1])
    if cfg.raw_link is not None:
        commands = cfg.raw_link.parent / "compile_commands.json"
        paths.add(commands)
        if commands.is_file():
            try:
                rows = msgspec.json.decode(read_json_text(commands))
            except OSError, ValueError:
                # The ownership scanner reports malformed compile commands.
                log.warning("malformed compile_commands.json at %s (sources omitted)", commands)
                return paths
            if not isinstance(rows, list):
                log.warning("malformed compile_commands.json at %s (sources omitted)", commands)
                return paths
            for row in rows:
                if not isinstance(row, dict) or not isinstance(row.get("file"), str):
                    log.debug("skipping malformed compile_commands row in %s", commands)
                    continue
                source = Path(row["file"])
                directory = row.get("directory")
                if source.is_absolute() or not isinstance(directory, str):
                    paths.add(source)
                else:
                    paths.add(Path(directory) / source)
    return paths


def cached_data_archives(cfg: ProjectConfig) -> dict[str, Path]:
    """Configured archives already on disk; never extract or pull during a scan."""
    from rebrew.formats.archives import stock_lib_valid

    archives: dict[str, Path] = {}
    ambiguous: set[str] = set()
    for spec in (getattr(cfg, "external_libs", None) or {}).values():
        if not spec:
            continue
        is_explicit, candidates = _external_lib_candidates(cfg, spec)
        # Stock-lib CLI calls commonly use .LIB while config uses .lib.
        path = next(
            (p for p in candidates if (p.is_file() if is_explicit else stock_lib_valid(p))),
            None,
        )
        if path is not None:
            key = library_key(spec)
            if key in ambiguous:
                continue
            if key in archives and archives[key] != path:
                # The map's bare library name cannot choose between archives.
                archives.pop(key)
                ambiguous.add(key)
            else:
                archives[key] = path
    return archives


def _common_definitions(
    archive: Path,
    selected: set[str],
    names: set[str],
    static_names: set[str],
) -> dict[str, list[str]]:
    """Data definitions in the archive members this map demonstrably selected.

    Members are memory-mapped via ``parse_archive`` (the formats layer's
    streaming reader) instead of pinning the whole archive as ``bytes``
    only to slice members back out of it.
    """
    from rebrew.formats.archives import parse_archive

    members_iter = parse_archive(str(archive))
    fn_type = lief.COFF.Symbol.COMPLEX_TYPE.FUNCTION
    ext_class = lief.COFF.Symbol.STORAGE_CLASS.EXTERNAL

    found: dict[str, list[str]] = {}
    try:
        for member, body in members_iter:
            basename = PureWindowsPath(member).name
            if fold_ident(basename) not in selected:
                continue
            obj = lief.COFF.parse(io.BytesIO(body))
            if obj is None:
                continue
            for symbol in obj.symbols:
                if symbol.complex_type == fn_type:
                    continue
                sym_name = symbol.name
                if sym_name not in names or (
                    symbol.storage_class != ext_class and sym_name not in static_names
                ):
                    continue
                # A zero-valued undefined symbol is a reference. Nonzero COMMON
                # size, or a real section definition, owns storage in this member.
                if symbol.section_idx > 0 or (symbol.section_idx == 0 and symbol.value > 0):
                    bucket = found.setdefault(sym_name, [])
                    if basename not in bucket:
                        bucket.append(basename)
    finally:
        close = getattr(members_iter, "close", None)
        if close is not None:
            close()
    return found


def project_build_file(
    cfg: ProjectConfig, path: Path, *, resolved_root: Path | None = None
) -> Path | None:
    """*path*, named by the project's ``compile_commands.json``, when it is a regular file
    inside the project root; else None, with a warning.

    The compile database is a project file like any other: an entry naming another
    project's source, a host file or a FIFO must not be opened on its say-so.

    *resolved_root* lets a compile-database loop resolve the root once
    instead of per entry (~24 us each); omitted, it is resolved here.
    """
    from rebrew.utils import path_is_relative_to

    root = resolved_root if resolved_root is not None else Path(cfg.root).resolve()
    resolved = path.resolve()
    if path_is_relative_to(resolved, root) and resolved.is_file():
        return resolved
    log.warning("compile_commands.json names %s, which is not a file in the project", path)
    return None


def enrich_library_owners(
    scan: ScanResult, cfg: ProjectConfig, link_map: Path | None = None
) -> None:
    """Attach proven library owners from the raw link's map or an explicit map.

    Missing automatic maps leave owners unknown. Explicit missing/unreadable maps
    raise OSError. Only exact C/link symbol spellings are matched; never infer an
    owner from a header name, CRT-looking prefix, or a reference VA coincidence.
    """
    for entry in scan.globals.values():
        entry.library_owners.clear()
        entry.generated_owners.clear()

    binary = getattr(cfg, "target_binary", None)
    if binary and Path(binary).is_file() and getattr(cfg, "binary_format", "pe") == "pe":
        parser_cfg = lief.PE.ParserConfig()
        parser_cfg.parse_imports = True
        parser_cfg.parse_exports = False
        parser_cfg.parse_rsrc = False
        parser_cfg.parse_reloc = False
        parser_cfg.parse_signature = False
        parser_cfg.parse_exceptions = False
        parser_cfg.parse_arm64x_binary = False
        try:
            image = lief.PE.parse(str(binary), parser_cfg)
        except TypeError:
            image = lief.PE.parse(str(binary))
        if image is not None:
            imagebase = int(image.optional_header.imagebase)
            imports: dict[int, str] = {}
            for import_library in image.imports:
                library_name = import_library.name
                if isinstance(library_name, bytes):
                    library_name = decode_binary_name(library_name)
                prefix = f"linker:{library_name}!"
                for item in import_library.entries:
                    name = item.name
                    if isinstance(name, bytes):
                        name = decode_binary_name(name)
                    imports[imagebase + item.iat_address] = (
                        f"{prefix}{name or '#' + str(item.ordinal)}"
                    )
            if imports:
                for entry in scan.globals.values():
                    if entry.va in imports and entry.storage_kind != "span":
                        entry.storage_kind = "import"
                        entry.generated_owners.append(imports[entry.va])
    image = None  # a TLINK32 map needs its image; only the raw link's map has one
    if link_map is None:
        raw = getattr(cfg, "raw_link", None)
        if raw is None:
            resolve_backing_owners(scan)
            return
        image = Path(raw)
        link_map = image.with_suffix(".map")
        if not link_map.is_file():
            resolve_backing_owners(scan)
            return
    rows, map_hash = cached_parse_link_map(link_map, image=image)
    # Single pass over link-map rows builds symbols, function_symbols,
    # selected archive members, and common_names together.
    symbols: dict[str, LinkSymbol | None] = {}
    function_symbols: set[str] = set()
    selected: dict[str, set[str]] = {}
    library_names: dict[str, str] = {}
    library_keys: dict[str, str] = {}
    common_names: set[str] = set()
    for row in rows:
        if row.is_function:
            function_symbols.add(row.name)
        else:
            existing = symbols.get(row.name)
            if existing is None and row.name not in symbols:
                symbols[row.name] = row
            elif existing != row:
                # Colliding static/public names cannot be resolved by spelling.
                symbols[row.name] = None
        if row.library:
            key = library_keys.get(row.library)
            if key is None:
                key = library_keys[row.library] = library_key(row.library)
                library_names[key] = row.library
            bucket = selected.get(key)
            if bucket is None:
                bucket = selected[key] = set()
            bucket.add(fold_ident(row.member))
        if row.common:
            common_names.add(row.name)
    explicit_names = {entry.link_symbol for entry in scan.globals.values() if entry.link_symbol}
    # Hoisted: the per-archive loop below unioned this set twice per archive.
    wanted_names = common_names | explicit_names
    common: dict[str, list[tuple[str, str, str]]] = {}
    for library, archive in cached_data_archives(cfg).items():
        members = selected.get(library, set())
        if not members or not wanted_names:
            continue
        try:
            # Streamed digest + mmap member walk: read_bytes() pinned the
            # whole archive only to hash it and slice members back out.
            archive_hash = sha256_file(archive)
            definitions = _common_definitions(archive, members, wanted_names, explicit_names)
        except (OSError, ValueError, RuntimeError) as exc:
            log.warning("cannot read data ownership from %s: %s", archive, exc)
            continue
        for name, defining_members in definitions.items():
            common.setdefault(name, []).extend(
                (library_names[library], member, archive_hash) for member in defining_members
            )
    # Compile commands resolve a selected project object to its source even
    # when that source lives outside the reversed-source root. Ambiguity stays
    # unresolved; a basename alone does not choose between two source files.
    source_objects: dict[str, set[Path]] = {}
    compilation_db = link_map.parent / "compile_commands.json"
    if compilation_db.is_file():
        try:
            from rebrew.utils import path_is_relative_to

            commands = msgspec.json.decode(read_json_text(compilation_db))
            resolved_root = Path(cfg.root).resolve()
            resolved_parents: dict[str, Path | None] = {}
            is_reg = stat.S_ISREG
            lstat = os.lstat
            path_split = os.path.split
            path_isabs = os.path.isabs
            path_join = os.path.join
            for command in commands:
                raw_file = command["file"]
                source_str = (
                    raw_file if path_isabs(raw_file) else path_join(command["directory"], raw_file)
                )
                parent_str, filename = path_split(source_str)
                inside: Path | None = None
                if parent_str and filename and filename not in (".", ".."):
                    resolved_parent = resolved_parents.get(parent_str)
                    if resolved_parent is None and parent_str not in resolved_parents:
                        rp = Path(parent_str).resolve()
                        resolved_parent = rp if path_is_relative_to(rp, resolved_root) else None
                        resolved_parents[parent_str] = resolved_parent
                    if resolved_parent is not None:
                        try:
                            if is_reg(lstat(source_str).st_mode):
                                inside = resolved_parent / filename
                        except OSError:
                            pass
                if inside is None:
                    inside = project_build_file(cfg, Path(source_str), resolved_root=resolved_root)
                if inside is not None:
                    obj_name = filename or Path(source_str).name
                    obj_key = fold_ident(obj_name) + ".obj"
                    obj_bucket = source_objects.get(obj_key)
                    if obj_bucket is None:
                        source_objects[obj_key] = {inside}
                    else:
                        obj_bucket.add(inside)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            log.warning("cannot resolve data object sources from %s: %s", compilation_db, exc)
    definitions_by_source: dict[Path, set[str]] = {}
    link_map_str = str(link_map)
    is_x86_32 = cfg.arch == "x86_32"
    for entry in scan.globals.values():
        if entry.link_symbol:
            spellings: tuple[str, ...] = (entry.link_symbol,)
        elif is_x86_32:
            spellings = ("_" + entry.name, entry.name)
        else:
            spellings = (entry.name,)
        if any(name in function_symbols for name in spellings):
            continue
        linked = next((symbols[name] for name in spellings if name in symbols), None)
        if linked is None:
            providers = common.get(entry.link_symbol, []) if entry.link_symbol else []
            if len(providers) == 1:
                library, member, archive_hash = providers[0]
                entry.library_owners.append(
                    {
                        "symbol": entry.link_symbol,
                        "library": library,
                        "member": member,
                        "map": link_map_str,
                        "map_hash": map_hash,
                        "archive_hash": archive_hash,
                        "evidence": "link-map+archive-symbol",
                    }
                )
            continue
        evidence = {
            "symbol": linked.name,
            "linked_va": f"0x{linked.va:08x}",
            "map": link_map_str,
            "map_hash": map_hash,
        }
        if linked.library:
            entry.library_owners.append(
                {
                    **evidence,
                    "library": linked.library,
                    "member": linked.member,
                    "evidence": "link-map",
                }
            )
        elif linked.object and not entry.defined_in:
            source_candidates = source_objects.get(
                fold_ident(PureWindowsPath(linked.object).name), set()
            )
            if len(source_candidates) == 1:
                source_path = next(iter(source_candidates))
                from rebrew.c_syntax.parser import find_variable_roles
                from rebrew.utils import read_source_text, rel_display_path

                if source_path not in definitions_by_source:
                    try:
                        definitions_by_source[source_path], _, _ = find_variable_roles(
                            read_source_text(source_path)[0]
                        )
                    except OSError:
                        definitions_by_source[source_path] = set()
                source_definitions = definitions_by_source[source_path]
                display = rel_display_path(source_path, cfg.reversed_dir)
                if entry.name in source_definitions:
                    entry.defined_in.append(display)
                elif entry.link_symbol:
                    entry.generated_owners.append(
                        f"{display} (compiler literal)"
                        if entry.storage_kind == "literal"
                        else f"{display}:{linked.name}"
                    )
            elif entry.link_symbol:
                entry.generated_owners.append(f"{linked.object}:{linked.name}")
        elif linked.common:
            candidates = common.get(linked.name, [])
            # Several selected COMMON providers may be coalesced. The map did
            # not identify a unique provider, so do not pick the first one.
            if len(candidates) == 1:
                library, member, archive_hash = candidates[0]
                entry.library_owners.append(
                    {
                        **evidence,
                        "library": library,
                        "member": member,
                        "evidence": "link-map+archive",
                        "archive_hash": archive_hash,
                    }
                )

    resolve_backing_owners(scan)


def resolve_backing_owners(scan: ScanResult) -> None:
    """Propagate owners through explicit backing relationships, leaving cycles unknown."""
    # Aliases inherit the backing object's owner without claiming another
    # definition. Resolve chains in O(N) via memoized DFS and leave cycles unresolved.
    # The walk keeps its own stack: a chain has no depth limit.
    globals_map = scan.globals
    resolved: set[str] = set()
    cycle_nodes: list[str] = []

    def _backing_owners(backing: GlobalEntry) -> list[str]:
        return [
            *backing.defined_in,
            *backing.generated_owners,
            *(f"{owner['library']}:{owner['member']}" for owner in backing.library_owners),
        ]

    def _resolve(name: str) -> None:
        # Names waiting for their backing's owners, outermost first.
        path: list[str] = []
        visiting: set[str] = set()
        while name not in resolved:
            entry = globals_map[name]
            if not entry.backing or entry.generated_owners:
                resolved.add(name)
                break
            backing = globals_map.get(entry.backing)
            if backing is None or backing is entry:
                resolved.add(name)
                break
            if entry.backing in visiting:
                cycle_nodes.append(name)
                break
            visiting.add(name)
            path.append(name)
            name = entry.backing
        for pending in reversed(path):
            entry = globals_map[pending]
            if owners := _backing_owners(globals_map[entry.backing]):
                entry.generated_owners.extend(f"{owner} (via {entry.backing})" for owner in owners)
            resolved.add(pending)

    for name, entry in globals_map.items():
        if not entry.backing or entry.generated_owners:
            resolved.add(name)
            continue
        _resolve(name)

    if cycle_nodes:
        # Rare case: a cycle node whose peer had direct defined_in owners.
        for _ in range(len(cycle_nodes)):
            changed = False
            for name in cycle_nodes:
                entry = globals_map[name]
                if not entry.backing or entry.generated_owners:
                    continue
                backing = globals_map.get(entry.backing)
                if backing is None or backing is entry:
                    continue
                if owners := _backing_owners(backing):
                    entry.generated_owners.extend(
                        f"{owner} (via {entry.backing})" for owner in owners
                    )
                    changed = True
            if not changed:
                break
