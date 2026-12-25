"""Shared .data/.bss placement model for byte-identity builds.

The linked ``.data`` section is the concatenation of per-TU contributions in
link order.  For the layout to converge to the original (byte-identity), the
raw region must be filled byte-exact and the BSS tail must reach the
reference's VirtualSize.  This module provides the shared machinery used by
``rebrew data layout audit`` and ``rebrew data layout fill`` (and
``rebrew build check-data-placement``):

- ``link_objects``: the link's object files in link order (objects*.rsp);
- ``obj_section_symbols`` lists section sizes and owned symbols;
- ``data_symbols``: the .data symbol map from ``rebrew-data.toml``;
- ``owner_of``: the most-referencing TU for a set of symbols;
- ``fill_data`` / ``insert_definition``: write ``_dpad_<addr>[N]`` pads into
  an owning TU's source.

All addresses are full image VAs; the section geometry (``data_base``,
``raw_end``, ``section_end``) comes from the layout package
(``layout/<target>/rebrew-layout.toml``), so nothing is hardcoded per project.
"""

from __future__ import annotations

import functools
import logging
import re
from collections import defaultdict
from threading import Lock
lazy import io
lazy import math
lazy import struct
lazy from collections.abc import Iterable, Iterator, Sequence
lazy from functools import partial
lazy from pathlib import Path
lazy from typing import Any, overload

lazy from rebrew.c_syntax.parser import (
    FILE_SCOPE_CONTAINERS,
    abstract_pointer_array_dimensions,
    array_type_shape,
    is_pointer_to_array,
    mask_msvc_syntax,
    node_text,
    parse_c_source,
)
lazy from rebrew.c_syntax.types import array_declarator_brackets, unwrap_declarator
lazy from rebrew.fact_cache import FactCache
lazy from rebrew.formats.binary_loader import load_binary
lazy from rebrew.formats.coff import load_coff
lazy from rebrew.metadata.data import iter_data_symbols, load_data_document
lazy from rebrew.source.c_rename import c_name_from_symbol
lazy from rebrew.source.discovery import files_with_ext, is_folded_suffix
lazy from rebrew.utils import atomic_write_text as atomic_write_text
lazy from rebrew.utils import (
    fold_ident,
    is_racy_stat,
    join_source_lines,
    load_tomllib,
    parse_c_integer_literal,
    preset_module_key,
    read_source_text,
    resolved_path,
    split_source_lines,
)
lazy from rebrew.workspace.config import config_path


def scan_files(src_dir: Path, shared_dir: Path | None = None) -> list[Path]:
    """``*.c`` files under *src_dir* plus the shared tree (deduplicated).

    DATA bindings in ``src/shared`` belong to every target; a ``reversed_dir``
    -only scan misses them (data layout fill never pads them, data layout own
    never owns them).  A ``None`` or missing *shared_dir* scans only *src_dir*.
    """
    files = files_with_ext(src_dir, {".c"})
    if shared_dir is not None:
        try:
            is_same = resolved_path(shared_dir) == resolved_path(src_dir)
        except OSError:
            is_same = False
        if not is_same and shared_dir.is_dir():
            # Resolve each candidate once via the lstat memo, which repeated
            # scans (status/todo/layout) reuse.
            seen = {resolved_path(p) for p in files}
            for p in files_with_ext(shared_dir, {".c"}):
                if resolved_path(p) not in seen:
                    files.append(p)
    return files


# ---------------------------------------------------------------------------
# Link order + per-TU symbol inventory (objdump-based)
# ---------------------------------------------------------------------------

_OBJ_RE = re.compile(r'"([^"]+\.obj)"|(?:^|\s)(\S+\.obj)(?=\s|$)')
_LINK_OUTPUT_RE = re.compile(
    r'(?<!\S)(?:"/out:([^"]+)"|(?:/out:|-o[ \t]+)(?:"([^"]+)"|([^"\s]+)))(?=\s|$)',
    re.IGNORECASE,
)
_WS_RE = re.compile(r"\s+")
_INDENT_RE = re.compile(r"[ \t]*")
_CMAKE_DIR_RE = re.compile(r"^.*?CMakeFiles/[^/]+\.dir/")
_EXTERN_WORD_RE = re.compile(r"\bextern\b\s*")
_EXTERN_AT_START_RE = re.compile(r"extern\b")
_INIT_RE = re.compile(r"=\s*(\{[^;]*\}|[^;]+);?$")
_ARRAY_SIZE_RE = re.compile(r"\[(\d+)\]")
_NON_WORD_RE = re.compile(r"\W")
_C_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|__int64")
_PAD_INSERT_RE = re.compile(r"(\n)(?=\s*(?:extern|static|__declspec|(?://|/\*) ADDRESS:))")
#: ``converge_layout`` reply reason for a TU it did not measure.
_SKIP_SOURCE_NEWER = "source newer than object"


#: How many offending paths a fix_ownership error or rollback-failure message
#: names before it stops listing; a tree-wide permission problem would
#: otherwise print one line per source file.
_UNREADABLE_REPORT_LIMIT = 10

_logger = logging.getLogger(__name__)


def link_objects(root: Path, target: str | None = None) -> list[Path]:
    """The build's object files in link order.

    A build directory that holds several targets needs *target* (the linked
    file name, e.g. ``game.exe``); the ``/out:<target>`` line in each
    ``link.txt`` then picks that target's rsp directory instead of the first by
    name, which silently read another target's objects.  CMake builds are read
    from ``build/CMakeFiles/*/objects*.rsp``, which preserves the link order.
    Without response files, approximate link order by sorting object names
    in out/ or build/. The Makefile may link them in a different order.
    """
    objects = _cmake_rsp_objects(root / "build", target)
    if objects is not None:
        return objects
    for obj_dir in ("out", "build"):
        obj_path = root / obj_dir
        if not obj_path.is_dir():
            continue
        # Case-insensitive suffix: MSVC/CMake on Windows spell objects
        # ``.OBJ``/``.O``, and this fallback reads their output, not ours.
        objs = sorted(
            p for p in obj_path.iterdir() if p.is_file() and is_folded_suffix(p, ".obj", ".o")
        )
        if objs:
            return objs
    raise FileNotFoundError(
        "no build/CMakeFiles/*/objects*.rsp or out|build/*.obj found — build the project first"
    )


def cmake_link_dir(dirs: list[Path], target: str) -> Path:
    """The one CMake target directory in *dirs* whose ``link.txt`` writes *target*.

    *target* is the linked file name (e.g. ``game.dll``), matched against each
    ``/out:`` or ``-o`` output.  Raises :class:`ValueError` when none or several match.
    """
    wanted = fold_ident(config_path(target).name)
    matches = []
    for candidate in dirs:
        link_txt = candidate / "link.txt"
        if not link_txt.is_file():
            continue
        command = link_txt.read_text(encoding="utf-8", errors="replace")
        outputs = {
            fold_ident(config_path(a or b or c).name)
            for a, b, c in _LINK_OUTPUT_RE.findall(command)
        }
        if wanted in outputs:
            matches.append(candidate)
    if len(matches) != 1:
        detail = "ambiguous" if matches else "unresolved"
        raise ValueError(f"{detail} CMake link output for {target!r}")
    return matches[0]


def _cmake_rsp_objects(build_dir: Path, target: str | None = None) -> list[Path] | None:
    """Objects from a CMake build's ``objects*.rsp`` in link order.

    ``build_dir`` is the CMake binary directory (the one holding
    ``CMakeFiles/``).  Returns ``None`` when that directory has no rsp files, so
    a Makefile-style tree can fall back to scanning its object directory.
    """
    rsp_dirs = sorted({path.parent for path in (build_dir / "CMakeFiles").glob("*/objects*.rsp")})
    if not rsp_dirs:
        return None
    chosen = cmake_link_dir(rsp_dirs, target) if target else rsp_dirs[0]
    text = "\n".join(
        path.read_text(encoding="utf-8", errors="surrogateescape")
        for path in sorted(chosen.glob("objects*.rsp"))
    )
    # Wine/MSVC CMake rsp lines may use ``\\`` separators; on POSIX that
    # would become a single literal path component without normalization.
    return [build_dir / config_path(a or b) for a, b in _OBJ_RE.findall(text)]


def link_objects_in(build_dir: Path, target: str | None = None) -> list[Path]:
    """Objects of a build tree whose CMake binary directory is not ``build/``."""
    objects = _cmake_rsp_objects(build_dir, target)
    if objects is None:
        raise FileNotFoundError(f"no CMakeFiles/*/objects*.rsp under {build_dir}")
    return objects


def _parse_obj_sections_and_symbols(
    obj: Path,
) -> tuple[dict[int, str], dict[str, int], tuple[tuple[int, int, str], ...]]:
    """Parse section sizes and symbol table from a COFF or ELF object via LIEF."""
    try:
        raw = obj.read_bytes()
    except OSError as exc:
        raise RuntimeError(f"cannot read object file {obj}: {exc}") from exc

    if raw[:4] == b"\x7fELF":
        from rebrew.formats.binary_loader import lief

        elf = lief.ELF.parse(io.BytesIO(raw))
        if elf is None:
            raise RuntimeError(f"failed to parse ELF object {obj}")
        secname: dict[int, str] = {}
        sizes: dict[str, int] = {}
        for idx, sec in enumerate(elf.sections):
            name = str(sec.name)
            secname[idx] = name
            if name:
                sizes[name] = sizes.get(name, 0) + int(sec.size)
        rows = tuple(
            (int(sym.shndx) + 1, int(sym.value), str(sym.name))
            for sym in elf.symbols
            if sym.name and sym.shndx > 0
        )
        return secname, sizes, rows

    loaded = load_coff(raw)
    if loaded is None:
        raise RuntimeError(f"failed to parse COFF object {obj}")
    coff, symbols, names = loaded
    secname = {}
    sizes = {}
    for idx, coff_sec in enumerate(coff.sections):
        name = str(coff_sec.name).rstrip("\x00")
        secname[idx] = name
        # COFF .bss carries its size in SizeOfRawData with PointerToRawData == 0.
        sec_size = max(int(coff_sec.sizeof_raw_data), int(coff_sec.virtual_size))
        sizes[name] = sizes.get(name, 0) + sec_size
    rows = tuple(
        (int(sym.section_idx), int(sym.value), sym_name)
        for sym, sym_name in zip(symbols, names, strict=True)
        if sym.section_idx > 0 and sym_name
    )
    return secname, sizes, rows


_OBJ_TABLE_CACHE: dict[
    tuple[str, int, int, int, int],
    tuple[dict[int, str], dict[str, int], tuple[tuple[int, int, str], ...]],
] = {}
_OBJ_TABLE_CACHE_MAX = 1024
_OBJ_TABLE_LOCK = Lock()


def _obj_table(
    obj: Path,
) -> tuple[dict[int, str], dict[str, int], tuple[tuple[int, int, str], ...]]:
    """Stat-cached ``(secname, sizes, symbol_rows)`` parsed once via LIEF."""
    try:
        st = obj.stat()
        key = (str(obj), st.st_mtime_ns, st.st_size, st.st_ino, st.st_ctime_ns)
    except OSError:
        return _parse_obj_sections_and_symbols(obj)
    # Inside the racily-clean window a same-size rewrite shares this key
    # while its bytes differ: never trust or publish a stat-keyed parse
    # there (``utils.is_racy_stat``); a fresh ctime covers restored-mtime
    # swaps the same way ``compiler.compile`` guards its native memo.
    racy = is_racy_stat(st.st_mtime_ns) or is_racy_stat(st.st_ctime_ns)
    if not racy:
        with _OBJ_TABLE_LOCK:
            hit = _OBJ_TABLE_CACHE.get(key)
            if hit is not None:
                # Hand out copies: the cached dicts are shared across verify
                # workers, so a caller's in-place write would poison every
                # later lookup (the omf16 memo copies for the same reason).
                return dict(hit[0]), dict(hit[1]), hit[2]
    parsed = _parse_obj_sections_and_symbols(obj)
    if not racy:
        with _OBJ_TABLE_LOCK:
            if key not in _OBJ_TABLE_CACHE and len(_OBJ_TABLE_CACHE) >= _OBJ_TABLE_CACHE_MAX:
                _OBJ_TABLE_CACHE.pop(next(iter(_OBJ_TABLE_CACHE)))
            _OBJ_TABLE_CACHE[key] = parsed
        return dict(parsed[0]), dict(parsed[1]), parsed[2]
    return parsed


def obj_section_symbols(obj: Path, *sections: str) -> tuple[dict[str, int], dict[str, set[str]]]:
    """``({section: size}, {section: symbols})`` of one object file.

    Only the requested sections are inventoried. Each symbol is the C name:
    ``__g_foo`` stays ``_g_foo`` and ``hook@@12`` is ``hook``.
    """

    secname, sizes, rows = _obj_table(obj)
    buckets: dict[str, set[str]] = {s: set() for s in sections}
    for sec_idx, _value, raw_sym in rows:
        bare = raw_sym.lstrip("_")
        if not bare or bare.startswith((".", "@")):
            continue
        sname = secname.get(sec_idx - 1)
        if sname in buckets:
            buckets[sname].add(c_name_from_symbol(raw_sym))
    return {s: sizes.get(s, 0) for s in sections}, buckets


def _obj_section_symbol_offsets(obj: Path, section: str) -> tuple[int, dict[str, int]]:
    secname, sizes, rows = _obj_table(obj)
    syms: dict[str, int] = {}
    for sec_idx, value, raw_sym in rows:
        bare = raw_sym.lstrip("_")
        if not bare or bare.startswith((".", "@")):
            continue
        if secname.get(sec_idx - 1) == section:
            syms[c_name_from_symbol(raw_sym)] = value
    return sizes.get(section, 0), syms


def obj_data_symbol_offsets(obj: Path) -> tuple[int, dict[str, int]]:
    """(obj .data size, {symbol: offset within the obj's .data}).

    The key is the C name. ``__g_foo`` becomes ``_g_foo`` and ``hook@@12`` becomes ``hook``.
    """
    return _obj_section_symbol_offsets(obj, ".data")


def obj_text_symbol_offsets(obj: Path) -> tuple[int, dict[str, int]]:
    """(obj .text size, {symbol: offset within the obj's .text}).

    The key is the C name. ``__foo`` becomes ``_foo`` and ``hook@@12`` becomes ``hook``.
    Same shape as :func:`obj_data_symbol_offsets`, for the ``.text`` side;
    the primitive ``rebrew build check-text-placement`` walks per TU in link order.
    """
    return _obj_section_symbol_offsets(obj, ".text")


# ---------------------------------------------------------------------------
# Data metadata + layout geometry
# ---------------------------------------------------------------------------


def data_symbols(
    metadata: Path,
    section: str | Sequence[str] | None = ".data",
    module: str | None = None,
) -> dict[str, int]:
    """``{name: full VA}`` for every symbol in *section* of the metadata.

    *module* keeps one target's rows.  A project that holds several binaries
    stores each binary's address for the same name; without the filter the
    last row wins, which is usually another target's.

    *section* is one name, a set of names, or ``None`` for every section.  The
    default (``.data``) is the historical contract; callers that model the
    section tail pass ``(".data", ".bss")``: BSS globals carry
    ``section=".bss"`` (``rebrew data set --type`` / the Ghidra import), so a
    ``.data``-only read silently drops them.
    """
    db = load_data_document(metadata)
    wanted = None if section is None else {section} if isinstance(section, str) else set(section)
    # Fold the filter once: every row used to re-key the same target name.
    module_key = preset_module_key(module) if module is not None else None
    return {
        str(val["name"]): va
        for row_module, va, val in iter_data_symbols(db, None, deepcopy=False)
        if val.get("name")
        and (wanted is None or val.get("section") in wanted)
        and (module_key is None or preset_module_key(row_module) == module_key)
    }


def layout_geometry(project_toml: Path, target: str | None = None) -> tuple[int, int, int]:
    """``(data_base, raw_end, section_end)`` full-VA from the layout package.

    *target* selects the ``layout/<target>/`` package; without it the
    project's ``default_target`` is used, falling back to the first
    ``layout/*/`` package present.  *project_toml* locates the project
    root (its parent dir).
    """
    from rebrew.buildsys.layout_meta import read_layout_geometry

    root = project_toml.parent
    if target:
        return read_layout_geometry(root, target)

    cfg = load_tomllib(project_toml)
    default = str(cfg.get("project", {}).get("default_target") or "")
    if default and (root / "layout" / default / "rebrew-layout.toml").exists():
        return read_layout_geometry(root, default)
    pkgs = (
        sorted((root / "layout").glob("*/rebrew-layout.toml")) if (root / "layout").is_dir() else []
    )
    if pkgs:
        return read_layout_geometry(root, pkgs[0].parent.name)
    raise ValueError(f"no layout package under {root / 'layout'} (run rebrew build layout first)")


def data_section_info(bin_path: Path) -> tuple[bytes, int | None, int | None, str]:
    """``(raw bytes, base VA, raw size, byte order)`` from one binary load.

    Raw bytes are empty when there is no ``.data`` section; callers that
    require the section raise via :func:`data_raw_from_binary` instead.
    """
    info = load_binary(bin_path)
    sec = info.initialized_data_section()
    byte_order = ">" if info.endian == "big" else "<"
    if sec is None:
        return b"", None, None, byte_order
    return (
        info.data[sec.file_offset : sec.file_offset + sec.raw_size],
        sec.va,
        sec.raw_size,
        byte_order,
    )


def _reference_data(bin_path: Path) -> tuple[bytes, str, int | None]:
    """(.data raw bytes, byte-order prefix, pointer width or None) from one binary load."""
    info = load_binary(bin_path)
    sec = info.initialized_data_section()
    if sec is None:
        raise ValueError("no .data section in the reference binary")
    return (
        info.data[sec.file_offset : sec.file_offset + sec.raw_size],
        ">" if info.endian == "big" else "<",
        _POINTER_WIDTHS.get(info.arch),
    )


def data_raw_from_binary(bin_path: Path) -> bytes:
    """The reference's raw .data bytes."""
    return _reference_data(bin_path)[0]


# ---------------------------------------------------------------------------
# Ownership + source edits
# ---------------------------------------------------------------------------

#: Word-only identifier test for :func:`owner_of` fast lookup.
#: ``$`` and other non-word symbols stay on the alternation scan below.
_WORD_NAME_RE = re.compile(r"\w+\Z")
#: Bounded cache for the multi-name alternation fallback in ``owner_of``;
#: the same name set is queried once per ownership pass.
_OWNER_PAT_CACHE_MAX = 64


@functools.lru_cache(maxsize=_OWNER_PAT_CACHE_MAX)
def _owner_pat(names_key: tuple[str, ...]) -> re.Pattern[str]:
    """Whole-word alternation for *names_key*; cached per name set."""
    return re.compile(r"\b(?:" + "|".join(re.escape(n) for n in names_key) + r")\b")


def _read_sources_or_fail(files: list[Path]) -> list[tuple[Path, str]]:
    """``(path, text)`` for every file, or ``OSError`` naming the unreadable ones.

    A skipped TU looks unowned, so its globals get emitted into another unit
    while the skipped file keeps the definitions: duplicate globals at link
    time, from a run that reports edits and moved counts.  Every ownership
    scan therefore fails on the whole set rather than dropping files.
    """
    texts: list[tuple[Path, str]] = []
    unreadable: list[Path] = []
    for f in files:
        try:
            text, _encoding = read_source_text(f)
        except OSError:
            unreadable.append(f)
            continue
        texts.append((f, text))
    if unreadable:
        raise OSError(
            "cannot read "
            f"{len(unreadable)} of {len(files)} source files, so global ownership "
            "cannot be determined: "
            + ", ".join(str(p) for p in unreadable[:_UNREADABLE_REPORT_LIMIT])
            + ("..." if len(unreadable) > _UNREADABLE_REPORT_LIMIT else "")
        )
    return texts


class _IndexedReferences(list[tuple[Path, dict[str, int]]]):
    """Reference-count table with an inverted ``ident -> [(file_idx, count)]`` index.

    Subclasses ``list`` so callers that iterate, index, compare, or pass a
    plain ``list[tuple[Path, dict[str, int]]]`` keep identical semantics, while
    :func:`_owner_from_references` visits only files that mention the queried
    symbol(s) instead of scanning every source file per symbol.
    """

    __slots__ = ("_by_ident", "_indexed_len")

    def __init__(self, items: Iterable[tuple[Path, dict[str, int]]] = ()) -> None:
        super().__init__(items)
        self._by_ident: dict[str, list[tuple[int, int]]] = {}
        self._indexed_len = -1

    def _index(self) -> dict[str, list[tuple[int, int]]]:
        n = len(self)
        if self._indexed_len != n:
            by_ident: dict[str, list[tuple[int, int]]] = {}
            for idx, (_path, counts) in enumerate(self):
                for ident, count in counts.items():
                    if count:
                        postings = by_ident.get(ident)
                        if postings is None:
                            by_ident[ident] = [(idx, count)]
                        else:
                            postings.append((idx, count))
            self._by_ident = by_ident
            self._indexed_len = n
        return self._by_ident

    def best_owner(self, wanted: set[str]) -> Path | None:
        """First file in *self* order whose total hit count across *wanted* is strictly highest."""
        by_ident = self._index()
        if len(wanted) == 1:
            (name,) = wanted
            postings = by_ident.get(name)
            if not postings:
                return None
            best_idx = -1
            best_n = 0
            for idx, count in postings:
                if count > best_n:
                    best_idx = idx
                    best_n = count
            return self[best_idx][0] if best_idx >= 0 else None
        totals: dict[int, int] = {}
        for name in wanted:
            postings = by_ident.get(name)
            if postings:
                for idx, count in postings:
                    totals[idx] = totals.get(idx, 0) + count
        if not totals:
            return None
        best_idx = -1
        best_n = 0
        for idx, count in totals.items():
            if count > best_n or (count == best_n and idx < best_idx):
                best_idx = idx
                best_n = count
        return self[best_idx][0] if best_idx >= 0 else None


def _identifier_counts(text: str) -> dict[str, int]:
    """Occurrences of each ``identifier`` token in *text*, outside comments and literals."""
    tree, data = parse_c_source(mask_msvc_syntax(text))
    counts: dict[str, int] = {}
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind in ("comment", "string_literal", "char_literal"):
            continue
        if kind == "identifier":
            word = node_text(node, data)
            counts[word] = counts.get(word, 0) + 1
        else:
            stack.extend(node.named_children)
    return counts


def reference_counts(
    files: list[Path], texts: list[tuple[Path, str]] | None = None, *, root: Path | None = None
) -> list[tuple[Path, dict[str, int]]]:
    """AST identifier reference counts for each readable file, in *files* order.

    ``fill_data`` and ``own_data_globals`` ask for an owner once per symbol.
    Counting ``tree-sitter-c`` ``identifier`` nodes once answers every later
    owner query while ignoring comments and string literals. *texts* shares
    one read of *files* with a sibling scan (see :func:`_existing_pad_names`).
    *root* names the scanned tree in the persistent fact cache (default: the
    first file's directory).
    """

    indexed = _IndexedReferences()
    sources = texts if texts is not None else _read_sources_or_fail(files)
    if not sources:
        return indexed
    with FactCache(root or sources[0][0].parent, "identifiers", __file__) as facts:
        for f, text in sources:
            source = text.encode("utf-8", errors="surrogateescape")
            counts = facts.get(source, partial(_identifier_counts, text))
            if counts:
                indexed.append((f, counts))
    return indexed


def _owner_from_references(
    names: list[str], references: list[tuple[Path, dict[str, int]]]
) -> Path | None:
    """First file whose whole-word hits of *names* are strictly the most."""
    wanted = set(names)
    if isinstance(references, _IndexedReferences):
        return references.best_owner(wanted)
    best: Path | None = None
    best_n = 0
    for path, counts in references:
        n = sum(counts.get(name, 0) for name in wanted)
        if n > best_n:
            best = path
            best_n = n
    return best


def owner_of(
    names: list[str],
    files: list[Path],
    references: list[tuple[Path, dict[str, int]]] | None = None,
    texts: Sequence[tuple[Path, str]] | None = None,
) -> Path | None:
    """The most-referencing file over *names* (None when nothing references them).

    *references* is a :func:`reference_counts` table for *files*.  It is used
    when every name is one word (``\\w+``): that count matches ``\\bname\\b``,
    including a name that is a prefix of another.  A repeated name is counted
    once, as in the alternation.  Any other name (a ``$`` in the symbol) falls
    back to a fresh scan so the match is unchanged.  *texts* reuses already-read
    ``(path, text)`` pairs on that fallback path.
    """
    if not names:
        return None
    if references is not None and all(_WORD_NAME_RE.fullmatch(name) for name in names):
        return _owner_from_references(names, references)
    # One alternation instead of N separate compiles × findall passes.
    pat = _owner_pat(tuple(names))
    counts: dict[Path, int] = defaultdict(int)
    for f, t in texts if texts is not None else _read_sources_or_fail(files):
        n = len(pat.findall(t))
        if n:
            counts[f] = n
    if not counts:
        return None
    return max(counts, key=lambda p: counts[p])


_HEX_BYTE: tuple[str, ...] = tuple(f"0x{b:02x}" for b in range(256))


def hex_list(data: bytes) -> str:
    """A C array-initializer body for *data* (16 bytes per line, comma-separated)."""
    lut = _HEX_BYTE
    out = [
        "    " + ", ".join(lut[b] for b in data[i : i + 16]) + "," for i in range(0, len(data), 16)
    ]
    return "{\n" + "\n".join(out) + "\n}"


class _ByteCharMap:
    """Byte-offset to char-index conversion for one ``(text, raw)`` pair.

    Tree-sitter reports byte offsets; a non-ASCII TU makes their char
    indices differ.  Decoding the prefix per declaration is quadratic in
    file size, so callers that convert many offsets share one map: offsets
    arrive in file order, and each step decodes only the bytes since the
    previous offset.  An out-of-order offset falls back to a prefix decode.
    """

    __slots__ = ("_ascii", "_chars", "_prev_byte", "_raw")

    def __init__(self, text: str, raw: bytes) -> None:
        self._raw = raw
        self._ascii = len(raw) == len(text)
        self._prev_byte = 0
        self._chars = 0

    def char(self, byte_offset: int) -> int:
        """Char index for *byte_offset*."""
        if self._ascii:
            return byte_offset
        if byte_offset < self._prev_byte:
            return len(self._raw[:byte_offset].decode("utf-8", errors="surrogateescape"))
        self._chars += len(
            self._raw[self._prev_byte : byte_offset].decode("utf-8", errors="surrogateescape")
        )
        self._prev_byte = byte_offset
        return self._chars


def _line_indent_start(text: str, char_start: int) -> int:
    """Walk back from *char_start* over leading spaces/tabs on the same line."""
    pos = char_start
    while pos > 0 and text[pos - 1] in (" ", "\t"):
        pos -= 1
    return pos


def _iter_file_scope_decls(text: str) -> Iterator[tuple[Any, bytes]]:
    """Yield ``(declaration_node, raw_bytes)`` for every file-scope declaration in *text*."""

    masked = mask_msvc_syntax(text)
    tree, _masked_bytes = parse_c_source(masked)
    raw = text.encode("utf-8", errors="surrogateescape")
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        kind = node.type
        if kind == "declaration" and not node.has_error:
            yield node, raw
            continue
        if kind in FILE_SCOPE_CONTAINERS:
            stack.extend(reversed(node.named_children))


def _analyze_var_declarator(declarator: Any, raw: bytes) -> tuple[str, bool, str, str] | None:
    """Analyze a non-function variable declarator.

    Returns ``(name, is_pointer_to_array, own_brackets, pointer_prefix)`` or
    ``None`` when *declarator* is a plain function prototype or has no name.

    - ``is_pointer_to_array`` is True for ``(*name)[N]`` / ``(**name)[N]`` where
      the brackets sit outside the parentheses on the pointee.
    - ``own_brackets`` is the object's own dimension suffix (e.g. ``[0x10]``,
      ``[2][4]``, ``[2]`` for ``(*table[2])[3]``).
    - ``pointer_prefix`` is the raw pointer/convention/qualifier slice before
      the identifier when the declarator wraps a pointer around an array
      (e.g. ``*``, ``** const``, ``__cdecl *``).
    """
    from rebrew.c_syntax.parser import declares_function

    if declarator.type == "init_declarator":
        declarator = declarator.child_by_field_name("declarator")
    if declarator is None or declares_function(declarator):
        return None

    unwrapped = unwrap_declarator(declarator)
    if unwrapped is None:
        return None
    inner_target, found_paren, outer_array_count = unwrapped

    has_ptr = False
    cur = inner_target
    while cur is not None and cur.type == "pointer_declarator":
        has_ptr = True
        cur = cur.child_by_field_name("declarator")

    bracket_parts: list[str] = []
    while cur is not None and cur.type == "array_declarator":
        bracket_parts.append(array_declarator_brackets(cur, raw))
        cur = cur.child_by_field_name("declarator")

    if cur is None or cur.type != "identifier":
        return None

    name = node_text(cur, raw)
    bracket_parts.reverse()
    own_brackets = "".join(bracket_parts)

    is_ptr_to_array = (
        found_paren is not None and has_ptr and not own_brackets and outer_array_count > 0
    )

    pointer_prefix = ""
    if has_ptr and own_brackets:
        # Raw text from inside '(' (or start of pointer_declarator) up to the identifier.
        if found_paren is not None:
            open_byte = int(found_paren.start_byte)
            if open_byte < len(raw) and raw[open_byte : open_byte + 1] == b"(":
                open_byte += 1
            prefix_raw = raw[open_byte : int(cur.start_byte)].decode(
                "utf-8", errors="surrogateescape"
            )
        else:
            prefix_raw = raw[int(inner_target.start_byte) : int(cur.start_byte)].decode(
                "utf-8", errors="surrogateescape"
            )
        pointer_prefix = _WS_RE.sub(" ", prefix_raw).strip()

    return name, is_ptr_to_array, own_brackets, pointer_prefix


def _decl_has_extern(decl_node: Any, raw: bytes) -> bool:

    return any(
        c.type == "storage_class_specifier" and node_text(c, raw) == "extern"
        for c in decl_node.named_children
    )


def _iter_file_scope_vars(
    text: str, *, single: bool = False, init: bool | None = None
) -> Iterator[tuple[Any, Any, tuple[str, bool, str, str], bytes]]:
    """Yield ``(decl_node, child, analyzed, raw)`` for file-scope variable declarators."""
    for decl_node, raw in _iter_file_scope_decls(text):
        declarators = decl_node.children_by_field_name("declarator")
        if single and len(declarators) != 1:
            continue
        for child in declarators:
            if init is not None and (child.type == "init_declarator") != init:
                continue
            analyzed = _analyze_var_declarator(child, raw)
            if analyzed is not None:
                yield decl_node, child, analyzed, raw


def _insertion_spans(
    text: str,
) -> tuple[
    dict[tuple[str, bool], tuple[int, int]],
    dict[str, tuple[int, int, str, str]],
    dict[tuple[str, bool], tuple[int, int]],
]:
    """One parse serving :func:`insert_definition`'s three span lookups.

    Returns ``(extern_spans, definitions, plain_spans)`` (first declaration wins).
    One parse serves all three span lookups per inserted definition.
    """
    extern_spans: dict[tuple[str, bool], tuple[int, int]] = {}
    plain_spans: dict[tuple[str, bool], tuple[int, int]] = {}
    definitions: dict[str, tuple[int, int, str, str]] = {}
    converter: _ByteCharMap | None = None
    for decl_node, child, (var_name, is_ptr_to_arr, own_brackets, _), raw in _iter_file_scope_vars(
        text, single=True
    ):
        if converter is None:
            converter = _ByteCharMap(text, raw)
        start = _line_indent_start(text, converter.char(int(decl_node.start_byte)))
        end = converter.char(int(decl_node.end_byte))
        if child.type == "init_declarator":
            if var_name not in definitions:
                decl_inner = child.child_by_field_name("declarator")
                type_end = (
                    int(decl_inner.start_byte) if decl_inner is not None else int(child.start_byte)
                )
                typ = _WS_RE.sub(
                    " ",
                    raw[int(decl_node.start_byte) : type_end].decode(
                        "utf-8", errors="surrogateescape"
                    ),
                ).strip()
                definitions[var_name] = (start, end, typ, own_brackets)
            continue
        key = (var_name, bool(own_brackets) or is_ptr_to_arr)
        spans = extern_spans if _decl_has_extern(decl_node, raw) else plain_spans
        if key not in spans:
            spans[key] = (start, end)
    return extern_spans, definitions, plain_spans


def _declared_base_types_map(text: str) -> dict[str, set[str]]:
    """Every file-scope name in *text* mapped to its declared base C types."""

    found: dict[str, set[str]] = {}
    for decl_node, _child, analyzed, raw in _iter_file_scope_vars(text):
        type_parts = [
            node_text(c, raw)
            for c in decl_node.named_children
            if c.type
            in (
                "type_qualifier",
                "primitive_type",
                "sized_type_specifier",
                "type_identifier",
                "struct_specifier",
                "enum_specifier",
                "union_specifier",
            )
        ]
        base = _WS_RE.sub(" ", " ".join(type_parts)).strip()
        if base:
            found.setdefault(analyzed[0], set()).add(base)
    return found


def insert_definition(
    f: Path,
    name: str,
    ctype: str,
    size: int,
    init_text: str | None,
    dry_run: bool,
    is_array: bool = True,
    *,
    array_suffix: str = "",
    _text: tuple[str, str] | None = None,
) -> bool:
    """Define ``ctype name = init;`` / ``ctype name[size] = init;`` in *f*."""
    result = _insert_definition_text(
        f,
        name,
        ctype,
        size,
        init_text,
        dry_run,
        is_array,
        array_suffix=array_suffix,
        _text=_text,
    )
    return result[0] if isinstance(result, tuple) else result


@overload
def _insert_definition_text(
    f: Path,
    name: str,
    ctype: str,
    size: int,
    init_text: str | None,
    dry_run: bool,
    is_array: bool = True,
    *,
    array_suffix: str = "",
    _text: tuple[str, str],
) -> tuple[bool, str]: ...


@overload
def _insert_definition_text(
    f: Path,
    name: str,
    ctype: str,
    size: int,
    init_text: str | None,
    dry_run: bool,
    is_array: bool = True,
    *,
    array_suffix: str = "",
    _text: None = None,
) -> bool: ...


def _insert_definition_text(
    f: Path,
    name: str,
    ctype: str,
    size: int,
    init_text: str | None,
    dry_run: bool,
    is_array: bool = True,
    *,
    array_suffix: str = "",
    _text: tuple[str, str] | None = None,
) -> bool | tuple[bool, str]:
    """Define ``ctype name = init;`` / ``ctype name[size] = init;`` in *f*.

    Replaces an existing matching ``extern`` declaration in place (keeping its
    indentation); replaces an existing definition of *name* in place so a
    re-run does not append a duplicate; appends only when the TU has neither.
    With ``is_array=False`` a scalar ``TYPE name = value;`` is emitted.

    *_text* supplies an already-read ``(text, encoding)`` buffer for a
    batch pass: the definition is inserted into the buffer and
    ``(changed, new_text)`` is returned (not written) so the caller can
    accumulate every change to one TU in memory instead of re-reading,
    re-parsing, and re-writing the file per symbol. Without ``_text``
    returns ``bool`` and the file is read and written as before.
    """
    # Preserve legacy source encodings (Shift-JIS / CP1252): reading as UTF-8
    # with errors="replace" and writing UTF-8 permanently corrupts non-ASCII
    # comments/strings (e.g. Japanese game TUs). Same convention as
    # annotation / climb / rename write-backs.
    text, encoding = _text if _text is not None else read_source_text(f)
    suffix = (array_suffix or f"[{size}]") if is_array else ""
    def_line = f"{ctype} {name}{suffix}"
    if init_text:
        def_line += f" = {init_text}"
    def_line += ";"

    def _replace_span(span: tuple[int, int]) -> str:
        start, end = span
        indent_m = _INDENT_RE.match(text[start:])
        indent = indent_m.group(0) if indent_m else ""
        replacement = indent + def_line
        return text if text[start:end] == replacement else text[:start] + replacement + text[end:]

    def _with(new_text: str) -> bool | tuple[bool, str]:
        if _text is not None:
            return (new_text != text, new_text)
        if not dry_run and new_text != text:
            atomic_write_text(f, new_text, encoding=encoding)
        return True

    if name not in text:
        lines = split_source_lines(text)
        lines.append(def_line)
        return _with(join_source_lines(text, lines))
    extern_spans, definitions, plain_spans = _insertion_spans(text)
    extern_span = extern_spans.get((name, is_array))
    if extern_span is not None:
        return _with(_replace_span(extern_span))

    # Idempotent re-run: an existing definition (with initializer) must be
    # replaced in place; appending would leave two definitions of *name*.
    found = definitions.get(name)
    if found is not None:
        start, end, _typ, _sz = found
        return _with(_replace_span((start, end)))

    # No-init pads / tentative defs (``unsigned char _dpad_N[K];``) are not
    # matched by ``_find_definition`` (it requires ``=``); replace those too.
    existing_span = plain_spans.get((name, is_array))
    if existing_span is not None:
        return _with(_replace_span(existing_span))

    lines = split_source_lines(text)
    lines.append(def_line)
    return _with(join_source_lines(text, lines))


def _apply_batch_definitions(
    text: str,
    items: Sequence[tuple[str, str, int, str | None, bool, str]],
) -> str:
    """Insert or replace many distinct definitions in *text* with at most one AST parse.

    Each item is ``(name, ctype, size, init_text, is_array, array_suffix)``.
    Matches :func:`_insert_definition_text` semantics while avoiding O(K * L)
    re-parses and string copies when one TU absorbs many globals or pads.
    """
    if not items:
        return text
    need_spans = any(name in text for name, *_rest in items)
    extern_spans, definitions, plain_spans = _insertion_spans(text) if need_spans else ({}, {}, {})
    replacements: list[tuple[int, int, str]] = []
    appends: list[str] = []
    for name, ctype, size, init_text, is_array, array_suffix in items:
        suffix = (array_suffix or f"[{size}]") if is_array else ""
        def_line = f"{ctype} {name}{suffix}"
        if init_text:
            def_line += f" = {init_text}"
        def_line += ";"
        span: tuple[int, int] | None = None
        if need_spans and name in text:
            span = extern_spans.get((name, is_array))
            if span is None:
                found = definitions.get(name)
                if found is not None:
                    span = (found[0], found[1])
                else:
                    span = plain_spans.get((name, is_array))
        if span is not None:
            start, end = span
            indent_m = _INDENT_RE.match(text[start:])
            indent = indent_m.group(0) if indent_m else ""
            replacement = indent + def_line
            if text[start:end] != replacement:
                replacements.append((start, end, replacement))
        else:
            appends.append(def_line)
    if replacements:
        parts: list[str] = []
        pos = 0
        for start, end, repl in sorted(replacements):
            if start < pos:
                continue
            parts.append(text[pos:start])
            parts.append(repl)
            pos = end
        parts.append(text[pos:])
        text = "".join(parts)
    if appends:
        lines = split_source_lines(text)
        lines.extend(appends)
        text = join_source_lines(text, lines)
    return text


# ---------------------------------------------------------------------------
# layout-audit
# ---------------------------------------------------------------------------


def audit_layout(
    root: Path, metadata: Path, section: str = ".data", target: str | None = None
) -> dict[str, Any]:
    """Per-TU span/order feasibility report for *section* (``.data`` or ``.rdata``).

    Returns rows (per TU: symbol count, min/max addr, section sizes, flags),
    the violation count, and the unowned/duplicate-owned symbol lists.
    ``.bss`` symbols ride along for ordering context in ``.data`` mode only.
    """
    build_target: str | None
    if (root / "rebrew-project.toml").is_file():
        build_target = _converge_target(root, target)
        module = _target_module(root, build_target)
    else:
        build_target = target
        module = None
    toml = data_symbols(metadata, section, module=module)
    owner: dict[str, list[str]] = defaultdict(list)
    rows: list[dict[str, Any]] = []
    violations = 0
    extra = (".bss",) if section == ".data" else ()
    for obj in link_objects(root, build_target):
        # Normalize separators before cutting at the CMake `.dir` segment:
        # on Windows ``str(obj)`` spells the tail with backslashes, so a
        # literal ".dir/" split never matches and the row keeps the whole
        # absolute path (drive included) instead of the source-relative name.
        name = str(obj).replace("\\", "/").split(".dir/")[-1]
        try:
            sizes, buckets = obj_section_symbols(obj, section, *extra)
        except RuntimeError as exc:
            # Record the broken TU and keep auditing the rest; a visible
            # OBJDUMP_ERROR row beats both a crash and silent zero sizes.
            rows.append(
                {
                    "obj": name,
                    "dsize": 0,
                    "bsize": 0,
                    "dsyms": [],
                    "bsyms": [],
                    "min_addr": 0,
                    "max_addr": 0,
                    "flags": ["OBJDUMP_ERROR"],
                    "error": str(exc),
                }
            )
            violations += 1
            continue
        syms = buckets.get(section, set())
        bsyms = buckets.get(".bss", set()) if extra else set()
        rows.append(
            {
                "obj": name,
                "dsize": sizes.get(section, 0),
                "bsize": sizes.get(".bss", 0) if extra else 0,
                "dsyms": sorted(syms),
                "bsyms": sorted(bsyms),
            }
        )
        for sym in syms | bsyms:
            if sym in toml:
                owner[sym].append(name)

    prev_max: int | None = None
    for r in rows:
        if "error" in r:
            continue  # already flagged; nothing to order/score
        all_syms: set[str] = set(r["dsyms"]) | set(r["bsyms"])
        vas = sorted(toml[s] for s in all_syms if s in toml)
        lo = vas[0] if vas else 0
        hi = vas[-1] if vas else 0
        flags: list[str] = []
        if vas and prev_max is not None and lo < prev_max:
            flags.append("ORDER")
            violations += 1
        if vas and hi - lo > 0x4000:
            flags.append("SPAN")
            violations += 1
        r["min_addr"] = lo
        r["max_addr"] = hi
        r["flags"] = flags
        if hi:
            prev_max = max(prev_max or 0, hi)

    unowned = sorted((s for s in toml if s not in owner), key=lambda s: toml[s])
    dup = {s: fs for s, fs in owner.items() if len(fs) > 1}
    return {
        "rows": rows,
        "violations": violations,
        "unowned": [(s, toml[s]) for s in unowned],
        "duplicate_owned": sorted(((s, toml[s], fs) for s, fs in dup.items()), key=lambda t: t[1]),
    }


# ---------------------------------------------------------------------------
# fill-data (byte-exact raw region + BSS sizing)
# ---------------------------------------------------------------------------


_PAD_DECL_RE = re.compile(r"unsigned char (_dpad_[0-9a-f]+)\s*\[")


def _existing_pad_names(
    files: Sequence[Path], texts: Sequence[tuple[Path, str]] | None = None
) -> set[str]:
    """Names of pads this tree already declares, in any owner TU.

    A pad is identified by its address, not by its current owner: when the
    most-referencing TU changes between runs, re-emitting the pad would declare
    one address twice with different sizes in two files. *texts* shares the
    read already done for :func:`reference_counts` instead of re-reading
    every file.
    """
    names: set[str] = set()
    if texts is not None:
        for _path, text in texts:
            names.update(_PAD_DECL_RE.findall(text))
        return names
    for path in files:
        try:
            text, _encoding = read_source_text(path)
        except OSError:
            continue
        names.update(_PAD_DECL_RE.findall(text))
    return names


def fill_data(
    root: Path,
    metadata: Path,
    bin_path: Path,
    src_dir: Path,
    dry_run: bool = False,
    bss_only: bool = False,
    target: str | None = None,
    shared_dir: Path | None = None,
) -> dict[str, int]:
    """Emit ``_dpad_<addr>[N]`` pads for the uncovered .data byte runs.

    Initialized-region gaps (below the raw end) are filled byte-exact from
    the reference binary; BSS gaps (beyond the raw end, to the section VS)
    become zero-init pads.  The owner TU of each pad is the most-referencing
    file of the following symbol (leading run: the first symbol's owner).
    Returns ``{"init_pads": n, "bss_pads": n}``.

    *target* selects which ``[targets.*]`` geometry the pads are sized
    against; without it the project default applies (a multi-target project
    otherwise placed pads against another binary's ``.data``).
    *shared_dir* adds the shared tree to the owner scan (DATA bindings in
    ``src/shared`` belong to every target).
    """
    data_base, raw_end, section_end = layout_geometry(root / "rebrew-project.toml", target=target)
    # One load serves both the .data bytes and the arch; two loads re-parsed
    # the whole reference image for one field.
    _info = load_binary(bin_path)
    _sec = _info.initialized_data_section()
    if _sec is None:
        raise ValueError("no .data section in the reference binary")
    orig = _info.data[_sec.file_offset : _sec.file_offset + _sec.raw_size]
    resolved_target = _converge_target(root, target)
    module = _target_module(root, resolved_target)
    module_key = preset_module_key(module) if module is not None else None
    arch = _info.arch
    by_addr = sorted(
        (va, str(fields["name"]), data_symbol_size(fields, arch=arch))
        for row_module, va, fields in iter_data_symbols(
            load_data_document(metadata), None, deepcopy=False
        )
        if fields.get("name")
        and fields.get("section") in (".data", ".bss")
        and (module_key is None or preset_module_key(row_module) == module_key)
        and va < section_end
    )
    if not by_addr:
        return {"init_pads": 0, "bss_pads": 0}
    files = scan_files(src_dir, shared_dir)
    texts = _read_sources_or_fail(files)
    references = reference_counts(files, texts, root=src_dir)
    known_pads = _existing_pad_names(files, texts)

    # Buffer each owner TU once, as in own_data_globals: insert_definition
    # re-parses the whole TU per pad, so a TU absorbing many pads paid one
    # full parse (plus, when live, one atomic write) per pad. Accumulating
    # in memory keeps one parse and one write per owner, and a failed flush
    # after earlier owners landed leaves the same partial state the
    # per-pad writes left; no span survives across pads (each pad re-derives
    # spans from the buffered text).
    pending_by_owner: dict[Path, list[tuple[str, str, int, str | None, bool, str]]] = {}

    def emit_pad(owner: Path, name: str, size: int, init: str | None) -> bool:
        if name in known_pads:
            return False
        if not dry_run:
            pending_by_owner.setdefault(owner, []).append(
                (name, "unsigned char", size, init, True, "")
            )
        known_pads.add(name)
        return True

    n_bss = n_pad = 0

    start = data_base
    previous = ""
    for addr, name, size in [*by_addr, (section_end, "", 0)]:
        if addr > start and (addr - start > 0x40 if previous else addr < raw_end):
            neighbors = [item for item in (previous, name) if item]
            owner = owner_of(neighbors, files, references, texts=texts)
            if owner is not None:
                raw_stop = min(addr, raw_end)
                if not bss_only and raw_stop > start:
                    data = orig[start - data_base : raw_stop - data_base]
                    if len(data) == raw_stop - start and emit_pad(
                        owner, f"_dpad_{start:x}", len(data), hex_list(data)
                    ):
                        n_pad += 1
                bss_start = max(start, raw_end)
                if addr > bss_start and emit_pad(
                    owner, f"_dpad_{bss_start:x}", addr - bss_start, None
                ):
                    n_bss += 1
        # An unbounded allocation may extend over later rows. Keep the rest
        # of the section unmodified until the missing extent is recorded.
        stop = min(addr + size, section_end) if size else section_end
        if stop > start:
            start = stop
            previous = name
    if not dry_run:
        for path, items in pending_by_owner.items():
            text, encoding = read_source_text(path)
            new_text = _apply_batch_definitions(text, items)
            if new_text != text:
                atomic_write_text(path, new_text, encoding=encoding)
    return {"init_pads": n_pad, "bss_pads": n_bss}


# ---------------------------------------------------------------------------
# data layout own: materialize stub-file globals as real definitions
# ---------------------------------------------------------------------------

# One nested pair inside a bound. Stopping at the first ``]`` dropped
# ``char g[sizeof(wchar_t[3])] = {0};`` from the stub inventory.
_STUB_DEF_RE = re.compile(
    r"^\s*+([\w\*]++(?:\s++(?!\w++(?:\[|\s*+=))[\w\*]++)*+)\s++(\w++)"
    r"((?:\[(?:[^\[\]]++|\[[^\]]*+\])*+\])*+)"
    r"\s*+=\s*+(?:\{[^;]*+\}|[^;]++);\s*+$"
)


def _parse_stub_globals(stub_file: Path) -> dict[str, tuple[str, int | None, str]]:
    """Base type, element count, and retained multidimensional suffix of each stub."""

    out: dict[str, tuple[str, int | None, str]] = {}
    text, _ = read_source_text(stub_file)
    for line in split_source_lines(text):
        # The pattern requires ``=``; skip the regex on every other line.
        if "=" not in line:
            continue
        m = _STUB_DEF_RE.match(line)
        if not m:
            continue
        typ = " ".join(m.group(1).split())
        if typ == "extern":
            continue
        brackets = m.group(3)
        _, dimensions = array_type_shape(f"char _{brackets}") if brackets else ("", ())
        count = _element_count_or_none(dimensions)
        # A declarator whose bounds are not all constants (``g[]``, ``g[N]``)
        # has no element count.  Storing None would materialize it as a scalar.
        if brackets and count is None:
            continue
        out[m.group(2)] = (typ, count, brackets if len(dimensions) > 1 else "")
    return out


#: C base type sizes for 32-bit stub generation and data metadata.
#: The coverage estimators in rebrew.data.render and rebrew.data.scan use
#: the same sizes.
_TYPE_SIZES: dict[str, int] = {
    "char": 1,
    "unsigned char": 1,
    "signed char": 1,
    "bool": 1,
    "BYTE": 1,
    "BOOLEAN": 1,
    "short": 2,
    "short int": 2,
    "unsigned short": 2,
    "unsigned short int": 2,
    "signed short": 2,
    "signed short int": 2,
    "wchar_t": 2,
    "WORD": 2,
    "int": 4,
    "unsigned int": 4,
    "signed int": 4,
    "long": 4,
    "long int": 4,
    "unsigned long": 4,
    "unsigned long int": 4,
    "signed long int": 4,
    "BOOL": 4,  # Windef.h: typedef int BOOL
    "DWORD": 4,
    "LONG": 4,
    "ULONG": 4,
    "float": 4,
    "FLOAT": 4,
    "double": 8,
    "DOUBLE": 8,
    "__int64": 8,
    "unsigned __int64": 8,
    "LONGLONG": 8,
    "long long": 8,
    "signed long long": 8,
    "unsigned long long": 8,
    "long long int": 8,
    "signed long long int": 8,
    "unsigned long long int": 8,
    # Bare ``unsigned`` is ``unsigned int``.
    "unsigned": 4,
    # Fixed-size Windows and <stdint.h> names (same size on every Win32/Win64 target).
    "CHAR": 1,
    "UCHAR": 1,
    "INT8": 1,
    "UINT8": 1,
    "int8_t": 1,
    "uint8_t": 1,
    "SHORT": 2,
    "USHORT": 2,
    "WCHAR": 2,
    "ATOM": 2,
    "LANGID": 2,
    "INT16": 2,
    "UINT16": 2,
    "int16_t": 2,
    "uint16_t": 2,
    "INT": 4,
    "UINT": 4,
    "INT32": 4,
    "UINT32": 4,
    "LONG32": 4,
    "ULONG32": 4,
    "DWORD32": 4,
    "int32_t": 4,
    "uint32_t": 4,
    "HRESULT": 4,
    "COLORREF": 4,
    "LCID": 4,
    "ULONGLONG": 8,
    "DWORDLONG": 8,
    "DWORD64": 8,
    "INT64": 8,
    "UINT64": 8,
    "LONG64": 8,
    "ULONG64": 8,
    "int64_t": 8,
    "uint64_t": 8,
}

#: Windows pointer typedefs (handles, ``LP*``): pointer-width elements whose
#: initializers are written as pointers. Sized only when the width is known.
_POINTER_TYPEDEFS = frozenset(
    {
        "HANDLE",
        "HINSTANCE",
        "HMODULE",
        "HWND",
        "HDC",
        "HMENU",
        "HICON",
        "HCURSOR",
        "HBRUSH",
        "HFONT",
        "HBITMAP",
        "HPEN",
        "HRGN",
        "HPALETTE",
        "HGDIOBJ",
        "HKEY",
        "HGLOBAL",
        "HLOCAL",
        "HRSRC",
        "PVOID",
        "LPVOID",
        "LPCVOID",
        "LPSTR",
        "LPCSTR",
        "LPWSTR",
        "LPCWSTR",
        "LPBYTE",
        "LPDWORD",
    }
)

#: Pointer-sized integer names. Sized only when the pointer width is known.
_POINTER_SIZED_INTS = frozenset(
    {
        "WPARAM",
        "LPARAM",
        "LRESULT",
        "INT_PTR",
        "UINT_PTR",
        "LONG_PTR",
        "ULONG_PTR",
        "DWORD_PTR",
        "SIZE_T",
        "SSIZE_T",
        "size_t",
        "ptrdiff_t",
        "intptr_t",
        "uintptr_t",
    }
)

#: Pointer width by reference-binary arch. x86_32 only: the initializer writers
#: below emit 4-byte pointers, so another arch's pointer-sized names stay unsized.
_POINTER_WIDTHS: dict[str, int] = {"x86_32": 4}

_ARRAY_SUFFIX_RE = re.compile(r"\[\s*((?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*)\s*\]")


def _bound_value(bound: int | str | None) -> int | None:
    """One array dimension as a nonnegative count, or None when it is not constant."""
    # type() rejects bool: isinstance(True, int) would treat a corrupt
    # True bound as one element and invent a sized extent.
    if type(bound) is int:
        value = bound
    elif isinstance(bound, str):
        try:
            value = parse_c_integer_literal(bound)
        except ValueError:
            return None
    else:
        return None
    return value if value >= 0 else None


def _element_count_or_none(dimensions: Sequence[int | str | None]) -> int | None:
    """Element count of a C array declarator, or None when there are no bounds.

    Every ``[N]`` counts: ``[2][4]`` is 8 elements, not 2.  ``010`` is octal
    (8).  A complete constant expression (``[2 + 2]``, ``[0x300 * 0x21c]``)
    folds the same way :func:`estimate_type_size` does.  A bound that is not
    a constant (``[N]``) leaves the count unknown.
    """
    if not dimensions:
        return None
    total = 1
    for bound in dimensions:
        n = _bound_value(bound)
        if n is None:
            return None
        # ``T[0]`` is a flexible-array extension; count it as one element, the
        # same rule estimate_type_size applies, so the two size models agree
        # and no symbol reaches the layout with a zero size.
        if n == 0:
            n = 1
        total *= n
        # Cap like _element_count consumers expect: a product past the
        # 32-bit address space is not a count `decl_n * elemsize` can
        # price against a slot; read it as unknown (None).
        if total > _MAX_ESTIMATED_BYTES:
            return None
    return total


#: Largest extent :func:`estimate_type_size` will report. A declared bound
#: whose product exceeds the 32-bit address space is not a global this
#: toolchain can place, and treating it as one inflates coverage.
_MAX_ESTIMATED_BYTES = 0xFFFFFFFF


#: Words that are not part of a declared type: storage classes and
#: qualifiers precede it, the declared name follows it.
_NON_TYPE_WORDS = frozenset({"extern", "static", "auto", "register", "const", "volatile", "signed"})

#: Multi-word type spellings that survive qualifier/name stripping below.
_TYPE_PHRASES = frozenset(
    {
        "unsigned char",
        "signed char",
        "unsigned short",
        "signed short",
        "unsigned int",
        "signed int",
        "unsigned long",
        "long",
        "long long",
        "unsigned long long",
        "signed long long",
        "unsigned __int64",
    }
)


#: Distinct declared type spellings kept by type-size caches.
_TYPE_SIZE_CACHE_ENTRIES = 4096


def c_type_size(ctype: str) -> int:
    """Byte size of a C type on the 32-bit target (pointers are 4); a type it
    cannot size is read as 4-byte elements."""
    size = _known_type_size(ctype)
    return 4 if size is None else size


@functools.lru_cache(maxsize=_TYPE_SIZE_CACHE_ENTRIES)
def _known_type_size(ctype: str, pointer_width: int | None = None) -> int | None:
    """Byte size of a C type on the 32-bit target (pointers are 4), or ``None``
    for a type it cannot size (a struct, an unknown typedef). Pointer-sized
    names (``HANDLE``, ``WPARAM``) take *pointer_width*, unknown when it is None."""
    if "*" in ctype:
        return 4
    # Strip the declared name (trailing identifier) and any [] suffix, then
    # drop storage-class/qualifier words: `extern short g_s;` -> `short`.
    # A bare trailing word with no type before it (`g_thing;`) is unknown.
    text = _ARRAY_SUFFIX_RE.sub("", ctype).strip().rstrip(";").strip()
    words = _C_IDENT_RE.findall(text)
    drop = 0
    while drop < len(words) and words[drop] in _NON_TYPE_WORDS:
        drop += 1
    bare_signed = "signed" in words[:drop]
    if drop:
        del words[:drop]
    for word in words:
        if word in _POINTER_TYPEDEFS or word in _POINTER_SIZED_INTS:
            return pointer_width
    while words and words[-1] not in _TYPE_SIZES and " ".join(words[-2:]) not in _TYPE_PHRASES:
        words.pop()
    for width in (4, 3, 2, 1):
        if len(words) >= width and " ".join(words[-width:]) in _TYPE_SIZES:
            return _TYPE_SIZES[" ".join(words[-width:])]
    # `signed g;` is `signed int`.
    return _TYPE_SIZES["int"] if bare_signed else None


@functools.lru_cache(maxsize=_TYPE_SIZE_CACHE_ENTRIES)
def _is_pointer_type(ctype: str) -> bool:
    """A ``T *`` declaration or a Windows pointer typedef (``HANDLE``, ``LPSTR``)."""
    return "*" in ctype or any(w in _POINTER_TYPEDEFS for w in _C_IDENT_RE.findall(ctype))


@functools.lru_cache(maxsize=_TYPE_SIZE_CACHE_ENTRIES)
def _infer_type_size(type_str: str, pointer_width: int) -> int:
    """Infer byte size of a fixed-size C declaration, or 0 if unknown.

    Pointer elements take *pointer_width*. Scalar base types keep their
    fixed widths (:data:`_TYPE_SIZES` is the 32-bit model) only when
    *pointer_width* is the x86_32 width; on another ABI ``int``/``long``
    widths differ (16-bit ``int``, LP64 ``long``), so scalar elements stay
    unknown and need explicit SIZE.
    """
    # ``T (*)[N]`` is one pointer. Parentheses must not hide the extent, and
    # reading ``[N]`` as a dimension would make it N pointers.
    # A ``(*)`` inside the bound, as in ``int[sizeof(char (*)[4])]``, is not
    # this symbol's declarator.
    if is_pointer_to_array(type_str):
        return pointer_width
    # ``T (*[N])`` is N pointers. The brackets sit inside the parentheses, so
    # the plain array shape would report the extent as unknown instead of
    # N pointers.
    abstract = abstract_pointer_array_dimensions(type_str)
    if abstract is not None:
        return _multiply_bounds(pointer_width, abstract)
    base, dimensions = array_type_shape(type_str)
    if "[" in type_str and not dimensions:
        return 0
    # ``T (*name[N])[M]`` shapes as N pointers to ``T (*)[M]``. The
    # parentheses are the element, not an unknown type. A function
    # pointer (``void (*)(int)``) has no array dimension and stays
    # unknown.
    if is_pointer_to_array(base):
        return _multiply_bounds(pointer_width, dimensions)
    base = " ".join(word for word in base.split() if word not in _NON_TYPE_WORDS)
    if "(" in base or ")" in base:
        return 0
    if base.endswith("*") or base in _POINTER_TYPEDEFS or base in _POINTER_SIZED_INTS:
        width = pointer_width
    elif pointer_width == _POINTER_WIDTHS["x86_32"]:
        width = _TYPE_SIZES.get(base, 0)
    else:
        # Scalar widths are the 32-bit model above; another ABI sizes
        # ``int``/``long`` differently, so only pointer elements are known.
        width = 0
    return _multiply_bounds(width, dimensions)


def data_symbol_size(fields: dict[str, Any], *, arch: str = "x86_32") -> int:
    """Known symbol extent from SIZE or a supported fixed-size declaration.

    An invalid explicit SIZE stays unknown rather than being truncated or
    replaced by an estimate. Unresolved bounds, structs, and unknown typedefs
    need explicit SIZE; a guessed prefix cannot prove the complete symbol.
    Zero is an unspecified size. Pointer elements size by *arch* (via
    :func:`rebrew.config.arch_pointer_size`); an arch with no preset falls
    back to the x86_32 width there.
    """
    raw_size = fields.get("size")
    if raw_size is not None:
        if type(raw_size) is int:
            if raw_size > 0:
                return raw_size
            if raw_size < 0:
                return 0
        else:
            from rebrew.metadata.functions import as_metadata_int

            try:
                size = as_metadata_int(raw_size)
            except TypeError, ValueError:
                return 0
            if size < 0:
                return 0
            if size:
                return size
    type_str = fields.get("type")
    if not type_str or not isinstance(type_str, str):
        return 0
    from rebrew.config import arch_pointer_size

    return _infer_type_size(type_str, arch_pointer_size(arch))


def _multiply_bounds(width: int, bounds: Sequence[Any]) -> int:
    for bound in bounds:
        # type() rejects bool: isinstance(True, int) would multiply width by 1.
        if type(bound) is not int or bound <= 0:
            return 0
        width *= bound
        if width > _MAX_ESTIMATED_BYTES:
            return 0
    return width


@functools.lru_cache(maxsize=_TYPE_SIZE_CACHE_ENTRIES)
def estimate_type_size(type_str: str) -> int:
    """Byte size of a declared C type string (pointer- and array-aware).

    Memoized per spelling: a project repeats a few hundred type strings across
    thousands of globals, and each parse folds array bounds through tree-sitter.
    """

    text = type_str.rstrip().rstrip(";").strip()
    # ``T (*)[N]`` and ``T (**)[N]`` are one pointer. The bracket names the
    # array that pointer addresses. Reading it as a dimension sized
    # ``char (*)[4]`` as 16. ``T *[N]`` has no ``(*)`` and stays an array.
    # A ``(*)`` inside the bound is not this object's declarator.
    if is_pointer_to_array(text):
        return 4
    # ``T (*[N])`` and ``T (*[N])(params)`` are N pointers. The brackets
    # sit inside the parentheses, so reading only the pointer would report one.
    abstract = abstract_pointer_array_dimensions(text)
    if abstract:
        count = 1
        for bound in abstract:
            # Same unknown rule as the plain-array leg below: an
            # unfoldable bound (a name, a negative, a literal past
            # signed-int range left as a string) is unknown extent, not
            # one pointer. A folded 0 keeps the one-pointer extent.
            # type() rejects bool: isinstance(True, int) would multiply
            # by 1 and invent a sized pointer array.
            if type(bound) is not int or bound < 0:
                return 0
            if bound > 0:
                count *= bound
                # Past the 32-bit address space the product is not a size a
                # global can have; 0 means unknown, matching an unresolvable
                # bound, instead of a multi-gigabyte coverage contribution.
                if count > _MAX_ESTIMATED_BYTES // 4:
                    return 0
        return 4 * count
    base, dimensions = array_type_shape(text)
    count = 1
    for bound in dimensions:
        # An unfoldable bound (``char[n]``, or a literal past signed-int
        # range such as ``char[4294967296]`` that folding leaves a string)
        # is unknown extent, not one element: silently counting it as 1
        # reported a 1-byte global where the declaration names an extent
        # the folder could not price. Zero is the unknown answer here,
        # matching ``c_type_size`` below. A folded 0 keeps the flexible
        # ``T[0]`` one-element extent.
        # type() rejects bool: isinstance(True, int) would multiply by 1.
        if type(bound) is not int or bound < 0:
            return 0
        if bound > 0:
            count *= bound
            if count > _MAX_ESTIMATED_BYTES:
                return 0
    element = _known_type_size(base)
    if element is None:
        # A struct or unknown typedef: unknown extent, as in ``data_symbol_size``.
        return 0
    size = element * count
    return size if size <= _MAX_ESTIMATED_BYTES else 0


def _u32_literal(value: int) -> str:
    """One u32 element as a C literal: hex at 8+ digits, else decimal.

    The single spelling for both renderers below: the array lane and the
    scalar lane must not drift on where decimal turns to hex.
    """
    return f"0x{value:08x}" if value >= 0x10000000 else str(value)


def typed_array_literal(ctype: str, data: bytes, byte_order: str = "<") -> tuple[str, int]:
    """C initializer text + element count for *data* read as *ctype* elements.

    Byte-sized elements keep :func:`hex_list`'s raw-byte layout; wider
    elements are formatted per element so ``int arr[3]`` emits three ints
    instead of twelve bytes under an inflated dimension.  *byte_order* is the
    target's ``struct`` prefix.

    Raises ``ValueError`` when an element has no valid C89 literal
    (a non-finite float/double; ``nan``/``inf`` are not constant
    expressions), so callers can skip the symbol instead of emitting a
    definition that cannot compile.
    """
    elemsize = c_type_size(ctype)
    if elemsize <= 1:
        return hex_list(data), len(data)
    count = len(data) // elemsize
    if count == 0:
        return "{\n\n}", 0
    is_ptr = _is_pointer_type(ctype)
    base = "" if is_ptr else ctype.rstrip("*").strip().lower()
    if is_ptr and elemsize == 4:
        vals_u = struct.unpack_from(f"{byte_order}{count}I", data)
        elems = ["0" if v == 0 else f"(void*) 0x{v:08x}" for v in vals_u]
    elif (base == "float" and elemsize == 4) or (base == "double" and elemsize == 8):
        fmt = "f" if base == "float" else "d"
        vals_fp = struct.unpack_from(f"{byte_order}{count}{fmt}", data)
        if not all(map(math.isfinite, vals_fp)):
            bad = next(i for i, v in enumerate(vals_fp) if not math.isfinite(v))
            raise ValueError(
                f"{ctype} element at byte {bad * elemsize} has no C89 literal"
                " (non-finite float/double bytes)"
            )
        elems = [f"{v!r}f" for v in vals_fp] if base == "float" else [repr(v) for v in vals_fp]
    elif not is_ptr and base not in ("float", "double") and elemsize == 2:
        elems = [str(v) for v in struct.unpack_from(f"{byte_order}{count}H", data)]
    elif not is_ptr and base not in ("float", "double") and elemsize == 4:
        vals_u32 = struct.unpack_from(f"{byte_order}{count}I", data)
        elems = [_u32_literal(v) for v in vals_u32]
    elif not is_ptr and base not in ("float", "double") and elemsize == 8:
        elems = [
            f"0x{v:016x}" if v else "0" for v in struct.unpack_from(f"{byte_order}{count}Q", data)
        ]
    else:
        usable = count * elemsize
        elems = []
        for off in range(0, usable, elemsize):
            lit = _scalar_literal(data[off : off + elemsize], ctype, elemsize, byte_order)
            if lit is None:
                raise ValueError(
                    f"{ctype} element at byte {off} has no C89 literal"
                    " (non-finite float/double bytes)"
                )
            elems.append(lit)
    lines = ["    " + ", ".join(elems[i : i + 16]) + "," for i in range(0, len(elems), 16)]
    return "{\n" + "\n".join(lines) + "\n}", len(elems)


def _scalar_literal(data: bytes, ctype: str, size: int, byte_order: str = "<") -> str | None:
    """A C initializer for *data* as *ctype* (None when the bytes don't fit).

    Floats and doubles (including the ``FLOAT``/``DOUBLE`` Windows typedefs)
    emit decimal literals whose widened-double repr round-trips to the exact
    original bits under any conforming compiler.  Non-finite values return
    None: C89 has no NaN/Inf literal, and an integer fallback would be
    implicitly converted to a completely different value.
    """
    if _is_pointer_type(ctype):
        if len(data) >= 4:
            v = struct.unpack_from(byte_order + "I", data)[0]
            return "0" if v == 0 else f"(void*) 0x{v:08x}"
        return None
    base = ctype.rstrip("*").strip().lower()
    if base == "float":
        if len(data) < 4:
            return None
        v = struct.unpack_from(byte_order + "f", data)[0]
        return f"{v!r}f" if math.isfinite(v) else None
    if base == "double":
        if len(data) < 8:
            return None
        v = struct.unpack_from(byte_order + "d", data)[0]
        return repr(v) if math.isfinite(v) else None
    if len(data) < size:
        return None
    if size == 1:
        return str(data[0])
    if size == 2:
        return str(struct.unpack_from(byte_order + "H", data)[0])
    if size == 4:
        v = struct.unpack_from(byte_order + "I", data)[0]
        return _u32_literal(v)
    if size == 8:
        v = struct.unpack_from(byte_order + "Q", data)[0]
        return f"0x{v:016x}" if v else "0"
    return None


def own_data_globals(
    root: Path,
    metadata: Path,
    bin_path: Path,
    src_dir: Path,
    stub_file: Path,
    dry_run: bool = False,
    target: str | None = None,
    shared_dir: Path | None = None,
) -> dict[str, Any]:
    """Materialize stub-file globals as real definitions in their owner TUs.

    For every .data symbol in the data metadata that is still defined only as
    a placeholder in *stub_file* (e.g. ``src/link_stubs.c``), read the
    original bytes from *bin_path* and turn the owner TU's ``extern`` into a
    real definition (``TYPE name = value;`` for scalars, ``TYPE name[N] =
    {...};`` for arrays) so the global is defined once, in the TU whose
    .data slot lands at the original address (link-order placement).
    Arrays keep the stub's declared element count, and one that does not fit
    the gap to the next metadata symbol (capped at the raw end) is skipped; a
    char array grows to its NUL-terminated string within that gap when the
    string is longer than its declared bound (the ``char g[1]`` placeholder).

    *stub_file*'s symbols then drop out of the unresolved set on regeneration
    (``rebrew build symbol-stubs``).
    """
    data_base, raw_end, _section_end = layout_geometry(root / "rebrew-project.toml", target=target)
    orig, byte_order, pointer_width = _reference_data(bin_path)
    toml = data_symbols(metadata, module=_target_module(root, _converge_target(root, target)))
    stub_resolved = stub_file.resolve()
    # Reuse resolved_path's lstat memo instead of a fresh Path.resolve() walk
    # per scanned file (scan_files already resolved the shared-tree subset).
    files = [f for f in scan_files(src_dir, shared_dir) if resolved_path(f) != stub_resolved]
    texts = _read_sources_or_fail(files)
    references = reference_counts(files, texts, root=src_dir)
    by_addr = sorted(toml.items(), key=lambda kv: kv[1])
    toml_next: dict[str, int] = {
        by_addr[i][0]: (by_addr[i + 1][1] if i + 1 < len(by_addr) else raw_end)
        for i in range(len(by_addr))
    }

    stubs = _parse_stub_globals(stub_file)
    owned = 0
    skipped: list[str] = []
    # One parse per owner file instead of one per stub it holds. Inserting
    # one stub's definition cannot change another name's declared types, so
    # the cached map stays valid for the rest of the loop. Owner texts are
    # likewise buffered: a TU holding many stubs is read/written once, not
    # once per insert (each prior insert re-read and re-parsed it).
    declared_by_owner: dict[Path, dict[str, set[str]]] = {}
    owner_buffer: dict[Path, tuple[str, str]] = {}
    pending_by_owner: dict[Path, list[tuple[str, str, int, str | None, bool, str]]] = {}
    for name, (ctype, decl_n, array_suffix) in sorted(stubs.items()):
        if name not in toml:
            skipped.append(name)
            continue
        addr = toml[name]
        if addr >= raw_end:
            continue  # BSS region: zero-init, nothing to materialize
        base = _ARRAY_SUFFIX_RE.sub("", ctype).strip()
        base_ctype = base
        elemsize = _known_type_size(base, pointer_width)
        if elemsize is None:
            # A struct or unknown typedef: its bytes are not 4-byte ints.
            skipped.append(name)
            continue
        cap = min(toml_next.get(name, raw_end), raw_end) - addr
        if cap <= 0 or addr < data_base:
            # Below the section base there are no bytes in ``orig``: slicing
            # with a negative start would copy the section's tail into the
            # symbol, and the scalar path would unpack_from a short buffer.
            continue
        off = addr - data_base
        dim = 0
        if decl_n is None:
            # scalar placeholder (TYPE name = 0;); pointers read their full
            # 4-byte value, not the pointee's size.  A slot narrower than the
            # declared type would read the next symbol's bytes, so skip it.
            if cap < elemsize:
                skipped.append(name)
                continue
            size = elemsize
            value = _scalar_literal(orig[off : off + size], base, size, byte_order)
            if value is None:
                skipped.append(name)
                continue
            is_array = False
        else:
            # array placeholder: the declared element count, which must fit the
            # slot (cutting it would move every later global of the unit).  A
            # char array grows to its NUL-terminated string within the slot
            # (the ``char g[1]`` placeholder), never below its declared bound.
            size = decl_n * elemsize
            if size > cap or off + size > len(orig):
                skipped.append(name)
                continue
            if elemsize == 1 and not array_suffix:
                data_end = orig.find(b"\x00", off, off + cap)
                if data_end >= 0:
                    size = max(size, data_end - off + 1)
            data = orig[off : off + size]
            if not data:
                skipped.append(name)
                continue
            try:
                value, dim = typed_array_literal(base, data, byte_order)
            except ValueError:
                skipped.append(name)  # non-finite float bytes; no C89 literal exists
                continue
            is_array = True
        owner = owner_of([name], files, references, texts=texts)
        if owner is None:
            skipped.append(name)
            continue
        declared_map = declared_by_owner.get(owner)
        buffered = owner_buffer.get(owner)
        if declared_map is None:
            buffered = read_source_text(owner)
            owner_buffer[owner] = buffered
            declared_map = _declared_base_types_map(buffered[0])
            declared_by_owner[owner] = declared_map
        declared = declared_map.get(name, set())
        if any(_ARRAY_SUFFIX_RE.sub("", base).strip() != base_ctype for base in declared):
            # The owner already names a different type; a placeholder definition
            # in this TU would redeclare the symbol with conflicting types.
            skipped.append(name)
            continue
        owned += 1
        if not dry_run:
            pending_by_owner.setdefault(owner, []).append(
                (name, ctype, dim, value, is_array, array_suffix)
            )
    if not dry_run:
        for path, items in pending_by_owner.items():
            text, encoding = owner_buffer[path]
            new_text = _apply_batch_definitions(text, items)
            if new_text != text:
                atomic_write_text(path, new_text, encoding=encoding)
    return {"owned": owned, "skipped": skipped}


# ---------------------------------------------------------------------------
# data layout fix-ownership: repartition global definitions across TUs
# ---------------------------------------------------------------------------


def _obj_to_source(obj: Path, root: Path, src_dir: Path) -> Path | None:
    """The source file behind a link-order object, or None."""
    # Normalize separators first: wine-produced rsp paths embed ``\\``, and
    # ``str(Path)`` on POSIX keeps them as one component so the CMakeFiles
    # strip never matches.
    s = config_path(obj).as_posix()
    s = _CMAKE_DIR_RE.sub("", s)
    if s.casefold().endswith(".obj"):
        s = s[:-4]
    rel = config_path(s)
    for cand in (root / rel, src_dir / rel, src_dir / rel.name):
        if cand.exists():
            return cand
    return None


def _defined_globals_in_text(text: str) -> list[str]:
    """Names of initialized file-scope variable definitions in *text*."""
    return [analyzed[0] for _, _, analyzed, _ in _iter_file_scope_vars(text, init=True)]


def _global_definitions(text: str) -> tuple[list[str], dict[str, tuple[int, int, str, str]]]:
    """:func:`_defined_globals_in_text` and :func:`_definitions_in_text` of *text*."""
    return _defined_globals_in_text(text), _definitions_in_text(text)


def _find_definition(text: str, name: str) -> tuple[int, int, str, str] | None:
    """(start, end, type, size_suffix) of *name*'s initialized definition in *text*, or None."""
    if name not in text:
        return None
    return _definitions_in_text(text).get(name)


def _definitions_in_text(text: str) -> dict[str, tuple[int, int, str, str]]:
    """``name -> (start, end, type, size_suffix)`` for initialized definitions.

    One parse serves every name looked up in the unit.
    A multi-declarator declaration (``int a, b = 1;``) yields no entry;
    the first definition of a name wins.
    """
    found: dict[str, tuple[int, int, str, str]] = {}
    converter: _ByteCharMap | None = None
    for decl_node, child, (var_name, _, own_brackets, _), raw in _iter_file_scope_vars(
        text, single=True, init=True
    ):
        if var_name in found:
            continue
        decl_inner = child.child_by_field_name("declarator")
        type_end = int(decl_inner.start_byte) if decl_inner is not None else int(child.start_byte)
        typ = _WS_RE.sub(
            " ",
            raw[int(decl_node.start_byte) : type_end].decode("utf-8", errors="surrogateescape"),
        ).strip()
        if converter is None:
            converter = _ByteCharMap(text, raw)
        start = _line_indent_start(text, converter.char(int(decl_node.start_byte)))
        end = converter.char(int(decl_node.end_byte))
        found[var_name] = (start, end, typ, own_brackets)
    return found


def _decl_type_and_count(
    decl_node: Any, child: Any, analyzed: tuple[str, bool, str, str], raw: bytes
) -> tuple[str, int | None]:
    """``(base type, element count)`` for one declarator.

    The single rendering ``_decl_info`` and ``_decl_infos_in_text`` share, so
    a per-name lookup and a bulk scan cannot drift on multi-declarator
    declarations (``int a, *b;``) or pointer-to-array forms.
    """
    _var_name, is_ptr_to_arr, own_brackets, ptr_prefix = analyzed
    decl_inner = (
        child.child_by_field_name("declarator") if child.type == "init_declarator" else child
    )
    type_end = int(decl_inner.start_byte) if decl_inner is not None else int(child.start_byte)
    base = _WS_RE.sub(
        " ",
        raw[int(decl_node.start_byte) : type_end].decode("utf-8", errors="surrogateescape"),
    ).strip()
    if is_ptr_to_arr:
        return base, None
    typ = f"{base} {ptr_prefix}".strip() if ptr_prefix else base
    return typ, _declared_element_count(own_brackets)


def _decl_infos_in_text(text: str) -> dict[str, tuple[str, int | None]]:
    """``name -> (type, array size or None)`` for every file-scope declaration.

    One parse serves every name; ``_decl_info`` re-parsed per name.  The
    first declaration of a name wins, matching ``_decl_info``.
    """
    found: dict[str, tuple[str, int | None]] = {}
    for decl_node, child, analyzed, raw in _iter_file_scope_vars(text):
        var_name = analyzed[0]
        if var_name not in found:
            found[var_name] = _decl_type_and_count(decl_node, child, analyzed, raw)
    return found


def _definition_to_extern(span: str) -> str:
    """The ``extern`` left behind when a definition moves to another file.

    Uses ``tree-sitter-c`` to slice the declarator before the initializer
    (``init_declarator``), keeping complex declarators such as
    ``int (*table[2])[3] = {0};`` intact.
    """

    body = span.strip()
    if not body:
        return "extern ;"
    probe = body if body.endswith(";") else body + ";"
    masked = mask_msvc_syntax(probe)
    tree, _masked_bytes = parse_c_source(masked)
    raw = probe.encode("utf-8", errors="surrogateescape")
    decl_node = next((c for c in tree.root_node.named_children if c.type == "declaration"), None)
    if decl_node is not None and not decl_node.has_error:
        declarators = decl_node.children_by_field_name("declarator")
        if len(declarators) == 1 and declarators[0].type == "init_declarator":
            inner = declarators[0].child_by_field_name("declarator")
            if inner is not None:
                head = (
                    raw[int(decl_node.start_byte) : int(inner.end_byte)]
                    .decode("utf-8", errors="surrogateescape")
                    .rstrip()
                )
                if not _decl_has_extern(decl_node, raw):
                    head = f"extern {head}"
                return f"{head};"
    head = body[:-1].rstrip() if body.endswith(";") else body
    if _EXTERN_AT_START_RE.match(head) is None:
        head = f"extern {head}"
    return f"{head};"


def _declared_element_count(suffix: str) -> int | None:
    """Element count of a declaration's brackets, or None when it is not constant.

    ``[0x10]`` is 16 and ``[2][4]`` is 8. ``[0]`` stays 0. A name stays unknown.
    """
    if not suffix:
        return None

    _base, dimensions = array_type_shape(f"char _{suffix}")
    if not dimensions:
        return None
    total = 1
    for bound in dimensions:
        count = _bound_value(bound)
        if count is None:
            return None
        total *= count
        if total > _MAX_ESTIMATED_BYTES:
            return None
    return total


def _decl_info(text: str, name: str) -> tuple[str, int | None] | None:
    """(type, array size or None) of *name*'s existing declaration, or None."""
    if name not in text:
        return None
    for decl_node, child, analyzed, raw in _iter_file_scope_vars(text):
        if analyzed[0] == name:
            return _decl_type_and_count(decl_node, child, analyzed, raw)
    return None


def _merged_definition_line(dtyp: str, dsize: int | None, name: str, def_line: str) -> str:
    """The definition line to append when *name* is already declared in the TU.

    *dtyp*/*dsize* come from :func:`_decl_info` (the existing declaration);
    *def_line* is the intended definition (e.g. ``char g_buf[4] = {…};``).  A
    DEFINITION must not keep a declaration's ``extern``, and a brace
    initializer needs the array form: an unsized ``extern char g_buf[];`` used
    to produce ``extern char g_buf = { … };``: uncompilable C.
    """
    dtyp = _EXTERN_WORD_RE.sub("", dtyp).strip() or dtyp
    init_m = _INIT_RE.search(def_line)
    init = init_m.group(1) if init_m else "0"
    if not init.startswith("{"):
        return f"{dtyp} {name} = {init};"
    if dsize is not None:
        size = str(dsize)
    else:
        size_m = _ARRAY_SIZE_RE.search(def_line)
        size = size_m.group(1) if size_m else str(init.count(",") + 1)
    return f"{dtyp} {name}[{size}] = {init};"


def _data_symbol_types(metadata: Path, module: str | None) -> dict[str, tuple[int, str, int]]:
    """``{name: (full VA, type, recorded SIZE or 0)}`` for the .data symbols in the metadata."""
    db = load_data_document(metadata)
    # Same hoist as :func:`data_symbols` / pad placement: the target spelling
    # is fixed for the pass.
    module_key = preset_module_key(module) if module is not None else None
    return {
        str(val["name"]): (
            va,
            str(val.get("type", "int")),
            # type() rejects bool: isinstance(True, int) would treat size as 1.
            size if type(size := val.get("size")) is int and size > 0 else 0,
        )
        for row_module, va, val in iter_data_symbols(db, deepcopy=False)
        if val.get("name") and (module_key is None or preset_module_key(row_module) == module_key)
    }


def fix_ownership(
    root: Path,
    metadata: Path,
    bin_path: Path,
    src_dir: Path,
    dry_run: bool = False,
    target: str | None = None,
    shared_dir: Path | None = None,
) -> dict[str, Any]:
    """Re-assign global ownership so each TU owns one contiguous address run.

    Fixes the layout-audit SPAN/ORDER violations by moving symbol definitions
    between TUs: .data-contributing TUs (in link order) are partitioned at the
    largest address gaps of the metadata symbols, each symbol moves to its
    partition's TU (the old TU keeps an ``extern``), and unowned symbols are
    emitted with their original bytes: the recorded SIZE when the row has
    one, else one element (a char array up to its first NUL).
    """
    build_target = _converge_target(root, target)
    toml = _data_symbol_types(metadata, _target_module(root, build_target))
    data_base, raw_end, _section_end = layout_geometry(
        root / "rebrew-project.toml", target=build_target
    )
    orig, byte_order, pointer_width = _reference_data(bin_path)
    files = scan_files(src_dir, shared_dir)

    owner: dict[str, Path] = {}
    # The scan decides every later edit, so an unreadable TU fails here and
    # writes nothing.
    source_text = dict(_read_sources_or_fail(files))
    definitions_by_tu: dict[Path, dict[str, tuple[int, int, str, str]]] = {}
    with FactCache(root, "global-definitions", __file__) as facts:
        for f, text in source_text.items():
            defined_names, definitions = facts.get(
                text.encode("utf-8", errors="surrogateescape"),
                partial(_global_definitions, text),
            )
            definitions_by_tu[f] = definitions
            for defined in defined_names:
                if defined in toml and defined not in owner:
                    owner[defined] = f
    original_owner = dict(owner)

    tu_files = [_obj_to_source(obj, root, src_dir) for obj in link_objects(root, build_target)]
    # One pass over the symbol table instead of rescanning it per object: a
    # mature target has thousands of symbols and hundreds of link-order objects.
    owners_of: dict[Path, int] = {}
    for f in owner.values():
        owners_of[f] = owners_of.get(f, 0) + 1
    data_tus = list(dict.fromkeys(tf for tf in tu_files if tf and owners_of.get(tf)))

    all_syms = sorted(toml.keys(), key=lambda n: toml[n][0])
    next_va: dict[str, int] = {
        name: toml[all_syms[i + 1]][0] for i, name in enumerate(all_syms[:-1])
    }
    new_owner: dict[str, Path] = {}
    if len(data_tus) > 1:
        gaps = [
            (toml[all_syms[i]][0] - toml[all_syms[i - 1]][0], i) for i in range(1, len(all_syms))
        ]
        cuts = sorted(i for _, i in sorted(gaps, reverse=True)[: len(data_tus) - 1])
        seg = 0
        for i, n in enumerate(all_syms):
            if seg < len(cuts) and i >= cuts[seg]:
                seg += 1
            if seg < len(data_tus):
                new_owner[n] = data_tus[seg]

    removals: dict[Path, list[str]] = defaultdict(list)
    additions: dict[Path, list[tuple[str, str, bool]]] = defaultdict(list)
    for name, (addr, typ, recorded) in sorted(toml.items(), key=lambda kv: kv[1][0]):
        cur = original_owner.get(name)
        tu = new_owner.get(name) or cur
        if tu is None:
            continue
        if cur is not None:
            text = source_text[cur]
            definition = definitions_by_tu[cur].get(name)
            if definition is None:
                continue
            start, end, source_type, _suffix = definition
            if cur != tu and ("static" in source_type.split() or name in definitions_by_tu[tu]):
                continue
            def_line = text[start:end].strip()
        elif addr < raw_end:
            if addr < data_base:
                # Below the section base ``orig`` has no bytes at this
                # address; a negative offset would read the section tail.
                continue
            elemsize = _known_type_size(typ, pointer_width)
            if elemsize is None:
                continue  # a struct or unknown typedef: its bytes are not 4-byte ints
            off = addr - data_base
            cap = min(next_va.get(name, raw_end), raw_end) - addr
            if cap < elemsize:
                continue  # slot narrower than the declared type
            if recorded:
                # The recorded SIZE is the symbol's extent; a char array's
                # first NUL is not, and a shorter array moves every later
                # global of the unit.
                if recorded > cap:
                    continue  # it would overlap the next symbol
                if recorded % elemsize:
                    # typed_array_literal floors to whole elements: a
                    # recorded extent that is not a whole number of
                    # elements would emit a shorter definition and drop
                    # the trailing bytes.
                    continue
                size = recorded
            else:
                end = orig.find(b"\x00", off, off + cap)
                size = end - off + 1 if elemsize == 1 and end >= 0 else elemsize
            data = orig[off : off + size]
            try:
                init, count = typed_array_literal(typ, data, byte_order)
            except ValueError:
                # Non-finite float bytes have no C89 literal; leave the
                # definition in its current TU rather than emit invalid C.
                continue
            def_line = f"{typ} {name}[{count}] = {init};"
        else:
            def_line = f"{typ} {name} = 0;"
        if cur is not None and cur != tu:
            removals[cur].append(name)
        additions[tu].append((name, def_line, cur is not None))

    n_edit = 0
    # The two passes are one transaction: pass one turns every moved
    # definition into an extern and pass two writes the new definitions.  A
    # failure between or inside the passes (ENOSPC, a read-only file, Ctrl+C)
    # would otherwise leave the project declaring globals it defines nowhere,
    # so the pre-write bytes of every touched unit are restored on any exit
    # that is not the normal one.
    original: dict[Path, tuple[str, str]] = {}
    if not dry_run:
        for tu in (*removals, *additions):
            if tu not in original:
                original[tu] = read_source_text(tu)
    try:
        for tu, names in removals.items():
            text, encoding = original[tu] if tu in original else read_source_text(tu)
            # Pass-one text is pass-zero text: ``definitions_by_tu`` spans
            # computed against ``source_text`` stay valid through this pass.
            tu_definitions = definitions_by_tu.get(tu) or _definitions_in_text(text)
            # Collect spans and splice once, back to front: rewriting per name
            # copied the whole translation unit on every iteration, so a header
            # with N moved globals cost O(N * len(text)).  Later lookups see the
            # same text either way, since an extern line only names the global it
            # replaces, which no other name's pattern matches.
            spans: list[tuple[int, int, str]] = []
            for name in names:
                r = tu_definitions.get(name)
                if r:
                    s, e, _, _ = r
                    spans.append((s, e, _definition_to_extern(text[s:e])))
                    n_edit += 1
            if spans:
                parts: list[str] = []
                pos = 0
                for s, e, repl in sorted(spans):
                    if s < pos:
                        continue
                    parts.append(text[pos:s])
                    parts.append(repl)
                    pos = e
                parts.append(text[pos:])
                text = "".join(parts)
            if not dry_run:
                atomic_write_text(tu, text, encoding=encoding)
        for tu, lines in additions.items():
            pass_text, pass_encoding = original[tu] if tu in original else read_source_text(tu)
            # Pass-two lookups see the un-appended prefix (see below), which
            # is the pass-zero text: one parse serves every name.
            tu_definitions = definitions_by_tu.get(tu) or _definitions_in_text(pass_text)
            tu_decl_infos = _decl_infos_in_text(pass_text)
            text, encoding = (
                read_source_text(tu)
                if (tu in removals and not dry_run)
                else (pass_text, pass_encoding)
            )
            text = text.rstrip("\n") + "\n"
            appended: list[str] = []
            for name, line, moved_definition in lines:
                if name in tu_definitions:
                    continue
                di = tu_decl_infos.get(name)
                if di and not di[0].startswith("extern"):
                    continue
                if di and not moved_definition:
                    line = _merged_definition_line(di[0], di[1], name, line)
                appended.append(line)
                n_edit += 1
            # Appended definitions are complete one-liners holding a name no
            # other addition references, so scanning the un-appended prefix
            # answers every later lookup the same way.  Joining once also drops
            # the per-line copy of the whole unit.
            if appended:
                text = text + "\n".join(appended) + "\n"
            if not dry_run:
                atomic_write_text(tu, text, encoding=encoding)
    except BaseException:
        # The original failure is still propagating, so every restore gets its
        # own guard: a restore that raises must not skip the TUs after it
        # (each ``atomic_write_text`` is its own commit, so a skipped one stays
        # half-migrated) and must not replace the failure being cleaned up
        # after.  ``BaseException`` rather than ``OSError``, because the
        # exception that got us here is exactly the one most likely to land
        # inside this loop again.
        unrestored: list[Path] = []
        for tu, (text, encoding) in original.items():
            try:
                atomic_write_text(tu, text, encoding=encoding)
            except BaseException:
                # The original failure may itself be the unwritable-directory
                # or out-of-space condition, so the restore is exactly what
                # cannot succeed.  Say which TUs are left half-migrated
                # (extern with the definition written nowhere) instead of
                # leaving it to be found at the next link.
                unrestored.append(tu)
        if unrestored:
            _logger.exception(
                "ownership rollback left %d of %d rewritten TUs modified: %s",
                len(unrestored),
                len(original),
                ", ".join(str(p) for p in unrestored[:_UNREADABLE_REPORT_LIMIT]),
            )
        raise
    return {"edits": n_edit, "moved": sum(len(v) for v in removals.values())}


# ---------------------------------------------------------------------------
# data layout converge: fixed-point .data placement via leading _dlead_ pads
# ---------------------------------------------------------------------------


def _find_dlead_pad(text: str) -> tuple[int, int, str, int, str] | None:
    """Find an existing ``_dlead_`` pad definition/declaration in *text*.

    Returns ``(start, end, pad_name, size, indent)`` where ``[start:end]`` spans
    the entire declaration up to and including the terminating semicolon (and
    any immediate trailing newline).  Returns ``None`` when absent.
    """
    if "_dlead_" not in text:
        return None
    for decl_node, _child, (pad_name, is_ptr_to_arr, own_brackets, _), raw in _iter_file_scope_vars(
        text, single=True
    ):
        if not pad_name.startswith("_dlead_") or is_ptr_to_arr or not own_brackets:
            continue
        count = _declared_element_count(own_brackets)
        if count is None:
            continue
        converter = _ByteCharMap(text, raw)
        decl_char_start = converter.char(int(decl_node.start_byte))
        start = _line_indent_start(text, decl_char_start)
        indent = text[start:decl_char_start]
        end = converter.char(int(decl_node.end_byte))
        if end < len(text) and text[end] == "\n":
            end += 1
        return start, end, pad_name, count, indent
    return None


def _converge_target(root: Path, target: str | None) -> str:
    """The build output name for :func:`converge_layout` (``build/<target>``).

    *target* wins when given; else the project's ``default_target``; else
    the first ``[targets.*]`` entry for this layout helper.
    """
    if target:
        return target
    cfg = load_tomllib(root / "rebrew-project.toml")
    project = cfg.get("project", {})
    default = project.get("default_target")
    if isinstance(default, str) and default:
        return default
    targets: object = cfg.get("targets", {})
    if isinstance(targets, dict) and targets:
        first: object = next(iter(targets))
        if isinstance(first, str):
            return first
    raise ValueError("no targets in rebrew-project.toml (cannot resolve converge build output)")


def _built_section_va(dll: Path, section: str) -> int:
    sec = load_binary(dll).sections.get(section)
    if sec is None:
        raise ValueError(f"no {section} section in the built binary")
    return sec.va


def built_data_va(dll: Path) -> int:
    """image-base-correct .data VA of a built DLL (never hardcode)."""
    section = load_binary(dll).initialized_data_section()
    if section is None:
        raise ValueError("no .data section in the built binary")
    return section.va


def built_data_vas_from_map(built: Path, link_map: Path) -> list[tuple[str, str, int]]:
    """``(object, C name, VA)`` of each data symbol the map places in *built*'s .data.

    A name that the map gives several addresses (a static in more than one
    object) is left out: the metadata does not say which one a row means.
    """
    from rebrew.data.ownership import cached_parse_link_map

    section = load_binary(built).initialized_data_section()
    if section is None:
        raise ValueError("no .data section in the built binary")
    rows = [
        (row.object or row.member, c_name_from_symbol(row.name), row.va)
        for row in cached_parse_link_map(link_map, image=built)[0]
        if not row.is_function and section.va <= row.va < section.va + section.size
    ]
    addresses: dict[str, set[int]] = {}
    for _obj, name, va in rows:
        addresses.setdefault(name, set()).add(va)
    return [row for row in rows if len(addresses[row[1]]) == 1]


def built_text_va(dll: Path) -> int:
    """image-base-correct .text VA of a built binary (never hardcode)."""
    return _built_section_va(dll, ".text")


def _target_module(root: Path, target: str) -> str | None:
    """The metadata module key for *target*, or None when the config has none.

    A multi-target store keeps one address per binary for the same name;
    converge must compare its build against its own module only, or a client
    run reads the server's VAs and proposes a pad of gigabytes.
    """
    config = root / "rebrew-project.toml"
    if not config.is_file():
        return None
    cfg = load_tomllib(config)
    targets = cfg.get("targets") or {}
    entry = targets.get(target) or {}
    module = entry.get("module")
    return module if isinstance(module, str) and module else None


def converge_layout(
    root: Path,
    metadata: Path,
    bin_path: Path,
    src_dir: Path,
    rounds: int = 1,
    dry_run: bool = False,
    target: str | None = None,
) -> dict[str, Any]:
    """Fixed-point convergence of .data placement via ``_dlead_<tu>[N]`` pads.

    per-OBJ walk of the build (in link order) gives each TU's actual .data
    start.  For every TU owning metadata symbols, delta = expected VA of its
    first symbol - current VA; a leading ``unsigned char _dlead_<n>[N] = {...}``
    pad (original bytes from the reference) is inserted/adjusted so the TU's
    contribution shifts by delta.  Iterate: measure -> adjust.

    rebrew does not invoke the build: ``rounds`` re-measures the SAME
    ``build/<target>``, so a new fixed point requires the caller to rebuild and
    re-run (the flag help and docs/CLI.md say so).  The pads themselves are
    derived from ``link_objects`` + the reference, so one round of measure+adjust
    is what moves the layout.

    The built binary is resolved as ``build/<target>``: pass *target*
    explicitly, else the project's ``default_target``.  Callers that already
    hold a config should pass ``config.target_name``; the backstop read of
    ``rebrew-project.toml`` is only for direct (test/helper) callers.

    Returns per-round pad adjustments, and under ``skipped`` each TU left
    unmeasured because its source is newer than its object (it may still be
    off until the next build). Raises :class:`ValueError` when *rounds* is
    below 1 and :class:`FileNotFoundError` when the built binary is missing.
    """
    if rounds < 1:
        raise ValueError(f"rounds must be at least 1, got {rounds}")
    # Same target the build output is read from, so the pads are sized against
    # THIS target's .data geometry. Resolve once: each call re-read the TOML.
    resolved_target = _converge_target(root, target)
    data_base, _raw_end, _section_end = layout_geometry(
        root / "rebrew-project.toml", target=resolved_target
    )
    orig = data_raw_from_binary(bin_path)
    dll = root / "build" / resolved_target
    toml = data_symbols(metadata, module=_target_module(root, dll.name))
    if not dll.exists():
        raise FileNotFoundError(f"build output not found: {dll} — build the project first")

    changes: list[dict[str, Any]] = []
    skipped: dict[str, str] = {}
    # The build output does not change between rounds (see docstring), so its
    # .data VA is read once, not re-parsed per round. The object walk is the
    # same fixed build, so measure it once too: rounds>1 re-read the rsp,
    # re-stat'd every object, and rebuilt the filtered symbol dicts to
    # recompute identical starts. Only source text (re-read per round below,
    # since a round's own pad write changes it) varies between rounds.
    data_va = built_data_va(dll)
    tot = 0
    rows: list[tuple[Path, int, dict[str, int], int | None]] = []
    for obj in link_objects(root, dll.name):
        dsize, syms = obj_data_symbol_offsets(obj)
        # Stat once here: the retry check below compared against this
        # same object, re-statting it per TU with symbols (and per round).
        try:
            obj_mtime_ns: int | None = obj.stat().st_mtime_ns
        except OSError:
            obj_mtime_ns = None
        rows.append(
            (obj, data_va + tot, {s: off for s, off in syms.items() if s in toml}, obj_mtime_ns)
        )
        tot += dsize
    for _rnd in range(rounds):
        for obj, start, syms, obj_mtime_ns in rows:
            if not syms:
                continue
            first = min(syms, key=lambda s: toml[s])
            exp = toml[first]
            cur = start + syms[first]
            # relative mode: section-offset convergence (absolute placement is
            # gated by .text size -> section VA shift; offsets are not)
            delta = (exp - data_base) - (cur - data_va)
            if abs(delta) < 4:
                continue
            f = _obj_to_source(obj, root, src_dir)
            if f is None:
                continue
            # Retry safety: a source written after its object was built
            # already carries this build's pad adjustment. Re-applying the
            # same delta would grow the pad again, so a rerun (crash-retry,
            # double-click) before the next build must skip the TU. A rebuild
            # makes the object newer than the source and re-arms measuring.
            try:
                src_mtime_ns = f.stat().st_mtime_ns
            except OSError:
                src_mtime_ns = None
            if (
                src_mtime_ns is not None
                and obj_mtime_ns is not None
                and src_mtime_ns > obj_mtime_ns
            ):
                skipped.setdefault(f.relative_to(root).as_posix(), _SKIP_SOURCE_NEWER)
                continue
            text, encoding = read_source_text(f)
            pad_info = _find_dlead_pad(text)
            old_size = pad_info[3] if pad_info else 0
            new_size = max(0, old_size + delta)
            if pad_info is None and new_size == 0:
                # No lead pad to shrink: the TU starts too late for a pad to
                # fix.  Inserting an empty line here grew the TU on every run.
                continue
            pad_name = pad_info[2] if pad_info else "_dlead_" + _NON_WORD_RE.sub("_", f.stem)
            indent = pad_info[4] if pad_info else ""
            if new_size > 0 and exp - new_size >= data_base:
                off = (exp - new_size) - data_base
                data = orig[off : off + new_size]
                decl_line = f"{indent}unsigned char {pad_name}[{new_size}] = {hex_list(data)};\n"
            elif new_size > 0:
                decl_line = f"{indent}unsigned char {pad_name}[{new_size}];\n"
            else:
                # The pad shrank to nothing; emit NO declaration.  `[0]` is
                # not valid C89 and would break the very build this tool
                # converges.
                decl_line = ""
            if pad_info:
                start, end, _, _, _ = pad_info
                text = text[:start] + decl_line + text[end:]
            else:
                new_text = _PAD_INSERT_RE.sub(r"\1" + decl_line, text, count=1)
                if decl_line not in new_text:
                    new_text = decl_line + text
                text = new_text
            if not dry_run:
                atomic_write_text(f, text, encoding=encoding)
            changes.append(
                {
                    "tu": f.relative_to(root).as_posix(),
                    "first": first,
                    "expected": f"0x{exp:x}",
                    "current": f"0x{cur:x}",
                    "delta": delta,
                    "pad": f"0x{new_size:x}",
                }
            )
    # A TU this call adjusted is newer than its object in later rounds by design.
    adjusted = {change["tu"] for change in changes}
    return {
        "rounds": rounds,
        "adjustments": changes,
        "skipped": [
            {"tu": tu, "reason": reason} for tu, reason in skipped.items() if tu not in adjusted
        ],
    }
