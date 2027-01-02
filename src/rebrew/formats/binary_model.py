"""Format-agnostic data model for a parsed binary.

The types here are the contract every format loader fills in
(``rebrew.formats.binary_loader`` and the per-format loaders it dispatches to) and
every consumer reads.  They sit in their own module so a format loader can
build a :class:`BinaryInfo` without importing the dispatcher that selects it:
keeping them in ``rebrew.formats.binary_loader`` made the loader depend on its own
loaders.

Usage:

    from rebrew.formats.binary_loader import load_binary
    from rebrew.formats.binary_model import BinaryInfo

    info: BinaryInfo = load_binary("path/to/binary")
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
lazy import os
lazy import unicodedata
lazy from bisect import bisect_right
lazy from pathlib import Path
lazy from typing import TYPE_CHECKING

from rebrew.utils import BYTES_PER_MIB

if TYPE_CHECKING:
    from rebrew.formats.ne_loader import NeHeader, NeImportModule, NeSegment

#: Cap on any single byte request or lazily-read file image, so a corrupt
#: size field cannot pull a multi-gigabyte file into memory.
MAX_BINARY_SIZE = 512 * BYTES_PER_MIB  # 512 MiB


def read_binary_capped(path: Path, *, what: str = "Binary") -> bytes:
    """The whole file at *path*, refused past :data:`MAX_BINARY_SIZE`.

    The one capped whole-file read for format loaders that parse a complete
    image in memory (NE, LZEXE, OMF, PDB targets): ``load_binary`` stats
    before dispatch, but a direct call must not pull an unbounded file in
    either. The opened size is checked before any byte is read, then the
    file is read in bounded chunks so a file growing mid-read still stops
    at the cap instead of reserving the whole file up front.
    """
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size > MAX_BINARY_SIZE:
            mib = -(-size // BYTES_PER_MIB)
            raise ValueError(f"{what} file too large ({mib} MiB): {path}")
        # Read in bounded chunks: asking for ``size + 1`` reserves the
        # whole requested size up front (see ``BinaryInfo.data``), and a
        # file growing mid-read must still stop at the cap. The opened
        # size is the reservation bound; the cap check on the joined
        # length catches growth past it.
        chunks: list[bytes] = []
        total = 0
        while chunk := stream.read(1 << 20):
            chunks.append(chunk)
            total += len(chunk)
            if total > MAX_BINARY_SIZE:
                mib = -(-total // BYTES_PER_MIB)
                raise ValueError(f"{what} file too large ({mib} MiB): {path}")
    return b"".join(chunks)


# Guards the lazy ``BinaryInfo.data`` fill. Global, not per-instance: the
# cache holds at most _LOAD_BINARY_CACHE_MAX entries and a run touches one
# target, so contention is negligible. Go per-instance if that changes.
_data_load_lock = threading.Lock()
#: Guards ``_section_index`` publish/lookup on shared ``BinaryInfo``
#: instances. Separate from ``_data_load_lock`` so a cold ``.data`` fill
#: (I/O under that lock) does not park every ``section_at_va`` worker;
#: neither path nests the other.
_section_index_lock = threading.Lock()


def _stat_identity(stat: os.stat_result) -> tuple[int, int, int, int]:
    """The file identity fields used by :func:`rebrew.formats.binary_loader.load_binary`."""
    return (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino)


#: Conventional code names, used by :attr:`SectionInfo.is_code` only when the
#: loader gave no flag (a stated flag always wins). Stored casefolded and
#: compared as casefolded NFC, so ``.TEXT`` or NFD spellings still match.
CODE_SECTION_NAMES = frozenset({".text", "text", "__text", "code"})


@dataclass(slots=True)
class SectionInfo:
    """Metadata for a single section in a binary."""

    name: str
    va: int  # virtual address (absolute)
    size: int  # virtual size (mapped)
    file_offset: int  # offset in the file on disk
    raw_size: int  # size on disk (may differ from virtual size)
    # Explicit code classification from format flags or the NE code probe.
    # None leaves it unstated, so `is_code_section` falls back to known names.
    is_code: bool | None = None
    # The section table's own text when ``name`` came from the COFF string table ("/19").
    raw_name: str = ""

    @property
    def is_code_section(self) -> bool:
        """True when this section holds code, flag or name.

        The single resolution of the three-state :attr:`is_code`: a stated
        flag wins either way, and an absent one falls back to the name.
        """
        if self.is_code is None:
            # ASCII section names (``.text``, ``CODE``, …) are already NFC.
            name = self.name
            folded = (
                name.casefold() if name.isascii() else unicodedata.normalize("NFC", name).casefold()
            )
            return folded in CODE_SECTION_NAMES
        return self.is_code


@dataclass(frozen=True, slots=True)
class DataDirectory:
    """One PE optional-header data directory the image declares.

    ``va`` is absolute (image base + RVA); ``kind`` is LIEF's type name
    (``IMPORT_TABLE``, ``DEBUG_DIR``, ...).
    """

    kind: str
    va: int
    size: int


@dataclass(slots=True)
class BinaryInfo:
    """Format-agnostic representation of a parsed binary."""

    path: Path
    format: str
    arch: str = ""  # "x86_32", "mips32", "ppc32", ...
    endian: str = ""  # "little" / "big" / "" = unknown
    # Bytes per target pointer (4 or 8), 0 when the format's loader did not
    # fill it in. ELF uses EI_CLASS; PE uses the optional-header magic.
    pointer_size: int = 0

    image_base: int = 0

    # .text section shortcuts (most-used for rebrew)
    text_va: int = 0
    text_size: int = 0
    text_raw_offset: int = 0

    sections: dict[str, SectionInfo] = field(default_factory=dict)

    # PE data directories with an address and a size; empty for other formats.
    data_directories: tuple[DataDirectory, ...] = ()

    # NE tables, filled by the NE loader; unset for every other format.
    ne_header: NeHeader | None = None
    ne_segments: list[NeSegment] = field(default_factory=list)
    ne_imports: list[NeImportModule] = field(default_factory=list)

    # Lazy-loaded; shared across workers via ``_load_binary_cache``.
    _data: bytes | None = field(default=None, repr=False)

    # Sorted index for ``section_at_va`` binary search:
    # ``((starts, ends, rows), (sections, length))``, built once per ``sections``
    # mapping. It holds the mapping: the ``id`` of a freed one can be reused by
    # its replacement. One tuple store, since two fields could tear across
    # workers sharing this instance (new key, stale index).
    _section_index: (
        tuple[
            tuple[tuple[int, ...], tuple[int, ...], tuple[SectionInfo, ...]],
            tuple[dict[str, SectionInfo], int],
        ]
        | None
    ) = field(default=None, repr=False)

    # Filled by ``load_binary`` for cache invalidation. Inode catches a
    # same-size rename-over in one mtime tick (``atomic_write_bytes``,
    # ``cp -p`` + ``mv``); change time catches an in-place rewrite that
    # restores the old mtime and keeps the inode.
    _cache_mtime_ns: int = field(default=0, repr=False)
    _cache_ctime_ns: int = field(default=0, repr=False)
    _cache_fsize: int = field(default=0, repr=False)
    _cache_ino: int = field(default=0, repr=False)
    # SHA-256 of the parsed bytes, set only for a racy-stat file, whose stat
    # identity can tie across an equal-size rewrite. ``""`` otherwise.
    _cache_content_sha256: str = field(default="", repr=False)
    # SHA-256 of the image the parse read, when available: it tells a
    # same-size in-place rewrite in one timestamp tick (ext4: 4 ms) apart.
    # Empty means stat identity alone decides.
    _cache_digest: bytes = field(default=b"", repr=False)

    def initialized_data_section(self) -> SectionInfo | None:
        """Return the conventional data section, including Borland PE's DATA."""
        section = self.sections.get(".data")
        if section is None and self.format == "pe":
            section = self.sections.get("DATA")
        return section

    @property
    def data(self) -> bytes:
        """Raw file bytes, loaded lazily.

        The opened file must match the identity recorded by ``load_binary``.
        A lazy read after a rebuild otherwise pairs the old section map with
        the new file's bytes. The read asks for the opened size plus one byte:
        ``read(n)`` reserves *n* bytes first, so asking for the size cap would
        reserve 512 MiB for any file. A file that grew or was rewritten during
        the read is rejected.

        ``BinaryInfo`` instances are shared across worker threads via
        ``_load_binary_cache``, so the lazy fill is guarded: without the
        lock every worker of ``rebrew verify --jobs N`` that touches a cold
        instance reads the whole target binary itself, spiking peak memory
        to N copies of the file for no benefit.

        No unlocked warm path (same shape as :func:`rebrew.utils.numpy_module`
        and :func:`rebrew.formats.binary_loader._extractor_identity`): the
        lock release that publishes ``_data`` is the free-threading acquire
        barrier every reader needs. An unlocked ``if self._data is not None``
        can observe the reference before the bytes body is visible.
        """
        with _data_load_lock:
            if self._data is not None:
                return self._data
            expected = (
                self._cache_mtime_ns,
                self._cache_ctime_ns,
                self._cache_fsize,
                self._cache_ino,
            )
            bound = any(expected)
            with self.path.open("rb") as stream:
                opened = os.fstat(stream.fileno())
                if bound and _stat_identity(opened) != expected:
                    raise ValueError(f"Binary changed after it was loaded: {self.path}")
                if opened.st_size > MAX_BINARY_SIZE:
                    # Integer ceiling: float ``:.0f`` printed 512.5 MiB
                    # as "512 MiB" (under the cap it exceeded) and lost
                    # whole MiB past 2**53 bytes.
                    mib = -(-opened.st_size // BYTES_PER_MIB)
                    raise ValueError(f"Binary file too large ({mib} MiB): {self.path}")
                raw = stream.read(opened.st_size + 1)
                if len(raw) > opened.st_size or (
                    bound and _stat_identity(os.fstat(stream.fileno())) != expected
                ):
                    raise ValueError(f"Binary changed after it was loaded: {self.path}")
            self._data = raw
            return raw


def _build_section_index(
    sections: dict[str, SectionInfo],
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[SectionInfo, ...]]:
    """Sorted VA starts, prefix-max ends, and rows for *sections*."""
    ordered: tuple[SectionInfo, ...] = tuple(sorted(sections.values(), key=lambda s: s.va))
    prefix_max: list[int] = []
    running_max = -1
    for s in ordered:
        end = s.va + (s.size or s.raw_size)
        running_max = max(running_max, end)
        prefix_max.append(running_max)
    return (tuple(s.va for s in ordered), tuple(prefix_max), ordered)


def _section_index_for(
    info: BinaryInfo,
    sections: dict[str, SectionInfo],
    *,
    stale_rows: tuple[SectionInfo, ...] | None = None,
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[SectionInfo, ...]]:
    """Published section index for *sections*, built under ``_section_index_lock``.

    Key on identity/length. In-place mutations (``sections[".text"].size
    = 0``) are seen because the walk reads current extents; a replaced
    object rebuilds the index. Key+index share one tuple field so a
    concurrent rebuild cannot tear them. Publish and lookup share
    ``_section_index_lock``: an unlocked warm-path load of
    ``_section_index`` can observe the tuple reference before its body is
    visible under free-threading (same barrier rule as :attr:`BinaryInfo.data`).
    """
    with _section_index_lock:
        published = getattr(info, "_section_index", None)
        if published is not None:
            index, (mapping, length) = published
            if mapping is sections and length == len(sections) and index[2] is not stale_rows:
                return index
        built = _build_section_index(sections)
        info._section_index = (built, (sections, len(sections)))
        return built


def published_section_index(
    info: BinaryInfo,
    *,
    refresh: bool = False,
    stale_rows: tuple[SectionInfo, ...] | None = None,
) -> tuple[tuple[int, ...], tuple[int, ...], tuple[SectionInfo, ...]] | None:
    """The index ``_section_index`` currently publishes, read under its lock.

    A published index no longer matches the info's sections when the map
    was replaced (or its entries swapped in place); callers snapshotting
    the index for a walk must re-check that rather than trust a stale
    snapshot. Pass ``refresh=True`` to obtain the current index and
    ``stale_rows`` to exclude a snapshot whose rows failed the identity check.
    """
    if refresh or stale_rows is not None:
        return _section_index_for(info, info.sections, stale_rows=stale_rows)
    with _section_index_lock:
        published = getattr(info, "_section_index", None)
    return published[0] if published is not None else None


def mapped_sections(info: BinaryInfo) -> list[SectionInfo]:
    """The sections of *info* that have an address.

    An ELF section at address 0 is in the file only (``.comment``, ``.symtab``),
    except in a relocatable object, where every section starts at 0.
    """
    sections = list(info.sections.values())
    if getattr(info, "format", "") == "elf" and any(section.va for section in sections):
        return [section for section in sections if section.va]
    return sections


def section_by_name(info: BinaryInfo, name: str) -> SectionInfo | None:
    """The section called *name*, which may be the stored text of a long name (``/19``)."""
    found = info.sections.get(name)
    if found is None and name.startswith("/"):
        found = next((sec for sec in info.sections.values() if sec.raw_name == name), None)
    return found


def section_at_va(info: BinaryInfo, va: int) -> SectionInfo | None:
    """Section whose mapped extent contains *va*, or None.

    Binary search over sections sorted by VA (extent ``size or raw_size``),
    instead of a fresh linear scan per lookup. ``va_to_file_offset`` and
    ``extract_bytes_at_va`` run once per byte-extraction / per function over
    whole images, so the scan dominated; the sorted index is cached on the
    (shared) ``BinaryInfo`` and rebuilt when the ``sections`` mapping is
    replaced or changes length.
    """
    sections = info.sections
    index = _section_index_for(info, sections)
    starts, prefix_max_ends, rows = index
    # Overlaps (``.inner`` in ``.text``) resolve to the first containing
    # section in mapping order: walk back from the last start <= va while
    # earlier sections contain it. A same-length replacement
    # (``sections[".text"] = ...``) fails the identity re-check and rebuilds.
    at = bisect_right(starts, va) - 1
    while at >= 0:
        if va >= prefix_max_ends[at]:
            break
        section: SectionInfo | None = rows[at]
        # Re-check identity via ``.get`` on the section's key (scan when
        # unnamed): a same-length replacement swaps the object.
        section_name = getattr(section, "name", None) if section is not None else None
        still_mapped = section_name is not None and sections.get(section_name) is section
        if not still_mapped and section is not None:
            still_mapped = any(row is section for row in sections.values())
        if section is None or not still_mapped:
            # Mapping changed under us: rebuild against the live map and
            # publish under the same lock as the warm path.
            sections = info.sections
            index = _section_index_for(info, sections, stale_rows=rows)
            starts, prefix_max_ends, rows = index
            at = bisect_right(starts, va) - 1
            continue
        if va < section.va + (section.size or section.raw_size):
            return section
        at -= 1
    return None


__all__ = [
    "CODE_SECTION_NAMES",
    "MAX_BINARY_SIZE",
    "BinaryInfo",
    "DataDirectory",
    "SectionInfo",
    "mapped_sections",
    "published_section_index",
    "read_binary_capped",
    "section_at_va",
    "section_by_name",
]
