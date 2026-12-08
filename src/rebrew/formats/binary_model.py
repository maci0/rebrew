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
import unicodedata
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
lazy import os
lazy from pathlib import Path

from rebrew.utils import BYTES_PER_MIB

if TYPE_CHECKING:
    from rebrew.formats.ne_loader import NeHeader, NeImportModule, NeSegment

#: Cap on any single byte request or lazily-read file image, so a corrupt
#: size field cannot pull a multi-gigabyte file into memory.
MAX_BINARY_SIZE = 512 * BYTES_PER_MIB  # 512 MiB

# Guards the lazy ``BinaryInfo.data`` fill.  One global lock rather than a
# per-instance one: the instance cache holds at most _LOAD_BINARY_CACHE_MAX
# entries and in practice a run touches one target binary, so contention is
# a non-issue.  Make it per-instance if that ever stops being true.
_data_load_lock = threading.Lock()


def _stat_identity(stat: os.stat_result) -> tuple[int, int, int, int]:
    """The file identity fields used by :func:`rebrew.formats.binary_loader.load_binary`."""
    return (stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino)


#: Conventional code names used only when the loader supplies no explicit flag.
#: Every reader of :attr:`SectionInfo.is_code` resolves that unknown case here.
#: Stored casefolded; the fallback compares casefolded NFC so a ``.TEXT``
#: or NFD-spelled section a loader left unstated still resolves as code
#: (a stated flag always wins, so this never reclassifies flagged sections).
CODE_SECTION_NAMES = frozenset({".text", "text", "__text", "code"})


@dataclass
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

    @property
    def is_code_section(self) -> bool:
        """True when this section holds code, flag or name.

        The single resolution of the three-state :attr:`is_code`: a stated
        flag wins either way, and an absent one falls back to the name.
        """
        if self.is_code is None:
            return unicodedata.normalize("NFC", self.name).casefold() in CODE_SECTION_NAMES
        return self.is_code


@dataclass(frozen=True)
class DataDirectory:
    """One PE optional-header data directory the image declares.

    ``va`` is absolute (image base + RVA); ``kind`` is LIEF's type name
    (``IMPORT_TABLE``, ``DEBUG_DIR``, ...).
    """

    kind: str
    va: int
    size: int


@dataclass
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

    # Sorted section index for binary-search lookups (``section_at_va``):
    # ``((starts, ends, sections), key)`` built once per ``sections``
    # identity.  Key and index publish as one tuple store: two fields would
    # tear under concurrent workers sharing this cached instance (new key,
    # stale index), answering from a replaced section map.
    _section_index: (
        tuple[
            tuple[tuple[int, ...], tuple[int, ...], tuple[SectionInfo, ...]],
            tuple[int, int],
        ]
        | None
    ) = field(default=None, repr=False)

    # Filled by ``load_binary`` for cache invalidation.  Inode is required:
    # a same-size rename-over (``atomic_write_bytes``, ``cp -p`` + ``mv``)
    # in one mtime tick changes the inode and not the size, and mtime+size
    # alone would keep serving the previous image's section map and bytes.
    # Change time catches an in-place rewrite that restores the old mtime and
    # keeps the inode.
    _cache_mtime_ns: int = field(default=0, repr=False)
    _cache_ctime_ns: int = field(default=0, repr=False)
    _cache_fsize: int = field(default=0, repr=False)
    _cache_ino: int = field(default=0, repr=False)
    # SHA-256 of the bytes parsed, set only for a fresh (racy-stat) file:
    # its stat identity can tie across an equal-size rewrite, so the memo
    # key also carries this digest.  ``""`` outside the racy window.
    _cache_content_sha256: str = field(default="", repr=False)
    # SHA-256 of the image the parse read, when ``load_binary`` could take it.
    # Stat identity alone cannot tell a same-size in-place rewrite apart when
    # it lands in the same timestamp tick (ext4 ticks at 4 ms): the content
    # digest can.  Empty means no digest was taken, so the stat identity
    # alone decides, as before.
    _cache_digest: bytes = field(default=b"", repr=False)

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
        """
        if self._data is None:
            with _data_load_lock:
                # Re-check: another thread may have filled it while we waited.
                if self._data is None:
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
                            # Ceiling in integers, not ``:.0f`` on the float
                            # quotient: round-half-even read a 512.5 MiB file
                            # as "512 MiB" — under the 512 MiB cap it had just
                            # exceeded — and a past-2**53-byte sparse file
                            # lost whole MiB to float rounding.
                            mib = -(-opened.st_size // BYTES_PER_MIB)
                            raise ValueError(f"Binary file too large ({mib} MiB): {self.path}")
                        raw = stream.read(opened.st_size + 1)
                        if len(raw) > opened.st_size or (
                            bound and _stat_identity(os.fstat(stream.fileno())) != expected
                        ):
                            raise ValueError(f"Binary changed after it was loaded: {self.path}")
                    self._data = raw
        return self._data


def section_at_va(info: BinaryInfo, va: int) -> SectionInfo | None:
    """Section whose mapped extent contains *va*, or None.

    Binary search over sections sorted by VA (extent ``size or raw_size``),
    instead of a fresh linear scan per lookup. ``va_to_file_offset`` and
    ``extract_bytes_at_va`` run once per byte-extraction / per function over
    whole images, so the scan dominated; the sorted index is cached on the
    (shared) ``BinaryInfo`` and rebuilt when the ``sections`` mapping is
    replaced or changes length.
    """
    from bisect import bisect_right

    sections = info.sections
    # Key on identity/length: a mutation that keeps the mapping's identity
    # and length (``sections[".text"].size = 0``) changes extents in place,
    # so the walk below reads each candidate's current extent rather than a
    # snapshot, and a replaced object rebuilds the index (identity check).
    # One tuple field holds key+index so a concurrent rebuild cannot tear
    # the pair (new key over a stale index) on this shared instance.
    key = (id(sections), len(sections))
    published = getattr(info, "_section_index", None)
    if published is None or published[1] != key:
        ordered: tuple[SectionInfo, ...] = tuple(sorted(sections.values(), key=lambda s: s.va))
        prefix_max: list[int] = []
        running_max = -1
        for s in ordered:
            end = s.va + (s.size or s.raw_size)
            running_max = max(running_max, end)
            prefix_max.append(running_max)
        built = (
            tuple(s.va for s in ordered),
            tuple(prefix_max),
            ordered,
        )
        info._section_index = (built, key)
        index = built
    else:
        index = published[0]
    starts, prefix_max_ends, rows = index
    # Overlapping sections (``.inner`` nested in ``.text``): the old linear
    # scan returned the first containing section in mapping order, so walk
    # back from the last start <= va while earlier sections still contain it.
    # The candidate's identity is re-checked against the mapping: a same-length
    # replacement (``sections[".text"] = ...``) swaps the object, and its stale
    # row must rebuild the index rather than answer from the old extent.
    at = bisect_right(starts, va) - 1
    while at >= 0:
        if va >= prefix_max_ends[at]:
            break
        section: SectionInfo | None = rows[at]
        # ``.get`` with the section's own key (falling back to a scan for
        # sections that carry no name): a same-length replacement swaps the
        # object under that key, so identity must be re-checked.
        section_name = getattr(section, "name", None) if section is not None else None
        still_mapped = (
            sections.get(section_name) is section
            if section_name is not None
            else section is not None and any(row is section for row in sections.values())
        )
        if section is None or not still_mapped:
            refreshed: tuple[SectionInfo, ...] = tuple(
                sorted(sections.values(), key=lambda s: s.va)
            )
            prefix_max = []
            running_max = -1
            for s in refreshed:
                end = s.va + (s.size or s.raw_size)
                running_max = max(running_max, end)
                prefix_max.append(running_max)
            built = (
                tuple(s.va for s in refreshed),
                tuple(prefix_max),
                refreshed,
            )
            info._section_index = (built, key)
            index = built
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
    "section_at_va",
]
