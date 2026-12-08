"""Unified binary format loader for rebrew.

Provides a format-agnostic interface for reading PE, ELF, Mach-O, NE, and MZ
binaries.  PE/ELF/Mach-O parse through LIEF; NE goes to ``rebrew.formats.ne_loader``
and MZ to :func:`_load_mz`, which parses the DOS header itself.

The parsed result is a :class:`rebrew.formats.binary_model.BinaryInfo`, whose type
lives in its own module so this dispatcher can depend on the format loaders
without the reverse.

Usage:

    from rebrew.formats.binary_loader import load_binary, extract_bytes_at_va

    info = load_binary("path/to/binary")
    print(info.format, info.image_base, info.text_va)

    code = extract_bytes_at_va(info, va=0x10001000, size=64)
"""

from __future__ import annotations

import contextlib
import functools
import logging
import os
import threading
import types
from collections import OrderedDict
from contextvars import ContextVar
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, NoReturn, overload
lazy import hashlib
lazy import importlib.metadata
lazy import io
lazy from contextvars import Token
lazy from dataclasses import asdict

from rebrew.errors import RebrewError
from rebrew.formats.binary_model import (
    MAX_BINARY_SIZE,
    BinaryInfo,
    DataDirectory,
    SectionInfo,
    section_at_va,
)
from rebrew.utils import detect_source_encoding, is_racy_stat
lazy from rebrew.utils import atomic_write_bytes, sha256_file, xdg_cache_home

if TYPE_CHECKING:
    import lief

#: Makes the one-shot LIEF log-level change in ``__getattr__`` single-threaded.
_LIEF_LOGGING_LOCK = threading.Lock()

# Capstone ``Cs`` objects wrap a libcapstone handle mutated on every
# ``disasm`` call, so one instance cannot be shared across threads.  The
# extent walk runs per function over whole sections in long-lived worker
# pools; a per-thread cache elides repeated constructor calls (each
# ``cs_open`` is a native handle closed only by GC) without handle races.
# This is the one shared table behind :func:`capstone_handle`: the binary,
# scoring and format layers each kept a table of their own, so a thread
# paid one native construction per layer and the tables evicted
# independently.  Bounded oldest-first; a victim is rebuilt on demand.
_extent_disassemblers = threading.local()
_CAPSTONE_HANDLE_MAX = 16


def __getattr__(name: str) -> Any:
    """Lazily import LIEF on first attribute use.

    ``lief._lief`` is a 148ms native load paid by every CLI invocation,
    including ones that never parse a binary (``--help``, ``status`` on a
    cached project).  Annotations are strings (``from __future__ import
    annotations``), so the names below are only evaluated by type checkers and
    deferring costs nothing at runtime.

    ``logging.disable()`` flips a LIEF process-global, so it runs once
    under a lock: a parallel batch would otherwise let a worker's first
    attribute access reconfigure the library while a sibling is inside
    ``lief.parse``.
    """
    if name == "lief":
        import lief as _lief

        with _LIEF_LOGGING_LOCK:
            already = "lief" in globals()
            globals()["lief"] = _lief
            if not already:
                # cordis-boundary: process lifetime — LIEF's logger is a native
                # global. One disable for the process, no restore.
                with contextlib.suppress(Exception):
                    _lief.logging.disable()
        return _lief
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


log = logging.getLogger(__name__)
_WINDOWS = os.name == "nt"

#: setuptools entry-point group whose members parse binary formats the
#: packaged loaders cannot (LIEF covers PE/ELF/Mach-O; NE/MZ are native).
#: A member is a callable ``(path: Path, fmt: str) -> BinaryInfo | None``,
#: run when LIEF parsing fails, in discovery order; the first non-None
#: result is used.  A failing plugin loader is logged and skipped.
BINARY_LOADER_ENTRY_POINT_GROUP = "rebrew.binary_loaders"


def _discover_binary_loaders() -> list[tuple[str, Any]]:
    """Every ``rebrew.binary_loaders`` entry-point member, as ``(name, fn)``.

    An optional registry: a broken or non-callable member is skipped with a
    warning (loading degrades to the packaged NE/MZ/LIEF path)."""
    from rebrew.registry import iter_optional_callables

    return [
        (reg.name, fn)
        for reg, fn in iter_optional_callables(
            BINARY_LOADER_ENTRY_POINT_GROUP, log, expected="loader"
        )
    ]


#: Published loader list.  ``load_binary`` runs from batch worker threads
#: while a long-lived process may refresh it, so the writer builds a fresh
#: list off-lock and rebinds it here, and the reader takes the list under the
#: same lock; a refresh that lands mid-parse then applies to the next load
#: rather than splitting one load across two generations.
_PLUGIN_LOADERS_LOCK = threading.Lock()
_PLUGIN_LOADERS: list[tuple[str, Any]] = _discover_binary_loaders()


def _plugin_loaders() -> list[tuple[str, Any]]:
    """The current loader snapshot, frozen for the whole of one load."""
    with _PLUGIN_LOADERS_LOCK:
        return _PLUGIN_LOADERS


def refresh_loaders() -> list[tuple[str, Any]]:
    """Re-run discovery and refresh the :data:`_PLUGIN_LOADERS` snapshot.

    Long-lived processes can pick up binary-loading plugins installed after
    startup without a restart."""
    global _PLUGIN_LOADERS

    discovered = _discover_binary_loaders()
    with _PLUGIN_LOADERS_LOCK:
        _PLUGIN_LOADERS = discovered
        return list(discovered)


#: Real-mode linear addresses are 20 bits: ``segment*16 + offset`` wraps at
#: 1 MiB, so a CS of ``0xFFF0`` (COM-to-EXE conversions: ``FFF0:0100``)
#: means 16 paragraphs *below* the image start, not ~1 MiB above it.
REAL_MODE_ADDRESS_MASK = 0xFFFFF

#: ELF program-header ``PF_X`` (executable) flag, matching LIEF's
#: ``Segment.FLAGS.X``.
_ELF_SEGMENT_FLAG_EXEC = 1

# x86 padding opcodes inserted by MSVC linker for alignment (INT3 and NOP).
# Shared across catalog, matcher, and binary loader for consistent trimming.
PADDING_BYTES: tuple[int, ...] = (0xCC, 0x90)


def decode_binary_name(raw: str | bytes) -> str:
    """Decode a name out of a parsed binary, returned as ``bytes`` or ``str``.

    Byte names carry no encoding declaration, so they are read the same way a
    legacy source file is (:func:`detect_source_encoding`): UTF-8 first, then
    Shift-JIS, then CP1252, then Latin-1.  Decoding as UTF-8 with
    ``errors="replace"`` turned ``Caf\\xe9`` into ``Caf\\ufffd``, which is
    lossy in both directions: the name no longer matches the ``Café``
    identifier in the source it names, and the original bytes are gone for
    good once the replacement reaches the metadata TOML.  The Latin-1
    fallback decodes every byte to its own code point, so no name is ever
    mangled even when the guess above it is wrong.

    A ``str`` name may carry ``surrogateescape`` bytes (U+DC80..U+DCFF, one
    byte each) when it arrived via subprocess output decoded that way.  Those
    lone surrogates are not valid text: UTF-8 encoders refuse them and TOML
    writers mangle or reject them, so each is rewritten to the Latin-1
    character for the original byte before the name matches or is stored.
    """
    if isinstance(raw, bytes):
        if raw.isascii():
            return raw.decode("ascii")
        return raw.decode(detect_source_encoding(raw))
    text = raw if type(raw) is str else str(raw)
    if text.isascii():
        return text
    return "".join(
        char if not 0xDC80 <= (code := ord(char)) <= 0xDCFF else chr(code - 0xDC00) for char in text
    )


# ---------------------------------------------------------------------------
# Format-specific loaders
# ---------------------------------------------------------------------------


def _load_pe(binary: lief.PE.Binary, path: Path) -> BinaryInfo:
    """Extract layout information from a PE binary."""
    import lief

    magic = binary.optional_header.magic
    if magic not in (lief.PE.PE_TYPE.PE32, lief.PE.PE_TYPE.PE32_PLUS):
        raise ValueError("unsupported PE optional-header magic")
    image_base = binary.optional_header.imagebase

    sections: dict[str, SectionInfo] = {}
    text_va = image_base
    text_size = 0
    text_raw_offset = 0
    exec_flag = lief.PE.Section.CHARACTERISTICS.MEM_EXECUTE
    exec_sections: list[SectionInfo] = []

    for section in binary.sections:
        name = decode_binary_name(section.name).rstrip("\x00")
        va = image_base + section.virtual_address
        vsize = section.virtual_size
        raw_offset = section.pointerto_raw_data
        raw_size = section.sizeof_raw_data
        is_code = section.has_characteristic(exec_flag)

        info = SectionInfo(
            name=name,
            va=va,
            size=vsize,
            file_offset=raw_offset,
            raw_size=raw_size,
            is_code=is_code,
        )
        if is_code:
            exec_sections.append(info)
        # An all-NUL name stays out of the name-keyed map, as in _load_elf;
        # an executable one can still back the `.text` alias below.
        if not name:
            continue
        sections[name] = info

        if name == ".text":
            text_va = va
            text_size = vsize
            text_raw_offset = raw_offset

    if ".text" not in sections and exec_sections:
        # Borland, Delphi and Watcom name their code section `CODE` or
        # `text`, not `.text`.  Without the alias below they keep
        # `text_va == image_base` and `text_size == 0`, and every consumer
        # that reads those (the FLIRT scan, the jump-table probe behind
        # `_resolve_canonical_size`) sees an empty code region.  The ELF
        # loader already aliases the largest executable section the same way.
        best = max(exec_sections, key=lambda sec: sec.size)
        sections[".text"] = _text_alias(best)
        text_va, text_size, text_raw_offset = best.va, best.size, best.file_offset

    # The certificate table's "RVA" is a file offset, so it names no address.
    # A slot past the documented ones reads back as a bare int.
    kinds = lief.PE.DataDirectory.TYPES
    directories = tuple(
        DataDirectory(
            kind=kind.name if isinstance(kind, kinds) else str(kind),
            va=image_base + directory.rva,
            size=directory.size,
        )
        for directory in binary.data_directories
        if directory.rva and directory.size and (kind := directory.type) != kinds.CERTIFICATE_TABLE
    )

    return BinaryInfo(
        path=path,
        format="pe",
        arch=_arch_maps()[0].get(binary.header.machine, ""),
        endian="big"
        if binary.header.machine == lief.PE.Header.MACHINE_TYPES.POWERPCBE
        else "little",
        pointer_size=8 if magic == lief.PE.PE_TYPE.PE32_PLUS else 4,
        image_base=image_base,
        text_va=text_va,
        text_size=text_size,
        text_raw_offset=text_raw_offset,
        sections=sections,
        data_directories=directories,
    )


def load_pe_bytes(raw: bytes, path: Path) -> BinaryInfo:
    """Parse an in-memory PE buffer into :class:`BinaryInfo` with retained bytes."""
    import io

    import lief

    binary = lief.PE.parse(io.BytesIO(raw))
    if binary is None:
        raise ValueError("not a PE binary")
    info = _load_pe(binary, path)
    info._data = raw
    return info


def _sections_from_exec_segments(load_segments: Any) -> list[SectionInfo]:
    """Code regions synthesised from executable ``PT_LOAD`` segments.

    Used when ELF section headers describe no executable regions, including
    sectionless firmware, and program headers still describe the mapping.
    """
    found: list[SectionInfo] = []
    for index, segment in enumerate(load_segments):
        if not int(getattr(segment, "flags", 0)) & _ELF_SEGMENT_FLAG_EXEC:
            continue
        size = getattr(segment, "physical_size", 0)
        if not size:
            continue
        found.append(
            SectionInfo(
                name=f"SEG{index}",
                va=segment.virtual_address,
                size=getattr(segment, "virtual_size", size),
                file_offset=segment.file_offset,
                raw_size=size,
                is_code=True,
            )
        )
    return found


def _text_alias(source: SectionInfo) -> SectionInfo:
    """A `.text` alias of *source*, not flagged code so a scanner that walks
    `is_code` sections does not visit the region twice.

    The alias is the target's own code under a name it does not carry, so
    `is_code_section` would resolve it as code by name; the stated False is
    what keeps the two entries from scanning the same bytes twice.
    """
    return replace(source, name=".text", is_code=False)


def _load_elf(binary: lief.ELF.Binary, path: Path) -> BinaryInfo:
    """Extract layout information from an ELF binary."""
    import lief

    # Image base: lowest PT_LOAD segment virtual address
    load_segments = [seg for seg in binary.segments if seg.type == lief.ELF.Segment.TYPE.LOAD]
    image_base = min((seg.virtual_address for seg in load_segments), default=0)

    sections: dict[str, SectionInfo] = {}
    text_va = image_base
    text_size = 0
    text_raw_offset = 0

    for section in binary.sections:
        raw_name: str | bytes = section.name
        if not raw_name:
            continue
        name: str = decode_binary_name(raw_name)
        va = section.virtual_address
        vsize = section.size
        raw_offset = section.offset
        raw_size = section.original_size if hasattr(section, "original_size") else vsize
        sec_type = getattr(section, "type", None)
        if sec_type is not None and int(sec_type) == int(lief.ELF.Section.TYPE.NOBITS):
            # SHT_NOBITS occupies no file space: LIEF reports the virtual size
            # as original_size, which would let a reader run past the segment.
            raw_size = 0

        sections[name] = SectionInfo(
            name=name,
            va=va,
            size=vsize,
            file_offset=raw_offset,
            raw_size=raw_size,
            is_code=bool(int(section.flags) & int(lief.ELF.Section.FLAGS.EXECINSTR)),
        )

        if name == ".text":
            text_va = va
            text_size = vsize
            text_raw_offset = raw_offset

    if ".text" not in sections:
        # Bare-metal toolchains rarely call it .text: devkitARM links an NDS
        # ARM9 image with the code in `.main` (plus `.itcm`, `.crt0`, …), and
        # the ELF also carries .debug_* sections larger than any of them, so
        # the section *flags* have to decide.  Aliasing the largest executable
        # section as `.text` keeps every consumer working instead of teaching
        # each one about another section name.
        code_sections = [
            sec
            for sec in binary.sections
            if sec.name and int(sec.flags) & int(lief.ELF.Section.FLAGS.EXECINSTR)
        ]
        if code_sections:
            best_raw = max(code_sections, key=lambda sec: sec.size)
            alias = sections.get(decode_binary_name(best_raw.name))
            if alias is not None:
                sections[".text"] = _text_alias(alias)
                text_va, text_size, text_raw_offset = alias.va, alias.size, alias.file_offset

    if not any(section.is_code for section in sections.values()):
        # sstrip'd images — every OpenWrt package, and most stripped firmware —
        # carry *no section headers at all*: `file` says "no section header"
        # and `readelf -S` prints "There are no sections in this file".  The
        # code is still described by the program headers, so code regions are
        # synthesised from the executable PT_LOAD segments, which is the same
        # information a loader uses to map the image.  Without this the FLIRT
        # scanner exits with "Could not find .text section" on the binaries
        # this library was built to identify.
        segment_sections = _sections_from_exec_segments(load_segments)
        for synth in segment_sections:
            sections[synth.name] = synth
        if segment_sections and ".text" not in sections:
            # Same alias the section path uses, for consumers that ask for
            # `.text` by name.
            best = max(segment_sections, key=lambda info: info.raw_size)
            sections[".text"] = _text_alias(best)
            text_va, text_size, text_raw_offset = best.va, best.size, best.file_offset

    return BinaryInfo(
        path=path,
        format="elf",
        arch=_elf_arch(
            binary.header.machine_type, binary.header.identity_class, binary.header.identity_data
        ),
        endian=_elf_endian(binary.header.identity_data),
        pointer_size=8 if _elf_is_64(binary.header.identity_class) else 4,
        image_base=image_base,
        text_va=text_va,
        text_size=text_size,
        text_raw_offset=text_raw_offset,
        sections=sections,
    )


def _load_macho(fat_or_binary: lief.MachO.FatBinary | lief.MachO.Binary, path: Path) -> BinaryInfo:
    """Extract layout information from a Mach-O binary.

    LIEF's ``lief.MachO.parse()`` returns a ``FatBinary`` even for thin
    binaries.  We always take the first slice (architecture selection for
    fat binaries is not supported).
    """
    import lief

    if isinstance(fat_or_binary, lief.MachO.FatBinary):
        # Always use first slice -- architecture selection for fat binaries
        # is not supported.
        binary = fat_or_binary.at(0)
        if binary is None:
            raise _unparseable(path, "a Mach-O")
    else:
        binary = fat_or_binary

    # Image base: virtual address of __TEXT segment
    image_base = 0
    for seg in binary.segments:
        if seg.name == "__TEXT":
            image_base = seg.virtual_address
            break

    _zerofill = frozenset(
        t
        for t in (
            getattr(lief.MachO.Section.TYPE, "ZEROFILL", None),
            getattr(lief.MachO.Section.TYPE, "GB_ZEROFILL", None),
            getattr(lief.MachO.Section.TYPE, "THREAD_LOCAL_ZEROFILL", None),
        )
        if t is not None
    )
    instruction_flags = int(
        lief.MachO.Section.FLAGS.PURE_INSTRUCTIONS | lief.MachO.Section.FLAGS.SOME_INSTRUCTIONS
    )

    sections: dict[str, SectionInfo] = {}
    text_va = image_base
    text_size = 0
    text_raw_offset = 0

    for section in binary.sections:
        raw_seg_name = section.segment_name if hasattr(section, "segment_name") else ""
        raw_sec_name = section.name

        seg_name = decode_binary_name(raw_seg_name)
        sec_name = decode_binary_name(raw_sec_name)

        name = f"{seg_name}.{sec_name}" if seg_name else sec_name
        va = section.virtual_address
        vsize = section.size
        # Mach-O section offsets are relative to the slice in a fat container.
        raw_offset = binary.fat_offset + section.offset
        raw_size = 0 if getattr(section, "type", None) in _zerofill else vsize
        section_flags = getattr(section, "flags", None)
        is_code = (
            bool(int(section_flags) & instruction_flags) if section_flags is not None else None
        )

        sections[name] = SectionInfo(
            name=name,
            va=va,
            size=vsize,
            file_offset=raw_offset,
            raw_size=raw_size,
            is_code=is_code,
        )

        # __text is the Mach-O equivalent of .text
        if sec_name == "__text":
            text_va = va
            text_size = vsize
            text_raw_offset = raw_offset

    return BinaryInfo(
        path=path,
        format="macho",
        arch=_arch_maps()[2].get(binary.header.cpu_type, ""),
        endian="big"
        if binary.header.cpu_type
        in (lief.MachO.Header.CPU_TYPE.POWERPC, lief.MachO.Header.CPU_TYPE.POWERPC64)
        else "little",
        image_base=image_base,
        text_va=text_va,
        text_size=text_size,
        text_raw_offset=text_raw_offset,
        sections=sections,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


_load_binary_cache: OrderedDict[tuple[str, str], BinaryInfo] = OrderedDict()
_load_binary_cache_bytes = 0
_LOAD_BINARY_CACHE_MAX = 16
#: Most file bytes the cached entries may hold together, counting each by its file size (what
#: ``BinaryInfo.data`` keeps once read). A larger file is loaded and not kept. An entry keeps no
#: LIEF object: measured with tracemalloc after the bytes were read, its model beside them was
#: 6 KB (tcmd1100x32.exe, 5.6 MB PE), 12 KB (dotnetastgen-win.exe, 60 MB PE) and 15 KB
#: (libLLVM.so.23.1, 154 MB ELF), so a full cache holds at most this plus 16 x ~16 KB. A load in
#: flight is not cached: its parse peaked at 1.9x the file (dotnetastgen) and was released after.
_LOAD_BINARY_CACHE_MAX_BYTES = MAX_BINARY_SIZE
_load_binary_lock = threading.Lock()
_cache_pe_layouts = ContextVar("rebrew_cache_pe_layouts", default=False)


def cache_pe_layouts() -> Token[bool]:
    """Enable the persistent PE layout cache for the current command scope."""
    return _cache_pe_layouts.set(True)


def clear_binary_cache() -> None:
    """Drop memoized parsed binaries, so the next load re-parses from disk."""
    global _load_binary_cache_bytes
    with _load_binary_lock:
        _load_binary_cache.clear()
        _load_binary_cache_bytes = 0


def _stat_matches(entry: BinaryInfo, stat: os.stat_result) -> bool:
    """Whether *entry*'s recorded stat identity is *stat*'s."""
    return (
        getattr(entry, "_cache_mtime_ns", None) == stat.st_mtime_ns
        and getattr(entry, "_cache_fsize", None) == stat.st_size
        and getattr(entry, "_cache_ino", None) == stat.st_ino
        and entry._cache_ctime_ns == stat.st_ctime_ns
    )


def _image_digest(path: Path, expected_size: int) -> bytes | None:
    """SHA-256 of *path*'s current bytes, or ``None`` when unreadable or changed.

    Streams the file so a large image need not be held whole for the digest.
    A size change mid-read or any read error yields ``None``, which callers
    treat as "no digest to compare" rather than a mismatch -- the stat
    identity and the post-parse re-stat still guard those cases.
    """
    try:
        digest = hashlib.sha256()
        total = 0
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1 << 20), b""):
                total += len(chunk)
                if total > expected_size:
                    return None
                digest.update(chunk)
        if total != expected_size:
            return None
        return digest.digest()
    except OSError:
        return None


# Bounded memo for :func:`iat_slot_vas` (IAT slot VAs).  Keyed on
# ``resolved:mtime_ns:ctime_ns:size:ino`` plus, while the stat is racily
# fresh, the content digest of the scanned bytes, so a rebuilt binary at
# the same path is re-scanned, including a same-size rename-over in one
# mtime tick, an in-place rewrite that restores the old mtime, and a
# same-size in-place rewrite in the same timestamp tick.
# Same lock/bounded-dict discipline as ``_load_binary_cache``
# so tests can clear it when they rewrite a fixture.
_iat_slot_cache: dict[str, frozenset[int]] = {}
_IAT_SLOT_CACHE_MAX = 32
_iat_slot_lock = threading.Lock()


def is_ne(path: str | Path) -> bool:
    """True when *path* is a 16-bit Windows NE executable (MZ stub + "NE"
    header at the MZ ``e_lfanew`` offset).  Windows 3.x binaries use this
    format.  The NE header offset is read from ``e_lfanew`` rather than
    assumed to sit within the MZ stub: Borland linkers emit it close to the
    start (e.g. 0x40) but MSVC 16-bit linkers place it far past the stub
    (e.g. 0x400), which a fixed-length header read would miss."""
    try:
        with open(path, "rb") as f:
            head = f.read(0x40)
            if len(head) < 0x40 or head[:2] != b"MZ":
                return False
            e_lfanew = int.from_bytes(head[0x3C:0x40], "little")
            if e_lfanew == 0:
                return False
            f.seek(e_lfanew)
            sig = f.read(2)
    except OSError:
        return False
    return sig == b"NE"


def _binary_stat(path: Path) -> os.stat_result:
    # On Windows, path stat can report creation time as ctime. Use the same
    # descriptor stat as BinaryInfo.data so both see metadata change time.
    if _WINDOWS:
        with path.open("rb") as stream:
            return os.fstat(stream.fileno())
    return path.stat()


def load_binary(path: Path, fmt: str = "auto") -> BinaryInfo:
    """Parse a binary file and return a ``BinaryInfo``.

    Args:
        path: Path to the binary file.
        fmt: Format hint -- ``"pe"``, ``"elf"``, ``"macho"``, ``"ne"``,
             ``"mz"``, or ``"auto"``. NE and MZ files are parsed natively
             (16-bit); the rest go through LIEF, which auto-detects from
             file headers under ``"auto"``.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If the format cannot be determined or parsing fails.

    Note:
        The returned ``BinaryInfo`` is shared: a cache hit (same resolved
        path, format, mtime, change time, size, and inode — plus, while the
        file is fresh, its content SHA-256) hands back the identical object,
        so a change one caller makes in place is visible to every other
        holder.  A rebuilt binary re-parses on its own.  A replacement
        during parsing or before the first lazy byte read raises ``ValueError``
        rather than combining one image's sections with another image's bytes.
        Inside the racily-clean window the stat identity alone can tie
        across an equal-size rewrite, so the content digest joins the key
        (as in ``utils.binary_fingerprint``); an unchanged fresh file still
        hits the memo, a rewritten one re-parses.
    """
    global _load_binary_cache_bytes
    path = Path(path)

    # The documented contract (and round_trip's error handling) expects a
    # missing binary to raise FileNotFoundError; lief.parse only logs to
    # stderr and returns None for missing files.
    if not path.exists():
        raise FileNotFoundError(f"Binary not found: {path}")

    # Bounded cache keyed on resolved path + format to avoid re-parsing.
    # mtime, change time, size, and inode invalidate a rebuilt binary.  Size
    # catches a same-ns rewrite that grew or shrank; inode catches a same-size
    # rename-over that lands in the same mtime tick; change time catches an
    # in-place rewrite that restores the old mtime.  Inside the racily-clean
    # window all four can tie across an equal-size rewrite, so the content
    # digest joins the key there (and only there, to keep aged files cheap);
    # none catches a same-size in-place rewrite in the same timestamp tick
    # (ext4 stamps at 4 ms granularity), so a stat-matching entry is also
    # checked against the digest of the bytes its parse read.
    resolved = str(path.resolve())
    cache_key = (resolved, fmt)
    try:
        stat = _binary_stat(path)
        mtime_ns = stat.st_mtime_ns
        ctime_ns = stat.st_ctime_ns
        fsize = stat.st_size
        ino = stat.st_ino
    except OSError:
        mtime_ns = 0
        ctime_ns = 0
        fsize = 0
        ino = 0
        stat = None
    if fsize > MAX_BINARY_SIZE:
        raise ValueError(f"Binary file too large ({fsize} bytes): {path}")
    racy = bool(mtime_ns) and is_racy_stat(mtime_ns)
    # Hashing is the price of memoizing a fresh file at all; an
    # unreadable one keeps "" and simply never matches a tagged entry.
    # A stat-matching entry's recorded digest: only a racily fresh stat can
    # hide a same-size rewrite, so only then is it consulted, and after the
    # window the stat identity alone decides (no re-read of a large image).
    # No recorded digest (a foreign entry, or the image was unreadable when
    # it was parsed) likewise leaves the stat identity deciding.
    content_sha256 = ""
    if racy:
        try:
            content_sha256 = sha256_file(path)
        except OSError:
            content_sha256 = ""
    cached = None
    with _load_binary_lock:
        candidate = _load_binary_cache.get(cache_key)
        if candidate is not None and stat is not None and _stat_matches(candidate, stat):
            cached = candidate
        elif candidate is not None:
            stale = _load_binary_cache.pop(cache_key, None)
            if stale is not None:
                _load_binary_cache_bytes -= getattr(stale, "_cache_fsize", 0) or 0
    if cached is not None:
        recorded = getattr(cached, "_cache_digest", b"") or b""
        recorded_sha256 = getattr(cached, "_cache_content_sha256", "") or ""
        if not racy or (
            # A digest tagged at parse must match the current bytes: HEAD's
            # hex tag against the hash taken above, else the incoming bytes
            # digest against a fresh streaming digest.
            (recorded_sha256 and content_sha256 and recorded_sha256 == content_sha256)
            or (
                not recorded_sha256
                and (not recorded or _image_digest(path, fsize) in (None, recorded))
            )
        ):
            with _load_binary_lock:
                if _load_binary_cache.get(cache_key) is cached:
                    _load_binary_cache[cache_key] = _load_binary_cache.pop(cache_key)
            return cached
        with _load_binary_lock:
            if _load_binary_cache.get(cache_key) is cached:
                stale = _load_binary_cache.pop(cache_key, None)
                if stale is not None:
                    _load_binary_cache_bytes -= getattr(stale, "_cache_fsize", 0) or 0

    # 16-bit Windows NE executables are parsed natively (Borland Delphi /
    # Turbo Pascal Windows targets) — segments become sections with synthetic
    # flat section starts of ((segment_index - 1) << 16).
    if is_ne(path):
        from rebrew.formats.ne_loader import NeParseError, load_ne_binary

        try:
            result = load_ne_binary(path)
        except NeParseError as exc:
            raise_malformed_binary(path, exc)
        result.arch = "x86_16"
    elif is_mz(path):
        # Plain DOS MZ executables: one pseudo code section spanning the
        # load module, with a base of zero and entry at CS * 16 + IP
        # in the real-mode linear address space.
        result = _load_mz(path)
        result.arch = "x86_16"
    else:
        try:
            if _cache_pe_layouts.get():
                result = _load_regular(path, fmt, resolved, fsize)
            else:
                result = _parse_regular(path, fmt)
        except ValueError as exc:
            # LIEF cannot parse it — a plugin binary loader (novel container
            # format) gets the fallback before we give up.
            loaders = _plugin_loaders()
            if not loaders:
                raise_malformed_binary(path, exc)
            result = None
            for name, fn in loaders:
                try:
                    candidate = fn(path, fmt)
                except Exception:
                    log.warning("plugin loader %r failed for %s", name, path, exc_info=True)
                    continue
                if candidate is None:
                    continue
                if not isinstance(candidate, BinaryInfo):
                    log.warning(
                        "plugin loader %r returned %s (expected BinaryInfo | None)",
                        name,
                        type(candidate).__name__,
                    )
                    continue
                result = candidate
                break
            if result is None:
                raise_malformed_binary(path, exc)

    # Every branch above either assigned a BinaryInfo or raised; narrow for
    # the cache tagging below (mypy cannot see through the bare `raise`).
    assert result is not None

    current = _binary_stat(path)
    if (
        current.st_mtime_ns != mtime_ns
        or current.st_ctime_ns != ctime_ns
        or current.st_size != fsize
        or current.st_ino != ino
    ):
        raise ValueError(f"Binary changed while it was loaded: {path}")

    # Tag with mtime, change time, size, and inode for the stale-check on next lookup.
    result._cache_mtime_ns = mtime_ns
    result._cache_ctime_ns = ctime_ns
    result._cache_fsize = fsize
    result._cache_ino = ino
    result._cache_content_sha256 = content_sha256
    # A parse that retained its bytes already knows the digest; any other
    # parse is re-read for it once here, beside the re-stat above, so the
    # next lookup can tell a same-tick same-size rewrite from this image.
    # When the re-read cannot be taken (unreadable, or changed since the
    # stat) the entry keeps no digest and the stat identity decides.
    retained = getattr(result, "_data", None)
    if retained is not None and len(retained) == fsize:
        result._cache_digest = hashlib.sha256(retained).digest()
    else:
        result._cache_digest = _image_digest(path, fsize) or b""
    with _load_binary_lock:
        existing = _load_binary_cache.get(cache_key)
        # A racing loader may have published an entry while we parsed.  Reuse
        # it only when it describes the image we stat'ed: an entry from a
        # build that started before ours carries a different fingerprint, and
        # returning it would hand the caller a pre-rebuild parse.  Our own
        # bytes were read after our stat, so they are at least as fresh as the
        # fingerprint we publish with them.  While racy the content digest
        # must also match (HEAD's hex tag, or the incoming bytes digest
        # against this parse's), or a same-tick rewrite's parse handed to
        # this caller would pair this stat with another image's sections.
        if (
            existing is not None
            and _stat_matches(existing, current)
            and (
                not racy
                or (
                    content_sha256
                    and getattr(existing, "_cache_content_sha256", "") == content_sha256
                )
                or (
                    result._cache_digest
                    and getattr(existing, "_cache_digest", b"") == result._cache_digest
                )
            )
        ):
            return existing
        stale = _load_binary_cache.pop(cache_key, None)
        if stale is not None:
            _load_binary_cache_bytes -= getattr(stale, "_cache_fsize", 0) or 0
        if fsize > _LOAD_BINARY_CACHE_MAX_BYTES:
            return result
        # Evict the least recently used entries until this one fits both bounds.
        while _load_binary_cache and (
            len(_load_binary_cache) >= _LOAD_BINARY_CACHE_MAX
            or _load_binary_cache_bytes + fsize > _LOAD_BINARY_CACHE_MAX_BYTES
        ):
            _oldest_key, evicted = _load_binary_cache.popitem(last=False)
            _load_binary_cache_bytes -= getattr(evicted, "_cache_fsize", 0) or 0
        _load_binary_cache[cache_key] = result
        _load_binary_cache_bytes += fsize
    return result


def _unparseable(path: str | Path, kind: str) -> UnsupportedBinaryFormat:
    """A file whose magic names a format LIEF then cannot parse: truncated or malformed."""
    with open(path, "rb") as f:
        magic = f.read(_MAGIC_BYTES).hex()
    return UnsupportedBinaryFormat(
        f"{Path(path).name} cannot be parsed as {kind}: it is truncated or malformed", magic=magic
    )


def raise_malformed_binary(path: str | Path, exc: ValueError) -> NoReturn:
    """Raise *exc*, from parsing *path*, as the file's fault: :class:`UnsupportedBinaryFormat`.

    Call inside the ``except`` that caught *exc*; a refusal already of that type
    is re-raised unchanged.
    """
    if isinstance(exc, UnsupportedBinaryFormat):
        raise exc
    with open(path, "rb") as f:
        magic = f.read(_MAGIC_BYTES).hex()
    raise UnsupportedBinaryFormat(f"{Path(path).name} is malformed: {exc}", magic=magic) from exc


_PE_LAYOUT_FIELDS = (
    "arch",
    "endian",
    "pointer_size",
    "image_base",
    "text_va",
    "text_size",
    "text_raw_offset",
    "sections",
    "data_directories",
)
_PE_LAYOUT_CACHE_LIMIT = 1 << 20

#: Digest of this module and ``binary_model``'s source, computed once per
#: process: ``_load_regular`` folds it into every PE-layout cache key, and
#: re-reading both files on every uncached parse was pure overhead.
_extractor_digest: str | None = None
#: Guards the lazy fill above: ``_load_regular`` runs from discovery pool
#: threads (the capstone sweep) and verify workers, so an unguarded
#: check-then-act re-reads and re-hashes both files once per racing thread
#: and publishes the result without a synchronization point.
_extractor_digest_lock = threading.Lock()


def _extractor_identity() -> str:
    global _extractor_digest
    if _extractor_digest is None:
        with _extractor_digest_lock:
            if _extractor_digest is None:
                digest = hashlib.sha256()
                from rebrew.formats import binary_model

                for module_file in (__file__, binary_model.__file__):
                    # Chunked read: read_bytes() pinned each module whole.
                    with Path(module_file).open("rb") as stream:
                        for chunk in iter(lambda: stream.read(1 << 20), b""):
                            digest.update(chunk)
                _extractor_digest = digest.hexdigest()
    return _extractor_digest


def _load_regular(path: Path, fmt: str, resolved: str, size: int) -> BinaryInfo:
    """Reuse LIEF's PE layout when the complete input and parser identity match."""
    from rebrew import __version__

    if fmt not in ("auto", "pe"):
        return _parse_regular(path, fmt)
    data = b""
    cache_input = None
    try:
        with path.open("rb") as stream:
            if stream.read(2) == b"MZ":
                stream.seek(0)
                data = stream.read(size + 1)
        if data and len(data) == size:
            lief_version = importlib.metadata.version("lief")
            cache = xdg_cache_home() / "rebrew" / "pe-layout"
            entry = cache / (hashlib.sha256(os.fsencode(resolved)).hexdigest() + ".cache")
            # A development install keeps one release number across commits,
            # so the extractor's source retires layouts written by other code.
            key = [
                hashlib.sha256(data).hexdigest(),
                lief_version,
                __version__,
                _extractor_identity(),
                fmt,
            ]
            cache_input = entry, key
    except OSError, importlib.metadata.PackageNotFoundError:
        pass
    if cache_input is None:
        return _parse_regular(path, fmt)

    entry, key = cache_input
    if (cached := _read_pe_layout(entry, key, path)) is not None:
        return cached

    # Parse the same snapshot used by the key, even if the path is replaced
    # while LIEF runs. A cache miss uses the original LIEF format selection.
    info = _parse_regular(path, fmt, data)
    if info.format == "pe":
        import msgspec

        layout = asdict(info)
        payload = msgspec.json.encode([key, {name: layout[name] for name in _PE_LAYOUT_FIELDS}])
        if len(payload) + 32 <= _PE_LAYOUT_CACHE_LIMIT:
            with contextlib.suppress(OSError):
                atomic_write_bytes(
                    entry, hashlib.sha256(payload).digest() + payload, mode=0o600, durable=False
                )
    return info


def _read_pe_layout(entry: Path, key: list[str], path: Path) -> BinaryInfo | None:
    """Decode a complete, checksummed cache entry or force a fresh parse."""
    try:
        import msgspec

        with entry.open("rb") as stream:
            blob = stream.read(_PE_LAYOUT_CACHE_LIMIT + 1)
        checksum, payload = blob[:32], blob[32:]
        if len(blob) > _PE_LAYOUT_CACHE_LIMIT or checksum != hashlib.sha256(payload).digest():
            return None
        stored_key, layout = msgspec.json.decode(payload)
        if (
            stored_key != key
            or not isinstance(layout, dict)
            or layout.keys() != set(_PE_LAYOUT_FIELDS)
        ):
            return None
        layout["sections"] = {
            name: SectionInfo(**section) for name, section in layout["sections"].items()
        }
        layout["data_directories"] = tuple(
            DataDirectory(**directory) for directory in layout["data_directories"]
        )
        return BinaryInfo(path=path, format="pe", **layout)
    except OSError, ValueError, TypeError, AttributeError, RecursionError:
        return None


def _parse_regular(path: Path, fmt: str, data: bytes | None = None) -> BinaryInfo:
    """Parse a PE/ELF/Mach-O binary via LIEF (used by load_binary)."""
    import lief

    source = str(path) if data is None else io.BytesIO(data)
    result: BinaryInfo
    # lief.parse returns a polymorphic Binary union; the isinstance dispatch
    # below handles runtime narrowing, so Any is the pragmatic annotation.
    binary: Any = None
    try:
        if fmt == "auto":
            binary = lief.parse(source)
            if binary is None:
                raise _unparseable(path, "an executable")
            if isinstance(binary, lief.PE.Binary):
                result = _load_pe(binary, path)
            elif isinstance(binary, lief.ELF.Binary):
                result = _load_elf(binary, path)
            elif isinstance(binary, (lief.MachO.FatBinary, lief.MachO.Binary)):
                result = _load_macho(binary, path)
            else:
                raise _unparseable(path, "an executable rebrew reads")
        elif fmt == "pe":
            binary = lief.PE.parse(source)
            if binary is None:
                raise _unparseable(path, "a PE")
            result = _load_pe(binary, path)
        elif fmt == "elf":
            binary = lief.ELF.parse(source)
            if binary is None:
                raise _unparseable(path, "an ELF")
            result = _load_elf(binary, path)
        elif fmt == "macho":
            binary = lief.MachO.parse(source)
            if binary is None:
                raise _unparseable(path, "a Mach-O")
            result = _load_macho(binary, path)
        elif fmt == "ne":
            # A real NE file is routed to the native loader by is_ne() before
            # this branch; reaching here means the file is not NE.
            raise ValueError(f"Not a 16-bit Windows NE executable: {path}")
        else:
            raise ValueError(f"Unknown binary format: {fmt!r}")
    except OSError as exc:
        raise FileNotFoundError(f"Binary not found: {path}") from exc
    return result


def section_dict(info: BinaryInfo) -> dict[str, dict[str, int]]:
    """Map section name → {va, size, file_offset, raw_size} for *info*.

    Shared by depgraph and data dispatch.
    """
    return {
        name: {
            "va": si.va,
            "size": si.size,
            "file_offset": si.file_offset,
            "raw_size": si.raw_size,
        }
        for name, si in info.sections.items()
    }


def section_extent(section: SectionInfo) -> int:
    """Mapped extent of *section* (virtual size; raw size when virtual is 0)."""
    return section.size or section.raw_size


def extract_bytes_at_va(
    info: BinaryInfo,
    va: int,
    size: int,
    padding_bytes: tuple[int, ...] | list[int] = PADDING_BYTES,
    *,
    trim_padding: bool = True,
) -> bytes | None:
    """Extract raw bytes from a binary at a given virtual address.

    Locates the section containing *va*, reads *size* bytes from the
    underlying file, and optionally trims trailing linker padding.

    Args:
        info: Parsed ``BinaryInfo``.
        va: Virtual address to read from.
        size: Number of bytes to read.
        padding_bytes: Bytes to consider padding (default: x86 INT3/NOP).
        trim_padding: Whether to strip trailing padding bytes.  Set to
            ``False`` when exact byte fidelity is required (e.g. scoring).

    Returns:
        The bytes found at *va*, ``b""`` for a zero-length request or a read
        starting past the section's raw bytes (a BSS tail), or ``None`` when
        the VA is in no section, the size is negative, or the read runs past
        the end of the file image.

    Raises:
        ValueError: *size* exceeds the per-read cap.

    Note:
        Trimming is appropriate when the caller wants only the semantic
        function body (linker-inserted INT3/NOP alignment padding removed).
        When the exact ``size`` bytes are needed for byte-level comparison
        or scoring, pass ``trim_padding=False``.

    """
    if size <= 0:
        return b"" if size == 0 else None
    if size > MAX_BINARY_SIZE:
        raise ValueError(f"Requested size too large: {size}")
    section = section_at_va(info, va)
    if section is not None:
        offset = va - section.va
        file_pos = section.file_offset + offset
        # Clamp to raw_size for file-backed bytes (BSS tail has no bytes)
        avail = section.raw_size - offset
        if avail <= 0:
            return b""
        max_read = min(size, avail)
        if file_pos < 0 or file_pos + max_read > len(info.data):
            return None
        data = info.data[file_pos : file_pos + max_read]
        # A request that runs past the raw bytes but inside the mapped
        # extent (BSS tail) returns what is on disk — same rule as
        # va_to_file_offset's containment.
        if trim_padding:
            # Same tail strip as sections.trim_trailing_padding. The byte
            # loop was 16 ms for 8000 tails.
            return data.rstrip(bytes(padding_bytes))
        return data
    return None


def va_to_file_offset(info: BinaryInfo, va: int) -> int:
    """Convert a virtual address to a raw file offset.

    Containment uses the mapped extent (virtual size, raw as fallback) —
    the same rule as :func:`extract_bytes_at_va`.  Falls back to the .text
    section shortcut if no section contains the VA.
    """
    section = section_at_va(info, va)
    if section is not None:
        return section.file_offset + (va - section.va)
    # Fallback: use .text section constants
    return va - info.text_va + info.text_raw_offset


def extract_raw_bytes(binary_path: Path, va: int, size: int) -> bytes:
    """Read raw bytes from a target binary at a given VA.

    Returns empty bytes when no file-backed section contains the address or
    the mapped bytes are unavailable. Trailing padding is preserved.
    """
    if size < 0:
        raise ValueError("Requested size must be non-negative")
    info = load_binary(binary_path)
    return extract_bytes_at_va(info, va, size, trim_padding=False) or b""


def extract_bytes_many(binary_path: Path, requests: list[tuple[int, int]]) -> list[bytes]:
    """Raw bytes for many ``(va, size)`` requests against one binary.

    Batch sibling of :func:`extract_raw_bytes`: loads the binary once and
    answers each request, in order, through :func:`extract_bytes_at_va`
    (``trim_padding=False``, ``b""`` for its ``None``), so section
    containment, misses, BSS tails, past-the-image reads and the size cap
    behave exactly as there. A negative size raises before the load.
    """
    if not requests:
        return []
    for _va, size in requests:
        if size < 0:
            raise ValueError("Requested size must be non-negative")
    info = load_binary(binary_path)
    return [extract_bytes_at_va(info, va, size, trim_padding=False) or b"" for va, size in requests]


# ---------------------------------------------------------------------------
# Format detection
# ---------------------------------------------------------------------------


@overload
def function_extent_from_disasm(
    binary_path: Path | str, va: int, max_size: int = 65536
) -> int | None: ...


@overload
def function_extent_from_disasm(
    binary_path: Path | str, va: int, max_size: int = 65536, *, with_kind: Literal[True]
) -> tuple[int, str] | None: ...


def function_extent_from_disasm(
    binary_path: Path | str,
    va: int,
    max_size: int = 65536,
    *,
    with_kind: bool = False,
) -> int | tuple[int, str] | None:
    """Disassembly-derived function extent (size in bytes), or ``None``.

    Walks instructions from *va* until a terminator such as ``ret``/``ret N``/
    ``iret``, an unconditional ``jmp`` (tail call / thunk end), or ``int3``
    padding. Returns the byte offset just past it. The result is an
    estimate based on the decoded instruction stream.

    With ``with_kind=True``, returns ``(extent, kind)`` where ``kind`` is
    ``"ret"``, ``"jmp"``, ``"padding"`` (int3), or ``"ud2"`` (ud2/hlt).
    Callers that need to distinguish a real
    epilogue from a branch-merge jmp (e.g. padding past a mid-function
    jmp to reach the true epilogue) can branch on it.

    On x86, a return before an observed forward conditional-branch target
    is an early exit, not the end: the walk continues through that target.
    Other architectures retain the linear terminator rule.

    Conservative by design: the walk stops at an unconditional jump, so a
    ``jmp`` that is really a loop branch yields a *smaller* extent — callers
    must treat ``extent != compiled size`` as "cannot confirm", not as a
    contradiction.  Returns ``None`` when the region cannot be cleanly
    decoded (malformed opcode, hits the section end).

    *max_size* must cover the function, or the walk runs out of buffer and
    returns ``None`` — which callers read as "no evidence", so they fall back
    to the declared size.  The default was 512, and on
    guild-rebrew ``CrashDumpUnhandledExceptionFilter`` is 2115 bytes: the walk
    gave up, the caller trusted the function-list size, and that size runs 116
    bytes past the code into ``0x09`` padding, which disassembles as
    ``or dword ptr [ecx], ecx`` and inflated the instruction count from 673 to
    724. The walk stops once a terminator covers the observed forward targets;
    a generous default does not turn trailing padding into function code.
    """
    path = Path(binary_path)
    if not path.exists():
        return None
    try:
        info = load_binary(path)
        data = extract_bytes_at_va(info, va, max_size, trim_padding=False)
        if not data:
            return None
    except Exception:
        log.debug("failed to load bytes at 0x%x from %s", va, path, exc_info=True)
        return None

    return function_extent_from_bytes(info, data, va, with_kind=with_kind)


def capstone_handle(
    cs_arch: int, cs_mode: int, *, detail: bool = False, skipdata: bool = False
) -> Any:
    """Return a cached thread-local ``capstone.Cs`` instance.

    Keyed on ``(cs_arch, cs_mode, detail, skipdata)``: ``skipdata`` is part
    of the key because it is a property of the handle, not of one ``disasm``
    call — a caller that flips it on a shared handle changes every other
    caller reusing that entry.  One table serves every layer
    (``binary.analysis`` re-exports this; ``matcher.scoring.get_cs``
    delegates), so a thread constructs each distinct handle once.
    """
    import capstone

    cache = getattr(_extent_disassemblers, "cache", None)
    if cache is None:
        cache = {}
        _extent_disassemblers.cache = cache
    key = (cs_arch, cs_mode, detail, skipdata)
    md = cache.get(key)
    if md is None:
        md = capstone.Cs(cs_arch, cs_mode)
        md.detail = detail
        md.skipdata = skipdata
        cache[key] = md
        while len(cache) > _CAPSTONE_HANDLE_MAX:
            cache.pop(next(iter(cache)))
    return md


#: x86 conditional-jump mnemonics (CS_GRP_JUMP excluding unconditional jmp/ljmp).
_X86_COND_JUMPS = frozenset(
    {
        "ja",
        "jae",
        "jb",
        "jbe",
        "jc",
        "jcxz",
        "je",
        "jecxz",
        "jg",
        "jge",
        "jl",
        "jle",
        "jna",
        "jnae",
        "jnb",
        "jnbe",
        "jnc",
        "jne",
        "jng",
        "jnge",
        "jnl",
        "jnle",
        "jno",
        "jnp",
        "jns",
        "jnz",
        "jo",
        "jp",
        "jpe",
        "jpo",
        "jrcxz",
        "js",
        "jz",
    }
)


def function_extent_from_bytes(
    info: BinaryInfo,
    data: bytes,
    va: int,
    *,
    with_kind: bool = False,
) -> int | tuple[int, str] | None:
    """Walk a bounded byte window using the image's architecture.

    Uses the same terminator and forward-target rules as
    :func:`function_extent_from_disasm`, without reading beyond *data*.
    With ``with_kind=True`` the kind is ``"ret"``, ``"jmp"``, ``"padding"``
    (int3), or ``"ud2"`` (ud2/hlt) — the same set as
    :func:`function_extent_from_disasm`.
    """
    import capstone

    arch = getattr(info, "arch", "") or ""
    cs_arch, mode = capstone_config_for(info)
    total_len = len(data)
    if total_len == 0:
        return None
    is_x86 = cs_arch == capstone.CS_ARCH_X86
    is_fixed_width = arch.startswith(("mips", "ppc")) or arch in ("arm32", "arm64", "sh2")
    fixed_step = 2 if arch == "sh2" else 4
    mv = memoryview(data)

    def _walk(
        md: capstone.Cs,
        rets: set[str],
        jmps: set[str],
        delay_slot: int = 0,
    ) -> int | tuple[int, str] | None:
        forward_target = va
        pos = 0
        # Progressive chunking: a 64 KiB max_size buffer otherwise disassembles
        # ~20k instructions up front in C just to find a 40-byte function's ret.
        for chunk_limit in (256, 1024, 4096, total_len):
            chunk_end = min(chunk_limit, total_len)
            if pos >= chunk_end:
                continue
            is_final = chunk_end >= total_len
            next_pos = pos
            stopped_at_boundary = False
            for insn_addr_raw, insn_size_raw, mnem, op_str in md.disasm_lite(
                mv[pos:chunk_end], va + pos
            ):
                insn_addr = int(insn_addr_raw)
                insn_size = int(insn_size_raw)
                offset = insn_addr - va
                if not is_final and not is_fixed_width and offset + 15 > chunk_end:
                    next_pos = offset
                    stopped_at_boundary = True
                    break
                if is_x86 and mnem not in jmps:
                    base_mnem = mnem.rsplit(" ", 1)[-1] if " " in mnem else mnem
                    if base_mnem in _X86_COND_JUMPS:
                        try:
                            target = int(op_str, 0)
                        except ValueError:
                            target = None
                        if target is not None:
                            if target >= va + total_len:
                                return None
                            forward_target = max(forward_target, target)
                is_return = mnem in rets
                if arch == "arm32":
                    is_return = (mnem == "bx" and op_str == "lr") or (
                        mnem == "pop" and "pc" in op_str
                    )
                if is_return and insn_addr >= forward_target:
                    # Delayed terminators keep the following instruction,
                    # which can restore the stack or finish computing a result.
                    extent = offset + insn_size + delay_slot
                    if extent > total_len:
                        return None
                    return (extent, "ret") if with_kind else extent
                if mnem == "int3" and insn_addr >= forward_target:
                    extent = offset + insn_size
                    return (extent, "padding") if with_kind else extent
                if mnem in jmps:
                    # Unconditional jump: tail call / thunk terminator (a backward
                    # loop jump underestimates the extent — callers refuse, which is
                    # the safe direction).
                    extent = offset + insn_size + delay_slot
                    if extent > total_len:
                        return None
                    return (extent, "jmp") if with_kind else extent
                if mnem in ("ud2", "hlt"):
                    extent = offset + insn_size
                    return (extent, "ud2") if with_kind else extent
                next_pos = offset + insn_size
            if is_final:
                return None
            if not stopped_at_boundary:
                if is_fixed_width:
                    if chunk_end - next_pos >= fixed_step:
                        return None
                elif next_pos + 15 <= chunk_end:
                    return None
            pos = next_pos
        return None

    if arch in ("mips32", "mips64"):
        # capstone 5 decodes MIPS branch/jump words only in the matching
        # endianness; some MIPS targets (PlayStation) are little-endian, so
        # try the file's own endianness first and fall back to the other.
        rets, jmps = {"jr", "jrc"}, {"j"}
        base = capstone.CS_MODE_MIPS64 if arch == "mips64" else capstone.CS_MODE_MIPS32
        modes = [
            mode,
            base
            | (
                capstone.CS_MODE_LITTLE_ENDIAN
                if mode & capstone.CS_MODE_BIG_ENDIAN
                else capstone.CS_MODE_BIG_ENDIAN
            ),
        ]
        for cs_mode in modes:
            md = capstone_handle(capstone.CS_ARCH_MIPS, cs_mode, detail=False, skipdata=False)
            result = _walk(md, rets, jmps, delay_slot=4)
            if result is not None:
                return result
        return None

    if arch in ("ppc32", "ppc64"):
        md = capstone_handle(cs_arch, mode, detail=False, skipdata=True)
        return _walk(md, {"blr"}, {"b", "bctr"})

    if arch == "arm32":
        md = capstone_handle(cs_arch, mode, detail=False, skipdata=False)
        return _walk(md, {"bx"}, {"b", "bx"})

    if arch == "sh2":
        md = capstone_handle(cs_arch, mode, detail=False, skipdata=False)
        return _walk(md, {"rts"}, {"bra", "jmp"}, delay_slot=2)

    # x86_16/x86_32/x86_64 (and unknown arches — default to the historical
    # x86 walker).
    md = capstone_handle(cs_arch, mode, detail=False, skipdata=False)
    return _walk(md, {"ret", "retf", "iret", "iretd"}, {"jmp"})


class ExportParseError(RebrewError, RuntimeError):
    """Raised when the format backend cannot parse a binary's export table."""


def parse_exports(binary_path: Path) -> list[str]:
    """Return sorted, unique named exports of a PE binary.

    Return an empty list for a non-PE file or a PE with no export directory.

    A backend failure on a file that *is* a PE raises
    :class:`ExportParseError`.  An empty list is the legitimate answer for an
    export-less binary, so swallowing the failure here made a truncated or
    corrupt image indistinguishable from one that exports nothing: two such
    binaries compared equal, and ``rebrew.binary.gate``'s ``except`` around this call
    never saw the error it exists to record.
    """
    import lief

    try:
        pe = lief.PE.parse(str(binary_path))
    except Exception as exc:
        raise ExportParseError(f"cannot parse exports of {binary_path}: {exc}") from exc
    if pe is None:
        if lief.is_pe(str(binary_path)):
            raise ExportParseError(
                f"cannot parse exports of {binary_path}: the PE header is present but "
                "the format backend rejected the image (truncated or corrupt file?)"
            )
        return []
    exports: list[str] = []
    for func in getattr(pe, "exported_functions", []):
        name = getattr(func, "name", "")
        if name:
            exports.append(name)
    return sorted(set(exports))


def iat_slot_vas(binary_path: Path | str) -> frozenset[int]:
    """Absolute VAs of the PE import-address-table slots, or ``frozenset()``.

    MSVC PEs place the IAT at the START of ``.text`` (before the code), so
    linear-sweep discovery walks it as code and emits a fake function per
    slot (``sym.imp.`` entries from rizin, or generic ``fcn.`` names from
    other sweeps).  The registry must not treat those data slots as
    functions, and reloc masking must know their addresses.  Returns
    ``frozenset()`` on any failure (non-PE, unparsable, absent file).

    Shared by ``rebrew.compare.coff_reloc.build_iat_region`` (reloc masking) and the
    catalog registry (function filtering) — one LIEF scan, two consumers.

    A cache hit returns the stored immutable ``frozenset`` directly.

    Memoized per ``(resolved path, mtime_ns, change time, size, inode)``
    (bounded dict + lock, mirroring ``_load_binary_cache``):
    ``compile_and_compare`` calls this once per function (via
    :func:`rebrew.compare.coff_reloc.build_iat_region`) even on compile-cache hits, so
    a full verify/test batch re-parsed the *same PE* N times (0.05-0.3s each).
    A rebuild at the same path invalidates via any changed stat field, and
    while the stat is racily fresh via the content digest as well.
    """
    path = Path(binary_path)
    if not path.exists():
        return frozenset()
    try:
        st = path.stat()
        mtime_ns = st.st_mtime_ns
        ctime_ns = st.st_ctime_ns
        fsize = st.st_size
        ino = st.st_ino
    except OSError:
        mtime_ns = 0
        ctime_ns = 0
        fsize = 0
        ino = 0
    cache_key = f"{path.resolve()}:{mtime_ns}:{ctime_ns}:{fsize}:{ino}"
    if is_racy_stat(mtime_ns):
        # A same-size in-place rewrite in this tick shares the stat key;
        # only the bytes tell it from the scanned image.  When the digest
        # cannot be taken the stat key alone decides, as before.
        digest = _image_digest(path, fsize)
        if digest is not None:
            cache_key += f":{digest.hex()}"
    with _iat_slot_lock:
        cached = _iat_slot_cache.get(cache_key)
        if cached is not None:
            _iat_slot_cache[cache_key] = _iat_slot_cache.pop(cache_key)
            return cached
    try:
        import lief

        if not lief.is_pe(str(path)):
            return frozenset()
        pe = lief.PE.parse(str(path))
        if pe is None:
            return frozenset()
        image_base = int(getattr(pe, "imagebase", 0) or 0)
        out: set[int] = set()
        for entry in pe.imports:
            for imp in entry.entries:
                va = int(getattr(imp, "iat_address", 0) or 0)
                if va:
                    # LIEF reports the IAT slot as an RVA; canonicalize.
                    out.add(va + image_base)
        frozen = frozenset(out)
        with _iat_slot_lock:
            _iat_slot_cache[cache_key] = frozen
            while len(_iat_slot_cache) > _IAT_SLOT_CACHE_MAX:
                _iat_slot_cache.pop(next(iter(_iat_slot_cache)))
        return frozen
    except Exception as exc:
        # A silent empty result here would silently disable IAT reloc
        # masking (DIR32 slots into the IAT then fail validation and
        # demote true RELOC matches) — surface the failure once.
        log.warning(
            "iat_slot_vas: IAT scan failed for %s (reloc masking degraded): %s",
            path,
            exc,
        )
        return frozenset()


def detect_source_language(binary_path: Path) -> tuple[str, str]:
    """Detect likely source language from binary symbol names and sections.

    Examines exported/imported symbol mangling schemes and well-known section
    names to infer the original source language.

    Args:
        binary_path: Path to the binary file.

    Returns:
        ``(language_name, file_extension)`` -- e.g. ``("C++", ".cpp")``.
        Falls back to ``("C", ".c")`` when no strong signal is found.

    """
    _THRESHOLD = 3  # minimum matching symbols to avoid false positives

    binary_path = Path(binary_path)
    if not binary_path.exists():
        return ("C", ".c")
    import lief

    try:
        parsed = lief.parse(str(binary_path))
    except (OSError, ValueError, RuntimeError) as exc:
        log.debug("LIEF cannot parse %s for the language guess: %s", binary_path, exc)
        return ("C", ".c")

    if parsed is None:
        return ("C", ".c")

    section_names: list[str] = []
    try:
        for sec in parsed.sections:
            if not hasattr(sec, "name"):
                continue
            name = decode_binary_name(sec.name).rstrip("\x00")
            if name:
                section_names.append(name)
    except (AttributeError, TypeError) as exc:
        log.debug("section table of %s truncated while guessing language: %s", binary_path, exc)

    for name in section_names:
        if name in (".gopclntab", ".gosymtab"):
            return ("Go", ".go")
        if name in ("__objc_methnames", "__objc_classlist", "__objc_selrefs"):
            return ("Objective-C", ".m")

    symbols: list[str] = []
    try:
        if hasattr(parsed, "symbols"):
            for sym in parsed.symbols:
                if sym.name:
                    symbols.append(decode_binary_name(sym.name))
    except (AttributeError, TypeError) as exc:
        log.debug("symbol table of %s unreadable while guessing language: %s", binary_path, exc)
    try:
        exports = getattr(parsed, "exported_functions", None)
        if exports is not None:
            for func in exports:
                if hasattr(func, "name") and func.name:
                    symbols.append(decode_binary_name(func.name))
    except (AttributeError, TypeError) as exc:
        log.debug("export table of %s unreadable while guessing language: %s", binary_path, exc)

    go_count = 0
    rust_count = 0
    d_count = 0
    cpp_msvc_count = 0
    cpp_itanium_count = 0

    for sym_name in symbols:
        if sym_name.startswith(("go.", "go:")):
            go_count += 1
        if sym_name.startswith("_R") and len(sym_name) > 2 and sym_name[2:3].isalpha():
            rust_count += 1
        if sym_name.startswith("_D") and len(sym_name) > 2 and sym_name[2:3].isdigit():
            d_count += 1
        if sym_name.startswith("?"):
            cpp_msvc_count += 1
        if sym_name.startswith("_Z"):
            cpp_itanium_count += 1

    # Most specific language whose mangling/section hits exceed the threshold.
    if go_count >= _THRESHOLD:
        return ("Go", ".go")
    if rust_count >= _THRESHOLD:
        return ("Rust", ".rs")
    if d_count >= _THRESHOLD:
        return ("D", ".d")
    if cpp_msvc_count >= _THRESHOLD or cpp_itanium_count >= _THRESHOLD:
        return ("C++", ".cpp")

    return ("C", ".c")


@functools.lru_cache(maxsize=1)
def _arch_maps() -> tuple[
    types.MappingProxyType[lief.PE.Header.MACHINE_TYPES, str],
    types.MappingProxyType[lief.ELF.ARCH, str],
    types.MappingProxyType[lief.MachO.Header.CPU_TYPE, str],
]:
    """LIEF-enum-keyed ``(PE, ELF, Mach-O)`` arch maps, built on first use
    (LIEF import is deferred).

    Returned as one tuple so concurrent first callers never see a partly
    built set; a racing duplicate build is harmless.  Mapping proxies keep
    a caller from poisoning the shared tables."""
    import lief as _lf  # deferred: the 148ms native load happens here, not at import

    return (
        types.MappingProxyType(
            {
                _lf.PE.Header.MACHINE_TYPES.I386: "x86_32",
                _lf.PE.Header.MACHINE_TYPES.AMD64: "x86_64",
                _lf.PE.Header.MACHINE_TYPES.ARM: "arm32",
                _lf.PE.Header.MACHINE_TYPES.ARM64: "arm64",
                _lf.PE.Header.MACHINE_TYPES.MIPS16: "mips32",
                _lf.PE.Header.MACHINE_TYPES.R4000: "mips32",
                _lf.PE.Header.MACHINE_TYPES.POWERPC: "ppc32",
                _lf.PE.Header.MACHINE_TYPES.POWERPCFP: "ppc32",
                _lf.PE.Header.MACHINE_TYPES.POWERPCBE: "ppc32",
                _lf.PE.Header.MACHINE_TYPES.ALPHA: "alpha",
                _lf.PE.Header.MACHINE_TYPES.ALPHA64: "alpha64",
                _lf.PE.Header.MACHINE_TYPES.IA64: "ia64",
            }
        ),
        types.MappingProxyType(
            {
                _lf.ELF.ARCH.I386: "x86_32",
                _lf.ELF.ARCH.X86_64: "x86_64",
                _lf.ELF.ARCH.ARM: "arm32",
                _lf.ELF.ARCH.AARCH64: "arm64",
                _lf.ELF.ARCH.MIPS: "mips32",
                _lf.ELF.ARCH.MIPS_X: "mips32",
                _lf.ELF.ARCH.PPC: "ppc32",
                _lf.ELF.ARCH.PPC64: "ppc64",
                _lf.ELF.ARCH.SH: "sh2",
                _lf.ELF.ARCH.XTENSA: "xtensa",
            }
        ),
        types.MappingProxyType(
            {
                _lf.MachO.Header.CPU_TYPE.X86: "x86_32",
                _lf.MachO.Header.CPU_TYPE.X86_64: "x86_64",
                _lf.MachO.Header.CPU_TYPE.ARM: "arm32",
                _lf.MachO.Header.CPU_TYPE.ARM64: "arm64",
                _lf.MachO.Header.CPU_TYPE.POWERPC: "ppc32",
                _lf.MachO.Header.CPU_TYPE.POWERPC64: "ppc64",
            }
        ),
    )


def _elf_endian(identity_data: Any) -> str:
    """ELF endianness from the ident EI_DATA byte (``ELF_DATA.MSB`` = big).

    ``header.identity_data`` is an ``ELF_DATA`` enum (not reachable as a
    named ``lief.ELF`` attribute — access the members through its type);
    MSB marks big-endian files (MIPS/PPC console targets), everything else
    is little-endian.  For malformed headers LIEF falls back to a raw int
    (``ELFDATA2MSB == 2``), which we treat the same way.
    """
    msb = 2  # ELFDATA2MSB
    cls = type(identity_data)
    if hasattr(cls, "MSB"):
        msb = cls.MSB
    return "big" if identity_data == msb else "little"


def pe_arch_name(machine: Any) -> str | None:
    """Arch name for a LIEF PE ``Header.MACHINE_TYPES`` value, or ``None``.

    Public wrapper over the private arch maps so a caller holding an
    already-parsed PE (``load_binary``, fingerprinting) recovers the arch
    without re-parsing the file through :func:`detect_format_and_arch`.
    """
    return _arch_maps()[0].get(machine)


def _elf_is_64(identity_class: Any) -> bool:
    """True when the ident EI_CLASS byte says ``ELFCLASS64``.

    ``header.identity_class`` is a ``CLASS`` enum, reached through its type
    like :func:`_elf_endian` does for EI_DATA; a malformed header makes LIEF
    fall back to a raw int (``ELFCLASS64 == 2``), handled the same way.
    """
    elfclass64 = 2  # ELFCLASS64
    cls = type(identity_class)
    if hasattr(cls, "ELF64"):
        elfclass64 = cls.ELF64
    return bool(identity_class == elfclass64)


def _elf_arch(machine_type: Any, identity_class: Any, identity_data: Any = None) -> str:
    """Arch name for an ELF header, with the 32/64-bit MIPS split resolved.

    ``EM_MIPS`` covers both 32- and 64-bit MIPS and LIEF exposes no
    ``MIPS64`` member, so the machine enum alone reports a 64-bit image
    (N64, PS2) as ``"mips32"`` and capstone then disassembles it in
    ``CS_MODE_MIPS32``.  EI_CLASS settles it.  Every other machine rebrew
    maps has its own 32/64 enum member, so the map answer is unambiguous.
    """
    arch = _arch_maps()[1].get(machine_type, "")
    if arch == "xtensa" and (
        _elf_is_64(identity_class) or getattr(identity_data, "name", "") == "MSB"
    ):
        raise ValueError("Xtensa support requires little-endian ELF32 images")
    if arch != "mips32":
        return arch
    return "mips64" if _elf_is_64(identity_class) else "mips32"


def sniff_image_endian(path: Path) -> str:
    """``little`` / ``big`` from an image header, or ``""`` when it does not say.

    Reads the ELF identity byte, a thin Mach-O magic, or the MZ signature.
    A fat Mach-O header is big-endian but its slices are not, so it returns
    ``""`` and the architecture default stands.  Does not parse the file.
    """
    try:
        with path.open("rb") as handle:
            head = handle.read(8)
    except OSError:
        return ""
    if len(head) >= 6 and head[:4] == b"\x7fELF":
        if head[5] == 2:  # ELFDATA2MSB
            return "big"
        if head[5] == 1:  # ELFDATA2LSB
            return "little"
        return ""
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf"):
        return "big"
    if head[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "little"
    if len(head) >= 2 and head[:2] == b"MZ":
        return "little"
    return ""


def endian_mode_bits(arch: str, endian: str = "") -> int:
    """``CS_MODE_BIG_ENDIAN`` when *arch* decodes *endian*, else 0.

    MIPS, PPC, and SH2 instruction streams are big-endian unless *endian*
    is ``little`` (PlayStation MIPS).  ARM is little-endian unless *endian*
    is ``big``.  x86 never gets the bit: capstone rejects it on
    ``CS_ARCH_X86`` (``CS_ERR_MODE``).
    """
    import capstone

    if arch in ("mips32", "mips64", "ppc32", "ppc64", "sh2"):
        if endian == "little":
            return 0
        return int(capstone.CS_MODE_BIG_ENDIAN)
    if arch in ("arm32", "arm64") and endian == "big":
        return int(capstone.CS_MODE_BIG_ENDIAN)
    return 0


def capstone_mode_for_arch(arch: str, fmt: str = "") -> int:
    """Capstone mode for a detected arch string.

    16-bit for ``x86_16`` or an MZ/NE container, 64-bit for ``x86_64``,
    32-bit otherwise.  One definition of the x86 arch→mode mapping, used by
    :func:`capstone_config_for` and the diff/compare layers.
    """
    import capstone

    if arch == "x86_16":
        return int(capstone.CS_MODE_16)
    if arch == "x86_64":
        return int(capstone.CS_MODE_64)
    if fmt in ("mz", "ne"):
        return int(capstone.CS_MODE_16)
    return int(capstone.CS_MODE_32)


def capstone_target_config(cfg: Any) -> tuple[int, int]:
    """Capstone ``(cs_arch, mode)`` for a target config, read once per caller.

    A project config's ``capstone_arch`` / ``capstone_mode`` (MIPS, PPC, ARM,
    SH and their endianness).  A config without them, or none, is x86 in
    :func:`capstone_mode_for_arch`'s mode.
    """
    import capstone

    arch = getattr(cfg, "capstone_arch", None)
    mode = getattr(cfg, "capstone_mode", None)
    if arch is None or mode is None:
        return int(capstone.CS_ARCH_X86), capstone_mode_for_arch(getattr(cfg, "arch", "") or "")
    return int(arch), int(mode)


def capstone_config_for(info: BinaryInfo) -> tuple[int, int]:
    """Capstone ``(cs_arch, mode)`` for the binary's detected arch/endianness.

    Shared by the arch-aware extent walker and the m2c decompiler backend.
    MIPS, PPC, and SH2 follow the file's endianness and
    default to big-endian (N64/IDO, GameCube/Wii, Saturn).  ARM defaults to
    little-endian and sets ``CS_MODE_BIG_ENDIAN`` only when the image says
    so.  x86 picks 16/32/64-bit by arch and container format (NE/MZ → 16-bit)
    and never sets the big-endian bit (capstone rejects that combination).
    """
    import capstone

    arch = getattr(info, "arch", "") or ""
    bits = endian_mode_bits(arch, getattr(info, "endian", "") or "")
    if arch in ("mips32", "mips64"):
        base = capstone.CS_MODE_MIPS64 if arch == "mips64" else capstone.CS_MODE_MIPS32
        return capstone.CS_ARCH_MIPS, base | bits
    if arch in ("ppc32", "ppc64"):
        base = capstone.CS_MODE_64 if arch == "ppc64" else capstone.CS_MODE_32
        return capstone.CS_ARCH_PPC, base | bits
    if arch == "arm32":
        return capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM | bits
    if arch == "arm64":
        return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM | bits
    if arch == "xtensa":
        if not hasattr(capstone, "CS_ARCH_XTENSA"):
            raise NotImplementedError(
                "installed Capstone cannot disassemble Xtensa; use IDA or xt-objdump"
            )
        return capstone.CS_ARCH_XTENSA, bits
    if arch == "sh2":
        return capstone.CS_ARCH_SH, capstone.CS_MODE_SH2 | bits
    if arch in ("alpha", "alpha64", "ia64"):
        raise NotImplementedError(f"Capstone disassembly is unsupported for {arch}")
    return capstone.CS_ARCH_X86, capstone_mode_for_arch(arch, getattr(info, "format", "") or "")


class UnsupportedBinaryFormat(RebrewError, ValueError):
    """The file is none of the formats rebrew reads; ``magic`` is its first bytes, hex."""

    STRUCTURED_FIELDS = (*RebrewError.STRUCTURED_FIELDS, "magic")

    def __init__(self, message: str, *, magic: str = "") -> None:
        super().__init__(message)
        self.magic = magic


#: Bytes of a file's start named in an unsupported-format refusal.
_MAGIC_BYTES = 8


def detect_format_and_arch(path: Path) -> tuple[str, str | None]:
    """Detect binary format and architecture: NE and MZ natively, PE/ELF/Mach-O with LIEF.

    Raises ``FileNotFoundError`` if *path* does not exist, or
    :class:`UnsupportedBinaryFormat` (a ``ValueError``) if the format cannot
    be identified.
    """
    if not path.exists():
        raise FileNotFoundError(path)
    if is_ne(path):
        return "ne", "x86_16"
    if is_mz(path):
        return "mz", "x86_16"
    import lief

    spath = str(path)
    binary: Any = None  # format-specific lief.parse results (polymorphic union)
    if lief.is_pe(spath):
        binary = lief.PE.parse(spath)
        arch = _arch_maps()[0].get(binary.header.machine) if binary else None
        return "pe", arch
    if lief.is_elf(spath):
        binary = lief.ELF.parse(spath)
        arch = (
            _elf_arch(
                binary.header.machine_type,
                binary.header.identity_class,
                binary.header.identity_data,
            )
            if binary
            else None
        )
        return "elf", arch
    if lief.is_macho(spath):
        fat = lief.MachO.parse(spath)
        if fat is not None:
            b = fat.at(0) if isinstance(fat, lief.MachO.FatBinary) else fat
            if b is None:
                return "macho", None
            return "macho", _arch_maps()[2].get(b.header.cpu_type)
        return "macho", None
    with open(path, "rb") as f:
        magic = f.read(_MAGIC_BYTES).hex()
    raise UnsupportedBinaryFormat(
        f"Cannot detect binary format (magic {magic or 'empty file'}): {path.name}", magic=magic
    )


def object_arch(obj_data: bytes) -> tuple[str, str] | None:
    """``(arch, endian)`` of one relocatable object (an ELF ``.o`` or a COFF
    ``.obj``, as an archive member holds it), or None when it is unreadable or
    its machine is not one rebrew decodes."""
    import lief

    arch: str | None
    if obj_data.startswith(b"\x7fELF"):
        elf = lief.ELF.parse(io.BytesIO(obj_data))
        if elf is None:
            return None
        arch = _elf_arch(
            elf.header.machine_type, elf.header.identity_class, elf.header.identity_data
        )
        big = elf.header.identity_data == lief.ELF.Header.ELF_DATA.MSB
        endian = "big" if big else "little"
    else:
        coff = lief.COFF.parse(io.BytesIO(obj_data))
        if coff is None:
            return None
        arch = _arch_maps()[0].get(coff.header.machine)
        endian = "little"
    return (arch, endian) if arch else None


def is_mz(path: str | Path) -> bool:
    """True when *path* is a plain DOS MZ executable (not an NE/PE wrapper)."""
    try:
        with open(path, "rb") as f:
            head = f.read(0x40)
            if head[:2] != b"MZ":
                return False
            if len(head) == 0x40:
                offset = int.from_bytes(head[0x3C:0x40], "little")
                # The 2-byte signature is all is_ne needs, so a file ending
                # right after it is still a wrapper, never plain MZ.
                if 0 < offset <= os.fstat(f.fileno()).st_size - 2:
                    f.seek(offset)
                    if f.read(2) in (b"NE", b"PE", b"LE", b"LX"):
                        return False
    except OSError:
        return False
    return True


def parse_mz_header(path: str | Path) -> dict[str, int]:
    """Parse a DOS MZ header, returning the code-region geometry.

    Returns ``code_offset`` (file offset where the load module starts:
    ``e_cparhdr * 16``, the end of the header paragraphs), ``code_size`` (remaining file bytes),
    ``entry_va`` (the CS:IP entry expressed as a linear ``segment*16+offset``
    address, the classic DOS convention used for function VAs), and
    ``va_base`` (linear address of ``code_offset`` — the first code byte's
    segment is unknown for a bare MZ, so 0 is assumed, matching how
    ``extract_raw_bytes`` would address it).

    Segment semantics: the MZ header's CS/SS fields are *relative to the
    image start* (the loader maps the image content — file ``code_offset``
    onward — to a contiguous block, and ``e_cs``/``e_ss`` count paragraphs
    into it).  Consequently the file itself IS the load image minus the
    header, and ``VA(file F) = F - code_offset`` — code segment ``e_cs``
    lands at linear ``e_cs*16`` and the entry at ``e_cs*16 + e_ip``, both
    matching what a DOS disassembler would show.  (``e_cs`` lives at offset
    0x16; ``e_ss`` at 0x0E is the stack segment, a common mix-up that
    silently shifts every VA when the two differ — as in any program with
    separate code and data segments.)"""
    with open(path, "rb") as f:
        head = f.read(0x40)
    if len(head) < 0x40 or head[:2] != b"MZ":
        raise _unparseable(path, "an MZ executable")
    cparhdr = int.from_bytes(head[0x08:0x0A], "little")
    cs = int.from_bytes(head[0x16:0x18], "little")  # e_cs — NOT e_ss (0x0E)!
    ip = int.from_bytes(head[0x14:0x16], "little")
    cblp = int.from_bytes(head[0x02:0x04], "little")
    cp = int.from_bytes(head[0x04:0x06], "little")

    # Degenerate header (no header paragraphs, no pages) — not a real MZ.
    if cparhdr == 0 and cp == 0:
        raise _unparseable(path, "an MZ executable")
    # Per the MZ spec, cblp == 0 means the last page is exactly 512 bytes
    # (a full page), so the true size is cp * 512 — the (cp-1)*512 + cblp
    # formula would undercount by 512 and yield an empty code region for
    # files whose size is an exact multiple of 512.
    file_size = ((cp - 1) * 512 + cblp) if cp > 0 and cblp > 0 else (cp * 512 if cp > 0 else 0)

    # A truncated file holds fewer bytes than its page count claims; the
    # code region must not run past EOF.
    actual_size = Path(path).stat().st_size
    file_size = min(file_size, actual_size) if file_size else actual_size
    # The load module starts at the end of the header paragraphs whatever
    # e_lfarlc says: DOS maps the file from cparhdr*16 onward, so a relocation
    # table that runs past the header is part of the image, and mz_code_spans
    # addresses relocation sites from the same origin.  A truncated or forged
    # header can place it past EOF; clamp it to the last byte so every
    # consumer of the offset (section file_offset, text_raw_offset) stays
    # inside the image.
    code_offset = min(cparhdr * 16, actual_size)
    code_size = max(0, file_size - code_offset)
    entry_va = (cs * 16 + ip) & REAL_MODE_ADDRESS_MASK
    return {
        "code_offset": code_offset,
        "code_size": code_size,
        "entry_va": entry_va,
        "va_base": 0,  # VA of the first code byte (seg-relative space, see docstring)
    }


def _load_mz(path: Path) -> BinaryInfo:
    """Build a BinaryInfo for a plain DOS MZ executable.

    The load module (everything after the header paragraphs) becomes a single
    pseudo ``.text`` section in segment-relative linear space: ``VA(F) =
    F - code_offset``, so the header's code segment ``e_cs`` lands at
    linear ``e_cs*16`` and the entry at ``e_cs*16 + e_ip`` — matching the
    addresses a DOS disassembler shows.  ``va_to_file_offset`` and
    ``extract_raw_bytes`` therefore work for DOS targets.
    """
    h = parse_mz_header(path)
    code_size = h["code_size"]
    info = BinaryInfo(path=path, format="mz", image_base=0)
    info.text_va = 0
    info.text_size = code_size
    info.text_raw_offset = h["code_offset"]
    info.sections = {
        ".text": SectionInfo(
            name=".text",
            va=0,
            size=code_size,
            file_offset=h["code_offset"],
            raw_size=code_size,
        )
    }
    return info


#: Opcodes of a far call (``9A``) and a far jump (``EA``): a relocated segment
#: word three bytes after one names a frame that holds code.
_FAR_TRANSFER_OPCODES = frozenset({0x9A, 0xEA})

#: Spans of one MZ image the NE segment probe may examine.  One probe decodes
#: at most ``PROBE_MAX_CANDIDATES * PROBE_DECODE_INSTRUCTIONS`` instructions
#: (about 10 ms of CPU); a crafted 1 MB image of 640 spans took 6.7 s.  A real
#: program needs few probes: a far call proves most code spans without one.
MZ_PROBED_SPANS_MAX = 64

#: Load-module bytes of an MZ image that :func:`mz_code_spans` reaches: 640 KiB of
#: conventional memory, the most DOS can load.  A header may declare 65,535 pages
#: (about 32 MiB); the largest real load module measured was 183,204 bytes
#: (DOSXNT.EXE, an extender, whose 210 KB payload sits past its load module).
MZ_LOAD_MODULE_MAX = 640 * 1024


def mz_code_spans(info: BinaryInfo) -> list[tuple[int, int]]:
    """``(start, end)`` VA spans of a plain DOS MZ image that hold code, in load order.

    An MZ header does not say where code ends.  Its relocation table names
    every word that holds a segment frame, so the frames named, with frame 0
    and the header's CS and SS, split the load module into segment spans.  A
    span is code when it holds the entry point, when a far call or far jump
    names its frame, or when the NE segment probe finds code in it; the SS
    span counts only by the first two, and only the first
    :data:`MZ_PROBED_SPANS_MAX` other spans are probed.  Anything else (data,
    the stack, code reached only through a far pointer the probe misses or
    does not reach) is not code here.
    Segments that share a frame (a group) are one span; adjacent code spans
    are merged.  Nothing past the first :data:`MZ_LOAD_MODULE_MAX` bytes of
    the load module is code here.
    """
    from rebrew.formats.ne_loader import probe_is_code

    data = info.data
    module = int.from_bytes(data[0x08:0x0A], "little") * 16
    count = int.from_bytes(data[0x06:0x08], "little")
    table = int.from_bytes(data[0x18:0x1A], "little")
    ss = int.from_bytes(data[0x0E:0x10], "little")
    cs = int.from_bytes(data[0x16:0x18], "little")
    base = info.text_raw_offset
    end = base + min(info.text_size, MZ_LOAD_MODULE_MAX)
    frames = {0, cs, ss}
    called = {cs}
    for entry in range(table, min(table + 4 * count, len(data) - 3), 4):
        offset = int.from_bytes(data[entry : entry + 2], "little")
        segment = int.from_bytes(data[entry + 2 : entry + 4], "little")
        at = module + segment * 16 + offset
        if at + 2 > end:
            continue
        frame = int.from_bytes(data[at : at + 2], "little")
        frames.add(frame)
        if at - 3 >= module and data[at - 3] in _FAR_TRANSFER_OPCODES:
            called.add(frame)
    starts = sorted(frame for frame in frames if module + frame * 16 < end)
    if not starts:
        return []
    spans: list[tuple[int, int]] = []
    probes = 0
    for frame, following in zip(starts, [*starts[1:], None], strict=True):
        start = max(module + frame * 16, base)
        stop = end if following is None else module + following * 16
        if stop <= start:
            continue
        probe = frame != ss and frame not in called and probes < MZ_PROBED_SPANS_MAX
        probes += probe
        if frame in called or (probe and probe_is_code(data, start, stop - start)):
            if spans and spans[-1][1] == start - base:
                spans[-1] = (spans[-1][0], stop - base)
            else:
                spans.append((start - base, stop - base))
    return spans
