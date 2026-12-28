"""project_archive.py – Unpack an untrusted rebrew project archive into an empty directory.

A tar (plain or compressed) or zip archive is read member by member and written
by this module only: regular files and directories, under portable relative
names, within entry, byte, header and name-length bounds.  A compressed tar
is decompressed here and handed to :mod:`tarfile` as a stream that refuses to
read further than one member's headers plus its data, so a GNU long-name or pax
record that tarfile would buffer whole cannot grow past
:data:`ARCHIVE_MAX_HEADER_BYTES`.  Links, devices, FIFOs, absolute or
``..`` names, duplicate or case-colliding names and anything past a bound
refuse the whole archive with :class:`ProjectArchiveError` before the member is
written.  A member under an engine state directory
(:data:`rebrew.ops.core.ENGINE_STATE_DIRS`) passes the same checks and is not
written.  Nothing from the archive keeps a mode bit or runs.
"""

from __future__ import annotations

import io  # base class: definition-time use
from typing import IO, TYPE_CHECKING, override
lazy import bz2
lazy import gzip
lazy import lzma
lazy import os
lazy import struct
lazy import tarfile
lazy import unicodedata
lazy import zipfile
lazy import zlib
lazy from compression import zstd

from rebrew.errors import RebrewError  # base class: definition-time use
lazy from rebrew.ops.core import ENGINE_STATE_DIRS
lazy from rebrew.utils import portable_path_parts, truncate_text

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator
    from pathlib import Path

#: Most members (files and directories) one archive may hold.
ARCHIVE_MAX_ENTRIES = 32768

#: Most bytes the archive's files may hold once unpacked.
ARCHIVE_MAX_BYTES = 256 << 20

#: Most decompressed bytes one tar member's headers (pax, GNU long-name and
#: sparse records, which tarfile holds in memory whole) may take, including
#: tarfile's 10240-byte read-ahead.
ARCHIVE_MAX_HEADER_BYTES = 64 << 10

#: Most UTF-8 bytes in one part of a member name (Linux ``NAME_MAX``) and in the whole name.
ARCHIVE_MAX_NAME_PART_BYTES = 255
ARCHIVE_MAX_NAME_BYTES = 1024

#: The project configuration that marks the project root inside the archive.
PROJECT_CONFIG = "rebrew-project.toml"

_CHUNK = 1 << 20

#: ZIP central directory file header (APPNOTE 4.3.12): its fixed part, and the
#: file name, extra field and comment lengths that follow it, at byte 28.
_CENTRAL_RECORD_BYTES = 46
_CENTRAL_LENGTHS_AT = 28
_CENTRAL_RECORD_LENGTHS = struct.Struct("<3H")
_CENTRAL_SIGNATURE = b"PK\x01\x02"

#: End of central directory record (APPNOTE 4.3.16): signature, disk numbers, entry
#: counts, directory size and offset, comment length; a comment of at most 65535 bytes follows.
_END_RECORD = struct.Struct("<4s4H2LH")
_END_SIGNATURE = b"PK\x05\x06"
_END_DIRECTORY_SIZE = 5
_MAX_COMMENT_BYTES = 0xFFFF
#: The comment length field of an end record with no comment, the file's last two bytes.
_NO_COMMENT = b"\x00\x00"

#: Zip64 end of central directory locator (4.3.15) and record (4.3.14).
_ZIP64_LOCATOR = struct.Struct("<4sLQL")
_ZIP64_LOCATOR_SIGNATURE = b"PK\x06\x07"
_ZIP64_LOCATOR_RECORD_OFFSET = 2
_ZIP64_RECORD = struct.Struct("<4sQ2H2L4Q")
_ZIP64_RECORD_SIGNATURE = b"PK\x06\x06"
_ZIP64_DIRECTORY_SIZE = 8

_NOT_REGULAR = "is not a regular file or directory"


class ProjectArchiveError(RebrewError):
    """The archive is not one this module unpacks; the message names the member and is safe to show."""


class _WriteFailed(Exception):
    """Carries an ``OSError`` from writing under *into* past the damaged-archive mapping."""

    def __init__(self, error: OSError) -> None:
        super().__init__(error)
        self.error = error


class _DecodedReader(io.RawIOBase):
    """A decompressing stream that refuses the archive when its compressed data is damaged."""

    def __init__(self, stream: io.BufferedIOBase | IO[bytes]) -> None:
        self._stream: io.BufferedIOBase | IO[bytes] | None = stream

    @override
    def read(self, size: int = -1) -> bytes:
        stream = self._stream
        if stream is None:
            return b""
        try:
            return stream.read(size)
        except (OSError, EOFError, zlib.error, lzma.LZMAError, zstd.ZstdError) as exc:
            raise ProjectArchiveError(f"the archive is damaged ({type(exc).__name__})") from None

    @override
    def close(self) -> None:
        # Detach first so a second close never touches the wrapped stream
        # twice; the wrapped stream is closed unless it is the archive file,
        # which ``_members`` owns via its own ``with``.  Super marks this
        # reader closed, so retained references report closed too.
        stream = self._stream
        self._stream = None
        try:
            if stream is not None:
                stream.close()
        finally:
            super().close()


class _BoundedReader(_DecodedReader):
    """A decompressed tar stream that refuses the archive once it has read past ``limit``.

    :func:`_members` sets ``limit`` per member: its headers' allowance plus, for
    a regular file, its data.
    """

    def __init__(self, stream: io.BufferedIOBase | IO[bytes]) -> None:
        super().__init__(stream)
        self.position = 0
        self.limit = ARCHIVE_MAX_HEADER_BYTES

    @override
    def read(self, size: int = -1) -> bytes:
        data = super().read(size)
        self.position += len(data)
        if self.position > self.limit:
            raise ProjectArchiveError(
                f"an archive member's headers take more than {ARCHIVE_MAX_HEADER_BYTES:,} bytes"
            )
        return data


def _decompressed(raw: IO[bytes]) -> io.BufferedIOBase | IO[bytes]:
    """*raw* behind the decompressor its magic bytes name, or *raw* itself for a plain tar."""
    magic = raw.read(6)
    raw.seek(0)
    if magic.startswith(b"\x1f\x8b"):
        return gzip.GzipFile(fileobj=raw)
    if magic.startswith(b"BZh"):
        return bz2.BZ2File(raw)
    if magic.startswith(b"\xfd7zXZ\x00"):
        return lzma.LZMAFile(raw)
    if magic.startswith(b"\x28\xb5\x2f\xfd"):
        return zstd.ZstdFile(raw)
    return raw


def _open_tar(bounded: _BoundedReader) -> tarfile.TarFile:
    """Open *bounded* as a forward-only tar stream; tarfile reads the first header here."""
    try:
        return tarfile.open(fileobj=bounded, mode="r|")
    except tarfile.ReadError:
        raise ProjectArchiveError("the archive is neither a tar nor a zip file") from None


def _zip_central_directory(
    raw: IO[bytes],
) -> tuple[bytes, bool] | None:
    """The central directory bytes, found where ``zipfile.ZipFile`` finds them; None if not found.

    The end record is the file's last 22 bytes when they start with its signature and end
    with a zero comment length, else the last signature in the final 22 + 65535 bytes.  The
    directory ends where that record starts (or the zip64 record, when a locator precedes
    it), so its start is that position minus its size: the offset field is not used,
    which is how data prepended to the archive is skipped.

    The second element says whether that end record (plus its comment) ends
    exactly at EOF — the empty-zip test :func:`_is_zip` needs, answered from
    the tail this walk already read instead of a second open and tail read.
    """
    file_size = raw.seek(0, io.SEEK_END)
    end_size = _END_RECORD.size
    if file_size < end_size:
        return None
    # Fast path for comment-free zips: probe only the final 22 bytes instead of
    # reading up to 64 KiB from the tail.
    raw.seek(file_size - end_size)
    end_bytes = raw.read(end_size)
    if end_bytes.startswith(_END_SIGNATURE) and end_bytes.endswith(_NO_COMMENT):
        end_fields = _END_RECORD.unpack(end_bytes)
        ends_at_eof = True
        directory_end = file_size - end_size
        directory_size = end_fields[_END_DIRECTORY_SIZE]
    else:
        tail_start = max(0, file_size - end_size - _MAX_COMMENT_BYTES)
        raw.seek(tail_start)
        tail = raw.read()
        found = tail.rfind(_END_SIGNATURE)
        if found < 0 or found + end_size > len(tail):
            return None
        end_fields = _END_RECORD.unpack_from(tail, found)
        # The comment length is the record's last field; the record ends at EOF
        # only when found + size + comment lands on the file size.  A lookalike
        # signature inside tar member data is followed by padding, so it fails.
        ends_at_eof = tail_start + found + end_size + end_fields[-1] == file_size
        directory_end = tail_start + found
        directory_size = end_fields[_END_DIRECTORY_SIZE]
    locator_at = directory_end - _ZIP64_LOCATOR.size
    if locator_at >= 0:
        raw.seek(locator_at)
        locator = _ZIP64_LOCATOR.unpack(raw.read(_ZIP64_LOCATOR.size))
        if locator[0] == _ZIP64_LOCATOR_SIGNATURE:
            # The record at the locator's offset, or just before the locator when data
            # was prepended to the archive.
            for record_at in (
                locator[_ZIP64_LOCATOR_RECORD_OFFSET],
                locator_at - _ZIP64_RECORD.size,
            ):
                raw.seek(max(record_at, 0))
                record = raw.read(_ZIP64_RECORD.size)
                if record_at >= 0 and record.startswith(_ZIP64_RECORD_SIGNATURE):
                    directory_end = record_at
                    directory_size = _ZIP64_RECORD.unpack(record)[_ZIP64_DIRECTORY_SIZE]
                    break
            else:
                return None
    start = directory_end - directory_size
    if start < 0:
        return None
    raw.seek(start)
    return raw.read(directory_size), ends_at_eof


def _is_zip(central: tuple[bytes, bool] | None) -> bool:
    """Whether *central* names a zip, by its central directory rather than a signature scan.

    ``zipfile.is_zipfile`` accepts any end-record signature in the last 64 KiB
    whose following fields read as an empty archive, so a tar whose member
    body holds ``PK\\x05\\x06`` plus zero bytes (a stored empty zip, say) is
    misread as an empty zip and refused.  A genuine zip's central directory
    starts with a central-header signature; an empty zip has none, but its
    end record (and comment, when it has one) ends exactly at end of file,
    where the lookalike inside a tar is followed by tar block padding.  That
    EOF test arrives with *central* from the same tail read, so no second
    open is needed.
    """
    if central is None:
        return False
    directory, ends_at_eof = central
    if directory.startswith(_CENTRAL_SIGNATURE):
        return True
    if directory:
        return False
    # Empty directory: the end record that located it must end at EOF.
    return ends_at_eof


def _refuse_too_many_zip_records(central: bytes | None) -> None:
    """Refuse a zip whose central directory holds more than ``ARCHIVE_MAX_ENTRIES`` records.

    ``zipfile.ZipFile`` builds a ``ZipInfo`` for every record before any member can be
    refused, so the per-member count bounds nothing there.  Each record is stepped over by
    its length fields only, whatever count the end record claims; the walk stops at the bound.
    """
    if central is None:
        return  # ZipFile names the damage
    position = 0
    records = 0
    end = len(central) - _CENTRAL_RECORD_BYTES
    max_entries = ARCHIVE_MAX_ENTRIES
    unpack_from = _CENTRAL_RECORD_LENGTHS.unpack_from
    while position <= end:
        name_len, extra_len, comment_len = unpack_from(central, position + _CENTRAL_LENGTHS_AT)
        position += _CENTRAL_RECORD_BYTES + name_len + extra_len + comment_len
        records += 1
        if records > max_entries:
            raise ProjectArchiveError(f"the archive has more than {max_entries} entries")


def _members(
    archive: Path,
) -> Iterator[tuple[str, bool, int, _DecodedReader | IO[bytes] | None, str]]:
    """Yield ``(name, is_dir, declared size, reader, refusal)`` per member; refusal is "" for an allowed type."""
    with archive.open("rb") as raw:
        located = _zip_central_directory(raw)
        if _is_zip(located):
            central = located[0] if located is not None else None
            _refuse_too_many_zip_records(central)
            raw.seek(0)
            with zipfile.ZipFile(raw) as zipped:
                for info in zipped.infolist():
                    mode = (info.external_attr >> 16) & 0o170000 if info.create_system == 3 else 0
                    is_dir = info.is_dir()
                    refusal = "" if mode in (0, 0o100000, 0o040000) else _NOT_REGULAR
                    if refusal or is_dir:
                        yield info.filename, is_dir, 0, None, refusal
                        continue
                    try:
                        reader = zipped.open(info)
                    except NotImplementedError:  # Deflate64, PKWARE implode, ...
                        raise ProjectArchiveError(
                            f"archive member {truncate_text(info.filename, 200)!r} uses a"
                            " compression method rebrew cannot read"
                        ) from None
                    except RuntimeError:  # zipfile's refusal of an encrypted member
                        raise ProjectArchiveError(
                            f"archive member {truncate_text(info.filename, 200)!r} is encrypted,"
                            " which rebrew cannot read"
                        ) from None
                    with reader:
                        # Zip headers store sizes as unsigned; a hostile ZipInfo
                        # mutation or future parser quirk with a negative size
                        # would skip the byte-budget pre-check (``n > bound`` is
                        # false for negatives) and shrink nothing useful.
                        if type(info.file_size) is not int or info.file_size < 0:
                            raise ProjectArchiveError(
                                f"archive member {truncate_text(info.filename, 200)!r} declares a"
                                " negative or non-integer size"
                            )
                        yield info.filename, False, info.file_size, _DecodedReader(reader), ""
            return
        raw.seek(0)
        with _decompressed(raw) as stream:
            bounded = _BoundedReader(stream)
            with _open_tar(bounded) as tarred:
                while (member := tarred.next()) is not None:
                    if member.isdir():
                        yield member.name, True, 0, None, ""
                    elif member.isreg():
                        # A negative size (pax override or mutated TarInfo) would
                        # shrink the header bound and pass ``declared > remaining``
                        # because negatives compare below every non-negative budget.
                        if type(member.size) is not int or member.size < 0:
                            raise ProjectArchiveError(
                                f"archive member {truncate_text(member.name, 200)!r} declares a"
                                " negative or non-integer size"
                            )
                        bounded.limit += member.size
                        source = tarred.extractfile(member)
                        if source is None:
                            yield member.name, False, 0, None, _NOT_REGULAR
                        else:
                            # Hand the caller a reader that owns the member
                            # stream: closing it releases the stream's hold on
                            # the tar file deterministically, instead of leaving
                            # one open stream per member until GC.
                            with source:
                                yield member.name, False, member.size, _DecodedReader(source), ""
                    else:
                        yield member.name, False, 0, None, _NOT_REGULAR
                    bounded.limit = bounded.position + ARCHIVE_MAX_HEADER_BYTES


def _close_reader_on_advance(
    members: Iterator[tuple[str, bool, int, _DecodedReader | IO[bytes] | None, str]],
) -> Generator[tuple[str, bool, int, _DecodedReader | IO[bytes] | None, str]]:
    """Close each member reader once the consumer moves past it.

    ``_members`` cannot close a tar reader before yielding it (the consumer
    still needs the bytes), and the zip reader closes when the ZipFile does,
    so the consumer owns closing each reader.  Without this one open stream
    per member survives until GC; with it the live count is at most one.
    """
    reader: _DecodedReader | IO[bytes] | None = None
    try:
        for member in members:
            if reader is not None:
                reader.close()
            _name, _is_dir, _declared, reader, _refusal = member
            yield member
    finally:
        if reader is not None:
            reader.close()
        close = getattr(members, "close", None)
        if close is not None:
            close()


def _shown(raw: str) -> str:
    """Grapheme-safe display cut, computed only on refusal paths."""
    return truncate_text(raw, 200)


def _unpack(archive: Path, into: Path) -> int:
    """Write every allowed member of *archive* under *into*, refusing the archive at its first refused member.

    Return how many members lay under an engine state directory and were not written.
    """
    seen: set[str] = set()
    files: set[str] = set()
    dirs: set[str] = set()  # every directory a written member makes, named or implied
    created_dirs: set[tuple[str, ...]] = {()}
    entries = 0
    total = 0
    skipped = 0
    max_entries = ARCHIVE_MAX_ENTRIES
    max_bytes = ARCHIVE_MAX_BYTES
    engine_state_dirs = ENGINE_STATE_DIRS
    has_fchmod = hasattr(os, "fchmod")
    for raw, is_dir, declared, reader, refusal in _close_reader_on_advance(_members(archive)):
        name = raw.removeprefix("./").rstrip("/") if is_dir else raw.removeprefix("./")
        entries += 1
        if entries > max_entries:
            raise ProjectArchiveError(f"the archive has more than {max_entries} entries")
        if refusal:
            raise ProjectArchiveError(f"archive member {_shown(raw)!r} {refusal}")
        # ASCII archive names are already NFC; skip normalize per member.
        is_ascii = name.isascii()
        parts = portable_path_parts(name if is_ascii else unicodedata.normalize("NFC", name))
        # portable_path_parts already refuses "", ".", ".." parts; the raw
        # leading-slash check covers "/abs", while a backslash drive or
        # UNC head ("C:\..", "\\srv\..") loses its separators to the split
        # and must not pass as a relative project path either.
        if not parts or raw.startswith(("/", "\\")):
            raise ProjectArchiveError(
                f"archive member {_shown(raw)!r} is not a relative path inside the project"
            )
        # Byte lengths: an ASCII name within the single-part cap (255 bytes)
        # satisfies both per-part and total limits automatically.
        if not (is_ascii and len(name) <= ARCHIVE_MAX_NAME_PART_BYTES):
            joined_bytes = len(parts) - 1
            part_too_long = False
            for part in parts:
                part_bytes = (
                    len(part)
                    if is_ascii or part.isascii()
                    else len(part.encode(errors="surrogateescape"))
                )
                joined_bytes += part_bytes
                part_too_long = part_too_long or part_bytes > ARCHIVE_MAX_NAME_PART_BYTES
            if part_too_long or joined_bytes > ARCHIVE_MAX_NAME_BYTES:
                raise ProjectArchiveError(
                    f"archive member {_shown(raw)!r} is longer than {ARCHIVE_MAX_NAME_BYTES:,} bytes"
                    f" or has a part longer than {ARCHIVE_MAX_NAME_PART_BYTES}"
                )
        # Fold each part once in linear time instead of re-casefolding the
        # growing prefix at every depth.
        if len(parts) == 1:
            folded = parts[0].lower() if is_ascii else parts[0].casefold()
            if folded in seen:
                raise ProjectArchiveError(f"archive member {_shown(raw)!r} repeats an earlier name")
            seen.add(folded)
            if not engine_state_dirs.isdisjoint(parts):
                skipped += 1
                while reader is not None and (chunk := reader.read(_CHUNK)):
                    total += len(chunk)
                    if total > max_bytes:
                        raise ProjectArchiveError(
                            f"the archive unpacks to more than {max_bytes:,} bytes"
                        )
                continue
            if not is_dir and folded in dirs:
                raise ProjectArchiveError(f"archive member {_shown(raw)!r} is also a directory")
            if is_dir:
                dirs.add(folded)
        else:
            folded_prefixes: list[str] = []
            acc = ""
            for part in parts:
                folded_part = part.lower() if is_ascii else part.casefold()
                acc = f"{acc}/{folded_part}" if acc else folded_part
                folded_prefixes.append(acc)
            folded = folded_prefixes[-1]
            if folded in seen:
                raise ProjectArchiveError(f"archive member {_shown(raw)!r} repeats an earlier name")
            for prefix in folded_prefixes[:-1]:
                if prefix in files:
                    raise ProjectArchiveError(f"archive member {_shown(raw)!r} lies under a file")
            seen.add(folded)
            if not engine_state_dirs.isdisjoint(parts):
                skipped += 1
                # Read past its data, within the byte bound: a tar stream bounds the next
                # member's headers from where this member's data ends.
                while reader is not None and (chunk := reader.read(_CHUNK)):
                    total += len(chunk)
                    if total > max_bytes:
                        raise ProjectArchiveError(
                            f"the archive unpacks to more than {max_bytes:,} bytes"
                        )
                continue
            if not is_dir and folded in dirs:
                raise ProjectArchiveError(f"archive member {_shown(raw)!r} is also a directory")
            dirs.update(folded_prefixes if is_dir else folded_prefixes[:-1])
        target = into.joinpath(*parts)
        # Declared size is the member's uncompressed claim. Negatives must not
        # skip this gate (``-1 > bound`` is false) and invent a free pass.
        if type(declared) is not int or declared < 0 or declared > max_bytes - total:
            raise ProjectArchiveError(f"the archive unpacks to more than {max_bytes:,} bytes")
        # Member reads raise ProjectArchiveError (_DecodedReader), so an OSError
        # here is the worker's own write failing, not the archive's damage.
        try:
            if is_dir:
                if parts not in created_dirs:
                    target.mkdir(parents=True, exist_ok=True)
                    for i in range(1, len(parts) + 1):
                        created_dirs.add(parts[:i])
                continue
            files.add(folded)
            parent_parts = parts[:-1]
            if parent_parts not in created_dirs:
                target.parent.mkdir(parents=True, exist_ok=True)
                for i in range(1, len(parent_parts) + 1):
                    created_dirs.add(parent_parts[:i])
            with target.open("xb") as out:
                if reader is not None:
                    while chunk := reader.read(_CHUNK):
                        total += len(chunk)
                        if total > max_bytes:
                            raise ProjectArchiveError(
                                f"the archive unpacks to more than {max_bytes:,} bytes"
                            )
                        out.write(chunk)
                if has_fchmod:
                    os.fchmod(out.fileno(), 0o644)
            if not has_fchmod:
                target.chmod(0o644)
        except OSError as exc:
            raise _WriteFailed(exc) from exc
    return skipped


def unpack_project_archive(archive: Path, into: Path) -> tuple[Path, int]:
    """Unpack *archive* into the empty directory *into*; return the project root and
    how many members were left unwritten under an engine state directory.

    The root is *into* when the archive holds ``rebrew-project.toml`` at its
    top, or its one top-level directory when that directory holds it (an
    archive made with a path prefix).
    """
    if any(into.iterdir()):
        raise ValueError(f"{into} is not empty")
    try:
        skipped = _unpack(archive, into)
    except _WriteFailed as failed:
        # A full disk, quota or I/O fault on the worker: a server error, not the upload's.
        raise failed.error from None
    except (
        tarfile.TarError,
        zipfile.BadZipFile,
        EOFError,
        zlib.error,
        OSError,
        NotImplementedError,
        UnicodeError,
        RuntimeError,
        struct.error,
    ) as exc:
        # Damaged archives surface every downstream parser failure here:
        # zipfile seeks to a forged header offset (OSError), refuses an
        # unsupported extract version (NotImplementedError), reads a
        # truncated record (struct.error), or decodes a UTF-8-flagged
        # filename that is not UTF-8 (UnicodeError).  Callers catch only
        # ProjectArchiveError, so none of those may escape; a plain
        # ValueError is not caught here, so ``_unpack``'s own "into is not
        # empty" verdict propagates unchanged.
        raise ProjectArchiveError(f"the archive is damaged ({type(exc).__name__})") from None
    if (into / PROJECT_CONFIG).is_file():
        return into, skipped
    tops = list(into.iterdir())
    if len(tops) == 1 and tops[0].is_dir() and (tops[0] / PROJECT_CONFIG).is_file():
        return tops[0], skipped
    raise ProjectArchiveError(
        f"the archive has no {PROJECT_CONFIG} at its top level or in its one top-level directory"
    )
