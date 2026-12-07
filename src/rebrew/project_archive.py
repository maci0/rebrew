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
lazy import tarfile
lazy import unicodedata
lazy import zipfile
lazy import zlib
lazy from compression import zstd

from rebrew.errors import RebrewError  # base class: definition-time use
lazy from rebrew.ops.core import ENGINE_STATE_DIRS
lazy from rebrew.utils import portable_path_parts

if TYPE_CHECKING:
    from collections.abc import Iterator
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

_NOT_REGULAR = "is not a regular file or directory"


class ProjectArchiveError(RebrewError):
    """The archive is not one this module unpacks; the message names the member and is safe to show."""


class _DecodedReader(io.RawIOBase):
    """A decompressing stream that refuses the archive when its compressed data is damaged."""

    def __init__(self, stream: io.BufferedIOBase | IO[bytes]) -> None:
        self._stream = stream

    @override
    def read(self, size: int = -1) -> bytes:
        try:
            return self._stream.read(size)
        except (OSError, EOFError, zlib.error, lzma.LZMAError, zstd.ZstdError) as exc:
            raise ProjectArchiveError(f"the archive is damaged ({type(exc).__name__})") from None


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
                f"an archive member's headers take more than {ARCHIVE_MAX_HEADER_BYTES} bytes"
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


def _members(
    archive: Path,
) -> Iterator[tuple[str, bool, int, _DecodedReader | IO[bytes] | None, str]]:
    """Yield ``(name, is_dir, declared size, reader, refusal)`` per member; refusal is "" for an allowed type."""
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zipped:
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
                        f"archive member {info.filename[:200]!r} uses a compression method"
                        " rebrew cannot read"
                    ) from None
                except RuntimeError:  # zipfile's refusal of an encrypted member
                    raise ProjectArchiveError(
                        f"archive member {info.filename[:200]!r} is encrypted,"
                        " which rebrew cannot read"
                    ) from None
                with reader:
                    yield info.filename, False, info.file_size, _DecodedReader(reader), ""
        return
    with archive.open("rb") as raw, _decompressed(raw) as stream:
        bounded = _BoundedReader(stream)
        with _open_tar(bounded) as tarred:
            while (member := tarred.next()) is not None:
                if member.isdir():
                    yield member.name, True, 0, None, ""
                elif member.isreg():
                    bounded.limit += member.size
                    yield member.name, False, member.size, tarred.extractfile(member), ""
                else:
                    yield member.name, False, 0, None, _NOT_REGULAR
                bounded.limit = bounded.position + ARCHIVE_MAX_HEADER_BYTES


def _unpack(archive: Path, into: Path) -> int:
    """Write every allowed member of *archive* under *into*, refusing the archive at the first bad one.

    Return how many members lay under an engine state directory and were not written.
    """
    seen: set[str] = set()
    files: set[str] = set()
    dirs: set[str] = set()  # every directory a written member makes, named or implied
    entries = 0
    total = 0
    skipped = 0
    for raw, is_dir, declared, reader, refusal in _members(archive):
        name = raw.removeprefix("./").rstrip("/") if is_dir else raw.removeprefix("./")
        shown = raw[:200]
        entries += 1
        if entries > ARCHIVE_MAX_ENTRIES:
            raise ProjectArchiveError(f"the archive has more than {ARCHIVE_MAX_ENTRIES} entries")
        if refusal:
            raise ProjectArchiveError(f"archive member {shown!r} {refusal}")
        parts = portable_path_parts(unicodedata.normalize("NFC", name))
        if not parts or raw.startswith("/"):
            raise ProjectArchiveError(
                f"archive member {shown!r} is not a relative path inside the project"
            )
        if (
            max(len(part.encode(errors="surrogateescape")) for part in parts)
            > ARCHIVE_MAX_NAME_PART_BYTES
            or len("/".join(parts).encode(errors="surrogateescape")) > ARCHIVE_MAX_NAME_BYTES
        ):
            raise ProjectArchiveError(
                f"archive member {shown!r} is longer than {ARCHIVE_MAX_NAME_BYTES} bytes"
                f" or has a part longer than {ARCHIVE_MAX_NAME_PART_BYTES}"
            )
        folded = "/".join(parts).casefold()
        if folded in seen:
            raise ProjectArchiveError(f"archive member {shown!r} repeats an earlier name")
        if any("/".join(parts[:depth]).casefold() in files for depth in range(1, len(parts))):
            raise ProjectArchiveError(f"archive member {shown!r} lies under a file")
        seen.add(folded)
        if ENGINE_STATE_DIRS.intersection(parts):
            skipped += 1
            # Read past its data, within the byte bound: a tar stream bounds the next
            # member's headers from where this member's data ends.
            while reader is not None and (chunk := reader.read(_CHUNK)):
                total += len(chunk)
                if total > ARCHIVE_MAX_BYTES:
                    raise ProjectArchiveError(
                        f"the archive unpacks to more than {ARCHIVE_MAX_BYTES} bytes"
                    )
            continue
        if not is_dir and folded in dirs:
            raise ProjectArchiveError(f"archive member {shown!r} is also a directory")
        dirs.update("/".join(parts[:depth]).casefold() for depth in range(1, len(parts) + is_dir))
        target = into.joinpath(*parts)
        if is_dir:
            target.mkdir(parents=True, exist_ok=True)
            continue
        if declared > ARCHIVE_MAX_BYTES - total:
            raise ProjectArchiveError(f"the archive unpacks to more than {ARCHIVE_MAX_BYTES} bytes")
        files.add(folded)
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as out:
            source = reader if reader is not None else io.BytesIO()
            while chunk := source.read(_CHUNK):
                total += len(chunk)
                if total > ARCHIVE_MAX_BYTES:
                    raise ProjectArchiveError(
                        f"the archive unpacks to more than {ARCHIVE_MAX_BYTES} bytes"
                    )
                out.write(chunk)
        target.chmod(0o644)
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
    except (tarfile.TarError, zipfile.BadZipFile, EOFError, zlib.error) as exc:
        raise ProjectArchiveError(f"the archive is damaged ({type(exc).__name__})") from None
    if (into / PROJECT_CONFIG).is_file():
        return into, skipped
    tops = list(into.iterdir())
    if len(tops) == 1 and tops[0].is_dir() and (tops[0] / PROJECT_CONFIG).is_file():
        return tops[0], skipped
    raise ProjectArchiveError(
        f"the archive has no {PROJECT_CONFIG} at its top level or in its one top-level directory"
    )
