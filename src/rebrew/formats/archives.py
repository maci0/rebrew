"""Static archive iteration and stock-library cache paths shared by analysis tools."""

from __future__ import annotations

import re
lazy from collections.abc import Iterator
lazy from pathlib import Path

lazy from rebrew.formats.binary_loader import decode_binary_name
lazy from rebrew.utils import fold_ident

_LONG_NAME_END = re.compile(b"\0|/\n")
_AR_SIZE_RE = re.compile(rb"[0-9]+\Z")


def _ar_member_size(field: bytes) -> int:
    """Parse an ar member size: decimal digits only, space-padded.

    Bare ``int(field)`` also accepts ``1_0`` and ``+10``, spellings no ar
    writer emits and other readers refuse, so a crafted header would size
    a member differently here than in the tool that later reads it.
    """
    digits = field.strip()
    if not _AR_SIZE_RE.match(digits):
        raise ValueError("invalid archive member size")
    return int(digits)


def _resolve_member_name(
    name_field: bytes,
    long_names: bytes,
    lib_path: str,
) -> str | None:
    """Resolve an archive member header name, or None for skipped special members."""
    raw_name = (
        name_field.decode("ascii") if name_field.isascii() else decode_binary_name(name_field)
    )
    name = raw_name.rstrip("/")
    if not name:
        return None
    if name[0] == "/":
        if not name[1:2].isdigit():
            return None  # a special member such as the GNU "/SYM64/" symbol index
        if not name[1:].isdigit():
            raise ValueError(f"{lib_path}: invalid long-name reference {name!r}")
        offset = int(name[1:])
        if offset >= len(long_names):
            raise ValueError(f"{lib_path}: invalid long-name offset {offset}")
        ending = _LONG_NAME_END.search(long_names, offset)
        if ending is None or ending.start() == offset:
            raise ValueError(f"{lib_path}: invalid long name at offset {offset}")
        long_bytes = long_names[offset : ending.start()]
        return (
            long_bytes.decode("ascii") if long_bytes.isascii() else decode_binary_name(long_bytes)
        )
    return name


def parse_archive(lib_path: str) -> Iterator[tuple[str, bytes]]:
    """Parse an ar archive (.lib / .a) and yield (member_name, obj_data).

    The ``!<arch>`` layout is shared by MSVC COFF .lib files and GNU/IDO
    ELF .a archives; the special ``/`` (symbol index), ``//`` (long-name
    table) and other ``/<non-digit>`` members such as GNU ``/SYM64/`` are
    skipped. COFF NUL-terminated and GNU ``/\n``-terminated long names are
    resolved before yielding their object bodies.  A malformed header, size,
    long-name reference or truncated member raises :class:`ValueError`.
    """
    path = Path(lib_path)
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        magic = fh.read(8)
        if magic != b"!<arch>\n":
            raise ValueError(f"{lib_path} is not a valid archive")

        pos = 8
        long_names = b""
        while pos < file_size:
            if pos & 1:
                pos += 1
                fh.seek(pos)
            if pos >= file_size:
                break
            if pos + 60 > file_size:
                raise ValueError(f"{lib_path}: truncated archive member header at offset {pos}")
            header = fh.read(60)
            if len(header) < 60:
                raise ValueError(f"{lib_path}: truncated archive member header at offset {pos}")
            if header[58:60] != b"`\n":
                raise ValueError(f"{lib_path}: invalid archive member header at offset {pos}")
            name_field = header[:16].rstrip(b" ")
            try:
                size = _ar_member_size(header[48:58])
            except ValueError:
                raise ValueError(
                    f"{lib_path}: invalid archive member size at offset {pos}"
                ) from None

            pos += 60
            if pos + size > file_size:
                raise ValueError(f"{lib_path}: truncated archive member at offset {pos}")

            if name_field == b"//":
                long_names = fh.read(size)
                if len(long_names) < size:
                    raise ValueError(f"{lib_path}: truncated archive member at offset {pos}")
                pos += size
                continue

            name = _resolve_member_name(name_field, long_names, lib_path)
            if name is None:
                pos += size
                fh.seek(pos)
                continue

            member_data = fh.read(size)
            if len(member_data) < size:
                raise ValueError(f"{lib_path}: truncated archive member at offset {pos}")
            pos += size
            yield name, member_data


def parse_archive_bytes(data: bytes, lib_path: str) -> Iterator[tuple[str, bytes]]:
    """Read members from the same archive bytes a caller can fingerprint."""

    if not data.startswith(b"!<arch>\n"):
        raise ValueError(f"{lib_path} is not a valid archive")

    pos = 8
    data_len = len(data)
    long_names = b""
    while pos < data_len:
        if pos & 1:
            pos += 1
        if pos >= data_len:
            break
        if pos + 60 > data_len:
            raise ValueError(f"{lib_path}: truncated archive member header at offset {pos}")

        if data[pos + 58 : pos + 60] != b"`\n":
            raise ValueError(f"{lib_path}: invalid archive member header at offset {pos}")
        name_field = data[pos : pos + 16].rstrip(b" ")
        try:
            size = _ar_member_size(data[pos + 48 : pos + 58])
        except ValueError:
            raise ValueError(f"{lib_path}: invalid archive member size at offset {pos}") from None

        member_start = pos + 60
        member_end = member_start + size
        if member_end > data_len:
            raise ValueError(f"{lib_path}: truncated archive member at offset {member_start}")
        pos = member_end

        if name_field == b"//":
            long_names = data[member_start:member_end]
            continue

        name = _resolve_member_name(name_field, long_names, lib_path)
        if name is None:
            continue

        yield name, data[member_start:member_end]


def stock_lib_cache(root: Path, name: str, profile: str) -> Path:
    """Where a stock archive is cached: ``.scratch/<profile>_<stem>_stock<suffix>``.

    The profile keeps each image's stock archive in a separate cache entry.

    The stem is folded with :func:`rebrew.utils.fold_ident` (NFC + casefold),
    not ``str.lower``: NFD and NFC spellings of one library, and ``straße`` vs
    ``STRASSE``, must land on one cache path or the same archive is extracted
    twice under two names and later runs read the wrong copy.
    """
    return root / ".scratch" / f"{profile}_{fold_ident(Path(name).stem)}_stock{Path(name).suffix}"


def stock_lib_valid(path: Path) -> bool:
    """Check ar magic, member headers, and declared extents without reading member data."""
    try:
        file_size = path.stat().st_size
        with path.open("rb") as stream:
            if stream.read(8) != b"!<arch>\n":
                return False
            position = 8
            members = 0
            while position < file_size:
                if position % 2:
                    position += 1
                if position >= file_size:
                    # The final member had odd length; ar pads it with one
                    # byte, which is alignment rather than another header.
                    break
                if position + 60 > file_size:
                    return False
                stream.seek(position)
                header = stream.read(60)
                if len(header) != 60 or header[58:60] != b"`\n":
                    return False
                try:
                    member_size = _ar_member_size(header[48:58])
                except ValueError:
                    return False
                position += 60
                if position + member_size > file_size:
                    return False
                position += member_size
                members += 1
            return members > 0 or file_size == 8
    except OSError:
        return False
