"""Static archive iteration and stock-library cache paths shared by analysis tools."""

import re
lazy from collections.abc import Iterator
lazy from pathlib import Path

from rebrew.formats.binary_loader import decode_binary_name
from rebrew.utils import fold_ident

_LONG_NAME_END = re.compile(b"\0|/\n")


def parse_archive(lib_path: str) -> Iterator[tuple[str, bytes]]:
    """Parse an ar archive (.lib / .a) and yield (member_name, obj_data).

    The ``!<arch>`` layout is shared by MSVC COFF .lib files and GNU/IDO
    ELF .a archives; the special ``/`` (symbol index), ``//`` (long-name
    table) and other ``/<non-digit>`` members such as GNU ``/SYM64/`` are
    skipped. COFF NUL-terminated and GNU ``/\n``-terminated long names are
    resolved before yielding their object bodies.  A malformed header, size,
    long-name reference or truncated member raises :class:`ValueError`.
    """
    yield from parse_archive_bytes(Path(lib_path).read_bytes(), lib_path)


def parse_archive_bytes(data: bytes, lib_path: str) -> Iterator[tuple[str, bytes]]:
    """Read members from the same archive bytes a caller can fingerprint."""

    if not data.startswith(b"!<arch>\n"):
        raise ValueError(f"{lib_path} is not a valid archive")

    pos = 8
    long_names = b""
    while pos < len(data):
        if pos % 2 == 1:
            pos += 1
        if pos >= len(data):
            break
        if pos + 60 > len(data):
            raise ValueError(f"{lib_path}: truncated archive member header at offset {pos}")

        header = data[pos : pos + 60]
        if header[58:60] != b"`\n":
            raise ValueError(f"{lib_path}: invalid archive member header at offset {pos}")
        name_field = header[0:16].rstrip(b" ")
        bad_size = f"{lib_path}: invalid archive member size at offset {pos}"
        try:
            size = int(header[48:58].strip())
        except ValueError:
            raise ValueError(bad_size) from None
        if size < 0:
            raise ValueError(bad_size)

        pos += 60
        if pos + size > len(data):
            raise ValueError(f"{lib_path}: truncated archive member at offset {pos}")
        member_data = data[pos : pos + size]
        pos += size

        raw_name = decode_binary_name(name_field)
        if raw_name == "//":
            long_names = member_data
            continue
        name = raw_name.rstrip("/")
        if not name:
            continue
        if name.startswith("/"):
            if not name[1:2].isdigit():
                continue  # a special member such as the GNU "/SYM64/" symbol index
            if not name[1:].isdigit():
                raise ValueError(f"{lib_path}: invalid long-name reference {name!r}")
            offset = int(name[1:])
            if offset >= len(long_names):
                raise ValueError(f"{lib_path}: invalid long-name offset {offset}")
            ending = _LONG_NAME_END.search(long_names, offset)
            if ending is None or ending.start() == offset:
                raise ValueError(f"{lib_path}: invalid long name at offset {offset}")
            name = decode_binary_name(long_names[offset : ending.start()])

        yield name, member_data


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
                    member_size = int(header[48:58].strip())
                except ValueError:
                    return False
                if member_size < 0:
                    return False
                position += 60
                if position + member_size > file_size:
                    return False
                position += member_size
                members += 1
            return members > 0 or file_size == 8
    except OSError:
        return False
