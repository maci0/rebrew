"""Static archive iteration and stock-library cache paths shared by analysis tools."""

from __future__ import annotations

lazy import mmap
lazy import os
lazy from collections.abc import Callable, Generator, Iterator
lazy from pathlib import Path

lazy from rebrew.formats.binary_loader import decode_binary_name
lazy from rebrew.utils import fold_ident


def _ar_member_size(field: bytes) -> int:
    """Parse an ar member size: decimal digits only, space-padded.

    Bare ``int(field)`` also accepts ``1_0`` and ``+10``, spellings no ar
    writer emits and other readers refuse, so a crafted header would size
    a member differently here than in the tool that later reads it.
    """
    digits = field.strip()
    if not digits.isdigit():
        raise ValueError("invalid archive member size")
    return int(digits)


def _find_long_name_end(long_names: bytes, offset: int, has_nul: bool, has_gnu: bool) -> int:
    """Return index of the first COFF NUL or GNU ``/\\n`` terminator at or after *offset*, or -1."""
    if has_nul:
        if not has_gnu:
            return long_names.find(b"\0", offset)
        n1 = long_names.find(b"\0", offset)
        n2 = long_names.find(b"/\n", offset)
        if n1 < 0:
            return n2
        if n2 < 0 or n1 < n2:
            return n1
        return n2
    if has_gnu:
        return long_names.find(b"/\n", offset)
    return -1


def _resolve_member_name(
    name_field: bytes,
    long_names: bytes,
    lib_path: str,
    *,
    has_nul: bool | None = None,
    has_gnu: bool | None = None,
) -> str | None:
    """Resolve an archive member header name, or None for skipped special members."""
    name_bytes = name_field.rstrip(b"/")
    if not name_bytes:
        return None
    if name_bytes[0] != 47:  # b"/"
        try:
            return name_bytes.decode("ascii")
        except UnicodeDecodeError:
            return decode_binary_name(name_field).rstrip("/")

    if name_bytes.isascii():
        rest = name_bytes[1:]
        if not rest or not (48 <= rest[0] <= 57):
            return None  # a special member such as the GNU "/SYM64/" symbol index
        if not rest.isdigit():
            raise ValueError(
                f"{lib_path}: invalid long-name reference {name_bytes.decode('ascii')!r}"
            )
        offset = int(rest)
    else:
        name = decode_binary_name(name_field).rstrip("/")
        # ASCII digits only: a decoded superscript digit ("²") passes
        # ``isdigit()`` but ``int()`` raises a bare ValueError, and an
        # Arabic-Indic digit parses to an offset no ar writer emitted.
        rest = name[1:]
        if not rest or not rest.isascii() or not rest[0].isdigit():
            return None
        if not rest.isdigit():
            raise ValueError(f"{lib_path}: invalid long-name reference {name!r}")
        offset = int(rest)

    if offset >= len(long_names):
        raise ValueError(f"{lib_path}: invalid long-name offset {offset}")
    if has_nul is None:
        has_nul = b"\0" in long_names
    if has_gnu is None:
        has_gnu = b"/\n" in long_names
    end = _find_long_name_end(long_names, offset, has_nul, has_gnu)
    if end <= offset:
        raise ValueError(f"{lib_path}: invalid long name at offset {offset}")
    long_bytes = long_names[offset:end]
    try:
        return long_bytes.decode("ascii")
    except UnicodeDecodeError:
        return decode_binary_name(long_bytes)


def _omf_archive_members(
    data: bytes | mmap.mmap, path: str, keep_member: Callable[[str, int, int], bool] | None
) -> Iterator[tuple[str, bytes]]:
    """Walk page-aligned modules up to LIBEND (TIS OMF, Appendix 2)."""
    page = int.from_bytes(data[1:3], "little") + 3
    if not (16 <= page <= 32768 and page & (page - 1) == 0 and page <= len(data)):
        raise ValueError(f"{path}: invalid OMF library page size")
    dictionary = int.from_bytes(data[3:7], "little") or len(data)
    if not page <= dictionary <= len(data):
        raise ValueError(f"{path}: invalid OMF library dictionary offset")
    pos = page
    while pos + 3 <= dictionary:
        start = pos
        name = ""
        module_end = False
        while pos + 3 <= dictionary:
            kind = data[pos]
            length = int.from_bytes(data[pos + 1 : pos + 3], "little")
            end = pos + 3 + length
            if end > dictionary:
                break
            if kind == 0xF1 and pos == start:
                return
            if not length or kind in {0xF0, 0xF1}:
                break
            if pos == start:
                if kind not in {0x80, 0x82} or length < 3:
                    break
                name_size = data[pos + 3]
                if name_size != length - 2:
                    break
                name = decode_binary_name(data[pos + 4 : end - 1])
            elif kind in {0x8A, 0x8B}:
                if keep_member is None or keep_member(name, start, end):
                    yield name, data[start:end]
                pos = (end + page - 1) & -page
                module_end = True
                break
            pos = end
        if not module_end:
            raise ValueError(f"{path}: invalid or truncated OMF member at offset {start}")
    raise ValueError(f"{path}: missing OMF library end record")


def parse_archive(
    lib_path: str,
    *,
    allow_omf: bool = False,
    member_filter: Callable[[str], bool] | None = None,
    member_prefixes: tuple[bytes, ...] = (),
) -> Generator[tuple[str, bytes]]:
    """Parse an ar archive (.lib / .a) and yield (member_name, obj_data).

    The ``!<arch>`` layout is shared by MSVC COFF .lib files and GNU/IDO
    ELF .a archives; the special ``/`` (symbol index), ``//`` (long-name
    table) and other ``/<non-digit>`` members such as GNU ``/SYM64/`` are
    skipped. COFF NUL-terminated and GNU ``/\n``-terminated long names are
    resolved before yielding their object bodies.  A malformed header, size,
    long-name reference or truncated member raises :class:`ValueError`.
    Filters can select names and byte prefixes before member bodies are copied.

    The file is memory-mapped rather than ``read_bytes``'d: a multi-hundred-MB
    ``.lib`` stays in the page cache instead of a second contiguous Python
    allocation, and a caller that stops early never materializes later members.

    The generator holds the file descriptor and the mmap until it is
    exhausted or ``close()``d; a consumer that breaks or raises early must
    call ``close()`` (or exhausts it) rather than dropping the reference,
    or the two handles stay pinned until collection.
    """
    with Path(lib_path).open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size
        if size == 0:
            # mmap refuses a zero-length mapping; an empty file is not ``!<arch>``.
            raise ValueError(f"{lib_path} is not a valid archive")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            yield from parse_archive_bytes(
                mapped,
                lib_path,
                allow_omf=allow_omf,
                member_filter=member_filter,
                member_prefixes=member_prefixes,
            )


def parse_archive_bytes(
    data: bytes | mmap.mmap,
    lib_path: str,
    *,
    allow_omf: bool = False,
    member_filter: Callable[[str], bool] | None = None,
    member_prefixes: tuple[bytes, ...] = (),
) -> Iterator[tuple[str, bytes]]:
    """Read members from the same archive bytes a caller can fingerprint."""

    prefix_width = max(map(len, member_prefixes), default=0)

    def accepts(name: str, start: int, end: int) -> bool:
        if member_filter is not None and not member_filter(name):
            return False
        return not member_prefixes or data[start : min(end, start + prefix_width)].startswith(
            member_prefixes
        )

    keep_member = accepts if member_filter is not None or member_prefixes else None

    if data[:1] == b"\xf0":
        if not allow_omf:
            raise ValueError(
                f"{lib_path}: OMF library unsupported here. Try rebrew library inspect."
            )
        yield from _omf_archive_members(data, lib_path, keep_member)
        return

    # Slice compare: ``mmap.mmap`` has no ``startswith``.
    if data[:8] != b"!<arch>\n":
        raise ValueError(f"{lib_path} is not a valid archive")

    pos = 8
    data_len = len(data)
    long_names = b""
    long_names_str: str | None = None
    long_names_len = 0
    long_delim_bytes: bytes | None = None
    long_delim_str: str | None = None
    has_nul = False
    has_gnu = False
    prev_offset = 0
    next_nul = -1
    next_gnu = -1
    _int = int
    _trailer = b"`\n"
    while pos < data_len:
        pos += pos & 1
        member_start = pos + 60
        if member_start > data_len:
            if pos == data_len:
                break
            raise ValueError(f"{lib_path}: truncated archive member header at offset {pos}")

        hdr = data[pos:member_start]
        if not hdr.endswith(_trailer):
            raise ValueError(f"{lib_path}: invalid archive member header at offset {pos}")
        size_raw = hdr[48:58]
        # Reject "-", "+", and "_" which int() accepts but ar writers never emit;
        # for all other byte sequences int() agrees with strip().isdigit().
        if 45 in size_raw or 43 in size_raw or 95 in size_raw:
            raise ValueError(f"{lib_path}: invalid archive member size at offset {pos}")
        try:
            size = _int(size_raw)
        except ValueError:
            raise ValueError(f"{lib_path}: invalid archive member size at offset {pos}") from None

        member_end = member_start + size
        if member_end > data_len:
            raise ValueError(f"{lib_path}: truncated archive member at offset {member_start}")

        name_field = hdr[:16].rstrip()
        pos = member_end

        if not name_field:
            continue

        if name_field[0] != 47:  # b"/" — common short member name
            # Since name_field[0] != 47, a trailing "/" guarantees len >= 2.
            if name_field[-1] == 47:
                name_bytes = name_field[:-1] if name_field[-2] != 47 else name_field.rstrip(b"/")
            else:
                name_bytes = name_field
            try:
                name = name_bytes.decode()
            except UnicodeDecodeError:
                name = decode_binary_name(name_field).rstrip("/")
            if keep_member is None or keep_member(name, member_start, member_end):
                yield name, data[member_start:member_end]
            continue

        if name_field == b"//":
            long_names = data[member_start:member_end]
            long_names_len = len(long_names)
            has_nul = b"\0" in long_names
            has_gnu = b"/\n" in long_names
            try:
                long_names_str = long_names.decode("ascii")
            except UnicodeDecodeError:
                long_names_str = None
            prev_offset = 0
            if long_names_str is not None:
                next_nul = long_names_str.find("\0") if has_nul else -1
                next_gnu = long_names_str.find("/\n") if has_gnu else -1
                long_delim_bytes = None
                if has_nul and not has_gnu:
                    long_delim_str = "\0"
                elif has_gnu and not has_nul:
                    long_delim_str = "/\n"
                else:
                    long_delim_str = None
            else:
                next_nul = long_names.find(b"\0") if has_nul else -1
                next_gnu = long_names.find(b"/\n") if has_gnu else -1
                long_delim_str = None
                if has_nul and not has_gnu:
                    long_delim_bytes = b"\0"
                elif has_gnu and not has_nul:
                    long_delim_bytes = b"/\n"
                else:
                    long_delim_bytes = None
            continue

        name_bytes = name_field.rstrip(b"/") if name_field[-1] == 47 else name_field
        if not name_bytes:
            continue
        rest = name_bytes[1:]
        if rest and 48 <= rest[0] <= 57 and rest.isdigit():
            offset = _int(rest)
            if offset >= long_names_len:
                raise ValueError(f"{lib_path}: invalid long-name offset {offset}")
            if long_names_str is not None:
                if long_delim_str is not None:
                    end = long_names_str.find(long_delim_str, offset)
                elif has_nul and has_gnu:
                    if offset < prev_offset:
                        next_nul = long_names_str.find("\0", offset)
                        next_gnu = long_names_str.find("/\n", offset)
                    else:
                        if 0 <= next_nul < offset:
                            next_nul = long_names_str.find("\0", offset)
                        if 0 <= next_gnu < offset:
                            next_gnu = long_names_str.find("/\n", offset)
                    prev_offset = offset
                    if next_nul < 0:
                        end = next_gnu
                    elif next_gnu < 0 or next_nul < next_gnu:
                        end = next_nul
                    else:
                        end = next_gnu
                else:
                    end = -1
                if end <= offset:
                    raise ValueError(f"{lib_path}: invalid long name at offset {offset}")
                name = long_names_str[offset:end]
            else:
                if long_delim_bytes is not None:
                    end = long_names.find(long_delim_bytes, offset)
                elif has_nul and has_gnu:
                    if offset < prev_offset:
                        next_nul = long_names.find(b"\0", offset)
                        next_gnu = long_names.find(b"/\n", offset)
                    else:
                        if 0 <= next_nul < offset:
                            next_nul = long_names.find(b"\0", offset)
                        if 0 <= next_gnu < offset:
                            next_gnu = long_names.find(b"/\n", offset)
                    prev_offset = offset
                    if next_nul < 0:
                        end = next_gnu
                    elif next_gnu < 0 or next_nul < next_gnu:
                        end = next_nul
                    else:
                        end = next_gnu
                else:
                    end = -1
                if end <= offset:
                    raise ValueError(f"{lib_path}: invalid long name at offset {offset}")
                long_bytes = long_names[offset:end]
                try:
                    name = long_bytes.decode("ascii")
                except UnicodeDecodeError:
                    name = decode_binary_name(long_bytes)
            if keep_member is None or keep_member(name, member_start, member_end):
                yield name, data[member_start:member_end]
            continue

        resolved = _resolve_member_name(
            name_field, long_names, lib_path, has_nul=has_nul, has_gnu=has_gnu
        )
        if resolved is None:
            continue
        if keep_member is None or keep_member(resolved, member_start, member_end):
            yield resolved, data[member_start:member_end]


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
