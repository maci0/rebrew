"""normalize_sdist.py – Rewrite an sdist or wheel so its bytes depend only on content.

setuptools copies each file's mtime, mode, and owner into the sdist tar, and
copies each source file's mode into the wheel zip.  Git stores only the
executable bit, so the other bits follow the checkout umask: umask 002 yields
0664 wheel entries and umask 022 yields 0644.  ``RECORD`` is hardcoded to
0664.  This rewrites both archives in place, through a sibling temp file each,
and leaves both on disk 0644 whatever the caller's umask.  File contents are
untouched.

Sdists: entries sorted by name, mtime set to ``SOURCE_DATE_EPOCH``, owner
``0:0`` with no names, mode ``0644`` (``0755`` for directories and for any
entry that carried an execute bit), and a gzip header with no
timestamp or file name.  Non-regular entries (links, devices) and
absolute or ``..`` member names are refused, not rewritten: forwarding a
link name or dev numbers would ship builder-machine state, and a
traversal name would escape the extraction directory downstream.

Wheels: entries sorted by name, mtime set to ``SOURCE_DATE_EPOCH`` (clamped
to 1980-2107, the range the ZIP date field can hold, and floored to the
format's two-second resolution), mode ``0644`` (``0755`` for directories and
for any entry that carried an execute bit).  ``RECORD`` hashes cover file
bytes, not zip metadata, so they stay valid.  The same name and entry-type
refusals as the sdist apply; a directory-mode entry without the trailing
slash is rewritten with it so extractors read it as a directory.

Usage:

    SOURCE_DATE_EPOCH=... uv run --no-project --offline --managed-python --python 3.15.2 \
        python tools/normalize_sdist.py dist/*.tar.gz dist/*.whl
    make build   # runs this after ``uv build``, on the .python-version pin
"""

from __future__ import annotations

lazy import argparse
lazy import gzip
lazy import io
lazy import os
lazy import stat
lazy import tarfile
lazy import tempfile
lazy import time
lazy import zipfile
lazy from collections.abc import Callable
lazy from pathlib import Path

_EXEC_MODE = 0o755
_FILE_MODE = 0o644
# Any execute bit (owner, group, or other) marks an entry the source
# intended as executable; Git tracks exactly that distinction and nothing
# finer, so the normalizer collapses to _EXEC_MODE on it instead of
# preserving the builder's full umask-derived mode.
_ANY_EXECUTE = 0o111
# ZIP local headers cannot store dates before 1980-01-01 UTC, nor after
# 2107-12-31 23:59:58 UTC (the DOS date field is 7 bits of year offset from
# 1980).  An out-of-range epoch is clamped rather than wrapped: a 2200 epoch
# overflows the field and lands the entry on a different date entirely.
_ZIP_EPOCH_FLOOR = 315532800
_ZIP_EPOCH_CEILING = 4354819198
# The DOS time field stores seconds in pairs, so any odd second is dropped on
# write and a reader never sees it.  Flooring here makes the stored value the
# one a reader gets back, and keeps the wheel's mtime the same instant the
# sdist records (tar PAX stores seconds exactly).
_ZIP_SECOND_RESOLUTION = 2
_ZIP_COMPRESS_LEVEL = 6
# create_system 3 marks external_attr as a Unix mode.  Pin it so the bytes
# do not depend on whether the normalizer itself ran on Windows.
_ZIP_CREATE_UNIX = 3
# Fix the creator/extract versions too: a fresh ZipInfo defaults
# create_version to the running interpreter's DEFAULT_VERSION, so an
# entry a non-Unix (or older/newer) builder stamped reads back at a
# different version than a Unix one even when every other field is
# pinned. 20 is the ZIP level deflate requires (2.0) with no ZIP64.
_ZIP_CREATE_VERSION = 20


def _unsafe_member_name(name: str) -> bool:
    """Absolute, drive-relative, or ``..``-escaping archive member names.

    ``PurePosixPath`` is not used: it collapses ``.`` and otherwise
    normalizes, which would hide the name the archive actually carries.
    A ``..`` component is refused wherever it sits, including a harmless
    ``pkg/../pkg/file``: setuptools never emits one, and downstream
    extractors disagree on whether the un-collapsed form escapes.
    """
    if not name or "\x00" in name:
        return True
    if name[0] in "/\\" or (len(name) > 1 and name[1] == ":"):
        return True
    return any(part == ".." for part in name.split("/"))


def _replace_atomically(path: Path, write: Callable[[Path], None]) -> None:
    """Write the rewritten archive to a sibling temp file, then put it at *path*.

    mkstemp: a predictable "<name>.norm" would be followed when it already
    exists as a symlink, truncating whatever it points at.

    Set _FILE_MODE before replacement. This avoids the earlier mismatch where
    the wheel kept mkstemp's 0600 mode and the sdist followed the caller's umask,
    despite the buildinfo recording umask 022.
    """
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".norm")
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        write(tmp)
        os.chmod(tmp, _FILE_MODE)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def normalize(path: Path, epoch: int) -> None:
    """Rewrite the sdist at *path* with deterministic tar and gzip metadata."""
    with tarfile.open(path, "r:gz") as src:
        entries: list[tuple[tarfile.TarInfo, bytes | None]] = []
        # Reading in archive order avoids rewinding the gzip stream for payloads.
        for member in src:
            fileobj = src.extractfile(member) if member.isfile() else None
            data = None
            if fileobj is not None:
                with fileobj:
                    data = fileobj.read()
            entries.append((member, data))
    # Duplicate names would sort adjacent and both survive into the output;
    # refuse them as the wheel path does (same-name payload divergence).
    # Non-regular entries are refused for the same reason: a link or device
    # entry's payload is empty, and rewriting it as-is would forward the
    # builder's link target or device numbers into the shipped archive.
    # Absolute and ``..`` names are refused rather than stripped: stripping
    # silently renames the entry the sdist's own contents describe.
    seen_names: set[str] = set()
    for member, _data in entries:
        if _unsafe_member_name(member.name):
            raise SystemExit(f"unsafe sdist entry name: {member.name!r} in {path}")
        if not (member.isfile() or member.isdir()):
            raise SystemExit(
                f"unsupported sdist entry type: {member.name!r} ({member.type!r}) in {path}"
            )
        if member.name in seen_names:
            raise SystemExit(f"duplicate sdist entry: {member.name!r} in {path}")
        seen_names.add(member.name)
    entries.sort(key=lambda entry: entry[0].name)

    def _write(tmp: Path) -> None:
        with (
            tmp.open("wb") as raw,
            # compresslevel pinned: the default (9) is a stdlib detail, and
            # XFL in the gzip header records the level, so a future default
            # change would change sdist bytes for the same inputs.
            gzip.GzipFile(
                filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=_ZIP_COMPRESS_LEVEL
            ) as gz,
            tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as dst,
        ):
            for member, data in entries:
                member.mtime = epoch
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                # Git records only the executable bit; the rest of the mode
                # follows the checkout umask.  Collapsing every entry to
                # _FILE_MODE would silently drop that bit and ship a
                # non-executable script entry point, so an entry that
                # carried any execute bit keeps _EXEC_MODE and every other
                # regular file normalizes to _FILE_MODE.
                if member.isdir() or member.mode & _ANY_EXECUTE:
                    member.mode = _EXEC_MODE
                else:
                    member.mode = _FILE_MODE
                member.pax_headers = {}
                member.linkname = ""
                member.devmajor = member.devminor = 0
                dst.addfile(member, io.BytesIO(data) if data is not None else None)

    _replace_atomically(path, _write)


def _zip_date(epoch: int) -> tuple[int, int, int, int, int, int]:
    clamped = min(max(epoch, _ZIP_EPOCH_FLOOR), _ZIP_EPOCH_CEILING)
    stamped = time.gmtime(clamped - clamped % _ZIP_SECOND_RESOLUTION)
    return (
        stamped.tm_year,
        stamped.tm_mon,
        stamped.tm_mday,
        stamped.tm_hour,
        stamped.tm_min,
        stamped.tm_sec,
    )


def normalize_wheel(path: Path, epoch: int) -> None:
    """Rewrite the wheel at *path* with sorted entries, fixed mtimes, and modes 0644/0755.

    Duplicate member names are refused: ``src.read(name)`` resolves to the
    last entry, so a wheel carrying the same name twice would silently
    rewrite both entries to that payload and hide the corruption.
    Absolute, backslash-separated, or ``..`` names and non-regular Unix
    entry types (link, device) are refused as on the sdist path: a ``\\``
    separator is a directory boundary to Windows extractors even though
    POSIX readers see one flat name.
    """
    entries: list[tuple[str, bytes, int]] = []
    with zipfile.ZipFile(path) as src:
        seen: set[str] = set()
        for info in src.infolist():
            name = info.filename
            full_mode = info.external_attr >> 16
            source_mode = full_mode & 0o7777
            # Only a Unix-created entry's mode high bits name a file type;
            # on other creators those bits are zero and the entry is
            # treated as a regular file, as before.
            kind = stat.S_IFMT(full_mode) if info.create_system == _ZIP_CREATE_UNIX else 0
            if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise SystemExit(f"unsupported wheel entry type: {name!r} in {path}")
            if _unsafe_member_name(name) or "\\" in name:
                raise SystemExit(f"unsafe wheel entry name: {name!r} in {path}")
            if kind == stat.S_IFDIR and not name.endswith("/"):
                name += "/"
            if name in seen:
                raise SystemExit(f"duplicate wheel entry: {name!r} in {path}")
            seen.add(name)
            entries.append((name, src.read(info.filename), source_mode))
    entries.sort(key=lambda entry: entry[0])
    date_time = _zip_date(epoch)

    def _write(tmp: Path) -> None:
        with zipfile.ZipFile(
            tmp,
            "w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=_ZIP_COMPRESS_LEVEL,
        ) as dst:
            for name, data, source_mode in entries:
                is_dir = name.endswith("/")
                info = zipfile.ZipInfo(filename=name, date_time=date_time)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = _ZIP_CREATE_UNIX
                info.create_version = _ZIP_CREATE_VERSION
                info.extract_version = _ZIP_CREATE_VERSION
                # Fresh ZipInfo defaults these to 0/empty; assign explicitly
                # so a builder-stamped value cannot ride through a stdlib
                # default change (this normalizer decides the shipped bytes).
                info.volume = 0
                info.internal_attr = 0
                info.flag_bits = 0
                info.extra = b""
                info.comment = b""
                kind = stat.S_IFDIR if is_dir else stat.S_IFREG
                # Same collapsing rule as the sdist: keep the executable
                # bit an entry carried, drop every other mode bit that
                # follows the builder's umask.
                mode = _EXEC_MODE if is_dir or source_mode & _ANY_EXECUTE else _FILE_MODE
                info.external_attr = (kind | mode) << 16
                payload = b"" if is_dir else data
                dst.writestr(
                    info,
                    payload,
                    compress_type=zipfile.ZIP_DEFLATED,
                    compresslevel=_ZIP_COMPRESS_LEVEL,
                )

    _replace_atomically(path, _write)


def main() -> None:
    """Normalize every sdist or wheel named on the command line."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "artifacts",
        nargs="+",
        type=Path,
        help="sdist .tar.gz or wheel .whl files to rewrite",
    )
    args = parser.parse_args()
    epoch_text = os.environ.get("SOURCE_DATE_EPOCH")
    # ASCII digits in datetime range only (see check_env_source_date_epoch in
    # config/env.py, mirrored by tools/generate_sbom.py): ``isdigit`` alone
    # admits non-ASCII digits ``int()`` rejects, and an epoch past year 9999
    # makes ``time.gmtime`` overflow. One bound everywhere: two tools reading
    # the same SOURCE_DATE_EPOCH must not disagree on whether it is valid
    # (the wheel's ZIP clamp below still applies to in-range epochs).
    _significant = epoch_text.lstrip("0") if epoch_text and epoch_text.isascii() else ""
    if (
        not epoch_text
        or not epoch_text.isascii()
        or not epoch_text.isdecimal()
        or len(_significant) > 12
        or int(_significant or "0") > 253402300799
    ):
        raise SystemExit("SOURCE_DATE_EPOCH must be set to decimal UTC seconds in 0..253402300799")
    epoch = int(_significant or "0")
    for artifact in args.artifacts:
        if not artifact.is_file():
            raise SystemExit(f"artifact not found: {artifact}")
        if artifact.name.endswith(".whl"):
            normalize_wheel(artifact, epoch)
        elif artifact.name.endswith(".tar.gz"):
            normalize(artifact, epoch)
        else:
            raise SystemExit(f"expected a .tar.gz sdist or a .whl, got {artifact}")


if __name__ == "__main__":
    main()
