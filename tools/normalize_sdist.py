"""normalize_sdist.py – Rewrite an sdist or wheel so its bytes depend only on content.

setuptools copies each file's mtime, mode, and owner into the sdist tar and
each source mode into the wheel zip. Git stores only the executable bit, so
other bits follow the checkout umask (002 → 0664 wheel entries, 022 → 0644);
``RECORD`` is hardcoded 0664. Both archives are rewritten in place via a
sibling temp file each and left 0644 on disk regardless of umask. File
contents are untouched.

Both: entries sorted by name, mtime ``SOURCE_DATE_EPOCH``, mode ``0644``
(``0755`` for directories and any entry with an execute bit). Non-regular
entries (links, devices) and absolute or ``..`` names are refused, not
rewritten: they would ship builder-machine state or escape the extraction
directory downstream.

Sdists also get owner ``0:0`` with no names and a gzip header with no
timestamp or file name.

Wheels: mtime clamped to 1980-2107 (the ZIP date range) and floored to its
two-second resolution. ``RECORD`` hashes cover file bytes, not zip metadata,
so they stay valid. A directory-mode entry without a trailing slash gains one
so extractors read it as a directory.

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
# Any execute bit (owner, group, other) means executable, the only mode Git
# tracks; collapse to _EXEC_MODE rather than keep the umask-derived mode.
_ANY_EXECUTE = 0o111
# ZIP local headers store 1980-01-01 to 2107-12-31 23:59:58 UTC (7-bit year
# offset from 1980). Clamp, don't wrap: a 2200 epoch would land on another date.
_ZIP_EPOCH_FLOOR = 315532800
_ZIP_EPOCH_CEILING = 4354819198
# DOS time stores even seconds; flooring makes the stored value what a reader
# gets and keeps the wheel's mtime equal to the sdist's (tar PAX is exact).
_ZIP_SECOND_RESOLUTION = 2
_ZIP_COMPRESS_LEVEL = 6
# create_system 3 = Unix mode in external_attr; pinned so Windows runs match.
_ZIP_CREATE_UNIX = 3
# Pin creator/extract versions: ZipInfo defaults create_version to the
# interpreter's DEFAULT_VERSION, which varies by builder. 20 = ZIP 2.0, the
# level deflate requires without ZIP64.
_ZIP_CREATE_VERSION = 20


def _unsafe_member_name(name: str) -> bool:
    """Absolute, drive-relative, or ``..``-escaping archive member names.

    Not ``PurePosixPath``: its normalization would hide the actual name. A
    ``..`` component is refused anywhere, even ``pkg/../pkg/file``:
    setuptools never emits one, and extractors disagree on whether it escapes.
    """
    if not name or "\x00" in name:
        return True
    if name[0] in "/\\" or (len(name) > 1 and name[1] == ":"):
        return True
    return any(part == ".." for part in name.split("/"))


def _replace_atomically(path: Path, write: Callable[[Path], None]) -> None:
    """Write the rewritten archive to a sibling temp file, then put it at *path*.

    mkstemp: a predictable "<name>.norm" symlink would be followed and its
    target truncated.

    _FILE_MODE is set before replacement, so neither archive keeps mkstemp's
    0600 or the caller's umask (the buildinfo records umask 022).
    """
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".norm")
    os.close(fd)
    tmp = Path(tmp_name)
    # Unlink only on failure: after a successful replace the temp name is
    # gone, and unlinking it could remove a peer's newly created file that
    # reused the same path.
    published = False
    try:
        write(tmp)
        Path(tmp).chmod(_FILE_MODE)
        tmp.replace(path)
        published = True
    finally:
        if not published:
            tmp.unlink(missing_ok=True)


def normalize(path: Path, epoch: int) -> None:
    """Rewrite the sdist at *path* with deterministic tar and gzip metadata."""
    with tarfile.open(path, "r:gz") as src:
        entries: list[tuple[tarfile.TarInfo, bytes | None]] = []
        # Archive order: no gzip rewind for payloads.
        for member in src:
            fileobj = src.extractfile(member) if member.isfile() else None
            data = None
            if fileobj is not None:
                with fileobj:
                    data = fileobj.read()
            entries.append((member, data))
    # Refuse, as the wheel path does: duplicate names (both would survive,
    # payloads may diverge); non-regular entries (would forward the builder's
    # link target or device numbers); absolute and ``..`` names (stripping
    # would silently rename the entry).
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
            # compresslevel pinned: the gzip XFL byte records it, and the
            # stdlib default (9) may change.
            gzip.GzipFile(
                filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=_ZIP_COMPRESS_LEVEL
            ) as gz,
            tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as dst,
        ):
            for member, data in entries:
                member.mtime = epoch
                member.uid = member.gid = 0
                member.uname = member.gname = ""
                # Keep Git's executable bit (_EXEC_MODE) so script entry points
                # stay executable; other regular files become _FILE_MODE.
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

    Duplicate names are refused: ``src.read(name)`` returns the last entry,
    so both would silently get that payload. As on the sdist path, absolute,
    backslash-separated, or ``..`` names and non-regular Unix entries (link,
    device) are refused; ``\\`` is a directory boundary to Windows
    extractors though POSIX sees one flat name.
    """
    entries: list[tuple[str, bytes, int]] = []
    with zipfile.ZipFile(path) as src:
        seen: set[str] = set()
        for info in src.infolist():
            name = info.filename
            full_mode = info.external_attr >> 16
            source_mode = full_mode & 0o7777
            # Only Unix-created entries encode a file type; others are regular files.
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
            # Explicit empty EOCD comment: a builder-set ZipFile.comment
            # would otherwise survive a rewrite that only resets per-entry
            # fields, and two hosts with different comments would disagree.
            dst.comment = b""
            for name, data, source_mode in entries:
                is_dir = name.endswith("/")
                info = zipfile.ZipInfo(filename=name, date_time=date_time)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = _ZIP_CREATE_UNIX
                info.create_version = _ZIP_CREATE_VERSION
                info.extract_version = _ZIP_CREATE_VERSION
                # Explicit, not ZipInfo's 0/empty defaults: this decides shipped bytes.
                info.volume = 0
                info.internal_attr = 0
                info.flag_bits = 0
                info.extra = b""
                info.comment = b""
                kind = stat.S_IFDIR if is_dir else stat.S_IFREG
                # Sdist rule: keep the executable bit, drop umask-derived bits.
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
    # ASCII digits in datetime range only, the same bound as
    # check_env_source_date_epoch in config/env.py and tools/generate_sbom.py:
    # ``isdigit`` admits non-ASCII digits ``int()`` rejects, and past year 9999
    # ``time.gmtime`` overflows. The ZIP clamp still applies to in-range epochs.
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
