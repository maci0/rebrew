"""Tests for ``rebrew.project_archive.unpack_project_archive`` bounds and formats."""

from __future__ import annotations

import io
import struct
import tarfile
import tracemalloc
import zipfile
from typing import NoReturn, cast
lazy from collections.abc import Callable
lazy from pathlib import Path

import pytest

from rebrew.project_archive import ProjectArchiveError, unpack_project_archive

_PROJECT = {"rebrew-project.toml": b"[project]\n", "src/a.c": b"int a;\n"}


def _tar(members: dict[str, bytes], mode: str = "w", fmt: int = tarfile.PAX_FORMAT) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode=mode, format=fmt) as archive:  # ty: ignore[no-matching-overload]
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _unpack(tmp_path: Path, data: bytes) -> Path:
    archive = tmp_path / "upload"
    archive.write_bytes(data)
    into = tmp_path / "into"
    into.mkdir()
    root, skipped = unpack_project_archive(archive, into)
    assert skipped == 0
    return root


class TestFormats:
    @pytest.mark.parametrize("mode", ["w", "w:gz", "w:bz2", "w:xz", "w:zst"])
    def test_tar_compressions_unpack(self, tmp_path: Path, mode: str) -> None:
        root = _unpack(tmp_path, _tar(_PROJECT, mode))
        assert root == tmp_path / "into"
        assert (root / "src" / "a.c").read_bytes() == b"int a;\n"

    def test_files_larger_than_the_header_allowance_unpack(self, tmp_path: Path) -> None:
        files = {
            f"src/{size}.bin": bytes(range(256)) * (size // 256) for size in (0, 512, 300 << 10)
        }
        files |= {"src/odd.bin": b"x" * 511, "src/one.bin": b"y"}
        root = _unpack(tmp_path, _tar({**_PROJECT, **files}, "w:gz"))
        for name, data in files.items():
            assert (root / name).read_bytes() == data

    def test_engine_state_is_counted_and_not_written(self, tmp_path: Path) -> None:
        archive = tmp_path / "upload"
        archive.write_bytes(
            _tar({**_PROJECT, ".rebrew/verify_cache.toml": b"x", "src/.rebrew/y.json": b"y"})
        )
        into = tmp_path / "into"
        into.mkdir()
        root, skipped = unpack_project_archive(archive, into)
        assert skipped == 2
        assert sorted(p.relative_to(root).as_posix() for p in root.rglob("*")) == [
            "rebrew-project.toml",
            "src",
            "src/a.c",
        ]

    @pytest.mark.parametrize("mode", ["w", "w:gz"])
    def test_large_engine_state_is_skipped_not_refused(self, tmp_path: Path, mode: str) -> None:
        """A tar member under .rebrew larger than the header allowance (a compile cache) is
        read past, not refused as an oversized header."""
        archive = tmp_path / "upload"
        cache = bytes(range(256)) * ((200 << 10) // 256)
        archive.write_bytes(_tar({".rebrew/compile_cache.bin": cache, **_PROJECT}, mode))
        into = tmp_path / "into"
        into.mkdir()
        root, skipped = unpack_project_archive(archive, into)
        assert skipped == 1
        assert (root / "src" / "a.c").read_bytes() == b"int a;\n"
        assert not (root / ".rebrew").exists()

    def test_skipped_engine_state_counts_toward_the_byte_bound(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.project_archive as project_archive

        monkeypatch.setattr(project_archive, "ARCHIVE_MAX_BYTES", 100 << 10)
        archive = tmp_path / "upload"
        archive.write_bytes(_tar({".rebrew/cache.bin": b"x" * (200 << 10), **_PROJECT}, "w:gz"))
        into = tmp_path / "into"
        into.mkdir()
        with pytest.raises(ProjectArchiveError, match="unpacks to more than"):
            unpack_project_archive(archive, into)

    def test_zip_unpacks(self, tmp_path: Path) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in _PROJECT.items():
                archive.writestr(name, data)
        root = _unpack(tmp_path, buffer.getvalue())
        assert (root / "rebrew-project.toml").read_bytes() == b"[project]\n"

    def test_neither_tar_nor_zip_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(ProjectArchiveError, match="neither a tar nor a zip"):
            _unpack(tmp_path, b"not an archive" * 100)


class TestHeaderBound:
    @pytest.mark.parametrize("fmt", [tarfile.GNU_FORMAT, tarfile.PAX_FORMAT], ids=["gnu", "pax"])
    def test_huge_name_header_is_refused_without_buffering_it(
        self, tmp_path: Path, fmt: int
    ) -> None:
        # A 4 MiB name compresses to a few KiB; tarfile reads a name header whole.
        # It comes first so the trace holds no earlier member's copy buffer.
        name_bytes = 4 << 20
        data = _tar({"a" * name_bytes: b"", **_PROJECT}, "w:gz", fmt)
        assert len(data) < 64 << 10
        # Resolve the module's lazy imports first so the trace sees only the unpack.
        (tmp_path / "warm").mkdir()
        _unpack(tmp_path / "warm", _tar(_PROJECT, "w:gz", fmt))
        tracemalloc.start()
        try:
            with pytest.raises(ProjectArchiveError, match="header"):
                _unpack(tmp_path, data)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak < name_bytes // 4


#: ZIP end of central directory record (APPNOTE 4.3.16), zip64 record (4.3.14) and
#: locator (4.3.15), written here to craft archives zipfile does not write on its own.
_END = struct.Struct("<4s4H2LH")
_ZIP64_RECORD = struct.Struct("<4sQ2H2L4Q")
_ZIP64_LOCATOR = struct.Struct("<4sLQL")


def _zip(members: dict[str, bytes], comment: bytes = b"") -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
        archive.comment = comment
    return buffer.getvalue()


def _split_end(data: bytes) -> tuple[bytes, bytes, int]:
    """``(everything before the central directory, the directory, its entry count)``."""
    _sig, _d, _s, _n, count, size, offset, _c = _END.unpack_from(data, len(data) - _END.size)
    return data[:offset], data[offset : offset + size], count


def _with_records(records: int, claimed: int) -> tuple[bytes, int]:
    """One member whose central record repeats *records* times; the end record claims *claimed*."""
    head, central, _count = _split_end(_zip({"a": b""}))
    end = _END.pack(b"PK\x05\x06", 0, 0, claimed, claimed, len(central) * records, len(head), 0)
    return head + central * records + end, len(central) * records


def _as_zip64(data: bytes) -> bytes:
    """*data* ended by a zip64 record and locator, its end record fields all 0xFFFF / 0xFFFFFFFF."""
    head, central, count = _split_end(data)
    record_at = len(head) + len(central)
    record = _ZIP64_RECORD.pack(
        b"PK\x06\x06", _ZIP64_RECORD.size - 12, 45, 45, 0, 0, count, count, len(central), len(head)
    )
    locator = _ZIP64_LOCATOR.pack(b"PK\x06\x07", 0, record_at, 1)
    end = _END.pack(b"PK\x05\x06", *[0xFFFF] * 4, 0xFFFFFFFF, 0xFFFFFFFF, 0)
    return head + central + record + locator + end


def _signature_in_entry_counts(data: bytes) -> bytes:
    """*data* with its end record's two entry counts spelling the end signature, which then
    starts 8 bytes into the record: zipfile takes the record from the last 22 bytes first,
    and reads members without the counts."""
    head, central, _count = _split_end(data)
    counts = struct.unpack("<2H", b"PK\x05\x06")
    end = _END.pack(b"PK\x05\x06", 0, 0, *counts, len(central), len(head), 0)
    return head + central + end


_PREPENDED = b"#!/bin/sh\nexit 0\n" * 40

#: Archives zipfile reads: each must unpack, and its records count as zipfile lists them.
_VALID_ZIPS: dict[str, Callable[[], bytes]] = {
    "plain": lambda: _zip(_PROJECT),
    "comment": lambda: _zip(_PROJECT, b"a trailing archive comment\n" * 1000),
    "prepended": lambda: _PREPENDED + _zip(_PROJECT),
    "zip64": lambda: _as_zip64(_zip(_PROJECT)),
    "zip64-prepended": lambda: _PREPENDED + _as_zip64(_zip(_PROJECT)),
    "signature-in-end-record": lambda: _signature_in_entry_counts(_zip(_PROJECT)),
}


class TestEntryBound:
    def test_zip_with_too_many_records_is_refused_before_they_are_parsed(
        self, tmp_path: Path
    ) -> None:
        """40,000 central records naming one local header: refused for its entry count
        without a ZipInfo per record, which zipfile builds before any member is read
        (D-engines10-1002)."""
        crafted, central_bytes = _with_records(40_000, 40_000)
        (tmp_path / "warm").mkdir()
        _unpack(tmp_path / "warm", _tar(_PROJECT))
        tracemalloc.start()
        try:
            with pytest.raises(ProjectArchiveError, match="more than 32768 entries"):
                _unpack(tmp_path, crafted)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert peak < 4 * central_bytes

    def test_a_forged_entry_count_does_not_pass(self, tmp_path: Path) -> None:
        crafted, _ = _with_records(40_000, 1)
        with pytest.raises(ProjectArchiveError, match="more than 32768 entries"):
            _unpack(tmp_path, crafted)

    @pytest.mark.parametrize("variant", list(_VALID_ZIPS))
    def test_the_walk_counts_what_zipfile_lists(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, variant: str
    ) -> None:
        """At a bound of zipfile's own member count the archive unpacks; one lower, it is
        refused before ``ZipFile`` is built, so the walk counted exactly that many."""
        import rebrew.project_archive as project_archive

        data = _VALID_ZIPS[variant]()
        listed = len(zipfile.ZipFile(io.BytesIO(data)).namelist())
        (tmp_path / "at").mkdir()
        monkeypatch.setattr(project_archive, "ARCHIVE_MAX_ENTRIES", listed)
        assert (_unpack(tmp_path / "at", data) / "src" / "a.c").read_bytes() == b"int a;\n"

        def unbuilt(*_args: object, **_kwargs: object) -> NoReturn:
            raise AssertionError("ZipFile was built before the record count was checked")

        (tmp_path / "below").mkdir()
        monkeypatch.setattr(project_archive, "ARCHIVE_MAX_ENTRIES", listed - 1)
        monkeypatch.setattr(zipfile, "ZipFile", unbuilt)
        with pytest.raises(ProjectArchiveError, match=f"more than {listed - 1} entries"):
            _unpack(tmp_path / "below", data)


class TestReaderLifecycle:
    def test_tar_readers_close_as_iteration_advances(self, tmp_path: Path) -> None:
        from rebrew.project_archive import _close_reader_on_advance, _members

        archive = tmp_path / "upload.tar"
        archive.write_bytes(_tar({f"f{i}.txt": b"x" * 8 for i in range(3)}))
        readers: list[io.RawIOBase] = []
        for _name, _is_dir, _size, reader, _refusal in _close_reader_on_advance(_members(archive)):
            if reader is not None:
                reader.read()
                readers.append(cast("io.RawIOBase", reader))
        assert [reader.closed for reader in readers] == [True, True, True]

    def test_tar_reader_closes_when_iteration_stops_early(self, tmp_path: Path) -> None:
        from rebrew.project_archive import _close_reader_on_advance, _members

        archive = tmp_path / "upload.tar"
        archive.write_bytes(_tar({f"f{i}.txt": b"x" * 8 for i in range(3)}))
        members = _close_reader_on_advance(_members(archive))
        first = next(members)
        second = next(members)
        assert first[3] is not None and first[3].closed
        assert second[3] is not None and not second[3].closed
        members.close()
        assert second[3].closed


class TestNameBound:
    @pytest.mark.parametrize(
        "name",
        [
            "x" * 256,
            "é" * 128,  # 128 characters, 256 UTF-8 bytes
            "/".join(["d" * 200] * 6),
        ],
    )
    def test_overlong_name_is_refused(self, tmp_path: Path, name: str) -> None:
        with pytest.raises(ProjectArchiveError, match="longer than"):
            _unpack(tmp_path, _tar({**_PROJECT, name: b"x"}))

    def test_name_at_the_part_bound_unpacks(self, tmp_path: Path) -> None:
        root = _unpack(tmp_path, _tar({**_PROJECT, "x" * 255: b"x"}))
        assert (root / ("x" * 255)).read_bytes() == b"x"


class TestMemberNameDisplayCut:
    def test_refusal_name_cut_does_not_split_a_combining_sequence(self, tmp_path: Path) -> None:
        """The 200-code-point display cut in a refusal must back off before
        a combining mark: ``e`` + U+0301 at the boundary is one cluster,
        and a bare ``e`` in the quoted name is mis-rendered text."""
        name = "a" * 199 + "e\u0301" + "../../evil"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(name, b"x")
            archive.writestr("rebrew-project.toml", b"[project]\n")
        archive = tmp_path / "upload"
        archive.write_bytes(buffer.getvalue())
        into = tmp_path / "into"
        into.mkdir()
        with pytest.raises(ProjectArchiveError) as excinfo:
            unpack_project_archive(archive, into)
        shown = str(excinfo.value)
        assert "e\u0301" not in shown
        assert shown.rstrip("'").split("'")[1].endswith("a")
