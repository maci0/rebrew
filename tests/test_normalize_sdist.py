"""Tests for tools/normalize_sdist.py (deterministic sdist tar metadata)."""

from __future__ import annotations

import gzip
import io
import os
import stat
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from tools.normalize_sdist import normalize

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "normalize_sdist.py"
EPOCH = 1_700_000_000


def _write_sdist(path: Path, *, mode: int, uid: int, mtime: int, reverse: bool) -> None:
    files = [("pkg-1.0/b.py", b"print('b')\n"), ("pkg-1.0/a.sh", b"#!/bin/sh\n")]
    if reverse:
        files.reverse()
    with tarfile.open(path, "w:gz") as tar:
        root = tarfile.TarInfo("pkg-1.0")
        root.type = tarfile.DIRTYPE
        root.mode, root.uid, root.mtime, root.uname = 0o700, uid, mtime, "someone"
        tar.addfile(root)
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o700 if name.endswith(".sh") else mode
            info.uid, info.gid, info.mtime, info.uname = uid, uid, mtime, "someone"
            tar.addfile(info, io.BytesIO(data))


def _run(*paths: Path, epoch: str | None = str(EPOCH)) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "SOURCE_DATE_EPOCH"}
    if epoch is not None:
        env["SOURCE_DATE_EPOCH"] = epoch
    return subprocess.run(
        [sys.executable, str(SCRIPT), *map(str, paths)],
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=False,
    )


class TestNormalizeSdist:
    def test_reads_payloads_forward_and_writes_in_chunks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        path = tmp_path / "unsorted.tar.gz"
        payload = b"source\n" * 160_000
        with tarfile.open(path, "w:gz") as archive:
            for name in ("z.c", "a.c"):
                member = tarfile.TarInfo(name)
                member.size = len(payload)
                archive.addfile(member, io.BytesIO(payload))

        original_seek = gzip.GzipFile.seek
        original_write = gzip.GzipFile.write
        backward_seeks = 0
        largest_write = 0

        def count_seek(stream: gzip.GzipFile, offset: int, whence: int = os.SEEK_SET) -> int:
            nonlocal backward_seeks
            previous = original_seek(stream, 0, os.SEEK_CUR)
            position = original_seek(stream, offset, whence)
            backward_seeks += position < previous
            return position

        def count_write(stream: gzip.GzipFile, content: bytes) -> int:
            nonlocal largest_write
            largest_write = max(largest_write, len(content))
            return original_write(stream, content)

        with monkeypatch.context() as patch:
            patch.setattr(gzip.GzipFile, "seek", count_seek)
            patch.setattr(gzip.GzipFile, "write", count_write)
            normalize(path, EPOCH)

        assert backward_seeks == 0
        assert 0 < largest_write <= 64 * 1024
        with tarfile.open(path, "r:gz") as archive:
            assert archive.getnames() == ["a.c", "z.c"]
            for member in archive:
                contents = archive.extractfile(member)
                assert contents is not None
                with contents:
                    assert contents.read() == payload

    def test_divergent_checkouts_yield_identical_bytes(self, tmp_path: Path) -> None:
        first, second = tmp_path / "one.tar.gz", tmp_path / "two.tar.gz"
        _write_sdist(first, mode=0o600, uid=1000, mtime=1, reverse=False)
        _write_sdist(second, mode=0o664, uid=501, mtime=2_000_000_000, reverse=True)
        assert first.read_bytes() != second.read_bytes()

        result = _run(first, second)

        assert result.returncode == 0, result.stderr
        assert first.read_bytes() == second.read_bytes()

    def test_metadata_normalized_and_contents_kept(self, tmp_path: Path) -> None:
        sdist = tmp_path / "pkg.tar.gz"
        _write_sdist(sdist, mode=0o600, uid=1000, mtime=1, reverse=True)

        assert _run(sdist).returncode == 0

        with tarfile.open(sdist, "r:gz") as tar:
            members = tar.getmembers()
            names = [m.name for m in members]
            assert names == ["pkg-1.0", "pkg-1.0/a.sh", "pkg-1.0/b.py"]
            modes = {m.name: m.mode for m in members}
            # a.sh entered with mode 0o700: its execute bit is the one
            # distinction Git records, so it normalizes to 0o755 while every
            # other regular file collapses to 0o644.
            assert modes == {"pkg-1.0": 0o755, "pkg-1.0/a.sh": 0o755, "pkg-1.0/b.py": 0o644}
            assert {(m.mtime, m.uid, m.gid, m.uname, m.gname) for m in members} == {
                (EPOCH, 0, 0, "", "")
            }
            payload = tar.extractfile("pkg-1.0/b.py")
            assert payload is not None
            assert payload.read() == b"print('b')\n"
        # gzip header MTIME (bytes 4..8) must be zero, not the build time.
        assert sdist.read_bytes()[4:8] == b"\0\0\0\0"
        # XFL (byte 8) records the level: 6 writes 0 (normal), matching the
        # wheel's ZIP level; the stdlib default (9) writes 2 and would change
        # bytes if it moved.
        assert sdist.read_bytes()[8] == 0

    def test_missing_epoch_fails_loud(self, tmp_path: Path) -> None:
        sdist = tmp_path / "pkg.tar.gz"
        _write_sdist(sdist, mode=0o644, uid=0, mtime=1, reverse=False)
        before = sdist.read_bytes()

        result = _run(sdist, epoch=None)

        assert result.returncode != 0
        assert "SOURCE_DATE_EPOCH" in result.stderr
        assert sdist.read_bytes() == before

    @pytest.mark.parametrize("epoch", ["253402300800", "999999999999", "9999999999999999999"])
    def test_epoch_past_9999_fails_loud(self, tmp_path: Path, epoch: str) -> None:
        """One SOURCE_DATE_EPOCH contract everywhere (config/SBOM/normalizer).

        Past-9999 epochs overflow ``time.gmtime``; accepting them here while
        config and the SBOM reject them let the same set value build one
        artifact and fail another.
        """
        sdist = tmp_path / "pkg.tar.gz"
        _write_sdist(sdist, mode=0o644, uid=0, mtime=1, reverse=False)
        before = sdist.read_bytes()

        result = _run(sdist, epoch=epoch)

        assert result.returncode != 0, epoch
        assert "0..253402300799" in result.stderr
        assert sdist.read_bytes() == before

    @pytest.mark.parametrize("member_type", [tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE])
    def test_non_regular_entry_fails_loud(self, tmp_path: Path, member_type: bytes) -> None:
        sdist = tmp_path / "pkg.tar.gz"
        with tarfile.open(sdist, "w:gz") as tar:
            member = tarfile.TarInfo("pkg/link.py")
            member.type = member_type
            member.linkname = "target.py"
            tar.addfile(member)
        before = sdist.read_bytes()

        result = _run(sdist)

        assert result.returncode != 0
        assert "unsupported sdist entry type" in result.stderr
        assert sdist.read_bytes() == before

    @pytest.mark.parametrize("name", ["/etc/passwd", "../evil.py", "pkg/../../evil.py"])
    def test_unsafe_name_fails_loud(self, tmp_path: Path, name: str) -> None:
        sdist = tmp_path / "pkg.tar.gz"
        with tarfile.open(sdist, "w:gz") as tar:
            member = tarfile.TarInfo(name)
            member.size = 2
            tar.addfile(member, io.BytesIO(b"x\n"))
        before = sdist.read_bytes()

        result = _run(sdist)

        assert result.returncode != 0
        assert "unsafe sdist entry name" in result.stderr
        assert sdist.read_bytes() == before


def _write_wheel(
    path: Path,
    *,
    mode: int,
    date: tuple[int, int, int, int, int, int],
    reverse: bool,
) -> None:
    files = [("rebrew/b.py", b"print('b')\n"), ("rebrew/a.py", b"print('a')\n")]
    if reverse:
        files.reverse()
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo(filename="rebrew/", date_time=date)
        info.external_attr = (stat.S_IFDIR | 0o700) << 16
        zf.writestr(info, b"")
        for name, data in files:
            info = zipfile.ZipInfo(filename=name, date_time=date)
            info.compress_type = zipfile.ZIP_STORED
            info.external_attr = (stat.S_IFREG | mode) << 16
            zf.writestr(info, data)


class TestNormalizeWheel:
    def test_divergent_modes_and_order_yield_identical_bytes(self, tmp_path: Path) -> None:
        first, second = tmp_path / "one.whl", tmp_path / "two.whl"
        _write_wheel(first, mode=0o644, date=(2020, 1, 2, 3, 4, 6), reverse=False)
        _write_wheel(second, mode=0o664, date=(2024, 6, 1, 12, 30, 8), reverse=True)
        assert first.read_bytes() != second.read_bytes()

        result = _run(first, second)

        assert result.returncode == 0, result.stderr
        assert first.read_bytes() == second.read_bytes()
        again = _run(first)
        assert again.returncode == 0, again.stderr
        assert first.read_bytes() == second.read_bytes()

    def test_archive_comment_cleared(self, tmp_path: Path) -> None:
        """EOCD ZipFile.comment must not survive normalize.

        A builder-set archive comment (distinct from per-entry comments)
        would make two otherwise-identical wheels disagree; the rewrite
        pins it empty alongside the per-entry fields.
        """
        commented, plain = tmp_path / "commented.whl", tmp_path / "plain.whl"
        with zipfile.ZipFile(commented, "w") as zf:
            zf.comment = b"builder-host archive comment\n"
            zf.writestr("rebrew/a.py", b"print('a')\n")
        with zipfile.ZipFile(plain, "w") as zf:
            zf.writestr("rebrew/a.py", b"print('a')\n")

        assert _run(commented, plain).returncode == 0
        with zipfile.ZipFile(commented) as zf:
            assert zf.comment == b""
        assert commented.read_bytes() == plain.read_bytes()

    def test_metadata_normalized_and_contents_kept(self, tmp_path: Path) -> None:
        wheel = tmp_path / "pkg.whl"
        _write_wheel(wheel, mode=0o600, date=(2020, 1, 2, 3, 4, 6), reverse=True)

        assert _run(wheel).returncode == 0

        with zipfile.ZipFile(wheel) as zf:
            names = zf.namelist()
            assert names == ["rebrew/", "rebrew/a.py", "rebrew/b.py"]
            modes = {(info.external_attr >> 16) & 0o777 for info in zf.infolist()}
            assert modes == {0o755, 0o644}
            assert zf.read("rebrew/b.py") == b"print('b')\n"
            dates = {info.date_time for info in zf.infolist()}
            assert dates == {(2023, 11, 14, 22, 13, 20)}

    def test_epoch_zero_clamps_to_zip_floor(self, tmp_path: Path) -> None:
        wheel = tmp_path / "pkg.whl"
        _write_wheel(wheel, mode=0o644, date=(2020, 1, 2, 3, 4, 6), reverse=False)

        assert _run(wheel, epoch="0").returncode == 0

        with zipfile.ZipFile(wheel) as zf:
            assert {info.date_time for info in zf.infolist()} == {(1980, 1, 1, 0, 0, 0)}

    def test_odd_second_epoch_floors_to_the_zip_field_resolution(self, tmp_path: Path) -> None:
        wheel = tmp_path / "pkg.whl"
        _write_wheel(wheel, mode=0o644, date=(2020, 1, 2, 3, 4, 6), reverse=False)

        assert _run(wheel, epoch=str(EPOCH + 1)).returncode == 0

        # DOS time stores even seconds, so the sdist's odd second becomes the
        # even second below it, read back verbatim.
        with zipfile.ZipFile(wheel) as zf:
            assert {info.date_time for info in zf.infolist()} == {(2023, 11, 14, 22, 13, 20)}

    def test_far_future_epoch_clamps_to_the_zip_ceiling(self, tmp_path: Path) -> None:
        wheel = tmp_path / "pkg.whl"
        _write_wheel(wheel, mode=0o644, date=(2020, 1, 2, 3, 4, 6), reverse=False)

        # 2108-01-01: in-range for the SOURCE_DATE_EPOCH contract (<= 9999)
        # but past the DOS-time ceiling, so the ZIP clamp still applies.
        # (Epochs past 9999 fail loud at the parse; see
        # TestNormalizeSdist.test_epoch_past_9999_fails_loud.)
        assert _run(wheel, epoch="4354819200").returncode == 0

        with zipfile.ZipFile(wheel) as zf:
            assert {info.date_time for info in zf.infolist()} == {(2107, 12, 31, 23, 59, 58)}

    def test_missing_epoch_fails_loud(self, tmp_path: Path) -> None:
        wheel = tmp_path / "pkg.whl"
        _write_wheel(wheel, mode=0o644, date=(2020, 1, 2, 3, 4, 6), reverse=False)
        before = wheel.read_bytes()

        result = _run(wheel, epoch=None)

        assert result.returncode != 0
        assert "SOURCE_DATE_EPOCH" in result.stderr
        assert wheel.read_bytes() == before

    def test_duplicate_wheel_entry_fails_loud(self, tmp_path: Path) -> None:
        wheel = tmp_path / "dup.whl"
        with zipfile.ZipFile(wheel, "w") as zf:
            zf.writestr("pkg/a.py", b"one\n")
            zf.writestr("pkg/a.py", b"two\n")
        before = wheel.read_bytes()

        result = _run(wheel)

        assert result.returncode != 0
        assert "duplicate wheel entry" in result.stderr
        assert wheel.read_bytes() == before

    def test_unknown_suffix_fails_loud(self, tmp_path: Path) -> None:
        other = tmp_path / "pkg.zip"
        other.write_bytes(b"not a wheel")

        result = _run(other)

        assert result.returncode != 0
        assert "expected a .tar.gz sdist or a .whl" in result.stderr


def test_wheel_non_regular_entry_fails_loud(tmp_path: Path) -> None:
    wheel = tmp_path / "pkg.whl"
    with zipfile.ZipFile(wheel, "w") as zf:
        info = zipfile.ZipInfo(filename="pkg/link.py", date_time=(2020, 1, 2, 3, 4, 6))
        info.create_system = 3
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, b"target.py")
    before = wheel.read_bytes()

    result = _run(wheel)

    assert result.returncode != 0
    assert "unsupported wheel entry type" in result.stderr
    assert wheel.read_bytes() == before


@pytest.mark.parametrize("name", ["/etc/passwd", "../evil.py", "pkg/../../evil.py", "pkg\\evil.py"])
def test_wheel_unsafe_name_fails_loud(tmp_path: Path, name: str) -> None:
    wheel = tmp_path / "pkg.whl"
    with zipfile.ZipFile(wheel, "w") as zf:
        zf.writestr(name, b"x\n")
    before = wheel.read_bytes()

    result = _run(wheel)

    assert result.returncode != 0
    assert "unsafe wheel entry name" in result.stderr
    assert wheel.read_bytes() == before


def test_wheel_directory_mode_without_slash_is_rewritten_as_directory(
    tmp_path: Path,
) -> None:
    wheel = tmp_path / "pkg.whl"
    with zipfile.ZipFile(wheel, "w") as zf:
        info = zipfile.ZipInfo(filename="pkg/sub", date_time=(2020, 1, 2, 3, 4, 6))
        info.create_system = 3
        info.external_attr = (stat.S_IFDIR | 0o755) << 16
        zf.writestr(info, b"")
        zf.writestr("pkg/sub/f.py", b"x\n")

    assert _run(wheel).returncode == 0

    with zipfile.ZipFile(wheel) as zf:
        infos = {info.filename: info for info in zf.infolist()}
        assert infos["pkg/sub/"].is_dir()
        assert (infos["pkg/sub/"].external_attr >> 16) == stat.S_IFDIR | 0o755


class TestArchiveOnDiskMode:
    """The rewritten archive itself, not just the modes recorded inside it.

    Both normalizers write through a sibling mkstemp file and rename it over
    the artifact.  mkstemp creates 0600 and the rename carries that onto the
    result, so the wheel used to ship 0600 while the sdist followed the
    caller's umask, contradicting the umask 022 ``make build`` pins and the
    umask=022 line in dist/rebrew.buildinfo.
    """

    @staticmethod
    def _mode(path: Path) -> int:
        return stat.S_IMODE(path.stat().st_mode)

    def test_non_unix_creator_entry_normalizes_to_same_bytes(self, tmp_path: Path) -> None:
        """A wheel built with create_system 0 carries no Unix mode bits.

        The normalizer rewrites every entry as Unix (create_system 3) so the
        bytes do not depend on the builder host; the creator/extract
        versions must be pinned too, or a non-Unix entry reads back at a
        different version than the Unix one the same source produced.
        """
        unix_wheel, dos_wheel = tmp_path / "unix.whl", tmp_path / "dos.whl"
        for wheel, create_system in ((unix_wheel, 3), (dos_wheel, 0)):
            with zipfile.ZipFile(wheel, "w") as zf:
                info = zipfile.ZipInfo(filename="rebrew/a.py", date_time=(2020, 1, 2, 3, 4, 6))
                info.create_system = create_system
                info.create_version = 45
                info.extract_version = 45
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                zf.writestr(info, b"print('a')\n")

        assert _run(unix_wheel, dos_wheel).returncode == 0
        assert unix_wheel.read_bytes() == dos_wheel.read_bytes()

    def test_wheel_is_readable_after_normalize(self, tmp_path: Path) -> None:
        wheel = tmp_path / "pkg.whl"
        _write_wheel(wheel, mode=0o644, date=(2020, 1, 2, 3, 4, 6), reverse=False)

        assert _run(wheel).returncode == 0

        assert self._mode(wheel) == 0o644

    def test_sdist_is_readable_after_normalize(self, tmp_path: Path) -> None:
        sdist = tmp_path / "pkg.tar.gz"
        _write_sdist(sdist, mode=0o644, uid=0, mtime=1, reverse=False)

        assert _run(sdist).returncode == 0

        assert self._mode(sdist) == 0o644


class TestMissingArtifact:
    def test_missing_artifact_fails_loud(self, tmp_path: Path) -> None:
        result = _run(tmp_path / "missing.tar.gz")

        assert result.returncode != 0
        assert "artifact not found" in result.stderr
