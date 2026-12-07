"""Property-based fuzz tests for the untrusted project-archive unpacker.

:func:`rebrew.project_archive.unpack_project_archive` unpacks an archive an
untrusted caller uploaded (ops ``rebrew.import_archive``, by filestore key or
presigned URL): tar (plain or compressed) or zip, member by member, under
entry/byte/header/name bounds.  The contract under fuzz:

* arbitrary bytes either unpack or refuse with :class:`ProjectArchiveError`
  -- never an ``OSError``/``NotImplementedError``/``UnicodeError``/
  ``struct.error`` escaping from ``zipfile``/``tarfile``/a decompressor,
  because the ops caller maps only ``ProjectArchiveError`` to a refusal;
* an accepted archive writes only regular files and directories under
  portable relative names inside the destination: no symlinks, no absolute
  or ``..`` escapes, no member under an engine state directory, files at
  mode 0644, and the returned root holds ``rebrew-project.toml``;
* unpacking the same bytes twice yields the same root shape, the same
  skipped-engine-state count, and byte-identical trees (the
  before/after-read pair across the write boundary).

Well-formed archives are built structurally so the accept path is exercised,
multi-byte mutations (set, insert, delete, truncated, signature splice) are
applied so the parser error paths are, and arbitrary bytes are driven
through the mutated-seed strategy.  The unit vectors live in
``tests/test_project_archive.py``; the coverage-guided twin is
``tests/fuzz_project_archive.py``.
"""

from __future__ import annotations

import io
import stat
import tarfile
import tempfile
import unicodedata
import warnings
import zipfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from rebrew.ops.core import ENGINE_STATE_DIRS
from rebrew.project_archive import (
    ARCHIVE_MAX_BYTES,
    ARCHIVE_MAX_NAME_BYTES,
    ARCHIVE_MAX_NAME_PART_BYTES,
    PROJECT_CONFIG,
    ProjectArchiveError,
    unpack_project_archive,
)
from rebrew.utils import portable_path_parts

_GOOD_PART = st.text(alphabet="abcxyzABCXYZ0123456789_.-", min_size=1, max_size=10).filter(
    lambda part: portable_path_parts(part) == (part,)
)
_HOSTILE_PART = st.sampled_from(
    ["", ".", "..", "a b", "a.", "CON", "a:b", "a\\b", ".rebrew", "x" * 300]
)
_PART = st.one_of(_GOOD_PART, _GOOD_PART, _HOSTILE_PART)
_PATH = st.lists(_PART, min_size=1, max_size=3).map("/".join)
_BODY = st.binary(max_size=64)
_MEMBERS = st.lists(st.tuples(_PATH, _BODY), max_size=4)
_FORMAT = st.sampled_from(["tar", "tar.gz", "tar.bz2", "tar.xz", "zip"])

_PROJECT = {"rebrew-project.toml": b"[project]\n", "src/a.c": b"int a;\n"}


def _archive(members: list[tuple[str, bytes]], fmt: str) -> bytes:
    buffer = io.BytesIO()
    if fmt == "zip":
        with warnings.catch_warnings():  # duplicate hostile names are the point
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
                for name, data in members:
                    archive.writestr(name, data)
        return buffer.getvalue()
    with tarfile.open(fileobj=buffer, mode=f"w:{fmt[4:]}", format=tarfile.PAX_FORMAT) as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _tar_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz", format=tarfile.PAX_FORMAT) as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def _zip_bytes(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return buffer.getvalue()


#: Real committed shapes (the unit tests' two-member project), mutated by the
#: strategy below; never production traffic.
_SEEDS = (_tar_bytes(_PROJECT), _zip_bytes(_PROJECT))


def _tree(into: Path) -> dict[str, bytes | None]:
    """Every path under *into* as ``posix relpath -> bytes`` (``None`` for a directory)."""
    out: dict[str, bytes | None] = {}
    for path in into.rglob("*"):
        rel = path.relative_to(into).as_posix()
        assert not path.is_symlink(), f"symlink written: {rel}"
        out[rel] = None if path.is_dir() else path.read_bytes()
    return out


def _assert_tree_invariants(into: Path, root: Path) -> dict[str, bytes | None]:
    tree = _tree(into)
    assert (root / PROJECT_CONFIG).is_file()
    total = 0
    for rel, data in tree.items():
        parts = portable_path_parts(unicodedata.normalize("NFC", rel))
        assert parts, rel
        assert "/".join(parts) == rel
        assert not ENGINE_STATE_DIRS.intersection(parts), rel
        assert max(len(part.encode()) for part in parts) <= ARCHIVE_MAX_NAME_PART_BYTES
        assert len(rel.encode()) <= ARCHIVE_MAX_NAME_BYTES
        if data is not None:
            total += len(data)
            assert stat.S_IMODE((into / rel).stat().st_mode) == 0o644, rel
    assert total <= ARCHIVE_MAX_BYTES
    return tree


def _unpack(data: bytes) -> tuple[Path, int, dict[str, bytes | None]] | None:
    """Unpack into a fresh tree; ``None`` on the one sanctioned refusal."""
    with tempfile.TemporaryDirectory(prefix="project-archive-fuzz-") as tmp:
        base = Path(tmp)
        archive = base / "upload"
        archive.write_bytes(data)
        into = base / "into"
        into.mkdir()
        try:
            root, skipped = unpack_project_archive(archive, into)
        except ProjectArchiveError as exc:
            assert str(exc)
            return None
        tree = _assert_tree_invariants(into, root)
        config = (root / PROJECT_CONFIG).read_bytes()
        # Pair: the same bytes unpack identically a second time.
        again_into = base / "again"
        again_into.mkdir()
        archive2 = base / "upload2"
        archive2.write_bytes(data)
        again_root, again_skipped = unpack_project_archive(archive2, again_into)
        assert again_skipped == skipped
        assert again_root.relative_to(again_into) == root.relative_to(into)
        assert _tree(again_into) == tree
        assert (again_root / PROJECT_CONFIG).read_bytes() == config
        return root, skipped, tree


class TestUntrustedArchiveBytes:
    @settings(max_examples=250, deadline=None)
    @given(data=st.binary(max_size=4096))
    def test_arbitrary_bytes_unpack_or_refuse_cleanly(self, data: bytes) -> None:
        _unpack(data)

    @settings(max_examples=250, deadline=None)
    @given(members=_MEMBERS, fmt=_FORMAT)
    def test_structured_archive_unpacks_or_refuses_cleanly(
        self, members: list[tuple[str, bytes]], fmt: str
    ) -> None:
        _unpack(_archive(members, fmt))

    @settings(max_examples=250, deadline=None)
    @given(
        members=_MEMBERS,
        fmt=_FORMAT,
        flips=st.lists(st.integers(min_value=0, max_value=255), max_size=16),
        truncate=st.booleans(),
    )
    def test_mutated_archive_unpacks_or_refuses_cleanly(
        self,
        members: list[tuple[str, bytes]],
        fmt: str,
        flips: list[int],
        truncate: bool,
    ) -> None:
        data = bytearray(_archive(members, fmt))
        for index, byte in enumerate(flips):
            if data:
                data[index % len(data)] = byte
        if truncate and data:
            data = data[: len(data) // 2]
        _unpack(bytes(data))

    @settings(max_examples=60)
    @given(st.data())
    def test_mutated_seed_unpacks_or_refuses_contained(self, data: st.DataObject) -> None:
        """Mutated seed archives either refuse as ``ProjectArchiveError`` or
        unpack contained, deterministically, with the config byte-identical."""
        seed: bytes = data.draw(st.sampled_from(_SEEDS), label="seed")
        blob = bytearray(seed)
        for _ in range(data.draw(st.integers(0, 12), label="mutations")):
            if not blob:
                break
            op = data.draw(st.integers(0, 3), label="op")
            at = data.draw(st.integers(0, len(blob) - 1), label="at")
            if op == 0:
                blob[at] = data.draw(st.integers(0, 255), label="byte")
            elif op == 1:
                blob[at:at] = bytes([data.draw(st.integers(0, 255), label="insert")]) * 4
            elif op == 2:
                del blob[at : at + 4]
            else:
                blob[at : at + 4] = b"PK\x05\x06"
        _unpack(bytes(blob))


class TestWellFormedArchives:
    @settings(max_examples=150, deadline=None)
    @given(
        extra=st.lists(
            st.tuples(_GOOD_PART.map(lambda p: f"src/{p}"), _BODY), max_size=3, unique=True
        ).filter(
            lambda rows: (
                # unpack refuses casefold-equal member names (portable paths), so
                # uniqueness must be judged folded, not exact.
                len({name.casefold() for name, _ in rows}) == len(rows)
                and all(name != "src/rebrew-project.toml" for name, _ in rows)
            )
        ),
        fmt=_FORMAT,
        prefixed=st.booleans(),
        engine=st.lists(
            st.tuples(_GOOD_PART.map(lambda p: f".rebrew/{p}"), _BODY), max_size=2, unique=True
        ).filter(lambda rows: len({name.casefold() for name, _ in rows}) == len(rows)),
    )
    def test_well_formed_archive_unpacks_byte_identically(
        self,
        extra: list[tuple[str, bytes]],
        fmt: str,
        prefixed: bool,
        engine: list[tuple[str, bytes]],
    ) -> None:
        prefix = "proj/" if prefixed else ""
        members = [(prefix + PROJECT_CONFIG, b"[project]\n")]
        members += [(prefix + name, data) for name, data in extra]
        members += [(prefix + name, data) for name, data in engine]
        result = _unpack(_archive(members, fmt))
        assert result is not None
        root, skipped, tree = result
        assert skipped == len(engine)
        assert root.name == ("proj" if prefixed else "into")
        for name, data in extra:
            assert tree[prefix + name] == data
        assert tree[prefix + PROJECT_CONFIG] == b"[project]\n"
        for name, _data in engine:
            assert prefix + name not in tree
