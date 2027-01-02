"""Tests for the ``ar`` member walk in ``rebrew.formats.archives``."""

from __future__ import annotations

from typing import Any, override
lazy from pathlib import Path

import pytest

from rebrew.formats.archives import (
    _resolve_member_name,
    parse_archive,
    parse_archive_bytes,
    stock_lib_valid,
)


def _member(name: bytes, body: bytes, size: bytes | None = None) -> bytes:
    """One ar member: 60-byte header, body, and the odd-length pad byte."""
    field = size if size is not None else str(len(body)).encode()
    header = (
        name.ljust(16, b" ")
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + field.ljust(10, b" ")
        + b"`\n"
    )
    return header + body + (b"\n" if len(body) % 2 else b"")


class TestParseArchiveBytes:
    @pytest.mark.parametrize("size", [b"4x", b"-4", b"1_0", b"+10"])
    def test_bad_member_size_refuses_the_archive(self, size: bytes, tmp_path: Path) -> None:
        data = (
            b"!<arch>\n"
            + _member(b"a.obj/", b"aaaa")
            + _member(b"b.obj/", b"bbbb", size)
            + _member(b"c.obj/", b"cccc")
        )
        with pytest.raises(ValueError, match="member size"):
            list(parse_archive_bytes(data, "bad.lib"))
        lib = tmp_path / "bad.lib"
        lib.write_bytes(data)
        assert not stock_lib_valid(lib)

    def test_truncated_header_refuses_the_archive(self) -> None:
        data = b"!<arch>\n" + _member(b"a.obj/", b"aaaa") + _member(b"b.obj/", b"bb")[:30]
        with pytest.raises(ValueError, match="truncated archive member header"):
            list(parse_archive_bytes(data, "short.lib"))

    def test_special_members_are_skipped(self) -> None:
        data = (
            b"!<arch>\n"
            + _member(b"/", b"\0\0\0\0")
            + _member(b"/SYM64/", b"\0" * 8)
            + _member(b"//", b"long_object_name.obj/\n")
            + _member(b"a.obj/", b"aaaa")
            + _member(b"/0", b"bbbb")
        )
        assert list(parse_archive_bytes(data, "gnu.a")) == [
            ("a.obj", b"aaaa"),
            ("long_object_name.obj", b"bbbb"),
        ]

    def test_filter_checks_names_without_copying_unselected_bodies(self) -> None:
        class ArchiveWithUnselectedPayload(bytes):
            @override
            def __getitem__(self, key: Any) -> Any:
                assert key != slice(68, 72)
                return super().__getitem__(key)

        data = ArchiveWithUnselectedPayload(
            b"!<arch>\n" + _member(b"skip.o/", b"skip") + _member(b"keep.o/", b"keep")
        )
        assert list(
            parse_archive_bytes(data, "fixture.a", member_filter={"keep.o"}.__contains__)
        ) == [("keep.o", b"keep")]

    def test_prefix_filter_stops_at_the_member_body_boundary(self) -> None:
        data = (
            b"!<arch>\n"
            + _member(b"short.o/", b"a")
            + _member(b"match.o/", b"a\nmatch")
            + _member(b"ignored.o/", b"a\nother")
        )
        assert list(parse_archive_bytes(data, "fixture.a", member_prefixes=(b"a\n",))) == [
            ("match.o", b"a\nmatch"),
            ("ignored.o", b"a\nother"),
        ]
        assert list(
            parse_archive_bytes(
                data,
                "fixture.a",
                member_filter={"match.o", "short.o"}.__contains__,
                member_prefixes=(b"a\n",),
            )
        ) == [("match.o", b"a\nmatch")]

    def test_filter_still_checks_unselected_member_bounds(self) -> None:
        data = b"!<arch>\n" + _member(b"skip.o/", b"short", size=b"20")
        with pytest.raises(ValueError, match="truncated archive member"):
            list(parse_archive_bytes(data, "fixture.a", member_filter=lambda _name: False))

    def test_odd_final_member_pad_is_not_a_header(self) -> None:
        data = b"!<arch>\n" + _member(b"a.obj/", b"abc")
        assert list(parse_archive_bytes(data, "odd.lib")) == [("a.obj", b"abc")]


class TestParseArchiveClose:
    def test_close_releases_file_and_mmap(self, tmp_path: Path) -> None:
        """``close()`` on a partially consumed generator frees its handles at once.

        The fd count drops to baseline without waiting for GC, which is the
        consumer contract the library/data callers now rely on.
        """
        import gc
        import os

        lib = tmp_path / "t.lib"
        lib.write_bytes(b"!<arch>\n" + _member(b"a.obj/", b"aaaa") + _member(b"b.obj/", b"bbbb"))
        proc_fd = Path(f"/proc/{os.getpid()}/fd")
        before = len(list(proc_fd.iterdir())) if proc_fd.is_dir() else 0
        members = parse_archive(str(lib))
        assert next(members) == ("a.obj", b"aaaa")
        members.close()
        gc.collect()
        after = len(list(proc_fd.iterdir())) if proc_fd.is_dir() else 0
        assert after <= before


class TestLongNameRefNonAsciiDigits:
    def test_superscript_and_arabic_indic_digits_are_not_references(self) -> None:
        """A decoded name field ``/²``: ``isdigit()`` is true but ``int()``
        raises a bare ValueError. Neither spelling is a long-name
        reference an ar writer emitted, so both are special members."""
        assert _resolve_member_name("/²".encode(), b"foo", "x.lib") is None
        assert _resolve_member_name("/١٢".encode(), b"0123456789ABfoo", "x.lib") is None
        assert _resolve_member_name(b"/0", b"foo.obj/\n", "x.lib") == "foo.obj"


class TestOmfArchive:
    def test_inspect_and_match_member_with_fixup(self, tmp_path: Path) -> None:
        from rebrew.compare.coff_reloc import relocation_binding_evidence
        from rebrew.library.inspect import inspect_archive
        from rebrew.library.match import index_library
        from rebrew.matcher.parsers import parse_obj_symbol_and_relocs

        def _record(kind: int, body: bytes) -> bytes:
            raw = bytes([kind]) + (len(body) + 1).to_bytes(2, "little") + body
            return raw + bytes([-sum(raw) & 0xFF])

        code = b"\xe8\x00\x00\x00\x00\xe8\x00\x00\x00\x00\xc3"
        module = b"".join(
            [
                _record(0x80, b"\x05demo1"),
                _record(0x88, b"\x00\x00" + b"comment" * 40),
                _record(0x96, b"\x04TEXT\x04CODE"),
                _record(0x98, b"\x21\x0b\x00\x01\x02\x00"),
                _record(0x90, b"\x00\x01\x05_demo\x00\x00\x00"),
                _record(0xA0, b"\x01\x00\x00" + code),
                _record(0x8C, b"\x07_callee\x00"),
                _record(0x9D, b"\xa4\x01\x56\x01"),
                _record(0x88, b"\x00\xa0\x01\x01\x04_imp\x05x.dll\x13\x00"),
                _record(0x8A, b"\x00"),
            ]
        )
        header = b"\xf0\x0d\x00" + bytes(13)
        archive = header + module + bytes(-len(module) % 16) + b"\xf1\x00\x00"
        path = tmp_path / "borland.lib"
        path.write_bytes(archive)

        with pytest.raises(ValueError, match="OMF library unsupported"):
            list(parse_archive(str(path)))
        assert inspect_archive(path) == [
            {
                "member": "demo1",
                "kind": "omf",
                "code_symbols": ["_demo"],
                "imports": [{"symbol": "_imp", "dll": "x.dll", "import_name": None, "ordinal": 19}],
            }
        ]
        assert inspect_archive(path, wanted={"missing"}) == []
        assert inspect_archive(path, wanted={"demo1"}) == inspect_archive(path)
        import_rows = inspect_archive(path, imports_only=True)
        assert import_rows == [dict(inspect_archive(path)[0], code_symbols=[])]
        assert index_library(path)["_demo"] == [
            ("borland.lib:demo1", code, {1, 2, 3, 4, 6, 7, 8, 9})
        ]
        obj = tmp_path / "demo.obj"
        obj.write_bytes(module)
        _, _, typed = parse_obj_symbol_and_relocs(obj, "_demo")
        unresolved = relocation_binding_evidence(code, code, typed, {})
        assert [
            (row["kind"], row["symbol"], row["typed"], row["status"]) for row in unresolved
        ] == [
            ("rel32", "_callee", True, "UNRESOLVED"),
            ("rel32", "", False, "UNRESOLVED"),
        ]
        bound = relocation_binding_evidence(
            code, code, typed, {"_callee": 0x401005}, section_va=0x401000
        )
        assert bound[0]["status"] == "VALIDATED"
        with pytest.raises(ValueError, match="truncated OMF member"):
            list(parse_archive_bytes(header + module[:-2], str(path), allow_omf=True))
