"""The compiler an ELF file names in ``.comment``, and what Detect It Easy says against it."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from rebrew.toolchain_detect import compatible_profiles, detect_toolchain
from rebrew.toolchain_detect.ident import elf_idents

UBUNTU = b"GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"


def _elf(comment: bytes | None, *, wide: bool = True, end: str = "<", extra: bytes = b"") -> bytes:
    """An ELF file of a header, *extra*, ``.comment``, the section names and their table."""
    header = 64 if wide else 52
    labels = b"\0.comment\0.shstrtab\0"
    body = comment or b""
    at = header + len(extra)
    table = at + len(body) + len(labels)
    parts = [(0, 0, 0)]
    if comment is not None:
        parts.append((1, at, len(body)))
    parts.append((10, at + len(body), len(labels)))
    ident = b"\x7fELF" + bytes([2 if wide else 1, 1 if end == "<" else 2, 1]) + bytes(9)
    word = "Q" if wide else "I"
    head = struct.pack(
        f"{end}HHI3{word}I6H",
        3,
        62 if wide else 8,
        1,
        0,
        0,
        table,
        0,
        header,
        0,
        0,
        64 if wide else 40,
        len(parts),
        len(parts) - 1,
    )
    rows = b"".join(
        struct.pack(f"{end}2I4{word}2I2{word}", name, 1, 0, 0, offset, size, 0, 0, 1, 0)
        for name, offset, size in parts
    )
    return ident + head + extra + body + labels + rows


def _die(monkeypatch: pytest.MonkeyPatch, *versions: tuple[str, str]) -> None:
    values = [
        {"type": "compiler", "name": n, "version": v, "string": f"Compiler: {n} ({v})"}
        for n, v in versions
    ]
    monkeypatch.setattr("rebrew.toolchain_detect.find_diec", lambda: Path("diec"))
    monkeypatch.setattr("rebrew.toolchain_detect.run_diec", lambda *a, **k: [{"values": values}])


class TestElfIdents:
    @pytest.mark.parametrize("wide", [True, False])
    @pytest.mark.parametrize("end", ["<", ">"])
    def test_every_class_and_byte_order(self, wide: bool, end: str) -> None:
        raw = _elf(b"\0" + UBUNTU + b"\0" + UBUNTU + b"\0", wide=wide, end=end)
        assert elf_idents(raw) == [UBUNTU.decode()]

    def test_only_printable_ascii(self) -> None:
        assert elf_idents(_elf("GCC: (Größe) 9.1.0\0".encode() + b"GCC: (\x1b[31m) 9.1.0\0")) == []

    def test_a_cut_file_has_none(self) -> None:
        raw = _elf(UBUNTU + b"\0")
        for size in range(len(raw)):
            assert elf_idents(raw[:size]) in ([], [UBUNTU.decode()])
        assert elf_idents(b"MZ" + raw) == []

    @pytest.mark.parametrize("wide", [True, False])
    def test_offsets_past_the_file_are_no_error(self, wide: bool) -> None:
        raw = bytearray(_elf(UBUNTU + b"\0", wide=wide))
        at, word = (40, 8) if wide else (32, 4)
        table = int.from_bytes(raw[at : at + word], "little")
        raw[at : at + word] = b"\xff" * word
        assert elf_idents(bytes(raw)) == []
        raw[at : at + word] = table.to_bytes(word, "little")
        # Name, offset and size of the .comment row.
        entry = table + (64 if wide else 40)
        for field, size in ((0, 4), (24 if wide else 16, word)):
            broken = bytearray(raw)
            broken[entry + field : entry + field + size] = b"\xff" * size
            assert elf_idents(bytes(broken)) == []

    def test_a_long_section_is_read_in_part(self) -> None:
        many = b"".join(b"GCC: (GNU) 9.%d.0\0" % n for n in range(9000))
        idents = elf_idents(_elf(many))
        assert idents[0] == "GCC: (GNU) 9.0.0"
        assert len(idents) < 4000
        assert elf_idents(_elf(b"GCC: (" + b")" * 60000 + b"\0" + UBUNTU)) == [UBUNTU.decode()]


class TestDetectWithComment:
    @pytest.mark.parametrize(
        ("comment", "family", "hint", "confidence", "evidence"),
        [
            (
                UBUNTU,
                "gcc",
                "GCC 13.3.0",
                "high",
                [".comment: GCC (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0"],
            ),
            (b"GCC: (GNU) 13.2.0", "gcc", "GCC 13.2.0", "high", [".comment: GCC 13.2.0"]),
            (
                b"GCC: (GNU) 13.2.0\0rustc version 1.75.0 (82e1608df 2023-12-21)\0",
                "gcc",
                "GCC 13.2.0",
                "medium",
                [".comment: GCC 13.2.0", ".comment: rustc version 1.75.0 (82e1608df 2023-12-21)"],
            ),
            (
                b"GCC: (GNU) 4.8.5 20150623 (Red Hat 4.8.5-44)",
                "gcc",
                "GCC 4.8.5",
                "high",
                [".comment: GCC 4.8.5 20150623 (Red Hat 4.8.5-44)"],
            ),
            (
                b"GCC: (GNU) 9.4.0\0GCC: (GNU) 13.2.0\0",
                "gcc",
                "GCC 13.2.0",
                "medium",
                [".comment: GCC 9.4.0", ".comment: GCC 13.2.0"],
            ),
            (
                UBUNTU + b"\0Ubuntu clang version 18.1.3 (1ubuntu1)\0Linker: Ubuntu LLD 18.1.3\0",
                "clang",
                "Clang 18.1.3",
                "medium",
                [
                    ".comment: GCC (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0",
                    ".comment: Ubuntu clang version 18.1.3 (1ubuntu1)",
                    ".comment: Linker: Ubuntu LLD 18.1.3",
                ],
            ),
        ],
    )
    def test_the_file_names_its_compiler(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        comment: bytes,
        family: str,
        hint: str,
        confidence: str,
        evidence: list[str],
    ) -> None:
        """Detect It Easy called a GCC 13 program with C++ symbols "TinyCC (0.9.27)" and "GCC (3.X)"."""
        _die(monkeypatch, ("TinyCC", "0.9.27"), ("GCC", "3.X"))
        elf = tmp_path / "router.elf"
        elf.write_bytes(_elf(comment, extra=b"GLIBCXX_3.4.29\0"))
        info = detect_toolchain(elf)
        assert (info.family, info.version_hint, info.confidence) == (family, hint, confidence)
        assert info.detected_by == "comment"
        assert info.evidence[: len(evidence)] == evidence
        assert not any("Detect It Easy" in text for text in info.evidence)

    @pytest.mark.parametrize(
        "comment", [None, b"", "GCC: (Größe) 9.1.0".encode(), b"Linker: LLD 18.1.3"]
    )
    def test_without_a_name_detect_it_easy_decides(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, comment: bytes | None
    ) -> None:
        _die(monkeypatch, ("GCC", "3.X"))
        elf = tmp_path / "old.elf"
        elf.write_bytes(_elf(comment, extra=b"GLIBCXX_3.4.20\0GCC_3.0\0"))
        info = detect_toolchain(elf)
        assert (info.family, info.version_hint, info.detected_by) == ("gcc", "GCC 3.x", "die")

    @pytest.mark.parametrize("name", [b"_ZNSt7__cxx1112basic_stringIcE", b"GLIBCXX_3.4.21\0"])
    @pytest.mark.parametrize("version", ["3.X", "(Debian 4.9.2-10) 4.9.2"])
    def test_symbols_of_gcc_5_beat_an_older_version(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, name: bytes, version: str
    ) -> None:
        _die(monkeypatch, ("TinyCC", "0.9.27"), ("GCC", version))
        elf = tmp_path / "stripped.elf"
        elf.write_bytes(_elf(None, extra=name))
        info = detect_toolchain(elf)
        assert (info.family, info.version_hint) == ("gcc", "GCC 5 or later")
        assert info.evidence[0] == "libstdc++ names of GCC 5 or later"
        assert not any("TinyCC" in text or "4.9" in text for text in info.evidence)

    def test_a_newer_version_stays(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        _die(monkeypatch, ("GCC", "12.2.0"))
        elf = tmp_path / "stripped.elf"
        elf.write_bytes(_elf(None, extra=b"__cxx11"))
        assert detect_toolchain(elf).version_hint == "GCC 12.2.0"

    def test_clang_has_profiles_on_x86_64_only(self, tmp_path: Path) -> None:
        elf = tmp_path / "clang.elf"
        elf.write_bytes(_elf(b"clang version 18.1.8\0"))
        info = detect_toolchain(elf)
        assert (info.family, info.confidence) == ("clang", "high")
        info.arch, info.format = "x86_64", "elf"
        assert "clang-18.1.8" in (compatible_profiles(info) or ())
        info.arch = "arm64"
        assert compatible_profiles(info) is None
