"""Tests for reference binary measurements from `rebrew build layout-map`.

Builds synthetic LIEF-parseable PEs with ``bin_util`` (code with two
functions, imports, an export table, a wired ``.reloc``), drives the real
Typer entry point via ``CliRunner`` under a minimal project, and checks the
JSON manifest fields plus the ``--output`` text-map package.
"""

from __future__ import annotations

import re
import struct
import warnings
lazy from pathlib import Path

import pytest
from bin_util import append_pe_section, make_pe
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.utils import redact_log_personal_data

_TOML = """\
[project]
default_target = "game"

[targets.game]
binary = "game.exe"
module = "GAME"
reversed_dir = "src"
[compiler]
profile = "msvc-6.0"
command = "cl"
cflags = "/O2"
"""

_F1 = b"\x55\x8b\xec\xc3"  # func at offset 0, size 4
_F2 = b"\x55\x8b\xec\x5d\xc3"  # func at offset 16, size 5


def _pe_with_reloc(code: bytes = _F1 + b"\xcc" * 12 + _F2) -> bytes:
    """PE with two code functions, one import lib, and a wired ``.reloc``."""
    pe = bytearray(make_pe(code, imports=[("KERNEL32.dll", ["HeapCreate"])]))
    entries = [0x3000, 0x3004, 0x0000, 0x0000]
    blk = struct.pack("<II", 0x1000, 8 + 2 * len(entries)) + struct.pack(
        "<" + "H" * len(entries), *entries
    )
    pe2 = bytearray(append_pe_section(bytes(pe), ".reloc", blk))
    lfanew = struct.unpack_from("<I", pe2, 0x3C)[0]
    opt = lfanew + 24
    nsec = struct.unpack_from("<H", pe2, lfanew + 6)[0]
    sh = opt + 0xE0
    for i in range(nsec):
        if bytes(pe2[sh + i * 40 : sh + i * 40 + 8]).rstrip(b"\x00") == b".reloc":
            va = struct.unpack_from("<I", pe2, sh + i * 40 + 12)[0]
            struct.pack_into("<II", pe2, opt + 96 + 5 * 8, va, len(blk))
    return bytes(pe2)


def _project(tmp_path: Path, pe: bytes, functions: str) -> Path:
    (tmp_path / "rebrew-project.toml").write_text(_TOML, encoding="utf-8")
    (tmp_path / "game.exe").write_bytes(pe)
    src = tmp_path / "src"
    src.mkdir()
    import json as _json

    def _parse_va_size_name(line: str) -> dict[str, object] | None:
        parts = line.split()
        if len(parts) < 3:
            return None
        try:
            va = int(parts[0], 16)
        except ValueError:
            return None
        try:
            return {"va": va, "size": int(parts[1]), "name": parts[2]}
        except ValueError:
            return {"va": va, "size": int(parts[2]), "name": parts[1]}

    entries = [e for e in (_parse_va_size_name(ln) for ln in functions.splitlines()) if e]
    (src / "function_structure.json").write_text(_json.dumps(entries), encoding="utf-8")
    return tmp_path


def _invoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *args: str):
    from rebrew.buildsys.layout_map import app

    monkeypatch.chdir(tmp_path)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return CliRunner().invoke(app, list(args))


def _manifest(result) -> dict:
    assert result.exit_code == 0, result.output
    return cli_payload(result)


class TestLayoutMapCli:
    def test_json_manifest_schema(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        base = 0x400000 + 0x1000
        _project(
            tmp_path,
            _pe_with_reloc(),
            f"0x{base:x} f1 4\n0x{base + 16:x} f2 5\n",
        )
        payload = _manifest(_invoke(tmp_path, monkeypatch, "--json"))
        for key in (
            "target",
            "format",
            "arch",
            "image_base",
            "sections",
            "alignment",
            "gaps",
            "reloc_density",
            "iat",
            "exports",
            "toolchain",
            "pe_header",
        ):
            assert key in payload
        assert payload["format"] == "pe"
        assert payload["image_base"] == 0x400000
        assert payload["functions"] == 2
        assert len(payload["sections"]) == 2
        assert payload["sections"][0]["name"] == ".text"
        assert payload["sections"][0]["characteristics"] == 0x60000020
        assert payload["pe_header"]["linker_version"] == "8.0"
        assert payload["pe_header"]["subsystem"] == 3

    def test_alignment_and_gap_histograms(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        base = 0x400000 + 0x1000
        _project(
            tmp_path,
            _pe_with_reloc(),
            f"0x{base:x} f1 4\n0x{base + 16:x} f2 5\n",
        )
        payload = _manifest(_invoke(tmp_path, monkeypatch, "--json"))
        assert payload["alignment"]["total"] == 2
        assert payload["alignment"]["histogram"]["0"] == 2
        assert payload["gaps"]["total"] == 1
        assert payload["gaps"]["histogram"]["padding"] == 1
        gap = payload["gaps"]["rows"][0]
        assert gap["start"] == base + 4
        assert gap["end"] == base + 16
        assert gap["class"] == "padding"

    def test_iat_and_reloc_density(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        base = 0x400000 + 0x1000
        _project(
            tmp_path,
            _pe_with_reloc(),
            f"0x{base:x} f1 4\n0x{base + 16:x} f2 5\n",
        )
        payload = _manifest(_invoke(tmp_path, monkeypatch, "--json"))
        assert len(payload["iat"]) == 1
        assert payload["iat"][0]["dll"] == "KERNEL32.dll"
        assert payload["iat"][0]["name"] == "HeapCreate"
        assert payload["iat"][0]["slot_va"] > 0x400000
        assert payload["reloc_density"]["total_highlow"] == 2
        assert len(payload["reloc_density"]["pages"]) == 1
        assert payload["reloc_density"]["pages"][0]["page_rva"] == 0x1000

    def test_toolchain_guess_present(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _project(tmp_path, _pe_with_reloc(), "")
        payload = _manifest(_invoke(tmp_path, monkeypatch, "--json"))
        toolchain = payload["toolchain"]
        assert toolchain["family"]
        assert toolchain["confidence"] in ("low", "medium", "high")
        assert isinstance(toolchain["evidence"], list)

    def test_write_mode_text_map(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        base = 0x400000 + 0x1000
        _project(
            tmp_path,
            _pe_with_reloc(),
            f"0x{base:x} f1 4\n0x{base + 16:x} f2 5\n",
        )
        out = tmp_path / "layout" / "game.exe" / "text-map"
        payload = _manifest(_invoke(tmp_path, monkeypatch, "--json", "--output", str(out)))
        for name in ("sections.txt", "gaps.txt", "iat.txt", "exports.txt"):
            assert (out / name).is_file()
        assert payload["written"] == [
            str(out / n) for n in ("sections.txt", "gaps.txt", "iat.txt", "exports.txt")
        ]
        sections = (out / "sections.txt").read_text(encoding="utf-8")
        assert sections.startswith("# game ")
        assert ".text 0x401000" in sections
        iat = (out / "iat.txt").read_text(encoding="utf-8")
        assert "KERNEL32.dll!HeapCreate" in iat

    def test_human_summary(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        base = 0x400000 + 0x1000
        _project(
            tmp_path,
            _pe_with_reloc(),
            f"0x{base:x} f1 4\n0x{base + 16:x} f2 5\n",
        )
        result = _invoke(tmp_path, monkeypatch)
        assert result.exit_code == 0, result.output
        assert "2 sections, 2 functions" in result.output
        assert ".text" in result.output
        assert re.search(r"IAT slots +1\b", result.output)

    def test_missing_binary_errors(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        _project(tmp_path, _pe_with_reloc(), "")
        (tmp_path / "game.exe").unlink()
        result = _invoke(tmp_path, monkeypatch, "--json")
        assert result.exit_code == 2
        assert cli_payload(result) == {
            "error": redact_log_personal_data(f"binary not found: {tmp_path / 'game.exe'}"),
            "code": 2,
        }


def _pe_with_null_and_forwarder_exports() -> bytes:
    """Minimal PE whose export function table holds one code RVA, one null
    entry, and one forwarder RVA (pointing at a forwarder string inside the
    export directory)."""
    e = 0x80
    optsz = 0xE0
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e)
    coff = struct.pack("<HHIIIHH", 0x14C, 2, 0, 0, 0, optsz, 0x0102)
    opt = bytearray(struct.pack("<H", 0x10B)) + b"\x00" * (optsz - 2)
    struct.pack_into("<I", opt, 28, 0x400000)  # image base
    struct.pack_into("<I", opt, 56, 0x3000)  # size of image
    struct.pack_into("<I", opt, 60, 0x200)  # SizeOfHeaders
    struct.pack_into("<I", opt, 92, 16)  # NumberOfRvaAndSizes
    secs = struct.pack(
        "<8sIIIIIIHHI", b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020
    )
    secs += struct.pack(
        "<8sIIIIIIHHI", b".edata\x00\x00", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040
    )
    names = [b"aaa", b"bbb", b"ccc"]
    n = 3
    funcs_off, names_off = 40, 40 + 4 * n
    ords_off = names_off + 4 * n
    strs = b"".join(s + b"\x00" for s in names)
    fwd_rva = 0x2000 + ords_off + 2 * n + len(strs)
    strs += b"OTHER.Func\x00"
    ed = bytearray(b"\x00" * 0x200)
    struct.pack_into("<I", ed, 16, 1)  # ordinal base
    struct.pack_into("<I", ed, 20, n)
    struct.pack_into("<I", ed, 24, n)
    struct.pack_into("<I", ed, 28, 0x2000 + funcs_off)
    struct.pack_into("<I", ed, 32, 0x2000 + names_off)
    struct.pack_into("<I", ed, 36, 0x2000 + ords_off)
    for i, rva in enumerate([0x1000, 0, fwd_rva]):
        struct.pack_into("<I", ed, funcs_off + 4 * i, rva)
    for i in range(len(names)):
        struct.pack_into(
            "<I",
            ed,
            names_off + 4 * i,
            0x2000 + ords_off + 2 * n + sum(len(s) + 1 for s in names[:i]),
        )
        struct.pack_into("<H", ed, ords_off + 2 * i, i)
    ed[ords_off + 2 * n : ords_off + 2 * n + len(strs)] = strs
    struct.pack_into("<II", opt, 96, 0x2000, 40 + 4 * n + 4 * n + 2 * n + len(strs))
    hdrs = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + secs).ljust(0x200, b"\x00")
    return hdrs + b"\x90" * 0x200 + bytes(ed)


class TestForwarderExports:
    def test_null_and_forwarder_entries_skipped(self) -> None:
        """A null function-table entry and a forwarder RVA (inside the
        export directory range) are both skipped: only the real code
        export reaches the .def/layout exports."""
        from rebrew.formats.pe_image import parse_pe

        _sections, exports, _imports, _pe = parse_pe(_pe_with_null_and_forwarder_exports())
        assert exports == [{"name": "aaa", "ordinal": 1, "va": 0x400000 + 0x1000}]


class TestGapLengthFormatting:
    def test_overlap_length_keeps_its_sign_outside_the_hex_digits(self, tmp_path: Path) -> None:
        """An overlap gap's length is negative; ``0x`` + a signed hex is ``0x-20``.

        The text map is what the byte-identity build is measured against, so a
        nonsense byte length there reads as a corrupt file rather than as the
        overlap the manifest already labels.
        """
        from rebrew.buildsys.layout_map import _GAP_CLASSES, write_text_map

        manifest = {
            "target": "game.exe",
            "sections": [],
            "gaps": {
                "histogram": dict.fromkeys(_GAP_CLASSES, 0),
                "rows": [
                    {
                        "start": 0x10001040,
                        "end": 0x10001020,
                        "length": -0x20,
                        "class": "overlap",
                    }
                ],
            },
            "iat": [],
            "exports": [],
        }
        manifest["gaps"]["histogram"]["overlap"] = 1
        write_text_map(manifest, tmp_path)
        body = (tmp_path / "gaps.txt").read_text(encoding="utf-8")
        assert "0x10001040 0x10001020 -0x20 overlap" in body
        assert "0x-" not in body


class TestPeHeaderTimestamp:
    def test_signed_high_bit_stamp_reported_unsigned(self) -> None:
        """PE TimeDateStamp is a DWORD; layout_map must mask like pe_info."""
        from types import SimpleNamespace

        from rebrew.buildsys.layout_map import _pe_header

        pe = SimpleNamespace(
            header=SimpleNamespace(
                machine=0x14C,
                characteristics=0x0102,
                time_date_stamps=-1,  # signed view of 0xFFFFFFFF
            ),
            optional_header=SimpleNamespace(
                checksum=0,
                major_linker_version=6,
                minor_linker_version=0,
                section_alignment=0x1000,
                file_alignment=0x200,
                sizeof_image=0x1000,
                subsystem=3,
                dll_characteristics=0,
            ),
        )
        assert _pe_header(pe)["timestamp"] == 0xFFFFFFFF  # ty: ignore[invalid-argument-type] -- duck-typed PE stub; _pe_header only int()s the fields
        pe.header.time_date_stamps = -2147483648  # signed 0x80000000
        assert _pe_header(pe)["timestamp"] == 0x80000000  # ty: ignore[invalid-argument-type] -- duck-typed PE stub; _pe_header only int()s the fields

    def test_signed_high_bit_stamp_in_link_options(self) -> None:
        """derive_link_options must mask a signed high-bit stamp: ``0x-1`` is corrupt."""
        from rebrew.formats.pe_image import derive_link_options

        _, toml = derive_link_options({"time_date_stamp": -1, "image_base": 0x400000})
        assert 'timestamp = "0xffffffff"' in toml
        _, toml = derive_link_options({"time_date_stamp": -2147483648, "image_base": 0x400000})
        assert 'timestamp = "0x80000000"' in toml
