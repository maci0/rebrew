"""PE section names of more than 8 bytes, which the file keeps in its COFF string table."""

import hashlib
import struct
lazy from pathlib import Path
lazy from typing import Any

import pytest
from cli_json import cli_payload
from test_layout_meta import _make_pe
from typer.testing import CliRunner

from rebrew.app import main
from rebrew.binary.analysis import section_range
from rebrew.binary.gate import _fingerprint_field, layout_fingerprint
from rebrew.formats.binary_loader import load_binary
from rebrew.formats.binary_model import section_by_name
from rebrew.formats.pe_headers import SECTION_ENTRY_SIZE

_COFF = 0x84
_TEXT = b".text\x00\x00\x00"
_DEBUG = b"/4\x00\x00\x00\x00\x00\x00"


def _pe_with_strings(names: list[bytes], strings: bytes | None) -> bytes:
    """A PE with *names* in its section table and *strings* in its COFF string table."""
    pe = bytearray(_make_pe(names))
    pe[0x400:0x40C] = b"hello there\x00"  # raw data of the second section
    if strings is not None:
        struct.pack_into("<II", pe, _COFF + 8, len(pe), 0)  # PointerToSymbolTable, no symbols
        pe += struct.pack("<I", 4 + len(strings)) + strings
    return bytes(pe)


def _write(tmp_path: Path, names: list[bytes], strings: bytes | None) -> Path:
    path = tmp_path / "game.exe"
    path.write_bytes(_pe_with_strings(names, strings))
    return path


def test_long_name_comes_from_the_string_table(tmp_path: Path) -> None:
    info = load_binary(_write(tmp_path, [_TEXT, _DEBUG], b".eh_frame\x00"))
    assert list(info.sections) == [".text", ".eh_frame"]
    section = info.sections[".eh_frame"]
    assert (section.name, section.raw_name) == (".eh_frame", "/4")
    assert info.sections[".text"].raw_name == ""


@pytest.mark.parametrize(
    ("name", "strings"),
    [
        pytest.param(_DEBUG, None, id="no string table"),
        pytest.param(b"/900\x00\x00\x00\x00", b".eh_frame\x00", id="offset past the table"),
        pytest.param(b"/x\x00\x00\x00\x00\x00\x00", b".eh_frame\x00", id="no number"),
    ],
)
def test_stored_text_stays_the_name(tmp_path: Path, name: bytes, strings: bytes | None) -> None:
    info = load_binary(_write(tmp_path, [_TEXT, name], strings))
    stored = name.rstrip(b"\x00").decode()
    assert list(info.sections) == [".text", stored]
    assert info.sections[stored].raw_name == ""


def test_both_names_find_the_section(tmp_path: Path) -> None:
    info = load_binary(_write(tmp_path, [_TEXT, _DEBUG], b".eh_frame\x00"))
    assert section_by_name(info, "/4") is section_by_name(info, ".eh_frame")
    assert section_range(info, "/4") == section_range(info, ".eh_frame") == (0x404000, 0x1000)
    assert section_by_name(info, "/19") is None


def test_commands_print_the_long_name(tmp_path: Path) -> None:
    path = str(_write(tmp_path, [_TEXT, _DEBUG], b".eh_frame\x00"))

    def report(*args: str) -> dict[str, Any]:
        return cli_payload(CliRunner().invoke(main.app, ["binary", *args, "--json"]))

    assert [row["name"] for row in report("pe", path)["sections"]] == [".text", ".eh_frame"]
    entropies = report("fingerprints", path)["section_entropies"]
    assert [row["name"] for row in entropies] == [".text", ".eh_frame"]
    for name in ("/4", ".eh_frame"):
        found = report("strings", path, "--section", name)["strings"]
        assert [(row["section"], row["text"]) for row in found] == [(".eh_frame", "hello there")]


def test_layout_fingerprint_hashes_the_stored_names(tmp_path: Path) -> None:
    """A layout package made before rebrew read long names stays current."""
    path = _write(tmp_path, [_TEXT, _DEBUG], b".eh_frame\x00")
    header_end = 0x80 + 4 + 20 + 0xE0 + 2 * SECTION_ENTRY_SIZE
    expected = hashlib.sha256(path.read_bytes()[:header_end])
    for name, va in ((".text", 0x403000), ("/4", 0x404000)):
        expected.update(name.encode())
        for value in (va, 0x1000, 0x200):
            expected.update(_fingerprint_field(value))
    expected.update(_fingerprint_field(0x400000))
    assert layout_fingerprint(path) == expected.hexdigest()
