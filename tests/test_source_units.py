"""Native source paths must be attributed only inside bounded instruction windows."""

import hashlib
import struct
from typing import Any
lazy from pathlib import Path

import pytest
from bin_util import append_pe_section, make_pe

from rebrew.formats.binary_loader import load_binary
from rebrew.source.units import source_unit_evidence


def _image(tmp_path: Path, code: bytes) -> Any:
    data = b"C:\\old\\first.c\0".ljust(32, b"\0") + b"Units/msx/msx.c\0"
    path = tmp_path / "reference.exe"
    path.write_bytes(append_pe_section(make_pe(code), ".rdata", data))
    return load_binary(path)


class TestSourceUnits:
    def test_verified_body_follows_internal_jump_without_decoding_skipped_table(
        self, tmp_path: Path
    ) -> None:
        code = b"\xeb\x05\x68" + struct.pack("<I", 0x402000)
        code += b"\x68" + struct.pack("<I", 0x402020) + b"\xc3"
        function = {
            "va": 0x401000,
            "size": len(code),
            "status": "RELOC",
            "verification": {
                "reference_size": str(len(code)),
                "reference_hash": hashlib.sha256(code).hexdigest(),
            },
        }
        result = source_unit_evidence(_image(tmp_path, code), [function])
        paths = {p["path"]: p["references"] for p in result["paths"]}
        assert paths["C:\\old\\first.c"] == []
        assert len(paths["Units/msx/msx.c"]) == 1
        assert paths["Units/msx/msx.c"][0]["instruction_va"] == 0x401007

    def test_unmapped_inventory_address_has_no_owner_claim(self, tmp_path: Path) -> None:
        result = source_unit_evidence(_image(tmp_path, b"\xc3"), [{"va": 0x900000, "size": 6}])
        assert result["refused"] == [{"function_va": 0x900000, "reason": "no mapped bytes"}]

    def test_merged_discovery_extent_cannot_claim_the_next_body(self, tmp_path: Path) -> None:
        first = b"\x68" + struct.pack("<I", 0x402000) + b"\xc3"
        second = b"\x68" + struct.pack("<I", 0x402020) + b"\xc3"
        info = _image(tmp_path, first + second)
        report = source_unit_evidence(info, [{"va": 0x401000, "size": 12}])
        paths = {p["path"]: p["references"] for p in report["paths"]}
        assert len(paths["C:\\old\\first.c"]) == 1
        assert paths["Units/msx/msx.c"] == []
        ref = paths["C:\\old\\first.c"][0]
        assert ref["function_size"] == ref["scan_size"] == 6
        assert ref["instruction_va"] == 0x401000
        assert ref["extent_kind"] == "ret"

    def test_conflicting_paths_and_shared_bindings_stay_visible(self, tmp_path: Path) -> None:
        code = b"\x68" + struct.pack("<I", 0x402000)
        code += b"\x68" + struct.pack("<I", 0x402020) + b"\xc3"
        info = _image(tmp_path, code)
        bindings = [{"module": "GOLD", "va": 0x401000}, {"module": "GOLDTL", "va": 0x501000}]
        function = {
            "va": 0x401000,
            "size": 11,
            "file": "src/shared.c",
            "bindings": bindings,
            "status": "RELOC",
            "verification": {
                "reference_hash": hashlib.sha256(code).hexdigest(),
                "reference_size": "11",
            },
        }
        result = source_unit_evidence(info, [function])
        assert len(result["conflicts"]) == 1
        assert result["conflicts"][0]["function_va"] == 0x401000
        for path in result["paths"]:
            ref = path["references"][0]
            assert ref["source"] == "src/shared.c"
            assert ref["bindings"] == bindings
            assert ref["extent_kind"] == "verified-reference"

    def test_jump_prefix_is_not_a_complete_body(self, tmp_path: Path) -> None:
        code = b"\x68" + struct.pack("<I", 0x402000) + b"\xeb\x00\xc3"
        result = source_unit_evidence(_image(tmp_path, code), [{"va": 0x401000, "size": 8}])
        ref = result["paths"][0]["references"][0]
        assert ref["function_size"] is None
        assert ref["scan_size"] == 7
        assert ref["extent_kind"] == "jmp"

    def test_unterminated_body_has_no_owner_claim(self, tmp_path: Path) -> None:
        code = b"\x68" + struct.pack("<I", 0x402000) + b"\x90"
        result = source_unit_evidence(_image(tmp_path, code), [{"va": 0x401000, "size": 6}])
        assert result["refused"] == [{"function_va": 0x401000, "reason": "no native terminator"}]
        assert all(not path["references"] for path in result["paths"])

    @pytest.mark.parametrize("bad_size", [12.9, True, float("inf"), "12.9", -1, "-8"])
    def test_corrupt_size_refuses_instead_of_inventing_next_va_span(
        self, tmp_path: Path, bad_size: object
    ) -> None:
        # try_parse_int(12.9)/True used to collapse to 0, then the next-VA
        # gap (6) was invented as the scan window and claimed the push target.
        # A negative size (-1) used to stay negative and take the same branch.
        first = b"\x68" + struct.pack("<I", 0x402000) + b"\xc3"
        second = b"\x68" + struct.pack("<I", 0x402020) + b"\xc3"
        info = _image(tmp_path, first + second)
        result = source_unit_evidence(
            info,
            [
                {"va": 0x401000, "size": bad_size},
                {"va": 0x401006, "size": len(second)},
            ],
        )
        assert {"function_va": 0x401000, "reason": "no bounded extent"} in result["refused"]
        paths = {p["path"]: p["references"] for p in result["paths"]}
        assert paths.get("C:\\old\\first.c", []) == []


class TestReachableCodeBounds:
    def test_internal_branch_into_an_instruction_refuses(self, tmp_path: Path) -> None:
        import pytest

        from rebrew.binary.analysis import reachable_code

        # Conditional branch reaches the middle of the following push immediate.
        code = b"\x75\x01\x68\x00\x00\x50\x00\xc3"
        with pytest.raises(ValueError, match="overlaps"):
            reachable_code(_image(tmp_path, code), 0x401000, len(code))

    def test_truncated_reachable_instruction_refuses(self, tmp_path: Path) -> None:
        import pytest

        from rebrew.binary.analysis import reachable_code

        with pytest.raises(ValueError, match="cannot decode"):
            reachable_code(_image(tmp_path, b"\x68\x01"), 0x401000, 2)


#: Source-path strings and whether they are one: absolute, UNC, drive-letter and doubled-separator
#: paths are; a bare name, a trailing separator or another extension is not.
_PATH_CASES = [
    ("/usr/src/x.c", True),
    ("\\\\srv\\share\\x.cpp", True),
    ("C:\\src\\x.c", True),
    ("a//b.c", True),
    ("src/x.C", True),
    ("d:/w/../x.asm", True),
    ("a/b.c.c", True),
    ("a/b c.pas", True),
    ("x.c", False),
    ("a/b/", False),
    ("a/b.h", False),
    ("a/.c", False),
]


def test_source_path_strings_are_recognized() -> None:
    from rebrew.source.units import _SOURCE_PATH

    assert [bool(_SOURCE_PATH.fullmatch(text)) for text, _ in _PATH_CASES] == [
        expected for _, expected in _PATH_CASES
    ]


def test_a_path_like_string_does_not_backtrack() -> None:
    """``a/a/.../x`` split every way under the old nested repetition; a binary string of 80 hung ``source units``.

    The match runs in a child with a timeout, so a pattern that backtracks fails this test rather than hanging it.
    """
    import subprocess
    import sys

    code = "from rebrew.source.units import _SOURCE_PATH\nassert not _SOURCE_PATH.fullmatch('a/' * 40 + 'x')\n"
    subprocess.run([sys.executable, "-c", code], check=True, timeout=60)


def test_stored_window_references_repeat_the_first_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.cache_scope import PERSISTENT_CACHES
    from rebrew.source import units

    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    code = b"\x68" + struct.pack("<I", 0x402020) + b"\xc3"
    info = _image(tmp_path, code + b"\x90" * 10)
    functions = [{"va": 0x401000, "size": 6}, {"va": 0x401006, "size": 10}]
    expected = source_unit_evidence(info, functions)
    assert expected["refused"] and any(path["references"] for path in expected["paths"])
    token = PERSISTENT_CACHES.set(True)
    try:
        assert source_unit_evidence(info, functions) == expected

        def _unexpected(*_args: object) -> None:
            raise AssertionError("scanned again")

        monkeypatch.setattr(units, "_window_references", _unexpected)
        assert source_unit_evidence(info, functions) == expected
    finally:
        PERSISTENT_CACHES.reset(token)
