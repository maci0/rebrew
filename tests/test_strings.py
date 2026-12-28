"""Unit tests for rebrew.binary.strings — the ``rebrew binary strings`` CLI tool.

Drives the Typer app via ``CliRunner`` against synthetic PEs built by
``bin_util.make_pe`` (a single ``.text`` section), whose code bytes embed
string blobs — and, for the xref test, a ``push imm32`` that references one.

The probe binary has no data-ish sections, so the default section scan finds
nothing: tests that need real extraction pass ``--section .text``.

Note on invocation order: these callback-style apps are click Groups, and
click groups parse options only up to the first positional token.  Like the
rest of the test suite (e.g. ``test_crt_match.py``), options are therefore
passed BEFORE the positional binary path.
"""

from __future__ import annotations

import json
import struct
lazy from pathlib import Path

from bin_util import make_pe
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.binary.strings import _format_xrefs, app, collect_strings

TEXT_VA = 0x401000  # make_pe default: image_base 0x400000 + text_va 0x1000

runner = CliRunner()


def _write_probe(tmp_path: Path, code: bytes, name: str = "probe.exe") -> Path:
    """Write *code* as the .text payload of a synthetic PE; return its path."""
    path = tmp_path / name
    path.write_bytes(make_pe(code))
    return path


class TestExtractStrings:
    def test_ascii_extraction(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"Game Boy\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--section", ".text", str(path)], env={"COLUMNS": "200"})
        assert result.exit_code == 0
        assert "Hello World" in result.output
        assert "Game Boy" in result.output
        assert f"0x{TEXT_VA:08x}" in result.output
        assert "ascii" in result.output

    def test_min_len_filters(self, tmp_path: Path) -> None:
        code = b"AB\x00" + b"LongEnoughString\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        short = runner.invoke(app, ["--json", "--min-len", "2", "--section", ".text", str(path)])
        assert short.exit_code == 0
        texts = [s["text"] for s in cli_payload(short)["strings"]]
        assert texts == ["AB", "LongEnoughString"]
        long = runner.invoke(app, ["--json", "--min-len", "10", "--section", ".text", str(path)])
        assert [s["text"] for s in cli_payload(long)["strings"]] == ["LongEnoughString"]

    def test_utf16_extraction(self, tmp_path: Path) -> None:
        code = b"H\x00i\x00\x00\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--min-len", "2", "--section", ".text", str(path)])
        assert result.exit_code == 0
        strings = cli_payload(result)["strings"]
        assert len(strings) == 1
        assert strings[0]["text"] == "Hi"
        assert strings[0]["kind"] == "utf16"
        assert strings[0]["size"] == 4

    def test_a_section_the_file_does_not_have_is_named(self, tmp_path: Path) -> None:
        path = _write_probe(tmp_path, b"\xc3")
        result = runner.invoke(app, ["--section", ".nope", str(path)], env={"COLUMNS": "400"})
        assert result.exit_code == 0
        assert "has no section .nope." in result.output


class TestFilter:
    def test_case_insensitive_regex(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"Goodbye Moon\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(
            app, ["--json", "--section", ".text", "--filter", "WORLD", str(path)]
        )
        assert result.exit_code == 0
        texts = [s["text"] for s in cli_payload(result)["strings"]]
        assert texts == ["Hello World"]

    def test_no_match_yields_empty(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--section", ".text", "--filter", "zzz", str(path)])
        assert cli_payload(result)["count"] == 0


class TestSectionSelection:
    def test_no_data_sections_note(self, tmp_path: Path) -> None:
        """Probe has only .text: default scan finds nothing, exits OK."""
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, [str(path)], env={"COLUMNS": "200"})
        assert result.exit_code == 0
        assert "Nothing to scan" in result.output

    def test_no_data_sections_json(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", str(path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["count"] == 0
        assert data["strings"] == []

    def test_section_override_scans_text(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--section", ".text", str(path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["count"] == 1
        assert data["strings"][0]["section"] == ".text"


class TestXrefs:
    def _probe(self, tmp_path: Path) -> Path:
        str_va = TEXT_VA + 6  # after `push imm32` (5 bytes) + `ret` (1 byte)
        code = b"\x68" + struct.pack("<I", str_va) + b"\xc3" + b"Referenced String\x00"
        return _write_probe(tmp_path, code)

    def test_table_lists_referencing_addresses(self, tmp_path: Path) -> None:
        path = self._probe(tmp_path)
        result = runner.invoke(
            app, ["--xref", "--section", ".text", str(path)], env={"COLUMNS": "200"}
        )
        assert result.exit_code == 0
        assert f"1: 0x{TEXT_VA:08x}" in result.output
        assert "Referenced String" in result.output

    def test_json_lists_all_xrefs(self, tmp_path: Path) -> None:
        path = self._probe(tmp_path)
        result = runner.invoke(app, ["--xref", "--json", "--section", ".text", str(path)])
        assert result.exit_code == 0
        strings = cli_payload(result)["strings"]
        assert len(strings) == 1
        assert strings[0]["xrefs"] == [{"kind": "push", "from_va": TEXT_VA}]

    def test_the_table_counts_the_references_it_leaves_out(self) -> None:
        refs = [{"from_va": 0x401000 + i} for i in range(5)]
        assert _format_xrefs(refs[:1]) == "1: 0x00401000"
        assert _format_xrefs(refs) == "5: 0x00401000, 0x00401001, 0x00401002 and 2 more"

    def test_no_xref_flag_leaves_xrefs_empty(self, tmp_path: Path) -> None:
        path = self._probe(tmp_path)
        result = runner.invoke(app, ["--json", "--section", ".text", str(path)])
        assert cli_payload(result)["strings"][0]["xrefs"] == []


class TestPagination:
    def test_limit_offset_and_truncated(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"Game Boy\x00" + b"Next One\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(
            app, ["--json", "--limit", "1", "--offset", "1", "--section", ".text", str(path)]
        )
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["count"] == 3
        assert data["offset"] == 1
        assert data["limit"] == 1
        assert data["truncated"] is True
        assert [s["text"] for s in data["strings"]] == ["Game Boy"]

    def test_field_selection_projects_only_the_requested_page(self, tmp_path: Path) -> None:
        from rebrew.app.main import app as umbrella

        path = _write_probe(tmp_path, b"Hello World\x00Game Boy\x00Next One\x00\xc3")
        result = runner.invoke(
            umbrella,
            [
                "-o",
                "json",
                "binary",
                "strings",
                "--limit",
                "1",
                "--offset",
                "1",
                "--fields",
                "text, section",
                "--section",
                ".text",
                str(path),
            ],
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {
            "binary": str(path),
            "count": 3,
            "offset": 1,
            "limit": 1,
            "truncated": True,
            "strings": [{"text": "Game Boy", "section": ".text"}],
        }

    def test_unknown_field_fails_before_loading_the_binary(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["--json", "--fields", "missing", str(tmp_path / "absent.bin")])
        assert result.exit_code == 2
        error = json.loads(result.stderr.splitlines()[-1])["error"]
        assert error["kind"] == "usage"
        assert "'missing'" in error["message"]
        assert "va" in error["hint"]

    def test_directory_binary_is_usage_error_not_traceback(self, tmp_path: Path) -> None:
        result = runner.invoke(app, ["--json", str(tmp_path)])
        assert result.exit_code == 2
        assert "Traceback" not in result.stderr
        error = json.loads(result.stderr.splitlines()[-1])["error"]
        assert "directory" in error["message"]

    def test_unpaged_is_not_truncated(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--section", ".text", str(path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["truncated"] is False
        assert data["offset"] == 0
        assert data["limit"] is None

    def test_negative_limit_is_usage_error(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--limit", "-1", "--section", ".text", str(path)])
        assert result.exit_code == 2
        assert "--limit" in cli_payload(result)["error"]


class TestJsonOutput:
    def test_envelope_shape(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"Game Boy\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--section", ".text", str(path)])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert set(data) == {"binary", "count", "offset", "limit", "truncated", "strings"}
        assert data["binary"] == str(path)
        assert data["count"] == 2
        assert data["strings"][0] == {
            "va": TEXT_VA,
            "section": ".text",
            "kind": "ascii",
            "size": 11,
            "text": "Hello World",
            "xrefs": [],
        }
        assert [s["text"] for s in data["strings"]] == ["Hello World", "Game Boy"]


class TestBinaryArgument:
    def test_positional_binary(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        result = runner.invoke(app, ["--json", "--section", ".text", str(path)])
        assert result.exit_code == 0
        assert cli_payload(result)["binary"] == str(path)


class TestErrors:
    def test_missing_binary(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.exe"
        result = runner.invoke(app, [str(missing)])
        assert result.exit_code == 2
        assert "binary not found" in result.output

    def test_missing_binary_json(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.exe"
        result = runner.invoke(app, ["--json", str(missing)])
        assert result.exit_code == 2
        data = cli_payload(result)
        assert data["code"] == 2
        assert "binary not found" in data["error"]

    def test_invalid_filter_regex(self, tmp_path: Path) -> None:
        path = _write_probe(tmp_path, b"Hello World\x00" + b"\xc3")
        result = runner.invoke(app, ["--filter", "[", str(path)], env={"COLUMNS": "200"})
        assert result.exit_code == 2
        assert "invalid --filter regex" in result.output


class TestCollectStrings:
    """``collect_strings()`` is the importable form of ``rebrew binary strings --json``."""

    def test_matches_cli_json(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"Game Boy\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        payload = collect_strings(path, section_names=[".text"], json_output=True)
        result = runner.invoke(app, ["--json", "--section", ".text", str(path)])
        assert result.exit_code == 0
        cli = cli_payload(result)
        # collect_strings is the unpaged payload; the CLI adds pagination fields.
        assert {k: cli[k] for k in payload} == payload
        assert cli["offset"] == 0
        assert cli["limit"] is None
        assert cli["truncated"] is False
        assert payload["count"] == 2
        assert payload["strings"][0]["text"] == "Hello World"

    def test_filter_narrows_strings(self, tmp_path: Path) -> None:
        code = b"Hello World\x00" + b"Goodbye Moon\x00" + b"\xc3"
        path = _write_probe(tmp_path, code)
        payload = collect_strings(
            path, section_names=[".text"], filter_regex="WORLD", json_output=True
        )
        assert [s["text"] for s in payload["strings"]] == ["Hello World"]

    def test_xrefs_included(self, tmp_path: Path) -> None:
        str_va = TEXT_VA + 6  # after `push imm32` (5 bytes) + `ret` (1 byte)
        code = b"\x68" + struct.pack("<I", str_va) + b"\xc3" + b"Referenced String\x00"
        path = _write_probe(tmp_path, code)
        payload = collect_strings(path, section_names=[".text"], xref=True, json_output=True)
        assert payload["strings"][0]["xrefs"] == [{"kind": "push", "from_va": TEXT_VA}]

    def test_paging_limits_rows_and_xref_scope(self, tmp_path: Path) -> None:
        """Offset/limit page before xref/materialisation; count stays total."""
        code = b"".join(f"StringNumber{i:03d}\x00".encode() for i in range(20)) + b"\xc3"
        path = _write_probe(tmp_path, code)
        payload = collect_strings(
            path, section_names=[".text"], json_output=True, offset=5, limit=3
        )
        assert payload["count"] == 20
        assert [s["text"] for s in payload["strings"]] == [
            "StringNumber005",
            "StringNumber006",
            "StringNumber007",
        ]
        result = runner.invoke(
            app,
            ["--json", "--offset", "5", "--limit", "3", "--section", ".text", str(path)],
        )
        assert result.exit_code == 0
        cli = cli_payload(result)
        assert cli["count"] == 20
        assert cli["truncated"] is True
        assert [s["text"] for s in cli["strings"]] == [s["text"] for s in payload["strings"]]

    def test_empty_result_payload(self, tmp_path: Path) -> None:
        path = _write_probe(tmp_path, b"Hello World\x00" + b"\xc3")
        payload = collect_strings(path, json_output=True)
        assert payload["count"] == 0
        assert payload["strings"] == []


class TestPascalStrings:
    def test_string_at_segment_start(self, tmp_path: Path) -> None:
        """A length byte at offset 0 of an NE data segment is printable (0x20),
        so its run starts at 0; the scan must still try that byte."""
        from bin_util import make_ne

        body = bytes([0x20]) + b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"
        code = bytes.fromhex("55 8b ec 5d c3")
        path = tmp_path / "lead0.exe"
        path.write_bytes(make_ne(segments=[(code, 0x00), (body + b"\x00" * 8, 0x01)], autodata=2))
        result = runner.invoke(app, ["--json", str(path)])
        assert result.exit_code == 0
        pascal = [
            (s["va"], s["size"], s["text"])
            for s in cli_payload(result)["strings"]
            if s["kind"] == "pascal"
        ]
        assert pascal == [(0x10000, 33, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef")]
