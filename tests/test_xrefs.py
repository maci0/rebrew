"""Unit tests for rebrew.binary.xrefs, the cross-reference explorer CLI.

Drives the CLI via ``CliRunner`` against ``bin_util.make_xref_probe`` (the
synthetic PE ``test_analysis`` uses). Standalone typer apps run as groups, so
options (``--json``, ``--kind``) precede positional arguments, as in
``test_imports.py``.
"""

from __future__ import annotations

lazy from pathlib import Path

import pytest
from bin_util import PROBE_IMAGE_BASE, PROBE_TEXT_VA, make_pe, make_xref_probe
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.binary.xrefs import app, build_xrefs_payload

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestXrefsCli:
    def test_cli_rejects_negative_calls_from(self, tmp_path: Path) -> None:
        """--calls-from -1 is truthy, so it entered the calls branch and
        reported zero calls in a negative window under exit 0."""
        path, _ = make_xref_probe(tmp_path)
        result = CliRunner().invoke(
            app, ["--json", "--calls-from", "-1", hex(PROBE_TEXT_VA), str(path)]
        )
        assert result.exit_code == 2, result.output
        assert cli_payload(result)["error"] == (
            "Invalid value for '--calls-from': Input should be greater than or equal to 0"
        )

    def test_indexed_table_base_is_separate_from_exact_access(self, tmp_path: Path) -> None:
        table = PROBE_TEXT_VA + 0x80
        code = b"\x89\x0c\x85" + table.to_bytes(4, "little") + b"\xc3" + b"\x90" * 256
        path = tmp_path / "indexed.exe"
        path.write_bytes(make_pe(code))
        result = CliRunner().invoke(app, ["--json", hex(table), str(path)])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["refs"] == [
            {
                "kind": "indexed_mem",
                "from_va": PROBE_TEXT_VA,
                "instruction": f"mov dword ptr [eax*4 + {table:#x}], ecx",
            }
        ]
        exact = build_xrefs_payload(path, table, ["mov_mem_store"])
        assert exact["count"] == 0
        assert build_xrefs_payload(path, table, ["indexed_mem"])["count"] == 1

    def test_indexed_call_does_not_resolve_an_imported_api(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.binary.xrefs import build_calls_from_payload

        table = PROBE_TEXT_VA + 0x80
        code = b"\xff\x14\x85" + table.to_bytes(4, "little") + b"\xc3" + b"\x90" * 256
        path = tmp_path / "indexed-call.exe"
        path.write_bytes(make_pe(code))
        monkeypatch.setattr(
            "rebrew.binary.xrefs.parse_import_table", lambda _path: {table: "KnownImport"}
        )
        payload = build_xrefs_payload(path, table)
        assert payload["import_name"] == "KnownImport"  # identity of the queried slot only
        assert payload["refs"][0]["kind"] == "indexed_mem"
        assert build_xrefs_payload(path, table, ["iat_call"])["count"] == 0
        calls = build_calls_from_payload(path, PROBE_TEXT_VA, 8)
        assert calls["callees"][0]["name"].startswith("reg:")
        assert "KnownImport" not in calls["callees"][0]["name"]

    def test_pointer_comparison_xref(self, tmp_path: Path) -> None:
        probe_value = PROBE_TEXT_VA + 0x10
        code = b"\x81\xfb" + probe_value.to_bytes(4, "little") + b"\xc3" + b"\x90" * 32
        path = tmp_path / "sentinel.exe"
        path.write_bytes(make_pe(code))
        result = CliRunner().invoke(app, ["--json", "--kind", "cmp", hex(probe_value), str(path)])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["count"] == 1
        assert payload["refs"] == [
            {
                "kind": "cmp",
                "from_va": PROBE_TEXT_VA,
                "instruction": f"cmp ebx, {probe_value:#x}",
            }
        ]

    def test_stored_callback_xref(self, tmp_path: Path) -> None:
        callback = PROBE_TEXT_VA + 0x10
        code = b"\xc7\x00" + callback.to_bytes(4, "little") + b"\xc3" + b"\x90" * 32
        path = tmp_path / "callback.exe"
        path.write_bytes(make_pe(code))
        result = CliRunner().invoke(app, ["--json", "--kind", "mov", hex(callback), str(path)])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["target"] == callback
        assert payload["count"] == 1
        assert payload["refs"][0]["from_va"] == PROBE_TEXT_VA
        assert payload["refs"][0]["instruction"] == f"mov dword ptr [eax], {callback:#x}"

    def test_direct_call_xref(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        call_dst = syms["call"] + 5 + 0x10
        result = CliRunner().invoke(app, ["--json", str(path), f"0x{call_dst:X}"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["target"] == call_dst
        assert payload["import_name"] is None
        assert payload["count"] == 1
        ref = payload["refs"][0]
        assert ref["kind"] == "call"
        assert ref["from_va"] == syms["call"]
        assert ref["instruction"].startswith("call ")

    def test_push_xref(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        result = CliRunner().invoke(app, ["--json", str(path), f"0x{syms['hello']:X}"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        pushes = [r for r in payload["refs"] if r["kind"] == "push"]
        assert len(pushes) == 1
        assert pushes[0]["from_va"] == syms["push"]
        assert pushes[0]["instruction"].startswith("push ")
        # Terminal table lists the referencing instructions with hex from_va.
        terminal = CliRunner().invoke(app, [str(path), f"0x{syms['hello']:X}"])
        assert terminal.exit_code == 0
        assert "0x00401005" in terminal.output  # the push instruction's own VA
        assert "and_mem" in terminal.output

    def test_iat_call_resolves_import(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        result = CliRunner().invoke(app, ["--json", str(path), f"0x{syms['iat_slot']:X}"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["import_name"] == "HeapCreate"
        assert payload["count"] == 1
        assert payload["refs"][0]["kind"] == "iat_call"
        assert payload["refs"][0]["from_va"] == syms["iat_call"]
        # The import note is prominent in terminal mode too.
        terminal = CliRunner().invoke(app, [str(path), f"0x{syms['iat_slot']:X}"])
        assert terminal.exit_code == 0
        assert "target is import: HeapCreate" in terminal.output

    def test_kind_filter(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        filtered = CliRunner().invoke(
            app, ["--kind", "push", "--json", str(path), f"0x{syms['hello']:X}"]
        )
        assert filtered.exit_code == 0
        payload = cli_payload(filtered)
        assert {r["kind"] for r in payload["refs"]} == {"push"}
        # Repeatable: both kinds pass through together.
        both = CliRunner().invoke(
            app,
            ["--kind", "push", "--kind", "and_mem", "--json", str(path), f"0x{syms['hello']:X}"],
        )
        assert both.exit_code == 0
        assert {r["kind"] for r in cli_payload(both)["refs"]} == {"push", "and_mem"}
        # A kind with no hits filters everything out (still exit 0).
        none = CliRunner().invoke(app, ["--kind", "mov", str(path), f"0x{syms['hello']:X}"])
        assert none.exit_code == 0
        assert "no references to" in none.output
        # Without a filter both kinds pointing at hello are reported.
        unfiltered = CliRunner().invoke(app, ["--json", str(path), f"0x{syms['hello']:X}"])
        assert unfiltered.exit_code == 0
        kinds = {r["kind"] for r in cli_payload(unfiltered)["refs"]}
        assert kinds == {"push", "and_mem"}

    def test_empty_result_exits_ok(self, tmp_path: Path) -> None:
        path, _ = make_xref_probe(tmp_path)
        target = PROBE_IMAGE_BASE + 0x9000  # outside the binary: never referenced
        result = CliRunner().invoke(app, [str(path), f"0x{target:X}"])
        assert result.exit_code == 0
        assert "no references to" in result.output
        result = CliRunner().invoke(app, ["--json", str(path), f"0x{target:X}"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert payload["count"] == 0
        assert payload["refs"] == []
        assert payload["import_name"] is None

    def test_json_shape(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        call_dst = syms["call"] + 5 + 0x10
        result = CliRunner().invoke(app, ["--json", str(path), f"0x{call_dst:X}"])
        assert result.exit_code == 0
        payload = cli_payload(result)
        assert set(payload) == {
            "target",
            "import_name",
            "count",
            "refs",
            "offset",
            "limit",
            "truncated",
        }
        assert isinstance(payload["target"], int)
        assert isinstance(payload["count"], int)
        assert payload["offset"] == 0
        assert payload["limit"] is None
        assert payload["truncated"] is False
        assert set(payload["refs"][0]) == {"kind", "from_va", "instruction"}
        assert isinstance(payload["refs"][0]["from_va"], int)
        assert isinstance(payload["refs"][0]["instruction"], str)

    def test_json_paginates_refs(self, tmp_path: Path) -> None:
        """Offset/limit page refs; count stays total; insn text only for the page."""
        path, syms = make_xref_probe(tmp_path)
        va = f"0x{syms['hello']:X}"
        full = CliRunner().invoke(app, ["--json", str(path), va])
        assert full.exit_code == 0, full.output
        all_refs = cli_payload(full)["refs"]
        # Probe plants a push and an and_mem xref; ``>= 2`` also passes after
        # one kind regresses out while pagination still has something to page.
        assert [(r["kind"], r["from_va"]) for r in all_refs] == [
            ("push", 4198405),
            ("and_mem", 4198433),
        ]
        result = CliRunner().invoke(app, ["--json", "--offset", "0", "--limit", "1", str(path), va])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["count"] == len(all_refs)
        assert payload["offset"] == 0
        assert payload["limit"] == 1
        assert payload["truncated"] is True
        assert payload["refs"] == all_refs[:1]
        paged = build_xrefs_payload(path, syms["hello"], offset=0, limit=1)
        assert paged["count"] == len(all_refs)
        assert paged["refs"] == all_refs[:1]

    def test_cli_invocation(self, tmp_path: Path) -> None:
        path, _ = make_xref_probe(tmp_path)
        result = CliRunner().invoke(app, [str(path), "0x401000"])
        assert result.exit_code == 0
        assert "no references to 0x00401000" in result.output

    def test_bad_va_exits_error(self, tmp_path: Path) -> None:
        path, _ = make_xref_probe(tmp_path)
        result = CliRunner().invoke(app, [str(path), "not-an-address"])
        assert result.exit_code == 2, result.output
        # Pin the offending token: ``"Invalid hex VA"`` alone also passes
        # when the first positional (the binary path) is mis-bound as the VA
        # (va=/tmp/.../probe.exe, binary=not-an-address) and fails on the path.
        assert "Invalid hex VA: 'not-an-address'" in result.output, result.output
        assert f"Invalid hex VA: '{path}'" not in result.output, result.output

    def test_bad_va_with_0x_prefix_names_the_bad_token(self, tmp_path: Path) -> None:
        path, _ = make_xref_probe(tmp_path)
        result = CliRunner().invoke(app, [str(path), "0xZZZ"])
        assert result.exit_code == 2, result.output
        assert "Invalid hex VA: '0xZZZ'" in result.output, result.output


class TestVaFirstPositional:
    """`rebrew binary xrefs <va>` (documented) must work with the project binary —
    previously the first positional bound to `binary` and VA was missing."""

    def test_looks_like_va(self) -> None:
        from rebrew.binary.xrefs import _looks_like_va

        assert _looks_like_va("0x401000") is True
        assert _looks_like_va("0x401000") is True
        assert _looks_like_va("401000") is True  # bare hex
        assert _looks_like_va("1234") is True  # all digits
        assert _looks_like_va("game.exe") is False
        assert _looks_like_va("original/game.exe") is False
        assert _looks_like_va("") is False
        assert _looks_like_va("dead") is False  # bare word, not a VA
        assert _looks_like_va("beef") is False  # bare word, not a VA
        assert _looks_like_va("deadbeef") is True  # long hex reads as an address
        assert _looks_like_va("main") is False  # symbol name, not a VA

    def test_va_first_with_project_binary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from types import SimpleNamespace as NS

        from typer.testing import CliRunner

        from rebrew.binary.xrefs import app

        path, _ = make_xref_probe(tmp_path)
        cfg = NS(
            root=tmp_path,
            target_name="t",
            target_binary=path,
            reversed_dir=tmp_path,
        )
        monkeypatch.setattr("rebrew.cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["0x401000"])
        assert result.exit_code == 0, result.output
        assert "no references" in result.output

    def test_binary_first_still_works(self, tmp_path: Path) -> None:
        from typer.testing import CliRunner

        from rebrew.binary.xrefs import app

        path, _ = make_xref_probe(tmp_path)
        result = CliRunner().invoke(app, [str(path), "0x401000"])
        assert result.exit_code == 0, result.output
        assert "no references" in result.output


class TestBuildXrefsPayload:
    """``build_xrefs_payload()`` is the unpaged payload; the CLI adds pagination fields."""

    def test_matches_cli_json(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        call_dst = syms["call"] + 5 + 0x10
        payload = build_xrefs_payload(path, call_dst)
        result = CliRunner().invoke(app, ["--json", str(path), f"0x{call_dst:X}"])
        assert result.exit_code == 0
        cli = cli_payload(result)
        assert {key: cli[key] for key in payload} == payload
        assert cli["offset"] == 0
        assert cli["limit"] is None
        assert cli["truncated"] is False
        assert payload["count"] == 1
        assert payload["refs"][0]["kind"] == "call"

    def test_kind_filter_narrows_refs(self, tmp_path: Path) -> None:
        path, syms = make_xref_probe(tmp_path)
        payload = build_xrefs_payload(path, syms["hello"], ["push"])
        assert [r["kind"] for r in payload["refs"]] == ["push"]

    def test_empty_result_is_not_an_error(self, tmp_path: Path) -> None:
        path, _ = make_xref_probe(tmp_path)
        payload = build_xrefs_payload(path, PROBE_IMAGE_BASE + 0x9000)
        assert payload["count"] == 0
        assert payload["refs"] == []
        assert payload["import_name"] is None

    def test_missing_binary_raises(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            build_xrefs_payload(tmp_path / "absent.exe", 0x401000)


class TestCallsFromInventory:
    """`--calls-from` must count CALLS, not relocations.

    This project miscounted the same function three times in four rounds
    (guild-rebrew docs/msvc6-c-shapes.md section 112; sibling repo): first by
    grepping disassembly for "call", then by counting relocation entries, then
    by positional adjacency.
    The failure mode that matters is register caching -- msvc6 emits ONE
    `mov reg,[__imp__X]` and then many `call reg`, so a relocation count reports
    1 where the truth is 10.
    """

    def test_register_cached_import_is_attributed_to_its_callee(self, tmp_path: Path) -> None:
        """Behavioral pin for the held-register resolution in ``build_calls_from_payload``.

        msvc6 emits ONE ``mov esi,[__imp__X]`` then any number of ``call esi``;
        counting relocations or grepping finds 1 call where there are N.
        The payload must attribute every ``call reg`` to the import the
        register holds, and drop the attribution after a clobbering write or,
        for a caller-saved register, after a call.
        """
        import struct

        from bin_util import _resolve_probe_iat_slot

        from rebrew.binary.xrefs import build_calls_from_payload

        imports = [("KERNEL32.dll", ["HeapCreate"])]

        def build(code_template: bytes, imm_off: int) -> tuple[Path, int]:
            proto = make_pe(code_template, imports=imports)
            slot = _resolve_probe_iat_slot(proto)
            code = bytearray(code_template)
            code[imm_off : imm_off + 4] = struct.pack("<I", slot)
            final = make_pe(bytes(code), imports=imports)
            # Same code length reads the same IAT VA back; the patch is final.
            assert _resolve_probe_iat_slot(final) == slot
            path = tmp_path / f"calls_{id(code_template)}.exe"
            path.write_bytes(final)
            return path, len(code)

        # mov esi,[slot]; call esi; call esi; ret: one load, two calls.
        path, size = build(b"\x8b\x35\x00\x00\x00\x00\xff\xd6\xff\xd6\xc3", 2)
        payload = build_calls_from_payload(path, PROBE_TEXT_VA, size)
        assert payload["total_calls"] == 2
        assert payload["callees"] == [
            {
                "name": "HeapCreate",
                "count": 2,
                "sites": [PROBE_TEXT_VA + 6, PROBE_TEXT_VA + 8],
            }
        ]

        # mov ecx,[slot]; call ecx; call ecx; ret: HeapCreate may change ecx,
        # so the second call is not attributed.
        path, size = build(b"\x8b\x0d\x00\x00\x00\x00\xff\xd1\xff\xd1\xc3", 2)
        payload = build_calls_from_payload(path, PROBE_TEXT_VA, size)
        assert payload["callees"] == [
            {"name": "HeapCreate", "count": 1, "sites": [PROBE_TEXT_VA + 6]},
            {"name": "reg:ecx", "count": 1, "sites": [PROBE_TEXT_VA + 8]},
        ]

        # A clobbering write drops the held callee: the call is unattributed.
        path, size = build(b"\x8b\x0d\x00\x00\x00\x00\xb9\x01\x00\x00\x00\xff\xd1\xc3", 2)
        payload = build_calls_from_payload(path, PROBE_TEXT_VA, size)
        assert payload["total_calls"] == 1
        assert payload["callees"][0]["name"] == "reg:ecx"
        assert payload["callees"][0]["count"] == 1
