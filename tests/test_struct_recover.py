"""Tests for rebrew.c_syntax.struct_recover: struct recovery from decompiler output."""

import itertools
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from hash_seeds import outputs_under_hash_seeds
from hypothesis import given, settings
from hypothesis import strategies as st
from source_util import write_source
from typer.testing import CliRunner

from rebrew.c_syntax.struct_recover import (
    NoDecompilationError,
    existing_structs,
    parse_decomp_for_structs,
    parse_member_index,
    recover_project_structs,
    recover_structs,
    synthesize_struct,
)


@pytest.mark.parametrize(
    ("text", "expected"), [("010", 10), ("0x10", 16), ("-1", None), ("123456789", None)]
)
def test_public_member_index_parser(text: str, expected: int | None) -> None:
    assert parse_member_index(text) == expected


def _project_cfg(tmp_path: Path) -> SimpleNamespace:
    """Minimal on-disk project for the recover-structs orchestrator."""
    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True)
    write_source(
        src / "f.c",
        "/* ADDRESS: SERVER 0x401000 */\nint f(void) { return 0; }\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION"}},
        metadata_dir=tmp_path,
    )
    return SimpleNamespace(
        target_name="SERVER",
        target_binary=tmp_path / "x.exe",
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
        root=tmp_path,
    )


def _player_decompiler(
    backend: str, binary: Path, va: int, root: Path, **_kw: object
) -> tuple[str, str]:
    """Stub decompiler backend returning one named-pointer function."""
    return "PlayerInfo *p;\np->field_0 = 1;\np->field_8 = 2;\n", backend


class TestParseDecomp:
    def test_field_access_offsets(self) -> None:
        text = "PlayerInfo *this;\nthis->field_0 = 1;\nthis->field_10 = 2;\nthis->field_0x1c = 3;\n"
        ev = parse_decomp_for_structs(text)
        assert "PlayerInfo" in ev.named
        offsets = ev.named["PlayerInfo"].offsets
        assert set(offsets) == {0x0, 0x10, 0x1C}
        # default width for bare field accesses is 4
        assert offsets[0x0] == {4: 1}

    def test_cast_deref_widths(self) -> None:
        text = (
            "PlayerInfo *this;\n"
            "*(int *)(this + 0x8) = 1;\n"
            "*(short *)(this + 0x10) = 2;\n"
            "*(double *)(this + 0x20) = 3.0;\n"
        )
        ev = parse_decomp_for_structs(text)
        offsets = ev.named["PlayerInfo"].offsets
        assert offsets[0x8] == {4: 1}
        assert offsets[0x10] == {2: 1}
        assert offsets[0x20] == {8: 1}

    def test_cast_deref_decimal_offset(self) -> None:
        # Kuna emits decimal offsets without the 0x prefix.
        text = "int a0;\nif (*(char *)(a0 + 3) == 1) return 0;\n"
        ev = parse_decomp_for_structs(text)
        assert ev.named == {}
        assert ev.anonymous["a0"].offsets[3] == {1: 1}

    def test_array_index_scale(self) -> None:
        # Kuna types struct pointers as primitive arrays: ``&a0[10]`` on a
        # ``short *`` is byte offset 0x14; the cast supplies the access width.
        text = "short *a0;\nx = *(int *)&a0[10];\ny = a0[4];\n"
        ev = parse_decomp_for_structs(text)
        offsets = ev.anonymous["a0"].offsets
        assert offsets[0x14] == {4: 1}  # 10 * 2, int access
        assert offsets[0x8] == {2: 1}  # 4 * 2, short access
        # the same ``&a0[10]`` is not double-counted by the bare form
        assert offsets[0x14] == {4: 1}

    def test_hex_array_index_scale(self) -> None:
        # Ghidra prints the index in hex. ``a0[0x10]`` on a ``short *`` is
        # byte offset 0x20. A leading-zero decimal stays ten, not octal.
        text = "short *a0;\nchar *b0;\nx = *(int *)&a0[0xA];\ny = a0[0x10];\nz = b0[010];\n"
        ev = parse_decomp_for_structs(text)
        offsets = ev.anonymous["a0"].offsets
        assert offsets[0x14] == {4: 1}  # 0xA * 2, int access
        assert offsets[0x20] == {2: 1}  # 0x10 * 2, short access
        assert ev.anonymous["b0"].offsets[10] == {1: 1}  # 010 is ten, not eight
        assert 8 not in ev.anonymous["b0"].offsets

    def test_long_long_pointer_index_is_eight(self) -> None:
        # The declaration regex used to keep only the last word, so
        # ``long long *`` was a 4-byte ``long`` and ``a0[1]`` landed at 4.
        text = (
            "long long *a0;\n"
            "unsigned long long *b0;\n"
            "signed long *c0;\n"
            "y = a0[1];\n"
            "z = b0[1];\n"
            "w = c0[1];\n"
        )
        ev = parse_decomp_for_structs(text)
        assert ev.anonymous["a0"].offsets[8] == {8: 1}
        assert ev.anonymous["b0"].offsets[8] == {8: 1}
        assert ev.anonymous["c0"].offsets[4] == {4: 1}
        cast = "int raw;\nraw = (long long *)raw;\ny = raw[1];\n"
        assert parse_decomp_for_structs(cast).anonymous["raw"].offsets[8] == {8: 1}

    def test_wchar_pointer_index_is_two(self) -> None:
        """``wchar_t *`` indexes by 2 and is not a struct named ``wchar_t``."""
        from rebrew.c_syntax.struct_recover import pointer_element_widths

        assert pointer_element_widths("wchar_t *text;") == {"text": 2}
        ev = parse_decomp_for_structs("wchar_t *text;\ny = text[2];\ntext->field_0;\n")
        assert ev.named == {}
        assert ev.anonymous["text"].offsets[4] == {2: 1}
        assert ev.anonymous["text"].offsets[0] == {4: 1}

    def test_bool_pointer_index_is_one(self) -> None:
        """``bool *`` indexes by 1. ``bool`` is not a struct name."""
        from rebrew.c_syntax.struct_recover import pointer_element_widths

        assert pointer_element_widths("bool *flag;") == {"flag": 1}
        ev = parse_decomp_for_structs("bool *flag;\ny = flag[3];\n")
        assert ev.named == {}
        assert ev.anonymous["flag"].offsets[3] == {1: 1}

    def test_array_of_pointers_is_not_indexed_as_chars(self) -> None:
        """``char *rows[4]`` is an array of pointers, not ``char *rows``.

        The declaration matched the pointer form, so ``rows[1]`` was a
        byte at offset 1. A real ``short *a0`` still indexes by 2.
        """
        from rebrew.c_syntax.struct_recover import pointer_element_widths

        assert pointer_element_widths("char *rows[4]; short *a0;") == {"a0": 2}
        ev = parse_decomp_for_structs("void f(char *rows[4]) {\n rows[1] = 0;\n}\n")
        assert "rows" not in ev.anonymous
        kept = parse_decomp_for_structs("void f(short *a0) {\n a0[1] = 0;\n}\n")
        assert kept.anonymous["a0"].offsets[2] == {2: 1}

    def test_cast_deref_ampersand_form(self) -> None:
        text = "PlayerInfo *p;\nx = *(int *)&p + 0x8;\n"
        ev = parse_decomp_for_structs(text)
        assert ev.named["PlayerInfo"].offsets[0x8] == {4: 1}

    def test_global_array_index_not_struct_evidence(self) -> None:
        # ``*(unsigned int *)(idx * 4 + 0x10025718)`` is a global array, not a
        # member access — no variable participates at a fixed offset.
        text = "unsigned int *v1;\nv1 = (unsigned int *)(idx * 4 + 0x10025718);\n*v1 = 1;\n"
        ev = parse_decomp_for_structs(text)
        assert ev.named == {}
        assert ev.anonymous == {}

    def test_pseudo_types_ignored_as_named_but_anonymous(self) -> None:
        # ``undefined4 *this`` gives no NAMED type, but the member accesses are
        # real evidence — surfaced as an anonymous candidate for the var.
        text = "undefined4 *this;\nthis->field_4 = 1;\n"
        ev = parse_decomp_for_structs(text)
        assert ev.named == {}
        assert ev.anonymous["this"].offsets[4] == {4: 1}

    def test_declaration_without_access_ignored(self) -> None:
        text = "SomeType *p;\nreturn 0;\n"
        ev = parse_decomp_for_structs(text)
        assert ev.named == {}
        assert ev.anonymous == {}

    def test_named_cast_establishes_base(self) -> None:
        text = "void *raw;\n((PlayerInfo *)raw)->field_8 = 1;\n"
        ev = parse_decomp_for_structs(text)
        assert "PlayerInfo" in ev.named

    def test_named_cast_types_later_accesses(self) -> None:
        text = "void *raw;\nraw = (PlayerInfo *)raw;\n*(int *)(raw + 0x8) = 1;\n"
        ev = parse_decomp_for_structs(text)
        assert ev.named["PlayerInfo"].offsets[0x8] == {4: 1}


class TestAnonymousCandidates:
    def test_unnamed_pointer_grouped_by_variable(self) -> None:
        # Real Kuna output for guild's sub_1000efb0: int a0, cast-derefs only.
        text = (
            "unsigned int sub_1000efb0(int a0) {\n"
            "  unsigned int *v1;\n"
            "  if (*(char *)(a0 + 0x10) == '\\x01') {\n"
            "    v1 = (unsigned int *)((unsigned int)*(unsigned char *)(a0 + 3) * 0x264264 + 0x101deb00);\n"
            "  }\n"
            "  dat_1002c3f4 = *(int *)(a0 + 0x11);\n"
            "  return 0;\n"
            "}\n"
        )
        ev = parse_decomp_for_structs(text)
        assert ev.named == {}
        assert "a0" in ev.anonymous
        offsets = ev.anonymous["a0"].offsets
        assert offsets[0x3] == {1: 1}  # *(unsigned char *)(a0 + 3) — decimal
        assert offsets[0x10] == {1: 1}  # *(char *)(a0 + 0x10)
        assert offsets[0x11] == {4: 1}  # *(int *)(a0 + 0x11)
        # the global-array deref produced no candidate
        assert "v1" not in ev.anonymous

    def test_compiler_temporaries_excluded(self) -> None:
        text = "local_8 = 0;\n*(int *)(local_8 + 4) = 1;\nuVar2 = *(short *)(uVar2 + 2);\n"
        ev = parse_decomp_for_structs(text)
        assert ev.anonymous == {}

    def test_param_names_are_candidates(self) -> None:
        text = "int param_1;\n*(char *)(param_1 + 0x10) = 1;\n"
        ev = parse_decomp_for_structs(text)
        assert "param_1" in ev.anonymous

    def test_named_type_beats_pseudo(self) -> None:
        # (PlayerInfo *)a0 names the base although a0 is declared int.
        text = "int a0;\n*(char *)(a0 + 0x10) = 1;\na0 = (PlayerInfo *)a0;\n"
        ev = parse_decomp_for_structs(text)
        assert "PlayerInfo" in ev.named
        assert "a0" not in ev.anonymous

    def test_global_address_offsets_filtered(self) -> None:
        # ``a0 = idx * 0x21c; *(short *)(a0 + 0x100358A0)`` — Kuna folds a
        # global base + index into ``var + 0xADDR``; those are addresses, not
        # member offsets, and must not leak into the layout.
        text = "int a0;\na0 = idx * 0x21c;\nx = *(short *)(a0 + 0x100358A0);\ny = *(char *)(a0 + 0x10);\n"
        ev = parse_decomp_for_structs(text)
        offsets = ev.anonymous["a0"].offsets
        assert set(offsets) == {0x10}  # 0x100358A0 dropped
        assert offsets[0x10] == {1: 1}

    def test_max_offset_override(self) -> None:
        # A 4 MiB image base (0x400000) must filter globals at 0x401000 too.
        text = "int a0;\nx = *(char *)(a0 + 0x401000);\ny = *(char *)(a0 + 0x10);\n"
        ev = parse_decomp_for_structs(text, max_offset=0x400000)
        assert set(ev.anonymous["a0"].offsets) == {0x10}


class TestSynthesize:
    def test_gap_padding(self) -> None:
        out = synthesize_struct("player_slot", {0x0: {"4": 1}, 0x10: {"4": 1}})
        assert "typedef struct player_slot_s {" in out
        assert "int field_0;" in out
        assert "char gap_0004[0xc];" in out
        assert "int field_10;" in out
        assert "} player_slot;" in out

    def test_unknown_width_opaque_field(self) -> None:
        out = synthesize_struct("x", {0x0: {"12": 1}})
        assert "char field_0[0xc];" in out

    def test_unanchored_base_materializes_as_gap(self) -> None:
        # No evidence at 0: the base becomes a gap, never an invented field
        # (an invented int at 0 would overlap a byte at 0x3).
        out = synthesize_struct("hdr", {0x3: {"1": 1}, 0x10: {"4": 1}})
        assert "char gap_0000[0x3];" in out
        assert "char field_3;" in out
        assert "int field_10;" in out
        assert "field_0;" not in out

    def test_overlap_fails_and_unaligned_field_is_bytes(self) -> None:
        with pytest.raises(ValueError, match="Overlap: overlapping field evidence at offset 0x2"):
            synthesize_struct("Overlap", {0: {4: 1}, 2: {2: 1}})
        out = synthesize_struct("Unaligned", {1: {4: 1}, 8: {2: 1}})
        assert "char field_1[0x4];" in out
        assert "short field_8;" in out

    def test_zero_and_negative_field_line_guarded(self) -> None:
        from rebrew.c_syntax.struct_recover import _field_line

        assert _field_line(0, 0) == "\tchar field_0[0x0];"
        assert _field_line(-4, 4) == "\tchar field_-4[0x4];"

    def test_compiler_offsets(self, tmp_path: Path) -> None:
        import shutil
        import subprocess

        cc = shutil.which("cc")
        if cc is None:
            pytest.skip("C compiler unavailable")
        header = synthesize_struct("Layout", {8: {2: 1}, 1: {4: 1}, 12: {4: 1}})
        # Pin the header itself (hex field names: 12 -> field_C), so a
        # layout regression is named here even where no compiler is present;
        # cc below then proves the offsets, not just the spelling.
        assert "char field_1[0x4];" in header
        assert "short field_8;" in header
        assert "int field_C;" in header
        assert "field_10" not in header
        source = tmp_path / "layout.c"
        source.write_text(
            "#include <stddef.h>\n"
            + header
            + "typedef char a[offsetof(Layout, field_1) == 1 ? 1 : -1];\n"
            "typedef char b[offsetof(Layout, field_8) == 8 ? 1 : -1];\n"
            "typedef char c[offsetof(Layout, field_C) == 12 ? 1 : -1];\n"
        )
        subprocess.run([cc, "-fsyntax-only", str(source)], check=True)


class TestRecover:
    def test_aggregates_and_merges(self) -> None:
        decomp = [
            (0x401000, "f1", "PlayerInfo *p;\np->field_0 = 1;\np->field_8 = 2;\n"),
            (0x401100, "f2", "PlayerInfo *q;\nq->field_0 = 1;\nq->field_10 = 2;\n"),
        ]
        results = recover_structs(decomp)
        by_name = {r["name"]: r for r in results}
        assert "PlayerInfo" in by_name
        assert by_name["PlayerInfo"]["new"] is True
        assert by_name["PlayerInfo"]["anonymous"] is False
        assert set(by_name["PlayerInfo"]["offsets"]) == {"0x0", "0x8", "0x10"}

    def test_existing_struct_not_new(self) -> None:
        decomp = [(0x401000, "f", "PlayerInfo *p;\np->field_0 = 1;\n")]
        existing = {"PlayerInfo": "typedef struct player_slot_s {...} PlayerInfo;"}
        results = recover_structs(decomp, existing=existing)
        assert results[0]["new"] is False

    def test_anonymous_aggregated_across_functions(self) -> None:
        decomp = [
            (0x401000, "f1", "int a0;\n*(char *)(a0 + 0x10) = 1;\n"),
            (0x401100, "f2", "int a0;\n*(int *)(a0 + 0x11) = 1;\n"),
        ]
        results = recover_structs(decomp)
        anon = [r for r in results if r["anonymous"]]
        assert len(anon) == 2
        by_va = {r["va"]: r for r in anon}
        assert by_va[0x401000]["var"] == "a0"
        assert by_va[0x401000]["offsets"] == ["0x10"]
        assert by_va[0x401100]["offsets"] == ["0x11"]
        assert by_va[0x401000]["functions"] == 1

    def test_anonymous_semantic_var_gets_type_name(self) -> None:
        decomp = [(0x401000, "f", "int pPlayer;\n*(char *)(pPlayer + 0x10) = 1;\n")]
        results = recover_structs(decomp)
        (r,) = results
        assert r["anonymous"] is True
        assert r["var"] == "pPlayer"
        assert r["semantic"] is True
        assert r["name"] == "Player"  # Hungarian prefix stripped
        assert "typedef struct Player_s {" in r["definition"]

    def test_anonymous_never_auto_applyable_marker(self) -> None:
        decomp = [(0x401000, "f", "int a0;\n*(char *)(a0 + 0x10) = 1;\n")]
        (r,) = recover_structs(decomp)
        assert r["new"] is True
        assert r["anonymous"] is True

    def test_no_evidence_empty(self) -> None:
        assert recover_structs([]) == []


class TestExistingStructs:
    def test_parses_named_structs(self, tmp_path) -> None:
        src = tmp_path / "s.c"
        src.write_text(
            "typedef struct player_slot {\n\tint flags;\n\tchar gap_4[0x10];\n} player_slot;\n",
            encoding="utf-8",
        )
        out = existing_structs([src])
        assert "player_slot" in out
        assert "typedef struct" in out["player_slot"]

    def test_nested_and_multiple_aliases(self, tmp_path: Path) -> None:
        src = tmp_path / "types.h"
        src.write_text(
            "typedef struct { int x; struct { short z; int w; } nested; "
            "union { int a; char b; }; } Existing, Another, *Pointer;\n"
            "typedef struct { int broken; } Broken, ;\n"
        )
        out = existing_structs([src])
        assert set(out) == {"Existing", "Another"}
        assert "nested" not in out


class TestCli:
    def test_recover_via_mocked_decompiler(self, tmp_path, monkeypatch) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        write_source(
            src / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            target_name="SERVER",
            target_binary=tmp_path / "x.exe",
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            root=tmp_path,
        )
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)

        def _fake_fetch(backend, binary, va, root, **_kw: object):
            return "PlayerInfo *p;\np->field_0 = 1;\np->field_8 = 2;\n", backend

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _fake_fetch)
        result = CliRunner().invoke(
            main_mod.app, ["types", "recover", "--functions", "0x401000", "--json"]
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["decompiled"] == 1
        assert any(s["name"] == "PlayerInfo" and s["new"] for s in data["structs"])
        assert "typedef struct PlayerInfo_s {" in data["structs"][0]["definition"]

    def test_anonymous_in_json_output(self, tmp_path, monkeypatch) -> None:
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.app.main as main_mod

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        write_source(
            src / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            target_name="SERVER",
            target_binary=tmp_path / "x.exe",
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            root=tmp_path,
        )
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)

        def _fake_fetch(backend, binary, va, root, **_kw: object):
            return "int a0;\n*(char *)(a0 + 0x10) = 1;\n", backend

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _fake_fetch)
        result = CliRunner().invoke(
            main_mod.app, ["types", "recover", "--functions", "0x401000", "--json"]
        )
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        anon = [s for s in data["structs"] if s["anonymous"]]
        assert len(anon) == 1
        assert anon[0]["var"] == "a0"
        assert anon[0]["semantic"] is False
        assert "typedef struct a0_s {" in anon[0]["definition"]


class TestTypeWidthSharedModel:
    def test_delegates_arrays_to_shared_model(self) -> None:
        from rebrew.c_syntax.struct_recover import type_width

        assert type_width("char[8]") == 8
        assert type_width("int *") == 4

    def test_alias_table_still_covers_decompiler_types(self) -> None:
        from rebrew.c_syntax.struct_recover import type_width

        assert type_width("uint32_t") == 4
        assert type_width("undefined4") == 4
        assert type_width("SomeStruct") is None


class TestFailureEnvelope:
    def test_no_decompilation_json_has_code(self, tmp_path, monkeypatch) -> None:
        """No decompilation exits with an error and reports it in JSON on stderr."""
        from types import SimpleNamespace

        from typer.testing import CliRunner

        import rebrew.app.main as main_mod
        from rebrew.cli import EXIT_ERROR

        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True)
        write_source(
            src / "f.c",
            "/* ADDRESS: SERVER 0x401000 */\nint f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x401000": {"kind": "FUNCTION"}},
            metadata_dir=tmp_path,
        )
        cfg = SimpleNamespace(
            target_name="SERVER",
            target_binary=tmp_path / "x.exe",
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            source_ext=".c",
            root=tmp_path,
        )
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)

        def _fake_fetch(backend, binary, va, root, **_kw: object):
            return None, backend

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _fake_fetch)
        result = CliRunner().invoke(
            main_mod.app, ["types", "recover", "--functions", "0x401000", "--json"]
        )
        assert result.exit_code == EXIT_ERROR
        assert result.stdout.strip() == ""
        data = cli_payload(result)
        assert data["code"] == EXIT_ERROR
        assert "no decompilation obtained" in data["error"]


class TestMemberOffsetCap:
    """The image base caps member offsets; a load failure must be visible."""

    def test_uses_image_base(self, tmp_path, monkeypatch) -> None:
        from types import SimpleNamespace

        import rebrew.formats.binary_loader as bl
        from rebrew.c_syntax import struct_recover as sr

        monkeypatch.setattr(bl, "load_binary", lambda _p: SimpleNamespace(image_base=0x400000))
        cfg = SimpleNamespace(target_binary=tmp_path / "a.exe")
        assert sr._member_offset_cap(cfg) == 0x400000

    def test_unloadable_binary_warns_and_falls_back(self, tmp_path, monkeypatch, capsys) -> None:
        from types import SimpleNamespace

        import rebrew.formats.binary_loader as bl
        from rebrew.c_syntax import struct_recover as sr

        def boom(_p):
            raise OSError("no such binary")

        monkeypatch.setattr(bl, "load_binary", boom)
        cfg = SimpleNamespace(target_binary=tmp_path / "a.exe")
        assert sr._member_offset_cap(cfg) == sr._MAX_MEMBER_OFFSET
        # Rich wraps at the console width, and the message embeds a tmp path.
        assert "member-offset cap" in " ".join(capsys.readouterr().err.split())


class TestRecoverProjectStructs:
    """``recover_project_structs()`` is the importable form of the CLI command."""

    def test_nested_existing_output_is_not_appended(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _player_decompiler)
        target = tmp_path / "structs.h"
        original = "typedef struct { struct { int x; } nested; } PlayerInfo;\n"
        target.write_text(original)
        payload = recover_project_structs(
            cfg, decompiler="kuna", functions="0x401000", output=target, json_output=True
        )
        assert payload["applied"] is None
        assert target.read_text() == original

    def test_unreadable_source_fails_cli_before_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.app.main as main_mod

        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _player_decompiler)
        readable = cfg.reversed_dir / "f.c"
        missing = cfg.reversed_dir / "missing.h"
        monkeypatch.setattr(
            "rebrew.source.discovery.iter_sources", lambda *a, **k: iter([readable, missing])
        )
        target = tmp_path / "structs.h"
        result = CliRunner().invoke(
            main_mod.app,
            ["types", "recover", "--functions", "0x401000", "--output", str(target), "--json"],
        )
        assert result.exit_code != 0
        assert "cannot read struct source" in result.output
        assert "Traceback" not in result.output
        assert not target.exists()

    def test_overlap_cli_fails_before_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.app.main as main_mod

        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)
        monkeypatch.setattr(
            "rebrew.decompiler.fetch_decompilation",
            lambda *a, **_kw: ("Player *p; p->field_0; *(short *)(p + 2);", "kuna"),
        )
        target = tmp_path / "structs.h"
        result = CliRunner().invoke(
            main_mod.app,
            ["types", "recover", "--functions", "0x401000", "--output", str(target), "--json"],
        )
        assert result.exit_code != 0
        assert "overlapping field evidence" in result.output
        assert not target.exists()

    def test_zero_limit_skips_decompilation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project_cfg(tmp_path)

        def unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("a zero limit must not decompile a function")

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", unexpected)
        assert recover_project_structs(
            cfg, decompiler="kuna", all_funcs=True, limit=0, json_output=True
        ) == {"functions": 0, "structs": []}

    def test_negative_limit_is_rejected(self, tmp_path: Path) -> None:
        cfg = _project_cfg(tmp_path)
        with pytest.raises(ValueError, match="limit must be non-negative"):
            recover_project_structs(cfg, decompiler="kuna", all_funcs=True, limit=-1)

    def test_matches_cli_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _player_decompiler)

        payload = recover_project_structs(
            cfg, decompiler="kuna", functions="0x401000", json_output=True
        )

        assert payload["decompiled"] == 1
        assert payload["skipped"] == 0
        assert payload["applied"] is None
        assert any(s["name"] == "PlayerInfo" and s["new"] for s in payload["structs"])

        import rebrew.app.main as main_mod

        result = CliRunner().invoke(
            main_mod.app, ["types", "recover", "--functions", "0x401000", "--json"]
        )
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == payload

    def test_apply_writes_artifact(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _player_decompiler)
        target = tmp_path / "structs.h"
        target.write_text("/* existing */\n", encoding="utf-8")

        payload = recover_project_structs(
            cfg, decompiler="kuna", functions="0x401000", output=target, json_output=True
        )

        assert payload["applied"] == str(target)
        text = target.read_text(encoding="utf-8")
        assert "typedef struct PlayerInfo_s {" in text

    def test_apply_rerun_does_not_duplicate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A second ``--output`` must not append the same typedef again."""
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _player_decompiler)
        target = tmp_path / "structs.h"
        target.write_text("/* existing */\n", encoding="utf-8")

        first = recover_project_structs(
            cfg, decompiler="kuna", functions="0x401000", output=target, json_output=True
        )
        assert first["applied"] == str(target)
        after_first = target.read_text(encoding="utf-8")
        assert after_first.count("typedef struct PlayerInfo_s {") == 1

        second = recover_project_structs(
            cfg, decompiler="kuna", functions="0x401000", output=target, json_output=True
        )
        assert second["applied"] is None
        assert any(s["name"] == "PlayerInfo" and not s["new"] for s in second["structs"])
        assert target.read_text(encoding="utf-8") == after_first

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _player_decompiler)
        target = tmp_path / "structs.h"
        target.write_text("/* existing */\n", encoding="utf-8")

        payload = recover_project_structs(
            cfg, decompiler="kuna", functions="0x401000", output=target, dry_run=True
        )

        assert payload["applied"] is None
        assert target.read_text(encoding="utf-8") == "/* existing */\n"

    def test_empty_selection_payload(self, tmp_path: Path) -> None:
        cfg = _project_cfg(tmp_path)
        cfg.reversed_dir = tmp_path / "empty"
        cfg.reversed_dir.mkdir()
        payload = recover_project_structs(cfg, decompiler="kuna", all_funcs=True, json_output=True)
        assert payload == {"functions": 0, "structs": []}

    def test_no_decompilation_raises(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", lambda *a, **k: (None, "kuna"))
        with pytest.raises(NoDecompilationError):
            recover_project_structs(cfg, decompiler="kuna", functions="0x401000", json_output=True)

    def test_functions_and_filter_are_rejected(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _project_cfg(tmp_path)
        monkeypatch.setattr("rebrew.c_syntax.struct_recover.require_config", lambda **kw: cfg)

        def unexpected(*args: object, **kwargs: object) -> None:
            pytest.fail("conflicting selectors must not decompile")

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", unexpected)
        import rebrew.app.main as main_mod

        result = CliRunner().invoke(
            main_mod.app,
            ["types", "recover", "--functions", "0x401000", "--filter", "nope", "--json"],
        )
        assert result.exit_code == 2, result.output
        assert result.stdout.strip() == ""
        assert "--functions cannot be combined with --filter" in cli_payload(result)["error"]

    def test_bad_va_raises_value_error(self, tmp_path: Path) -> None:
        cfg = _project_cfg(tmp_path)
        with pytest.raises(ValueError, match="Invalid hex VA"):
            recover_project_structs(cfg, decompiler="kuna", functions="nope")


class TestStructRecoverFuzz:
    @settings(max_examples=200, deadline=None)
    @given(st.text(), st.integers(min_value=0x1000, max_value=0x10000000))
    def test_parse_decomp_adversarial_text_no_crash(self, text: str, max_off: int) -> None:
        """Arbitrary strings into parse_decomp_for_structs must never crash
        and must satisfy structural invariants on returned offsets and widths."""
        ev = parse_decomp_for_structs(text, max_offset=max_off)
        for name, struct_ev in ev.named.items():
            assert isinstance(name, str)
            for off, slots in struct_ev.offsets.items():
                assert isinstance(off, int)
                assert 0 <= off < max_off
                for width, count in slots.items():
                    assert isinstance(width, int) and width > 0
                    assert isinstance(count, int) and count > 0

        for var, struct_ev in ev.anonymous.items():
            assert isinstance(var, str)
            for off, slots in struct_ev.offsets.items():
                assert isinstance(off, int)
                assert 0 <= off < max_off
                for width, count in slots.items():
                    assert isinstance(width, int) and width > 0
                    assert isinstance(count, int) and count > 0

    @settings(max_examples=150, deadline=None)
    @given(
        st.from_regex(r"[a-zA-Z_][a-zA-Z0-9_]{0,20}", fullmatch=True),
        st.dictionaries(
            keys=st.integers(min_value=0, max_value=0x10000),
            values=st.dictionaries(
                keys=st.integers(min_value=1, max_value=64),
                values=st.integers(min_value=1, max_value=10),
                min_size=1,
                max_size=3,
            ),
            max_size=15,
        ),
    )
    def test_synthesize_struct_invariants(
        self, name: str, offsets: dict[int, dict[int, int]]
    ) -> None:
        """Struct synthesis must always emit valid C typedef struct blocks with
        bounded gaps and expected field lines."""
        ordered = sorted(
            (off, max(slots, key=lambda w: (slots[w], w))) for off, slots in offsets.items()
        )
        if any(a + width > b for (a, width), (b, _) in itertools.pairwise(ordered)):
            with pytest.raises(ValueError, match="overlapping"):
                synthesize_struct(name, offsets)
            return
        out = synthesize_struct(name, offsets)
        assert out.startswith(f"typedef struct {name}_s {{\n")
        assert out.endswith(f"\n}} {name};\n")
        for off in offsets:
            assert f"field_{off:X}" in out

    @settings(max_examples=150, deadline=None)
    @given(
        st.binary(min_size=1, max_size=64),
        st.integers(min_value=1, max_value=12),
    )
    def test_parse_decomp_seed_corpus_mutation(self, noise: bytes, n_flips: int) -> None:
        """Byte/character mutations of realistic decompiler snippets must
        parse without unhandled exceptions and maintain valid invariants."""
        seed = (
            "PlayerInfo *p;\n"
            "unsigned int *v1;\n"
            "short *a0;\n"
            "if (*(char *)(a0 + 0x10) == '\\x01') {\n"
            "    v1 = (unsigned int *)((unsigned int)*(unsigned char *)(a0 + 3) * 0x264264 + 0x101deb00);\n"
            "}\n"
            "p->field_0 = 1;\n"
            "p->field_10 = 2;\n"
            "*(int *)(p + 0x8) = 1;\n"
            "x = *(int *)&a0[10];\n"
            "y = a0[4];\n"
        )
        chars = bytearray(seed.encode("utf-8"))
        for i, b in enumerate(noise[:n_flips]):
            idx = (b + i * 11) % len(chars)
            chars[idx] ^= 0xFF if b & 1 else (b or 1)
        if len(noise) >= 2 and noise[0] & 0x80:
            cut = (noise[1] % max(1, len(chars) // 4)) + 1
            mid = len(chars) // 3
            del chars[mid : mid + cut]
        mutated_text = chars.decode("latin1")
        ev = parse_decomp_for_structs(mutated_text)
        assert isinstance(ev.named, dict)
        assert isinstance(ev.anonymous, dict)
        # Invariants a mutation must never break: offsets are capped and
        # widths/counts positive.  A parser that mints a negative offset
        # or zero width from mutated bytes fails here, not on type alone.
        for table in (ev.named, ev.anonymous):
            for key, evidence in table.items():
                assert isinstance(key, str) and key
                for offset, widths in evidence.offsets.items():
                    assert 0 <= offset <= 0x1000000, (key, offset)
                    for width, count in widths.items():
                        assert width > 0 and count > 0, (key, offset, width, count)


def test_a_line_comment_is_not_a_declared_type() -> None:
    """kuna v1.994 annotates variables with `// reg`; the last word must not type the next line's `*p`."""
    text = "void f(void)\n{\n  int v1; // Foo\n  *p = 1;\n  p->field_8 = 2;\n}\n"
    result = parse_decomp_for_structs(text)
    assert "Foo" not in result.named


# Recorded from kuna v1.994 on skifree32 ski32.exe 0x401350. kuna v1.160 wrote the same accesses
# as `*(unsigned char *)(a0 + 0x4c)`, `*(int *)(a0 + 4)` and `*(unsigned int *)(a0 + 0x4c)`.
_KUNA_994_CAST_INDEX = """void sub_401350(void *a0) // return-dupe
{
  if (!a0)
    sub_401240();
  if (((unsigned char *)a0)[0x4c] & 1)
    return;
  if (((int *)a0)[1])
    *(unsigned int *)(((int *)a0)[1] + 4) = 0;
  ((unsigned int *)a0)[0x13] = ((unsigned int *)a0)[0x13] | 8;
}
"""


def test_cast_then_index_accesses_are_struct_evidence() -> None:
    """`((T *)p)[N]` is byte offset N * sizeof(T) from p, with T's width."""
    result = parse_decomp_for_structs(_KUNA_994_CAST_INDEX)
    assert {off: sorted(slots) for off, slots in result.anonymous["a0"].offsets.items()} == {
        0x4: [4],
        0x4C: [1, 4],
    }


def test_cast_then_index_through_a_pointer_element_type() -> None:
    """Recorded from kuna v1.994 on ski32.exe 0x401540: `a1 = ((void **)a1)[2];` is offset 8, width 4."""
    text = (
        "void sub_401540(void *a1)\n{\n  void **v1;\n  a1 = ((void **)a1)[2];\n"
        "  v1 = &((void **)a1)[2];\n  ((unsigned int *)a1)[8] = 0;\n}\n"
    )
    result = parse_decomp_for_structs(text)
    assert {off: sorted(slots) for off, slots in result.anonymous["a1"].offsets.items()} == {
        0x8: [4],
        0x20: [4],
    }


def test_struct_evidence_work_is_bounded_by_candidate_expressions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from rebrew.c_syntax import struct_recover

    source = "void f(Widget *p, int x) {" + "x += 1;" * 1000 + "p->field_8 = x;}"
    selected = []
    collect = struct_recover._evidence_nodes

    def counted(tree):
        nodes = collect(tree)
        selected.append(len(nodes))
        return nodes

    monkeypatch.setattr(struct_recover, "_evidence_nodes", counted)
    result = parse_decomp_for_structs(source)
    assert result.named["Widget"].offsets == {8: {4: 1}}
    assert len(selected) == 1 and 0 < selected[0] <= 8


def test_named_types_of_a_var_less_access_come_in_one_order_in_every_process() -> None:
    """A var-less access counts toward every named base type, which were iterated as a set."""
    types = ["Alpha", "Beta", "Gamma", "Delta", "Epsilon", "Zeta"]
    decls = "".join(f"  {name} *v{i};\n" for i, name in enumerate(types))
    text = (
        f"void f(void *p, void *x)\n{{\n{decls}"
        "  ((int *)0)->field_8 = 1;\n  (*(Alpha **)p)->field_4 = 2;\n}\n"
    )
    script = (
        "import sys\n"
        "from rebrew.c_syntax.struct_recover import parse_decomp_for_structs\n"
        "print(list(parse_decomp_for_structs(sys.stdin.read()).named))\n"
    )
    outputs = outputs_under_hash_seeds(script, text)
    assert outputs[0] == repr(sorted(types)) + "\n"
    assert set(outputs) == {outputs[0]}
