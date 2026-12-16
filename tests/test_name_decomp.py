"""Tests for rebrew.c_syntax.name_decomp: applying known struct names to decompiler output."""

import json
from types import SimpleNamespace
from typing import ClassVar
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from decompiler_engine import offer_decompilers
from source_util import write_source
from typer.testing import CliRunner

from rebrew.c_syntax.name_decomp import (
    apply_known_names,
    struct_definitions_to_layouts,
    struct_field_layout,
)

_RAW_DECOMP = "int a0;\n*(char *)(a0 + 0x10) = 1;\n"
_NAMED_DECOMP = "int a0;\n*(char *)(a0 + 0x10) = 1;\n*(int *)(a0 + 0x14) = 2;\n"
_COMMAND_SRC = (
    "\ntypedef struct command_s {\n\tchar gap_0000[0x10];\n\tchar field_10;\n"
    "\tchar gap_0011[0x3];\n\tint field_14;\n} command_s;\n"
    "/* ADDRESS: SERVER 0x401000 */\nint f(void) { return 0; }\n"
)
_PLAIN_SRC = "/* ADDRESS: SERVER 0x401000 */\nint f(void) { return 0; }\n"


def _project_cfg(tmp_path: Path, *, source: str = _PLAIN_SRC) -> SimpleNamespace:
    """Minimal on-disk project for the decompile CLI tests."""
    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True)
    write_source(
        src / "f.c",
        source,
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


def _stub_decompiler(text: str):
    """Return a ``fetch_decompilation`` stub that always yields *text*."""

    def _fetch(backend, binary, va, root, **_kw: object):
        return text, backend

    return _fetch


def _patch_decompile_cli(monkeypatch, cfg: SimpleNamespace, text: str) -> None:
    monkeypatch.setattr("rebrew.c_syntax.name_decomp.require_config", lambda **kw: cfg)
    monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", _stub_decompiler(text))
    offer_decompilers(monkeypatch, "kuna")


class TestFieldLayout:
    def test_typed_fields_and_gaps(self) -> None:
        lay = struct_field_layout(
            "typedef struct player_slot {\n\tint flags;\n\tchar gap_0004[0x264260];\n} player_slot;\n"
        )
        assert lay.complete
        assert lay.fields[0] == ("flags", 4)
        assert lay.fields[4] == ("gap_0004", 0x264260)
        assert lay.size == 0x264264

    def test_opaque_and_multi_dim_arrays(self) -> None:
        lay = struct_field_layout(
            "typedef struct md {\n\tchar field_0[0xc];\n\tchar tbl[2][4];\n} md;\n"
        )
        assert lay.complete
        assert lay.fields[0] == ("field_0", 0xC)
        assert lay.fields[0xC] == ("tbl", 8)

    def test_octal_and_suffixed_dimensions(self) -> None:
        lay = struct_field_layout("typedef struct o {\n\tchar oct[010];\n\tchar hx[0x10u];\n} o;\n")
        assert lay.complete
        assert lay.fields[0] == ("oct", 8)
        assert lay.fields[8] == ("hx", 16)
        assert lay.size == 24

    def test_pointer_and_unsigned_fields(self) -> None:
        lay = struct_field_layout("typedef struct p {\n\tunsigned short w;\n\tint *next;\n} p;\n")
        assert lay.complete
        assert lay.fields[0] == ("w", 2)
        assert lay.fields[2] == ("next", 4)

    def test_bitfield_marks_incomplete(self) -> None:
        lay = struct_field_layout("typedef struct bf {\n\tint a : 4;\n\tint b;\n} bf;\n")
        assert not lay.complete

    def test_embedded_struct_marks_incomplete(self) -> None:
        lay = struct_field_layout("typedef struct emb {\n\tstruct inner x;\n\tint b;\n} emb;\n")
        assert not lay.complete

    def test_unsized_array_marks_incomplete(self) -> None:
        lay = struct_field_layout("typedef struct u {\n\tint a;\n\tchar x[];\n} u;\n")
        assert not lay.complete

    def test_symbolic_dim_marks_incomplete(self) -> None:
        lay = struct_field_layout("typedef struct s {\n\tchar buf[N];\n} s;\n")
        assert not lay.complete

    def test_parenthesized_pointer_array_keeps_the_next_field(self) -> None:
        """``int (*table[4])`` is four pointers, and the next field stays.

        The name sits inside parentheses, so the line was not a field and
        the struct was incomplete. ``char (*row)[4]`` stays one pointer.
        """
        lay = struct_field_layout("typedef struct s {\n\tint (*table[4]);\n\tint tail;\n} s;\n")
        assert lay.complete
        assert lay.fields[0] == ("table", 16)
        assert lay.fields[16] == ("tail", 4)
        assert lay.size == 20

        row = struct_field_layout("typedef struct r {\n\tchar (*row)[4];\n\tint tail;\n} r;\n")
        assert row.complete
        assert row.fields[0] == ("row", 4)
        assert row.fields[4] == ("tail", 4)
        assert row.size == 8

        bare = struct_field_layout("typedef struct b {\n\tint *rows[4];\n} b;\n")
        assert bare.complete
        assert bare.fields[0] == ("rows", 16)

    def test_constant_expression_dimension(self) -> None:
        """``[2 + 2]`` is four bytes. The line parser used to mark the
        struct incomplete and drop the following field."""
        lay = struct_field_layout("typedef struct e {\n\tchar expr[2 + 2];\n\tint tail;\n} e;\n")
        assert lay.complete
        assert lay.fields[0] == ("expr", 4)
        assert lay.fields[4] == ("tail", 4)
        assert lay.size == 8

    def test_multiword_scalar_fields(self) -> None:
        """The line parser keeps ``long long`` and ``long double`` as one type.

        A single-word base treated ``long`` as the type and ``long`` as the
        field name, so the struct was incomplete and the real field was
        dropped.  The layout stays packed: no alignment padding.
        """
        lay = struct_field_layout(
            "typedef struct w {\n"
            "\tlong long *p;\n"
            "\tlong long x;\n"
            "\tunsigned long long y;\n"
            "\tlong double z;\n"
            "\tshort int s;\n"
            "\tlong int n;\n"
            "\tlong long int q;\n"
            "} w;\n"
        )
        assert lay.complete
        assert lay.fields[0] == ("p", 4)
        assert lay.fields[4] == ("x", 8)
        assert lay.fields[12] == ("y", 8)
        assert lay.fields[20] == ("z", 8)
        assert lay.fields[28] == ("s", 2)
        assert lay.fields[30] == ("n", 4)
        assert lay.fields[34] == ("q", 8)
        assert lay.size == 42

    @pytest.mark.parametrize(
        ("bound", "size"),
        [
            ("7 / 2", 3),
            ("1 << 1", 2),
            ("4 + -2", 2),
            ("15 & 7", 7),
            ("(2)", 2),
            ("(int)2", 2),
            ("0 ? 8 : 2", 2),
            ("(2, 3)", 3),
            ("sizeof(short)", 2),
            ("2 == 2", 1),
            ("0 || 1", 1),
            ("'\\n'", 10),
            ('sizeof("hi")', 3),
            ("sizeof(wchar_t)", 2),
            ("sizeof(L'A')", 2),
            ("sizeof(bool)", 1),
            ("sizeof(wchar_t[3])", 6),
        ],
    )
    def test_bound_keeps_packed_field(self, bound: str, size: int) -> None:
        """A non-plain-decimal bound is packed: ``int field_N`` stays at N.

        Natural alignment would move it; the decompiler layout wins.
        """
        defs = {
            "pack_s": (
                f"typedef struct pack_s {{\n\tchar gap_0000[{bound}];\n"
                f"\tint field_{size:X};\n}} pack_s;\n"
            ),
        }
        lay = struct_definitions_to_layouts(defs)["pack_s"]
        assert lay.complete
        assert lay.fields[0] == ("gap_0000", size)
        assert lay.fields[size] == (f"field_{size:X}", 4)


class TestApplyKnownNames:
    _DEFS: ClassVar[dict[str, str]] = {
        "command_s": (
            "typedef struct command_s {\n"
            "\tchar gap_0000[0x3];\n"
            "\tchar field_3;\n"
            "\tchar gap_0004[0x2];\n"
            "\tint field_6;\n"
            "\tchar gap_000A[0x6];\n"
            "\tchar field_10;\n"
            "\tchar gap_0011[0x3];\n"
            "\tint field_14;\n"
            "\tint field_18;\n"
            "} command_s;\n"
        ),
    }

    _KUNA = """unsigned int sub_1000d350(int a0,int a1,char *a2) // return-dupe
{
  short *v2;
  v2 = a0;
  *(char *)(a0 + 0x10) = dat_10030b6c;
  if (*(int *)(a0 + 0x12) != -1) {
    v3 = a0 + 0x14;
    sub_1000b1c0(a0 + 0x10);
    x = *(unsigned int *)&v2[10];
    y = *(int *)(a0 + 0x18);
  }
  return 0;
}
"""

    def test_param_typed_and_accesses_rewritten(self) -> None:
        out = apply_known_names(self._KUNA, self._DEFS)
        code = out.code
        lines = code.split("\n")
        assert lines[0].startswith("unsigned int sub_1000d350(command_s *a0,int a1,char *a2)")
        assert "a0->field_10 = dat_10030b6c;" in code
        assert "v3 = &a0->field_14;" in code
        assert "sub_1000b1c0(&a0->field_10);" in code
        assert "y = a0->field_18;" in code
        # array-index form through the alias (v2 = a0; short *v2 → elem 2, idx 10 → 0x14)
        assert "x = v2->field_14;" in code
        # offset inside a declared gap (0x12 ⊂ gap_0011) is left alone
        assert "if (*(int *)(a0 + 0x12) != -1)" in code
        # unmatched params untouched
        assert "int a1,char *a2" in lines[0]
        # applied report
        a0_applied = [a for a in out.applied if a["var"] == "a0"]
        assert len(a0_applied) == 1
        assert a0_applied[0]["struct"] == "command_s"
        assert set(a0_applied[0]["offsets"]) == {"0x10", "0x12", "0x18"}

    def test_hex_array_index_rewritten(self) -> None:
        """``v2[0xA]`` is the same offset as ``v2[10]`` on a ``short *``."""
        text = (
            "unsigned int sub_1000d350(int a0)\n"
            "{\n"
            "  short *v2;\n"
            "  v2 = a0;\n"
            "  *(char *)(a0 + 0x10) = 1;\n"
            "  x = *(unsigned int *)&v2[0xA];\n"
            "  return 0;\n"
            "}\n"
        )
        out = apply_known_names(text, self._DEFS)
        assert "x = v2->field_14;" in out.code

    def test_bare_index_keeps_value_and_address(self) -> None:
        """``p[i]`` is a load and ``&p[i]`` is an address. The space before
        the variable stays. A matching element width drops the cast."""
        defs = {
            "slot_s": ("typedef struct slot_s {\n\tshort field_0;\n\tshort field_2;\n} slot_s;\n"),
        }
        text = "int a0;\nshort *p;\np = a0;\n*(short *)(a0 + 0) = 1;\ny = p[1];\nz = &p[0x1];\n"
        out = apply_known_names(text, defs)
        assert "y = p->field_2;" in out.code
        assert "z = &p->field_2;" in out.code

        wide = "int a0;\nshort *p;\np = a0;\n*(char *)(a0 + 0x10) = 1;\ny = p[0x8];\nz = &p[0x8];\n"
        out = apply_known_names(wide, self._DEFS)
        assert "y = *(short *)&p->field_10;" in out.code
        assert "z = (short *)&p->field_10;" in out.code

    def test_long_long_index_stride(self) -> None:
        """``long long *p`` indexes by 8, not by the trailing word ``long``."""
        defs = {
            "wide_s": (
                "typedef struct wide_s {\n\tchar gap_0000[0x8];\n\tdouble field_8;\n} wide_s;\n"
            ),
        }
        text = "int a0;\nlong long *p;\np = a0;\ny = p[1];\n"
        out = apply_known_names(text, defs)
        assert "y = p->field_8;" in out.code

    def test_width_mismatch_keeps_cast(self) -> None:
        text = "int a0;\n*(short *)(a0 + 0x18) = 1;\n"
        out = apply_known_names(text, self._DEFS)
        assert "*(short *)&a0->field_18 = 1;" in out.code

    def test_named_cast_type_untouched(self) -> None:
        text = "int a0;\nx = *(OtherType *)(a0 + 0x14);\n"
        out = apply_known_names(text, self._DEFS)
        assert "*(OtherType *)(a0 + 0x14)" in out.code

    def test_unmatched_var_untouched(self) -> None:
        text = "int a5;\n*(int *)(a5 + 0x50) = 1;\n"
        out = apply_known_names(text, self._DEFS)
        assert out.code == text
        assert out.applied == []

    def test_bare_int_arithmetic_not_rewritten(self) -> None:
        """A bare ``var + N`` on a plain int (no deref/cast/index evidence)
        is integer arithmetic, not a member access."""
        text = "int a0;\nint i;\nfor (i = 0; i < 4; i++) { x = a0 + 0x10; }\n"
        out = apply_known_names(text, self._DEFS)
        assert out.code == text
        assert out.applied == []

    def test_pointer_width_from_arch(self) -> None:
        defs = {"p": "typedef struct p {\n\tint *next;\n} p;\n"}
        lay32 = struct_field_layout(defs["p"], pointer_width=4)
        assert lay32.fields[0] == ("next", 4)
        assert lay32.size == 4
        lay16 = struct_field_layout(defs["p"], pointer_width=2)
        assert lay16.fields[0] == ("next", 2)
        assert lay16.size == 2
        lay64 = struct_field_layout(defs["p"], pointer_width=8)
        assert lay64.fields[0] == ("next", 8)
        assert lay64.size == 8

    def test_global_address_offsets_untouched(self) -> None:
        # 0x100358A0 is an image-base address, not a field — no rewrite.
        text = "int a0;\na0 = idx * 0x21c;\nx = *(short *)(a0 + 0x100358A0);\n"
        out = apply_known_names(text, self._DEFS)
        assert "*(short *)(a0 + 0x100358A0)" in out.code

    def test_no_definitions_no_change(self) -> None:
        text = "int a0;\n*(char *)(a0 + 0x10) = 1;\n"
        out = apply_known_names(text, {})
        assert out.code == text
        assert out.applied == []

    def test_smallest_struct_wins(self) -> None:
        defs = {
            "big_s": (
                "typedef struct big_s {\n\tchar gap_0000[0x10];\n\tchar field_10;\n"
                "\tchar gap_0011[0x3];\n\tint field_14;\n\tchar tail[0x20];\n} big_s;\n"
            ),
            "sml_s": (
                "typedef struct sml_s {\n\tchar gap_0000[0x10];\n\tchar field_10;\n"
                "\tchar gap_0011[0x3];\n\tint field_14;\n} sml_s;\n"
            ),
        }
        text = "int a0;\n*(char *)(a0 + 0x10) = 1;\n*(int *)(a0 + 0x14) = 2;\n"
        out = apply_known_names(text, defs)
        assert out.applied[0]["struct"] == "sml_s"
        assert "a0->field_10 = 1;" in out.code
        assert "a0->field_14 = 2;" in out.code

    def test_incomplete_struct_never_matches(self) -> None:
        defs = {"bf": "typedef struct bf {\n\tint a : 4;\n\tchar field_10;\n} bf;\n"}
        text = "int a0;\n*(char *)(a0 + 0x10) = 1;\n"
        out = apply_known_names(text, defs)
        assert out.code == text

    def test_unsigned_return_type_not_clobbered(self) -> None:
        text = "unsigned int sub_1000efb0(int a0) // return-dupe\n{\n  if (*(char *)(a0 + 0x10) == 1) return 0;\n}\n"
        out = apply_known_names(text, self._DEFS)
        assert out.code.startswith("unsigned int sub_1000efb0(command_s *a0)")


class TestCli:
    @pytest.mark.parametrize(("backend", "command"), [("r2ghidra", "pdg"), ("r2dec", "pdd")])
    @pytest.mark.parametrize("save_succeeds", [True, False])
    def test_radare_project_save(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        backend: str,
        command: str,
        save_succeeds: bool,
    ) -> None:
        from rebrew import decompiler
        from rebrew.app.main import app

        cfg = _project_cfg(tmp_path)
        cfg.target_binary.touch()
        monkeypatch.setattr("rebrew.c_syntax.name_decomp.require_config", lambda **kw: cfg)
        offer_decompilers(monkeypatch, backend)
        monkeypatch.setattr(decompiler, "_find_re_tool", lambda: "r2")
        project_paths: list[Path] = []
        queries: list[str] = []

        def run(argv: list[str], **_kwargs: object) -> SimpleNamespace:
            if "-p" in argv:
                assert Path(argv[3]) == project_paths[-1]
                assert project_paths[-1].is_file()
                queries.append(argv[5])
                return SimpleNamespace(returncode=0, stdout=_RAW_DECOMP, stderr="")
            project = Path(argv[3].removeprefix("aaa; Ps ").removesuffix("; q"))
            assert project.parent.is_dir() and not project.exists()
            project_paths.append(project)
            if save_succeeds:
                project.write_text("project script", encoding="utf-8")
            return SimpleNamespace(
                returncode=0,
                stdout="",
                stderr="" if save_succeeds else "ERROR: Cannot save project",
            )

        monkeypatch.setattr(decompiler, "run_process_group", run)
        try:
            for _ in range(2):
                result = CliRunner().invoke(
                    app, ["decompile", "0x401000", "--decompiler", backend, "--json"]
                )
                if save_succeeds:
                    assert result.exit_code == 0, result.output
                    assert _RAW_DECOMP.strip() == cli_payload(result)["code"]
                else:
                    assert result.exit_code == 2, result.output
                    assert "Cannot save project" in json.loads(result.stderr)["error"]["message"]
            if save_succeeds:
                assert len(project_paths) == 1
                assert queries == [f"s 0x00401000; af; {command}"] * 2
            else:
                assert len(project_paths) == 2
                assert not queries
                assert all(not path.parent.exists() for path in project_paths)
        finally:
            decompiler._clear_re_projects()

    def test_decompile_named_via_mocked_backend(self, tmp_path, monkeypatch) -> None:
        import rebrew.app.main as main_mod

        _patch_decompile_cli(
            monkeypatch, _project_cfg(tmp_path, source=_COMMAND_SRC), _NAMED_DECOMP
        )
        result = CliRunner().invoke(main_mod.app, ["decompile", "0x401000", "--named", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["backend"] == "kuna"
        assert data["named"] is True
        assert "a0->field_10 = 1;" in data["code"]
        assert "a0->field_14 = 2;" in data["code"]
        assert data["applied"][0]["var"] == "a0"
        assert data["applied"][0]["struct"] == "command_s"

    def test_decompile_output_writes_file_not_stdout(self, tmp_path, monkeypatch) -> None:
        import rebrew.app.main as main_mod

        _patch_decompile_cli(monkeypatch, _project_cfg(tmp_path), _RAW_DECOMP)
        out = tmp_path / "decomp.c"
        result = CliRunner().invoke(main_mod.app, ["decompile", "0x401000", "--output", str(out)])
        assert result.exit_code == 0, result.output
        assert out.read_text(encoding="utf-8") == _RAW_DECOMP
        assert "*(char *)(a0 + 0x10) = 1;" not in result.output
        assert "wrote" in result.output

    def test_decompile_raw_without_named(self, tmp_path, monkeypatch) -> None:
        import rebrew.app.main as main_mod

        _patch_decompile_cli(monkeypatch, _project_cfg(tmp_path), _RAW_DECOMP)
        result = CliRunner().invoke(main_mod.app, ["decompile", "0x401000", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["named"] is False
        assert data["applied"] == []
        assert "*(char *)(a0 + 0x10) = 1;" in data["code"]


class TestCliDecompilerNotAvailable:
    @pytest.mark.parametrize(
        ("decompiler", "detail"),
        [
            ("kuna", "kuna is not installed"),
            ("ghidra", "the configured Ghidra endpoint did not answer"),
            ("angr", "angr requires the [prove] extra"),
        ],
    )
    def test_a_decompiler_that_cannot_run_is_refused_before_it_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, decompiler: str, detail: str
    ) -> None:
        """The CLI reads the same states as ``rebrew.vocabulary`` and ``rebrew doctor``."""
        import shutil
        import socket

        import rebrew.app.main as main_mod
        from rebrew import decompiler as dc

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        monkeypatch.setenv("REBREW_GHIDRA_MCP_ENDPOINT", f"http://127.0.0.1:{port}/mcp/message")
        monkeypatch.setattr(dc, "_states", {})
        monkeypatch.setattr("rebrew.angr_analysis.angr_available", lambda: False)
        real = shutil.which
        monkeypatch.setattr(
            dc.shutil,
            "which",
            lambda name, *a, **k: None if name == "kuna" else real(name, *a, **k),
        )

        def ran(*_args: object, **_kwargs: object) -> object:
            raise AssertionError("the decompiler ran")

        monkeypatch.setattr("rebrew.decompiler.fetch_decompilation", ran)
        cfg = SimpleNamespace(target_binary=tmp_path / "x.exe", root=tmp_path)
        monkeypatch.setattr("rebrew.c_syntax.name_decomp.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(
            main_mod.app, ["decompile", "0x401000", "--decompiler", decompiler, "--json"]
        )
        assert result.exit_code != 0
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert error == {
            "kind": "decompiler_not_available",
            "message": f"decompiler '{decompiler}' is not available here: {detail}",
            "hint": "",
        }


class TestSharedModelLayouts:
    def test_aligned_offsets(self) -> None:
        from rebrew.c_syntax.name_decomp import struct_definitions_to_layouts

        layouts = struct_definitions_to_layouts(
            {"P": "typedef struct { char a; int b; short c; } P;"}
        )
        lay = layouts["P"]
        assert lay.complete is True
        assert lay.fields == {0: ("a", 1), 4: ("b", 4), 8: ("c", 2)}
        assert lay.size == 12

    def test_incomplete_struct_marks(self) -> None:
        from rebrew.c_syntax.name_decomp import struct_definitions_to_layouts

        layouts = struct_definitions_to_layouts(
            {"Q": "typedef struct { int a; unsigned b : 3; } Q;"}
        )
        assert layouts["Q"].complete is False


# Recorded from kuna v1.994 on test_sse2.exe 0x401580: its variable annotations end a line with a
# register name, and the next line starts with `*dat_42c28c = 1;`, which read as `dl *dat_42c28c`.
_KUNA_994_ANNOTATED = """unsigned int sub_401580(void)
{
  short v1; // dx
  unsigned char v5; // dl

  *dat_42c28c = 1;
  *dat_42c290 = 1;
}
"""


def test_line_comments_are_not_pointer_declaration_types() -> None:
    from rebrew.c_syntax.name_decomp import _pointer_vars

    assert _pointer_vars(_KUNA_994_ANNOTATED) == set()
