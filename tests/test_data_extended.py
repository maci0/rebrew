"""Extended tests for rebrew.data: scanning, rendering, header generation, and CLI behavior."""

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cli_json import cli_payload
from source_util import write_source, write_store_fixture
from typer.testing import CliRunner

from rebrew.data.annotate import (
    _emit_extern_decl,
    gen_globals_header,
    patch_data_fields,
)
from rebrew.data.cli import _generate_bss_fix
from rebrew.data.render import (
    render_bss,
    render_globals,
    render_summary,
    section_summary,
)
from rebrew.data.scan import (
    BssEntry,
    BssGap,
    BssReport,
    GlobalEntry,
    ScanResult,
    enrich_with_sections,
    outside_sections_text,
    scan_data_annotations,
    scan_globals,
)


def _cfg(tmp_path: Path, **overrides: object) -> SimpleNamespace:
    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True, exist_ok=True)
    defaults: dict = {
        "root": tmp_path,
        "target_name": "SERVER",
        "target_binary": tmp_path / "fake.dll",
        "reversed_dir": src,
        "metadata_dir": tmp_path,
        "module": "SERVER",
        "source_ext": ".c",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _set(cfg: SimpleNamespace, field: str, specs: list[str], *, dry_run: bool = False) -> Any:
    """Return the rows that `rebrew data set --<field>` plans for *specs*."""
    return patch_data_fields(cfg, {field: specs}, dry_run=dry_run)["set"]


def _console(buf: object | None = None) -> object:
    from io import StringIO

    from rich.console import Console

    if buf is None:
        buf = StringIO()
    return Console(file=buf, force_terminal=True, width=120, no_color=True, highlight=False)


class TestScanGlobalsBranches:
    def test_global_annotation_without_declaration_warns(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* no declaration yet */\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        with pytest.warns(UserWarning, match="has no name"):
            scan_globals(cfg.reversed_dir, cfg)

    def test_non_extern_decl_fallback_name(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals.get("g_counter")
        assert entry is not None
        assert entry.va == 0x1000
        assert entry.annotated is True

    def test_va_filled_from_annotated_file(self, tmp_path: Path) -> None:
        """An extern-only file (sorted first) makes a VA-less entry; a later file's GLOBAL annotation fills the VA."""
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "a_extern.c").write_text("extern int g_data;\n", encoding="utf-8")
        write_source(
            cfg.reversed_dir / "b_annotated.c",
            "/* ADDRESS: SERVER 0x2000 */\nextern int g_data;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals["g_data"]
        assert entry.va == 0x2000
        assert entry.annotated is True
        assert entry.declared_in == ["a_extern.c", "b_annotated.c"]

    def test_annotated_entry_survives_later_extern_file(self, tmp_path: Path) -> None:
        """Reverse order keeps the annotated entry.

        An extern-only file sorted last forked a duplicate ``(name, 0)`` entry
        that the final pass wrote over the annotated one."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a_annotated.c",
            "/* ADDRESS: SERVER 0x2000 */\nextern int g_data;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        (cfg.reversed_dir / "b_extern.c").write_text("extern int g_data;\n", encoding="utf-8")
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals["g_data"]
        assert entry.va == 0x2000
        assert entry.annotated is True
        assert entry.declared_in == ["a_annotated.c", "b_extern.c"]

    def test_scan_data_annotations_missing_dir(self, tmp_path: Path) -> None:
        assert scan_data_annotations(tmp_path / "nope") == []

    def test_data_annotation_scan_skips_function_prototypes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The data list does not need calling conventions, so it does not parse them."""
        import rebrew.c_syntax.parser as c_parser

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "g.c",
            "/* ADDRESS: SERVER 0x2000 */\nint g_data;\n"
            "/* ADDRESS: SERVER 0x1000 */\nint helper(void) { return g_data; }\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x2000": {"kind": "GLOBAL"},
                "SERVER.0x1000": {"kind": "FUNCTION"},
            },
        )
        calls = {"n": 0}
        real = c_parser.function_signatures

        def counting(text: str) -> dict:
            calls["n"] += 1
            return real(text)

        monkeypatch.setattr(c_parser, "function_signatures", counting)
        entries = scan_data_annotations(cfg.reversed_dir, cfg)
        assert any(row["name"] == "g_data" and row["va"] == "0x00002000" for row in entries)
        assert calls["n"] == 0

    def test_data_annotation_overlays_row_from_another_file(self, tmp_path: Path) -> None:
        """The batch load still applies a keyed row whose ``file`` is elsewhere."""
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "g.c",
            "/* ADDRESS: SERVER 0x2000 */\nint g_data;\n",
            encoding="utf-8",
        )
        set_data_field(cfg.metadata_dir, 0x2000, "file", "src/other.c", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "name", "g_data", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "size", 16, "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "section", ".data", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "note", "overlaid", "SERVER")

        entries = scan_data_annotations(cfg.reversed_dir, cfg)

        assert entries == [
            {
                "va": "0x00002000",
                "name": "g_data",
                "size": 16,
                "section": ".data",
                "note": "overlaid",
                "filepath": "g.c",
            }
        ]


class TestEmitExternDecl:
    def test_no_type_is_omitted(self) -> None:
        """No declared type, no declaration: a `char` guess would clash with the real one in its TU."""
        assert _emit_extern_decl({"name": "g_buf"}) is None

    @pytest.mark.parametrize(
        ("name", "declared", "expected"),
        [
            pytest.param("g_x", "int", "extern int g_x;", id="scalar_type"),
            pytest.param(
                "g_arr", "unsigned char[16]", "extern unsigned char g_arr[16];", id="array_type"
            ),
            pytest.param(
                "g_rterrlist",
                "struct rterr_entry[18]",
                "extern struct rterr_entry g_rterrlist[18];",
                id="struct_array_type",
            ),
            pytest.param(
                "g_hook",
                "void (__cdecl *)(int)",
                "extern void (__cdecl *g_hook)(int);",
                id="function_pointer_type",
            ),
        ],
    )
    def test_decl_attaches_name_to_declarator(
        self, name: str, declared: str, expected: str
    ) -> None:
        assert _emit_extern_decl({"name": name, "type": declared}) == expected

    def test_function_pointer_with_pointer_arguments(self) -> None:
        """The first `(*` group is the declarator; a later `void *` is not."""
        assert (
            _emit_extern_decl(
                {"name": "g_h", "type": "int (__stdcall *)(void *, unsigned int, void *)"}
            )
            == "extern int (__stdcall *g_h)(void *, unsigned int, void *);"
        )

    def test_plain_pointer_type_unchanged(self) -> None:
        assert _emit_extern_decl({"name": "p", "type": "void *"}) == "extern void * p;"

    def test_nested_bracket_array_type(self) -> None:
        """A bound that contains brackets stays attached to the name.

        ``char[sizeof(wchar_t[3])]`` was emitted as
        ``extern char[sizeof(wchar_t[3])] g;``, which is not a declaration.
        ``char[2][4]`` kept only the last dimension on the name.
        """
        assert (
            _emit_extern_decl({"name": "g_wide", "type": "char[sizeof(wchar_t[3])]"})
            == "extern char g_wide[sizeof(wchar_t[3])];"
        )
        assert (
            _emit_extern_decl({"name": "g_rows", "type": "char[2][4]"})
            == "extern char g_rows[2][4];"
        )

    def test_pointer_to_array_type(self) -> None:
        """A pointer to an array keeps the brackets on the array, not the name.

        ``char (*)[4]`` was emitted as ``extern char (*) g[4];``. The
        brackets name the array the pointer addresses.
        """
        assert (
            _emit_extern_decl({"name": "g_row", "type": "char (*)[4]"})
            == "extern char (*g_row)[4];"
        )
        assert (
            _emit_extern_decl({"name": "g_wide", "type": "unsigned char (*)[sizeof(wchar_t[3])]"})
            == "extern unsigned char (*g_wide)[sizeof(wchar_t[3])];"
        )

    def test_sizeof_pointer_in_bound_keeps_the_name(self) -> None:
        """A ``(*)`` inside the bound is not where the name goes.

        ``char[sizeof(char (*)[4])]`` was emitted as
        ``extern char[sizeof(char (*g)[4])];``. ``char (**)[4]`` was
        ``extern char (**) g[4]``.
        """
        assert (
            _emit_extern_decl({"name": "g_row", "type": "char[sizeof(char (*)[4])]"})
            == "extern char g_row[sizeof(char (*)[4])];"
        )
        assert (
            _emit_extern_decl({"name": "g_row", "type": "char (**)[4]"})
            == "extern char (**g_row)[4];"
        )

    def test_sizeof_literal_bound_keeps_quotes(self) -> None:
        """A literal inside ``sizeof`` is still a declarator.

        The quote was rejected, so the header omitted the symbol.
        """
        assert (
            _emit_extern_decl({"name": "g_wide", "type": 'char[sizeof(L"hi")]'})
            == 'extern char g_wide[sizeof(L"hi")];'
        )
        assert (
            _emit_extern_decl({"name": "g_ch", "type": "char[sizeof(L'A')]"})
            == "extern char g_ch[sizeof(L'A')];"
        )
        assert _emit_extern_decl({"name": "g", "type": 'char[sizeof(";")];'}) is None

    def test_abstract_pointer_array_keeps_the_name_inside(self) -> None:
        """``int (*[4])`` is four pointers, and the name goes inside.

        The name was placed after the type, so the header line was
        ``extern int (*[4]) g``, which is not C. ``int *[4]`` and a
        pointer to an array stay as they are.
        """
        assert _emit_extern_decl({"name": "g", "type": "int (*[4])"}) == "extern int (*g[4]);"
        assert _emit_extern_decl({"name": "g", "type": "int (**[2])"}) == "extern int (**g[2]);"
        assert (
            _emit_extern_decl({"name": "g", "type": "unsigned char (*[sizeof(int)])"})
            == "extern unsigned char (*g[sizeof(int)]);"
        )
        assert (
            _emit_extern_decl({"name": "g", "type": "int (*[4])(int)"})
            == "extern int (*g[4])(int);"
        )
        assert _emit_extern_decl({"name": "g", "type": "int *[4]"}) == "extern int * g[4];"
        assert _emit_extern_decl({"name": "g", "type": "int (*)[4]"}) == "extern int (*g)[4];"

    def test_cdecl_pointer_array_keeps_the_name_inside(self) -> None:
        """``char (__cdecl *)[4]`` keeps the name on the pointer.

        ``__cdecl`` (or ``const``) before the star peeled the brackets onto
        the name (``extern char (__cdecl *) g_row[4]``). An array of those
        pointers keeps both bounds.
        """
        assert (
            _emit_extern_decl({"name": "g_row", "type": "char (__cdecl *)[4]"})
            == "extern char (__cdecl *g_row)[4];"
        )
        assert (
            _emit_extern_decl({"name": "g_row", "type": "char (* const)[4]"})
            == "extern char (* const g_row)[4];"
        )
        assert (
            _emit_extern_decl({"name": "table", "type": "int (__cdecl *[2])[3]"})
            == "extern int (__cdecl *table[2])[3];"
        )
        assert (
            _emit_extern_decl({"name": "table", "type": "int (* const [2])[3]"})
            == "extern int (* const table[2])[3];"
        )
        assert (
            _emit_extern_decl({"name": "hooks", "type": "int (__cdecl * const [2])[3]"})
            == "extern int (__cdecl * const hooks[2])[3];"
        )


class TestSetDataType:
    """`rebrew data set --type`: fix a declared global type through the tool.

    The metadata type decides what the header generator emits, so a wrong one
    has to be correctable without hand-editing the TOML.
    """

    def _meta(self, cfg) -> Path:
        return cfg.metadata_dir / "rebrew-data.toml"

    def test_sets_type_in_metadata(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        self._meta(cfg).write_text(
            'format = 2\n["SERVER.0x1000"]\nname = "g_x"\ntype = "int"\n', encoding="utf-8"
        )
        rows = _set(cfg, "type", ["0x1000=int[]"])
        assert rows == [{"va": "0x1000", "type": "int[]", "module": "SERVER"}]
        assert 'type = "int[]"' in self._meta(cfg).read_text(encoding="utf-8")

    def test_dry_run_writes_nothing(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        self._meta(cfg).write_text(
            'format = 2\n["SERVER.0x1000"]\nname = "g_x"\ntype = "int"\n', encoding="utf-8"
        )
        _set(cfg, "type", ["0x1000=int[]"], dry_run=True)
        assert 'type = "int"' in self._meta(cfg).read_text(encoding="utf-8")

    def test_rejects_a_spec_without_an_equals(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        with pytest.raises(ValueError, match="0xVA=TYPE"):
            _set(cfg, "type", ["0x1000"])

    def test_empty_type_clears_it(self, tmp_path: Path) -> None:
        """Clearing the type makes `rebrew data header` omit the global, leaving a disputed declaration to its owning TU."""
        cfg = _cfg(tmp_path)
        self._meta(cfg).write_text(
            'format = 2\n["SERVER.0x1000"]\nname = "g_x"\ntype = "int"\n', encoding="utf-8"
        )
        _set(cfg, "type", ["0x1000="])
        text = self._meta(cfg).read_text(encoding="utf-8")
        assert 'type = "int"' not in text
        # The row survives with its other fields; a deleted row would pass the negative check alone.
        assert 'name = "g_x"' in text
        assert "SERVER.0x1000" in text


class TestSetDataName:
    def test_names_an_existing_unnamed_span(self, tmp_path: Path) -> None:
        import tomllib

        cfg = _cfg(tmp_path)
        meta = cfg.metadata_dir / "rebrew-data.toml"
        write_store_fixture(meta, 'format = 2\n["SERVER.0x1000"]\nsize = 16\nsection = ".data"\n')
        before = meta.read_bytes()
        rows = _set(cfg, "name", ["0x1000=records"], dry_run=True)
        assert rows == [{"va": "0x1000", "name": "records", "module": "SERVER"}]
        assert meta.read_bytes() == before
        _set(cfg, "name", ["0x1000=records"])
        fields = tomllib.loads(meta.read_text())["SERVER.0x1000"]
        assert fields["name"] == "records"
        assert fields["size"] == 16

    @pytest.mark.parametrize("name", ["", "a; int b", "9records", "../records"])
    def test_rejects_bad_names_without_writing(self, tmp_path: Path, name: str) -> None:
        cfg = _cfg(tmp_path)
        with pytest.raises(ValueError, match="C identifier"):
            _set(cfg, "name", [f"0x1000={name}"])
        assert not (cfg.metadata_dir / "rebrew-data.toml").exists()


class TestSetDataSize:
    def test_corrects_span_and_invalidates_old_verdict(self, tmp_path: Path) -> None:
        import tomllib

        cfg = _cfg(tmp_path)
        meta = cfg.metadata_dir / "rebrew-data.toml"
        write_store_fixture(
            meta, 'format = 2\n["SERVER.0x1000"]\nname = "slots"\nsize = 2\nstatus = "VERIFIED"\n'
        )
        before = meta.read_bytes()
        rows = _set(cfg, "size", ["0x1000=0x65400"], dry_run=True)
        assert rows == [{"va": "0x1000", "size": 0x65400, "module": "SERVER"}]
        assert meta.read_bytes() == before
        _set(cfg, "size", ["0x1000=414720"])
        fields = tomllib.loads(meta.read_text())["SERVER.0x1000"]
        assert fields["size"] == 0x65400
        assert "status" not in fields
        assert fields["name"] == "slots"

    @pytest.mark.parametrize("spec", ["0x1000", "0x1000=", "0x1000=-1", "0x1000=0"])
    def test_rejects_bad_sizes_without_partial_writes(self, tmp_path: Path, spec: str) -> None:
        cfg = _cfg(tmp_path)
        with pytest.raises(ValueError):
            _set(cfg, "size", ["0x2000=4", spec])
        assert not (cfg.metadata_dir / "rebrew-data.toml").exists()


class TestGenGlobalsHeader:
    def test_writes_header_from_annotations(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\n\nint g_counter;\n/* ADDRESS: SERVER 0x2000 */\n\nint g_flag;\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "DATA", "symbol": "g_counter"},
                "SERVER.0x2000": {"kind": "GLOBAL", "symbol": "g_flag"},
            },
        )
        set_data_field(cfg.metadata_dir, 0x1000, "type", "int", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "type", "int", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        out = cfg.reversed_dir / "rebrew_globals.h"
        assert out.exists()
        text = out.read_text(encoding="utf-8")
        assert "#ifndef REBREW_GLOBALS_H" in text
        assert "extern" in text
        assert "0x00001000" in text

    def test_dedup_by_va(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        write_source(
            cfg.reversed_dir / "b.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        set_data_field(cfg.metadata_dir, 0x1000, "type", "int", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        out = cfg.reversed_dir / "rebrew_globals.h"
        text = out.read_text(encoding="utf-8")
        assert text.count("extern") == 1  # one decl despite two annotations

    def test_hostile_section_name_cannot_break_out(self, tmp_path: Path) -> None:
        """A binary-supplied section name containing ``*/`` cannot close the comment and inject C into the header ``rebrew test`` compiles."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        write_store_fixture(
            cfg.metadata_dir / "rebrew-data.toml",
            'format = 2\n["SERVER.0x1000"]\nname = "g_counter"\ntype = "int"\nsection = ".data*/ system(\\"pwned\\"); /*"\n',
            encoding="utf-8",
        )
        gen_globals_header(cfg, cfg.reversed_dir, force=True)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "*/ system(" not in text
        assert ".data* / system(" in text

    def test_metadata_name_is_not_undecorated(self, tmp_path: Path) -> None:
        """A metadata name is already the C identifier: `_FPinit` stays `_FPinit`, not `FPinit`."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "int x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        write_store_fixture(
            cfg.metadata_dir / "rebrew-data.toml",
            'format = 2\n["SERVER.0x1000"]\nfile = "src/SERVER/globals.c"\nname = "_FPinit"\ntype = "void *"\nsection = ".data"\n',
            encoding="utf-8",
        )
        gen_globals_header(cfg, cfg.reversed_dir, force=True)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern void * _FPinit;" in text, text

    def test_source_decl_type_beats_metadata(self, tmp_path: Path) -> None:
        """A VA-anchored source declaration wins over the metadata type.

        Regression: metadata said float for double constants and the header repeated it.
        """
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "consts.c",
            "/* ADDRESS: SERVER 0x100256d0 */\nextern double g_dbl_const_6d0; /* 0x100256d0 */\n/* ADDRESS: SERVER 0x10025f88 */\nextern float g_dbl_const_f88; /* 0x10025f88 */\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x100256d0": {"kind": "DATA"},
                "SERVER.0x10025f88": {"kind": "DATA"},
            },
        )
        set_data_field(cfg.metadata_dir, 0x100256D0, "type", "float", "SERVER")
        set_data_field(cfg.metadata_dir, 0x10025F88, "type", "double", "SERVER")
        set_data_field(cfg.metadata_dir, 0x100256D0, "name", "WRONG", "SERVER")
        set_data_field(cfg.metadata_dir, 0x10025F88, "name", "WRONG", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern double g_dbl_const_6d0;" in text
        assert "extern float g_dbl_const_f88;" in text
        assert "WRONG" not in text

    def test_bare_pointer_to_array_beats_metadata(self, tmp_path: Path) -> None:
        """``char (*g_row)[4]`` is one pointer, and it has no ``extern``.

        With the name inside parentheses the line was not read as a source
        declaration, so the header kept metadata type ``int``.
        ``int (*table[4])`` is four pointers.
        """
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nchar (*g_row)[4]; /* 0x1000 */\n/* ADDRESS: SERVER 0x2000 */\nint (*table[4]); /* 0x2000 */\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}, "SERVER.0x2000": {"kind": "DATA"}},
        )
        set_data_field(cfg.metadata_dir, 0x1000, "type", "int", "SERVER")
        set_data_field(cfg.metadata_dir, 0x1000, "name", "WRONG", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "type", "int", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "name", "WRONG", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern char (*g_row)[4];" in text
        assert "extern int * table[4];" in text
        assert "WRONG" not in text

    def test_stub_tu_markers_covered(self, tmp_path: Path) -> None:
        """Markers in src/link_stubs.c (outside reversed_dir) reach the header."""
        cfg = _cfg(tmp_path)
        write_source(
            tmp_path / "src" / "link_stubs.c",
            "/* ADDRESS: SERVER 0x3000 */\nextern double g_stub_const; /* 0x3000 */\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x3000": {"kind": "DATA"}},
        )
        gen_globals_header(cfg, cfg.reversed_dir)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern double g_stub_const;" in text

    def test_metadata_type_used_without_source_decl(self, tmp_path: Path) -> None:
        """No VA-anchored decl: the metadata type still applies."""
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        set_data_field(cfg.metadata_dir, 0x1000, "type", "int", "SERVER")
        set_data_field(cfg.metadata_dir, 0x1000, "name", "g_counter", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "extern int g_counter;" in text

    def test_refuses_overwrite_without_force(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        out = cfg.reversed_dir / "rebrew_globals.h"
        out.write_text("existing", encoding="utf-8")
        with pytest.raises(FileExistsError):
            gen_globals_header(cfg, cfg.reversed_dir, out_path=out)
        assert out.read_text(encoding="utf-8") == "existing"

    def test_force_overwrites(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        out = cfg.reversed_dir / "rebrew_globals.h"
        out.write_text("existing", encoding="utf-8")
        gen_globals_header(cfg, cfg.reversed_dir, out_path=out, force=True)
        assert "#ifndef REBREW_GLOBALS_H" in out.read_text(encoding="utf-8")

    def test_regeneration_is_idempotent(self, tmp_path: Path) -> None:
        """Re-running `rebrew data header` preserves the file when only the timestamp differs."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        gen_globals_header(cfg, cfg.reversed_dir, force=True)
        out = cfg.reversed_dir / "rebrew_globals.h"
        first = out.read_text(encoding="utf-8")
        # Second run: only the "Generated:" timestamp would differ; file stays byte-identical.
        gen_globals_header(cfg, cfg.reversed_dir, force=True)
        assert out.read_text(encoding="utf-8") == first

    def test_generated_stamp_honors_source_date_epoch(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # SOURCE_DATE_EPOCH pins the shipped header byte for byte.
        monkeypatch.setenv("SOURCE_DATE_EPOCH", "0")
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        gen_globals_header(cfg, cfg.reversed_dir, force=True)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert " * Generated: 1970-01-01T00:00:00+00:00" in text

    def test_regeneration_without_force_is_idempotent(self, tmp_path: Path) -> None:
        """Re-running `rebrew data header` without `--force` succeeds when content is unchanged."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        res1 = gen_globals_header(cfg, cfg.reversed_dir)
        assert res1["written"] is True
        out = cfg.reversed_dir / "rebrew_globals.h"
        first = out.read_text(encoding="utf-8")

        # Second run without force succeeds with written=False.
        res2 = gen_globals_header(cfg, cfg.reversed_dir)
        assert res2["written"] is False
        assert out.read_text(encoding="utf-8") == first

    def test_changed_note_regenerates_when_note_says_generated(self, tmp_path: Path) -> None:
        """A note containing "Generated:" is content, not a timestamp.

        The idempotency gate drops the header's ``* Generated:`` line from both
        sides; matching the bare word also dropped the note's declaration, so
        an edited note read as "unchanged" and the old text stayed forever.
        """
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        meta = cfg.metadata_dir / "rebrew-data.toml"
        write_store_fixture(
            meta,
            'format = 2\n["SERVER.0x1000"]\ntype = "int"\nsection = ".data"\nnote = "Generated: by mapconv 3.2"\n',
            encoding="utf-8",
        )
        gen_globals_header(cfg, cfg.reversed_dir)
        out = cfg.reversed_dir / "rebrew_globals.h"
        first = out.read_text(encoding="utf-8")
        assert "mapconv 3.2" in first, first

        write_store_fixture(
            meta,
            'format = 2\n["SERVER.0x1000"]\ntype = "int"\nsection = ".data"\nnote = "Generated: by mapconv 4.0"\n',
            encoding="utf-8",
        )
        res = gen_globals_header(cfg, cfg.reversed_dir, force=True)
        assert res["written"] is True
        assert "mapconv 4.0" in out.read_text(encoding="utf-8")


class TestDataListPagination:
    def test_list_json_paginates_globals(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.data.cli import app

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "g.c",
            "int alpha;\nint beta;\nint gamma;\n",
            encoding="utf-8",
        )
        monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kw: cfg)
        result = CliRunner().invoke(app, ["list", "--json", "--offset", "1", "--limit", "1"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["count"] == 3
        assert payload["summary"]["total"] == 3
        assert payload["offset"] == 1
        assert payload["limit"] == 1
        assert payload["truncated"] is True
        assert list(payload["globals"]) == ["beta"]


class TestRenderers:
    def testrender_globals_empty(self) -> None:
        from io import StringIO

        buf = StringIO()
        scan = scan_globals(Path("/nonexistent"))
        render_globals(_console(buf), scan)  # type: ignore[arg-type]
        assert "No globals found" in buf.getvalue()

    def test_render_globals_conflicts_only_empty_says_no_conflicts(self) -> None:
        # Globals present, none conflicting: "No globals found" would misreport a clean result.
        from io import StringIO

        buf = StringIO()
        scan = scan_globals(Path("/nonexistent"))
        render_globals(_console(buf), scan, conflicts_only=True)  # type: ignore[arg-type]
        out = buf.getvalue()
        assert "No type conflicts found" in out
        assert "No globals found" not in out

    def testrender_summary_empty(self) -> None:
        from io import StringIO

        buf = StringIO()
        scan = scan_globals(Path("/nonexistent"))
        render_summary(_console(buf), scan, {})  # type: ignore[arg-type]
        # Empty scan still renders a section summary table (zeros).
        assert "Section" in buf.getvalue()

    def testrender_bss_no_section(self) -> None:
        from io import StringIO

        buf = StringIO()
        report = BssReport()
        render_bss(_console(buf), report)  # type: ignore[arg-type]
        assert "The binary has no .bss section." in buf.getvalue()

    def test_generate_bss_fix_no_gaps(self, tmp_path: Path) -> None:
        _generate_bss_fix(BssReport(), tmp_path, "SERVER")
        assert not (tmp_path / "bss_padding.c").exists()

    def test_generate_bss_fix_writes_file_and_metadata(self, tmp_path: Path) -> None:
        report = BssReport(
            bss_va=0x5000,
            bss_size=0x100,
            known_entries=[BssEntry(name="g_a", va=0x5000, size_hint=4)],
            gaps=[BssGap(offset=0x5004, size=16, before="g_a", after="g_b")],
        )
        _generate_bss_fix(report, tmp_path, "SERVER")
        out = tmp_path / "bss_padding.c"
        assert out.exists()
        text = out.read_text(encoding="utf-8")
        assert "// DATA:" not in text
        assert "char gap_00005004[16];" in text
        from rebrew.metadata.data import get_data_entry, load_data_metadata

        meta = load_data_metadata(tmp_path)
        assert any(m.get("size") == 16 and m.get("section") == ".bss" for m in meta.values())
        entry = get_data_entry(tmp_path, 0x5004, "SERVER")
        assert entry["kind"] == "DATA"
        assert entry["name"] == "gap_00005004"
        assert entry["file"] == "bss_padding.c"


class TestDataCli:
    def _invoke(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        args: list[str],
        **cfg_overrides: object,
    ) -> object:
        from rebrew.data.cli import app

        cfg = _cfg(tmp_path, **cfg_overrides)
        monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kw: cfg)
        return CliRunner().invoke(app, args)

    def _write_global(self, cfg: SimpleNamespace) -> None:
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\n\nextern int g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL", "symbol": "g_counter"}},
        )

    def test_records_embedded_text_table_as_an_unverified_span(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.metadata.data import get_data_entry

        args = [
            "set",
            "--kind",
            "0x1000=DATA",
            "--section",
            "0x1000=.text",
            "--storage-kind",
            "0x1000=span",
            "--type",
            "0x1000=unsigned int[5]",
            "--size",
            "0x1000=20",
            "--json",
        ]
        preview = self._invoke(tmp_path, monkeypatch, [*args, "--dry-run"])
        assert preview.exit_code == 0, preview.output
        assert not (tmp_path / "rebrew-data.toml").exists()
        result = self._invoke(
            tmp_path,
            monkeypatch,
            [*args, "--expected-digest", cli_payload(preview)["input_digest"]],
        )
        assert result.exit_code == 0, result.output
        row = get_data_entry(tmp_path, 0x1000, "SERVER")
        assert row["section"] == ".text" and row["storage_kind"] == "span"
        assert row["size"] == 20 and row["kind"] == "DATA"
        assert "status" not in row and "verification" not in row

    def test_rejected_value_is_a_usage_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """The JSON error names ``usage``, so a dispatch worker answers 400, not 500."""
        args = ["set", "--storage-kind", "0x1000=bogus", "--json"]
        result = self._invoke(tmp_path, monkeypatch, args)
        assert result.exit_code == 2
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        assert (error["kind"], error["message"]) == ("usage", "invalid storage_kind 'bogus'")
        assert not (tmp_path / "rebrew-data.toml").exists()

    def test_json_names_a_missing_binary_unread(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A target binary that does not exist answered `sections: {}`, a healthy-looking empty."""
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        result = self._invoke(tmp_path, monkeypatch, ["list", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert "g_counter" in data["globals"]
        assert not cfg.target_binary.exists()
        assert data["sections"] is None
        assert data["unread"] == [{"section": "sections", "reason": "missing"}]

    def test_json_names_sections_of_an_unreadable_binary_unread(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A binary it could not read answered ``sections: {}``, as if it had no data sections."""
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        cfg.target_binary.write_bytes(b"not an executable\n")
        result = self._invoke(tmp_path, monkeypatch, ["list", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["sections"] is None
        assert data["unread"] == [{"section": "sections", "reason": "scan-failed"}]
        assert "g_counter" in data["globals"]

    def test_summary_text(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        result = self._invoke(tmp_path, monkeypatch, ["list", "--summary"])
        assert result.exit_code == 0
        assert "Global" in result.output
        # Annotated type-sized spans of the section, not stored data verdicts.
        assert "Of the section" in result.output
        assert "% Coverage" not in result.output

    def test_summary_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """--summary --json emits a structured section-progress summary."""
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        result = self._invoke(tmp_path, monkeypatch, ["list", "--summary", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert "summary" in data
        row = next(r for r in data["summary"]["sections"] if r["name"] == "unknown")
        # one annotated g_counter → 1 annotated global, 4-byte int.
        assert row["annotated"] == 1
        assert row["annotated_bytes"] == 4

    def test_conflicts_flag(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        write_source(
            cfg.reversed_dir / "b.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern float g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        result = self._invoke(tmp_path, monkeypatch, ["list", "--conflicts"])
        assert result.exit_code == 0
        assert "Type conflicts" in result.output
        assert "g_x" in result.output

    def test_backing_is_shown_literally(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A view's backing comes from metadata, so markup in it is text."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "view.h",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_view;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL", "backing": "[red]g_arr[/]"}},
        )
        result = self._invoke(tmp_path, monkeypatch, ["list"])
        assert result.exit_code == 0, result.output
        assert "view of [red]g_arr[/]" in result.output

    def test_conflicts_json_filters_to_conflicting_globals(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """JSON mode honors `--conflicts` ("Show only globals with type conflicts"); it used to return every global."""
        cfg = _cfg(tmp_path)
        self._write_global(cfg)  # g_counter, no conflict
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x2000 */\nextern int g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        write_source(
            cfg.reversed_dir / "b.c",
            "/* ADDRESS: SERVER 0x2000 */\nextern float g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "GLOBAL"}},
        )
        result = self._invoke(tmp_path, monkeypatch, ["list", "--conflicts", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert list(data["globals"]) == ["g_x"]
        assert data["summary"]["total"] == 1
        assert data["summary"]["conflicts"] == 1
        # Control: without --conflicts the full set comes back.
        result = self._invoke(tmp_path, monkeypatch, ["list", "--json"])
        assert "g_counter" in cli_payload(result)["globals"]

    def test_gen_header_writes_file(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        result = self._invoke(tmp_path, monkeypatch, ["header"])
        assert result.exit_code == 0
        out = cfg.reversed_dir / "rebrew_globals.h"
        assert out.exists()

    def test_gen_header_json_reports_the_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`rebrew data header --json` writes its result to stdout.

        The old header generator reported only through the Rich console."""
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        result = self._invoke(tmp_path, monkeypatch, ["header", "--json"])
        assert result.exit_code == 0, result.output
        data = cli_payload(result)
        assert data["written"] is True
        assert data["globals"] == 1
        assert data["path"] == str(cfg.reversed_dir / "rebrew_globals.h")
        # Re-run with --force: identical body → written=False (nothing rewritten).
        result = self._invoke(tmp_path, monkeypatch, ["header", "--force", "--json"])
        assert cli_payload(result)["written"] is False
        result = self._invoke(tmp_path, monkeypatch, ["header", "--force", "--dry-run", "--json"])
        assert cli_payload(result)["dry_run"] is True

    def test_gen_header_refuses_overwrite_without_force(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        out = cfg.reversed_dir / "rebrew_globals.h"
        out.write_text("existing", encoding="utf-8")
        result = self._invoke(tmp_path, monkeypatch, ["header", "--json"])
        assert result.exit_code == 2, result.output
        assert "already exists" in cli_payload(result)["error"]
        assert out.read_text(encoding="utf-8") == "existing"

    def test_gen_header_out_custom_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        out = tmp_path / "custom.h"
        result = self._invoke(tmp_path, monkeypatch, ["header", "--output", str(out)])
        assert result.exit_code == 0, result.output
        # The custom path gets the header (guard + body) and the default stays
        # unwritten; existence alone would pass if --output were ignored.
        text = out.read_text(encoding="utf-8")
        assert "#ifndef REBREW_GLOBALS_H" in text
        assert "#endif" in text
        assert not (cfg.reversed_dir / "rebrew_globals.h").exists()

    def test_bss_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        from types import SimpleNamespace

        # Section lookup and enrichment share one load_binary() parse.
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: SimpleNamespace(
                image_base=0,
                text_raw_offset=0,
                data=b"\x00" * 16,
                sections={
                    ".bss": SimpleNamespace(va=0x1000, size=0x100, file_offset=0, raw_size=0x100)
                },
            ),
        )
        (tmp_path / "fake.dll").write_bytes(b"\x00" * 16)
        result = self._invoke(tmp_path, monkeypatch, ["bss", "--json"])
        assert result.exit_code == 0
        data = cli_payload(result)
        assert data["bss_size"] == 0x100

    def test_bss_reports_that_link_map_is_unused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Only `data list` loads library owners; a map passed here does not appear to shape the BSS report."""
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: SimpleNamespace(
                image_base=0,
                text_raw_offset=0,
                data=b"\x00" * 16,
                sections={
                    ".bss": SimpleNamespace(va=0x1000, size=0x100, file_offset=0, raw_size=0x100)
                },
            ),
        )
        (tmp_path / "fake.dll").write_bytes(b"\x00" * 16)
        link_map = tmp_path / "raw.map"
        link_map.write_text("", encoding="utf-8")
        result = self._invoke(tmp_path, monkeypatch, ["bss", "--link-map", str(link_map), "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["bss_size"] == 0x100
        assert "--link-map is not read by 'data bss'" in result.stderr

    def test_fix_bss_writes_padding(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        report = BssReport(
            bss_va=0x1000,
            bss_size=0x200,
            gaps=[BssGap(offset=0x1004, size=16, before="g_counter", after="next")],
        )
        monkeypatch.setattr("rebrew.data.cli.verify_bss_layout", lambda scan, sections: report)
        result = self._invoke(tmp_path, monkeypatch, ["fix-bss"])
        assert result.exit_code == 0, result.output
        padding = cfg.reversed_dir / "bss_padding.c"
        assert padding.exists()
        # The file holds the mocked report's gap array, not just any written content.
        assert "char gap_00001004[16];" in padding.read_text(encoding="utf-8")

    def test_fix_bss_leaves_handwritten_padding_alone(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        self._write_global(cfg)
        padding = cfg.reversed_dir / "bss_padding.c"
        padding.write_text("char my_own_pad[8];\n")
        report = BssReport(
            bss_va=0x1000,
            bss_size=0x200,
            gaps=[BssGap(offset=0x1004, size=16, before="g_counter", after="next")],
        )
        monkeypatch.setattr("rebrew.data.cli.verify_bss_layout", lambda scan, sections: report)
        result = self._invoke(tmp_path, monkeypatch, ["fix-bss"])
        assert result.exit_code == 0
        assert padding.read_text(encoding="utf-8") == "char my_own_pad[8];\n"

    def test_dispatch_missing_binary_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result = self._invoke(tmp_path, monkeypatch, ["dispatch"])
        assert result.exit_code != 0
        assert "target binary not found" in result.output

    def test_dispatch_json(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        (tmp_path / "fake.dll").write_bytes(b"\x00" * 16)
        monkeypatch.setattr(
            "rebrew.formats.binary_loader.load_binary",
            lambda p: SimpleNamespace(data=b"\x00" * 16, sections={}),
        )
        monkeypatch.setattr("rebrew.data.cli.find_dispatch_tables", lambda *a, **k: [])
        result = self._invoke(tmp_path, monkeypatch, ["dispatch", "--json"])
        assert result.exit_code == 0
        assert cli_payload(result) == {"items": [], "total": 0}

    def test_dispatch_parses_binary_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """`rebrew data dispatch` reuses the binary parse from section enrichment."""
        (tmp_path / "fake.dll").write_bytes(b"\x00" * 16)
        calls: dict[str, int] = {"n": 0}

        def _fake_load(_p: object) -> SimpleNamespace:
            calls["n"] += 1
            return SimpleNamespace(
                data=b"\x00" * 16,
                sections={".text": SimpleNamespace(va=0x1000, size=16, file_offset=0, raw_size=16)},
            )

        monkeypatch.setattr("rebrew.formats.binary_loader.load_binary", _fake_load)
        monkeypatch.setattr("rebrew.data.cli.find_dispatch_tables", lambda *a, **k: [])
        result = self._invoke(tmp_path, monkeypatch, ["dispatch", "--json"])
        assert result.exit_code == 0
        assert calls["n"] == 1


class TestSectionSummary:
    def test_coverage_pct_computed_from_type_size(self, tmp_path: Path) -> None:
        """Annotated bytes and % coverage derive from the global's type size."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern char g_buf[24];\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        sections = {".data": {"va": 0x1000, "size": 0x100}}
        from rebrew.data.scan import enrich_with_sections

        enrich_with_sections(scan, sections)
        rows = section_summary(scan, sections)
        data_row = next(r for r in rows if r["name"] == ".data")
        # char[24] → 24 bytes of 0x100 → 9.375 → 9.3% (coverage floors like every progress figure).
        assert data_row["annotated_bytes"] == 24
        assert data_row["coverage_pct"] == 9.3

    @pytest.mark.parametrize(
        ("count", "expected"),
        [
            (0, ""),
            (
                1,
                "1 annotated global lies outside every section of the binary: g_0 (0x00404040)",
            ),
            (
                2,
                "2 annotated globals lie outside every section of the binary: "
                "g_0 (0x00404040), g_1 (0x00404044)",
            ),
        ],
    )
    def test_globals_outside_the_sections_are_named(self, count: int, expected: str) -> None:
        scan = ScanResult(
            globals={
                f"g_{i}": GlobalEntry(name=f"g_{i}", va=0x404040 + 4 * i, annotated=True)
                for i in range(count)
            }
        )
        sections = {".data": {"va": 0x1000, "size": 0x100}}
        enrich_with_sections(scan, sections)
        assert outside_sections_text(scan, sections) == expected
        assert outside_sections_text(scan, {}) == ""

    def test_a_long_list_of_globals_outside_the_sections_counts_the_rest(self) -> None:
        scan = ScanResult(
            globals={
                f"g_{i}": GlobalEntry(name=f"g_{i}", va=0x404040 + 4 * i, annotated=True)
                for i in range(1_010)
            }
        )
        sections = {".data": {"va": 0x1000, "size": 0x100}}
        enrich_with_sections(scan, sections)
        text = outside_sections_text(scan, sections)
        assert text.startswith("1,010 annotated globals lie outside")
        assert text.endswith("g_7 (0x0040405c), 1,002 more")

    def test_overlapping_names_count_once(self, tmp_path: Path) -> None:
        """Two names for one address: the byte count and the ratio agree.

        The raw sum of the type sizes is 8, the union 4, so a row that showed
        8B beside a 4.0 % coverage disagreed with itself.
        """
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_count;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        write_source(
            cfg.reversed_dir / "b.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_count_alias;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        sections = {".data": {"va": 0x1000, "size": 0x100}}
        from rebrew.data.scan import enrich_with_sections

        enrich_with_sections(scan, sections)
        data_row = next(r for r in section_summary(scan, sections) if r["name"] == ".data")
        assert data_row["annotated_bytes"] == 4
        assert data_row["declared_bytes"] == 8
        assert data_row["coverage_pct"] == 1.5  # 4 / 256, floored

    def test_type_of_unknown_size_counts_no_bytes(self, tmp_path: Path) -> None:
        """A struct or typedef rebrew cannot size is unknown, not a guessed 4 bytes."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern struct Big g_big;\n"
            "/* ADDRESS: SERVER 0x1010 */\nextern struct Big g_bigs[8];\n"
            "/* ADDRESS: SERVER 0x1100 */\nextern Matrix g_matrix;\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "GLOBAL"},
                "SERVER.0x1010": {"kind": "GLOBAL"},
                "SERVER.0x1100": {"kind": "GLOBAL"},
            },
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        sections = {".data": {"va": 0x1000, "size": 0x200}}
        from rebrew.data.scan import enrich_with_sections

        enrich_with_sections(scan, sections)
        data_row = next(r for r in section_summary(scan, sections) if r["name"] == ".data")
        assert data_row["annotated"] == 3
        assert data_row["annotated_bytes"] == 0
        assert data_row["declared_bytes"] == 0

    def test_size_hint_past_the_section_is_clipped(self, tmp_path: Path) -> None:
        """A stale `extern char g[0x8000]` cannot report more bytes than exist."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern char g_buf[0x8000];\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        sections = {".data": {"va": 0x1000, "size": 0x400}}
        from rebrew.data.scan import enrich_with_sections

        enrich_with_sections(scan, sections)
        data_row = next(r for r in section_summary(scan, sections) if r["name"] == ".data")
        assert data_row["annotated_bytes"] == 0x400
        assert data_row["declared_bytes"] == 0x8000
        assert data_row["coverage_pct"] == 100.0

    def test_unaddressed_declaration_is_not_a_section(self, tmp_path: Path) -> None:
        """A link stand-in with no VA does not open an unknown section.

        The placed global still tiles its own section.
        """
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern char g_buf[4];\nint g_stand_in;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        sections = {".data": {"va": 0x1000, "size": 4}}
        from rebrew.data.scan import enrich_with_sections

        enrich_with_sections(scan, sections)
        rows = section_summary(scan, sections)
        assert [r["name"] for r in rows] == [".data"]
        assert rows[0]["annotated_bytes"] == 4
        assert rows[0]["coverage_pct"] == 100.0
        assert "g_stand_in" in scan.globals
        assert scan.globals["g_stand_in"].va == 0

    def test_no_section_size_reports_dash(self, tmp_path: Path) -> None:
        """Without a binary section size, coverage is not computed (no crash)."""
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\n\nextern int g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL", "symbol": "g_x"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        rows = section_summary(scan, {})
        unknown_row = next(r for r in rows if r["name"] == "unknown")
        assert unknown_row["section_size"] == 0
        assert unknown_row["coverage_pct"] == 0.0

    def test_corrupt_float_section_size_reads_unknown(self) -> None:
        """Bare int() truncated 100.9 to 100 and raised on inf/nan sections."""
        from rebrew.data.scan import GlobalEntry, ScanResult

        scan = ScanResult(
            globals={
                "g_x": GlobalEntry(
                    name="g_x", va=0x1000, type_str="int", section=".data", annotated=True
                )
            }
        )
        for bad in (100.9, float("inf"), float("nan")):
            rows = section_summary(scan, {".data": {"va": 0x1000, "size": bad}})
            data_row = next(r for r in rows if r["name"] == ".data")
            assert data_row["section_size"] == 0
            assert data_row["coverage_pct"] == 0.0
        rows = section_summary(scan, {".data": {"va": float("nan"), "size": 0x100}})
        data_row = next(r for r in rows if r["name"] == ".data")
        assert data_row["annotated_bytes"] == 0


class TestRenderDispatchAndBss:
    def testrender_dispatch_empty(self) -> None:
        from io import StringIO

        from rebrew.data.render import render_dispatch

        buf = StringIO()
        render_dispatch(_console(buf), [])  # type: ignore[arg-type]
        assert "No dispatch tables found." in buf.getvalue()

    def testrender_dispatch_with_tables(self) -> None:
        from io import StringIO

        from rebrew.data.render import render_dispatch
        from rebrew.data.scan import DispatchEntry, DispatchTable

        buf = StringIO()
        tbl = DispatchTable(
            va=0x4000,
            section=".rdata",
            entries=[
                DispatchEntry(target_va=0x1000, name="fn_a", status="EXACT"),
                DispatchEntry(target_va=0x2000, name="", status=""),
            ],
        )
        render_dispatch(_console(buf), [tbl])  # type: ignore[arg-type]
        out = buf.getvalue()
        assert "1 dispatch table, 1 of 2 entries resolved (50%)" in out
        assert "0x00004000 (.rdata)" in out
        assert "fn_a" in out

    def testrender_dispatch_near_total_floors_below_100(self) -> None:
        """199 of 200 resolved is 99.5%: it must not render as "100%"."""
        from io import StringIO

        from rebrew.data.render import render_dispatch
        from rebrew.data.scan import DispatchEntry, DispatchTable

        buf = StringIO()
        entries = [
            DispatchEntry(target_va=0x1000 + i, name="fn", status="EXACT") for i in range(199)
        ]
        entries.append(DispatchEntry(target_va=0x2000, name="", status=""))
        tbl = DispatchTable(va=0x4000, section=".rdata", entries=entries)
        render_dispatch(_console(buf), [tbl])  # type: ignore[arg-type]
        out = buf.getvalue()
        assert "199 of 200 entries resolved (99%)" in out
        assert "100%" not in out
        assert tbl.to_dict()["coverage"] == "99%"

    def testrender_bss_populated(self) -> None:
        from io import StringIO

        buf = StringIO()
        report = BssReport(
            bss_va=0x5000,
            bss_size=0x100,
            known_entries=[BssEntry(name="g_a", va=0x5000, size_hint=4, source_file="a.c")],
            gaps=[BssGap(offset=0x5004, size=16, before="g_a", after="g_b")],
            coverage_bytes=4,
        )
        render_bss(_console(buf), report)  # type: ignore[arg-type]
        out = buf.getvalue()
        assert ".bss at 0x00005000    1 known global fills 4 B of 256 B (1.5%)" in out
        assert "g_a" in out
        assert "BSS gaps" in out
        assert "0x00005004" in out

    def testrender_bss_no_gaps(self) -> None:
        from io import StringIO

        buf = StringIO()
        report = BssReport(
            bss_va=0x5000,
            bss_size=0x100,
            known_entries=[BssEntry(name="g_a", va=0x5000, size_hint=4)],
            coverage_bytes=4,
        )
        render_bss(_console(buf), report)  # type: ignore[arg-type]
        out = buf.getvalue()
        assert "No gaps between the known globals." in out
        assert "BSS gaps" not in out

    def testrender_globals_many_files(self, tmp_path: Path) -> None:
        from io import StringIO

        cfg = _cfg(tmp_path)
        for i in range(4):
            (cfg.reversed_dir / f"f{i}.c").write_text("extern int g_x;\n", encoding="utf-8")
        scan = scan_globals(cfg.reversed_dir, cfg)
        buf = StringIO()
        render_globals(_console(buf), scan)  # type: ignore[arg-type]
        out = buf.getvalue()
        assert out.startswith("Globals\n")
        assert "g_x" in out
        assert "f0.c" in out
        assert "(+1)" in out  # f0..f2 shown, f3 collapsed into (+1)

    def testrender_summary_with_sections(self, tmp_path: Path) -> None:
        from io import StringIO

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        sections = {".data": {"va": 0x1000, "size": 0x100}}
        enrich_with_sections(scan, sections)  # as the CLI does before render_summary
        buf = StringIO()
        render_summary(_console(buf), scan, sections)  # type: ignore[arg-type]
        out = buf.getvalue()
        # One annotated int (4B) of a 256B .data section → 1.5625, floored.
        assert "4 B / 256 B" in out
        assert "1.5%" in out
        assert "unknown" not in out


class TestGenGlobalsHeaderMetadata:
    def test_metadata_overlay_and_unknown_section(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\n\nint g_counter;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA", "symbol": "_g_counter"}},
        )
        # Overlay name/section/size/type from rebrew-data.toml; DATA markers carry no inline name.
        set_data_field(cfg.metadata_dir, 0x1000, "name", "g_counter", "SERVER")
        set_data_field(cfg.metadata_dir, 0x1000, "section", ".rdata", "SERVER")
        set_data_field(cfg.metadata_dir, 0x1000, "size", 16, "SERVER")
        set_data_field(cfg.metadata_dir, 0x1000, "type", "int[4]", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        # Underscore stripped from symbol-derived name.
        assert "g_counter" in text
        assert "extern int g_counter[4];" in text
        assert ".rdata" in text
        assert "16 bytes" in text

    def test_parse_failure_fails_the_header(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        cfg = _cfg(tmp_path)
        bad = cfg.reversed_dir / "bad.c"
        write_source(
            bad,
            "int x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        real_parse = __import__(
            "rebrew.metadata.bindings", fromlist=["read_source_bindings"]
        ).read_source_bindings

        def _flaky(src, **kw):
            if Path(src) == bad:
                raise RuntimeError("boom")
            return real_parse(src, **kw)

        monkeypatch.setattr("rebrew.metadata.bindings.read_source_bindings", _flaky)
        with pytest.raises(RuntimeError, match="boom"):
            gen_globals_header(cfg, cfg.reversed_dir)
        assert not (cfg.reversed_dir / "rebrew_globals.h").exists()


class TestDataMoreBranches:
    def testrender_summary_with_conflicts(self, tmp_path: Path) -> None:
        from rebrew.data.render import render_summary
        from rebrew.data.scan import scan_globals

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        write_source(
            cfg.reversed_dir / "b.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern float g_x;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        assert scan.type_conflicts == [{"name": "g_x", "types": {"int": ["a.c"], "float": ["b.c"]}}]
        from io import StringIO

        buf = StringIO()
        render_summary(_console(buf), scan, {".data": {"va": 0x1000, "size": 0x100}})  # type: ignore[arg-type]
        out = buf.getvalue()
        # Fails if the render drops or miscounts the conflicts.
        assert "1 global (1 annotated, 0 extern only); 1 type conflict\n" in out

    def test_scan_globals_unreadable_skipped(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "bad.c").mkdir()  # directory → read OSError → skip
        scan = scan_globals(cfg.reversed_dir, cfg)
        assert scan.globals == {}

    def test_gen_header_underscore_strip_and_unknown_section(self, tmp_path: Path) -> None:
        from rebrew.data.annotate import gen_globals_header
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "globals.c",
            "/* ADDRESS: SERVER 0x1000 */\n\nint g_und;\n/* ADDRESS: SERVER 0x2000 */\n\nint g_other;\n",
            encoding="utf-8",
            metadata_fields={
                "SERVER.0x1000": {"kind": "DATA", "symbol": "_g_und"},
                "SERVER.0x2000": {"kind": "DATA", "symbol": "g_other"},
            },
        )
        # DATA-marker names come from rebrew-data.toml; underscore is stripped.
        set_data_field(cfg.metadata_dir, 0x1000, "name", "_g_und", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "name", "g_other", "SERVER")
        set_data_field(cfg.metadata_dir, 0x1000, "type", "int", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "type", "int", "SERVER")
        gen_globals_header(cfg, cfg.reversed_dir)
        text = (cfg.reversed_dir / "rebrew_globals.h").read_text(encoding="utf-8")
        assert "g_und" in text  # leading underscore stripped
        assert "g_other" in text
        assert "(unknown section)" in text


class TestDataMarkerScan:
    """`// DATA:` is a global marker too, and the metadata can name it.

    guild-rebrew marks every global `// DATA:`, none `// GLOBAL:`; matching only
    the latter scanned all 118 markers as zero annotated globals in "unknown".
    """

    def test_data_kind_counts_as_an_annotated_global(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int g_from_data_marker;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals["g_from_data_marker"]
        assert entry.annotated is True
        assert entry.va == 0x1000

    def test_metadata_names_a_marker_with_no_declaration(self, tmp_path: Path) -> None:
        """A marker with no declaration (53 in guild-rebrew; the global lives in another TU) resolves name and type from rebrew-data.toml, not "unknown"."""
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x2000 */\n\nint __cdecl f(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x2000": {"kind": "DATA"}},
        )
        set_data_field(cfg.metadata_dir, 0x2000, "name", "g_elsewhere", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "type", "char[24]", "SERVER")
        scan = scan_globals(cfg.reversed_dir, cfg)
        assert "unknown" not in scan.globals
        entry = scan.globals["g_elsewhere"]
        assert entry.annotated is True
        assert entry.type_str == "char[24]"

    def test_markerless_row_uses_the_source_type(self, tmp_path: Path) -> None:
        """A pure-C file binds the data row, and a later header does not replace its type."""
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("extern unsigned char lut[256];\n", encoding="utf-8")
        (cfg.reversed_dir / "lut.h").write_text("extern int lut[];\n", encoding="utf-8")
        set_data_field(cfg.metadata_dir, 0x10025000, "file", "src/SERVER/a.c", "SERVER")
        set_data_field(cfg.metadata_dir, 0x10025000, "kind", "DATA", "SERVER")
        set_data_field(cfg.metadata_dir, 0x10025000, "name", "lut", "SERVER")
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals["lut"]
        assert entry.annotated is True
        assert entry.va == 0x10025000
        assert entry.type_str == "unsigned char[256]"
        assert entry.conflict is False

    def test_inline_marker_does_not_also_bind_a_stored_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        write_source(
            cfg.reversed_dir / "a.c",
            "/* ADDRESS: SERVER 0x1000 */\nextern int lut;\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        )
        set_data_field(cfg.metadata_dir, 0x2000, "file", "src/SERVER/a.c", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "name", "g_other", "SERVER")
        set_data_field(cfg.metadata_dir, 0x2000, "kind", "GLOBAL", "SERVER")
        scan = scan_globals(cfg.reversed_dir, cfg)
        assert scan.globals["lut"].va == 0x1000
        assert scan.globals["lut"].annotated is True
        assert scan.globals["g_other"].va == 0x2000

    def test_header_does_not_adopt_a_source_row(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "lut.h").write_text("extern int lut[];\n", encoding="utf-8")
        set_data_field(cfg.metadata_dir, 0x10025000, "file", "src/SERVER/a.c", "SERVER")
        set_data_field(cfg.metadata_dir, 0x10025000, "name", "lut", "SERVER")
        set_data_field(cfg.metadata_dir, 0x10025000, "kind", "DATA", "SERVER")
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals["lut"]
        assert entry.annotated is False
        assert entry.va == 0
        assert all(item.va != 0x10025000 for item in scan.globals.values())

    def test_other_target_row_is_not_bound(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import set_data_field

        cfg = _cfg(tmp_path)
        (cfg.reversed_dir / "a.c").write_text("extern unsigned char lut[256];\n", encoding="utf-8")
        set_data_field(cfg.metadata_dir, 0x3000, "file", "src/SERVER/a.c", "GOLD")
        set_data_field(cfg.metadata_dir, 0x3000, "name", "lut", "GOLD")
        set_data_field(cfg.metadata_dir, 0x3000, "kind", "DATA", "GOLD")
        scan = scan_globals(cfg.reversed_dir, cfg)
        assert "lut" not in scan.globals
        # A shared file contributes the declaration without binding the foreign VA.
        write_source(
            cfg.reversed_dir / "a.c",
            "int shared(void) { return 0; }\nextern unsigned char lut[256];\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "name": "shared"}},
        )
        scan = scan_globals(cfg.reversed_dir, cfg)
        entry = scan.globals["lut"]
        assert entry.annotated is False
        assert entry.va == 0


class TestSetDataSection:
    """`rebrew data set --section`: give a `// GLOBAL:` marker its SECTION.

    W016 fires for each DATA/GLOBAL marker lacking SECTION metadata, so an
    annotation-only global needs a tool to record its PE section.
    """

    def _meta(self, cfg) -> Path:
        return cfg.metadata_dir / "rebrew-data.toml"

    @pytest.mark.parametrize("section", [".data", ".text"])
    def test_sets_section_in_metadata(self, tmp_path: Path, section: str) -> None:
        cfg = _cfg(tmp_path)
        self._meta(cfg).write_text(
            'format = 2\n["SERVER.0x1000"]\nname = "g_x"\ntype = "int"\n', encoding="utf-8"
        )
        rows = _set(cfg, "section", [f"0x1000={section}"])
        assert rows == [{"va": "0x1000", "section": section, "module": "SERVER"}]
        assert f'section = "{section}"' in self._meta(cfg).read_text(encoding="utf-8")

    def test_dry_run_writes_nothing(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        self._meta(cfg).write_text(
            'format = 2\n["SERVER.0x1000"]\ntype = "int"\n', encoding="utf-8"
        )
        _set(cfg, "section", ["0x1000=.data"], dry_run=True)
        text = self._meta(cfg).read_text(encoding="utf-8")
        assert "section" not in text
        # The original row survives the dry run intact; an emptied store would pass the negative check alone.
        assert 'type = "int"' in text
        assert "SERVER.0x1000" in text

    def test_rejects_an_unknown_section(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="--section"):
            _set(_cfg(tmp_path), "section", ["0x1000=.bogus"])

    def test_rejects_a_spec_without_an_equals(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="0xVA=SECTION"):
            _set(_cfg(tmp_path), "section", ["0x1000"])


class TestSetDataFile:
    """`rebrew data set --file`: move a global to the source file that defines it.

    A merge retargets rows via function rows; a data-only file has none, so
    splitting its globals out of a merged file had no writer.
    """

    def test_points_a_row_at_an_existing_source(self, tmp_path: Path) -> None:
        import tomllib

        cfg = _cfg(tmp_path)
        meta = cfg.metadata_dir / "rebrew-data.toml"
        write_store_fixture(
            meta,
            'format = 2\n["SERVER.0x1000"]\nname = "g_x"\nfile = "src/a.c"\n',
            encoding="utf-8",
        )
        src = cfg.root / "src" / "data_only.c"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text("int g_x = 1;\n", encoding="utf-8")
        rows = _set(cfg, "file", ["0x1000=src/data_only.c"], dry_run=True)
        assert rows[0]["file"].endswith("data_only.c")
        assert 'file = "src/a.c"' in meta.read_text(encoding="utf-8")
        _set(cfg, "file", ["0x1000=src/data_only.c"])
        fields = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]
        assert fields["file"] == rows[0]["file"]
        assert fields["name"] == "g_x"

    def test_rejects_a_missing_source(self, tmp_path: Path) -> None:
        cfg = _cfg(tmp_path)
        with pytest.raises(ValueError, match="missing source"):
            _set(cfg, "file", ["0x1000=src/nope.c"])


class TestDataSetMarkerTypeAndNote:
    """`rebrew data set --kind` / `--note`: identity fields a `data set` row otherwise needed hand-editing for."""

    def _invoke(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> tuple[object, Path]:
        from rebrew.data.cli import app

        cfg = _cfg(tmp_path)
        monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kw: cfg)
        meta = cfg.metadata_dir / "rebrew-data.toml"
        if not meta.exists():
            write_store_fixture(
                meta,
                'format = 2\n["SERVER.0x1000"]\nname = "g_x"\nsize = 4\nstatus = "EXACT"\n',
                encoding="utf-8",
            )
        return CliRunner().invoke(app, ["set", *args, "--json"]), meta

    def test_kind_is_written_and_invalidates_the_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tomllib

        result, meta = self._invoke(tmp_path, monkeypatch, ["--kind", "0x1000=GLOBAL"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["set"] == [
            {"va": "0x1000", "kind": "GLOBAL", "module": "SERVER"}
        ]
        row = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]
        assert row["kind"] == "GLOBAL"
        assert "status" not in row
        assert row["updated_by"] == "data"

    def test_kind_outside_the_data_markers_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        result, meta = self._invoke(tmp_path, monkeypatch, ["--kind", "0x1000=FUNCTION"])
        assert result.exit_code != 0
        assert "--kind" in cli_payload(result)["error"]
        assert "kind" not in meta.read_text(encoding="utf-8")

    def test_note_is_written_and_dry_run_writes_nothing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tomllib

        result, meta = self._invoke(
            tmp_path, monkeypatch, ["--note", "0x1000=listen socket = fd", "--dry-run"]
        )
        assert result.exit_code == 0, result.output
        assert "note" not in meta.read_text(encoding="utf-8")
        result, meta = self._invoke(tmp_path, monkeypatch, ["--note", "0x1000=listen socket = fd"])
        assert result.exit_code == 0, result.output
        row = tomllib.loads(meta.read_text(encoding="utf-8"))["SERVER.0x1000"]
        assert row["note"] == "listen socket = fd"
        assert row["status"] == "EXACT"

    def test_empty_note_is_refused(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result, _meta = self._invoke(tmp_path, monkeypatch, ["--note", "0x1000="])
        assert result.exit_code != 0
        assert "--note" in cli_payload(result)["error"]

    def test_combines_note_and_kind(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.metadata.data import get_data_entry

        result, meta = self._invoke(
            tmp_path, monkeypatch, ["--note", "0x1000=a", "--kind", "0x1000=DATA"]
        )
        assert result.exit_code == 0, result.output
        row = get_data_entry(meta.parent, 0x1000, "SERVER")
        assert row["note"] == "a" and row["kind"] == "DATA"
        assert "status" not in row


class TestDataMove:
    """`rebrew data move 0xOLD 0xNEW`: re-address one row through the locked writer.

    It replaces `orphans drop` plus six `data set` calls, which lost verification history."""

    _ROW = (
        'format = 2\n["SERVER.0x1000"]\nfile = "src/a.c"\nkind = "GLOBAL"\nname = "g_before_x"\ntype = "unsigned char[3]"\nsize = 3\nsection = ".bss"\nstorage_kind = "span"\nnote = "hole"\nstatus = "EXACT"\n\n["SERVER.0x1000".verification]\nstatus = "EXACT"\nwriter = "verify"\ninput_hash = "'
        + "a" * 64
        + '"\nmeasured_at = "2026-10-06T01:18:03+00:00"\n\n["SERVER.0x2000"]\nname = "g_other"\nsize = 4\n'
    )

    def _invoke(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> tuple[object, Path]:
        from rebrew.data.cli import app

        cfg = _cfg(tmp_path)
        monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kw: cfg)
        meta = cfg.metadata_dir / "rebrew-data.toml"
        if not meta.exists():
            write_store_fixture(meta, self._ROW, encoding="utf-8")
        return CliRunner().invoke(app, ["move", *args, "--json"]), meta

    def test_moves_every_field_and_drops_only_the_verdict(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tomllib

        result, meta = self._invoke(tmp_path, monkeypatch, ["0x1000", "0x1004"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["moved"] == {
            "module": "SERVER",
            "from": "0x1000",
            "to": "0x1004",
            "name": "g_before_x",
            "status_was": "EXACT",
            "changed": True,
        }
        doc = tomllib.loads(meta.read_text(encoding="utf-8"))
        assert "SERVER.0x1000" not in doc
        row = doc["SERVER.0x00001004"]
        assert row["name"] == "g_before_x"
        assert row["storage_kind"] == "span"
        assert row["size"] == 3
        assert row["note"] == "hole"
        assert "status" not in row
        assert row["verification"]["input_hash"] == "a" * 64
        assert row["updated_by"] == "data"
        assert doc["SERVER.0x2000"]["name"] == "g_other"

    def test_second_move_of_the_same_row_converges_without_churn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A rerun finds the row at the destination via its ``moved_from`` stamp.

        The replay exits 0, reports ``changed: false``, and leaves the store
        byte-identical instead of refusing the occupied target.
        """
        result, meta = self._invoke(tmp_path, monkeypatch, ["0x1000", "0x1004", "--json"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["moved"]["changed"] is True
        stored = meta.read_bytes()
        replay, _ = self._invoke(tmp_path, monkeypatch, ["0x1000", "0x1004", "--json"])
        assert replay.exit_code == 0, replay.output
        assert cli_payload(replay)["moved"]["changed"] is False
        assert meta.read_bytes() == stored

    def test_dry_run_writes_nothing(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        result, meta = self._invoke(tmp_path, monkeypatch, ["0x1000", "0x1004", "--dry-run"])
        assert result.exit_code == 0, result.output
        assert cli_payload(result)["dry_run"] is True
        assert "SERVER.0x00001004" not in meta.read_text(encoding="utf-8")

    @pytest.mark.parametrize(
        ("old", "new", "reason"),
        [
            ("0x1000", "0x2000", "already holds"),
            ("0x3000", "0x3004", "no data row"),
            # An empty source aimed at an occupied address is a typo, not a replay.
            ("0x3000", "0x2000", "no data row"),
            ("0x1000", "0x1000", "same"),
        ],
    )
    def test_refuses_collisions_and_missing_rows(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        old: str,
        new: str,
        reason: str,
    ) -> None:
        result, meta = self._invoke(tmp_path, monkeypatch, [old, new])
        assert result.exit_code != 0
        assert reason in cli_payload(result)["error"]
        assert "SERVER.0x00001004" not in meta.read_text(encoding="utf-8")

    def test_refuses_a_row_its_source_still_marks_inline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An unmigrated file's marker names the VA; moving only the row would leave it at the old address."""

        src = tmp_path / "src" / "a.c"
        src.parent.mkdir(parents=True, exist_ok=True)
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\nunsigned char g_before_x[3];\n",
            metadata_fields={"SERVER.0x1000": {"kind": "GLOBAL"}},
        )
        result, meta = self._invoke(tmp_path, monkeypatch, ["0x1000", "0x1004"])
        assert result.exit_code != 0
        assert "ADDRESS anchor" in cli_payload(result)["error"]
        assert "SERVER.0x00001004" not in meta.read_text(encoding="utf-8")


class TestDataOptionContracts:
    @pytest.mark.parametrize(
        "args",
        [
            ["layout", "audit", "--dry-run"],
            ["layout", "fill", "--section", ".rdata"],
            ["layout", "own", "--bss-only"],
            ["layout", "fix-ownership", "--stub-file", "stubs.c"],
            ["layout", "converge", "--stub-file", "stubs.c"],
            ["fix-bss", "--force"],
        ],
    )
    def test_removed_options_fail_before_execution(
        self, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> None:
        from rebrew.data.cli import app

        def _unexpected(**kwargs: object) -> None:
            pytest.fail("an invalid option reached the data writer")

        monkeypatch.setattr("rebrew.data.cli.execute_data", _unexpected)
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 2, result.output
        assert "No such option" in result.output

    @pytest.mark.parametrize("bss_only", [False, True])
    def test_fill_forwards_bss_selection_to_layout_writer(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bss_only: bool
    ) -> None:
        from rebrew.data.cli import app

        cfg = _cfg(tmp_path, shared_dir=tmp_path / "shared")
        write_store_fixture(tmp_path / "rebrew-data.toml", "format = 2\n")
        monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kw: cfg)
        seen: dict = {}

        def _fill(*args: object, **kwargs: object) -> dict[str, int]:
            seen.update(args=args, kwargs=kwargs)
            return {"init_pads": 0, "bss_pads": 1}

        monkeypatch.setattr("rebrew.data.layout.fill_data", _fill)
        args = ["layout", "fill", "--dry-run", "--json", "--target", "SERVER"]
        if bss_only:
            args.append("--bss-only")
        result = CliRunner().invoke(app, args)
        assert result.exit_code == 0, result.output
        assert cli_payload(result) == {"init_pads": 0, "bss_pads": 1}
        assert seen["args"] == (
            tmp_path,
            tmp_path / "rebrew-data.toml",
            cfg.target_binary,
            cfg.reversed_dir,
        )
        assert seen["kwargs"] == {
            "dry_run": True,
            "bss_only": bss_only,
            "target": "SERVER",
            "shared_dir": cfg.shared_dir,
        }
