"""Tests for rebrew data annotate (binding GLOBAL rows to declarations)."""

from __future__ import annotations

lazy from pathlib import Path

import pytest
from source_util import SourceFixture, write_source, write_store_fixture

from rebrew.data.annotate import annotate_globals


def _mk(src: Path) -> None:
    (src / "mod.c").write_text(
        "int g_a;\nvoid f(void) { g_b = 1; }\nint g_b;\n",
        encoding="utf-8",
    )


def _store_rows(*rows: tuple[int, str]) -> str:
    """Data-store TOML for ``(offset, name)`` rows at ``0x10027000 + offset``."""
    body = "".join(
        f'["SERVER.0x{0x10027000 + offset:X}"]\nname = "{name}"\nsection = ".data"\n'
        for offset, name in rows
    )
    return f"format = 2\n{body}"


@pytest.mark.parametrize(
    ("declarations", "rows"),
    [
        # Nondecimal bounds: the bracket pattern was decimal digits only.
        (
            "extern unsigned char g_hex[0x10];\nextern int g_expr[2 + 2];\nextern int g_2d[2][4];\n",
            ((0x00, "g_hex"), (0x10, "g_expr"), (0x20, "g_2d")),
        ),
        # Nested brackets: the pattern stopped at the inner ``]``.
        (
            "extern char g_wide[sizeof(wchar_t[3])];\nextern int g_ints[sizeof(int[2])];\n",
            ((0x00, "g_wide"), (0x10, "g_ints")),
        ),
        # Pointer-to-array: the name sits inside parentheses.
        (
            "extern char (*g_row)[4];\nextern char (**g_ptrs)[4];\n",
            ((0x00, "g_row"), (0x04, "g_ptrs")),
        ),
        # Pointer array: a star glued to the name, or brackets inside the
        # parentheses; ``(counts[4])`` is the same array without a star.
        (
            "extern int *table[4];\nextern int (*rows[4]);\nextern int (counts[4]);\n",
            ((0x00, "table"), (0x10, "rows"), (0x20, "counts")),
        ),
        # ``__cdecl`` before the star; ``const`` between star and name is
        # the same declaration; ``void (*cbs[4])(int)`` declares ``cbs``.
        (
            "extern int (__cdecl *table[2])[3];\n"
            "extern int (* const rows[2])[4];\n"
            "extern char (__cdecl *g_row)[4];\n"
            "extern void (*cbs[4])(int);\n"
            "extern int * const plain[2];\n",
            ((0x00, "table"), (0x10, "rows"), (0x14, "g_row"), (0x20, "cbs"), (0x30, "plain")),
        ),
    ],
)
def test_annotate_binds_declarator_shapes(
    declarations: str, rows: tuple[tuple[int, str], ...], tmp_path: Path
) -> None:
    """Every declarator shape above declares its name, so each row binds."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text(declarations, encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(meta, _store_rows(*rows), encoding="utf-8")
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": len(rows)}
    assert skipped == 0


def test_annotate_inserts_markers(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _mk(src)
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\n["SERVER.0x10027004"]\nname = "g_b"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 2}
    assert skipped == 0
    text = (src / "mod.c").read_text()
    assert (
        SourceFixture("/* ADDRESS: SERVER 0x10027000 */", {"SERVER.0x10027000": {"kind": "GLOBAL"}})
        not in text
    )  # dry-run: not written


def test_annotate_writes_and_skips_existing(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "mod.c",
        "/* ADDRESS: SERVER 0x10027000 */\nint g_a;\nint g_b;\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x10027000": {"kind": "GLOBAL"}},
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\n["SERVER.0x10027004"]\nname = "g_b"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=False)
    text = (src / "mod.c").read_text()
    # The GLOBAL line migrates off the source; unmarked g_b gets its file
    # bound, no line inserted.
    assert per_file == {"mod.c": 2}
    assert skipped == 0
    assert "// GLOBAL:" not in text
    assert text == "/* ADDRESS: SERVER 0x10027000 */\nint g_a;\nint g_b;\n"
    from rebrew.metadata.data import get_data_entry

    migrated = get_data_entry(tmp_path, 0x10027000, "SERVER")
    assert migrated["name"] == "g_a"
    assert migrated["kind"] == "GLOBAL"
    assert migrated["file"] == "src/mod.c"
    bound = get_data_entry(tmp_path, 0x10027004, "SERVER")
    assert bound["name"] == "g_b"
    assert bound["kind"] == "GLOBAL"
    assert bound["file"] == "src/mod.c"

    # Rerun is idempotent: 0 files modified, text unchanged.
    per_file, skipped = annotate_globals(src, meta, dry_run=False)
    assert per_file == {}
    assert skipped == 0
    assert (src / "mod.c").read_text() == text


def test_annotate_skips_block_comment_markers(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    write_source(
        src / "mod.c",
        "/* ADDRESS: SERVER 0x10027000 */\nint g_a;\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x10027000": {"kind": "GLOBAL"}},
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, _ = annotate_globals(src, meta, dry_run=False)
    assert per_file == {"mod.c": 1}
    assert (src / "mod.c").read_text() == "/* ADDRESS: SERVER 0x10027000 */\nint g_a;\n"
    from rebrew.metadata.data import get_data_entry

    entry = get_data_entry(tmp_path, 0x10027000, "SERVER")
    assert entry["name"] == "g_a"
    assert entry["kind"] == "GLOBAL"
    assert entry["file"] == "src/mod.c"


def test_annotate_reports_skipped_unnamed(tmp_path: Path) -> None:
    """Entries without a `name` cannot anchor a marker; the run reports the skip count, not a silent 0-marker no-op.

    Regression: notepad's 31 data symbols are all unnamed."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text("int g_a;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\n["SERVER.0x10027004"]\nsize = 4\nsection = ".bss"\n["SERVER.0x10027008"]\nsize = 8\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 1}  # only the named g_a
    assert skipped == 2  # the two unnamed entries


def test_annotate_uses_configured_source_ext(tmp_path: Path) -> None:
    """Discovery follows ``cfg.source_ext``; a raw ``rglob("*.c")`` missed ``.cpp`` sources and the shared-sources root."""
    from types import SimpleNamespace

    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.cpp").write_text("int g_a;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta, 'format = 2\n["SERVER.0x1000"]\nname = "g_a"\nsection = ".data"\n', encoding="utf-8"
    )
    cfg = SimpleNamespace(source_ext=".c,.cpp", reversed_dir=src, shared_dir=None)
    per_file, _ = annotate_globals(src, meta, dry_run=True, cfg=cfg)
    assert per_file == {"mod.cpp": 1}


def test_annotate_duplicate_names_are_not_reported_unnamed(tmp_path: Path) -> None:
    """Ambiguous names are left unbound and do not count as unnamed rows."""
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text("int g_a;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x1000"]\nname = "g_a"\nsection = ".data"\n["SERVER.0x1004"]\nname = "g_a"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert skipped == 0
    assert per_file == {}


def test_cli_data_annotation_uses_the_selected_targets_file_scope(tmp_path, monkeypatch) -> None:
    from cli_json import cli_payload
    from typer.testing import CliRunner

    from rebrew.config import ProjectConfig
    from rebrew.data import cli as data
    from rebrew.metadata.data import load_data_metadata

    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True)
    (src / "a.c").write_text(
        "int f(void) {\n    int g_counter = 0;\n    return g_counter;\n}\n", encoding="utf-8"
    )
    (src / "owner.c").write_text("int g_counter = 1;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x502000"]\nname = "g_counter"\nsection = ".data"\n'
        '["CLIENT.0x503000"]\nname = "g_counter"\nsection = ".data"\n',
        encoding="utf-8",
    )
    cfg = ProjectConfig(root=tmp_path, target_name="SERVER", module="SERVER", reversed_dir=src)
    cfg.target_modules = {"SERVER", "CLIENT"}
    monkeypatch.setattr(data, "require_config", lambda **kwargs: cfg)
    result = CliRunner().invoke(data.app, ["annotate", "--target", "SERVER", "--json"])
    assert cli_payload(result)["bound"] == 1
    records = load_data_metadata(tmp_path)
    assert records["SERVER", 0x502000]["file"] == "src/SERVER/owner.c"
    assert "file" not in records["CLIENT", 0x503000]


def test_gen_header_skips_non_c_identifiers(tmp_path) -> None:
    """A decorated import symbol is valid metadata but cannot be used as a C identifier.

    `__imp__GetLocalTime@4` names an IAT slot, but the header is compiled:
    `extern void* __imp__GetLocalTime@4;` breaks every including TU. Real shape
    from guild-rebrew's crt_imports.c: a `// DATA:` marker with no declaration
    under it, named from metadata.
    """
    from types import SimpleNamespace

    from rebrew.data.annotate import gen_globals_header
    from rebrew.metadata.data import set_data_field

    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True)
    cfg = SimpleNamespace(
        root=tmp_path,
        target_name="SERVER",
        target_binary=tmp_path / "fake.dll",
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
    )
    write_source(
        src / "imports.c",
        "// AUTO-GENERATED, no declaration follows\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x1000": {"kind": "DATA"}},
        metadata_dir=tmp_path,
    )
    set_data_field(cfg.metadata_dir, 0x1000, "name", "__imp__GetLocalTime@4", "SERVER")
    set_data_field(cfg.metadata_dir, 0x1000, "type", "void*", "SERVER")
    set_data_field(cfg.metadata_dir, 0x1000, "section", ".idata", "SERVER")

    gen_globals_header(cfg, src)
    text = (src / "rebrew_globals.h").read_text(encoding="utf-8")
    assert "@" not in text, "a decorated symbol must never reach the compiled header"


def test_gen_header_drops_type_that_ends_the_declaration(tmp_path) -> None:
    """A metadata type reaching the header must stay inside the declaration.

    Records can come from a BinSync state written elsewhere, and the header is
    compiled: a `;` or `{` in the type would end the extern and start
    top-level code.

    """
    from types import SimpleNamespace

    from rebrew.data.annotate import gen_globals_header
    from rebrew.metadata.data import set_data_field

    src = tmp_path / "src" / "SERVER"
    src.mkdir(parents=True)
    cfg = SimpleNamespace(
        root=tmp_path,
        target_name="SERVER",
        target_binary=tmp_path / "fake.dll",
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
    )
    write_source(
        src / "globals.c",
        "// AUTO-GENERATED, no declaration follows\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x2000": {"kind": "DATA"}},
        metadata_dir=tmp_path,
    )
    set_data_field(cfg.metadata_dir, 0x2000, "name", "g_table", "SERVER")
    set_data_field(cfg.metadata_dir, 0x2000, "type", "int; void pwn(void){", "SERVER")
    set_data_field(cfg.metadata_dir, 0x2000, "note", "break */ out", "SERVER")

    gen_globals_header(cfg, src)
    text = (src / "rebrew_globals.h").read_text(encoding="utf-8")
    assert "pwn" not in text, "a hostile type must not reach the compiled header"

    # A note is free text: */ would close the trailing comment early.
    set_data_field(cfg.metadata_dir, 0x2000, "type", "int", "SERVER")
    gen_globals_header(cfg, src, force=True)
    text = (src / "rebrew_globals.h").read_text(encoding="utf-8")
    assert "break * / out" in text


def test_source_decls_parse_failure_warns(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    """A failed extern parse must warn, not vanish at DEBUG.

    ``_source_decls_by_va`` drops every VA-anchored global in a file whose
    whole-file parse raises. At DEBUG (dropped by default) that reads as
    "no globals", the same silent loss the unreadable-file path warns about.
    """
    import logging
    from unittest import mock

    from rebrew.data.annotate import _source_decls_by_va

    src = tmp_path / "a.c"
    src.write_text("/* 0x502000 ADDRESS: SERVER */ int g_foo;\n", encoding="utf-8")
    with (
        mock.patch(
            "rebrew.data.annotate.find_extern_variables",
            side_effect=RuntimeError("tree-sitter exploded"),
        ),
        caplog.at_level(logging.WARNING, logger="rebrew.data.annotate"),
    ):
        result = _source_decls_by_va(tmp_path, cfg=None, scanned=[src])
    assert result == {}
    assert "extern-variable parse failed" in caplog.text
    assert "a.c" in caplog.text
