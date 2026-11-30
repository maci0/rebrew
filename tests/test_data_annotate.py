"""Tests for rebrew data annotate (binding GLOBAL rows to declarations)."""

from __future__ import annotations

lazy from pathlib import Path

from source_util import SourceFixture, write_source, write_store_fixture

from rebrew.data.annotate import annotate_globals


def _mk(src: Path) -> None:
    (src / "mod.c").write_text(
        "int g_a;\nvoid f(void) { g_b = 1; }\nint g_b;\n",
        encoding="utf-8",
    )


def test_annotate_binds_nondecimal_array(tmp_path: Path) -> None:
    """``g[0x10]`` and ``g[2 + 2]`` are declarations of those names.

    The bracket pattern was decimal digits only, so the row was never bound.
    """
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text(
        "extern unsigned char g_hex[0x10];\nextern int g_expr[2 + 2];\nextern int g_2d[2][4];\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_hex"\nsection = ".data"\n["SERVER.0x10027010"]\nname = "g_expr"\nsection = ".data"\n["SERVER.0x10027020"]\nname = "g_2d"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 3}
    assert skipped == 0


def test_annotate_binds_nested_bracket_bound(tmp_path: Path) -> None:
    """``g[sizeof(wchar_t[3])]`` is still a declaration of that name.

    The bracket pattern stopped at the inner ``]``, so the row was never bound.
    """
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text(
        "extern char g_wide[sizeof(wchar_t[3])];\nextern int g_ints[sizeof(int[2])];\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_wide"\nsection = ".data"\n["SERVER.0x10027010"]\nname = "g_ints"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 2}
    assert skipped == 0


def test_annotate_binds_pointer_to_array(tmp_path: Path) -> None:
    """``extern char (*g_row)[4];`` declares ``g_row``.

    The name sits inside parentheses, so the row was never bound.
    ``(**g_ptrs)`` is the same kind of declarator.
    """
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text(
        "extern char (*g_row)[4];\nextern char (**g_ptrs)[4];\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_row"\nsection = ".data"\n["SERVER.0x10027004"]\nname = "g_ptrs"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 2}
    assert skipped == 0


def test_annotate_binds_pointer_array(tmp_path: Path) -> None:
    """``extern int *table[4]`` and ``extern int (*rows[4])`` declare those names.

    The star is glued to the name, or the brackets sit inside the
    parentheses, so neither row was bound. ``(counts[4])`` is the same
    array without a star.
    """
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text(
        "extern int *table[4];\nextern int (*rows[4]);\nextern int (counts[4]);\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "table"\nsection = ".data"\n["SERVER.0x10027010"]\nname = "rows"\nsection = ".data"\n["SERVER.0x10027020"]\nname = "counts"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 3}
    assert skipped == 0


def test_annotate_binds_cdecl_pointer_array(tmp_path: Path) -> None:
    """``extern int (__cdecl *table[2])[3]`` declares ``table``.

    ``__cdecl`` sat before the star, so the row was never bound.
    ``const`` between the star and the name is the same declaration.
    ``void (*cbs[4])(int)`` declares ``cbs``.
    """
    src = tmp_path / "src"
    src.mkdir()
    (src / "mod.c").write_text(
        "extern int (__cdecl *table[2])[3];\n"
        "extern int (* const rows[2])[4];\n"
        "extern char (__cdecl *g_row)[4];\n"
        "extern void (*cbs[4])(int);\n"
        "extern int * const plain[2];\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "table"\nsection = ".data"\n["SERVER.0x10027010"]\nname = "rows"\nsection = ".data"\n["SERVER.0x10027014"]\nname = "g_row"\nsection = ".data"\n["SERVER.0x10027020"]\nname = "cbs"\nsection = ".data"\n["SERVER.0x10027030"]\nname = "plain"\nsection = ".data"\n',
        encoding="utf-8",
    )
    per_file, skipped = annotate_globals(src, meta, dry_run=True)
    assert per_file == {"mod.c": 5}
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
    # The existing GLOBAL line is migrated off the source. g_b had no marker,
    # so this pass binds its file and does not insert a line.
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

    # Rerun must be completely idempotent (0 files modified, text unchanged)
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
    """Metadata entries without a `name` cannot anchor a marker — the run
    must report how many were skipped instead of a silent 0-marker no-op
    (regression: notepad's 31 data symbols are all unnamed)."""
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
    """Discovery follows ``cfg.source_ext``; a raw ``rglob("*.c")`` missed
    ``.cpp`` sources (and the shared-sources root)."""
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

    `__imp__GetLocalTime@4` names an IAT slot perfectly well, but the generated
    header is compiled, so emitting `extern void* __imp__GetLocalTime@4;` breaks
    every TU that includes it.  This is the real shape from guild-rebrew's
    crt_imports.c: a `// DATA:` marker with no declaration under it, whose name
    comes from the metadata.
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

    A global record can arrive from a BinSync state written elsewhere, and the
    generated header is compiled: a `;` or `{` in the type would end the
    extern and start top-level code.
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
