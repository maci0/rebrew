"""Tests for rebrew.data.layout — the shared .data placement model."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from source_util import write_source, write_store_fixture

from rebrew.data.layout import (
    c_type_size,
    data_symbols,
    estimate_type_size,
    fill_data,
    hex_list,
    insert_definition,
    layout_geometry,
    owner_of,
    reference_counts,
)


def test_data_symbols(tmp_path: Path) -> None:
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\n["SERVER.0x10027004"]\nname = "g_b"\nsection = ".bss"\n["SERVER.0x10027010"]\nname = "g_c"\nsection = ".data"\n',
        encoding="utf-8",
    )
    assert data_symbols(meta) == {"g_a": 0x10027000, "g_c": 0x10027010}


def test_layout_geometry(tmp_path: Path) -> None:
    pkg = tmp_path / "layout" / "game.dll"
    pkg.mkdir(parents=True)
    (pkg / "rebrew-layout.toml").write_text(
        "[layout]\n"
        'target = "game.dll"\n'
        "image_base = 268435456\n"
        'sections = [{ name = ".data", va = 98304, raw = 57344, vs = 24380828, ptr = 0, chars = 0 }]\n'
        "imports = []\n"
        "exports = []\n",
        encoding="utf-8",
    )
    toml = tmp_path / "rebrew-project.toml"
    toml.write_text('[project]\ndefault_target = "game.dll"\n', encoding="utf-8")
    base, raw_end, sec_end = layout_geometry(toml)
    assert base == 0x10018000  # 0x10000000 + 0x18000
    assert raw_end == 0x10026000
    assert sec_end == 0x10018000 + 0x174059C


def test_hex_list() -> None:
    assert hex_list(b"\x01\x02\x03\x04") == "{\n    0x01, 0x02, 0x03, 0x04,\n}"


def test_owner_of(tmp_path: Path) -> None:
    a = tmp_path / "a.c"
    b = tmp_path / "b.c"
    a.write_text("int g_x;\nint g_x;\n", encoding="utf-8")
    b.write_text("int g_x;\n", encoding="utf-8")
    assert owner_of(["g_x"], [a, b]) == a


def test_unreadable_source_fails_ownership_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable TU must fail the scan, not drop out of the reference table.

    A skipped file looks unowned: its globals get emitted into another unit
    while it keeps the definitions, duplicating them at link time despite a
    run reporting edits and moved counts.
    """
    a = tmp_path / "a.c"
    b = tmp_path / "b.c"
    a.write_text("int g_x;\n", encoding="utf-8")
    b.write_text("int g_x;\n", encoding="utf-8")
    from rebrew.utils import read_source_text

    real = read_source_text

    def _boom(path: Any, *args: Any, **kwargs: Any) -> tuple[str, str]:
        if Path(path) == b:
            raise OSError(f"cannot read {path}")
        return real(path)

    monkeypatch.setattr("rebrew.data.layout.read_source_text", _boom)
    with pytest.raises(OSError, match="b.c"):
        reference_counts([a, b])
    with pytest.raises(OSError, match="b.c"):
        owner_of(["g_x"], [a, b])


def test_owner_of_reference_counts_match_the_scan(tmp_path: Path) -> None:
    """The one-pass word index agrees with the per-call alternation scan."""
    a = tmp_path / "a.c"
    b = tmp_path / "b.c"
    a.write_text("int g_x;\nint g_xy;\nint g_y;\n", encoding="utf-8")
    b.write_text("int g_y;\nint g_y;\nint g_x;\n", encoding="utf-8")
    files = [a, b]
    refs = reference_counts(files)
    for names in (["g_x"], ["g_y"], ["g_xy"], ["g_x", "g_y"], ["g_x", "g_x"]):
        assert owner_of(names, files, refs) == owner_of(names, files)
    # Equal counts: the earlier file wins, same as max() on insertion order.
    a.write_text("int g_z;\n", encoding="utf-8")
    b.write_text("int g_z;\n", encoding="utf-8")
    files = [a, b]
    refs = reference_counts(files)
    assert owner_of(["g_z"], files, refs) == a


def test_owner_of_reference_counts_keep_non_word_names(tmp_path: Path) -> None:
    """A ``$`` in the symbol still uses the alternation when an index is passed."""
    a = tmp_path / "a.c"
    b = tmp_path / "b.c"
    a.write_text("int foo$bar;\nint foo$bar;\n", encoding="utf-8")
    b.write_text("int foo$bar;\n", encoding="utf-8")
    files = [a, b]
    assert owner_of(["foo$bar"], files, reference_counts(files)) == a


def test_insert_definition(tmp_path: Path) -> None:
    f = tmp_path / "mod.c"
    f.write_text("extern int g_a[1];\n", encoding="utf-8")
    ok = insert_definition(f, "g_a", "unsigned char", 8, "{0x01,0x02,0x03,0x04}", dry_run=True)
    assert ok
    assert "unsigned char g_a[8]" not in f.read_text(encoding="utf-8")  # dry run
    ok = insert_definition(f, "g_a", "unsigned char", 8, "{0x01,0x02,0x03,0x04}", dry_run=False)
    assert ok
    text = f.read_text(encoding="utf-8")
    assert "unsigned char g_a[8] = {0x01,0x02,0x03,0x04};" in text


@pytest.mark.parametrize("directive", ["#elifdef", "#elifndef"])
def test_insert_definition_replaces_an_extern_under_elifdef(tmp_path: Path, directive: str) -> None:
    """The file-scope walk skipped ``#elifdef`` branches, so the extern stayed and a
    second declaration was appended."""
    f = tmp_path / "mod.c"
    f.write_text(f"#ifdef A\nint other;\n{directive} B\nextern int g_a[1];\n#endif\n")
    assert insert_definition(f, "g_a", "unsigned char", 8, "{0x01}", dry_run=False)
    text = f.read_text(encoding="utf-8")
    assert "extern" not in text
    assert text.count("g_a") == 1
    assert "unsigned char g_a[8] = {0x01};" in text.split("#endif")[0]


def test_dry_run_absent_name_reads_file_without_compiling_patterns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.data import layout as data_layout

    f = tmp_path / "owner.c"
    f.write_text("int other;\n")
    monkeypatch.setattr(
        data_layout, "_insertion_spans", lambda *args, **kwargs: pytest.fail("parse")
    )
    assert insert_definition(f, "unusual.$name", "int", 4, "{0}", dry_run=True)
    assert f.read_text() == "int other;\n"
    with pytest.raises(OSError):
        insert_definition(tmp_path / "missing.c", "missing", "int", 4, None, dry_run=True)


@pytest.mark.parametrize(
    "source", ["extern int pad[4];\n", "int pad[4] = {1};\n", "int pad[4];\n", "int padding;\n"]
)
def test_dry_run_existing_or_partial_name_preserves_source(tmp_path: Path, source: str) -> None:
    f = tmp_path / "owner.c"
    f.write_text(source)
    assert insert_definition(f, "pad", "int", 4, "{0}", dry_run=True)
    assert f.read_text() == source


def test_insert_definition_rerun_does_not_duplicate(tmp_path: Path) -> None:
    """A second insert of the same name must replace, not append a twin def."""
    f = tmp_path / "mod.c"
    f.write_text("unsigned char g_a[4] = {0x01,0x02,0x03,0x04};\n", encoding="utf-8")
    ok = insert_definition(f, "g_a", "unsigned char", 4, "{0xaa,0xbb,0xcc,0xdd}", dry_run=False)
    assert ok
    text = f.read_text(encoding="utf-8")
    assert text.count("g_a[4]") == 1
    assert "unsigned char g_a[4] = {0xaa,0xbb,0xcc,0xdd};" in text
    # Identical re-run writes nothing (still True: definition present).
    assert insert_definition(f, "g_a", "unsigned char", 4, "{0xaa,0xbb,0xcc,0xdd}", dry_run=False)
    assert f.read_text(encoding="utf-8").count("unsigned char g_a[4]") == 1


def test_insert_definition_replaces_hex_bound(tmp_path: Path) -> None:
    """An extern or pad whose bound is not decimal is still that symbol.

    ``[0x10]`` missed the digit bracket, so the insert appended a second
    line beside the extern.
    """
    extern = tmp_path / "mod.c"
    extern.write_text("extern unsigned char g_hex[0x10];\n", encoding="utf-8")
    assert insert_definition(extern, "g_hex", "unsigned char", 16, "{0}", dry_run=False)
    text = extern.read_text(encoding="utf-8")
    assert text.count("g_hex") == 1
    assert "unsigned char g_hex[16] = {0};" in text
    assert "extern" not in text

    pad = tmp_path / "pad.c"
    pad.write_text("unsigned char _dpad_1000[0x10];\n", encoding="utf-8")
    assert insert_definition(pad, "_dpad_1000", "unsigned char", 16, None, dry_run=False)
    pad_text = pad.read_text(encoding="utf-8")
    assert pad_text.count("_dpad_1000") == 1
    assert "unsigned char _dpad_1000[16];" in pad_text


@pytest.mark.parametrize(
    "source, name, c_type, bound, init, expected",
    [
        pytest.param(
            "extern char g_wide[sizeof(wchar_t[3])];\n",
            "g_wide",
            "char",
            6,
            "{0}",
            "char g_wide[6] = {0};",
            id="nested-bracket-bound-extern",
        ),
        pytest.param(
            "extern char (*g_row)[4];\n",
            "g_row",
            "char",
            4,
            "{0}",
            "char g_row[4] = {0};",
            id="pointer-to-array-extern",
        ),
        pytest.param(
            "char (*g_row)[4] = {0};\n",
            "g_row",
            "char",
            4,
            "{0}",
            "char g_row[4] = {0};",
            id="pointer-to-array-definition",
        ),
    ],
)
def test_insert_definition_replaces_existing_declaration(
    tmp_path: Path, source: str, name: str, c_type: str, bound: int, init: str, expected: str
) -> None:
    """A declaration whose name is nested or parenthesized is still that symbol.

    ``[sizeof(wchar_t[3])]`` stopped at the inner ``]``, and a name inside
    parentheses was missed, so the insert appended a second line beside it.
    """
    f = tmp_path / "mod.c"
    f.write_text(source, encoding="utf-8")
    assert insert_definition(f, name, c_type, bound, init, dry_run=False)
    text = f.read_text(encoding="utf-8")
    assert text.count(name) == 1
    assert expected in text
    assert "extern" not in text


def test_insert_definition_replaces_parenthesized_pointer_array(tmp_path: Path) -> None:
    """``extern int (*table[4]);`` is still the declaration of ``table``.

    Brackets inside the parentheses, or ``int *table[4]`` with the star
    glued to the name, were left in place beside an appended second
    definition. ``(table[4])`` is the same array.
    """
    extern = tmp_path / "extern.c"
    extern.write_text("extern int (*table[4]);\n", encoding="utf-8")
    assert insert_definition(extern, "table", "int", 4, "{0}", dry_run=False)
    text = extern.read_text(encoding="utf-8")
    assert text.count("table") == 1
    assert "int table[4] = {0};" in text
    assert "extern" not in text

    defined = tmp_path / "defined.c"
    defined.write_text("int (*table[4]) = {0};\n", encoding="utf-8")
    assert insert_definition(defined, "table", "int", 4, "{0}", dry_run=False)
    def_text = defined.read_text(encoding="utf-8")
    assert def_text.count("table") == 1
    assert "int table[4] = {0};" in def_text

    bare = tmp_path / "bare.c"
    bare.write_text("extern int *table[4];\n", encoding="utf-8")
    assert insert_definition(bare, "table", "int", 4, "{0}", dry_run=False)
    bare_text = bare.read_text(encoding="utf-8")
    assert bare_text.count("table") == 1
    assert "int table[4] = {0};" in bare_text
    assert "extern" not in bare_text

    wrapped = tmp_path / "wrapped.c"
    wrapped.write_text("extern int (table[4]);\n", encoding="utf-8")
    assert insert_definition(wrapped, "table", "int", 4, "{0}", dry_run=False)
    wrapped_text = wrapped.read_text(encoding="utf-8")
    assert wrapped_text.count("table") == 1
    assert "int table[4] = {0};" in wrapped_text
    assert "extern" not in wrapped_text


def test_insert_definition_replaces_array_of_pointers_to_array(tmp_path: Path) -> None:
    """``extern int (*table[2])[3];`` is still the declaration of ``table``.

    Pointee brackets after the closing parenthesis made the insert append a
    second line beside the extern.
    """
    extern = tmp_path / "extern.c"
    extern.write_text("extern int (*table[2])[3];\n", encoding="utf-8")
    assert insert_definition(extern, "table", "int", 2, "{0}", dry_run=False)
    text = extern.read_text(encoding="utf-8")
    assert text.count("table") == 1
    assert "int table[2] = {0};" in text
    assert "extern" not in text

    bare = tmp_path / "bare.c"
    bare.write_text("int (*table[2])[3];\n", encoding="utf-8")
    assert insert_definition(bare, "table", "int", 2, "{0}", dry_run=False)
    bare_text = bare.read_text(encoding="utf-8")
    assert bare_text.count("table") == 1
    assert "int table[2] = {0};" in bare_text


def test_insert_definition_replaces_pointer_array_initializer(tmp_path: Path) -> None:
    """``int (*table[2])[3] = {0};`` is still the definition of ``table``.

    The pointee brackets sat after the closing parenthesis, so a re-run
    appended a second line.
    """
    defined = tmp_path / "mod.c"
    defined.write_text("int (*table[2])[3] = {0};\n", encoding="utf-8")
    assert insert_definition(defined, "table", "int", 2, "{0}", dry_run=False)
    text = defined.read_text(encoding="utf-8")
    assert text.count("table") == 1
    assert "int table[2] = {0};" in text


def test_insert_definition_rerun_no_init_pad(tmp_path: Path) -> None:
    """BSS/pad defs without ``=`` must not accumulate on re-run either."""
    f = tmp_path / "pad.c"
    f.write_text("unsigned char _dpad_1000[16];\n", encoding="utf-8")
    assert insert_definition(f, "_dpad_1000", "unsigned char", 16, None, dry_run=False)
    text = f.read_text(encoding="utf-8")
    assert text.count("_dpad_1000") == 1
    assert "unsigned char _dpad_1000[16];" in text


def test_insert_definition_preserves_shift_jis(tmp_path: Path) -> None:
    """Write-back must not UTF-8-rewrite a Shift-JIS TU (corrupting comments).

    Input: Shift-JIS bytes for ``// 日本語`` (U+65E5 U+672C U+8A9E). UTF-8
    read+replace then UTF-8 write turned them into U+FFFD for good;
    read_source_text round-trips them intact.
    """
    comment = "// \u65e5\u672c\u8a9e\n".encode("shift_jis")
    body = b"extern int g_a[1];\n" + comment
    f = tmp_path / "jp.c"
    f.write_bytes(body)
    ok = insert_definition(f, "g_a", "unsigned char", 4, "{0}", dry_run=False)
    assert ok
    raw = f.read_bytes()
    assert comment.strip() in raw  # original Shift-JIS comment bytes survive
    assert b"unsigned char g_a[4] = {0};" in raw
    assert b"\xef\xbf\xbd" not in raw  # no U+FFFD UTF-8 replacement


# ---------------------------------------------------------------------------
# Helpers: crafted minimal PE + layout metadata
# ---------------------------------------------------------------------------


def _make_pe(
    data_raw: bytes, image_base: int = 0x10000000, data_va: int = 0x18000, machine: int = 0x14C
) -> bytes:
    """A minimal PE32 whose .data section carries *data_raw* (raw at file 0x800)."""
    import struct

    pe_off = 0x40
    opt_size = 0xE0
    nsec = 1
    raw_ptr = 0x800
    size = raw_ptr + len(data_raw)
    d = bytearray(b"\0" * size)
    d[0:2] = b"MZ"
    struct.pack_into("<I", d, 0x3C, pe_off)
    struct.pack_into("<I", d, pe_off, 0x00004550)  # "PE\0\0"
    coff = pe_off + 4
    struct.pack_into("<H", d, coff, machine)  # 0x14C I386, 0x8664 AMD64
    struct.pack_into("<H", d, coff + 2, nsec)
    struct.pack_into("<I", d, coff + 8, 0)  # symbols
    struct.pack_into("<H", d, coff + 16, opt_size)
    opt = coff + 20
    struct.pack_into("<H", d, opt, 0x10B)  # PE32 magic
    struct.pack_into("<I", d, opt + 28, image_base)
    sh = opt + opt_size
    d[sh : sh + 8] = b".data\0\0\0"
    struct.pack_into("<IIII", d, sh + 8, 0, data_va, len(data_raw), raw_ptr)
    d[raw_ptr : raw_ptr + len(data_raw)] = data_raw
    return bytes(d)


def _write_layout(tmp_path: Path, data_base: int, raw_size: int, vs: int) -> None:
    pkg = tmp_path / "layout" / "game.dll"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "rebrew-layout.toml").write_text(
        "[layout]\n"
        'target = "game.dll"\n'
        f"image_base = {data_base - 0x18000}\n"
        f'sections = [{{ name = ".data", va = 0x18000, raw = {raw_size}, vs = {vs}, ptr = 0, chars = 0 }}]\n'
        "imports = []\n"
        "exports = []\n",
        encoding="utf-8",
    )
    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\n"
        'default_target = "game.dll"\n'
        '[targets."game.dll"]\n'
        'binary = "original/x.dll"\n'
        'reversed_dir = "src"\n',
        encoding="utf-8",
    )


# ---------------------------------------------------------------------------
# Scalar insert_definition + stub parsing
# ---------------------------------------------------------------------------


def test_insert_definition_scalar(tmp_path: Path) -> None:
    f = tmp_path / "mod.c"
    f.write_text("extern int g_a;\n", encoding="utf-8")
    ok = insert_definition(f, "g_a", "int", 4, "42", dry_run=False, is_array=False)
    assert ok
    assert "int g_a = 42;" in f.read_text(encoding="utf-8")


def test_own_data_keeps_existing_multidimensional_indexing(tmp_path: Path) -> None:
    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    _write_layout(tmp_path, data_base, 16, 16)
    binary = tmp_path / "original.exe"
    binary.write_bytes(_make_pe(bytes.fromhex("01000000020000000300000004000000")))
    src = tmp_path / "src"
    src.mkdir()
    owner = src / "a.c"
    body = "int use(void) { return g_grid[1][1]; }"
    owner.write_text(f"extern int g_grid[2][2];\n{body}\n")
    stub = src / "link_stubs.c"
    stub.write_text("int g_grid[2][2] = {{0}};\n")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_grid"\nsection = ".data"\nsize = 16\n',
        encoding="utf-8",
    )

    assert own_data_globals(tmp_path, meta, binary, src, stub)["owned"] == 1
    rewritten = owner.read_text()
    assert "int g_grid[2][2] =" in rewritten and body in rewritten
    assert "1, 2, 3, 4," in rewritten


def test_parse_stub_globals(tmp_path: Path) -> None:
    from rebrew.data.layout import _parse_stub_globals

    stub = tmp_path / "link_stubs.c"
    stub.write_text(
        "int g_count = 0;\n"
        'char s_x[1] = "";\n'
        "char g_big[0x264264] = {0};\n"
        "int __cdecl foo(void) { return 0; }\n",
        encoding="utf-8",
    )
    parsed = _parse_stub_globals(stub)
    assert parsed["g_count"] == ("int", None, "")
    assert parsed["s_x"] == ("char", 1, "")
    assert parsed["g_big"] == ("char", 0x264264, "")
    assert "foo" not in parsed  # functions are not global defs


def test_parse_stub_globals_counts_zero_length_array_as_one(tmp_path: Path) -> None:
    """Flexible-array ``T[0]`` is one element in both estimate_type_size and the declarator parser; size 0 would silently drop it from the layout."""
    from rebrew.data.layout import _parse_stub_globals

    stub = tmp_path / "link_stubs.c"
    stub.write_text("int g_flex[0] = {0};\n", encoding="utf-8")
    assert _parse_stub_globals(stub)["g_flex"] == ("int", 1, "")


def test_parse_stub_globals_folds_constant_expression_bounds(tmp_path: Path) -> None:
    """The stub parser folds a constant-expression bound to the count ``estimate_type_size`` gives, else ``rebrew data layout own`` drops the symbol.

    A name (``[N]``) stays unknown."""
    from rebrew.data.layout import _parse_stub_globals, c_type_size, estimate_type_size

    stub = tmp_path / "link_stubs.c"
    stub.write_text(
        "unsigned char g_map[0x300 * 0x21c] = {0};\n"
        "unsigned short g_rows[(2 + 1) * 4][2] = {0};\n"
        "int g_named[N] = {0};\n",
        encoding="utf-8",
    )
    parsed = _parse_stub_globals(stub)

    def elements(type_str: str) -> int:
        base = type_str.split("[", 1)[0].strip()
        return estimate_type_size(type_str) // c_type_size(base)

    assert parsed["g_map"] == ("unsigned char", elements("unsigned char[0x300 * 0x21c]"), "")
    assert parsed["g_rows"] == (
        "unsigned short",
        elements("unsigned short[(2 + 1) * 4][2]"),
        "[(2 + 1) * 4][2]",
    )
    assert "g_named" not in parsed


def test_parse_stub_globals_accepts_nested_bracket_bound(tmp_path: Path) -> None:
    """A bound that contains brackets is still a definition.

    ``char g[sizeof(wchar_t[3])] = {0};`` and ``int g[sizeof(int[2])]``
    stopped at the inner ``]`` and were dropped.
    """
    from rebrew.data.layout import _parse_stub_globals

    stub = tmp_path / "link_stubs.c"
    stub.write_text(
        "char g_wide[sizeof(wchar_t[3])] = {0};\nint g_ints[sizeof(int[2])] = {0};\n",
        encoding="utf-8",
    )
    parsed = _parse_stub_globals(stub)
    assert parsed["g_wide"] == ("char", 6, "")
    assert parsed["g_ints"] == ("int", 8, "")


# ---------------------------------------------------------------------------
# Scalar literal rendering (float bit-exactness, non-finite handling)
# ---------------------------------------------------------------------------


def test_scalar_literal_float_emits_decimal_not_hex() -> None:
    """A FLOAT typedef renders as a float literal; C would silently convert an integer literal's value."""
    import struct

    from rebrew.data.layout import _scalar_literal

    assert _scalar_literal(struct.pack("<f", 123.0), "float", 4) == "123.0f"
    assert _scalar_literal(struct.pack("<f", 123.0), "FLOAT", 4) == "123.0f"
    assert _scalar_literal(struct.pack("<f", -2.5), "float", 4) == "-2.5f"


def test_scalar_literal_float_round_trips_bits() -> None:
    """The literal re-parsed as float(double(literal)) reproduces the original 4 bytes."""
    import struct

    from rebrew.data.layout import _scalar_literal

    for bits in (0x3DCCCCCD, 0x7F7FFFFF, 0x00000001, 0x80000000, 0x4B18967F):
        raw = struct.pack("<I", bits)
        lit = _scalar_literal(raw, "float", 4)
        assert lit is not None and lit.endswith("f")
        # A C compiler parses the decimal literal as double, then narrows.
        narrowed = struct.unpack("<f", struct.pack("<f", float(lit.rstrip("f"))))[0]
        assert struct.pack("<f", narrowed) == raw


def test_scalar_literal_non_finite_returns_none() -> None:
    """NaN/Inf have no C89 literal; an integer fallback would change the value."""
    import math
    import struct

    from rebrew.data.layout import _scalar_literal

    assert _scalar_literal(struct.pack("<I", 0x7FC00000), "float", 4) is None  # qNaN
    assert _scalar_literal(struct.pack("<I", 0x7F800000), "float", 4) is None  # inf
    assert _scalar_literal(struct.pack("<d", math.inf), "double", 8) is None
    assert _scalar_literal(struct.pack("<d", math.nan), "DOUBLE", 8) is None


def test_typed_array_literal_rejects_non_finite_element() -> None:
    import struct

    from rebrew.data.layout import typed_array_literal

    good = struct.pack("<f", 1.0)
    inf = struct.pack("<I", 0x7F800000)
    with pytest.raises(ValueError, match="no C89 literal"):
        typed_array_literal("float", good + inf)


def test_typed_array_literal_big_endian_target() -> None:
    """Big-endian targets (GameCube PPC, N64 MIPS) decode MSB-first."""
    import struct

    from rebrew.data.layout import typed_array_literal

    data = struct.pack(">HH", 1, 0x1234) + struct.pack(">f", 2.5)
    assert typed_array_literal("short", data[:4], ">") == ("{\n    1, 4660,\n}", 2)
    assert typed_array_literal("float", data[4:], ">") == ("{\n    2.5f,\n}", 1)


def test_own_data_globals_skips_nan_float_and_materializes_finite(tmp_path: Path) -> None:
    import struct

    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = (
        struct.pack("<f", 12.5)
        + struct.pack("<I", 0x7FC00000)  # NaN
        + b"\x00" * 24
    )
    binp = _own_fixture(tmp_path, raw, data_base)
    (tmp_path / "src" / "mod.c").write_text(
        "extern float g_ok;\nextern FLOAT g_nan;\n", encoding="utf-8"
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_ok"\nsection = ".data"\ntype = "float"\n["SERVER.0x{data_base + 4:x}"]\nname = "g_nan"\nsection = ".data"\ntype = "FLOAT"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text("float g_ok = 0;\nFLOAT g_nan = 0;\n", encoding="utf-8")

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False)
    text = (tmp_path / "src" / "mod.c").read_text()
    assert "float g_ok = 12.5f;" in text
    assert "nanf" not in text.lower()
    assert "inff" not in text.lower()
    assert "g_nan" in result["skipped"]
    assert "FLOAT g_nan =" not in text


# ---------------------------------------------------------------------------
# rebrew data layout own
# ---------------------------------------------------------------------------


def _own_fixture(tmp_path: Path, raw: bytes, data_base: int) -> Path:
    _write_layout(tmp_path, data_base, len(raw), len(raw))
    (tmp_path / "original").mkdir(exist_ok=True)
    binp = tmp_path / "original" / "x.dll"
    binp.write_bytes(_make_pe(raw, image_base=data_base - 0x18000))
    (tmp_path / "src").mkdir(exist_ok=True)
    (tmp_path / "src" / "mod.c").write_text(
        "extern int g_count;\nextern char g_msg[1];\n", encoding="utf-8"
    )
    return binp


def test_own_data_globals_skips_a_scalar_past_the_reference_raw_data(tmp_path: Path) -> None:
    """A scalar past the file's ``.data`` is skipped, not unpacked from a short slice.

    A stale package or truncated binary can claim more raw ``.data`` than the file holds."""
    import struct

    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    binp = _own_fixture(tmp_path, struct.pack("<I", 7), data_base)
    _write_layout(tmp_path, data_base, 0x40, 0x40)
    (tmp_path / "src" / "mod.c").write_text(
        "extern int g_count;\nextern int g_far;\n", encoding="utf-8"
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_count"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 0x20:x}"]\nname = "g_far"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text("int g_count = 0;\nint g_far = 0;\n", encoding="utf-8")

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False)
    text = (tmp_path / "src" / "mod.c").read_text()
    assert "int g_count = 7;" in text
    assert "g_far" in result["skipped"]
    assert "int g_far =" not in text


def test_own_data_globals_skips_symbol_the_owner_typed_differently(
    tmp_path: Path,
) -> None:
    """A typed declaration in the owner TU must not gain a conflicting placeholder.

    Stub ``int g_count[]`` beside the owner's ``Offer g_count[]`` (28 bytes per
    element) broke the rebuilt TU with C2371, so the symbol stays in the stub
    and the owner text is untouched.
    """
    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = b"\x01\x00\x00\x00" + b"\x00" * 32
    binp = _own_fixture(tmp_path, raw, data_base)
    owner = tmp_path / "src" / "mod.c"
    owner.write_text(
        "typedef struct { int id; int f4; int f8; int fc; int f10; int f14;"
        " short level; short pad; } Offer;\nextern Offer g_count[];\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_count"\nsection = ".data"\ntype = "int[]"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text("int g_count[1] = {1};\n", encoding="utf-8")

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False)
    text = owner.read_text(encoding="utf-8")
    assert "g_count" in result["skipped"]
    assert "int g_count" not in text
    assert "Offer g_count[]" in text


def test_own_data_globals_skips_a_struct_stub(tmp_path: Path) -> None:
    """A struct has no known element size; its bytes must not become an int initializer.

    ``struct Big g_big = {0};`` used to be owned as ``struct Big g_big = 67305985;``,
    the first 4 bytes read as an int, and ``struct Big g_tbl[3]`` as three ints over
    12 bytes instead of three 36-byte structs."""
    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = bytes(range(1, 37)) + b"\x00" * 108
    binp = _own_fixture(tmp_path, raw, data_base)
    owner = tmp_path / "src" / "mod.c"
    owner.write_text(
        "struct Big { int f[9]; };\nextern struct Big g_big;\nextern struct Big g_tbl[3];\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_big"\nsection = ".data"\n'
        f'type = "struct Big"\n["SERVER.0x{data_base + 36:x}"]\nname = "g_tbl"\n'
        f'section = ".data"\ntype = "struct Big[3]"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text("struct Big g_big = {0};\nstruct Big g_tbl[3] = {0};\n", encoding="utf-8")

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False)
    assert {"g_big", "g_tbl"} <= set(result["skipped"])
    assert result["owned"] == 0
    assert owner.read_text(encoding="utf-8") == (
        "struct Big { int f[9]; };\nextern struct Big g_big;\nextern struct Big g_tbl[3];\n"
    )


_WIN32_NAMES_OWNER = (
    "extern UINT g_u;\nextern unsigned g_v;\nextern signed g_s;\n"
    "extern HANDLE g_h;\nextern WPARAM g_w;\n"
)


def _own_win32_names(tmp_path: Path, machine: int) -> tuple[dict[str, Any], str]:
    """own_data_globals over UINT/unsigned/signed/HANDLE/WPARAM stubs on a *machine* PE."""
    import struct

    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = struct.pack("<5I", 7, 5, 3, 0x10001234, 9) + b"\x00" * 12
    binp = tmp_path / "original" / "x.dll"
    _own_fixture(tmp_path, raw, data_base)
    binp.write_bytes(_make_pe(raw, image_base=data_base - 0x18000, machine=machine))
    owner = tmp_path / "src" / "mod.c"
    owner.write_text(_WIN32_NAMES_OWNER, encoding="utf-8")
    names = ["g_u", "g_v", "g_s", "g_h", "g_w"]
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        "format = 2\n"
        + "".join(
            f'["SERVER.0x{data_base + 4 * i:x}"]\nname = "{n}"\nsection = ".data"\n'
            for i, n in enumerate(names)
        ),
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text(
        "UINT g_u = 0;\nunsigned g_v = 0;\nsigned g_s = 0;\nHANDLE g_h = 0;\nWPARAM g_w = 0;\n",
        encoding="utf-8",
    )
    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False)
    return result, owner.read_text(encoding="utf-8")


def test_own_data_globals_sizes_fixed_size_and_pointer_sized_win32_names(tmp_path: Path) -> None:
    """``UINT``, bare ``unsigned`` and ``signed`` are 4 bytes on every target; ``HANDLE``
    and ``WPARAM`` take the x86_32 reference's 4-byte pointer width, and a handle is
    written as a pointer."""
    result, text = _own_win32_names(tmp_path, machine=0x14C)
    assert result == {"owned": 5, "skipped": []}
    for line in (
        "UINT g_u = 7;",
        "unsigned g_v = 5;",
        "signed g_s = 3;",
        "HANDLE g_h = (void*) 0x10001234;",
        "WPARAM g_w = 9;",
    ):
        assert line in text, text


def test_own_data_globals_skips_pointer_sized_names_without_a_known_width(
    tmp_path: Path,
) -> None:
    """On an x86_64 reference the pointer width has no initializer writer, so
    ``HANDLE`` and ``WPARAM`` stay externs; the fixed-size names are still owned."""
    result, text = _own_win32_names(tmp_path, machine=0x8664)
    assert result["owned"] == 3
    assert set(result["skipped"]) == {"g_h", "g_w"}
    assert "UINT g_u = 7;" in text
    assert "extern HANDLE g_h;" in text and "extern WPARAM g_w;" in text


def test_own_data_globals_scalar_and_string(tmp_path: Path) -> None:
    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = b"\x2a\x00\x00\x00" + b"hello\x00" + b"\x00" * 20  # g_count=42, g_msg="hello"
    binp = _own_fixture(tmp_path, raw, data_base)
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_count"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4:x}"]\nname = "g_msg"\nsection = ".data"\ntype = "char"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text('int g_count = 0;\nchar g_msg[1] = "";\n', encoding="utf-8")

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=True)
    assert result["owned"] == 2
    text = (tmp_path / "src" / "mod.c").read_text()
    assert "int g_count = 42;" not in text  # dry run

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False)
    assert result["owned"] == 2
    text = (tmp_path / "src" / "mod.c").read_text()
    assert "int g_count = 42;" in text
    assert "char g_msg[6] = {\n    0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x00,\n};" in text


def test_own_data_globals_keeps_a_declared_char_bound(tmp_path: Path) -> None:
    """``char g_name[16]`` holding a short string stays 16 bytes; shrinking to the first NUL shifts later globals (D-engines10-1808).

    A bound wider than the slot is skipped, not cut."""
    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = b"hi\x00" + b"\x00" * 13 + b"\x07\x00\x00\x00" + b"\x00" * 8
    binp = _own_fixture(tmp_path, raw, data_base)
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_name"\nsection = ".data"\n'
        f'["SERVER.0x{data_base + 16:x}"]\nname = "g_wide"\nsection = ".data"\n'
        f'["SERVER.0x{data_base + 20:x}"]\nname = "g_next"\nsection = ".data"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text("char g_name[16] = {0};\nchar g_wide[8] = {0};\n", encoding="utf-8")
    (tmp_path / "src" / "mod.c").write_text(
        "extern char g_name[16];\nextern char g_wide[8];\n", encoding="utf-8"
    )

    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub)
    assert (result["owned"], result["skipped"]) == (1, ["g_wide"])
    text = (tmp_path / "src" / "mod.c").read_text()
    assert "char g_name[16] = {" in text
    assert "extern char g_wide[8];" in text


def test_own_data_globals_skips_bss_and_unmapped(tmp_path: Path) -> None:
    from rebrew.data.layout import own_data_globals

    data_base = 0x10027000
    raw = b"\x2a\x00\x00\x00"
    binp = _own_fixture(tmp_path, raw, data_base)
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_count"\nsection = ".data"\ntype = "int"\n["SERVER.0x10035000"]\nname = "g_bss_thing"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    stub = tmp_path / "src" / "link_stubs.c"
    stub.write_text(
        "int g_count = 0;\nint g_bss_thing = 0;\nint g_no_toml = 0;\n", encoding="utf-8"
    )
    result = own_data_globals(tmp_path, meta, binp, tmp_path / "src", stub, dry_run=True)
    assert result["owned"] == 1  # only g_count is in the initialized region
    assert "g_no_toml" in result["skipped"]


# ---------------------------------------------------------------------------
# rebrew data layout fix-ownership (integration with a mingw-compiled COFF object)
# ---------------------------------------------------------------------------


def _mingw_obj(tmp_path: Path, name: str, body: str) -> Path:
    import shutil
    import subprocess

    cc = shutil.which("i686-w64-mingw32-gcc")
    if cc is None:
        pytest.skip("i686-w64-mingw32-gcc not available")
    d = tmp_path / "build" / "CMakeFiles" / "x.dir"
    d.mkdir(parents=True, exist_ok=True)
    src = tmp_path / f"{name}.c"
    src.write_text(body, encoding="utf-8")
    obj = d / f"{name}.obj"
    subprocess.run([cc, "-c", str(src), "-o", str(obj)], check=True, capture_output=True)
    return obj


def _write_rsp(tmp_path: Path, objs: list[Path]) -> None:
    rsp_dir = tmp_path / "build" / "CMakeFiles" / "x.dir"
    rsp_dir.mkdir(parents=True, exist_ok=True)
    (rsp_dir / "link.txt").write_text("link @objects1.rsp /out:game.dll\n")
    entries = " ".join(f"CMakeFiles/x.dir/{o.name}" for o in objs)
    (rsp_dir / "objects1.rsp").write_text(entries, encoding="utf-8")


def test_fix_ownership_partitions_across_tus(tmp_path: Path) -> None:
    from rebrew.data.layout import fix_ownership

    data_base = 0x10027000
    obj_a = _mingw_obj(tmp_path, "a", "int g_a = 1;\nint g_ab = 2;\n")
    obj_b = _mingw_obj(tmp_path, "b", "int g_b = 3;\n")
    _write_rsp(tmp_path, [obj_a, obj_b])
    _write_layout(tmp_path, data_base, 0x1000, 0x1000)
    (tmp_path / "original").mkdir(exist_ok=True)
    binp = tmp_path / "original" / "x.dll"
    binp.write_bytes(_make_pe(b"\x00" * 0x1000))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int g_a = 1;\nint g_ab = 2;\n", encoding="utf-8")
    (src / "b.c").write_text("int g_b = 3;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4:x}"]\nname = "g_ab"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4096:x}"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    result = fix_ownership(tmp_path, meta, binp, src, dry_run=True)
    assert "edits" in result
    # dry run: sources untouched
    assert "int g_a = 1;" in (src / "a.c").read_text()


def _fix_ownership_two_tu(tmp_path: Path, a_body: str) -> tuple[Path, Path]:
    """Two-TU fix-ownership fixture with *a_body* in a.c; returns (meta, binp).

    Callers invoke ``fix_ownership`` themselves with ``tmp_path / "src"``.
    """
    data_base = 0x10027000
    # CMake names objects ``a.c.obj``; bare ``a.obj`` maps to no source, so nothing moves.
    obj_a = _mingw_obj(tmp_path, "a.c", "int g_a = 1;\n")
    obj_b = _mingw_obj(tmp_path, "b.c", "int g_b = 3;\n")
    _write_rsp(tmp_path, [obj_a, obj_b])
    _write_layout(tmp_path, data_base, 0x2000, 0x2000)
    (tmp_path / "original").mkdir(exist_ok=True)
    binp = tmp_path / "original" / "x.dll"
    binp.write_bytes(_make_pe(b"\x00" * 0x2000))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text(a_body, encoding="utf-8")
    (src / "b.c").write_text("int g_b = 3;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4096:x}"]\nname = "table"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4100:x}"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    return meta, binp


def test_fix_ownership_uses_selected_metadata_and_link_order(tmp_path: Path) -> None:
    from rebrew.data.layout import fix_ownership

    meta, binary = _fix_ownership_two_tu(tmp_path, "int g_a = 1;\n")
    project = tmp_path / "rebrew-project.toml"
    project.write_text(
        project.read_text() + 'module = "SERVER"\n[targets.other]\nmodule = "OTHER"\n'
    )
    write_store_fixture(
        meta,
        "format = 2\n"
        '["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n'
        '["SERVER.0x10028004"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n'
        '["OTHER.0x10028f04"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    builds = tmp_path / "build" / "CMakeFiles"
    (builds / "x.dir" / "link.txt").write_text("link @objects1.rsp /out:game.dll\n")
    other = builds / "a-other.dir"
    other.mkdir()
    (other / "link.txt").write_text("link @objects1.rsp /out:other.dll\n")
    (other / "objects1.rsp").write_text(
        "CMakeFiles/a-other.dir/b.c.obj CMakeFiles/a-other.dir/a.c.obj\n"
    )

    src = tmp_path / "src"
    before = {file: file.read_bytes() for file in src.glob("*.c")}
    assert fix_ownership(tmp_path, meta, binary, src, target="game.dll")["moved"] == 0
    assert {file: file.read_bytes() for file in src.glob("*.c")} == before


def test_fix_ownership_moves_scalar_declarators_and_initializers(tmp_path: Path) -> None:
    from rebrew.data.layout import fix_ownership

    meta, binary = _fix_ownership_two_tu(tmp_path, '#include "globals.h"\nint g_a = 1;\n')
    src = tmp_path / "src"
    (src / "b.c").write_text('#include "globals.h"\nint g_b = 3;\n')
    (src / "globals.h").write_text("extern int g_a;\nextern int g_b;\n")
    write_store_fixture(
        meta,
        "format = 2\n"
        '["SERVER.0x10028004"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n'
        '["SERVER.0x10027000"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )

    assert fix_ownership(tmp_path, meta, binary, src)["moved"] == 2
    assert (src / "a.c").read_text().splitlines()[1:] == ["extern int g_a;", "int g_b = 3;"]
    assert (src / "b.c").read_text().splitlines()[1:] == ["extern int g_b;", "int g_a = 1;"]


def test_fix_ownership_sees_array_of_pointers_to_array(tmp_path: Path) -> None:
    """``int (*table[2])[3] = {0}`` is the definition of ``table``.

    With the name inside the parentheses the scan did not own it; the
    symbol moved while the original stayed, giving two definitions.
    """
    from rebrew.data.layout import fix_ownership

    meta, binp = _fix_ownership_two_tu(tmp_path, "int g_a = 1;\nint (*table[2])[3] = {0};\n")
    fix_ownership(tmp_path, meta, binp, tmp_path / "src", dry_run=False)
    a_text = (tmp_path / "src" / "a.c").read_text(encoding="utf-8")
    b_text = (tmp_path / "src" / "b.c").read_text(encoding="utf-8")
    assert "(*table[2])[3] =" not in a_text
    assert "table" in b_text
    assert b_text.count("table") == 1


def test_fix_ownership_keeps_pointer_array_extern(tmp_path: Path) -> None:
    """Moving ``int (*table[2])[3] = {0}`` leaves that declarator as an extern.

    The removal rebuilt ``extern int table[2];``, dropping the pointer and
    pointee ``[3]``, so the file no longer declared an array of pointers to
    an array.
    """
    from rebrew.data.layout import fix_ownership

    meta, binp = _fix_ownership_two_tu(tmp_path, "int g_a = 1;\nint (*table[2])[3] = {0};\n")
    fix_ownership(tmp_path, meta, binp, tmp_path / "src", dry_run=False)
    a_text = (tmp_path / "src" / "a.c").read_text(encoding="utf-8")
    assert "extern int (*table[2])[3];" in a_text


def test_fix_ownership_keeps_const_pointer_array_extern(tmp_path: Path) -> None:
    """Moving ``int (* const table[2])[3] = {0}`` leaves that declarator.

    ``const`` between star and name hid ``table`` from the scan, so the
    definition stayed in the original file.
    """
    from rebrew.data.layout import fix_ownership

    meta, binp = _fix_ownership_two_tu(tmp_path, "int g_a = 1;\nint (* const table[2])[3] = {0};\n")
    fix_ownership(tmp_path, meta, binp, tmp_path / "src", dry_run=False)
    a_text = (tmp_path / "src" / "a.c").read_text(encoding="utf-8")
    assert "extern int (* const table[2])[3];" in a_text


def test_fix_ownership_sizes_an_unowned_char_array_by_its_recorded_size(tmp_path: Path) -> None:
    """A 16-byte ``char`` row holding ``"hi"`` is emitted as ``char g_name[16]``.

    The unowned definition was sized to the first NUL (``char g_name[3]``),
    ignoring the recorded SIZE, so every later global of the unit moved.
    """
    from rebrew.data.layout import fix_ownership

    meta, binp = _fix_ownership_two_tu(tmp_path, "int g_a = 1;\n")
    data = bytearray(0x2000)
    data[4112:4114] = b"hi"
    binp.write_bytes(_make_pe(bytes(data)))
    write_store_fixture(
        meta,
        "format = 2\n"
        '["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n'
        '["SERVER.0x10028004"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n'
        '["SERVER.0x10028010"]\nname = "g_name"\nsection = ".data"\ntype = "char"\nsize = 16\n',
        encoding="utf-8",
    )

    fix_ownership(tmp_path, meta, binp, tmp_path / "src")

    b_text = (tmp_path / "src" / "b.c").read_text(encoding="utf-8")
    assert "\nchar g_name[16] = {" in b_text


def test_fix_ownership_skips_recorded_extent_with_partial_element(tmp_path: Path) -> None:
    """A 5-byte ``int`` row must not emit a 1-element definition.

    ``typed_array_literal`` floors to whole elements, so without the guard
    the fifth byte was dropped and every later global shifted.
    """
    from rebrew.data.layout import fix_ownership

    meta, binp = _fix_ownership_two_tu(tmp_path, "int g_a = 1;\n")
    data = bytearray(0x2000)
    data[4112:4117] = bytes([1, 0, 0, 0, 255])
    binp.write_bytes(_make_pe(bytes(data)))
    write_store_fixture(
        meta,
        "format = 2\n"
        '["SERVER.0x10027000"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n'
        '["SERVER.0x10028004"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n'
        '["SERVER.0x10028010"]\nname = "g_name"\nsection = ".data"\ntype = "int"\nsize = 5\n',
        encoding="utf-8",
    )

    fix_ownership(tmp_path, meta, binp, tmp_path / "src")

    for name in ("a.c", "b.c"):
        assert "g_name" not in (tmp_path / "src" / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# rebrew data layout converge and built_data_va
# ---------------------------------------------------------------------------


def test_built_data_va(tmp_path: Path) -> None:
    from rebrew.data.layout import built_data_va

    pe = _make_pe(b"\x00" * 64, image_base=0x10000000, data_va=0x18000)
    dll = tmp_path / "server.dll"
    dll.write_bytes(pe)
    assert built_data_va(dll) == 0x10018000


def test_converge_layout_single_tu(tmp_path: Path) -> None:
    from rebrew.data.layout import converge_layout

    data_base = 0x10027000
    obj_a = _mingw_obj(tmp_path, "a", "int g_a = 1;\n")
    _write_rsp(tmp_path, [obj_a])
    _write_layout(tmp_path, data_base, 0x1000, 0x1000)
    # The built DLL mirrors the single TU: .data raw carries g_a's 4 bytes.
    raw = b"\x01\x00\x00\x00"
    dll_dir = tmp_path / "build"
    dll_dir.mkdir(exist_ok=True)
    (dll_dir / "game.dll").write_bytes(_make_pe(raw, image_base=0x10000000, data_va=0x18000))
    (tmp_path / "original").mkdir(exist_ok=True)
    (tmp_path / "original" / "x.dll").write_bytes(_make_pe(raw))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int g_a = 1;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    # expected (0x10027000) == current (build data_va + offset): no pad.
    # Geometry is per target (fixture's [targets."game.dll"]); a name with no
    # layout entry fails loud rather than borrowing another target's numbers.
    result = converge_layout(
        tmp_path, meta, tmp_path / "original" / "x.dll", src, dry_run=True, target="game.dll"
    )
    assert result["adjustments"] == []


def test_converge_layout_resolves_target_from_config(tmp_path: Path) -> None:
    """Build output is ``build/<target>``: ``default_target`` game.dll consults only ``build/game.dll``."""
    from rebrew.data.layout import _converge_target, converge_layout

    data_base = 0x10027000
    obj_a = _mingw_obj(tmp_path, "a", "int g_a = 1;\n")
    _write_rsp(tmp_path, [obj_a])
    pkg = tmp_path / "layout" / "game.dll"
    pkg.mkdir(parents=True)
    (pkg / "rebrew-layout.toml").write_text(
        "[layout]\n"
        'target = "game.dll"\n'
        f"image_base = {0x10000000}\n"
        'sections = [{ name = ".data", va = 0x18000, raw = 4096, vs = 4096, ptr = 0, chars = 0 }]\n'
        "imports = []\n"
        "exports = []\n",
        encoding="utf-8",
    )
    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\n"
        'default_target = "game.dll"\n'
        '[targets."game.dll"]\n'
        'binary = "original/x.dll"\n'
        'reversed_dir = "src"\n',
        encoding="utf-8",
    )
    assert _converge_target(tmp_path, None) == "game.dll"
    assert _converge_target(tmp_path, "other.dll") == "other.dll"

    raw = b"\x01\x00\x00\x00"
    (tmp_path / "build").mkdir(exist_ok=True)
    (tmp_path / "build" / "game.dll").write_bytes(
        _make_pe(raw, image_base=0x10000000, data_va=0x18000)
    )
    (tmp_path / "original").mkdir(exist_ok=True)
    (tmp_path / "original" / "x.dll").write_bytes(_make_pe(raw))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int g_a = 1;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    result = converge_layout(tmp_path, meta, tmp_path / "original" / "x.dll", src, dry_run=True)
    assert result["adjustments"] == []
    # no build/server.dll: the hardcoded name is gone
    assert not (tmp_path / "build" / "server.dll").exists()


def test_converge_layout_rounds_below_one_is_rejected(tmp_path: Path) -> None:
    """Rounds below one must refuse, not report a zero-round success.

    ``converge_layout(rounds=0)`` returned ``{"rounds": 0, "adjustments": []}``,
    printed as a completed converge indistinguishable from a converged layout.
    A bare tmp_path with no layout proves the guard precedes file access.
    """
    from rebrew.data.layout import converge_layout

    for bad in (0, -1):
        with pytest.raises(ValueError, match="rounds"):
            converge_layout(tmp_path, tmp_path / "m.toml", tmp_path / "x.dll", tmp_path, rounds=bad)


def test_converge_layout_missing_output_names_target(tmp_path: Path) -> None:
    """The not-built error names the resolved output, not a hardcoded name."""
    from rebrew.data.layout import converge_layout

    _write_layout(tmp_path, 0x10027000, 0x1000, 0x1000)
    (tmp_path / "original").mkdir(exist_ok=True)
    binp = tmp_path / "original" / "x.dll"
    binp.write_bytes(_make_pe(b"\x00" * 16))
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(meta, "format = 2\n", encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    with pytest.raises(FileNotFoundError, match="build/game.dll"):
        converge_layout(tmp_path, meta, binp, src, target="game.dll")


# ---------------------------------------------------------------------------
# objdump failure surfacing (no silent zero sizes)
# ---------------------------------------------------------------------------


def test_obj_table_same_tick_rewrite_reparses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A same-size in-place rewrite in the racily-clean window does not get the old bytes' parse from the stat-keyed memo."""
    import rebrew.data.layout as layout

    monkeypatch.setattr(
        layout,
        "_parse_obj_sections_and_symbols",
        lambda p: ({1: p.read_text(encoding="utf-8")}, {}, ()),
    )
    obj = tmp_path / "x.obj"
    obj.write_text("AAAA", encoding="utf-8")
    assert layout._obj_table(obj)[0][1] == "AAAA"
    obj.write_text("BBBB", encoding="utf-8")
    assert layout._obj_table(obj)[0][1] == "BBBB"


def test_obj_table_returned_dicts_do_not_alias_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mutating a returned table must not poison the shared stat-keyed cache.

    Verify workers share ``_OBJ_TABLE_CACHE``; handing out its dicts let one
    caller's write change every later worker's section map.
    """
    import rebrew.data.layout as layout

    monkeypatch.setattr(
        layout,
        "_parse_obj_sections_and_symbols",
        lambda p: ({1: ".data"}, {".data": 16}, ((1, 0, "g"),)),
    )
    monkeypatch.setattr(layout, "is_racy_stat", lambda _ns: False)
    obj = tmp_path / "x.obj"
    obj.write_bytes(b"object-bytes")
    first = layout._obj_table(obj)
    first[0][1] = ".text"
    first[1][".data"] = 999
    second = layout._obj_table(obj)
    assert second[0] == {1: ".data"}
    assert second[1] == {".data": 16}
    assert second[0] is not first[0]
    assert second[1] is not first[1]


def test_obj_section_symbols_raises_on_bad_object(tmp_path: Path) -> None:
    from rebrew.data.layout import obj_section_symbols

    bad = tmp_path / "bad.obj"
    bad.write_text("this is not an object file\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="failed to parse"):
        obj_section_symbols(bad, ".data", ".bss")


def test_audit_layout_records_objdump_error(tmp_path: Path) -> None:
    """A broken object must surface as a flagged row, not silent zeros."""
    from rebrew.data.layout import audit_layout

    bad = tmp_path / "bad.obj"
    bad.write_text("not an object\n", encoding="utf-8")
    _write_rsp(tmp_path, [bad])
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(meta, "format = 2\n", encoding="utf-8")
    report = audit_layout(tmp_path, meta)
    assert report["violations"] == 1
    (row,) = report["rows"]
    assert row["flags"] == ["OBJDUMP_ERROR"]
    assert "object" in row["error"]


# ---------------------------------------------------------------------------
# CRLF sources: definition spans must stay byte-exact
# ---------------------------------------------------------------------------


def test_find_definition_crlf_offsets() -> None:
    """Splice offsets must account for CRLF, not drift one byte per line."""
    from rebrew.data.layout import _find_definition

    text = "int g_a = 1;\r\nstatic char g_pad[4];\r\n\r\nint g_b = { 2, 3 };\r\n"
    r = _find_definition(text, "g_b")
    assert r is not None
    start, end, typ, sz = r
    assert typ == "int"
    assert sz == ""
    # The span slices exactly the definition from the CRLF text.
    assert text[start:end] == "int g_b = { 2, 3 };"

    s_a = _find_definition(text, "g_a")
    assert s_a is not None
    assert text[s_a[0] : s_a[1]] == "int g_a = 1;"


def test_find_definition_crlf_scalar_form() -> None:
    from rebrew.data.layout import _find_definition

    text = "extern int g_x;\r\nint g_y = 5;\r\nint g_z = 7;\r\n"
    r = _find_definition(text, "g_z")
    assert r is not None
    assert text[r[0] : r[1]] == "int g_z = 7;"


def test_find_definition_accepts_constant_bounds() -> None:
    """A hex, expression, or second dimension is still the definition.

    A decimal-only bracket pattern missed ``g[0x10]``, so an ownership move
    could not find it.
    """
    from rebrew.data.layout import _decl_info, _defined_globals_in_text, _find_definition

    text = "int g_hex[0x10] = {1};\nint g_expr[2 + 2] = {1};\nint g_2d[2][4] = {1};\n"
    hex_def = _find_definition(text, "g_hex")
    assert hex_def is not None
    assert text[hex_def[0] : hex_def[1]] == "int g_hex[0x10] = {1};"
    assert hex_def[3] == "[0x10]"
    expr = _find_definition(text, "g_expr")
    assert expr is not None
    assert expr[3] == "[2 + 2]"
    two = _find_definition(text, "g_2d")
    assert two is not None
    assert two[3] == "[2][4]"
    assert _defined_globals_in_text("int g_hex[0x10] = {1};") == ["g_hex"]
    assert _decl_info("extern unsigned char g_hex[0x10];\n", "g_hex") == (
        "extern unsigned char",
        16,
    )
    assert _decl_info("extern int g_2d[2][4];\n", "g_2d") == ("extern int", 8)
    assert _decl_info("extern int g_expr[2 + 2];\n", "g_expr") == ("extern int", 4)


def test_find_definition_accepts_nested_bracket_bound() -> None:
    """``g[sizeof(wchar_t[3])]`` is still that definition.

    Stopping at the inner ``]`` hid the line from an ownership move.
    ``sizeof(int[2])`` is 8 elements.
    """
    from rebrew.data.layout import _decl_info, _defined_globals_in_text, _find_definition

    text = "int g_wide[sizeof(wchar_t[3])] = {1};\nint g_ints[sizeof(int[2])] = {1};\n"
    wide = _find_definition(text, "g_wide")
    assert wide is not None
    assert wide[3] == "[sizeof(wchar_t[3])]"
    ints = _find_definition(text, "g_ints")
    assert ints is not None
    assert ints[3] == "[sizeof(int[2])]"
    assert _defined_globals_in_text("int g_wide[sizeof(wchar_t[3])] = {1};") == ["g_wide"]
    assert _decl_info("extern char g_wide[sizeof(wchar_t[3])];\n", "g_wide") == (
        "extern char",
        6,
    )
    assert _decl_info("extern int g_ints[sizeof(int[2])];\n", "g_ints") == ("extern int", 8)


def test_decl_info_pointer_array_counts_every_element() -> None:
    """``extern int (*table[4])`` and ``extern int *table[4]`` are four pointers.

    A star glued to the name, or brackets inside the parentheses, hid the
    declaration. ``[4]`` is the element count; ``extern char (*g_row)[4]``
    stays one pointer.
    """
    from rebrew.data.layout import _decl_info

    assert _decl_info("extern int *table[4];\n", "table") == ("extern int *", 4)
    assert _decl_info("extern int (*table[4]);\n", "table") == ("extern int *", 4)
    assert _decl_info("extern char **ptrs[2];\n", "ptrs") == ("extern char **", 2)
    assert _decl_info("extern int (table[4]);\n", "table") == ("extern int", 4)
    assert _decl_info("extern char (*g_row)[4];\n", "g_row") == ("extern char", None)


def test_decl_info_pointer_to_array_is_not_an_array() -> None:
    """``extern char (*g_row)[4]`` declares one pointer.

    The parenthesized name hid the declaration. ``[4]`` is the addressed
    array, not four elements.
    """
    from rebrew.data.layout import _decl_info

    assert _decl_info("extern char (*g_row)[4];\n", "g_row") == ("extern char", None)
    assert _decl_info("extern char (**g_ptrs)[4];\n", "g_ptrs") == ("extern char", None)
    assert _decl_info("extern int g_2d[2][4];\n", "g_2d") == ("extern int", 8)


def test_decl_info_array_of_pointers_to_array_counts_the_pointers() -> None:
    """``extern int (*table[2])[3]`` is two pointers.

    Pointee brackets after the closing parenthesis hid the declaration.
    ``[3]`` is each pointer's addressed array; ``extern char (*g_row)[4]``
    stays one pointer.
    """
    from rebrew.data.layout import _decl_info

    assert _decl_info("extern int (*table[2])[3];\n", "table") == ("extern int *", 2)
    assert _decl_info("extern char (**rows[2])[4];\n", "rows") == ("extern char **", 2)
    assert _decl_info("extern char (*g_row)[4];\n", "g_row") == ("extern char", None)


def test_find_definition_sees_function_pointer_array() -> None:
    """``void (*cbs[4])(int) = {0}`` defines ``cbs``.

    A parameter list after the brackets hid the symbol from the scan.
    ``int (*table[2])[3] = {0}`` stays that definition.
    """
    from rebrew.data.layout import _defined_globals_in_text, _find_definition

    line = "void (*cbs[4])(int) = {0};"
    assert _defined_globals_in_text(line) == ["cbs"]
    found = _find_definition(line + "\n", "cbs")
    assert found is not None
    assert line[found[0] : found[1]] == line
    assert _defined_globals_in_text("int (*table[4])(int) = {0};") == ["table"]
    assert _defined_globals_in_text("int (*table[2])[3] = {0};") == ["table"]
    assert _defined_globals_in_text("int g_a = 1;") == ["g_a"]


def test_find_definition_sees_cdecl_pointer_array() -> None:
    """``int (__cdecl *table[2])[3] = {0}`` defines ``table``.

    ``__cdecl`` before the star left it unowned.
    ``void (__cdecl *cbs[4])(int) = {0}`` defines ``cbs``;
    ``int (*table[2])[3] = {0}`` stays that definition.
    """
    from rebrew.data.layout import _defined_globals_in_text, _find_definition

    line = "int (__cdecl *table[2])[3] = {0};"
    assert _defined_globals_in_text(line) == ["table"]
    found = _find_definition(line + "\n", "table")
    assert found is not None
    assert line[found[0] : found[1]] == line
    assert _defined_globals_in_text("void (__cdecl *cbs[4])(int) = {0};") == ["cbs"]
    assert _defined_globals_in_text("int (__cdecl * const table[2])[3] = {0};") == ["table"]
    assert _defined_globals_in_text("int (*table[2])[3] = {0};") == ["table"]
    assert _defined_globals_in_text("int g_a = 1;") == ["g_a"]


def test_find_definition_sees_scalar_function_pointer() -> None:
    """``void (*cb)(int) = 0`` defines ``cb``.

    A non-brace initializer hid the owned definition from a move.
    ``void (__cdecl *cb)(int) = NULL`` is the same definition;
    ``int g_a = 1`` stays that definition.
    """
    from rebrew.data.layout import _find_definition

    line = "void (*cb)(int) = 0;"
    found = _find_definition(line + "\n", "cb")
    assert found is not None
    assert line[found[0] : found[1]] == line
    cdecl = "void (__cdecl *cb)(int) = NULL;"
    found_cc = _find_definition(cdecl + "\n", "cb")
    assert found_cc is not None
    assert cdecl[found_cc[0] : found_cc[1]] == cdecl
    braced = "void (*cb)(int) = {0};"
    found_br = _find_definition(braced + "\n", "cb")
    assert found_br is not None
    assert braced[found_br[0] : found_br[1]] == braced
    scalar_text = "int g_a = 1;\n"
    scalar = _find_definition(scalar_text, "g_a")
    assert scalar is not None
    assert scalar[2] == "int"
    assert scalar_text[scalar[0] : scalar[1]] == "int g_a = 1;"


def test_decl_info_function_pointer_array_counts_the_pointers() -> None:
    """``extern void (*cbs[4])(int)`` is four function pointers.

    A parameter list after the brackets hid the declaration.
    ``extern int (*table[2])[3]`` stays two pointers.
    """
    from rebrew.data.layout import _decl_info

    assert _decl_info("extern void (*cbs[4])(int);\n", "cbs") == ("extern void *", 4)
    assert _decl_info("extern int (*table[4])(int);\n", "table") == ("extern int *", 4)
    assert _decl_info("extern int (*table[2])[3];\n", "table") == ("extern int *", 2)
    assert _decl_info("extern char (*row)[4];\n", "row") == ("extern char", None)


def test_decl_info_cdecl_pointer_array_counts_the_pointers() -> None:
    """``extern int (__cdecl *table[2])[3]`` is two pointers.

    ``__cdecl`` before the star hid the declaration.
    ``extern char (__cdecl *row)[4]`` stays one pointer;
    ``extern void (__cdecl *cbs[4])(int)`` is four function pointers.
    """
    from rebrew.data.layout import _decl_info

    assert _decl_info("extern int (__cdecl *table[2])[3];\n", "table") == (
        "extern int __cdecl *",
        2,
    )
    assert _decl_info("extern int (__stdcall *table[2])[3];\n", "table") == (
        "extern int __stdcall *",
        2,
    )
    assert _decl_info("extern int (__cdecl * const table[2])[3];\n", "table") == (
        "extern int __cdecl * const",
        2,
    )
    assert _decl_info("extern void (__cdecl *cbs[4])(int);\n", "cbs") == (
        "extern void __cdecl *",
        4,
    )
    assert _decl_info("extern char (__cdecl *row)[4];\n", "row") == ("extern char", None)
    assert _decl_info("extern char (__cdecl * const row)[4];\n", "row") == (
        "extern char",
        None,
    )
    assert _decl_info("extern int (*table[2])[3];\n", "table") == ("extern int *", 2)
    assert _decl_info("extern int (* const table[2])[3];\n", "table") == (
        "extern int * const",
        2,
    )
    assert _decl_info("extern void (*cbs[4])(int);\n", "cbs") == ("extern void *", 4)
    assert _decl_info("extern char (*row)[4];\n", "row") == ("extern char", None)
    assert _decl_info("extern int (table[4]);\n", "table") == ("extern int", 4)


def test_decl_info_const_pointer_array_counts_the_pointers() -> None:
    """``extern int (* const table[2])[3]`` is two const pointers.

    ``const`` between star and name hid the declaration.
    ``extern char (* const row)[4]`` stays one pointer.
    """
    from rebrew.data.layout import _decl_info

    assert _decl_info("extern int (* const table[2])[3];\n", "table") == (
        "extern int * const",
        2,
    )
    assert _decl_info("extern int (* volatile table[2])[3];\n", "table") == (
        "extern int * volatile",
        2,
    )
    assert _decl_info("extern char (** const rows[2])[4];\n", "rows") == (
        "extern char ** const",
        2,
    )
    assert _decl_info("extern char (* const row)[4];\n", "row") == ("extern char", None)
    assert _decl_info("extern int (*table[2])[3];\n", "table") == ("extern int *", 2)
    assert _decl_info("extern int (table[4]);\n", "table") == ("extern int", 4)


def test_link_objects_cmake_rsp(tmp_path: Path) -> None:
    """CMake builds keep link order via build/CMakeFiles/*/objects*.rsp."""
    from rebrew.data.layout import link_objects

    rsp_dir = tmp_path / "build/CMakeFiles/game.dir"
    rsp_dir.mkdir(parents=True)
    (rsp_dir / "objects1.rsp").write_text(
        'CMakeFiles/game.dir/src/zed.c.obj "CMakeFiles/game.dir/src/alpha.c.obj" '
        "CMakeFiles/game.dir/src/mid.c.obj\n",
        encoding="utf-8",
    )
    objs = link_objects(tmp_path)
    assert objs == [
        tmp_path / "build" / "CMakeFiles/game.dir/src/zed.c.obj",
        tmp_path / "build" / "CMakeFiles/game.dir/src/alpha.c.obj",
        tmp_path / "build" / "CMakeFiles/game.dir/src/mid.c.obj",
    ]


def test_link_objects_in_reads_an_alternate_cmake_tree(tmp_path: Path) -> None:
    """A build tree outside build/ keeps its own object order."""
    from rebrew.data.layout import link_objects_in

    build = tmp_path / "build-goldtl-audit"
    rsp_dir = build / "CMakeFiles/game.dir"
    rsp_dir.mkdir(parents=True)
    (rsp_dir / "objects1.rsp").write_text(
        "CMakeFiles/game.dir/src/z.c.obj CMakeFiles/game.dir/src/a.c.obj\n",
        encoding="utf-8",
    )
    assert link_objects_in(build) == [
        build / "CMakeFiles/game.dir/src/z.c.obj",
        build / "CMakeFiles/game.dir/src/a.c.obj",
    ]


def test_audit_layout_filters_the_target_module(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two binaries keep different VAs for one name; audit must read one module."""
    from rebrew.data import layout as dl

    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\ndefault_target = 'client.dll'\n"
        "[targets.'client.dll']\nmodule = 'CLIENT'\n"
        "[targets.'server.dll']\nmodule = 'SERVER'\n",
        encoding="utf-8",
    )
    meta = tmp_path / "rebrew-data.toml"
    meta.write_text("format = 2\n", encoding="utf-8")
    seen = {}

    def fake_data_symbols(
        metadata: Path, section: str | None = None, module: str | None = None
    ) -> dict[str, int]:
        seen["module"] = module
        return {}

    monkeypatch.setattr(dl, "data_symbols", fake_data_symbols)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [])
    dl.audit_layout(tmp_path, meta, ".data", target="client.dll")
    assert seen["module"] == "CLIENT"


def test_converge_layout_reads_only_the_target_module(tmp_path: Path) -> None:
    """Another target's rows must not size the client's pads.

    The store holds one VA per binary per name; the unfiltered map made a
    client run read a server VA (0x100xxxxx) against a 0x68xxxxx build and
    propose a gigabyte pad.
    """
    from rebrew.data import layout as dl

    (tmp_path / "rebrew-project.toml").write_text(
        "[project]\ndefault_target = 'client.dll'\n"
        "[targets.'client.dll']\nmodule = 'CLIENT'\n"
        "[targets.'server.dll']\nmodule = 'SERVER'\n",
        encoding="utf-8",
    )
    assert dl._target_module(tmp_path, "client.dll") == "CLIENT"
    assert dl._target_module(tmp_path, "server.dll") == "SERVER"
    assert dl._target_module(tmp_path, "missing.dll") is None


def test_link_objects_selects_the_named_target(tmp_path: Path) -> None:
    """A multi-target build dir needs the target's own rsp, not the first by name.

    Sorting by directory name put the server first, so converge measured its
    objects and reported no client adjustments.
    """
    from rebrew.data.layout import link_objects

    for name, output, source in (
        ("server", "Euro_TL.exe.backup", "src/server.c.obj"),
        ("tl", "Euro_TL.exe", "src/tl.c.obj"),
    ):
        rsp_dir = tmp_path / f"build/CMakeFiles/{name}.dir"
        rsp_dir.mkdir(parents=True)
        (rsp_dir / "link.txt").write_text(
            f"link /nologo @objects1.rsp /out:{output}\n", encoding="utf-8"
        )
        (rsp_dir / "objects1.rsp").write_text(f"CMakeFiles/{name}.dir/{source}\n", encoding="utf-8")
    assert link_objects(tmp_path) == [tmp_path / "build" / "CMakeFiles/server.dir/src/server.c.obj"]
    assert link_objects(tmp_path, "Euro_TL.exe") == [
        tmp_path / "build" / "CMakeFiles/tl.dir/src/tl.c.obj"
    ]


@pytest.mark.parametrize("suffix, expected", [(".backup", "unresolved"), ("", "ambiguous")])
def test_link_objects_refuses_nonunique_exact_output(
    tmp_path: Path, suffix: str, expected: str
) -> None:
    from rebrew.data.layout import link_objects

    for target in ("first", "second"):
        directory = tmp_path / "build" / "CMakeFiles" / f"{target}.dir"
        directory.mkdir(parents=True)
        (directory / "link.txt").write_text(
            f'link /nologo @objects1.rsp /out:"output dir/game.dll{suffix}"\n'
        )
        (directory / "objects1.rsp").write_text(f"CMakeFiles/{target}.dir/mod.c.obj\n")

    with pytest.raises(ValueError, match=expected):
        link_objects(tmp_path, "game.dll")


def test_link_objects_cmake_rsp_backslash_paths(tmp_path: Path) -> None:
    """Wine/MSVC CMake rsp lines may use ``\\``; POSIX Path must still join."""
    from rebrew.data.layout import link_objects

    rsp_dir = tmp_path / "build/CMakeFiles/game.dir"
    rsp_dir.mkdir(parents=True)
    (rsp_dir / "objects1.rsp").write_text(
        r"CMakeFiles\game.dir\src\zed.c.obj CMakeFiles\game.dir\src\alpha.c.obj" + "\n",
        encoding="utf-8",
    )
    objs = link_objects(tmp_path)
    assert objs == [
        tmp_path / "build" / "CMakeFiles" / "game.dir" / "src" / "zed.c.obj",
        tmp_path / "build" / "CMakeFiles" / "game.dir" / "src" / "alpha.c.obj",
    ]


def test_obj_to_source_backslash_cmake_path(tmp_path: Path) -> None:
    """Object paths with embedded ``\\`` still resolve to the owning ``.c``."""
    from rebrew.data.layout import _obj_to_source

    src = tmp_path / "src" / "zed.c"
    src.parent.mkdir(parents=True)
    src.write_text("int zed(void) { return 0; }\n", encoding="utf-8")
    # Simulate a Path whose as_posix/str still carries backslashes from an rsp.
    obj = tmp_path / "build" / r"CMakeFiles\game.dir\src\zed.c.obj"
    got = _obj_to_source(obj, tmp_path, tmp_path / "src")
    assert got == src


def test_link_objects_makefile_out_fallback(tmp_path: Path) -> None:
    """Makefile builds (no rsp) fall back to out/*.obj in make's sorted order.

    Regression: notepad's built Makefile project failed placement verification
    against np_recompiled.exe with 'no build/CMakeFiles/*/objects*.rsp found — build
    the project first'."""
    from rebrew.data.layout import link_objects

    out = tmp_path / "out"
    out.mkdir()
    for name in ("AddDefaultExtension", "AlertUser", "bss_padding"):
        (out / f"{name}.obj").write_bytes(b"")

    objs = link_objects(tmp_path)
    assert objs == [
        out / "AddDefaultExtension.obj",
        out / "AlertUser.obj",
        out / "bss_padding.obj",
    ]


def test_link_objects_makefile_build_fallback(tmp_path: Path) -> None:
    """build/*.obj is tried after out/ (and only when out/ has no objects)."""
    from rebrew.data.layout import link_objects

    build = tmp_path / "build"
    build.mkdir()
    (build / "zeta.obj").write_bytes(b"")
    (build / "alpha.obj").write_bytes(b"")
    objs = link_objects(tmp_path)
    assert objs == [build / "alpha.obj", build / "zeta.obj"]


def test_link_objects_makefile_out_fallback_uppercase_suffix(tmp_path: Path) -> None:
    """MSVC/CMake on Windows spell fallback objects ``.OBJ``; match case-insensitively."""
    from rebrew.data.layout import link_objects

    out = tmp_path / "out"
    out.mkdir()
    (out / "Zeta.OBJ").write_bytes(b"")
    (out / "alpha.O").write_bytes(b"")

    assert link_objects(tmp_path) == [out / "Zeta.OBJ", out / "alpha.O"]


def test_link_objects_missing_raises(tmp_path: Path) -> None:
    from rebrew.data.layout import link_objects

    with pytest.raises(FileNotFoundError, match="build the project first"):
        link_objects(tmp_path)


def _make_multi_section_coff(
    sections: list[tuple[str, int, bool]],
    symbols: list[tuple[str, int, int]],
) -> bytes:
    """Build an i386 COFF object from ``(name, size, is_bss)`` sections and ``(sym_name, sec_idx_1based, value)`` externals."""
    import struct as _st

    off_hdrs = 20
    off_data = off_hdrs + 40 * len(sections)
    sec_hdrs = bytearray()
    sec_payloads = bytearray()
    cursor = off_data
    for name, size, is_bss in sections:
        raw_ptr = 0 if is_bss else cursor
        chars = 0xC0000080 if is_bss else 0xC0000040
        sec_hdrs += _st.pack(
            "<8sIIIIIIHHI",
            name.encode("ascii").ljust(8, b"\x00")[:8],
            0,
            0,
            size,
            raw_ptr,
            0,
            0,
            0,
            0,
            chars,
        )
        if not is_bss:
            sec_payloads += b"\x00" * size
            cursor += size
    off_symtab = cursor
    strtab = bytearray(4)
    symtab = bytearray()
    for sym_name, sec_idx, value in symbols:
        raw = sym_name.encode("ascii")
        if len(raw) <= 8:
            symtab += _st.pack("<8sIhHBB", raw.ljust(8, b"\x00"), value, sec_idx, 0, 2, 0)
        else:
            str_off = len(strtab)
            strtab += raw + b"\x00"
            symtab += _st.pack("<IIIhHBB", 0, str_off, value, sec_idx, 0, 2, 0)
    _st.pack_into("<I", strtab, 0, len(strtab))
    file_hdr = _st.pack("<HHIIIHH", 0x014C, len(sections), 0, off_symtab, len(symbols), 0, 0)
    return bytes(file_hdr + sec_hdrs + sec_payloads + symtab + strtab)


class TestObjSectionSymbols:
    def test_rdata_bucket(self, tmp_path: Path) -> None:
        from rebrew.data.layout import obj_section_symbols

        obj = tmp_path / "f.obj"
        obj.write_bytes(
            _make_multi_section_coff(
                [(".data", 0x10, False), (".rdata", 0x08, False), (".bss", 0x04, True)],
                [("_g_data", 1, 0), ("_g_const", 2, 0), ("_g_bss", 3, 0)],
            )
        )
        sizes, buckets = obj_section_symbols(obj, ".data", ".bss", ".rdata")
        assert (sizes[".data"], sizes[".bss"], sizes[".rdata"]) == (0x10, 0x04, 0x08)
        assert buckets[".data"] == {"g_data"}
        assert buckets[".bss"] == {"g_bss"}
        assert buckets[".rdata"] == {"g_const"}

    def test_decorated_data_symbols_stay_distinct(self, tmp_path: Path) -> None:
        """``lstrip("_")`` stored ``__g_foo`` and ``_g_foo`` as ``g_foo``.

        The C names are ``_g_foo`` and ``g_foo``. ``hook@@12`` is ``hook``.
        A cdecl ``_g_plain`` is still ``g_plain``.
        """
        from rebrew.data.layout import obj_data_symbol_offsets, obj_section_symbols

        obj = tmp_path / "f.obj"
        obj.write_bytes(
            _make_multi_section_coff(
                [(".data", 0x10, False)],
                [("__g_foo", 1, 0), ("_g_foo", 1, 4), ("hook@@12", 1, 8), ("_g_plain", 1, 12)],
            )
        )
        _size, syms = obj_data_symbol_offsets(obj)
        assert syms == {"_g_foo": 0, "g_foo": 4, "hook": 8, "g_plain": 12}
        _sizes, buckets = obj_section_symbols(obj, ".data")
        assert buckets[".data"] == {"_g_foo", "g_foo", "hook", "g_plain"}


class TestAuditLayoutSection:
    def test_rdata_audit(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.data.layout import audit_layout

        meta = tmp_path / "rebrew-data.toml"
        write_store_fixture(
            meta,
            'format = 2\n["SERVER.0x1000"]\nname = "g_c"\nsize = 4\nsection = ".rdata"\n["SERVER.0x2000"]\nname = "g_d"\nsize = 4\nsection = ".data"\n',
            encoding="utf-8",
        )
        obj = tmp_path / "f.obj"
        obj.write_bytes(
            _make_multi_section_coff(
                [(".data", 0x10, False), (".rdata", 0x08, False)],
                [("_g_d", 1, 0), ("_g_c", 2, 4)],
            )
        )
        import rebrew.data.layout as dl

        monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [obj])
        report = audit_layout(tmp_path, meta, ".rdata")
        assert report["violations"] == 0
        assert report["unowned"] == []
        row = report["rows"][0]
        assert row["dsyms"] == ["g_c"]
        assert row["bsyms"] == []


def test_converge_layout_preserves_source_encoding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A legacy-encoded TU must not be rewritten as UTF-8 (byte 0xA9 kept)."""
    from rebrew.data import layout as dl

    src = tmp_path / "src"
    src.mkdir()
    f = src / "a.c"
    # 0xA9 is a valid Shift-JIS/cp1252 byte but not valid UTF-8.
    f.write_bytes(b"// \xa9 note\n// FUNCTION: SERVER 0x10027000\nint g_a = 1;\n")

    build = tmp_path / "build"
    build.mkdir()
    (build / "server.dll").write_bytes(b"MZ")
    orig = tmp_path / "orig.dll"
    orig.write_bytes(b"\x00" * 0x40)

    data_base = 0x10027000
    monkeypatch.setattr(dl, "layout_geometry", lambda p, target=None: (data_base, 0x1000, 0x1000))
    monkeypatch.setattr(dl, "data_raw_from_binary", lambda p: b"\x00" * 0x40)
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base + 0x20})
    monkeypatch.setattr(dl, "_converge_target", lambda root, target: "server.dll")
    monkeypatch.setattr(dl, "built_data_va", lambda d: data_base)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [tmp_path / "a.obj"])
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x10, {"g_a": 0}))
    monkeypatch.setattr(dl, "_obj_to_source", lambda o, root, src_dir: f)

    result = dl.converge_layout(
        tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll"
    )
    assert result["adjustments"], result
    raw = f.read_bytes()
    assert b"\xa9" in raw
    assert b"_dlead_a" in raw


def test_converge_layout_negative_delta_without_pad_leaves_tu_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A TU placed too late with no lead pad has nothing to shrink: no edit, every run."""
    from rebrew.data import layout as dl

    src = tmp_path / "src"
    src.mkdir()
    f = src / "a.c"
    original = b"// FUNCTION: SERVER 0x10027000\nint g_a = 1;\n"
    f.write_bytes(original)
    (tmp_path / "build").mkdir()
    (tmp_path / "build" / "server.dll").write_bytes(b"MZ")

    data_base = 0x10027000
    monkeypatch.setattr(dl, "layout_geometry", lambda p, target=None: (data_base, 0x1000, 0x1000))
    monkeypatch.setattr(dl, "data_raw_from_binary", lambda p: b"\x00" * 0x40)
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base})
    monkeypatch.setattr(dl, "_converge_target", lambda root, target: "server.dll")
    monkeypatch.setattr(dl, "built_data_va", lambda d: data_base)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [tmp_path / "a.obj"])
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x10, {"g_a": 0x20}))
    monkeypatch.setattr(dl, "_obj_to_source", lambda o, root, src_dir: f)

    for _ in range(2):
        result = dl.converge_layout(
            tmp_path, tmp_path / "m.toml", tmp_path / "orig.dll", src, target="server.dll"
        )
        assert result["adjustments"] == []
    assert f.read_bytes() == original


def test_layout_geometry_honours_the_requested_target(tmp_path: Path) -> None:
    """A multi-target project must read the REQUESTED target's .data geometry.

    Returning the first `[targets.*]` match made `rebrew data layout converge
    --target B` size pads against target A's data_base.
    """
    for target, base, va, raw, vs in [
        ("A", 4194304, 4096, 256, 512),
        ("B", 8388608, 8192, 1024, 2048),
    ]:
        pkg = tmp_path / "layout" / target
        pkg.mkdir(parents=True)
        (pkg / "rebrew-layout.toml").write_text(
            "[layout]\n"
            f'target = "{target}"\n'
            f"image_base = {base}\n"
            f'sections = [{{ name = ".data", va = {va}, raw = {raw}, vs = {vs}, ptr = 0, chars = 0 }}]\n'
            "imports = []\n"
            "exports = []\n",
            encoding="utf-8",
        )
    toml = tmp_path / "rebrew-project.toml"
    toml.write_text('[project]\ndefault_target = "A"\n', encoding="utf-8")
    # No target → the project default (A).
    assert layout_geometry(toml) == (0x400000 + 0x1000, 0x400000 + 0x1100, 0x400000 + 0x1200)
    # Explicit target → that target's numbers.
    assert layout_geometry(toml, "B") == (0x800000 + 0x2000, 0x800000 + 0x2400, 0x800000 + 0x2800)
    # Unknown target fails loud, not borrowing another target's geometry.
    with pytest.raises(ValueError, match=r"no layout package"):
        layout_geometry(toml, "C")


@pytest.mark.parametrize(
    ("layout", "message"),
    [
        pytest.param("layout = 5\n", r"\[layout\] must be a table", id="layout-not-a-table"),
        pytest.param("[layout]\nsections = [5]\n", r"sections\[0\] must be a table", id="row"),
        pytest.param(
            '[layout]\nsections = [{ name = ".data", va = [1], raw = 0, vs = 0 }]\n',
            r"sections\[0\]\.va must be an integer",
            id="va-array",
        ),
        pytest.param(
            '[layout]\nsections = [{ name = ".data", va = 0, vs = 0 }]\n',
            r"sections\[0\] has no 'raw'",
            id="raw-missing",
        ),
    ],
)
def test_layout_geometry_refuses_a_malformed_package(
    tmp_path: Path, layout: str, message: str
) -> None:
    """A wrongly typed package raises the documented ``ValueError`` that ``calibrate-bss`` and ``inline-strings`` handle; ``TypeError``/``AttributeError`` would escape as tracebacks."""
    pkg = tmp_path / "layout" / "A"
    pkg.mkdir(parents=True)
    (pkg / "rebrew-layout.toml").write_text(layout, encoding="utf-8")
    toml = tmp_path / "rebrew-project.toml"
    toml.write_text('[project]\ndefault_target = "A"\n', encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        layout_geometry(toml, "A")


def test_data_symbols_includes_bss_when_asked(tmp_path: Path) -> None:
    """`.bss` globals (section=".bss") survive the read; a `.data`-only read meant fill never emitted BSS pads."""
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["T.0x1000"]\nname = "g_init"\nsection = ".data"\n["T.0x2000"]\nname = "g_zero"\nsection = ".bss"\n',
        encoding="utf-8",
    )
    assert data_symbols(meta) == {"g_init": 0x1000}
    assert data_symbols(meta, (".data", ".bss")) == {"g_init": 0x1000, "g_zero": 0x2000}


def test_fill_data_keeps_one_pad_per_address(tmp_path: Path) -> None:
    """A pad is identified by its address, not by the TU that owns it today.

    `fill` re-emitted a pad when the most-referencing owner changed between
    runs: two different-size declarations for one address.
    """
    from rebrew.data.layout import fill_data

    data_base = 0x10027000
    raw = b"\x01\x00\x00\x00" + b"\x00" * 0xFC
    _write_layout(tmp_path, data_base, len(raw), 0x1000)
    (tmp_path / "original").mkdir(exist_ok=True)
    (tmp_path / "original" / "x.dll").write_bytes(
        _make_pe(raw, image_base=0x10000000, data_va=0x18000)
    )
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("extern int g_first;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base + 0x40:x}"]\nname = "g_first"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    first = fill_data(tmp_path, meta, tmp_path / "original" / "x.dll", src)
    assert first["init_pads"] >= 1, first
    text_after_first = (src / "a.c").read_text(encoding="utf-8")
    fill_data(tmp_path, meta, tmp_path / "original" / "x.dll", src)
    import re

    names = re.findall(r"unsigned char (_dpad_[0-9a-f]+)\s*\[", (src / "a.c").read_text())
    assert len(names) == len(set(names)), names
    assert text_after_first in (src / "a.c").read_text(encoding="utf-8")


@pytest.mark.parametrize("known", [True, False])
def test_fill_data_leaves_global_allocations_unmodified(tmp_path: Path, known: bool) -> None:
    from rebrew.data.layout import fill_data

    data_base = 0x10027000
    raw = bytes(range(128))
    _write_layout(tmp_path, data_base, len(raw), len(raw))
    binary = tmp_path / "original.exe"
    binary.write_bytes(_make_pe(raw))
    src = tmp_path / "src"
    src.mkdir()
    source = src / "a.c"
    original = "unsigned char g_owner[16] = {1};\n"
    source.write_text(original)
    sized = "size = 16\n" if known else ""
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        'format = 2\n["SERVER.0x10027000"]\nname = "g_owner"\nsection = ".data"\n'
        + sized
        + '["SERVER.0x10027002"]\nname = "g_view"\nsection = ".data"\nsize = 1\n',
        encoding="utf-8",
    )
    result = fill_data(tmp_path, meta, binary, src)
    assert result["init_pads"] == int(known)
    output = source.read_text()
    assert output.startswith(original)
    if known:
        assert "unsigned char _dpad_10027010[112]" in output
    else:
        assert output == original


def test_fill_data_emits_bss_pads(tmp_path: Path) -> None:
    """`.bss` globals live past the raw end and must become zero-init pads.

    `fill_data` read metadata with default `section=".data"`, filtering out
    every `.bss` symbol before the region split: no BSS pad, and `--bss-only`
    was a no-op.
    """
    raw = b"\x01\x00\x00\x00"
    data_base = 0x10027000
    _write_layout(tmp_path, data_base, 0x1000, 0x2000)  # vs > raw → BSS tail
    orig = tmp_path / "original"
    orig.mkdir(exist_ok=True)
    (orig / "x.dll").write_bytes(_make_pe(raw, image_base=0x10000000, data_va=0x18000))
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.c").write_text("int g_zero;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    # One `.bss` symbol past raw_end (base + 0x1000), well before section end:
    # the gap to section_end becomes the zero-init pad.
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base + 5376:x}"]\nname = "g_zero"\nsection = ".bss"\ntype = "int"\n',
        encoding="utf-8",
    )
    result = fill_data(tmp_path, meta, tmp_path / "original" / "x.dll", src)
    assert result["bss_pads"] == 1, result
    assert "_dpad_" in (src / "a.c").read_text(encoding="utf-8")


def test_fill_data_buffers_owner_across_pads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two pads into one owner TU parse it once per pad at most, write it once.

    ``fill_data`` buffers each owner (like ``own_data_globals``): each pad
    splices into the buffered text and the file is written once at the end.
    A per-pad ``insert_definition`` would re-read, re-parse, and rewrite
    the file per pad; the counters pin one write and at most one parse per
    pad (appends invalidate spans, so a second parse is the ceiling, not
    the floor). BSS gaps after the first symbol are the multi-pad shape.
    """
    from rebrew.data import layout as data_layout
    from rebrew.data.layout import fill_data

    data_base = 0x10027000
    raw = b"\x01\x00\x00\x00"  # 4 raw bytes; the rest of the section is BSS
    _write_layout(tmp_path, data_base, 0x1000, 0x2000)
    (tmp_path / "original").mkdir(exist_ok=True)
    (tmp_path / "original" / "x.dll").write_bytes(
        _make_pe(raw, image_base=0x10000000, data_va=0x18000)
    )
    src = tmp_path / "src"
    src.mkdir()
    owner = src / "a.c"
    owner.write_text("int g_a;\nint g_b;\nint g_c;\n", encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    body = "format = 2\n"
    # g_a/g_b sit in the BSS tail with gaps after each: gap-to-g_b and
    # gap-to-g_c each emit a pad into the same owner TU.
    for off, name in ((0x1400, "g_a"), (0x1800, "g_b"), (0x1C00, "g_c")):
        body += (
            f'["SERVER.0x{data_base + off:x}"]\nname = "{name}"\nsection = ".bss"\n'
            'type = "int"\nsize = 4\n'
        )
    write_store_fixture(meta, body, encoding="utf-8")

    parses = 0
    real_spans = data_layout._insertion_spans

    def counting_spans(text: str) -> Any:
        nonlocal parses
        parses += 1
        return real_spans(text)

    writes = 0
    real_write = data_layout.atomic_write_text

    def counting_write(path: Path, text: str, **kwargs: Any) -> None:
        nonlocal writes
        if path == owner:
            writes += 1
        real_write(path, text, **kwargs)

    monkeypatch.setattr(data_layout, "_insertion_spans", counting_spans)
    monkeypatch.setattr(data_layout, "atomic_write_text", counting_write)
    result = fill_data(tmp_path, meta, tmp_path / "original" / "x.dll", src)
    assert result["bss_pads"] >= 2, result
    assert writes == 1, (result, writes)
    assert parses <= result["bss_pads"] + result["init_pads"], (result, parses)
    text = owner.read_text(encoding="utf-8")
    assert text.count("_dpad_") >= 2, text


class TestMergedDefinitionLine:
    def test_unsized_extern_array_takes_the_array_form(self) -> None:
        """An unsized `extern char g[];` with a brace initializer no longer emits uncompilable `extern char g = { … };`."""
        from rebrew.data.layout import _merged_definition_line

        out = _merged_definition_line(
            "extern char", None, "g_buf", "char g_buf[4] = {0x68, 1, 2, 3};"
        )
        assert out == "char g_buf[4] = {0x68, 1, 2, 3};"
        assert not out.startswith("extern")

    def test_sized_declaration_keeps_its_size(self) -> None:
        from rebrew.data.layout import _merged_definition_line

        out = _merged_definition_line("extern int", 8, "g_a", "int g_a[4] = {1, 2, 3, 4};")
        assert out == "int g_a[8] = {1, 2, 3, 4};"

    def test_scalar_initializer_stays_scalar(self) -> None:
        from rebrew.data.layout import _merged_definition_line

        assert _merged_definition_line("extern int", None, "g_a", "int g_a = 7;") == "int g_a = 7;"


class TestDataModeTarget:
    """`rebrew data layout` `fill`, `own`, and `fix-ownership` size against the requested target, not the project default (another binary's `.data` geometry)."""

    def test_data_modes_forward_the_target_to_the_geometry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import rebrew.data.layout as dl

        seen: list[str | None] = []

        class _Probe(Exception):
            pass

        def _probe(toml: Path, target: str | None = None) -> tuple[int, int, int]:
            seen.append(target)
            raise _Probe

        monkeypatch.setattr(dl, "layout_geometry", _probe)
        meta = tmp_path / "rebrew-data.toml"
        write_store_fixture(
            meta, 'format = 2\n["A.0x1000"]\nname = "g"\nsection = ".data"\n', encoding="utf-8"
        )
        stub = tmp_path / "link_stubs.c"
        stub.write_text("int g;\n", encoding="utf-8")
        src = tmp_path / "src"
        src.mkdir()
        binp = tmp_path / "x.dll"
        binp.write_bytes(b"MZ")

        with pytest.raises(_Probe):
            dl.fill_data(tmp_path, meta, binp, src, target="B")
        with pytest.raises(_Probe):
            dl.own_data_globals(tmp_path, meta, binp, src, stub, target="B")
        with pytest.raises(_Probe):
            dl.fix_ownership(tmp_path, meta, binp, src, target="B")
        assert seen == ["B", "B", "B"]


class TestSharedScans:
    """DATA tooling sees src/shared (DATA markers belong to every target)."""

    def test_scan_files_includes_shared(self, tmp_path: Path) -> None:
        from rebrew.data.layout import scan_files

        src = tmp_path / "src" / "V1"
        src.mkdir(parents=True)
        (src / "a.c").write_text("int a;\n", encoding="utf-8")
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        (shared / "s.c").write_text("int s;\n", encoding="utf-8")
        files = scan_files(src, shared)
        assert (src / "a.c") in files
        assert (shared / "s.c") in files

    def test_scan_files_no_shared_unchanged(self, tmp_path: Path) -> None:
        from rebrew.data.layout import scan_files

        src = tmp_path / "src"
        src.mkdir(parents=True)
        (src / "a.c").write_text("int a;\n", encoding="utf-8")
        assert scan_files(src, None) == [src / "a.c"]
        assert scan_files(src, tmp_path / "nope") == [src / "a.c"]

    def test_own_materializes_in_shared_owner(self, tmp_path: Path) -> None:
        """`rebrew data layout own` finds the extern in a shared TU and defines it there."""
        import struct

        from rebrew.data.layout import own_data_globals

        data_base = 0x10027000
        raw = struct.pack("<i", 42) + b"\x00" * 20
        binp = _own_fixture(tmp_path, raw, data_base)
        shared = tmp_path / "src" / "shared"
        shared.mkdir(parents=True)
        (shared / "owner.c").write_text("extern int g_count;\n", encoding="utf-8")
        # The fixture's mod.c also declares it; remove so ownership is shared-only.
        (tmp_path / "src" / "mod.c").write_text("int unrelated;\n", encoding="utf-8")
        meta = tmp_path / "rebrew-data.toml"
        write_store_fixture(
            meta,
            f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_count"\nsection = ".data"\ntype = "int"\n',
            encoding="utf-8",
        )
        stub = tmp_path / "src" / "link_stubs.c"
        stub.write_text("int g_count = 0;\n", encoding="utf-8")

        result = own_data_globals(
            tmp_path, meta, binp, tmp_path / "src", stub, dry_run=False, shared_dir=shared
        )
        assert result["owned"] == 1
        assert "int g_count = 42;" in (shared / "owner.c").read_text()


def test_find_dlead_pad() -> None:
    from rebrew.data.layout import _find_dlead_pad

    text = "// note\nunsigned char _dlead_foo[16] = {0x00, 0x01};\nint x = 0;\n"
    res = _find_dlead_pad(text)
    assert res is not None
    start, end, name, size, indent = res
    assert name == "_dlead_foo"
    assert size == 16
    assert indent == ""
    assert text[start:end] == "unsigned char _dlead_foo[16] = {0x00, 0x01};\n"

    multiline = "  unsigned char _dlead_bar[32] = {\n    0x01, 0x02\n  };\n"
    res2 = _find_dlead_pad(multiline)
    assert res2 is not None
    start2, end2, name2, size2, indent2 = res2
    assert name2 == "_dlead_bar"
    assert size2 == 32
    assert indent2 == "  "
    assert multiline[start2:end2] == multiline


def test_converge_layout_rerun_updates_existing_pad_idempotent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Running converge_layout twice updates the existing pad without duplicate declarations or syntax corruption."""
    from rebrew.data import layout as dl

    src = tmp_path / "src"
    src.mkdir()
    f = src / "a.c"
    write_source(
        f,
        "// Header\n/* ADDRESS: SERVER 0x10027000 */\nint g_a = 1;\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x10027000": {"kind": "FUNCTION"}},
    )

    build = tmp_path / "build"
    build.mkdir()
    (build / "server.dll").write_bytes(b"MZ")
    orig = tmp_path / "orig.dll"
    orig.write_bytes(b"\x00" * 0x80)

    data_base = 0x10027000
    monkeypatch.setattr(dl, "layout_geometry", lambda p, target=None: (data_base, 0x1000, 0x1000))
    monkeypatch.setattr(dl, "data_raw_from_binary", lambda p: b"\xab" * 0x80)
    monkeypatch.setattr(dl, "_converge_target", lambda root, target: "server.dll")
    monkeypatch.setattr(dl, "built_data_va", lambda d: data_base)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [tmp_path / "a.obj"])
    monkeypatch.setattr(dl, "_obj_to_source", lambda o, root, src_dir: f)

    # Run 1: offset 0x20 -> needs pad of 32 bytes
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base + 0x20})
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x10, {"g_a": 0}))

    r1 = dl.converge_layout(tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll")
    assert len(r1["adjustments"]) == 1
    content1 = f.read_text(encoding="utf-8")
    assert content1.count("_dlead_a") == 1
    assert "unsigned char _dlead_a[32] = " in content1
    assert "; = " not in content1  # No syntax corruption

    # Run 2: symbol moved further (offset 0x30; object has 32 byte pad -> delta 16 -> pad grows to 48 bytes)
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base + 0x30})
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x30, {"g_a": 32}))
    r2 = dl.converge_layout(tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll")
    assert len(r2["adjustments"]) == 1
    content2 = f.read_text(encoding="utf-8")
    # Updated in place: one declaration, no duplicate or dangling syntax
    assert content2.count("_dlead_a") == 1
    assert "unsigned char _dlead_a[48] = " in content2
    assert "; = " not in content2

    # Run 3: delta 0 -> no-op, content identical
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x40, {"g_a": 48}))
    r3 = dl.converge_layout(tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll")
    assert len(r3["adjustments"]) == 0
    assert f.read_text(encoding="utf-8") == content2


def test_converge_layout_rerun_without_rebuild_is_noop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rerun against the same (stale) object must not re-apply the delta.

    converge adjusts the pad by the build output's delta; rerunning before a
    rebuild would add it twice. Run 1's source is newer than its object, so
    run 2 skips the TU.
    """
    from rebrew.data import layout as dl

    src = tmp_path / "src"
    src.mkdir()
    f = src / "a.c"
    write_source(
        f,
        "// Header\n/* ADDRESS: SERVER 0x10027000 */\nint g_a = 1;\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x10027000": {"kind": "FUNCTION"}},
    )
    build = tmp_path / "build"
    build.mkdir()
    (build / "server.dll").write_bytes(b"MZ")
    orig = tmp_path / "orig.dll"
    orig.write_bytes(b"\x00" * 0x80)
    obj = tmp_path / "a.obj"
    obj.write_bytes(b"\x00")
    # Object newer than the untouched source (as after a build), both in the
    # past; run 1's write stamps the source "now".
    _past = 1_000_000_000
    os.utime(f, (_past, _past))
    os.utime(obj, (_past + 2, _past + 2))
    data_base = 0x10027000
    monkeypatch.setattr(dl, "layout_geometry", lambda p, target=None: (data_base, 0x1000, 0x1000))
    monkeypatch.setattr(dl, "data_raw_from_binary", lambda p: b"\xab" * 0x80)
    monkeypatch.setattr(dl, "_converge_target", lambda root, target: "server.dll")
    monkeypatch.setattr(dl, "built_data_va", lambda d: data_base)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [obj])
    monkeypatch.setattr(dl, "_obj_to_source", lambda o, root, src_dir: f)
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base + 0x20})
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x10, {"g_a": 0}))

    r1 = dl.converge_layout(tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll")
    assert len(r1["adjustments"]) == 1
    after_first = f.read_text(encoding="utf-8")
    assert "unsigned char _dlead_a[32] = " in after_first

    assert r1["skipped"] == []

    # Identical rerun (crash-retry / double-run before rebuilding): no-op.
    r2 = dl.converge_layout(tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll")
    assert r2["adjustments"] == []
    assert r2["skipped"] == [{"tu": "src/a.c", "reason": "source newer than object"}]
    assert f.read_text(encoding="utf-8") == after_first


def test_converge_cli_names_a_tu_whose_source_is_newer_than_its_object(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A post-build edit hides the TU from converge until rebuild; "0 pad adjustments" alone would read as converged."""
    from types import SimpleNamespace

    from cli_json import cli_payload
    from typer.testing import CliRunner

    from rebrew.data import layout as dl
    from rebrew.data.cli import app

    src = tmp_path / "src"
    src.mkdir()
    f = src / "a.c"
    write_source(
        f,
        "// Header\n/* ADDRESS: SERVER 0x10027000 */\nint g_a = 1;\n",
        encoding="utf-8",
        metadata_fields={"SERVER.0x10027000": {"kind": "FUNCTION"}},
    )
    build = tmp_path / "build"
    build.mkdir()
    (build / "server.dll").write_bytes(b"MZ")
    orig = tmp_path / "orig.dll"
    orig.write_bytes(b"\x00" * 0x80)
    obj = tmp_path / "a.obj"
    obj.write_bytes(b"\x00")
    _past = 1_000_000_000
    os.utime(obj, (_past, _past))
    os.utime(f, (_past + 2, _past + 2))
    before = f.read_text(encoding="utf-8")
    write_store_fixture(tmp_path / "rebrew-data.toml", "format = 2\n")
    cfg = SimpleNamespace(
        root=tmp_path,
        target_name="server.dll",
        target_binary=orig,
        reversed_dir=src,
        metadata_dir=tmp_path,
        module="SERVER",
        source_ext=".c",
    )
    monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kw: cfg)
    data_base = 0x10027000
    monkeypatch.setattr(dl, "layout_geometry", lambda p, target=None: (data_base, 0x1000, 0x1000))
    monkeypatch.setattr(dl, "data_raw_from_binary", lambda p: b"\xab" * 0x80)
    monkeypatch.setattr(dl, "built_data_va", lambda d: data_base)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [obj])
    monkeypatch.setattr(dl, "_obj_to_source", lambda o, root, src_dir: f)
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base + 0x20})
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x10, {"g_a": 0}))

    result = CliRunner().invoke(app, ["layout", "converge", "--json"])
    assert result.exit_code == 0, result.output
    assert cli_payload(result) == {
        "rounds": 1,
        "adjustments": [],
        "skipped": [{"tu": "src/a.c", "reason": "source newer than object"}],
    }
    text = CliRunner().invoke(app, ["layout", "converge"])
    assert text.exit_code == 0, text.output
    assert "1 TU(s) skipped (source newer than object; rebuild, then rerun)" in " ".join(
        text.output.split()
    )
    assert f.read_text(encoding="utf-8") == before


def test_converge_layout_shrinks_to_zero_removes_pad(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When a pad shrinks to 0 on rerun, it is removed cleanly without leaving dangling syntax."""
    from rebrew.data import layout as dl

    src = tmp_path / "src"
    src.mkdir()
    f = src / "a.c"
    f.write_text(
        "// Header\nunsigned char _dlead_a[16] = {0x00};\nint g_a = 1;\n", encoding="utf-8"
    )

    build = tmp_path / "build"
    build.mkdir()
    (build / "server.dll").write_bytes(b"MZ")
    orig = tmp_path / "orig.dll"
    orig.write_bytes(b"\x00" * 0x80)

    data_base = 0x10027000
    monkeypatch.setattr(dl, "layout_geometry", lambda p, target=None: (data_base, 0x1000, 0x1000))
    monkeypatch.setattr(dl, "data_raw_from_binary", lambda p: b"\xab" * 0x80)
    monkeypatch.setattr(dl, "_converge_target", lambda root, target: "server.dll")
    monkeypatch.setattr(dl, "built_data_va", lambda d: data_base)
    monkeypatch.setattr(dl, "link_objects", lambda root, target=None: [tmp_path / "a.obj"])
    monkeypatch.setattr(dl, "_obj_to_source", lambda o, root, src_dir: f)

    # exp (0) - cur (0x20) = delta -32, old_size 16 -> new_size 0
    monkeypatch.setattr(dl, "data_symbols", lambda m, module=None: {"g_a": data_base})
    monkeypatch.setattr(dl, "obj_data_symbol_offsets", lambda o: (0x10, {"g_a": 0x20}))

    r = dl.converge_layout(tmp_path, tmp_path / "m.toml", orig, src, rounds=1, target="server.dll")
    assert len(r["adjustments"]) == 1
    content = f.read_text(encoding="utf-8")
    assert "_dlead_a" not in content
    assert "= {0x00};" not in content
    assert content == "// Header\nint g_a = 1;\n"


class TestLongLongSize:
    """The layout model uses eight bytes per `long long`; a four-byte stride misreads every element after the first."""

    def test_base_type_is_eight(self) -> None:
        for spelling in (
            "long long",
            "signed long long",
            "unsigned long long",
            "long long int",
            "unsigned long long int",
            "__int64",
        ):
            assert c_type_size(spelling) == 8, spelling

    def test_declarator_and_array(self) -> None:
        assert c_type_size("long long g_qpc") == 8
        assert c_type_size("static unsigned long long tbl[4]") == 8
        assert estimate_type_size("long long tbl[4]") == 32

    def test_narrower_types_unchanged(self) -> None:
        assert c_type_size("int") == 4
        assert c_type_size("long") == 4
        assert c_type_size("short") == 2
        assert c_type_size("char") == 1
        assert estimate_type_size("int tbl[4]") == 16

    def test_explicit_int_spellings_keep_their_width(self) -> None:
        from rebrew.data.layout import data_symbol_size

        for spelling in ("short int", "signed short int", "unsigned short int"):
            assert c_type_size(spelling) == 2
            assert data_symbol_size({"type": f"{spelling}[2 + 2]"}) == 8
        assert data_symbol_size({"type": "const unsigned long int[3]"}) == 12
        assert data_symbol_size({"type": "void*"}, arch="x86_64") == 8
        assert data_symbol_size({"type": "int[4]"}, arch="x86_64") == 0
        assert data_symbol_size({"type": "void*", "size": 8}, arch="x86_64") == 8


def test_data_symbol_size_pointer_to_array_is_a_pointer() -> None:
    """``char (*)[4]`` is one pointer. The bound is not a dimension.

    The parentheses made the extent unknown. An array of pointers stays 16
    bytes, a function pointer unknown; an explicit size wins.
    """
    from rebrew.data.layout import data_symbol_size

    assert data_symbol_size({"type": "char (*)[4]"}) == 4
    assert data_symbol_size({"type": "char (**)[4]"}) == 4
    assert data_symbol_size({"type": "char *[4]"}) == 16
    assert data_symbol_size({"type": "void (*)(int)"}) == 0
    assert data_symbol_size({"type": "char (*)[4]", "size": 8}) == 8


def test_data_symbol_size_sizeof_pointer_in_bound() -> None:
    """``(*)`` inside a bound is not the symbol's declarator.

    ``int[sizeof(char (*)[4])]`` was 4. ``char[sizeof(char *[2])]`` was 0.
    """
    from rebrew.data.layout import data_symbol_size

    assert data_symbol_size({"type": "int[sizeof(char (*)[4])]"}) == 16
    assert data_symbol_size({"type": "char[sizeof(char *[2])]"}) == 8
    assert data_symbol_size({"type": "char (*)[4]"}) == 4


def _fix_ownership_rollback_fixture(tmp_path: Path) -> tuple[Path, Path, Path, dict[str, str]]:
    """A two-TU project with one global per TU, ready for a rollback run."""
    data_base = 0x10027000
    obj_a = _mingw_obj(tmp_path, "a", "int g_a = 1;\nint g_ab = 2;\n")
    obj_b = _mingw_obj(tmp_path, "b", "int g_b = 3;\n")
    _write_rsp(tmp_path, [obj_a, obj_b])
    _write_layout(tmp_path, data_base, 0x1000, 0x1000)
    (tmp_path / "original").mkdir(exist_ok=True)
    binp = tmp_path / "original" / "x.dll"
    binp.write_bytes(_make_pe(b"\x00" * 0x1000))
    src = tmp_path / "src"
    src.mkdir()
    before = {"a.c": "int g_a = 1;\nint g_ab = 2;\n", "b.c": "int g_b = 3;\n"}
    for name, text in before.items():
        (src / name).write_text(text, encoding="utf-8")
    meta = tmp_path / "rebrew-data.toml"
    write_store_fixture(
        meta,
        f'format = 2\n["SERVER.0x{data_base:x}"]\nname = "g_a"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4:x}"]\nname = "g_ab"\nsection = ".data"\ntype = "int"\n["SERVER.0x{data_base + 4096:x}"]\nname = "g_b"\nsection = ".data"\ntype = "int"\n',
        encoding="utf-8",
    )
    return meta, binp, src, before


def test_fix_ownership_rolls_back_when_a_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failure after the extern pass must not leave definitions stranded."""
    import rebrew.data.layout as dl

    meta, binp, src, before = _fix_ownership_rollback_fixture(tmp_path)
    real_write = dl.atomic_write_text
    seen: list[Path] = []

    def flaky(path: Path, text: str, **kwargs: Any) -> None:
        seen.append(path)
        # First write succeeds, then fail mid-transaction.
        if len(seen) > 1:
            raise OSError("no space left on device")
        real_write(path, text, **kwargs)

    monkeypatch.setattr(dl, "atomic_write_text", flaky)
    with pytest.raises(OSError, match="no space left"):
        dl.fix_ownership(tmp_path, meta, binp, src)

    for name, text in before.items():
        assert (src / name).read_text(encoding="utf-8") == text, name


def test_fix_ownership_rollback_survives_a_non_oserror_restore_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A restore that raises something other than OSError must not abort the rest.

    Each ``atomic_write_text`` commits alone, so a skipped restore leaves a TU
    with the extern form and no definition anywhere: an undefined symbol at
    link time. The rollback guards each restore, since the exception it cleans
    up after is the likeliest to recur in the loop.
    """
    import rebrew.data.layout as dl

    meta, binp, src, before = _fix_ownership_rollback_fixture(tmp_path)
    real_write = dl.atomic_write_text
    seen: list[Path] = []

    def flaky(path: Path, text: str, **kwargs: Any) -> None:
        seen.append(path)
        # First write succeeds, then interrupt, then raise a non-OSError inside the rollback.
        if len(seen) == 2:
            raise KeyboardInterrupt
        if len(seen) == 3:
            raise RuntimeError("rollback step blew up")
        real_write(path, text, **kwargs)

    monkeypatch.setattr(dl, "atomic_write_text", flaky)
    # The aborting interrupt propagates, not the restore's RuntimeError.

    with pytest.raises(KeyboardInterrupt):
        dl.fix_ownership(tmp_path, meta, binp, src)

    for name, text in before.items():
        assert (src / name).read_text(encoding="utf-8") == text, name


def test_estimate_type_size_folds_complete_arithmetic_bounds() -> None:
    assert estimate_type_size("unsigned char[0x300 * 0x21c]") == 0x300 * 0x21C
    assert estimate_type_size("unsigned short[(2 + 1) * 4][2]") == 48
    assert estimate_type_size("extern char records[16 * 0xac];") == 16 * 0xAC
