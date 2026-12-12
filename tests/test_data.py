"""Tests for the rebrew data scanner."""

import struct
from types import SimpleNamespace
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from source_util import SourceFixture, write_source

from rebrew.data.cli import _generate_bss_fix
from rebrew.data.scan import (
    BssGap,
    BssReport,
    classify_section,
    enrich_with_sections,
    find_dispatch_tables,
    scan_globals,
    verify_bss_layout,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _write_c(tmp_path: Path, name: str, content: str) -> Path:
    p = tmp_path / name
    write_source(p, content, encoding="utf-8")
    return p


ANNOTATED_GLOBAL = SourceFixture(
    "\n\n\n\n\n\n/* ADDRESS: SERVER 0x100a8c30 */\nextern int DAT_100a8c30;\n\n/* ADDRESS: SERVER 0x1003546c */\nextern int DAT_1003546c;\n\n/* ADDRESS: SERVER 0x10011790 */\nint __cdecl func_10011790(unsigned char *param_1)\n{\n    return 0;\n}\n",
    {
        "SERVER.0x10011790": {"kind": "FUNCTION", "size": 242, "cflags": "/O2 /Gd"},
        "SERVER.0x100a8c30": {"kind": "GLOBAL"},
        "SERVER.0x1003546c": {"kind": "GLOBAL"},
    },
)

EXTERN_DATA_ONLY = SourceFixture(
    "\n\n\n\n\n\nextern unsigned short DAT_100358a0;\nextern char s_message_buffer[];\n\n/* ADDRESS: SERVER 0x10008880 */\nint __cdecl foo(void) { return 0; }\n",
    {"SERVER.0x10008880": {"kind": "FUNCTION", "size": 31, "cflags": "/O2 /Gd"}},
)

EXTERN_WITH_FUNCTIONS = SourceFixture(
    "\n\n\n\n\n\nextern int __cdecl ResolveEntityById(void **, void **, void **, int);\nextern void __cdecl LogMessage(char *, int);\n\nextern int g_counter;\nextern void __declspec(dllimport) __stdcall MessageBoxA(int, const char *, const char *, unsigned int);\n\n/* ADDRESS: SERVER 0x10008880 */\nint __cdecl bar(void) { return 0; }\n",
    {"SERVER.0x10008880": {"kind": "FUNCTION", "size": 31, "cflags": "/O2 /Gd"}},
)

TYPE_CONFLICT_A = SourceFixture(
    "\n\n\n\n\n\nextern int g_shared;\n\n/* ADDRESS: SERVER 0x10001000 */\nint __cdecl a(void) { return 0; }\n",
    {"SERVER.0x10001000": {"kind": "FUNCTION", "size": 10, "cflags": "/O2 /Gd"}},
)

TYPE_CONFLICT_B = SourceFixture(
    "\n\n\n\n\n\nextern char *g_shared;\n\n/* ADDRESS: SERVER 0x10002000 */\nint __cdecl b(void) { return 0; }\n",
    {"SERVER.0x10002000": {"kind": "FUNCTION", "size": 10, "cflags": "/O2 /Gd"}},
)

DOUBLE_POINTER_GLOBAL = SourceFixture(
    "\n\n\n\n\n\nextern char **g_double_ptr;\n\n/* ADDRESS: SERVER 0x10003000 */\nint __cdecl ptrs(void) { return 0; }\n",
    {"SERVER.0x10003000": {"kind": "FUNCTION", "size": 10, "cflags": "/O2 /Gd"}},
)

BSS_LARGE_ENTRY = SourceFixture(
    "\n\n\n\n\n\n/* ADDRESS: SERVER 0x20000000 */\nextern char g_bss_blob[200];\n\n/* ADDRESS: SERVER 0x10004000 */\nint __cdecl bss_large(void) { return 0; }\n",
    {
        "SERVER.0x10004000": {"kind": "FUNCTION", "size": 10, "cflags": "/O2 /Gd"},
        "SERVER.0x20000000": {"kind": "GLOBAL"},
    },
)


# ---------------------------------------------------------------------------
# scan_globals
# ---------------------------------------------------------------------------


class TestScanGlobals:
    def test_empty_dir(self, tmp_path: Path) -> None:
        result = scan_globals(tmp_path)
        assert len(result.globals) == 0

    def test_nonexistent_dir(self, tmp_path: Path) -> None:
        result = scan_globals(tmp_path / "nope")
        assert len(result.globals) == 0

    def test_cached_binding_rejects_non_integral_va_and_line(self) -> None:
        """A corrupt fact cache truncating ``va=4096.9`` to 4096 is dropped.

        Bare ``int()`` truncated fractional floats, mapped ``True`` to 1,
        and raised ``OverflowError`` on ``inf``; integral floats still bind.
        """
        from collections import defaultdict

        from rebrew.data.scan import GlobalEntry, _apply_scan_file_facts

        by_key: dict[tuple[str, int | None], GlobalEntry] = {}
        by_name: dict[str, GlobalEntry] = {}
        entries_by_name: dict[str, list[GlobalEntry]] = defaultdict(list)

        def remember(entry: GlobalEntry, key: tuple[str, int | None]) -> None:
            by_key[key] = entry
            by_name[entry.name] = entry
            entries_by_name[entry.name].append(entry)

        facts = {
            "fname": "x.c",
            "header": False,
            "bindings": [
                {"data": True, "name": "g_trunc", "module": "SERVER", "va": 4096.9, "line": 3},
                {"data": True, "name": "g_good", "module": "SERVER", "va": 8192, "line": 4},
                {"data": True, "name": "g_bool", "module": "SERVER", "va": True, "line": 5},
                {
                    "data": True,
                    "name": "g_inf",
                    "module": "SERVER",
                    "va": float("inf"),
                    "line": 6,
                },
                {"data": True, "name": "g_badline", "module": "SERVER", "va": 12288, "line": 7.9},
                {
                    "data": True,
                    "name": "g_floatint",
                    "module": "SERVER",
                    "va": float(16384),
                    "line": 8.0,
                },
            ],
            "externs": [],
        }
        _apply_scan_file_facts(
            facts,
            cfg=None,
            data_entries={},
            by_key=by_key,
            by_name=by_name,
            entries_by_name=entries_by_name,
            remember=remember,
            type_by_name=defaultdict(lambda: defaultdict(list)),
            mark=lambda name, type_str: None,
            header_files=set(),
        )
        assert set(by_name) == {"g_good", "g_floatint"}
        assert by_name["g_floatint"].va == 16384

    def test_annotated_globals(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "func_10011790.c", ANNOTATED_GLOBAL)
        result = scan_globals(tmp_path)
        assert "DAT_100a8c30" in result.globals
        assert "DAT_1003546c" in result.globals
        g = result.globals["DAT_100a8c30"]
        assert g.va == 0x100A8C30
        assert g.annotated is True
        assert g.type_str == "int"
        assert "func_10011790.c" in g.declared_in

    def test_extern_data_without_annotation(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "foo.c", EXTERN_DATA_ONLY)
        result = scan_globals(tmp_path)
        assert "DAT_100358a0" in result.globals
        assert "s_message_buffer" in result.globals
        g = result.globals["DAT_100358a0"]
        assert g.annotated is False
        assert g.type_str == "unsigned short"

    def test_filters_function_declarations(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "bar.c", EXTERN_WITH_FUNCTIONS)
        result = scan_globals(tmp_path)
        assert "g_counter" in result.globals
        # Function forward declarations and dllimports are not globals.
        assert "ResolveEntityById" not in result.globals
        assert "LogMessage" not in result.globals
        assert "MessageBoxA" not in result.globals

    def test_type_conflict_detection(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "a.c", TYPE_CONFLICT_A)
        _write_c(tmp_path, "b.c", TYPE_CONFLICT_B)
        result = scan_globals(tmp_path)
        assert len(result.type_conflicts) == 1
        assert result.type_conflicts[0]["name"] == "g_shared"
        assert "int" in result.type_conflicts[0]["types"]
        assert "char *" in result.type_conflicts[0]["types"]

    def test_type_conflict_flags_entry_and_keeps_type(self, tmp_path: Path) -> None:
        """A conflict sets ``conflict``; ``type_str`` stays a parseable C type."""
        _write_c(tmp_path, "a.c", TYPE_CONFLICT_A)
        _write_c(tmp_path, "b.c", TYPE_CONFLICT_B)
        entry = scan_globals(tmp_path).globals["g_shared"]
        assert entry.conflict
        assert entry.type_str == "int"
        assert entry.to_dict()["conflict"] is True
        assert entry.to_dict()["type"] == "int"

    def test_header_redeclaration_keeps_definition_type(self, tmp_path: Path) -> None:
        """A header's incomplete redeclaration is the same global, not a conflict; the size ruler uses the .c definition's type."""
        _write_c(
            tmp_path,
            "obj.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nunsigned int g_table[4];\n",
                {"SERVER.0x10001000": {"kind": "GLOBAL"}},
            ),
        )
        _write_c(
            tmp_path,
            "obj.h",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nextern int g_table[];\n",
                {"SERVER.0x10001000": {"kind": "GLOBAL"}},
            ),
        )
        result = scan_globals(tmp_path)
        entry = result.globals["g_table"]
        assert entry.annotated is True
        assert entry.va == 0x10001000
        assert entry.type_str == "unsigned int[4]"
        assert result.type_conflicts == []
        assert any(path.endswith("obj.h") for path in entry.declared_in)
        assert any(path.endswith("obj.c") for path in entry.declared_in)

    def test_unmarked_definition_keeps_the_kind(self, tmp_path: Path) -> None:
        """A fat link definition does not fork or retype an annotated global."""
        _write_c(
            tmp_path,
            "def.c",
            "unsigned char g_blob[100] = {0};\n",
        )
        _write_c(
            tmp_path,
            "span.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nextern unsigned char g_blob[4];\n",
                {"SERVER.0x10001000": {"kind": "GLOBAL"}},
            ),
        )
        result = scan_globals(tmp_path)
        assert set(result.globals) == {"g_blob"}
        entry = result.globals["g_blob"]
        assert entry.annotated is True
        assert entry.va == 0x10001000
        assert entry.type_str == "unsigned char[4]"
        assert result.type_conflicts == []

    def test_header_only_marker_is_annotated(self, tmp_path: Path) -> None:
        _write_c(
            tmp_path,
            "only.h",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10002000 */\nextern int g_only;\n",
                {"SERVER.0x10002000": {"kind": "GLOBAL"}},
            ),
        )
        result = scan_globals(tmp_path)
        entry = result.globals["g_only"]
        assert entry.annotated is True
        assert entry.va == 0x10002000
        assert entry.type_str == "int"

    def test_headers_still_conflict_without_a_definition(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "a.h", "extern int g_shared;\n")
        _write_c(tmp_path, "b.h", "extern char *g_shared;\n")
        result = scan_globals(tmp_path)
        assert len(result.type_conflicts) == 1
        assert result.type_conflicts[0]["name"] == "g_shared"

    def test_no_conflict_same_type(self, tmp_path: Path) -> None:
        content_a = TYPE_CONFLICT_A  # extern int g_shared;
        content_b = TYPE_CONFLICT_B.replace("extern char *g_shared;", "extern int g_shared;")
        _write_c(tmp_path, "a.c", content_a)
        _write_c(tmp_path, "b.c", content_b)
        result = scan_globals(tmp_path)
        assert len(result.type_conflicts) == 0

    @pytest.mark.parametrize(
        ("declarations", "conflicts"),
        [
            (("char g[0x3f0]", "char g[1008]"), False),
            (("unsigned char g[0x300 * 0x21c]", "unsigned char g[414720]"), False),
            (("unsigned char g[9 * 0x264264]", "unsigned char g[22566276]"), False),
            (("char g[8192]", "char g[]"), False),
            (("char g[010U]", "char g[(2 + 2) * 2]"), False),
            (("char g[][0x20]", "char g[4][32]"), False),
            (("char *g[2]", "char *g[1 + 1]"), False),
            (("char g[4]", "char g[5]"), True),
            (("char g[]", "char g[4]", "char g[5]"), True),
            (("char g[][4]", "char g[4][5]"), True),
            (("char g[4]", "const char g[4]"), True),
            (("char g[4]", "int g[4]"), True),
            (("char g[COUNT]", "char g[4]"), True),
            (("char g[0xffffffffU + 2]", "char g[1]"), True),
        ],
    )
    def test_array_type_compatibility(
        self, tmp_path: Path, declarations: tuple[str, ...], conflicts: bool
    ) -> None:
        """Equivalent bounds/incomplete arrays do not hide genuine disagreements."""
        for i, declaration in enumerate(declarations):
            _write_c(tmp_path, f"{i}.c", f"extern {declaration};\n")
        result = scan_globals(tmp_path)
        assert bool(result.type_conflicts) is conflicts
        assert result.globals["g"].conflict is conflicts
        if conflicts:
            assert len(result.type_conflicts[0]["types"]) == len(declarations)

    def test_pointer_array_equivalent_bounds_agree(self, tmp_path: Path) -> None:
        """``int (*g[2])[3]`` and ``int (*g[1 + 1])[03]`` are the same type.

        Unfolded brackets inside the parentheses made them differ.
        ``int (*g[2])[4]`` stays a different pointee.
        """
        _write_c(tmp_path, "a.c", "extern int (*g[2])[3];\n")
        _write_c(tmp_path, "b.c", "extern int (*g[1 + 1])[03];\n")
        assert scan_globals(tmp_path).type_conflicts == []

        other = tmp_path / "other"
        other.mkdir()
        _write_c(other, "a.c", "extern int (*g[2])[3];\n")
        _write_c(other, "b.c", "extern int (*g[2])[4];\n")
        disagreed = scan_globals(other)
        assert disagreed.type_conflicts
        assert disagreed.type_conflicts[0]["name"] == "g"

    def test_multiple_files_same_global(self, tmp_path: Path) -> None:
        """A global declared in several files appears once, listing all files."""
        content_a = TYPE_CONFLICT_A  # extern int g_shared;
        content_b = TYPE_CONFLICT_B.replace("extern char *g_shared;", "extern int g_shared;")
        _write_c(tmp_path, "a.c", content_a)
        _write_c(tmp_path, "b.c", content_b)
        result = scan_globals(tmp_path)
        assert "g_shared" in result.globals
        assert len(result.globals["g_shared"].declared_in) == 2

    def test_double_pointer_type_is_preserved(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "ptrs.c", DOUBLE_POINTER_GLOBAL)
        result = scan_globals(tmp_path)
        assert "g_double_ptr" in result.globals
        assert result.globals["g_double_ptr"].type_str == "char **"

    def test_same_name_different_va_both_kept(self, tmp_path: Path) -> None:
        """One name annotated at two VAs is two globals; the second annotation is not skipped as 'already handled'."""
        _write_c(
            tmp_path,
            "a.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nextern int g_dup;\n",
                {"SERVER.0x10001000": {"kind": "GLOBAL"}},
            ),
        )
        _write_c(
            tmp_path,
            "b.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10002000 */\nextern int g_dup;\n",
                {"SERVER.0x10002000": {"kind": "GLOBAL"}},
            ),
        )
        result = scan_globals(tmp_path)
        vas = sorted(g.va for g in result.globals.values() if g.name == "g_dup")
        assert vas == [0x10001000, 0x10002000]

    def test_other_target_global_is_omitted(self, tmp_path: Path) -> None:
        """A shared file's other-target marker and its extern stay off this target's inventory; a library marker stays."""
        _write_c(
            tmp_path,
            "twin.c",
            SourceFixture(
                "/* ADDRESS: GOLDTL 0x6624a0 */\nextern unsigned int g_6624a0[];\n/* ADDRESS: GOLD 0x5eb380 */\nextern unsigned int g_6624a0[];\n/* ADDRESS: SERVER 0x10027078 */\nextern int g_server_only;\n/* ADDRESS: MSVCRT 0x10030000 */\nextern int __argc;\n",
                {
                    "GOLDTL.0x6624a0": {"kind": "GLOBAL"},
                    "GOLD.0x5eb380": {"kind": "GLOBAL"},
                    "SERVER.0x10027078": {"kind": "GLOBAL"},
                    "MSVCRT.0x10030000": {"kind": "GLOBAL"},
                },
            ),
        )
        cfg = SimpleNamespace(
            module="SERVER",
            target_modules={"SERVER", "GOLD", "GOLDTL"},
            source_ext=".c",
            metadata_dir=tmp_path,
        )
        names = set(scan_globals(tmp_path, cfg).globals)
        assert names == {"g_server_only", "__argc"}

    def test_other_target_file_externs_are_omitted(self, tmp_path: Path) -> None:
        """An extern in a file marking only another target is that target's data, even without a GLOBAL line above it."""
        _write_c(
            tmp_path,
            "client.c",
            SourceFixture(
                "/* ADDRESS: GOLD 0x410610 */\nextern int g_005f3234;\n",
                {"GOLD.0x410610": {"kind": "FUNCTION"}},
            ),
        )
        _write_c(
            tmp_path,
            "server.c",
            SourceFixture(
                "/* ADDRESS: SERVER 0x10001000 */\nextern int g_server;\n",
                {"SERVER.0x10001000": {"kind": "FUNCTION"}},
            ),
        )
        cfg = SimpleNamespace(
            module="SERVER",
            target_modules={"SERVER", "GOLD", "GOLDTL"},
            source_ext=".c",
            metadata_dir=tmp_path,
        )
        names = set(scan_globals(tmp_path, cfg).globals)
        assert names == {"g_server"}


@pytest.mark.parametrize(
    "declaration",
    [
        "int g_server_only = 3, g_duplicate;",
        "extern int g_server_only = 3; int g_duplicate;",
        "int (*g_server_only)(int) = 0; int g_duplicate;",
    ],
)
def test_migrated_foreign_data_in_shared_source_stays_scoped(
    tmp_path: Path, declaration: str
) -> None:
    from rebrew.metadata.data import set_data_fields_batch
    from rebrew.metadata.functions import record_function_identity

    _write_c(
        tmp_path,
        "shared.c",
        declaration + "\nextern int g_shared;\nint common(void) { return g_shared; }\n",
    )
    _write_c(tmp_path, "other.c", "int g_duplicate;\n")
    for module, va in [("SERVER", 0x10001000), ("GOLDTL", 0x401000)]:
        record_function_identity(
            tmp_path,
            module=module,
            va=va,
            file="shared.c",
            kind="FUNCTION",
            name="common",
            symbol="_common",
        )
    set_data_fields_batch(
        tmp_path,
        [
            {
                "module": "SERVER",
                "va": 0x10027078,
                "fields": {"file": "shared.c", "name": "g_server_only", "kind": "DATA"},
            }
        ],
    )
    cfg = SimpleNamespace(
        module="GOLDTL",
        target_modules={"SERVER", "GOLDTL"},
        source_ext=".c",
        metadata_dir=tmp_path,
    )
    client = scan_globals(tmp_path, cfg)
    assert "g_server_only" not in client.globals
    assert set(client.globals["g_duplicate"].defined_in) == {"shared.c", "other.c"}
    assert client.to_dict()["summary"]["multiple_definitions"] == 1
    assert "g_shared" in client.globals

    server = scan_globals(tmp_path, SimpleNamespace(**{**vars(cfg), "module": "SERVER"}))
    assert server.globals["g_server_only"].va == 0x10027078
    assert server.globals["g_server_only"].defined_in == ["shared.c"]


def test_function_pointer_declaration_not_treated_as_function() -> None:
    from rebrew.c_syntax.parser import find_extern_variables

    line = "extern int (__cdecl *g_callback)(int, int);"
    assert [v.name for v in find_extern_variables(line)] == ["g_callback"]


@pytest.mark.parametrize("store,version", [("rebrew-functions.toml", 3), ("rebrew-data.toml", 2)])
def test_migrated_file_retains_target_scope(tmp_path: Path, store: str, version: int) -> None:
    """Removing inline identity must not introduce foreign declarations or owners."""
    _write_c(tmp_path, "server.c", "extern int g_value;\n")
    _write_c(tmp_path, "client.c", "char *g_value;\nextern int g_client;\n")
    _write_c(tmp_path, "shared.c", "extern int g_shared;\n")
    _write_c(tmp_path, "runtime.c", "extern int g_runtime;\n")
    (tmp_path / store).write_text(
        f'format = {version}\n["SERVER.0x1000"]\nfile = "server.c"\nname = "g_value"\n["GOLD.0x2000"]\nfile = "client.c"\nname = "g_value"\n["MSVCRT.0x3000"]\nfile = "runtime.c"\nname = "g_runtime"\n',
        encoding="utf-8",
    )
    cfg = SimpleNamespace(
        module="SERVER",
        target_modules={"SERVER", "GOLD"},
        source_ext=".c",
        metadata_dir=tmp_path,
    )
    result = scan_globals(tmp_path, cfg)
    assert set(result.globals) == {"g_value", "g_shared", "g_runtime"}
    assert result.globals["g_value"].defined_in == []
    assert result.type_conflicts == []
    cfg = SimpleNamespace(
        module="GOLD",
        target_modules={"SERVER", "GOLD"},
        source_ext=".c",
        metadata_dir=tmp_path,
    )
    result = scan_globals(tmp_path, cfg)
    assert set(result.globals) == {"g_value", "g_client", "g_shared", "g_runtime"}
    assert result.globals["g_value"].defined_in == ["client.c"]
    assert result.type_conflicts == []


# ---------------------------------------------------------------------------
# classify_section
# ---------------------------------------------------------------------------


class TestClassifySection:
    def test_data_section(self) -> None:
        sections = {
            ".text": {"va": 0x10001000, "size": 0x20000},
            ".data": {"va": 0x10025000, "size": 0x5000},
            ".rdata": {"va": 0x1002A000, "size": 0x3000},
        }
        assert classify_section(0x10026000, sections) == ".data"
        assert classify_section(0x1002B000, sections) == ".rdata"
        assert classify_section(0x10005000, sections) == ".text"
        assert classify_section(0x20000000, sections) == ""

    def test_empty_sections(self) -> None:
        assert classify_section(0x10001000, {}) == ""


# ---------------------------------------------------------------------------
# enrich_with_sections
# ---------------------------------------------------------------------------


class TestEnrichWithSections:
    def test_enriches_annotated_globals(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "func_10011790.c", ANNOTATED_GLOBAL)
        result = scan_globals(tmp_path)
        sections = {
            ".text": {"va": 0x10001000, "size": 0x20000},
            ".data": {"va": 0x10025000, "size": 0x20000},
        }
        enrich_with_sections(result, sections)
        g = result.globals["DAT_1003546c"]
        assert g.section == ".data"


# ---------------------------------------------------------------------------
# ScanResult.to_dict
# ---------------------------------------------------------------------------


class TestToDict:
    def test_to_dict_schema(self, tmp_path: Path) -> None:
        _write_c(tmp_path, "func_10011790.c", ANNOTATED_GLOBAL)
        result = scan_globals(tmp_path)
        d = result.to_dict()
        assert "globals" in d
        assert "type_conflicts" in d
        assert "summary" in d
        assert d["summary"]["annotated"] == 2
        assert d["summary"]["total"] == 2


# ---------------------------------------------------------------------------
# BSS Layout and Fix
# ---------------------------------------------------------------------------


class TestBssFix:
    def test_generate_bss_fix_no_gaps(self, tmp_path: Path) -> None:
        report = BssReport(bss_va=0x1000, bss_size=0x100)
        _generate_bss_fix(report, tmp_path, "TEST")
        assert not (tmp_path / "bss_padding.c").exists()

    def test_generate_bss_fix_with_gaps(self, tmp_path: Path) -> None:
        report = BssReport(
            bss_va=0x1000,
            bss_size=0x100,
            gaps=[
                BssGap(offset=0x1010, size=16, before="g_var1", after="g_var2"),
                BssGap(offset=0x1030, size=32, before="g_var2", after="g_var3"),
            ],
        )
        _generate_bss_fix(report, tmp_path, "GAME")

        fix_file = tmp_path / "bss_padding.c"
        assert fix_file.exists()

        content = fix_file.read_text(encoding="utf-8")
        assert content.startswith("/* Auto-generated by rebrew data fix-bss */")
        assert "// DATA:" not in content
        assert "char gap_00001010[16];" in content
        assert "char gap_00001030[32];" in content
        # SIZE/SECTION/NOTE live in rebrew-data.toml, not the .c file.
        assert "// STATUS:" not in content
        assert "// SIZE:" not in content
        assert "// SECTION:" not in content
        assert "// NOTE:" not in content

        from rebrew.metadata.data import get_data_entry

        entry_1 = get_data_entry(tmp_path, 0x1010, "GAME")
        assert entry_1["size"] == 16
        assert entry_1["section"] == ".bss"
        assert entry_1["kind"] == "DATA"
        assert entry_1["name"] == "gap_00001010"
        assert entry_1["file"] == "bss_padding.c"
        assert "g_var1" in entry_1["note"] and "g_var2" in entry_1["note"]

        entry_2 = get_data_entry(tmp_path, 0x1030, "GAME")
        assert entry_2["size"] == 32
        assert entry_2["section"] == ".bss"
        assert entry_2["kind"] == "DATA"
        assert entry_2["name"] == "gap_00001030"
        assert entry_2["file"] == "bss_padding.c"

    def test_rerun_preserves_existing_declarations(self, tmp_path: Path) -> None:
        """A `rebrew data fix-bss` rerun preserves the first run's arrays.

        Their DATA annotations close the gaps they fill, so the next scan
        reports fewer gaps; regenerating from scratch would empty
        bss_padding.c while rebrew-data.toml still claims coverage."""
        report1 = BssReport(
            bss_va=0x1000,
            bss_size=0x200,
            gaps=[BssGap(offset=0x1010, size=16, before="g_a", after="g_b")],
        )
        _generate_bss_fix(report1, tmp_path, "GAME")
        fix_file = tmp_path / "bss_padding.c"
        first = fix_file.read_text(encoding="utf-8")
        assert "char gap_00001010[16];" in first

        # Second run: the 0x1010 array fills its gap; a new gap at 0x1030 appears.
        report2 = BssReport(
            bss_va=0x1000,
            bss_size=0x200,
            gaps=[BssGap(offset=0x1030, size=32, before="g_b", after="g_c")],
        )
        _generate_bss_fix(report2, tmp_path, "GAME")
        second = fix_file.read_text(encoding="utf-8")
        # Old declaration kept, new one added.
        assert "char gap_00001010[16];" in second
        assert "char gap_00001030[32];" in second

        # Third run, no new gaps: content and mtime unchanged (a no-op
        # rewrite would invalidate verify caches via mtime).
        report3 = BssReport(bss_va=0x1000, bss_size=0x200, gaps=[])
        before_mtime = fix_file.stat().st_mtime_ns
        _generate_bss_fix(report3, tmp_path, "GAME")
        third = fix_file.read_text(encoding="utf-8")
        assert third == second
        assert fix_file.stat().st_mtime_ns == before_mtime


def test_verify_bss_layout_clamps_coverage(tmp_path: Path) -> None:
    _write_c(tmp_path, "bss_large.c", BSS_LARGE_ENTRY)
    scan = scan_globals(tmp_path)
    report = verify_bss_layout(scan, {".bss": {"va": 0x20000000, "size": 64}})
    assert report.coverage_bytes == 64


# ---------------------------------------------------------------------------
# find_dispatch_tables
# ---------------------------------------------------------------------------


def _make_dispatch_binary(
    text_va: int,
    text_size: int,
    data_va: int,
    pointers: list[int],
    ptr_fmt: str = "<I",
) -> tuple[bytes, dict[str, dict[str, int]]]:
    """Return (binary_bytes, sections_dict) for a fake dispatch-test binary.

    .text is ``text_size`` zero bytes; .data follows it, holding the packed ``pointers``.
    """

    text_file_offset = 0
    text_content = bytes(text_size)
    data_file_offset = text_size
    data_content = b"".join(struct.pack(ptr_fmt, p) for p in pointers)

    binary = text_content + data_content

    sections: dict[str, dict[str, int]] = {
        ".text": {
            "va": text_va,
            "size": text_size,
            "file_offset": text_file_offset,
            "raw_size": text_size,
        },
        ".data": {
            "va": data_va,
            "size": len(data_content),
            "file_offset": data_file_offset,
            "raw_size": len(data_content),
        },
    }
    return binary, sections


class TestFindDispatchTables:
    _TEXT_VA = 0x10001000
    _TEXT_SIZE = 0x1000
    _DATA_VA = 0x10010000

    def _ptrs_in_text(self, count: int, step: int = 0x10) -> list[int]:
        """Return ``count`` VA values that fall inside .text."""
        return [self._TEXT_VA + i * step for i in range(count)]

    def test_no_text_section_returns_empty(self) -> None:
        binary = bytes(64)
        tables = find_dispatch_tables(binary, {}, {})
        assert tables == []

    def test_default_detects_table_of_three(self) -> None:
        ptrs = self._ptrs_in_text(3)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs
        )
        tables = find_dispatch_tables(binary, sections, {})
        assert len(tables) == 1
        assert tables[0].num_entries == 3

    def test_big_endian_target_pointers_decode_in_target_order(self) -> None:
        """Big-endian ELF (GameCube PPC, N64 MIPS) stores pointers MSB first."""
        ptrs = self._ptrs_in_text(3)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs, ptr_fmt=">I"
        )
        info = SimpleNamespace(format="elf", endian="big")
        tables = find_dispatch_tables(binary, sections, {}, info=info)
        assert len(tables) == 1
        assert [e.target_va for e in tables[0].entries] == ptrs

    def test_64_bit_target_pointers_stride_at_eight(self) -> None:
        """A 64-bit table read in 4-byte slots sees half its entries off-pointer."""
        ptrs = self._ptrs_in_text(3)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs, ptr_fmt="<Q"
        )
        info = SimpleNamespace(format="pe", arch="x86_64", endian="little", pointer_size=8)
        tables = find_dispatch_tables(binary, sections, {}, info=info)
        assert len(tables) == 1
        assert [e.target_va for e in tables[0].entries] == ptrs

    def test_explicit_ptr_size_overrides_the_target(self) -> None:
        ptrs = self._ptrs_in_text(3)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs, ptr_fmt=">I"
        )
        info = SimpleNamespace(format="elf", arch="powerpc64", endian="big", pointer_size=8)
        tables = find_dispatch_tables(binary, sections, {}, ptr_size=4, info=info)
        assert len(tables) == 1
        assert [e.target_va for e in tables[0].entries] == ptrs

    def test_default_rejects_table_of_two(self) -> None:
        """A run of 2 entries is below the default min_entries=3 threshold."""
        ptrs = self._ptrs_in_text(2)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs
        )
        tables = find_dispatch_tables(binary, sections, {})
        assert tables == []

    def test_custom_min_table_len_raises_threshold(self) -> None:
        """min_entries=4 rejects a 3-entry table."""
        ptrs = self._ptrs_in_text(3)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs
        )
        tables = find_dispatch_tables(binary, sections, {}, min_entries=4)
        assert tables == []

    def test_custom_min_table_len_lowers_threshold(self) -> None:
        """min_entries=2 accepts a 2-entry run."""
        ptrs = self._ptrs_in_text(2)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs
        )
        tables = find_dispatch_tables(binary, sections, {}, min_entries=2)
        assert len(tables) == 1
        assert tables[0].num_entries == 2

    def test_default_behavior_unchanged_by_none_max_stride(self) -> None:
        """max_stride=None matches the default."""
        ptrs = self._ptrs_in_text(4)
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, ptrs
        )
        default_result = find_dispatch_tables(binary, sections, {})
        none_stride_result = find_dispatch_tables(binary, sections, {}, max_stride=None)
        assert len(default_result) == len(none_stride_result)
        for dt, nt in zip(default_result, none_stride_result, strict=True):
            assert dt.num_entries == nt.num_entries
            # Equal entry counts alone would pass for different tables.
            assert dt.va == nt.va
            assert dt.entries == nt.entries

    def test_larger_max_stride_merges_split_tables(self) -> None:
        """The scanner checks every four-byte slot, including the non-pointer word.

        Pointers around that word are eight bytes apart: the default
        max_stride of four splits the run; eight keeps all six in one table.
        """
        text_ptrs = self._ptrs_in_text(6)
        # Non-text-pointer word at index 3.
        pointers_with_gap = text_ptrs[:3] + [0xDEADBEEF] + text_ptrs[3:]
        binary, sections = _make_dispatch_binary(
            self._TEXT_VA, self._TEXT_SIZE, self._DATA_VA, pointers_with_gap
        )
        # Default: the gap splits it into two tables of 3.
        default_tables = find_dispatch_tables(binary, sections, {})
        assert len(default_tables) == 2

        wide_tables = find_dispatch_tables(binary, sections, {}, max_stride=8)
        assert len(wide_tables) == 1, wide_tables
        assert wide_tables[0].num_entries == 6


class TestEstimateTypeSize:
    def test_scalar_types(self) -> None:
        from rebrew.data.layout import estimate_type_size

        assert estimate_type_size("int") == 4
        assert estimate_type_size("char") == 1
        assert estimate_type_size("short") == 2
        assert estimate_type_size("double") == 8

    def test_array_and_pointer(self) -> None:
        from rebrew.data.layout import estimate_type_size

        assert estimate_type_size("char[32]") == 32
        assert estimate_type_size("int *") == 4
        assert estimate_type_size("char *[10]") == 40

    def test_pointer_to_array_is_a_pointer(self) -> None:
        """``T (*)[N]`` is one pointer. The bound is the array it addresses.

        ``char (*)[4]`` was sized as 16. An array of pointers stays an array.
        """
        from rebrew.data.layout import estimate_type_size

        assert estimate_type_size("char (*)[4]") == 4
        assert estimate_type_size("char (**)[4]") == 4
        assert estimate_type_size("unsigned char (*)[sizeof(wchar_t[3])]") == 4
        assert estimate_type_size("char *[4]") == 16
        assert estimate_type_size("void (*)(int)") == 4

    def test_sizeof_inside_bound_is_not_a_pointer_to_array(self) -> None:
        """A ``(*)`` in the bound is not this object's declarator.

        ``int[sizeof(char (*)[4])]`` was 4. ``char[sizeof(char *[2])]`` was 1.
        """
        from rebrew.data.layout import estimate_type_size

        assert estimate_type_size("int[sizeof(char (*)[4])]") == 16
        assert estimate_type_size("char[sizeof(char *[2])]") == 8
        assert estimate_type_size("char (*)[4]") == 4
        assert estimate_type_size("char *[4]") == 16

    def test_abstract_pointer_array_counts_every_pointer(self) -> None:
        """``int (*[4])`` is four pointers, not one.

        Brackets inside the parentheses were sized as one pointer.
        ``int (*)[4]`` stays one pointer; ``sizeof`` of the abstract form is the whole array.
        """
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        assert estimate_type_size("int (*[4])") == 16
        assert estimate_type_size("int (**[2])") == 8
        assert estimate_type_size("int (*[4])(int)") == 16
        assert estimate_type_size("int (*)[4]") == 4
        assert estimate_type_size("int *[4]") == 16
        assert data_symbol_size({"type": "int (*[4])"}) == 16
        assert data_symbol_size({"type": "int (*[4])(int)"}) == 16
        assert data_symbol_size({"type": "int (*)[4]"}) == 4
        assert type_size("int (*[4])") == 16
        assert type_size("char[sizeof(int (*[4]))]") == 16

    def test_win32_names_have_a_declared_extent(self) -> None:
        """Fixed-size Win32 names and pointer-sized ones need no explicit SIZE.

        Pointer elements size by arch; scalar elements stay x86_32-only.
        """
        from rebrew.data.layout import data_symbol_size

        assert data_symbol_size({"type": "UINT[3]"}) == 12
        assert data_symbol_size({"type": "unsigned"}) == 4
        assert data_symbol_size({"type": "uint16_t[2]"}) == 4
        assert data_symbol_size({"type": "HANDLE[2]"}) == 8
        assert data_symbol_size({"type": "WPARAM"}) == 4
        assert data_symbol_size({"type": "HANDLE"}, arch="x86_64") == 8
        assert data_symbol_size({"type": "HANDLE[2]"}, arch="x86_64") == 16
        assert data_symbol_size({"type": "int[4]"}, arch="x86_64") == 0

    def test_bool_array_bound_does_not_multiply_as_one(self) -> None:
        """``True`` is an ``int`` subclass; a bool bound must not count as width 1."""
        from rebrew.data.layout import _multiply_bounds

        assert _multiply_bounds(4, [True]) == 0
        assert _multiply_bounds(4, [2, True]) == 0
        assert _multiply_bounds(4, [2, 3]) == 24

    def test_named_array_of_pointers_to_array_counts_the_pointers(self) -> None:
        """``int (*table[2])[3]`` is two pointers. The name sits in the parentheses.

        Reading the first bracket as a broken bound sized it as one pointer.
        ``int (*table[4])`` is four pointers; ``int (*[2])[3]`` stays two,
        ``char (*)[4]`` one.
        """
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import estimate_type_size

        assert estimate_type_size("extern int (*table[2])[3];") == 8
        assert estimate_type_size("int (*table[2])[3]") == 8
        assert estimate_type_size("char (**rows[2])[4]") == 8
        assert estimate_type_size("int (*grid[2][3])[4]") == 24
        assert estimate_type_size("int (*table[4])") == 16
        assert estimate_type_size("int (*[2])[3]") == 8
        assert estimate_type_size("char (*)[4]") == 4
        assert estimate_type_size("int *table[4]") == 16
        assert type_size("int (*table[2])[3]") == 8
        assert type_size("int (*table[4])") == 16

    def test_named_pointer_to_array_is_one_pointer(self) -> None:
        """``char (*row)[4]`` is one pointer. The name sits in the parentheses.

        Treating the pointee bound as its dimension made it 16 bytes.
        ``int (*table[2])[3]`` stays two pointers; a ``(*)`` inside a
        bound stays that bound.
        """
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        assert estimate_type_size("extern char (*row)[4];") == 4
        assert estimate_type_size("char (*row)[4]") == 4
        assert estimate_type_size("unsigned char (**row)[4]") == 4
        assert data_symbol_size({"type": "char (*row)[4]"}) == 4
        assert type_size("char (*row)[4]") == 4
        assert estimate_type_size("int (*table[2])[3]") == 8
        assert estimate_type_size("int (*table[4])") == 16
        assert estimate_type_size("int[sizeof(char (*)[4])]") == 16
        assert estimate_type_size("char *[4]") == 16

    def test_named_pointer_array_symbol_extent_counts_the_pointers(self) -> None:
        """``int (*table[2])[3]`` covers eight bytes.

        A parenthesized element type left the extent unknown.
        ``char (*row)[4]`` stays one pointer, a function pointer unknown;
        an explicit size wins.
        """
        from rebrew.data.layout import data_symbol_size

        assert data_symbol_size({"type": "int (*table[2])[3]"}) == 8
        assert data_symbol_size({"type": "char (**rows[2])[4]"}) == 8
        assert data_symbol_size({"type": "int (*grid[2][3])[4]"}) == 24
        assert data_symbol_size({"type": "int (*table[4])"}) == 16
        assert data_symbol_size({"type": "char (*row)[4]"}) == 4
        assert data_symbol_size({"type": "int (*[2])[3]"}) == 8
        assert data_symbol_size({"type": "void (*)(int)"}) == 0
        assert data_symbol_size({"type": "int (*table[2])[3]", "size": 12}) == 12

    def test_parenthesized_array_name_keeps_its_bound(self) -> None:
        """``int (table[4])`` is four ints. The name sits in parentheses.

        Ignoring the brackets sized it as one int. ``int (table[2][3])`` is
        six ints; ``int (*table[4])`` stays four pointers; a ``sizeof``
        bound stays that bound.
        """
        from rebrew.data.layout import estimate_type_size

        assert estimate_type_size("extern int (table[4]);") == 16
        assert estimate_type_size("int (table[2][3])") == 24
        assert estimate_type_size("int (table[4])[3]") == 48
        assert estimate_type_size("int (*table[4])") == 16
        assert estimate_type_size("extern int (*table[2])[3];") == 8
        assert estimate_type_size("char[sizeof(wchar_t[3])]") == 6

    def test_const_pointer_array_counts_the_pointers(self) -> None:
        """``int (* const table[2])[3]`` is two pointers.

        ``const`` between star and name hid the dimension (sized as one
        pointer). ``char (* const row)[4]`` stays one pointer.
        """
        from rebrew.c_syntax.parser import array_type_shape
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        assert estimate_type_size("int (* const table[2])[3]") == 8
        assert estimate_type_size("int (*const table[2])[3]") == 8
        assert estimate_type_size("int (* volatile table[2])[3]") == 8
        assert estimate_type_size("int (** const rows[2])[4]") == 8
        assert estimate_type_size("int (* const [2])[3]") == 8
        assert estimate_type_size("char (* const row)[4]") == 4
        assert estimate_type_size("int (*table[2])[3]") == 8
        assert data_symbol_size({"type": "int (* const table[2])[3]"}) == 8
        assert data_symbol_size({"type": "char (* const row)[4]"}) == 4
        assert type_size("int (* const table[2])[3]") == 8
        assert type_size("int (* const [2])[3]") == 8
        assert type_size("char (* const row)[4]") == 4
        assert array_type_shape("int (* const [2])[3]") == ("int (* const)[3]", (2,))
        assert array_type_shape("int (* const table[2])[3]") == ("int (* const)[3]", (2,))

    def test_sizeof_named_pointer_array_keeps_the_bound(self) -> None:
        """``int[sizeof(int (*table[2])[3])]`` is eight ints.

        A name inside the sizeof type left the bound unfolded (one int).
        ``int[sizeof(int (*[2])[3])]`` stays eight ints.
        """
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        assert estimate_type_size("int[sizeof(int (*table[2])[3])]") == 32
        assert estimate_type_size("int[sizeof(int (* const table[2])[3])]") == 32
        assert estimate_type_size("int[sizeof(int (*[2])[3])]") == 32
        assert estimate_type_size("int[sizeof(char (*)[4])]") == 16
        assert estimate_type_size("char[sizeof(wchar_t[3])]") == 6
        assert data_symbol_size({"type": "int[sizeof(int (*table[2])[3])]"}) == 32
        assert type_size("int[sizeof(int (*table[2])[3])]") == 32

    def test_sizeof_named_pointer_to_array_is_one_pointer(self) -> None:
        """``int[sizeof(char (*row)[4])]`` is four ints.

        A name inside the sizeof type left the bound unfolded (one int).
        ``char (*row)[4]`` stays one pointer; ``int[sizeof(char (*)[4])]``
        four ints.
        """
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        assert estimate_type_size("int[sizeof(char (*row)[4])]") == 16
        assert estimate_type_size("int[sizeof(char (* const row)[4])]") == 16
        assert estimate_type_size("int[sizeof(char (*)[4])]") == 16
        assert estimate_type_size("char (*row)[4]") == 4
        assert estimate_type_size("int[sizeof(int (*table[2])[3])]") == 32
        assert data_symbol_size({"type": "int[sizeof(char (*row)[4])]"}) == 16
        assert type_size("int[sizeof(char (*row)[4])]") == 16

    def test_cdecl_pointer_array_counts_the_pointers(self) -> None:
        """``int (__cdecl *table[2])[3]`` is two pointers.

        ``__cdecl`` before the star hid the dimension (sized as one
        pointer). ``char (__cdecl *row)[4]`` stays one pointer;
        ``void (__cdecl *cbs[4])(int)`` is four function pointers.

        """
        from rebrew.c_syntax.parser import array_type_shape
        from rebrew.c_syntax.types import type_size
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        assert estimate_type_size("int (__cdecl *table[2])[3]") == 8
        assert estimate_type_size("int (__cdecl *[2])[3]") == 8
        assert estimate_type_size("int (__stdcall *table[2])[3]") == 8
        assert estimate_type_size("int (__cdecl *[4])") == 16
        assert estimate_type_size("char (__cdecl *row)[4]") == 4
        assert estimate_type_size("char (__cdecl *)[4]") == 4
        assert estimate_type_size("char (__cdecl * const row)[4]") == 4
        assert estimate_type_size("char (* __cdecl row)[4]") == 4
        assert estimate_type_size("void (__cdecl *cbs[4])(int)") == 16
        assert estimate_type_size("void (WINAPI *cbs[4])(int)") == 16
        assert estimate_type_size("void (__cdecl *cb)(int)") == 4
        assert estimate_type_size("int (*table[2])[3]") == 8
        assert estimate_type_size("char (*row)[4]") == 4
        assert estimate_type_size("int[sizeof(char (__cdecl *row)[4])]") == 16
        assert estimate_type_size("int[sizeof(char (__cdecl *)[4])]") == 16
        assert estimate_type_size("int[sizeof(int (__cdecl *table[2])[3])]") == 32
        # 2**30 ints is 4 GiB, past anything a 32-bit global can occupy.
        assert estimate_type_size("int[1073741824]") == 0
        assert estimate_type_size("int (*[2147483647])") == 0
        assert data_symbol_size({"type": "int (*[2147483647])"}) == 0
        assert data_symbol_size({"type": "int (*[1073741824])"}) == 0
        assert data_symbol_size({"type": "int[1073741824]"}) == 0
        assert data_symbol_size({"type": "int (__cdecl *table[2])[3]"}) == 8
        assert data_symbol_size({"type": "char (__cdecl *row)[4]"}) == 4
        assert data_symbol_size({"type": "void (__cdecl *cbs[4])(int)"}) == 0
        assert type_size("int (__cdecl *table[2])[3]") == 8
        assert type_size("int (__cdecl *[2])[3]") == 8
        assert type_size("char (__cdecl *row)[4]") == 4
        assert type_size("char (__cdecl *)[4]") == 4
        assert type_size("void (__cdecl *cbs[4])(int)") is None
        assert array_type_shape("int (__cdecl *[2])[3]") == ("int (__cdecl *)[3]", (2,))
        assert array_type_shape("int (__cdecl *table[2])[3]") == ("int (__cdecl *)[3]", (2,))
        assert array_type_shape("int (__cdecl *[4])") == ("int __cdecl *", (4,))

    def test_zero_array_counts_as_one_element(self) -> None:
        from rebrew.data.layout import estimate_type_size

        # Flexible ``T[0]`` must not report a zero-byte extent.
        assert estimate_type_size("char[0]") == 1
        assert estimate_type_size("int[0]") == 4
        # An unfoldable bound (name, literal past signed-int range, negative
        # fold) is unknown extent (0), not one element.
        assert estimate_type_size("char[n]") == 0
        assert estimate_type_size("char[4294967296]") == 0
        assert estimate_type_size("char[-1]") == 0
        assert estimate_type_size("int *[n]") == 0
        assert estimate_type_size("int (*[n])") == 0
        assert estimate_type_size("int (*[0])") == 4

    def test_unknown_type_is_unknown_size(self) -> None:
        """An unknown typedef or struct has unknown size (0), as in ``data_symbol_size``, not 4."""
        from rebrew.data.layout import data_symbol_size, estimate_type_size

        for text in ("my_custom_t", "struct Big", "struct Big[8]", "Matrix"):
            assert estimate_type_size(text) == data_symbol_size({"type": text}) == 0


class TestVerifyBssLayoutGaps:
    def _scan(self, globals_list: list) -> SimpleNamespace:
        from rebrew.data.scan import ScanResult

        g = {e.va: e for e in globals_list}
        return ScanResult(globals=g, data_annotations=[])

    def test_no_bss_section(self) -> None:
        from rebrew.data.scan import verify_bss_layout

        report = verify_bss_layout(self._scan([]), {})
        assert report.bss_va == 0
        assert report.gaps == []

    def test_start_gap_detected(self) -> None:
        from rebrew.data.scan import GlobalEntry, verify_bss_layout

        g = GlobalEntry(name="g_first", va=0x2010, type_str="int", declared_in=["a.c"])
        report = verify_bss_layout(self._scan([g]), {".bss": {"va": 0x2000, "size": 0x100}})
        assert len(report.gaps) == 1
        assert report.gaps[0].before == "<bss_start>"
        assert report.gaps[0].size == 0x10

    def test_between_entry_gap_detected(self) -> None:
        from rebrew.data.scan import GlobalEntry, verify_bss_layout

        g1 = GlobalEntry(name="g_a", va=0x2000, type_str="int", declared_in=["a.c"])  # 4 bytes
        g2 = GlobalEntry(name="g_b", va=0x2010, type_str="int", declared_in=["a.c"])
        report = verify_bss_layout(self._scan([g1, g2]), {".bss": {"va": 0x2000, "size": 0x100}})
        assert len(report.gaps) == 1
        assert report.gaps[0].before == "g_a"
        assert report.gaps[0].after == "g_b"
        assert report.gaps[0].size == 0x10 - 4  # gap after g_a's 4-byte hint

    def test_small_gaps_ignored(self) -> None:
        from rebrew.data.scan import GlobalEntry, verify_bss_layout

        g1 = GlobalEntry(name="g_a", va=0x2000, type_str="int", declared_in=["a.c"])
        g2 = GlobalEntry(name="g_b", va=0x2002, type_str="int", declared_in=["a.c"])
        report = verify_bss_layout(self._scan([g1, g2]), {".bss": {"va": 0x2000, "size": 0x100}})
        assert report.gaps == []  # 2-byte overlap/alignment, < 4 threshold

    def test_coverage_sum(self) -> None:
        from rebrew.data.scan import GlobalEntry, verify_bss_layout

        g1 = GlobalEntry(name="g_a", va=0x2000, type_str="int", declared_in=["a.c"])
        g2 = GlobalEntry(name="g_b", va=0x2004, type_str="char", declared_in=["a.c"])
        report = verify_bss_layout(self._scan([g1, g2]), {".bss": {"va": 0x2000, "size": 0x100}})
        assert report.coverage_bytes == 4 + 1


class TestBssFixDryRun:
    def test_dry_run_does_not_write(self, tmp_path: Path) -> None:
        from rebrew.data.cli import _generate_bss_fix
        from rebrew.data.scan import BssReport

        report = BssReport(
            gaps=[type("Gap", (), {"offset": 0x5000, "size": 0x100, "before": "a", "after": "b"})()]
        )
        _generate_bss_fix(report, tmp_path, "SERVER", dry_run=True)
        assert not (tmp_path / "bss_padding.c").exists()
        assert not (tmp_path / "rebrew-data.toml").exists()

    def test_fix_writes(self, tmp_path: Path) -> None:
        from rebrew.data.cli import _generate_bss_fix
        from rebrew.data.scan import BssReport

        report = BssReport(
            gaps=[type("Gap", (), {"offset": 0x5000, "size": 0x100, "before": "a", "after": "b"})()]
        )
        _generate_bss_fix(report, tmp_path, "SERVER")
        text = (tmp_path / "bss_padding.c").read_text(encoding="utf-8")
        assert text.startswith("/* Auto-generated by rebrew data fix-bss */")
        assert "// DATA:" not in text
        assert "char gap_00005000[256];" in text
        # Metadata lands in the metadata root with the gap's size and section.
        from rebrew.metadata.data import get_data_entry

        entry = get_data_entry(tmp_path, 0x5000, "SERVER")
        assert entry["size"] == 256
        assert entry["section"] == ".bss"
        assert entry["kind"] == "DATA"
        assert entry["name"] == "gap_00005000"
        assert entry["file"] == "bss_padding.c"

    def test_fix_rerun_keeps_existing_arrays(self, tmp_path: Path) -> None:
        """A second run keeps the first run's array; regenerating from scratch deletes declarations its metadata still claims."""
        from rebrew.data.cli import _generate_bss_fix
        from rebrew.data.scan import BssReport

        def _report(offset: int) -> BssReport:
            return BssReport(
                gaps=[
                    type("Gap", (), {"offset": offset, "size": 0x10, "before": "a", "after": "b"})()
                ]
            )

        _generate_bss_fix(_report(0x5000), tmp_path, "SERVER")
        _generate_bss_fix(_report(0x6000), tmp_path, "SERVER")
        text = (tmp_path / "bss_padding.c").read_text(encoding="utf-8")
        assert "char gap_00005000[16];" in text
        assert "char gap_00006000[16];" in text


class TestBuildDispatchKnownFunctions:
    """Dispatch naming merges function-list/Ghidra-structure names for targets no source covers (e.g. FLIRT-identified CRT)."""

    def _cfg(self, tmp_path: Path) -> SimpleNamespace:
        src = tmp_path / "src" / "SERVER"
        src.mkdir(parents=True, exist_ok=True)
        import json as _json

        (src / "function_structure.json").write_text(
            _json.dumps(
                [
                    {"va": 0x1000, "size": 32, "name": "fcn_a"},
                    {"va": 0x2000, "size": 64, "name": "crt_handler"},
                ]
            ),
            encoding="utf-8",
        )
        (tmp_path / "fake.dll").write_bytes(b"\x00" * 16)
        return SimpleNamespace(
            root=tmp_path,
            target_name="SERVER",
            reversed_dir=src,
            metadata_dir=tmp_path,
            module="SERVER",
            target_binary=tmp_path / "fake.dll",
            source_ext=".c",
            iat_thunks=[],
            dll_exports={},
        )

    def test_source_annotations_take_precedence(self, tmp_path: Path) -> None:
        from rebrew.data.scan import build_dispatch_known_functions

        cfg = self._cfg(tmp_path)
        src = cfg.reversed_dir / "f.c"
        write_source(
            src,
            "/* ADDRESS: SERVER 0x1000 */\n\nint fcn_a(void) { return 0; }\n",
            encoding="utf-8",
            metadata_fields={"SERVER.0x1000": {"kind": "FUNCTION", "size": 32}},
        )
        known = build_dispatch_known_functions(cfg, cfg.reversed_dir)  # type: ignore[arg-type]
        # Source annotation wins over the function list for 0x1000.
        assert known[0x1000]["name"] == "fcn_a"
        assert known[0x1000]["status"] == "STUB"  # Default for a binding without stored status.

    def test_registry_names_merged(self, tmp_path: Path) -> None:
        from rebrew.data.scan import build_dispatch_known_functions

        cfg = self._cfg(tmp_path)
        known = build_dispatch_known_functions(cfg, cfg.reversed_dir)  # type: ignore[arg-type]
        # No source files: the function-list registry supplies the name.
        assert known[0x2000]["name"] == "crt_handler"
        assert known[0x2000]["status"] == ""

    def test_missing_function_list_tolerated(self, tmp_path: Path) -> None:
        from rebrew.data.scan import build_dispatch_known_functions

        cfg = self._cfg(tmp_path)
        cfg.reversed_dir = tmp_path / "empty_src"
        cfg.reversed_dir.mkdir(exist_ok=True)
        known = build_dispatch_known_functions(cfg, cfg.reversed_dir)  # type: ignore[arg-type]
        assert known == {}


class TestBssFixMessage:
    """`rebrew data fix-bss` does not claim "layout perfect" with zero annotated BSS globals."""

    def test_no_gaps_with_known_entries_perfect(self, tmp_path: Path, capsys) -> None:
        from rebrew.data.cli import _generate_bss_fix
        from rebrew.data.scan import BssEntry, BssReport

        report = BssReport(
            bss_va=0x1000,
            bss_size=0x100,
            known_entries=[BssEntry(va=0x1000, name="g_a", size_hint=16, source_file="a.c")],
        )
        _generate_bss_fix(report, tmp_path, "TEST")
        assert "Layout is perfect" in capsys.readouterr().err

    def test_no_gaps_without_entries_not_perfect(self, tmp_path: Path, capsys) -> None:
        from rebrew.data.cli import _generate_bss_fix
        from rebrew.data.scan import BssReport

        report = BssReport(bss_va=0x1000, bss_size=0x100)
        _generate_bss_fix(report, tmp_path, "TEST")
        out = capsys.readouterr().err
        assert "Layout is perfect" not in out
        assert "nothing to verify" in out
        assert not (tmp_path / "bss_padding.c").exists()


class TestFindDispatchTablesSparse:
    """Entries separated by non-pointer slots within the stride form ONE table."""

    _TEXT_VA = 0x10001000
    _TEXT_SIZE = 0x1000
    _DATA_VA = 0x10010000

    def test_sparse_table_within_stride(self) -> None:
        from rebrew.data.scan import find_dispatch_tables

        # 3 pointers at slots 0, 8, 16 with garbage (0) at 4 and 12, stride=8.
        data = bytearray(64)
        ptrs = [self._TEXT_VA + i * 0x10 for i in range(3)]
        for i, slot in enumerate((0, 8, 16)):
            data[slot : slot + 4] = ptrs[i].to_bytes(4, "little")
        sections = {
            ".text": {
                "va": self._TEXT_VA,
                "size": self._TEXT_SIZE,
                "raw_offset": 0,
                "raw_size": 0x1000,
            },
            ".data": {"va": self._DATA_VA, "size": 64, "raw_offset": 0, "raw_size": 64},
        }
        binary = bytes(data)
        tables = find_dispatch_tables(binary, sections, {}, max_stride=8, min_entries=3)
        assert len(tables) == 1
        assert tables[0].num_entries == 3

    def test_entries_beyond_stride_split_runs(self) -> None:
        from rebrew.data.scan import find_dispatch_tables

        # Two groups of 3 pointers 0x40 apart (> stride): two tables.

        data = bytearray(128)
        ptrs = [self._TEXT_VA + i * 0x10 for i in range(6)]
        for i, slot in enumerate((0, 4, 8, 0x40, 0x44, 0x48)):
            data[slot : slot + 4] = ptrs[i].to_bytes(4, "little")
        sections = {
            ".text": {
                "va": self._TEXT_VA,
                "size": self._TEXT_SIZE,
                "raw_offset": 0,
                "raw_size": 0x1000,
            },
            ".data": {"va": self._DATA_VA, "size": 128, "raw_offset": 0, "raw_size": 128},
        }
        tables = find_dispatch_tables(bytes(data), sections, {}, max_stride=8, min_entries=3)
        assert len(tables) == 2
        assert [t.num_entries for t in tables] == [3, 3]


def test_data_dispatch_rejects_negative_min_table_len() -> None:
    """--min-table-len -1 qualifies every run (len >= -1): exit 2, not a scan."""
    from typer.testing import CliRunner

    from rebrew.data.cli import app

    result = CliRunner().invoke(app, ["dispatch", "--min-table-len", "-1", "--json"])
    assert result.exit_code == 2, result.output
    assert "--min-table-len" in result.output


def test_data_combines_metadata_mutations(monkeypatch, tmp_path: Path) -> None:
    from types import SimpleNamespace

    from typer.testing import CliRunner

    from rebrew.data.cli import app
    from rebrew.metadata.data import get_data_entry

    cfg = SimpleNamespace(
        metadata_dir=tmp_path,
        root=tmp_path,
        reversed_dir=tmp_path,
        target_binary=tmp_path / "reference.dll",
        module="SERVER",
    )
    monkeypatch.setattr("rebrew.data.cli.require_config", lambda **kwargs: cfg)
    result = CliRunner().invoke(
        app,
        ["set", "--json", "--type", "0x10001000=char[260]", "--size", "0x10001000=260"],
    )
    assert result.exit_code == 0, result.output
    assert cli_payload(result)["changed"] == 1
    row = get_data_entry(tmp_path, 0x10001000, "SERVER")
    assert row["type"] == "char[260]" and row["size"] == 260


def test_bss_aliases_do_not_create_gaps_inside_backing_allocations() -> None:
    from rebrew.data.scan import GlobalEntry, ScanResult, verify_bss_layout

    scan = ScanResult(
        globals={
            "array": GlobalEntry("array", va=0x2000, type_str="char[4]", size=0x100),
            "field": GlobalEntry("field", va=0x2004, type_str="int", size=4, backing="array"),
            "next": GlobalEntry("next", va=0x2100, type_str="int", size=4),
        }
    )
    report = verify_bss_layout(scan, {".bss": {"va": 0x2000, "size": 0x104}})
    assert report.gaps == []
    assert report.coverage_bytes == 0x104
