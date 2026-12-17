"""Tests for rebrew build symbol-stubs (unresolved linker symbol stub TU generation)."""

import sys
lazy from pathlib import Path

import pytest
from cli_json import cli_payload
from typer.testing import CliRunner

from rebrew.buildsys import gen_stubs
from rebrew.buildsys.gen_stubs import (
    collect_extern_info,
    collect_rdata_symbols,
    collect_written_symbols,
    const_object_type,
    declares_const_object,
    demangle_cdecl,
    ensure_param_names,
    generate_stubs,
    load_library_symbols,
    native_section,
    parse_extern_decl,
    parse_unresolved_symbols,
    simplify_type_for_stub,
)
from rebrew.utils import is_safe_c_ident, redact_log_personal_data, strip_comment_blocks


def _write_src(tmp_path: Path, content: str) -> Path:
    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    p = src / "a.c"
    p.write_text(content, encoding="utf-8")
    return p


LNK_OUTPUT = """\
foo.obj : error LNK2019: unresolved external symbol _write_log referenced in function _main
bar.obj : error LNK2001: unresolved external symbol _thread_proc@4
baz.obj : error LNK2019: unresolved external symbol _g_counter referenced in function _main
qux.obj : error LNK2019: unresolved external symbol s_D__foo_1002c748 referenced in function _foo
"""


class TestParseLinkerOutput:
    def test_parses_lnk2001_and_2019(self) -> None:
        syms = parse_unresolved_symbols(LNK_OUTPUT)
        assert syms == {"_write_log", "_thread_proc@4", "_g_counter", "s_D__foo_1002c748"}

    def test_no_matches(self) -> None:
        assert parse_unresolved_symbols("fatal error C1083") == set()

    def test_quoted_symbol_ends_at_closing_quote(self) -> None:
        """A lost space after the closing quote must not glue the next word in."""
        line = 'a.obj : error LNK2019: unresolved external symbol "__imp__WSAStartup@8"referenced\n'
        assert parse_unresolved_symbols(line) == {"__imp__WSAStartup@8"}

    def test_borland_symbol_excludes_whitespace(self) -> None:
        line = "bor.obj : Error: Unresolved external '_borland\u00a0fn' referenced\n"
        assert parse_unresolved_symbols(line) == set()


class TestDemangle:
    def test_cdecl(self) -> None:
        assert demangle_cdecl("_write_log") == "write_log"

    def test_stdcall(self) -> None:
        assert demangle_cdecl("_thread_proc@4") == "thread_proc"

    def test_stdcall_arity_and_import_slot(self) -> None:
        assert gen_stubs.stdcall_arity("_WinMain@16") == 4
        assert gen_stubs.stdcall_arity("_nop@0") == 0
        assert gen_stubs.stdcall_arity("_foo@3") is None
        # Past the ``ret imm16`` ceiling is not a decoration, however many
        # digits it carries; an unbounded digit string must not reach int().
        assert gen_stubs.stdcall_arity("_foo@65544") is None
        assert gen_stubs.stdcall_arity("_foo@" + "9" * 5000) is None
        assert gen_stubs.stdcall_arity("@fast@8") is None
        assert gen_stubs.stdcall_arity("__imp__WSAStartup@8") is None
        # MSVC writes ASCII digits: ``int`` reads Arabic-Indic ones, so a
        # Unicode ``@N`` must not invent a decoration (normalize_name and
        # the delta parser both refuse them).
        assert gen_stubs.stdcall_arity("_foo@\u0661\u0662") is None
        assert gen_stubs.fastcall_arity("@foo@\u0661\u0662") is None
        assert gen_stubs.is_import_symbol("__imp__WSAStartup@8") is True
        assert gen_stubs.is_import_symbol("_WinMain@16") is False

    def test_vectorcall_and_fastcall(self) -> None:
        """``name@@N`` and ``@name@N`` demangle to the C name.

        One ``@N`` strip left ``hook@`` and ``@keeps``.
        """
        assert demangle_cdecl("hook@@12") == "hook"
        assert demangle_cdecl("none@@0") == "none"
        assert demangle_cdecl("@keeps@4") == "keeps"
        # A Unicode-digit tail is not an MSVC decoration either.
        assert demangle_cdecl("_foo@\u0661\u0662") == "foo@\u0661\u0662"

    def test_plain(self) -> None:
        assert demangle_cdecl("g_counter") == "g_counter"


class TestExternParsing:
    def test_function_with_cc(self) -> None:
        info = parse_extern_decl("extern int __cdecl foo(int, char*);")
        assert info is not None
        assert info["name"] == "foo"
        assert info["is_func"] is True
        assert info["calling_conv"] == "__cdecl"
        assert info["type"] == "int"

    def test_function_without_cc(self) -> None:
        info = parse_extern_decl("extern void bar(unsigned int);")
        assert info is not None
        assert info["name"] == "bar"
        assert info["calling_conv"] is None

    def test_winapi_function_keeps_its_convention(self) -> None:
        """``extern int WINAPI foo(int)`` is a stdcall-shaped function.

        The parser only treated ``__cdecl`` and ``__stdcall`` as calling
        conventions, so the stub was ``int __cdecl foo``.
        ``__vectorcall`` stays on the stub too.
        """
        info = parse_extern_decl("extern int WINAPI foo(int);")
        assert info is not None
        assert info["name"] == "foo"
        assert info["is_func"] is True
        assert info["calling_conv"] == "WINAPI"
        assert info["type"] == "int"
        vector = parse_extern_decl("extern void __vectorcall bar(int);")
        assert vector is not None
        assert vector["calling_conv"] == "__vectorcall"
        assert vector["type"] == "void"
        content = generate_stubs(["_foo@4"], {"foo": info})
        assert "int WINAPI foo(int a)" in content
        assert "#define WINAPI __stdcall" in content
        assert "__cdecl" not in content

    def test_array(self) -> None:
        info = parse_extern_decl("extern char g_buf[256];")
        assert info is not None
        assert info["is_array"] is True
        assert info["array_size"] == "256"

    def test_scalar(self) -> None:
        info = parse_extern_decl("extern int g_count;")
        assert info is not None
        assert info["name"] == "g_count"
        assert info["is_func"] is False
        assert info["is_array"] is False

    def test_type_keyword_rejected(self) -> None:
        assert parse_extern_decl("extern int char;") is None

    @pytest.mark.parametrize("decl", ["A*$", "extern int $x;", "int f$(void);", "int café;"])
    def test_name_outside_c89_identifiers_rejected(self, decl: str) -> None:
        # tree-sitter-c accepts ``$`` and Unicode in identifiers; the stub
        # file is compiled by MSVC6-era toolchains, which take neither.
        assert parse_extern_decl(decl) is None


class TestCollectExterns:
    def test_first_seen_wins(self, tmp_path: Path) -> None:
        p = _write_src(
            tmp_path,
            "extern int foo(int);\nextern int foo(char*, void*);\nextern void bar(void);\n",
        )
        src = p.parent
        infos = collect_extern_info(src)
        assert infos["foo"]["params"] == "(int)"
        assert "bar" in infos

    def test_collects_bare_prototype(self, tmp_path: Path) -> None:
        p = _write_src(tmp_path, "int __cdecl _crt_locked_call4a(void*, int, int, void*);\n")
        infos = collect_extern_info(p.parent)
        assert infos["_crt_locked_call4a"]["is_func"] is True
        assert infos["_crt_locked_call4a"]["params"] == "(void*, int, int, void*)"

    @pytest.mark.parametrize("directive", ["#elifdef", "#elifndef"])
    def test_collects_bare_prototype_under_elifdef(self, tmp_path: Path, directive: str) -> None:
        """Both file-scope walks stopped at ``#elifdef``, so its prototype was no link symbol."""
        p = _write_src(
            tmp_path,
            f"#ifdef A\nint other;\n{directive} B\nint __cdecl lookup(void*, int);\n#endif\n",
        )
        assert collect_extern_info(p.parent)["lookup"]["params"] == "(void*, int)"
        assert gen_stubs.collect_source_facts(p.parent)[0]["lookup"]["params"] == "(void*, int)"

    @pytest.mark.parametrize("storage", ["", "extern "])
    def test_pointer_return_type_survives_declaration_scan(
        self, tmp_path: Path, storage: str
    ) -> None:
        p = _write_src(tmp_path, f"{storage}char* __cdecl lookup(char*, int);\n")
        info = collect_extern_info(p.parent)
        assert info["lookup"]["type"] == "char*"
        result = generate_stubs(["_lookup"], info)
        assert "char* __cdecl lookup(char* a, int b)" in result

    def test_skips_definitions_locals_and_typedefs(self, tmp_path: Path) -> None:
        p = _write_src(
            tmp_path,
            "int local = 3;\n"
            "/* extern int hidden; */\n"
            "typedef int myint;\n"
            "void f(void)\n"
            "{\n"
            "    int g(int);\n"
            "}\n",
        )
        assert collect_extern_info(p.parent) == {}


class TestSimplify:
    def test_struct_ptr_to_void(self) -> None:
        assert simplify_type_for_stub("struct ENT*") == "void*"

    def test_known_typedefs(self) -> None:
        assert simplify_type_for_stub("DWORD") == "unsigned int"
        assert simplify_type_for_stub("uchar*") == "unsigned char*"

    def test_unknown_single_word(self) -> None:
        assert simplify_type_for_stub("SlotEntry") == "int"
        assert simplify_type_for_stub("Mystery*") == "void*"

    def test_primitive_kept(self) -> None:
        assert simplify_type_for_stub("int") == "int"

    def test_declspec_unknown_and_empty_types(self) -> None:
        assert simplify_type_for_stub("spec(dllimport) int") == "int"
        assert simplify_type_for_stub("__declspec(dllimport) int") == "int"
        assert simplify_type_for_stub("") == "int"
        assert simplify_type_for_stub("const Vec3*") == "void*"
        assert simplify_type_for_stub("const char*") == "const char*"
        assert simplify_type_for_stub("unsigned int") == "unsigned int"

    def test_stub_types_need_no_project_headers(self) -> None:
        imported = parse_extern_decl(
            "extern spec(dllimport) int __stdcall bind(int, const void*, int);"
        )
        assert imported is not None
        content = generate_stubs(["_bind@12"], {"bind": imported})
        assert "int __stdcall bind(int a, const void* b, int c)" in content
        assert "dllimport" not in content
        implicit = parse_extern_decl("extern __stdcall f_5eb120(int);")
        assert implicit is not None
        content = generate_stubs(["_f_5eb120@4"], {"f_5eb120": implicit})
        assert "int __stdcall f_5eb120(int a)" in content
        direct = parse_extern_decl(
            "extern int __stdcall DirectInput8Create(HINSTANCE hinst, DWORD version,"
            " const void* iid, void** out, void* outer);"
        )
        assert direct is not None
        content = generate_stubs(["_DirectInput8Create@20"], {"DirectInput8Create": direct})
        assert "HINSTANCE" not in content
        assert "DWORD" not in content
        assert (
            "int __stdcall DirectInput8Create(int hinst, unsigned int version, "
            "const void* iid, void** out, void* outer)"
        ) in content
        vectors = parse_extern_decl("extern __stdcall f(Vec3*, Mat4*, char*);")
        assert vectors is not None
        content = generate_stubs(["_f@12"], {"f": vectors})
        assert "int __stdcall f(void* a, void* b, char* c)" in content


class TestParamNames:
    @pytest.mark.parametrize(
        ("params", "expected"),
        [
            (
                "(int n, const char* name, int f, float a, int b, void*)",
                "(int n, const char* name, int f, float a, int b, void* f_1)",
            ),
            ("(int, int a)", "(int a_1, int a)"),
            (
                "(int f, int f_1, int c, int d, int e, void*)",
                "(int f, int f_1, int c, int d, int e, void* f_2)",
            ),
        ],
    )
    def test_generated_names_do_not_collide(self, params: str, expected: str) -> None:
        assert ensure_param_names(params) == expected

    def test_names_added(self) -> None:
        assert ensure_param_names("(int, char*, void*)") == "(int a, char* b, void* c)"

    def test_named_untouched(self) -> None:
        assert ensure_param_names("(int count, char* buf)") == "(int count, char* buf)"

    def test_void_untouched(self) -> None:
        assert ensure_param_names("(void)") == "(void)"


class TestGenerate:
    def _externs(self) -> dict[str, dict]:
        return {
            "write_log": {
                "name": "write_log",
                "type": "int",
                "is_func": True,
                "calling_conv": "__cdecl",
                "params": "(char*)",
                "full_decl": "extern int __cdecl write_log(char*);",
                "is_array": False,
                "array_size": None,
            },
            "g_counter": {
                "name": "g_counter",
                "type": "int",
                "is_func": False,
                "calling_conv": None,
                "params": None,
                "full_decl": "extern int g_counter;",
                "is_array": False,
                "array_size": None,
            },
            "s_D__foo_1002c748": {
                "name": "s_D__foo_1002c748",
                "type": "char",
                "is_func": False,
                "calling_conv": None,
                "params": None,
                "full_decl": "extern char s_D__foo_1002c748[];",
                "is_array": True,
                "array_size": "1",
            },
        }

    def test_emits_globals_functions_strings(self) -> None:
        content = generate_stubs(
            ["_write_log", "_g_counter", "_thread_proc@4", "s_D__foo_1002c748"],
            self._externs(),
        )
        assert "int g_counter = 0;" in content
        assert "int __cdecl write_log(char* a)" in content
        assert "\treturn 0;" in content
        assert 'char s_D__foo_1002c748[1] = "";' in content
        # ``_thread_proc@4`` is stdcall. A data object does not resolve it.
        assert "int __stdcall thread_proc(int a)" in content
        assert "int thread_proc = 0;" not in content

    def test_specials_and_bss(self) -> None:
        specials = {
            "specials": {
                "thread_proc": {
                    "decl": "extern int __cdecl ServerMainThread(void*);",
                    "impl": "int __stdcall thread_proc(void* param)\n{\n\treturn ServerMainThread(param);\n}",
                }
            },
            "bss_arrays": [["g_player_slot_0", 0x264264]],
            "bss_tail_size": 0x1269F30,
        }
        content = generate_stubs(["_thread_proc@4"], {}, specials=specials)
        assert "int __stdcall thread_proc(void* param)" in content
        assert "extern int __cdecl ServerMainThread(void*);" in content
        assert "char g_player_slot_0[0x264264] = {0};" in content
        assert "unsigned char g_bss_tail[0x1269f30] = {0};" in content

    def test_raw_bss_arrays_reject_truncated_float_and_bool(self) -> None:
        # File loads refuse these via _is_count; a raw specials mapping must
        # not emit a truncated array (12.9 -> 0xc) or invent size 1 from True.
        content = generate_stubs(
            [],
            {},
            specials={"bss_arrays": [["g_trunc", 12.9], ["g_bool", True], ["g_ok", 0x10]]},
        )
        assert "g_trunc" not in content
        assert "g_bool" not in content
        assert "char g_ok[0x10] = {0};" in content

    def test_footer_appended(self) -> None:
        content = generate_stubs([], {}, footer="/* marker */\nint _fltused = 0;")
        assert content.rstrip("\n").endswith("int _fltused = 0;")

    def test_called_symbol_without_decl_is_function(self) -> None:
        content = generate_stubs(["_mystery_hook"], {}, called={"_mystery_hook"})
        assert "int __cdecl mystery_hook(void)" in content
        assert "int mystery_hook = 0;" not in content

    def test_info_found_under_decorated_spelling(self) -> None:
        externs = {
            "_crt_locked_call4a": {
                "name": "_crt_locked_call4a",
                "type": "int",
                "is_func": True,
                "calling_conv": "__cdecl",
                "params": "(void*, int, int, void*)",
                "full_decl": "int __cdecl _crt_locked_call4a(void*, int, int, void*)",
                "is_array": False,
                "array_size": None,
            }
        }
        content = generate_stubs(["_crt_locked_call4a"], externs)
        assert "int __cdecl crt_locked_call4a(void* a, int b, int c, void* d)" in content

    def test_import_slot_is_omitted_and_winmain_is_stdcall(self) -> None:
        content = generate_stubs(
            ["__imp__WSAStartup@8", "_WinMain@16", "_g_counter", "_nop@0"],
            {
                "g_counter": {
                    "name": "g_counter",
                    "type": "int",
                    "is_func": False,
                    "calling_conv": None,
                    "params": None,
                    "full_decl": "extern int g_counter;",
                    "is_array": False,
                    "array_size": None,
                }
            },
        )
        assert "WSAStartup" not in content
        assert "_imp_" not in content
        assert "int g_counter = 0;" in content
        assert "int __stdcall WinMain(int a, int b, int c, int d)" in content
        assert "int __stdcall nop(void)" in content

    def test_stdcall_decoration_beats_cdecl_and_a_different_slot_count(self) -> None:
        cdecl = parse_extern_decl("extern int __cdecl thread_proc(int);")
        assert cdecl is not None
        content = generate_stubs(["_thread_proc@4"], {"thread_proc": cdecl})
        assert "int __stdcall thread_proc(int a)" in content
        assert "__cdecl thread_proc" not in content
        wide = parse_extern_decl("extern int __stdcall thread_proc(int, int);")
        assert wide is not None
        content = generate_stubs(["_thread_proc@4"], {"thread_proc": wide})
        assert "int __stdcall thread_proc(int a)\n" in content
        doubled = parse_extern_decl("extern int WINAPI foo(double);")
        assert doubled is not None
        content = generate_stubs(["_foo@8"], {"foo": doubled})
        assert "int __stdcall foo(int a, int b)" in content
        assert "double" not in content

    def test_matching_stdcall_extern_is_kept(self) -> None:
        info = parse_extern_decl("extern void CALLBACK tick(void*);")
        assert info is not None
        content = generate_stubs(["_tick@4"], {"tick": info})
        assert "void CALLBACK tick(void* a)" in content
        assert "int __stdcall tick" not in content

    def test_stdcall_spelling_wins_when_the_c_name_collides(self) -> None:
        content = generate_stubs(["_thread_proc", "_thread_proc@4"], {})
        assert "int __stdcall thread_proc(int a)" in content
        assert "int thread_proc = 0;" not in content
        assert "int __cdecl thread_proc" not in content

    def test_fastcall_decoration_beats_wrong_cdecl_declaration(self) -> None:
        info = parse_extern_decl("extern int hook(int);")
        content = generate_stubs({"@hook@12", "@empty@0"}, {"hook": info})
        assert "int __fastcall hook(int a, int b, int c)" in content
        assert "int __fastcall empty(void)" in content
        assert "__cdecl hook" not in content
        assert "__stdcall hook" not in content
        assert "__fastcall" not in generate_stubs({"@hook@3"}, {})

    def test_cdecl_symbol_beats_a_fastcall_declaration(self) -> None:
        info = parse_extern_decl("extern int __fastcall hook(int, int);")
        content = generate_stubs({"_hook"}, {"hook": info})
        assert "int __cdecl hook(int a, int b)" in content
        assert "__fastcall" not in content

    def test_conflicting_fastcall_signatures_require_separate_units(self) -> None:
        for symbols in ({"@hook@4", "@hook@8"}, {"_hook", "@hook@8"}):
            with pytest.raises(ValueError, match="separate stub translation units"):
                generate_stubs(symbols, {})

    def test_matching_fastcall_declaration_is_kept(self) -> None:
        info = parse_extern_decl("extern void* __fastcall hook(void*, int, char*);")
        content = generate_stubs({"@hook@12"}, {"hook": info})
        assert "void* __fastcall hook(void* a, int b, char* c)" in content
        assert "int __fastcall hook" not in content

    def test_odd_byte_suffix_is_not_stdcall(self) -> None:
        content = generate_stubs(["_foo@3"], {})
        assert "__stdcall" not in content
        assert "int foo = 0;" in content

    def test_guess_functions_by_name(self) -> None:
        content = generate_stubs(["_free_node", "_mystery_global"], {})
        assert "int __cdecl free_node(void)" in content
        assert "int mystery_global = 0;" in content

    def test_double_underscore_does_not_take_another_globals_type(self) -> None:
        """``__foo`` is ``_foo``, not the cdecl global ``foo``.

        After demangle, ``lstrip("_")`` looked ``_foo`` up as ``foo`` and
        copied that global's type. A cdecl ``_bar`` still uses ``bar``.
        """
        content = generate_stubs(
            ["__foo", "_bar"],
            {
                "foo": {
                    "name": "foo",
                    "type": "char",
                    "is_func": False,
                    "calling_conv": None,
                    "params": "",
                    "full_decl": "char foo",
                    "is_array": False,
                    "array_size": None,
                },
                "bar": {
                    "name": "bar",
                    "type": "short",
                    "is_func": False,
                    "calling_conv": None,
                    "params": "",
                    "full_decl": "short bar",
                    "is_array": False,
                    "array_size": None,
                },
            },
        )
        assert "int _foo = 0;" in content
        assert "char _foo" not in content
        assert "short bar = 0;" in content


class TestReadOnlyDataRows:
    """A reference ``.rdata`` row must not land in ``.data``.

    The generator used to emit every global as a writable zero-initialized
    definition, so a symbol whose native storage is read-only shortened the
    linked image's ``.rdata``.
    """

    def _global(
        self,
        name: str,
        type_text: str,
        *,
        is_array: bool = False,
        array_size: str | None = None,
    ) -> dict:
        return {
            "name": name,
            "type": type_text,
            "is_func": False,
            "calling_conv": None,
            "params": None,
            "full_decl": f"extern {type_text} {name};",
            "is_array": is_array,
            "array_size": array_size,
        }

    def test_rdata_row_emits_const(self) -> None:
        content = generate_stubs(
            ["_flt_0_3"],
            {"flt_0_3": self._global("flt_0_3", "float")},
            const_symbols={"flt_0_3"},
        )
        assert "const float flt_0_3 = 0;" in content

    def test_data_row_keeps_its_writable_definition(self) -> None:
        content = generate_stubs(["_g_counter"], {"g_counter": self._global("g_counter", "int")})
        assert "int g_counter = 0;" in content
        assert "const int g_counter" not in content

    def test_const_qualifies_the_pointer_object_not_the_pointee(self) -> None:
        content = generate_stubs(
            ["_g_ptr"],
            {"g_ptr": self._global("g_ptr", "int *")},
            const_symbols={"g_ptr"},
        )
        assert "int * const g_ptr = 0;" in content
        assert "const int * g_ptr" not in content

    def test_const_array_keeps_its_initializer(self) -> None:
        content = generate_stubs(
            ["_flt_3"],
            {"flt_3": self._global("flt_3", "float", is_array=True, array_size="3")},
            const_symbols={"flt_3"},
        )
        assert "const float flt_3[3] = {0};" in content

    def test_rdata_pointer_array_qualifies_each_pointer(self) -> None:
        """An ``.rdata`` array of pointers is const per element, not per pointee.

        MSVC6 places ``int * const table[8]`` in ``.rdata``; ``const int *``
        would qualify the pointees and leave the array itself writable.
        """
        content = generate_stubs(
            ["_table"],
            {"table": self._global("table", "int *", is_array=True, array_size="8")},
            const_symbols={"table"},
        )
        assert "int * const table[8] = {0};" in content
        assert "const int * table" not in content

    def test_declared_const_object_is_read_only_without_a_row(self) -> None:
        externs = {"flt_pi": self._global("flt_pi", "const float")}
        assert declares_const_object("const float")
        assert not declares_const_object("const char*")
        assert const_object_type("int*") == "int* const"
        content = generate_stubs(["_flt_pi"], externs)
        assert "const float flt_pi = 0;" in content

    def test_pointer_element_store_is_not_an_object_write(self, tmp_path: Path) -> None:
        _write_src(tmp_path, "extern int *g_ptr;\nvoid f(void)\n{\n\tg_ptr[0] = 1;\n}\n")
        info = collect_extern_info(tmp_path / "src")
        assert collect_written_symbols(tmp_path / "src", info) == set()

    def test_unary_deref_store_is_not_an_object_write(self, tmp_path: Path) -> None:
        """``*p = x`` writes the pointee, so a read-only pointer stays const."""
        _write_src(tmp_path, "extern int *g_ptr;\nvoid f(void)\n{\n\t*g_ptr = 1;\n}\n")
        info = collect_extern_info(tmp_path / "src")
        assert collect_written_symbols(tmp_path / "src", info) == set()

    def test_deref_store_through_an_array_writes_the_array(self, tmp_path: Path) -> None:
        """``*table = x`` stores at element 0, so the array object is writable."""
        _write_src(tmp_path, "extern int *table[2];\nvoid f(void)\n{\n\t*table = 0;\n}\n")
        info = collect_extern_info(tmp_path / "src")
        assert "table" in collect_written_symbols(tmp_path / "src", info)

    def test_direct_store_keeps_the_object_writable(self, tmp_path: Path) -> None:
        _write_src(tmp_path, "extern int g_counter;\nvoid f(void)\n{\n\tg_counter = 1;\n}\n")
        info = collect_extern_info(tmp_path / "src")
        assert "g_counter" in collect_written_symbols(tmp_path / "src", info)

    def test_module_scope_resolves_conflicting_target_rows(self, tmp_path: Path) -> None:
        from rebrew.metadata.data import record_data_rows

        record_data_rows(
            tmp_path,
            [
                {
                    "module": "GOLDTL",
                    "va": 0x662000,
                    "identity": {"name": "g_shared", "kind": "GLOBAL"},
                    "fill": {"section": ".rdata", "size": 4, "type": "int"},
                },
                {
                    "module": "GOLD",
                    "va": 0x5EB000,
                    "identity": {"name": "g_shared", "kind": "GLOBAL"},
                    "fill": {"section": ".data", "size": 4, "type": "int"},
                },
            ],
        )
        assert collect_rdata_symbols(tmp_path) == set()
        assert collect_rdata_symbols(tmp_path, "GOLDTL") == {"g_shared"}

    def test_reference_ranges_decide_the_native_section(self, tmp_path: Path) -> None:
        """The row VA, not its stored section, decides read-only placement.

        A row declared ``.data`` whose VA lies in the reference ``.rdata`` is
        the bug this fixes, and the reverse must stay writable.
        """
        from rebrew.metadata.data import record_data_rows

        record_data_rows(
            tmp_path,
            [
                {
                    "module": "GOLDTL",
                    "va": 0x662000,
                    "identity": {"name": "g_ro", "kind": "GLOBAL"},
                    "fill": {"section": ".data", "size": 4, "type": "int"},
                },
                {
                    "module": "GOLDTL",
                    "va": 0x6B6000,
                    "identity": {"name": "g_rw", "kind": "GLOBAL"},
                    "fill": {"section": ".rdata", "size": 4, "type": "int"},
                },
            ],
        )
        ranges = [(0x6B6000, 0x6B7000, ".data"), (0x662000, 0x663000, ".rdata")]
        assert native_section(0x662000, ranges) == ".rdata"
        assert collect_rdata_symbols(tmp_path, "GOLDTL", ranges) == {"g_ro"}


class TestLibraryFilter:
    def test_skips_library_symbols(self, tmp_path: Path) -> None:
        csv = tmp_path / "funcs.csv"
        csv.write_text("a|_malloc|malloc|library|0\nb|_myfn|myfn|game|1\n", encoding="utf-8")
        libs = load_library_symbols(csv)
        assert libs == {"_malloc", "malloc"}


class TestCli:
    def test_default_generators_keep_their_artifacts_separate(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:

        from rebrew.buildsys.gen_link_stubs import app as link_stubs_app
        from rebrew.metadata.data import record_data_rows

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        record_data_rows(
            tmp_path,
            [
                {
                    "module": "SERVER",
                    "va": 0x1000,
                    "identity": {"name": "g_data", "kind": "GLOBAL"},
                    "fill": {"section": ".data", "size": 4, "type": "int"},
                }
            ],
        )
        runner = CliRunner()
        linked = runner.invoke(link_stubs_app, ["--json"])
        assert linked.exit_code == 0, linked.output
        link_path = tmp_path / "src" / "link_stubs.c"
        assert cli_payload(linked)["output"] == str(link_path)
        before_link = link_path.read_bytes(), link_path.stat().st_mtime_ns

        generated = runner.invoke(gen_stubs.app, ["--json"], input=LNK_OUTPUT)
        assert generated.exit_code == 0, generated.output
        symbol_path = tmp_path / "src" / "symbol_stubs.c"
        assert cli_payload(generated)["output"] == str(symbol_path)
        assert "int g_counter = 0;" in symbol_path.read_text()
        assert (link_path.read_bytes(), link_path.stat().st_mtime_ns) == before_link
        before_symbol = symbol_path.read_bytes(), symbol_path.stat().st_mtime_ns

        regenerated = runner.invoke(link_stubs_app, ["--json"])
        assert regenerated.exit_code == 0, regenerated.output
        assert (symbol_path.read_bytes(), symbol_path.stat().st_mtime_ns) == before_symbol

    def test_header_function_pointer_called_from_source_is_data(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A pointer declared only in a header was stubbed as a function because it is called."""
        monkeypatch.chdir(tmp_path)
        p = _write_src(tmp_path, '#include "externs.h"\nvoid f(void) { g_hook(); }\n')
        (p.parent / "externs.h").write_text(
            "extern void (__stdcall *g_hook)(void);\n", encoding="utf-8"
        )
        result = CliRunner().invoke(
            gen_stubs.app,
            ["--dry-run", "--json"],
            input="a.obj : error LNK2001: unresolved external symbol _g_hook\n",
        )
        assert result.exit_code == 0, result.output
        generated = cli_payload(result)["generated"]
        assert "g_hook(void)\n{" not in generated
        assert "g_hook = 0;" in generated

    def test_stdin_dry_run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        result = CliRunner().invoke(app, ["--dry-run"], input=LNK_OUTPUT)
        assert result.exit_code == 0
        assert "int g_counter = 0;" in result.output
        assert "int __cdecl write_log(char* a)" in result.output

    def test_log_file_writes_out(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        log = tmp_path / "build.log"
        log.write_text(LNK_OUTPUT, encoding="utf-8")
        out = tmp_path / "stubs.c"
        result = CliRunner().invoke(app, ["--log", str(log), "--output", str(out)])
        assert result.exit_code == 0
        assert "int g_counter = 0;" in out.read_text(encoding="utf-8")
        assert "int __cdecl write_log(char* a)" in out.read_text(encoding="utf-8")

    def test_tlink32_log_writes_out(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        """Borland TLINK32 reports ``Error: Unresolved external '<sym>'`` lines."""
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        log = tmp_path / "build.log"
        log.write_text(
            "Turbo Link  Version 1.6.71.0 Copyright (c) 1993,1996 Borland International\n"
            "Error: Unresolved external '_g_counter' referenced from module a.c\n"
            "Error: Unresolved external '_write_log' referenced from module a.c\n",
            encoding="utf-8",
        )
        out = tmp_path / "stubs.c"
        result = CliRunner().invoke(app, ["--log", str(log), "--output", str(out)])
        assert result.exit_code == 0, result.output
        assert "int g_counter = 0;" in out.read_text(encoding="utf-8")
        assert "int __cdecl write_log(char* a)" in out.read_text(encoding="utf-8")

    def test_rdata_row_regenerates_a_const_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A row in reference ``.rdata`` must generate a read-only definition.

        Before the fix every global got ``int name = 0;``, which MSVC6 placed
        in ``.data`` and which shortened the linked image's ``.rdata``. A
        caller store keeps the object writable.
        """
        from rebrew.buildsys.gen_stubs import app
        from rebrew.metadata.data import record_data_rows

        monkeypatch.chdir(tmp_path)
        _write_src(
            tmp_path,
            "extern int g_ro;\nextern int g_rw;\nextern int g_written;\n"
            "void touch(void)\n{\n\tg_written = 1;\n}\n",
        )
        record_data_rows(
            tmp_path,
            [
                {
                    "module": "GOLDTL",
                    "va": 0x662000,
                    "identity": {"name": "g_ro", "kind": "GLOBAL"},
                    "fill": {"section": ".rdata", "size": 4, "type": "int"},
                },
                {
                    "module": "GOLDTL",
                    "va": 0x6B6000,
                    "identity": {"name": "g_rw", "kind": "GLOBAL"},
                    "fill": {"section": ".data", "size": 4, "type": "int"},
                },
                {
                    "module": "GOLDTL",
                    "va": 0x662004,
                    "identity": {"name": "g_written", "kind": "GLOBAL"},
                    "fill": {"section": ".rdata", "size": 4, "type": "int"},
                },
            ],
        )
        result = CliRunner().invoke(
            app,
            ["--json"],
            input=(
                "a.obj : error LNK2001: unresolved external symbol _g_ro\n"
                "a.obj : error LNK2001: unresolved external symbol _g_rw\n"
                "a.obj : error LNK2001: unresolved external symbol _g_written\n"
            ),
        )
        assert result.exit_code == 0, result.output
        text = (tmp_path / "src" / "symbol_stubs.c").read_text(encoding="utf-8")
        assert "const int g_ro = 0;" in text
        assert "int g_rw = 0;" in text
        assert "const int g_written" not in text
        assert "int g_written = 0;" in text

    def test_json_still_writes_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``--json`` changes encoding only; the stub TU is still written."""

        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        log = tmp_path / "build.log"
        log.write_text(LNK_OUTPUT, encoding="utf-8")
        out = tmp_path / "stubs.c"
        result = CliRunner().invoke(app, ["--log", str(log), "--output", str(out), "--json"])
        assert result.exit_code == 0, result.output
        payload = cli_payload(result)
        assert payload["written"] is True
        assert out.is_file()
        assert "int g_counter = 0;" in out.read_text(encoding="utf-8")

    def test_footer_preserves_legacy_encoding(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A non-UTF-8 --footer must not degrade to U+FFFD in the output."""
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        footer = tmp_path / "footer.c"
        # 0xA9 is not valid UTF-8 (a legacy-encoded comment note).
        footer.write_bytes("// \xa9 note\nint _fltused = 0;\n".encode("latin-1"))
        out = tmp_path / "stubs.c"
        result = CliRunner().invoke(
            app,
            ["--output", str(out), "--footer", str(footer)],
            input=LNK_OUTPUT,
        )
        assert result.exit_code == 0, result.output
        text = out.read_text(encoding="utf-8")
        assert "\ufffd" not in text
        assert "note" in text and "_fltused" in text

    def test_warns_before_dropping_existing_stub(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        out = tmp_path / "stubs.c"
        out.write_text("int __cdecl hand_carried(void)\n{\n\treturn 0;\n}\n", encoding="utf-8")
        result = CliRunner().invoke(app, ["--output", str(out)], input=LNK_OUTPUT)
        assert result.exit_code == 0, result.output
        assert "hand_carried" in result.output

    def test_warns_before_dropping_winapi_function(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``int WINAPI hand_carried(void)`` is a hand-carried definition.

        The warning only treated ``__cdecl`` and ``__stdcall`` as
        functions, so ``WINAPI`` and ``__vectorcall`` were dropped
        without a trace.
        """
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        out = tmp_path / "stubs.c"
        out.write_text(
            "int WINAPI hand_carried(void)\n{\n\treturn 0;\n}\n"
            "int __vectorcall other_carried(int a)\n{\n\treturn a;\n}\n",
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["--output", str(out)], input=LNK_OUTPUT)
        assert result.exit_code == 0, result.output
        assert "hand_carried" in result.output
        assert "other_carried" in result.output

    def test_warns_before_dropping_parenthesized_pointer_array(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``int (*table[4]) = {0}`` is a hand-carried definition.

        The parentheses hid the name, so regenerating the stub TU dropped
        it without the overwrite warning. ``char (*row)[4]`` is one
        pointer and is named too.
        """
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        out = tmp_path / "stubs.c"
        out.write_text(
            "int (*table[4]) = {0};\nchar (*row)[4] = {0};\n",
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["--output", str(out)], input=LNK_OUTPUT)
        assert result.exit_code == 0, result.output
        assert "table" in result.output
        assert "row" in result.output

    def test_warns_before_dropping_cdecl_pointer_array(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """``int (__cdecl *table[2])[3] = {0}`` is a hand-carried definition.

        ``__cdecl`` sat before the star, so the name was not a definition
        and the overwrite warning skipped it. ``(* const rows[2])[3]`` and
        ``void (__cdecl *cb)(int) = 0`` are named too.
        """
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        out = tmp_path / "stubs.c"
        out.write_text(
            "int (__cdecl *table[2])[3] = {0};\n"
            "int (* const rows[2])[3] = {0};\n"
            "void (__cdecl *cb)(int) = 0;\n",
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["--output", str(out)], input=LNK_OUTPUT)
        assert result.exit_code == 0, result.output
        assert "table" in result.output
        assert "rows" in result.output
        assert "cb" in result.output
        assert "__cdecl" not in result.output
        assert "const" not in result.output

    def test_conflicting_fastcall_is_a_clean_cli_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "")
        result = CliRunner().invoke(
            app,
            ["--dry-run", "--json"],
            input="error LNK2001: unresolved external symbol @hook@4\n"
            "error LNK2001: unresolved external symbol @hook@8\n",
        )
        assert result.exit_code == 2
        assert "separate stub translation units" in result.output
        assert "Traceback" not in result.output

    def test_no_unresolved_is_error(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(app, ["--dry-run"], input="fatal error C1083\n")
        assert result.exit_code == 2  # EXIT_ERROR
        assert "no unresolved symbols" in result.output

    def test_specials_toml(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        spec = tmp_path / "specials.toml"
        spec.write_text(
            "bss_tail_size = 0x1000\n\n"
            "[specials.thread_proc]\n"
            'decl = "extern int __cdecl ServerMainThread(void*);"\n'
            'impl = "int __stdcall thread_proc(void* p)\\n{\\n\\treturn ServerMainThread(p);\\n}"\n',
            encoding="utf-8",
        )
        result = CliRunner().invoke(app, ["--dry-run", "--specials", str(spec)], input=LNK_OUTPUT)
        assert result.exit_code == 0
        assert "int __stdcall thread_proc(void* p)" in result.output
        assert "unsigned char g_bss_tail[0x1000] = {0};" in result.output

    @pytest.mark.parametrize(
        ("toml", "problem"),
        [
            pytest.param("bss_tail_size = [1]\n", "bss_tail_size must be", id="tail"),
            pytest.param("bss_tail_size = -1\n", "bss_tail_size must be", id="negative-tail"),
            pytest.param("bss_arrays = 5\n", "bss_arrays must be", id="arrays"),
            pytest.param("bss_arrays = [1]\n", "bss_arrays[0] must be", id="array-row"),
            pytest.param('bss_arrays = [["g", "x"]]\n', "bss_arrays[0] must be", id="array-size"),
            pytest.param("specials = 5\n", "specials must be a table", id="specials"),
            pytest.param("[specials]\nfoo = 5\n", "specials.foo must be a table", id="special"),
            pytest.param("[specials.foo]\nimpl = 5\n", "specials.foo.impl must be", id="impl"),
            pytest.param('[specials.foo]\ndecl = "x"\n', "specials.foo.impl must be", id="no-impl"),
            pytest.param(
                "keep_stub_exceptions = 5\n", "keep_stub_exceptions must be", id="exceptions"
            ),
            pytest.param("reviewed = 2024-01-01\n", "unknown key", id="unknown-date"),
        ],
    )
    def test_malformed_specials_is_an_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, toml: str, problem: str
    ) -> None:
        """``--specials`` is a user file: each wrongly typed field is named,
        instead of escaping ``generate_stubs`` as TypeError or AttributeError."""
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        spec = tmp_path / "specials.toml"
        spec.write_text(toml, encoding="utf-8")
        result = CliRunner().invoke(
            app, ["--dry-run", "--json", "--specials", str(spec)], input=LNK_OUTPUT
        )
        assert result.exit_code == 2, result.exception
        error = cli_payload(result)["error"]
        assert redact_log_personal_data(str(spec)) in error
        assert problem in error

    def test_dry_run_rejects_a_mutating_build_before_it_runs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys import gen_stubs
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)

        def _unexpected(*_args: object, **_kwargs: object) -> None:
            pytest.fail("a dry-run started a build")

        monkeypatch.setattr(gen_stubs, "_run_build", _unexpected)
        result = CliRunner().invoke(
            app,
            ["--dry-run", "--build-cmd", "build", "--json"],
        )

        assert result.exit_code == 2, result.output
        error = cli_payload(result)["error"]
        assert "--dry-run" in error and "--build-cmd" in error
        assert "--log" in error

    def test_cmake_stub_var_patched_and_restored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        cmake = tmp_path / "CMakeLists.txt"
        cmake.write_text(
            'set(LINK_STUBS "${PROJECT_SOURCE_DIR}/src/link_stubs.c")\n'
            "add_library(x SHARED ${SOURCES} ${LINK_STUBS})\n",
            encoding="utf-8",
        )
        # Argv-only build helper: proves the stub var was blanked without shell.
        helper = tmp_path / "_gen_stubs_build.py"
        helper.write_text(
            "from pathlib import Path\n"
            "text = Path('CMakeLists.txt').read_text(encoding='utf-8')\n"
            "print(\n"
            "    'error LNK2019: unresolved external symbol _g_counter'\n"
            "    if 'set(LINK_STUBS \"\")' in text\n"
            "    else 'clean'\n"
            ")\n",
            encoding="utf-8",
        )
        build_cmd = f"{sys.executable} {helper.name}"
        out = tmp_path / "stubs.c"
        result = CliRunner().invoke(
            app,
            [
                "--build-cmd",
                build_cmd,
                "--cmake-stub-var",
                "LINK_STUBS",
                "--output",
                str(out),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "int g_counter = 0;" in out.read_text(encoding="utf-8")
        # CMakeLists restored byte-exact.
        restored = cmake.read_text(encoding="utf-8")
        assert 'set(LINK_STUBS "${PROJECT_SOURCE_DIR}/src/link_stubs.c")' in restored

    def test_exclude_file_renamed_and_restored(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        stub = tmp_path / "link_stubs.c"
        stub.write_text("int something = 1;\n", encoding="utf-8")
        helper = tmp_path / "_gen_stubs_build.py"
        helper.write_text(
            "from pathlib import Path\n"
            "print(\n"
            "    'error LNK2019: unresolved external symbol _g_counter'\n"
            "    if not Path('link_stubs.c').exists()\n"
            "    else 'clean'\n"
            ")\n",
            encoding="utf-8",
        )
        build_cmd = f"{sys.executable} {helper.name}"
        out = tmp_path / "stubs.c"
        result = CliRunner().invoke(
            app,
            [
                "--build-cmd",
                build_cmd,
                "--exclude-file",
                str(stub),
                "--output",
                str(out),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "int g_counter = 0;" in out.read_text(encoding="utf-8")
        assert stub.read_text(encoding="utf-8") == "int something = 1;\n"

    def test_rerun_after_killed_build_restores_tree(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A run killed mid-build leaves CMakeLists blanked and the TU at .c.off;
        the next run must put both back instead of failing or losing them."""
        from rebrew.buildsys.gen_stubs import app

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\nextern int __cdecl write_log(char*);\n")
        original = (
            'set(LINK_STUBS "${PROJECT_SOURCE_DIR}/link_stubs.c")\n'
            "add_library(x SHARED ${SOURCES} ${LINK_STUBS})\n"
        )
        cmake = tmp_path / "CMakeLists.txt"
        cmake.write_text(original.replace("${PROJECT_SOURCE_DIR}/link_stubs.c", ""), "utf-8")
        (tmp_path / "CMakeLists.txt.gen-stubs.orig").write_text(original, encoding="utf-8")
        stub = tmp_path / "link_stubs.c"
        (tmp_path / "link_stubs.c.off").write_text("int something = 1;\n", encoding="utf-8")
        helper = tmp_path / "_gen_stubs_build.py"
        helper.write_text(
            "from pathlib import Path\n"
            "text = Path('CMakeLists.txt').read_text(encoding='utf-8')\n"
            "print(\n"
            "    'error LNK2019: unresolved external symbol _g_counter'\n"
            "    if 'set(LINK_STUBS \"\")' in text and not Path('link_stubs.c').exists()\n"
            "    else 'clean'\n"
            ")\n",
            encoding="utf-8",
        )
        args = [
            "--build-cmd",
            f"{sys.executable} {helper.name}",
            "--cmake-stub-var",
            "LINK_STUBS",
            "--exclude-file",
            str(stub),
            "--output",
            str(tmp_path / "stubs.c"),
        ]
        for _ in range(2):
            result = CliRunner().invoke(app, args)
            assert result.exit_code == 0, result.output
            assert "int g_counter = 0;" in (tmp_path / "stubs.c").read_text(encoding="utf-8")
            assert cmake.read_text(encoding="utf-8") == original
            assert stub.read_text(encoding="utf-8") == "int something = 1;\n"
            assert not (tmp_path / "CMakeLists.txt.gen-stubs.orig").exists()
            assert not (tmp_path / "link_stubs.c.off").exists()


class TestUnsafeSymbolFilter:
    """Non-identifier names (from linker output / the binary's symbol tables)
    must never be emitted verbatim into generated C."""

    def test_non_ident_skipped(self) -> None:
        content = generate_stubs(["_good_func", "evil;int injected=1;", "?mangled@x@@YAXXZ"], {})
        assert "int good_func = 0;" in content
        assert "injected" not in content
        assert "mangled" not in content

    def test_ident_names_still_emitted(self) -> None:
        content = generate_stubs(["_write_log", "_thread_proc@4"], {})
        assert "int __cdecl write_log(void)" in content
        assert "int __stdcall thread_proc(int a)" in content
        assert "int thread_proc = 0;" not in content


class TestHexArrayBound:
    def test_hex_array_size_preserved(self) -> None:
        """`[0x400]` used to collapse to array_size "1": the stub then claimed a
        single byte and every following .data symbol was placed too early."""
        info = parse_extern_decl("extern unsigned char g_table[0x400];")
        assert info["is_array"] is True
        assert int(info["array_size"], 0) == 1024

    def test_every_dimension_and_octal_bound(self) -> None:
        multi = parse_extern_decl("extern unsigned short tbl[2][4];")
        assert multi is not None
        assert int(multi["array_size"], 0) == 8
        octal = parse_extern_decl("extern char pad[010];")
        assert octal is not None
        assert int(octal["array_size"], 0) == 8

    def test_constant_expression_bound_is_the_element_count(self) -> None:
        """``[0x300 * 0x21c]`` is a constant. Collapsing it to 1 places every
        later .data symbol too early. A name stays one element."""
        info = parse_extern_decl("extern unsigned char g_map[0x300 * 0x21c];")
        assert info is not None
        assert int(info["array_size"], 0) == 0x300 * 0x21C
        rows = parse_extern_decl("extern unsigned short g_rows[(2 + 1) * 4][2];")
        assert rows is not None
        assert int(rows["array_size"], 0) == 24
        named = parse_extern_decl("extern int g_named[N];")
        assert named is not None
        assert named["array_size"] == "1"

    def test_sizeof_bound_is_an_array(self) -> None:
        """``g[sizeof(int)]`` is an array of 4, not a function named ``sizeof``.

        A nested ``wchar_t[3]`` is 6 elements. ``sizeof(L"hi")`` is 6.
        """
        info = parse_extern_decl("extern char g[sizeof(int)];")
        assert info is not None
        assert info["name"] == "g"
        assert info["is_array"] is True
        assert int(info["array_size"], 0) == 4
        nested = parse_extern_decl("extern char g[sizeof(wchar_t[3])];")
        assert nested is not None
        assert nested["name"] == "g"
        assert int(nested["array_size"], 0) == 6
        wide = parse_extern_decl('extern char g[sizeof(L"hi")];')
        assert wide is not None
        assert wide["name"] == "g"
        assert int(wide["array_size"], 0) == 6


def test_parenthesized_pointer_array_stub_is_valid_c() -> None:
    """``extern int (*table[4]);`` is four pointers, and the stub must compile.

    The opening parenthesis stayed in the type, so the stub was
    ``int (* table[4] = {0};``. ``(name[N])`` is the same array without
    a star. A pointer to an array is not this form.
    """
    info = parse_extern_decl("extern int (*table[4]);")
    assert info is not None
    assert info["name"] == "table"
    assert info["is_func"] is False
    assert info["is_array"] is True
    assert int(info["array_size"], 0) == 4
    content = generate_stubs(["table"], {"table": info})
    assert "int * table[4] = {0};" in content

    ptrs = parse_extern_decl("extern char (**ptrs[2]);")
    assert ptrs is not None
    assert int(ptrs["array_size"], 0) == 2
    assert "char ** ptrs[2] = {0};" in generate_stubs(["ptrs"], {"ptrs": ptrs})

    plain = parse_extern_decl("extern int (table[4]);")
    assert plain is not None
    assert plain["is_array"] is True
    assert int(plain["array_size"], 0) == 4
    assert "int table[4] = {0};" in generate_stubs(["table"], {"table": plain})

    handlers = parse_extern_decl("extern int (__cdecl *handlers[4])(int);")
    assert handlers is not None
    assert handlers["is_func"] is False
    assert int(handlers["array_size"], 0) == 4
    assert "int * handlers[4] = {0};" in generate_stubs(["handlers"], {"handlers": handlers})

    rows = parse_extern_decl("extern unsigned char (*rows[2][3]);")
    assert rows is not None
    assert int(rows["array_size"], 0) == 6
    assert "unsigned char * rows[6] = {0};" in generate_stubs(["rows"], {"rows": rows})

    assert parse_extern_decl("extern char (*row)[4];") is None
    bare = parse_extern_decl("extern int *table[4];")
    assert bare is not None
    assert "int * table[4] = {0};" in generate_stubs(["table"], {"table": bare})


def test_array_of_pointers_to_array_stub_counts_the_pointers() -> None:
    """``extern int (*table[2])[3];`` is two pointers, and the stub must compile.

    The brackets after the closing parenthesis are the pointee. The array
    matcher kept the opening parenthesis, so the stub was
    ``int (* table[2] = {0};``. ``extern char (*row)[4];`` stays one pointer.
    """
    info = parse_extern_decl("extern int (*table[2])[3];")
    assert info is not None
    assert info["name"] == "table"
    assert info["is_func"] is False
    assert info["is_array"] is True
    assert int(info["array_size"], 0) == 2
    content = generate_stubs(["table"], {"table": info})
    assert "int * table[2] = {0};" in content

    rows = parse_extern_decl("extern char (**rows[2])[4];")
    assert rows is not None
    assert rows["is_array"] is True
    assert int(rows["array_size"], 0) == 2
    assert "char ** rows[2] = {0};" in generate_stubs(["rows"], {"rows": rows})

    grid = parse_extern_decl("extern int (*grid[2][3])[4];")
    assert grid is not None
    assert int(grid["array_size"], 0) == 6
    assert "int * grid[6] = {0};" in generate_stubs(["grid"], {"grid": grid})

    assert parse_extern_decl("extern char (*row)[4];") is None


def test_const_pointer_array_stub_counts_the_pointers() -> None:
    """``extern int (* const table[2])[3]`` is two pointers, and the stub must compile.

    ``const`` sat between the star and the name, so the type kept the
    opening parenthesis and the stub was ``int (* const table[2] = {0};``.
    ``WINAPI`` before the star did the same. A pointer to an array stays
    unstubbed.
    """
    info = parse_extern_decl("extern int (* const table[2])[3];")
    assert info is not None
    assert info["name"] == "table"
    assert info["is_func"] is False
    assert info["is_array"] is True
    assert int(info["array_size"], 0) == 2
    content = generate_stubs(["table"], {"table": info})
    assert "int * const table[2] = {0};" in content

    volatile = parse_extern_decl("extern int (* volatile rows[2])[4];")
    assert volatile is not None
    assert int(volatile["array_size"], 0) == 2
    assert "int * volatile rows[2] = {0};" in generate_stubs(["rows"], {"rows": volatile})

    cdecl = parse_extern_decl("extern int (__cdecl * const hooks[2])[3];")
    assert cdecl is not None
    assert int(cdecl["array_size"], 0) == 2
    cdecl_text = generate_stubs(["hooks"], {"hooks": cdecl})
    assert "int * const hooks[2] = {0};" in cdecl_text
    assert "__cdecl" not in cdecl_text

    calls = parse_extern_decl("extern void (* const cbs[4])(int);")
    assert calls is not None
    assert calls["is_func"] is False
    assert int(calls["array_size"], 0) == 4
    assert "void * const cbs[4] = {0};" in generate_stubs(["cbs"], {"cbs": calls})

    stars = parse_extern_decl("extern char (** const ptrs[2])[4];")
    assert stars is not None
    assert int(stars["array_size"], 0) == 2
    assert "char ** const ptrs[2] = {0};" in generate_stubs(["ptrs"], {"ptrs": stars})

    win = parse_extern_decl("extern int (WINAPI *table[2])[3];")
    assert win is not None
    assert int(win["array_size"], 0) == 2
    win_text = generate_stubs(["table"], {"table": win})
    assert "int * table[2] = {0};" in win_text
    assert "WINAPI" not in win_text

    assert parse_extern_decl("extern char (* const row)[4];") is None


# ---------------------------------------------------------------------------
# parse_extern_decl: Hypothesis fuzz on untrusted C extern lines
# ---------------------------------------------------------------------------


def _assert_extern_info_shape(info: dict) -> None:
    assert set(info) == {
        "name",
        "type",
        "is_func",
        "calling_conv",
        "params",
        "full_decl",
        "is_array",
        "array_size",
    }
    assert isinstance(info["name"], str) and is_safe_c_ident(info["name"]), info
    assert isinstance(info["type"], str), info
    assert isinstance(info["is_func"], bool), info
    assert isinstance(info["is_array"], bool), info
    assert info["calling_conv"] is None or isinstance(info["calling_conv"], str), info
    assert info["params"] is None or (
        isinstance(info["params"], str) and info["params"].startswith("(")
    ), info
    assert info["array_size"] is None or (
        isinstance(info["array_size"], str) and int(info["array_size"], 0) >= 0
    ), info
    # The two shapes are exclusive: a function carries params and no array
    # bound; a variable carries no params, and an array bound iff is_array.
    # A parser that stamped both (or neither) would paste a broken stub.
    if info["is_func"]:
        assert info["params"] is not None and info["array_size"] is None, info
        assert info["is_array"] is False, info
    else:
        assert info["params"] is None and info["calling_conv"] is None, info
        assert (info["array_size"] is not None) is info["is_array"], info
        # Scalar variables need a real type; only implicit-int functions
        # (``extern __stdcall f(...)``) may carry an empty one.
        assert info["type"] and any(ch.isalnum() for ch in info["type"]), info


def test_parse_extern_decl_random_text_no_crash() -> None:
    """Malformed / non-UTF-ideal C text must not raise; accepted rows keep shape."""
    from hypothesis import given, settings
    from hypothesis import strategies as st

    @settings(max_examples=200, deadline=None)
    @given(st.text(max_size=200))
    def _probe(text: str) -> None:
        info = parse_extern_decl(text)
        if info is not None:
            _assert_extern_info_shape(info)

    _probe()


def test_parse_extern_decl_structured_no_crash() -> None:
    """Near-real ``extern …`` lines: calling-conv / array / scalar shapes."""
    from hypothesis import given, settings
    from hypothesis import strategies as st

    ident = st.from_regex(r"[A-Za-z_][A-Za-z0-9_]{0,16}", fullmatch=True)
    ctype = st.sampled_from(
        ["int", "void", "char", "unsigned int", "unsigned char", "short", "float"]
    )
    cc = st.sampled_from(["__cdecl", "__stdcall", ""])
    params = st.sampled_from(["()", "(void)", "(int)", "(int, char*)", "(unsigned int)"])
    arr = st.one_of(
        st.just(""),
        # ASCII digits only: `\d` in a from_regex pattern also matches
        # Unicode decimal digits (e.g. U+0660), which tree-sitter rejects,
        # so asserting `info is not None` for those would be a false failure.
        st.from_regex(r"\[(?:0[xX][0-9a-fA-F]{1,4}|[0-9]{1,4})\]", fullmatch=True),
    )

    accepted = 0

    @settings(max_examples=150, deadline=None)
    @given(ctype, cc, ident, params, arr)
    def _probe(ret: str, conv: str, name: str, par: str, bracket: str) -> None:
        nonlocal accepted
        if bracket:
            decl = f"extern {ret} {name}{bracket};"
        elif conv:
            decl = f"extern {ret} {conv} {name}{par};"
        else:
            decl = f"extern {ret} {name}{par};"
        info = parse_extern_decl(decl)
        # Structured decls are valid by construction: parse_extern_decl
        # returning None for every shape (regex break, wrong entry point)
        # must fail here, not skip the shape/name checks vacuously.
        assert info is not None, decl
        accepted += 1
        _assert_extern_info_shape(info)
        assert info["name"] == name
        assert info["full_decl"] == decl
        assert info["type"] == ret, (decl, info)
        if bracket:
            assert info["is_func"] is False and info["is_array"] is True, (decl, info)
            size_text = bracket[1:-1]
            # `_array_size_text` folds a non-positive bound to "1" (whole
            # declarator), so [0]/[0x0] read as "1", not "0"; a positive
            # bound folds via C integer literals (leading-zero is octal).
            from rebrew.c_syntax.parser import parse_c_integer_literal

            bound = parse_c_integer_literal(size_text)
            assert info["array_size"] == (str(bound) if bound > 0 else "1"), (decl, info)
        else:
            assert info["is_func"] is True and info["is_array"] is False, (decl, info)
            assert info["params"] == par, (decl, info)
            assert info["calling_conv"] == (conv or None), (decl, info)

    _probe()
    # The guarded asserts never run if parse_extern_decl regresses to
    # always-None. Only non-ASCII digits in `[...]` are legitimate rejections
    # (``\d`` matches e.g. Devanagari, ~15% of draws); the floor sits well above.
    assert accepted >= 100, f"only {accepted}/150 near-real decls accepted"


class TestStrippedSourceMemo:
    """The stripped-source memo is bounded by retained characters.

    The key carries the source text, so an entry-count bound let one walk pin
    every source it stripped (plus the stripped copy) for the process lifetime;
    a gen-stubs run over a large tree, or one process touching several trees,
    grew with the number of files seen rather than with a fixed budget.
    """

    def test_an_edit_re_strips(self, tmp_path: Path) -> None:
        gen_stubs.clear_stripped_source_memo()
        src = tmp_path / "a.c"
        src.write_text("/* old */\nint f(void);\n", encoding="utf-8")
        st = src.stat()
        old_text = "/* old */\nint f(void);\n"
        new_text = "/* new */\nint g(void);\n"
        before = gen_stubs._stripped_source(
            str(src), st.st_mtime_ns, st.st_size, st.st_ino, old_text
        )
        after = gen_stubs._stripped_source(
            str(src), st.st_mtime_ns, st.st_size, st.st_ino, new_text
        )
        assert before == strip_comment_blocks(old_text)
        assert after == strip_comment_blocks(new_text)
        assert after != before
        gen_stubs.clear_stripped_source_memo()

    def test_retained_characters_stay_within_the_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        gen_stubs.clear_stripped_source_memo()
        monkeypatch.setattr(gen_stubs, "_STRIPPED_SOURCE_MAX_CHARS", 1024)
        text = "int f(void);\n"
        for i in range(64):
            gen_stubs._stripped_source(str(tmp_path / f"{i}.c"), i, len(text), i, text)
        assert gen_stubs._STRIPPED_SOURCE_MEMO_CHARS <= 1024
        assert len(gen_stubs._STRIPPED_SOURCE_MEMO) < 64
        gen_stubs.clear_stripped_source_memo()
        assert gen_stubs._STRIPPED_SOURCE_MEMO_CHARS == 0


class TestFactsQueryConcurrency:
    """First-use compilation of the shared tree-sitter facts queries is locked."""

    def test_facts_query_first_use_is_thread_safe(self) -> None:
        """Parallel source walks share the module-level Query singletons.

        First-use compilation must not race: two threads observing
        ``None`` would both construct a Query (GIL may release inside the
        constructor) and leave inconsistent handles.
        """
        import threading

        gen_stubs._FACTS_QUERY_WRITES = None
        gen_stubs._FACTS_QUERY_NO_WRITES = None
        results: list[object] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(16)
        lock = threading.Lock()

        def _worker(*, collect_written: bool) -> None:
            try:
                barrier.wait(timeout=30)
                compiled = gen_stubs._facts_query(collect_written)
                with lock:
                    results.append((collect_written, compiled))
            except BaseException as exc:
                with lock:
                    errors.append(exc)

        from thread_util import join_all

        threads = [
            threading.Thread(target=_worker, kwargs={"collect_written": written})
            for written in (True, False)
            for _ in range(8)
        ]
        for t in threads:
            t.start()
        join_all(threads, timeout=60)
        assert errors == []
        assert len(results) == 16
        writes = {id(q) for written, q in results if written}
        no_writes = {id(q) for written, q in results if not written}
        assert writes == {id(gen_stubs._FACTS_QUERY_WRITES)}
        assert no_writes == {id(gen_stubs._FACTS_QUERY_NO_WRITES)}
        assert writes != no_writes


def test_conditional_callable_alias_requires_reviewed_special(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.buildsys.gen_stubs import app

    monkeypatch.chdir(tmp_path)
    _write_src(
        tmp_path,
        "#ifdef REBREW_GOLD\n#define old target\n#endif\n"
        "char* __cdecl old(char*, int);\nvoid caller(void) { old(0, 1); }\n",
    )
    out = tmp_path / "out.c"
    out.write_text("preserve\n")
    link = "x.obj : error LNK2001: unresolved external symbol _target\n"
    result = CliRunner().invoke(app, ["--json", "--output", str(out)], input=link)
    assert result.exit_code == 2, result.output
    assert "conditional callable alias" in result.output and "--specials" in result.output
    assert out.read_text() == "preserve\n"

    spec = tmp_path / "specials.toml"
    spec.write_text(
        '[specials.target]\nimpl = "char* __cdecl target(char* p, int n) { return 0; }"\n'
    )
    result = CliRunner().invoke(
        app, ["--json", "--output", str(out), "--specials", str(spec)], input=link
    )
    assert result.exit_code == 0, result.output
    assert "char* __cdecl target(char* p, int n)" in out.read_text()


def test_conditional_alias_conflicting_prototypes_and_known_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.buildsys.gen_stubs import app

    monkeypatch.chdir(tmp_path)
    _write_src(
        tmp_path,
        "#ifdef ONE\n#define first target\n#endif\n"
        "#ifdef TWO\n#define second target\n#endif\n"
        "int __cdecl first(int);\nchar* __cdecl second(char*);\n"
        "void caller(void) { first(1); second(0); }\n"
        "extern int known_data;\nextern int target;\n",
    )
    link = "x.obj : error LNK2001: unresolved external symbol _target\n"
    result = CliRunner().invoke(app, ["--dry-run", "--json"], input=link)
    assert result.exit_code == 2, result.output
    assert "conditional callable alias" in result.output
    result = CliRunner().invoke(
        app,
        ["--dry-run"],
        input="x.obj : error LNK2001: unresolved external symbol _known_data\n",
    )
    assert result.exit_code == 0, result.output
    assert "int known_data = 0;" in result.output


def test_conditional_alias_handles_spaced_directive_and_non_utf8_source(tmp_path: Path) -> None:
    source = _write_src(tmp_path, "")
    source.write_bytes(
        b"/* \xff */\n#ifdef TARGET\n# define old target\n#endif\n"
        b"int old(void);\nvoid caller(void) { old(); }\n"
    )
    assert gen_stubs.collect_conditional_callable_aliases(source.parent) == {"target"}


def test_selected_data_update_is_guarded_and_preserves_other_content(tmp_path: Path) -> None:
    out = tmp_path / "stubs.c"
    out.write_text("/* café */\nint queue[1] = {0};\nint keep[2] = {0};\n", encoding="utf-8")
    spec = tmp_path / "specials.toml"
    spec.write_text('[specials.queue]\nimpl = "int queue[10] = {0};"\n', encoding="utf-8")
    args = ["--output", str(out), "--specials", str(spec), "--update-symbol", "queue", "--json"]
    runner = CliRunner()
    preview = runner.invoke(gen_stubs.app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    digest = cli_payload(preview)["digest"]
    stale = runner.invoke(gen_stubs.app, [*args, "--expected-digest", "bad"])
    assert stale.exit_code != 0
    assert "queue[1]" in out.read_text(encoding="utf-8")
    applied = runner.invoke(gen_stubs.app, [*args, "--expected-digest", digest])
    assert applied.exit_code == 0, applied.output
    assert (
        out.read_text(encoding="utf-8") == "/* café */\nint queue[10] = {0};\nint keep[2] = {0};\n"
    )
    assert runner.invoke(gen_stubs.app, [*args, "--expected-digest", digest]).exit_code != 0


def test_selected_removal_is_explicit_in_digest_bound_preview(tmp_path: Path) -> None:
    out = tmp_path / "stubs.c"
    original = "int done(void) { return 0; }\nint keep(void) { return 1; }\n"
    out.write_text(original, encoding="utf-8")
    spec = tmp_path / "specials.toml"
    spec.write_text('[specials.done]\nimpl = ""\n', encoding="utf-8")
    args = ["--output", str(out), "--specials", str(spec), "--update-symbol", "done", "--json"]
    runner = CliRunner()
    preview = runner.invoke(gen_stubs.app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    payload = cli_payload(preview)
    assert payload["changes"][0]["action"] == "remove"
    assert out.read_text(encoding="utf-8") == original
    applied = runner.invoke(gen_stubs.app, [*args, "--expected-digest", payload["digest"]])
    assert applied.exit_code == 0, applied.output
    assert "done" not in out.read_text(encoding="utf-8")
    assert "keep" in out.read_text(encoding="utf-8")


def test_selected_data_update_rejects_ambiguous_or_wrong_definitions() -> None:
    spec = {"specials": {"queue": {"impl": "int queue[10];"}}}
    with pytest.raises(ValueError, match="unambiguous"):
        gen_stubs._update_selected_stubs("int queue[1];\nint queue[2];", spec, ["queue"])
    with pytest.raises(ValueError, match="unambiguous"):
        gen_stubs._update_selected_stubs("#ifdef X\nint queue[1];\n#endif", spec, ["queue"])
    with pytest.raises(ValueError, match="define only"):
        gen_stubs._update_selected_stubs(
            "int queue[1];", {"specials": {"queue": {"impl": "int other;"}}}, ["queue"]
        )


def test_selected_data_update_rejects_extra_include() -> None:
    spec = {"specials": {"queue": {"impl": '#include "x.h"\nint queue[10];'}}}
    with pytest.raises(ValueError, match="define only"):
        gen_stubs._update_selected_stubs("int queue[1];", spec, ["queue"])


def test_selected_update_removes_only_the_requested_function() -> None:
    content = (
        "int keep[2];\nint __cdecl done(void *p) { return 0; }\nint other(void) { return 1; }\n"
    )
    spec = {"specials": {"done": {"impl": ""}}}
    result, changes = gen_stubs._update_selected_stubs(content, spec, ["done"])
    assert result == "int keep[2];\n\nint other(void) { return 1; }\n"
    assert changes[0]["symbol"] == "done"
    assert changes[0]["action"] == "remove"
    with pytest.raises(ValueError, match="unambiguous"):
        gen_stubs._update_selected_stubs(content + "int done(void) { return 2; }", spec, ["done"])
    with pytest.raises(ValueError, match="define only"):
        gen_stubs._update_selected_stubs(
            content, {"specials": {"done": {"impl": "int done;"}}}, ["done"]
        )


class TestBuildDataDefinition:
    def test_scalar(self) -> None:
        row = {"name": "g_6b7ec8", "type": "int", "size": 4, "storage_kind": "object"}
        assert gen_stubs.build_data_definition(row) == "int g_6b7ec8 = 0;"

    def test_pointer_array(self) -> None:
        row = {"name": "g_14c9320", "type": "char *[0x20]", "size": 128, "storage_kind": "object"}
        assert gen_stubs.build_data_definition(row) == "char* g_14c9320[0x20] = {0};"

    def test_char_array(self) -> None:
        row = {"name": "g_buf", "type": "unsigned char[3]", "size": 3}
        assert gen_stubs.build_data_definition(row) == "unsigned char g_buf[3] = {0};"

    def test_literal_refused(self) -> None:
        row = {"name": "g_lit", "type": "char[]", "size": 19, "storage_kind": "literal"}
        with pytest.raises(
            ValueError, match="compiler literal, linker-owned by its string use in source"
        ):
            gen_stubs.build_data_definition(row)

    def test_alias_refused(self) -> None:
        row = {"name": "g_alias", "type": "int", "size": 4, "storage_kind": "alias"}
        with pytest.raises(ValueError, match="view without a backing object definition"):
            gen_stubs.build_data_definition(row)

    def test_layout_span_refused(self) -> None:
        row = {"name": "g_span", "type": "int", "size": 4, "storage_kind": "span"}
        with pytest.raises(ValueError, match="view without a backing object definition"):
            gen_stubs.build_data_definition(row)

    def test_missing_type_refused(self) -> None:
        row = {"name": "g_missing", "type": "", "size": 4}
        with pytest.raises(ValueError, match="missing type"):
            gen_stubs.build_data_definition(row)

    def test_missing_size_refused(self) -> None:
        row = {"name": "g_missing", "type": "int", "size": 0}
        with pytest.raises(ValueError, match="missing or invalid size"):
            gen_stubs.build_data_definition(row)

    def test_inconsistent_size_refused(self) -> None:
        row = {"name": "g_bad", "type": "int", "size": 8}
        with pytest.raises(ValueError, match="does not equal type size"):
            gen_stubs.build_data_definition(row)


def test_selected_function_addition_preserves_bytes_and_requires_digest(tmp_path: Path) -> None:
    out = tmp_path / "stubs.c"
    original = b"/* \xff historical */\r\nint keep = 0;\r\n"
    out.write_bytes(original)
    spec = tmp_path / "specials.toml"
    spec.write_text(
        '[specials.missing]\nkind = "function"\nimpl = "int missing(void) { return 0; }"\n',
        encoding="utf-8",
    )
    args = ["--output", str(out), "--specials", str(spec), "--update-symbol", "missing", "--json"]
    runner = CliRunner()
    preview = runner.invoke(gen_stubs.app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    payload = cli_payload(preview)
    assert payload["changes"][0]["action"] == "add"
    assert runner.invoke(gen_stubs.app, [*args, "--expected-digest", "stale"]).exit_code != 0
    assert out.read_bytes() == original
    applied = runner.invoke(gen_stubs.app, [*args, "--expected-digest", payload["digest"]])
    assert applied.exit_code == 0, applied.output
    assert out.read_bytes() == original + b"int missing(void) { return 0; }\n"


def test_selected_data_symbol_reads_the_projects_metadata_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A project keeping its stores in the source tree is read there, not in the cwd."""
    from rebrew.metadata.data import record_data_rows

    (tmp_path / "rebrew-project.toml").write_text(
        '[project]\ndefault_target = "game.dll"\n'
        '[targets."game.dll"]\nbinary = "original/x.dll"\nreversed_dir = "src"\n',
        encoding="utf-8",
    )
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "rebrew-functions.toml").write_text("", encoding="utf-8")
    record_data_rows(
        tmp_path / "src",
        [
            {
                "module": "GOLD",
                "va": 0x1000,
                "identity": {"name": "g_data", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 4, "type": "int"},
            }
        ],
    )
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "stubs.c"
    out.write_bytes(b"int keep = 0;\n")
    args = ["--output", str(out), "--update-data-symbol", "g_data", "--json"]
    preview = CliRunner().invoke(gen_stubs.app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    digest = cli_payload(preview)["digest"]
    result = CliRunner().invoke(gen_stubs.app, [*args, "--expected-digest", digest])
    assert result.exit_code == 0, result.output
    assert out.read_bytes() == b"int keep = 0;\nint g_data = 0;\n"


def test_selected_data_symbol_dry_run_apply_and_refusals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata.data import record_data_rows, set_data_fields_batch

    monkeypatch.chdir(tmp_path)
    record_data_rows(
        tmp_path,
        [
            {
                "module": "GOLD",
                "va": 0x1000,
                "identity": {"name": "g_data", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 4, "type": "int"},
            },
            {
                "module": "GOLD",
                "va": 0x1004,
                "identity": {"name": "g_alias", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 4, "type": "int"},
            },
        ],
    )
    set_data_fields_batch(
        tmp_path, [{"module": "GOLD", "va": 0x1004, "fields": {"storage_kind": "alias"}}]
    )
    out = tmp_path / "stubs.c"
    original = b"/* \xff historical */\r\nint keep = 0;\r\n"
    out.write_bytes(original)
    args = ["--output", str(out), "--update-data-symbol", "g_data", "--json"]
    runner = CliRunner()
    preview = runner.invoke(gen_stubs.app, [*args, "--dry-run"])
    assert preview.exit_code == 0, preview.output
    payload = cli_payload(preview)
    assert payload["changes"][0]["action"] == "add"
    assert payload["changes"][0]["after"] == "int g_data = 0;"
    assert runner.invoke(gen_stubs.app, [*args, "--expected-digest", "stale"]).exit_code != 0
    assert out.read_bytes() == original
    applied = runner.invoke(gen_stubs.app, [*args, "--expected-digest", payload["digest"]])
    assert applied.exit_code == 0, applied.output
    assert out.read_bytes() == original + b"int g_data = 0;\n"
    alias = runner.invoke(
        gen_stubs.app,
        ["--output", str(out), "--update-data-symbol", "g_alias", "--json", "--dry-run"],
    )
    assert alias.exit_code != 0
    assert "view without a backing object definition" in alias.output
    # Rerun converges: the identical definition is already present, so the
    # preview is an unchanged no-op and applying it leaves bytes identical.
    rerun_preview = runner.invoke(gen_stubs.app, [*args, "--dry-run"])
    assert rerun_preview.exit_code == 0, rerun_preview.output
    rerun_payload = cli_payload(rerun_preview)
    assert rerun_payload["changes"][0]["action"] == "unchanged"
    rerun_applied = runner.invoke(
        gen_stubs.app, [*args, "--expected-digest", rerun_payload["digest"]]
    )
    assert rerun_applied.exit_code == 0, rerun_applied.output
    assert out.read_bytes() == original + b"int g_data = 0;\n"
    # A differing definition under the same name still refuses.
    out.write_bytes(original + b"long g_data = 0;\n")
    differing = runner.invoke(gen_stubs.app, [*args, "--dry-run"])
    assert differing.exit_code != 0
    assert "already defined" in differing.output
    out.write_bytes(original + b"int g_data = 0;\n")


def test_selected_data_symbol_skips_rows_bound_to_another_stub_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata.data import record_data_rows, set_data_fields_batch

    monkeypatch.chdir(tmp_path)
    record_data_rows(
        tmp_path,
        [
            {
                "module": "GOLDTL",
                "va": 0x14C9320,
                "identity": {"name": "g_shared", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 128, "type": "char *[0x20]"},
            },
            {
                "module": "GOLD",
                "va": 0x145E1E0,
                "identity": {"name": "g_shared", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 128, "type": "char *[0x20]"},
            },
        ],
    )
    set_data_fields_batch(
        tmp_path,
        [
            {
                "module": "GOLDTL",
                "va": 0x14C9320,
                "fields": {"file": "stubs/goldtl/symbol_stubs.c", "storage_kind": "object"},
            },
            {
                "module": "GOLD",
                "va": 0x145E1E0,
                "fields": {"storage_kind": "object"},
            },
        ],
    )
    out = tmp_path / "stubs/gold/symbol_stubs.c"
    out.parent.mkdir(parents=True)
    out.write_text("int keep = 0;\n", encoding="utf-8")
    preview = CliRunner().invoke(
        gen_stubs.app,
        [
            "--output",
            "stubs/gold/symbol_stubs.c",
            "--update-data-symbol",
            "g_shared",
            "--json",
            "--dry-run",
        ],
    )
    assert preview.exit_code == 0, preview.output
    payload = cli_payload(preview)
    assert payload["written"] is False
    assert payload["changes"][0]["after"] == "char* g_shared[0x20] = {0};"


def test_selected_data_symbol_ambiguous_rows_list_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata.data import record_data_rows

    monkeypatch.chdir(tmp_path)
    record_data_rows(
        tmp_path,
        [
            {
                "module": "GOLD",
                "va": 0x1000,
                "identity": {"name": "g_ambiguous", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 4, "type": "int"},
            },
            {
                "module": "GOLD",
                "va": 0x1004,
                "identity": {"name": "g_ambiguous", "kind": "GLOBAL"},
                "fill": {"section": ".data", "size": 4, "type": "int"},
            },
        ],
    )
    out = tmp_path / "stubs.c"
    out.write_text("int keep = 0;\n", encoding="utf-8")
    preview = CliRunner().invoke(
        gen_stubs.app,
        [
            "--output",
            str(out),
            "--update-data-symbol",
            "g_ambiguous",
            "--json",
            "--dry-run",
        ],
    )
    assert preview.exit_code != 0
    assert "expected one unique data row: g_ambiguous" in preview.output
    assert "GOLD.0x00001000" in preview.output
    assert "GOLD.0x00001004" in preview.output


def test_selected_addition_refuses_ambiguous_or_unreviewed_code() -> None:
    special = {"specials": {"f": {"kind": "function", "impl": "int f(void) { return 0; }"}}}
    for existing in (
        "#define f other\n",
        "#ifdef A\nint f(void) { return 0; }\n#endif\n",
        "int f(void);\n",
        "static int f(void);\n",
        "float f(int);\n",
        "typedef int f;\n",
        "enum { f = 4 };\n",
    ):
        with pytest.raises(ValueError):
            gen_stubs._update_selected_stubs(existing, special, ["f"])
    for impl in ("int f;", "int f(void);", "static int f(void) { return 0; }", "int f( { }"):
        with pytest.raises(ValueError):
            gen_stubs._update_selected_stubs(
                "", {"specials": {"f": {"kind": "function", "impl": impl}}}, ["f"]
            )
    with pytest.raises(ValueError, match="reviewed function"):
        gen_stubs._update_selected_stubs(
            "", {"specials": {"f": {"impl": "int f(void) { return 0; }"}}}, ["f"]
        )


def test_selected_publication_preserves_edit_before_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    out = tmp_path / "stubs.c"
    out.write_bytes(b"original\n")
    spec = tmp_path / "specials.toml"
    spec.write_bytes(b"spec")
    replace = os.replace

    def concurrent(src: str | Path, dst: str | Path) -> None:
        if Path(src) == out:
            out.write_bytes(b"concurrent\n")
        replace(src, dst)

    monkeypatch.setattr(os, "replace", concurrent)
    with pytest.raises(ValueError, match="during staging"):
        gen_stubs._publish_selected_stubs(out, b"original\n", b"new\n", spec, b"spec")
    assert out.read_bytes() == b"concurrent\n"


def test_selected_publication_preserves_recreated_path_and_backup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata.coordinated import CoordinatedStage

    out = tmp_path / "stubs.c"
    out.write_bytes(b"original\n")
    spec = tmp_path / "specials.toml"
    spec.write_bytes(b"spec")
    publish = CoordinatedStage.publish

    def concurrent(
        self: CoordinatedStage, path: Path, content: bytes, *, mode: int | None = None
    ) -> None:
        path.write_bytes(b"concurrent\n")
        publish(self, path, content, mode=mode)

    monkeypatch.setattr(CoordinatedStage, "publish", concurrent)
    with pytest.raises(ValueError, match="original retained"):
        gen_stubs._publish_selected_stubs(out, b"original\n", b"new\n", spec, b"spec")
    assert out.read_bytes() == b"concurrent\n"
    assert [path.read_bytes() for path in tmp_path.glob(".rebrew-stubs-*")] == [b"original\n"]


def test_selected_publication_rolls_back_if_specials_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from rebrew.metadata.coordinated import CoordinatedStage

    out = tmp_path / "stubs.c"
    out.write_bytes(b"original\n")
    spec = tmp_path / "specials.toml"
    spec.write_bytes(b"spec")
    publish = CoordinatedStage.publish

    def changed(
        self: CoordinatedStage, path: Path, content: bytes, *, mode: int | None = None
    ) -> None:
        publish(self, path, content, mode=mode)
        spec.write_bytes(b"changed")

    monkeypatch.setattr(CoordinatedStage, "publish", changed)
    with pytest.raises(ValueError, match="original retained"):
        gen_stubs._publish_selected_stubs(out, b"original\n", b"new\n", spec, b"spec")
    assert out.read_bytes() == b"new\n"
    assert spec.read_bytes() == b"changed"
    assert [path.read_bytes() for path in tmp_path.glob(".rebrew-stubs-*")] == [b"original\n"]


@pytest.mark.parametrize(
    ("toml", "problem"),
    [
        pytest.param("specials = 5\n", "specials must be a table", id="specials"),
        pytest.param("[specials]\nqueue = 5\n", "specials.queue must be a table", id="special"),
        pytest.param(
            '[specials.queue]\nimpl = "int queue[10] = {0};"\nreviewed = 2024-01-01\n',
            "unknown key",
            id="date",
        ),
    ],
)
def test_selected_update_refuses_malformed_specials(
    tmp_path: Path, toml: str, problem: str
) -> None:
    """The selected-update path reads the same file: a non-table entry raised
    AttributeError, and a TOML date raised TypeError out of the digest."""
    out = tmp_path / "stubs.c"
    original = "int queue[1] = {0};\n"
    out.write_text(original, encoding="utf-8")
    spec = tmp_path / "specials.toml"
    spec.write_text(toml, encoding="utf-8")
    args = ["--output", str(out), "--specials", str(spec), "--update-symbol", "queue", "--json"]
    result = CliRunner().invoke(gen_stubs.app, [*args, "--dry-run"])
    assert result.exit_code == 2, result.exception
    assert problem in cli_payload(result)["error"]
    assert out.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    ("extra", "named"),
    [
        (["--module", "GOLD"], "--module"),
        (["--reference", "ref.exe"], "--reference"),
        (["--log", "link.log"], "--log"),
        (["--footer", "footer.txt"], "--footer"),
    ],
)
def test_selected_update_names_the_conflicting_option(
    tmp_path: Path, extra: list[str], named: str
) -> None:
    out = tmp_path / "stubs.c"
    out.write_text("int queue[1] = {0};\n", encoding="utf-8")
    spec = tmp_path / "specials.toml"
    spec.write_text('[specials.queue]\nimpl = "int queue[10] = {0};"\n', encoding="utf-8")
    args = ["--output", str(out), "--specials", str(spec), "--update-symbol", "queue", "--dry-run"]
    result = CliRunner().invoke(gen_stubs.app, [*args, *extra])
    assert result.exit_code != 0
    assert f"{named} cannot be combined with --update-symbol" in result.output


def test_selected_symbol_update_without_specials_says_so(tmp_path: Path) -> None:
    out = tmp_path / "stubs.c"
    out.write_text("int queue[1] = {0};\n", encoding="utf-8")
    result = CliRunner().invoke(
        gen_stubs.app, ["--output", str(out), "--update-symbol", "queue", "--dry-run"]
    )
    assert result.exit_code != 0
    assert "--update-symbol requires --specials" in result.output


def test_multilevel_const_pointer_keeps_each_qualifier_on_its_level() -> None:
    """``int *const *const g`` became ``int ** const const g``, which Borland rejects."""
    info = parse_extern_decl("extern unsigned int *const *const *const g;")
    assert info is not None
    assert "unsigned int * const * const * const g = 0;" in generate_stubs(["_g"], {"g": info})

    inner = parse_extern_decl("extern int *const *outer;")
    assert inner is not None
    assert "int * const * outer = 0;" in generate_stubs(["_outer"], {"outer": inner})


def test_undecorated_symbol_is_a_stdcall_function() -> None:
    """TLINK32 reports a stdcall name with no ``_``; a cdecl data stub can never resolve it."""
    content = generate_stubs(["WinMain"], {})
    assert "int __stdcall WinMain(void)" in content
    assert "int WinMain = 0;" not in content


def test_stub_parameters_do_not_count_toward_borland_warning_limit() -> None:
    """bcc stops at 100 warnings (-g100); unused stub parameters alone reached it."""
    content = generate_stubs(["_f"], {"f": parse_extern_decl("extern int f(int a, int b);")})
    assert "#ifdef __BORLANDC__\n#pragma warn -par\n#endif" in content
    assert content.index("#pragma warn -par") < content.index("int __cdecl f(")


def test_concurrent_run_builds_do_not_corrupt_cmake_and_exclude(tmp_path: Path) -> None:
    """Two builds on one root must serialize: racing the backup/recover renames
    left ``CMakeLists.txt`` blanked and errored, interleaving the ``.off`` move."""
    import threading

    from rebrew.buildsys.gen_stubs import _run_build

    cmake = tmp_path / "CMakeLists.txt"
    cmake.write_text('set(LINK_STUBS "link_stubs.c")\n', encoding="utf-8")
    stub = tmp_path / "link_stubs.c"
    stub.write_text("int something = 1;\n", encoding="utf-8")
    errors: list[BaseException] = []

    def _go() -> None:
        try:
            _run_build(tmp_path, "true", stub, "LINK_STUBS", json_mode=True)
        except BaseException as exc:  # record every thread failure
            errors.append(exc)

    threads = [threading.Thread(target=_go) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
        assert not thread.is_alive(), "a build thread did not finish within 30s"
    assert not errors, errors
    assert cmake.read_text(encoding="utf-8") == 'set(LINK_STUBS "link_stubs.c")\n'
    assert stub.read_text(encoding="utf-8") == "int something = 1;\n"
    assert not (tmp_path / "CMakeLists.txt.gen-stubs.orig").exists()


def test_build_root_lock_registry_releases_entries() -> None:
    import tempfile

    from rebrew.buildsys.gen_stubs import _BUILD_ROOT_LOCKS, _build_root_thread_lock

    root = Path(tempfile.mkdtemp())
    with _build_root_thread_lock(root):
        pass
    assert str(root.resolve()) not in _BUILD_ROOT_LOCKS


def _fake_cmake_link(
    tmp_path: Path, *, objects: str = "a.obj stubs.c.obj b.obj"
) -> tuple[Path, Path]:
    """A CMake build dir whose link.txt runs a fake linker that records its inputs."""
    build = tmp_path / "build"
    target_dir = build / "CMakeFiles" / "app.dir"
    target_dir.mkdir(parents=True)
    (target_dir / "objects1.rsp").write_text(objects + "\n", encoding="utf-8")
    linker = tmp_path / "fake_link.py"
    linker.write_text(
        "import json, pathlib, sys\n"
        "args = sys.argv[1:]\n"
        "rsp = [pathlib.Path(a[1:]).read_text().split() for a in args if a.startswith('@')]\n"
        "out = [a for a in args if a.lower().startswith('/out:')]\n"
        "pathlib.Path(out[0][5:]).write_text('exe')\n"
        "pathlib.Path('record.json').write_text(json.dumps({'args': args, 'rsp': rsp}))\n"
        "print('a.obj : error LNK2001: unresolved external symbol _g_counter')\n"
        "sys.exit(96)\n",
        encoding="utf-8",
    )
    link_txt = target_dir / "link.txt"
    link_txt.write_text(
        f"{sys.executable} {linker} /nologo @CMakeFiles/app.dir/objects1.rsp "
        "/out:app.exe /MAP:app.map\n",
        encoding="utf-8",
    )
    return build, link_txt


class TestRelink:
    """``--relink`` reruns CMake's link without one object instead of rebuilding."""

    def test_link_runs_without_the_object_and_keeps_outputs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import json

        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        build, link_txt = _fake_cmake_link(tmp_path)
        (build / "app.exe").write_text("real", encoding="utf-8")
        result = CliRunner().invoke(
            gen_stubs.app,
            ["--relink", str(link_txt), "--exclude-object", "stubs.c.obj", "--json"],
        )
        assert result.exit_code == 0, result.output
        assert "int g_counter = 0;" in (tmp_path / "src" / "symbol_stubs.c").read_text()
        record = json.loads((build / "record.json").read_text())
        assert record["rsp"] == [["a.obj", "b.obj"]]
        out = next(a for a in record["args"] if a.startswith("/out:"))
        assert ".rebrew-relink-" in out
        assert any(a.startswith("/MAP:") and ".rebrew-relink-" in a for a in record["args"])
        assert (build / "app.exe").read_text() == "real"
        assert (
            build / "CMakeFiles/app.dir/objects1.rsp"
        ).read_text() == "a.obj stubs.c.obj b.obj\n"
        assert not [p for p in build.iterdir() if p.name.startswith(".rebrew-relink-")]

    @pytest.mark.parametrize("objects", ["a.obj b.obj", "stubs.c.obj x/stubs.c.obj"])
    def test_object_must_match_exactly_once(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, objects: str
    ) -> None:
        monkeypatch.chdir(tmp_path)
        _write_src(tmp_path, "extern int g_counter;\n")
        build, link_txt = _fake_cmake_link(tmp_path, objects=objects)
        result = CliRunner().invoke(
            gen_stubs.app,
            ["--relink", str(link_txt), "--exclude-object", "stubs.c.obj", "--json"],
        )
        assert result.exit_code != 0
        assert "expected exactly one" in result.output
        assert not (build / "record.json").exists()

    def test_link_without_out_option_is_refused(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        build, link_txt = _fake_cmake_link(tmp_path)
        link_txt.write_text(link_txt.read_text().replace("/out:app.exe ", ""), encoding="utf-8")
        result = CliRunner().invoke(
            gen_stubs.app,
            ["--relink", str(link_txt), "--exclude-object", "stubs.c.obj", "--json"],
        )
        assert result.exit_code != 0
        assert "no /out:" in result.output

    @pytest.mark.parametrize(
        "args",
        [
            ["--relink", "x/link.txt"],
            ["--exclude-object", "s.obj"],
            ["--relink", "l", "--exclude-object", "s", "--log", "f"],
        ],
    )
    def test_option_combinations_are_checked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, args: list[str]
    ) -> None:
        monkeypatch.chdir(tmp_path)
        result = CliRunner().invoke(gen_stubs.app, [*args, "--json"])
        assert result.exit_code == 2, result.output
