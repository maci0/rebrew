"""Tests for rebrew.c_syntax.parser: tree-sitter C parsing helpers."""

from typing import Any, ClassVar
lazy from pathlib import Path
lazy from types import FrameType

import pytest
from hash_seeds import outputs_under_hash_seeds

from rebrew.c_syntax.parser import (
    extract_function_name_and_proto,
    extract_function_name_from_line,
    find_c_function_definitions,
    find_extern_function_names,
    find_extern_variables,
    type_from_declaration,
)


class TestParseMemo:
    def test_second_pass_does_not_reparse(self) -> None:
        """A tree larger than the old 512 cap stays parsed for the second walk."""
        import rebrew.c_syntax.parser as c_parser

        c_parser._tls.parse_memo = None
        calls = 0
        real_get = c_parser._get_parser

        def counting_get() -> tuple[object, object]:
            parser, lang = real_get()

            class _Counting:
                def parse(self, source: bytes, *args: object, **kwargs: object) -> object:
                    nonlocal calls
                    calls += 1
                    return parser.parse(source, *args, **kwargs)

            return _Counting(), lang

        c_parser._get_parser = counting_get  # type: ignore[assignment]
        try:
            sources = [f"int f{i}(void) {{ return {i}; }}\n" for i in range(600)]
            for source in sources:
                c_parser.parse_c_source(source)
            first = calls
            for source in sources:
                c_parser.parse_c_source(source)
        finally:
            c_parser._get_parser = real_get  # type: ignore[assignment]
            c_parser._tls.parse_memo = None
        assert first == 600
        assert calls == 600

    def test_byte_budget_evicts_oldest_tree(self, monkeypatch: Any) -> None:
        """The count cap alone let 8192 large trees retain the whole heap."""
        import rebrew.c_syntax.parser as c_parser

        monkeypatch.setattr(c_parser, "_PARSE_MEMO_MAX_TOTAL_BYTES", 64)
        c_parser._tls.parse_memo = None
        c_parser._tls.parse_memo_bytes = 0
        sources = [f"int f{i}(void) {{ return {i}; }}\n" for i in range(5)]
        try:
            for source in sources:
                c_parser.parse_c_source(source)
            memo = c_parser._tls.parse_memo
            assert memo is not None
            assert c_parser._tls.parse_memo_bytes <= 64
            assert len(memo) < len(sources)
            assert sum(len(key) for key in memo) == c_parser._tls.parse_memo_bytes
            assert sources[-1].encode() in memo
        finally:
            c_parser._tls.parse_memo = None
            c_parser._tls.parse_memo_bytes = 0


class TestVariableTreeSkip:
    def test_plain_source_does_not_walk_tokens(self) -> None:
        """No asm or calling-convention marker means no token walk."""
        import rebrew.c_syntax.parser as c_parser

        c_parser._tls.variable_tree_memo = None
        calls = 0
        real = c_parser.node_text

        def counting(node: Any, source: bytes) -> str:
            nonlocal calls
            calls += 1
            return real(node, source)

        c_parser.node_text = counting  # type: ignore[assignment]
        try:
            c_parser._variable_tree("int f(void) { return 1; }\n")
            c_parser._variable_tree("int __cdecl g(void) { return 1; }\n")
            assert calls == 0
            c_parser._variable_tree("void h(void) { __asm { ret } }\n")
            assert calls > 0
        finally:
            c_parser.node_text = real  # type: ignore[assignment]
            c_parser._tls.variable_tree_memo = None

    def test_conventions_masked_only_as_code_tokens(self) -> None:
        """Strings, comments, macro bodies and longer names keep their text."""
        import rebrew.c_syntax.parser as c_parser

        source = (
            "#define CC __cdecl\n"
            'char *s = "__cdecl"; /* WINAPI */ int x__stdcall;\n'
            "int __stdcall f(void);\n"
        )
        tree, raw = c_parser._variable_tree(source)
        assert raw == source.encode()
        assert tree.root_node.text == source.replace("int __stdcall f", "int           f").encode()


class TestExtractFunctionNameAndProto:
    def test_simple_function(self) -> None:
        name, proto = extract_function_name_and_proto("int foo(int a) { return a; }")
        assert name == "foo"
        assert "int foo(int a)" in proto

    def test_void_function(self) -> None:
        name, proto = extract_function_name_and_proto("void bar(void) {}")
        assert name == "bar"
        assert proto == "void bar(void)"

    def test_pointer_return(self) -> None:
        name, proto = extract_function_name_and_proto("int *get_ptr(void) { return 0; }")
        assert name == "get_ptr"
        assert "int *" in proto

    def test_stdcall_kept_in_proto(self) -> None:
        # The docstring says the prototype includes the calling convention.
        name, proto = extract_function_name_and_proto("int __stdcall f(int x) { return x; }")
        assert name == "f"
        assert "__stdcall" in proto

    def test_no_function_returns_none(self) -> None:
        assert extract_function_name_and_proto("int g_var = 3;") is None


class TestExtractFunctionNameFromLine:
    @pytest.mark.parametrize("line", ["(\ud800", "f(\udd00"])
    def test_unencodable_line_returns_none(self, line: str) -> None:
        assert extract_function_name_from_line(line) is None

    def test_declaration_line(self) -> None:
        name, proto = extract_function_name_from_line("int foo(int a)")
        assert name == "foo"
        assert "int foo(int a)" in proto

    def test_definition_line(self) -> None:
        name, _proto = extract_function_name_from_line("int foo(int a) {")
        assert name == "foo"


class TestFindFunctionDefinitions:
    @pytest.mark.parametrize("return_type", ["int", "z_off_t", "char *", "const char *", "char **"])
    @pytest.mark.parametrize("export_macro", ["ZEXPORT", ""])
    def test_exported_kr_definition_with_typed_parameters(
        self, return_type: str, export_macro: str
    ) -> None:
        src = (
            '#include "external.h"\n'
            f"{return_type} {export_macro} gzseek (file, offset, whence) "
            "gzFile file; z_off_t offset; int whence; { return offset; }\n"
        )
        assert find_c_function_definitions(src) == [("gzseek", 2)]

    def test_pointer_export_macro_with_pointer_kr_parameter(self) -> None:
        src = "/* header */\nchar * API fetch(file)\n char *file;\n{ return file; }\n"
        assert find_c_function_definitions(src) == [("fetch", 2)]

    def test_pointer_export_prototype_does_not_become_definition(self) -> None:
        src = "char * API fetch(char *file);\nvoid other(void) { }\n"
        assert find_c_function_definitions(src) == [("other", 2)]

    @pytest.mark.parametrize("comment", ["", "/* header comment */"])
    def test_pointer_prototype_before_top_level_block_is_not_definition(self, comment: str) -> None:
        src = f"char * API fetch(SomeType) {comment};\nint unrelated;\n{{ }}\n"
        assert find_c_function_definitions(src) == []

    def test_pointer_kr_definition_inside_conditional(self) -> None:
        src = "#ifdef LIBRARY\nchar *fetch(file) char *file; { return file; }\n#endif\n"
        assert find_c_function_definitions(src) == [("fetch", 2)]

    @pytest.mark.parametrize("directive", ["#elifdef", "#elifndef"])
    def test_pointer_kr_definition_inside_elifdef(self, directive: str) -> None:
        """The K&R mask did not descend into ``preproc_elifdef``, so ``fetch`` stayed a
        declaration followed by a top-level block."""
        src = (
            f"#ifdef A\nint a;\n{directive} LIBRARY\n"
            "char *fetch(file) char *file; { return file; }\n#endif\n"
        )
        assert find_c_function_definitions(src) == [("fetch", 4)]

    def test_multiple_functions(self) -> None:
        src = "int a(void) { return 1; }\n\nint b(void) { return 2; }\n"
        defs = find_c_function_definitions(src)
        names = [n for n, _line in defs]
        assert "a" in names
        assert "b" in names

    def test_no_definitions(self) -> None:
        assert find_c_function_definitions("int x = 0;\n") == []

    def test_macro_qualified_kr_definition(self) -> None:
        """An unknown macro between type and name is not the name (zlib ZEXPORT)."""
        src = (
            "int ZEXPORT deflate(strm, flush)\n    z_streamp strm;\n    int flush;\n{ return 0; }\n"
        )
        assert find_c_function_definitions(src) == [("deflate", 1)]

    @pytest.mark.parametrize("newline", ["\n", "\r\n"])
    def test_definitions_after_msvc_assembly(self, newline: str) -> None:
        """A fill prelude must not hide later functions in the same unit."""
        lines = [
            "void __cdecl fill(void)",
            "{",
            "    volatile int n = 0x3f0;",
            "    __asm {",
            "        mov edi, offset slots",
            "        mov ebx, n",
            "        xor eax, eax",
            "        lea ecx, [edi+edi*2]",
            "        and ecx, 3",
            "        sub ebx, ecx",
            "        jle short L1",
            "        rep stosb",
            "        mov ecx, ebx",
            "        and ebx, 3",
            "        shr ecx, 2",
            "        rep stosd",
            "    L1:",
            "        add ecx, ebx",
            "        rep stosb",
            "    }",
            "}",
            "int __cdecl next(void) { return 7; }",
            "char* __cdecl last(void) { return 0; }",
        ]
        assert find_c_function_definitions(newline.join(lines) + newline) == [
            ("fill", 1),
            ("next", 22),
            ("last", 23),
        ]

    def test_multiline_declspec_preserves_following_line_numbers(self) -> None:
        src = "__declspec(\n    noinline\n) int first(void) { return 0; }\nint second(void) { return 1; }\n"
        # The attribute is masked; the first C type begins on original line 3.
        assert find_c_function_definitions(src) == [("first", 3), ("second", 4)]

    @pytest.mark.parametrize(
        "prefix",
        [
            "__declspec(align((16)))__declspec(\r\nnoinline)",
            '__declspec(deprecated("call f("))__declspec(align(16 /* ) */))',
        ],
    )
    def test_nested_and_adjacent_declspecs_preserve_offsets(self, prefix: str) -> None:
        from rebrew.c_syntax.parser import mask_msvc_syntax, strip_cc

        tail = " extern int next(void);\n"
        masked_prefix = "".join(char if char in "\r\n" else " " for char in prefix)
        assert mask_msvc_syntax(prefix + tail) == masked_prefix + tail
        assert strip_cc(prefix + tail) == tail
        assert find_extern_function_names(prefix + tail) == ["next"]

    def test_incomplete_declspec_is_kept_for_the_parser(self) -> None:
        from rebrew.c_syntax.parser import mask_msvc_syntax, strip_cc

        source = "int first(void);\n__declspec("
        assert mask_msvc_syntax(source) == source
        assert strip_cc(source) == source

    def test_large_complete_declspec_preserves_byte_offsets(self) -> None:
        from rebrew.c_syntax.parser import mask_msvc_syntax, strip_cc

        attribute = '__declspec(deprecated("' + "x" * 100_000 + '"))'
        declaration = " int current(void);"
        source = attribute + declaration
        assert mask_msvc_syntax(source) == " " * len(attribute) + declaration
        assert strip_cc(source) == declaration


class TestFindExternFunctionNames:
    def test_large_function_body_leaves_extern_work_bounded(self) -> None:
        """Keep Python traversal proportional to the declarations of interest."""
        from cProfile import Profile

        expression = "+".join(["1"] * 512)
        source = (
            '/* café: extern int bogus(void); */ const char *s = "extern";\n'
            "extern int first(void), second(void);\n"
            f"int body(void) {{ extern int local(void); return {expression}; }}\n"
            "int value = ({ extern int nested(void); 1; });\n"
            "extern int last(void);\n"
        )
        expected = ["first", "local", "last"]
        assert find_extern_function_names(source) == expected
        profile = Profile()
        assert profile.runcall(find_extern_function_names, source) == expected
        parser_file = find_extern_function_names.__code__.co_filename
        calls = sum(
            entry.callcount
            for entry in profile.getstats()
            if getattr(entry.code, "co_filename", None) == parser_file
        )
        assert calls <= 100

    def test_simple_extern(self) -> None:
        names = find_extern_function_names("extern int printf(const char *fmt, ...);")
        assert "printf" in names

    def test_multiple_externs(self) -> None:
        src = "extern void foo(void);\nextern int bar(int x);\n"
        names = find_extern_function_names(src)
        assert "foo" in names
        assert "bar" in names

    def test_no_externs(self) -> None:
        assert find_extern_function_names("int local(void) { return 0; }") == []


def test_msvc_symbol_uses_the_actual_calling_convention() -> None:
    from rebrew.metadata.bindings import derive_c_symbol

    attr = '__declspec(deprecated("use f() and remove __stdcall"))'
    assert derive_c_symbol("f", f"{attr} int f(void)") == "_f"
    prototype = "int __stdcall f(std::vector<std::pair<int, int>> *items)"
    assert derive_c_symbol("f", prototype) == "_f@4"


@pytest.mark.parametrize("sign", ["", "unsigned ", "signed "])
def test_a_64_bit_stdcall_parameter_takes_8_bytes_whatever_its_sign(sign: str) -> None:
    """MSVC names ``int __stdcall f(unsigned __int64 x)`` ``_f@8``."""
    from rebrew.metadata.bindings import derive_c_symbol

    assert derive_c_symbol("f", f"int __stdcall f({sign}__int64 x)") == "_f@8"
    assert derive_c_symbol("f", f"int __fastcall f(int a, {sign}__int64 x)") == "@f@12"


@pytest.mark.parametrize(
    "param",
    [
        "long double x",
        "DOUBLE x",
        "int64_t x",
        "uint64_t x",
        "DWORD64 x",
        "DWORDLONG x",
        "INT64 x",
        "UINT64 x",
        "LONG64 x",
        "ULONG64 x",
    ],
)
def test_typedef_and_long_double_stdcall_params_take_eight_stack_bytes(param: str) -> None:
    """Missing 8-byte spellings used to fall through to ``_STDCALL_DEFAULT_SIZE`` (4)."""
    from rebrew.metadata.bindings import derive_c_symbol

    assert derive_c_symbol("f", f"void __stdcall f({param})") == "_f@8"


class TestFindExternVariables:
    def test_scalar_global(self) -> None:
        vars_ = find_extern_variables("extern int g_counter;")
        assert len(vars_) == 1
        assert vars_[0].name == "g_counter"

    def test_array_global(self) -> None:
        vars_ = find_extern_variables("extern char g_name[32];")
        assert len(vars_) == 1
        assert vars_[0].name == "g_name"

    def test_no_variables(self) -> None:
        assert find_extern_variables("int local(void) { return 0; }") == []

    def test_file_scope_leaves_out_declarations_in_bodies(self) -> None:
        source = "int g_a;\nvoid f(void) { extern int g_b; }\n#if X\nextern int g_c;\n#endif\n"

        def _names(**options: bool) -> list[str]:
            return [
                var.name
                for var in find_extern_variables(source, include_definitions=True, **options)
            ]

        for _ in range(2):  # the second round answers from the memo
            assert _names(file_scope=True) == ["g_a", "g_c"]
            assert _names() == ["g_a", "g_b", "g_c"]

    def test_file_scope_without_definitions(self) -> None:
        source = "int g_a;\nextern int g_c;\nvoid f(void) { extern int g_b; }\n"
        find_extern_variables(source, include_definitions=True, file_scope=True)
        assert [v.name for v in find_extern_variables(source, file_scope=True)] == ["g_c"]


class TestDeclaratorEdgeCases:
    def test_function_pointer_declarator_name(self) -> None:
        from rebrew.c_syntax.parser import extract_function_name_from_line

        name, proto = extract_function_name_from_line("int (*handler)(int a);")
        assert name == "handler"
        assert proto == "int (*handler)(int a)"

    def test_pointer_return_function(self) -> None:
        from rebrew.c_syntax.parser import extract_function_name_from_line

        name, proto = extract_function_name_from_line("char *strdup(const char *s);")
        assert name == "strdup"

    def test_array_global_declaration(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern unsigned char g_buf[256];")
        assert vars_found and vars_found[0].name == "g_buf"

    def test_init_declarator_global(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern int g_count = 0;")
        assert vars_found and vars_found[0].name == "g_count"

    def test_multiple_extern_variables_one_line(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern int g_a, g_b;")
        names = {v.name for v in vars_found}
        assert "g_a" in names
        assert "g_b" in names

    def test_cc_prefixed_function(self) -> None:
        from rebrew.c_syntax.parser import extract_function_name_from_line

        name, _ = extract_function_name_from_line("void __cdecl my_func(int x)")
        assert name == "my_func"

    def test_parser_missing_raises_clear_error(self, monkeypatch) -> None:
        import builtins
        import threading

        from rebrew.c_syntax.parser import _get_parser, _language

        real_import = builtins.__import__

        def _fake_import(name, *a, **k):
            if name in ("tree_sitter_c", "tree_sitter"):
                raise ImportError("nope")
            return real_import(name, *a, **k)

        monkeypatch.setattr(builtins, "__import__", _fake_import)
        monkeypatch.setattr("rebrew.c_syntax.parser._language", None)
        # Drop any thread-local parser so the language-init path is hit.
        monkeypatch.setattr("rebrew.c_syntax.parser._tls", threading.local())
        with pytest.raises(ImportError, match="tree-sitter and tree-sitter-c are required"):
            _get_parser()
        # Restore for other tests in the module.
        monkeypatch.setattr("rebrew.c_syntax.parser._language", _language)


class TestExternVariableDeclarators:
    def test_nested_array_dimensions(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern int g_arr[10][5];")
        assert vars_found and vars_found[0].name == "g_arr"

    def test_array_of_pointers(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern char *g_ptrs[4];")
        assert vars_found and vars_found[0].name == "g_ptrs"
        assert vars_found[0].type_str == "char *[4]"

    def test_function_pointer_is_variable_storage(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        variables = find_extern_variables("extern int (*g_cb)(int);")
        assert [(v.name, v.type_str) for v in variables] == [("g_cb", "int (*)(int)")]

    def test_function_declaration_not_variable(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        assert find_extern_variables("extern int f(void);") == []

    def test_parenthesized_pointer_keeps_its_shape(self) -> None:
        """``(*g_row)[4]`` is one pointer to four chars.

        The brackets outside the parentheses were the object's array, so
        the type was ``char[4]``. ``(*table[4])`` was skipped, so the
        four pointers never appeared. ``(counts[4])`` is still four ints.
        """
        row = find_extern_variables("extern char (*g_row)[4];")
        assert [(item.name, item.type_str, item.array_suffix) for item in row] == [
            ("g_row", "char (*)[4]", "")
        ]
        ptrs = find_extern_variables("extern char (**ptrs)[2][3];")
        assert [(item.name, item.type_str, item.array_suffix) for item in ptrs] == [
            ("ptrs", "char (**)[2][3]", "")
        ]
        table = find_extern_variables("extern int (*table[4]);")
        assert [(item.name, item.type_str, item.array_suffix) for item in table] == [
            ("table", "int *[4]", "[4]")
        ]
        counts = find_extern_variables("extern int (counts[4]);")
        assert [(item.name, item.type_str, item.array_suffix) for item in counts] == [
            ("counts", "int[4]", "[4]")
        ]

    def test_array_of_pointers_to_array_keeps_both_bounds(self) -> None:
        """``(*table[2])[3]`` is two pointers to three ints.

        The brackets outside the parentheses were the object's array, so
        the type was ``int[3]`` and the two pointers disappeared.
        ``(**rows[2])[4]`` is two pointers. ``(*row)[4]`` stays one pointer.
        """
        table = find_extern_variables("extern int (*table[2])[3];")
        assert [(item.name, item.type_str, item.array_suffix) for item in table] == [
            ("table", "int (*[2])[3]", "[2]")
        ]
        rows = find_extern_variables("extern char (**rows[2])[4];")
        assert [(item.name, item.type_str, item.array_suffix) for item in rows] == [
            ("rows", "char (**[2])[4]", "[2]")
        ]
        row = find_extern_variables("extern char (*row)[4];")
        assert [(item.name, item.type_str, item.array_suffix) for item in row] == [
            ("row", "char (*)[4]", "")
        ]

    def test_cdecl_pointer_array_keeps_the_convention(self) -> None:
        """``(__cdecl *row)[4]`` is still one pointer to four chars.

        The type was rebuilt from the star count, so ``__cdecl`` disappeared.
        ``const`` on the pointer stays off the type, as it does for
        ``int * const p[3]``.
        """
        from rebrew.c_syntax.parser import find_extern_variables

        row = find_extern_variables("extern char (__cdecl *row)[4];")
        assert [(item.name, item.type_str, item.array_suffix) for item in row] == [
            ("row", "char (__cdecl *)[4]", "")
        ]
        table = find_extern_variables("extern int (__cdecl *table[2])[3];")
        assert [(item.name, item.type_str, item.array_suffix) for item in table] == [
            ("table", "int (__cdecl *[2])[3]", "[2]")
        ]
        hooks = find_extern_variables("extern int (__stdcall *hooks[4]);")
        assert [(item.name, item.type_str, item.array_suffix) for item in hooks] == [
            ("hooks", "int __stdcall *[4]", "[4]")
        ]
        win = find_extern_variables("extern char (WINAPI *row)[4];")
        assert [(item.name, item.type_str) for item in win] == [("row", "char (WINAPI *)[4]")]
        qualified = find_extern_variables("extern char (* const row)[4];")
        assert [(item.name, item.type_str) for item in qualified] == [("row", "char (*)[4]")]


class TestPointerAndArrayTypes:
    @pytest.mark.parametrize(
        "declaration,expected_type,expected_suffix",
        [
            ("extern int * const *p;", "int **", ""),
            ("extern int * const * volatile *p;", "int ***", ""),
            ("extern int * const p[3];", "int *[3]", "[3]"),
            ("extern int * volatile * const p[3][5];", "int **[3][5]", "[3][5]"),
            ("int * const p[3] = {0};", "int *[3]", "[3]"),
        ],
    )
    def test_qualified_pointer_declarators(
        self, declaration: str, expected_type: str, expected_suffix: str
    ) -> None:
        variables = find_extern_variables(declaration, include_definitions=True)
        assert len(variables) == 1
        assert variables[0].name == "p"
        assert variables[0].type_str == expected_type
        assert variables[0].array_suffix == expected_suffix

    def test_pointer_depth_single(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern int *g_p;")
        assert vars_found and vars_found[0].name == "g_p"
        assert vars_found[0].type_str == "int *"

    def test_double_pointer(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern char **g_pp;")
        assert vars_found and vars_found[0].name == "g_pp"
        assert vars_found[0].type_str == "char **"

    def test_plain_array_suffix(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        vars_found = find_extern_variables("extern char g_s[16];")
        assert vars_found and vars_found[0].name == "g_s"
        assert "[16]" in vars_found[0].type_str


# ---------------------------------------------------------------------------
# MSVC declarator corpus: real tree-sitter parses of tricky declarations
# ---------------------------------------------------------------------------


class TestDeclaratorCorpus:
    """MSVC-era C declarator idioms must all resolve to the right function
    name (and a non-empty prototype).  Locks the walkers against tree-sitter
    or refactor regressions."""

    _CASES: ClassVar[list[tuple[str, str]]] = [
        ("void __cdecl my_func(int x) { }", "my_func"),
        ("void __stdcall handler(unsigned char* p, int n) { }", "handler"),
        ("char *strdup_c(const char *s) { return 0; }", "strdup_c"),
        ("struct foo get_foo(void) { struct foo f; return f; }", "get_foo"),
        ("void (*get_handler(void))(int) { return 0; }", "get_handler"),
        ("char **split_path(const char *p, int *n) { return 0; }", "split_path"),
        (
            "static unsigned long crc32(const unsigned char *buf, size_t len) { return 0; }",
            "crc32",
        ),
        ("__forceinline int add(int a, int b) { return a + b; }", "add"),
        ("int (*table[10])(void); int use(void) { return 0; }", "use"),
        ("void *\nmy_alloc(\n    size_t size\n) { return 0; }", "my_alloc"),
        ("int apply(int (*fn)(int), int v) { return fn(v); }", "apply"),
        ("volatile unsigned char *read_reg(unsigned long addr) { return 0; }", "read_reg"),
        ("__declspec(naked) void stub(void) { }", "stub"),
        ("BOOL WINAPI set_handler(void) { return 0; }", "set_handler"),
        ("void (*(*get_trampoline(void))(int))(char) { return 0; }", "get_trampoline"),
        ("void fill(int buf[256], int n) { }", "fill"),
        ("unsigned long long rdtsc(void) { return 0; }", "rdtsc"),
        # A pure declaration is not a definition → None (and must not crash).
        ("int __cdecl (*cb)(void); int x;", None),
    ]

    @pytest.mark.parametrize("source,expected", _CASES)
    def test_corpus(self, source: str, expected: str | None) -> None:
        from rebrew.c_syntax.parser import extract_function_name_and_proto

        result = extract_function_name_and_proto(source)
        assert (result[0] if result else None) == expected
        if expected is not None:
            assert result is not None
            assert expected in result[1]  # proto carries the name


class TestCallingConventionDeclarators:
    """Borland 16-bit conventions: ``void far *pascal f(...)`` must extract
    ``f`` as the name — tree-sitter marks ``far``/``pascal`` (non-C89
    keywords) as ERROR nodes, which used to be picked up as the name."""

    @pytest.mark.parametrize(
        "proto,expected",
        [
            ("void far *pascal fcn_042e(int x, int y) { return 0; }", "fcn_042e"),
            ("void far * fcn_042e(int x, int y) { return 0; }", "fcn_042e"),
            ("int pascal fcn_042e(int x, int y) { return 0; }", "fcn_042e"),
            ("int __stdcall fcn_042e(int x, int y) { return 0; }", "fcn_042e"),
            ("int far *pascal fcn_042e(int x) { return 0; }", "fcn_042e"),
        ],
    )
    def test_convention_proto(self, proto: str, expected: str) -> None:
        result = extract_function_name_and_proto(proto)
        assert result is not None
        assert result[0] == expected
        assert expected in result[1]


class TestConventionDefines:
    """A ``#define`` whose whole value is a calling convention keeps the next line."""

    _TAIL = "int f(void) { return 1; }\nint g(void) { return 2; }\n"

    @pytest.mark.parametrize(
        "head",
        [
            "#define CC __stdcall\n",
            "#define NAKED __declspec(naked)\n",
            "#define WINAPI __stdcall\n",
            "#define CC \\\n  __stdcall\n",
            "#define CC __stdcall /* note */\n",
        ],
    )
    def test_next_definition_survives(self, head: str) -> None:
        from rebrew.c_syntax.parser import clear_parse_caches

        clear_parse_caches()
        rows = len(head.splitlines())
        assert find_c_function_definitions(head + self._TAIL) == [("f", rows + 1), ("g", rows + 2)]

    @pytest.mark.parametrize(
        "source",
        [
            "#define CC __stdcall\nint total;\nint __cdecl f(int a) { return total + a; }\n",
            "#define CB __stdcall\nint __cdecl f(int a) { int v = a; return v; }\nint g(void) { return 0; }\n",
        ],
    )
    def test_variable_roles_ignore_an_earlier_mask(self, source: str) -> None:
        from rebrew.c_syntax.parser import clear_parse_caches, find_variable_roles, mask_msvc_syntax

        def roles() -> tuple[Any, ...]:
            uses: dict[int, set[str]] = {}
            found = find_variable_roles(source, function_uses=uses)
            return (*found, uses)

        clear_parse_caches()
        cold = roles()
        clear_parse_caches()
        mask_msvc_syntax(source)
        assert roles() == cold


class TestDefinitionsAndDllimport:
    """Definitions carry a global's real type; dllimport must never be reported."""

    def test_definitions_only_with_the_flag(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        src = "extern int g_decl;\nint g_def[4] = { 1, 2, 3, 4 };\n"
        assert [v.name for v in find_extern_variables(src)] == ["g_decl"]
        both = find_extern_variables(src, include_definitions=True)
        assert [v.name for v in both] == ["g_decl", "g_def"]
        assert next(v for v in both if v.name == "g_def").type_str == "int[4]"

    def test_function_locals_are_not_globals(self) -> None:
        from rebrew.c_syntax.parser import find_extern_variables

        src = "int f(void) {\n    int local = 3;\n    static int slocal = 4;\n    return local + slocal;\n}\n"
        assert find_extern_variables(src, include_definitions=True) == []

    def test_dllimport_variables_are_skipped(self) -> None:
        """`strip_cc` deletes the declspec before tree-sitter sees it, so the
        in-tree check could never fire; `extern __declspec(dllimport) int g;`
        was reported despite the documented intent to skip it."""
        from rebrew.c_syntax.parser import find_extern_variables

        for src in (
            "__declspec(dllimport) int g_imp;\n",
            "extern __declspec(dllimport) int g_imp;\n",
            "__declspec(dllimport) int g_imp[4];\n",
        ):
            assert find_extern_variables(src) == [], src
            assert find_extern_variables(src, include_definitions=True) == [], src


class TestParsePreservesLegacyBytes:
    def test_cp1252_bytes_do_not_shift_string_spans(self) -> None:
        """Invalid-as-UTF-8 bytes must not be expanded to U+FFFD (3 bytes)
        before parsing — that shifted every later offset and made
        protected_spans miss the string literal after a CP1252 comment."""
        from rebrew.c_syntax.parser import protected_spans

        # 0xE9 is 'é' in cp1252; not a valid UTF-8 lead byte.
        raw = b'// Caf\xe9\nchar *s = "keep";\n'
        spans = protected_spans(raw)
        assert spans, "expected a protected string span"
        assert raw[spans[0][0] : spans[0][1]] == b'"keep"'

    def test_legacy_bytes_roundtrip_through_proto(self) -> None:
        from rebrew.c_syntax.parser import node_text, parse_c_source

        # Source with cp1252 byte decoded via surrogateescape
        src = b'char *s = "Caf\xe9";\n'.decode("utf-8", errors="surrogateescape")
        tree, src_bytes = parse_c_source(src)

        def find_lit(n):
            if n.type == "string_literal":
                return n
            for c in n.children:
                res = find_lit(c)
                if res:
                    return res
            return None

        lit = find_lit(tree.root_node)
        assert lit is not None
        txt = node_text(lit, src_bytes)
        assert txt == '"Caf\udce9"'
        # Must re-encode to the original raw bytes, not U+FFFD replacement
        assert txt.encode("utf-8", errors="surrogateescape") == b'"Caf\xe9"'


class TestTypeFromDeclaration:
    def test_simple_extern(self) -> None:
        assert type_from_declaration("extern int g_count;", "g_count") == "int"

    def test_array_suffix(self) -> None:
        assert type_from_declaration("char g_buf[64];", "g_buf") == "char[64]"

    def test_wrong_name_returns_none(self) -> None:
        assert type_from_declaration("int g_a;", "g_b") is None

    def test_empty_decl_returns_none(self) -> None:
        assert type_from_declaration("", "x") is None

    def test_pointer_to_array_keeps_the_pointee(self) -> None:
        """``char (*row)[4]`` is a pointer to four chars.

        The name sat inside parentheses, so the type stopped at
        ``char (*`` and the ``[4]`` was dropped. ``int (counts[4])`` is
        four ints. ``int (*table[4])`` stays an array of pointers.
        """
        assert type_from_declaration("char (*row)[4];", "row") == "char (*)[4]"
        assert type_from_declaration("extern char (**ptrs)[4];", "ptrs") == "char (**)[4]"
        assert type_from_declaration("int (*table[4]);", "table") == "int (*[4])"
        assert type_from_declaration("int (counts[4]);", "counts") == "int[4]"
        assert type_from_declaration("int *table[4];", "table") == "int *[4]"

    def test_cdecl_and_const_pointer_keeps_the_pointee(self) -> None:
        """``char (__cdecl *row)[4]`` is still a pointer to four chars.

        ``__cdecl`` or ``const`` sat inside the parentheses, so the type
        stopped at the star and dropped ``[4]`` or ``(int)``.
        """
        assert (
            type_from_declaration("extern char (__cdecl *row)[4];", "row") == "char (__cdecl *)[4]"
        )
        assert type_from_declaration("extern char (* const row)[4];", "row") == "char (* const)[4]"
        assert (
            type_from_declaration("extern char (* volatile row)[4];", "row")
            == "char (* volatile)[4]"
        )
        assert (
            type_from_declaration("extern void (__cdecl *cb)(int);", "cb")
            == "void (__cdecl *)(int)"
        )
        assert (
            type_from_declaration("extern void (* const cb)(int);", "cb") == "void (* const)(int)"
        )
        assert (
            type_from_declaration("extern void (WINAPI *cb)(int);", "cb") == "void (WINAPI *)(int)"
        )


class TestVariableInventory:
    def test_function_uses_match_filtered_walks(self) -> None:
        from rebrew.c_syntax.parser import find_c_function_definitions, find_variable_roles

        source = (
            "extern int shared, first, second;\n"
            "int *p = &shared;\n"
            "int f(int second) { return first + second; }\n"
            "int g(void) { int first = 1; return first + second; }\n"
        )
        per_function: dict[int, set[str]] = {}
        all_roles = find_variable_roles(source, function_uses=per_function)
        assert all_roles == find_variable_roles(source)
        # Pin the exact split: an empty ``find_c_function_definitions``
        # (or a per-function map that never fills) would skip the loop
        # below and pass vacuously, and ``all_roles`` equality alone
        # would pass if both calls mis-attributed the same names.
        assert per_function == {3: {"first"}, 4: {"second"}}
        assert find_c_function_definitions(source) == [("f", 3), ("g", 4)]
        global_uses = find_variable_roles(source, function_filter=lambda _: False)[2]
        assert global_uses == {"shared"}
        for _, line in find_c_function_definitions(source):
            filtered = find_variable_roles(
                source, function_filter=lambda n, wanted=line: n == wanted
            )[2]
            assert global_uses | per_function[line] == filtered

    @pytest.mark.parametrize("convention", ["__cdecl", "__stdcall", "__fastcall", "WINAPI"])
    @pytest.mark.parametrize("assembly", ["", "void f(void) { __asm {\n ret\n} }\n"])
    def test_function_pointer_preserves_calling_convention(
        self, convention: str, assembly: str
    ) -> None:
        declaration = (
            f"extern int ({convention} *callback)(\n    void *, unsigned int,\n    void *);"
        )
        variables = find_extern_variables(assembly + declaration)
        assert len(variables) == 1
        assert variables[0].type_str == f"int ({convention} *)(void *, unsigned int, void *)"
        assert variables[0].declaration == declaration
        assert variables[0].line == assembly.count("\n") + 1
        from rebrew.c_syntax.parser import find_variable_roles

        assert find_variable_roles(assembly + declaration) == (set(), {"callback"}, set())

    def test_mixed_function_and_pointer_declarations(self) -> None:
        variables = find_extern_variables("extern int function(void), *object;")
        assert [(v.name, v.type_str) for v in variables] == [("object", "int *")]

    def test_function_pointer_definition_and_named_parameters(self) -> None:
        variables = find_extern_variables(
            "void (__cdecl *callback)(int value);", include_definitions=True
        )
        assert len(variables) == 1
        assert variables[0].name == "callback"
        assert variables[0].type_str == "void (__cdecl *)(int)"
        from rebrew.c_syntax.parser import find_variable_roles

        assert find_variable_roles("void (*callback)(void);") == ({"callback"}, set(), set())

    @pytest.mark.parametrize("directive", ["#elifdef", "#elifndef"])
    def test_definitions_under_elifdef_are_found(self, directive: str) -> None:
        """tree-sitter parses ``#elifdef``/``#elifndef`` as ``preproc_elifdef``."""
        from rebrew.c_syntax.parser import find_c_function_definitions, function_signatures

        source = (
            f"#ifdef A\nint a(void) {{ return 0; }}\n{directive} B\n"
            "int b(int x) { return x; }\n#endif\n"
        )
        assert find_c_function_definitions(source) == [("a", 2), ("b", 4)]
        assert function_signatures(source) == {"a": "int a(void)", "b": "int b(int x)"}

    def test_definition_in_a_recovered_class_body_is_found(self) -> None:
        """Error recovery leaves ``set`` under a top-level block and label, which the walks
        skipped; the walk before 6.119.0 found it."""
        from rebrew.c_syntax.parser import (
            clear_parse_caches,
            find_c_function_definitions,
            function_signatures,
        )

        source = (
            "template <class T>\nclass Arr {\npublic:\n   ~Arr() {\n      n = 0;\n   }\n"
            "   void set(int k) {\n      n = k;\n   }\n};\n"
        )
        clear_parse_caches()
        assert find_c_function_definitions(source) == [("set", 7)]
        clear_parse_caches()
        assert function_signatures(source) == {"set": "void set(int k)"}

    def test_conditionals_keep_definitions_and_ignore_directive_names(self) -> None:
        from rebrew.c_syntax.parser import find_variable_roles

        source = "#ifdef global\nint global;\n#else\nint other;\n#endif\n"
        assert {v.name for v in find_extern_variables(source, include_definitions=True)} == {
            "global",
            "other",
        }
        assert find_variable_roles(source) == ({"global", "other"}, set(), set())

    @pytest.mark.parametrize("directive", ["#elifdef B", "#elifndef B"])
    def test_a_use_under_elifdef_is_a_use(self, directive: str) -> None:
        """The roles walk skipped ``#elifdef`` branches, so ``h`` read as unused."""
        from rebrew.c_syntax.parser import clear_parse_caches, find_variable_roles

        source = (
            "int g;\nint h;\n#ifdef A\nint f(void) { return g; }\n"
            f"{directive}\nint f(void) {{ return h; }}\n#endif\n"
        )
        clear_parse_caches()
        assert find_variable_roles(source) == ({"g", "h"}, set(), {"g", "h"})

    @pytest.mark.parametrize(
        "assembly",
        [
            "__asm {\nL1:\n mov eax, global\n jmp L1\n}",
            "__asm mov eax, global\n__asm ret",
            "__asm {\n mov eax, global ; mention_not_a_use\n ret\n}",
        ],
    )
    def test_msvc_assembly_preserves_following_globals_and_operand_uses(
        self, assembly: str
    ) -> None:
        from rebrew.c_syntax.parser import find_variable_roles

        source = f"extern int global;\nvoid f(void) {{\n{assembly}\n}}\nint after;\n"
        assert {v.name for v in find_extern_variables(source, include_definitions=True)} == {
            "global",
            "after",
        }
        definitions, declarations, uses = find_variable_roles(source)
        assert definitions == {"after"}
        assert declarations == {"global"}
        assert uses == {"global"}

    def test_compiler_words_in_literals_comments_and_macros_remain_opaque(self) -> None:
        from rebrew.c_syntax.parser import find_variable_roles

        source = '#define CODE __asm { global }\nchar *text = "__asm { global }";\n/* __asm { global } */\nint after;\n'
        assert find_variable_roles(source) == ({"text", "after"}, set(), set())

    def test_nested_local_shadow_does_not_hide_outer_use(self) -> None:
        from rebrew.c_syntax.parser import find_variable_roles

        source = "int global; void f(void) { { int global; global = 1; } global = 2; }"
        assert find_variable_roles(source) == ({"global"}, set(), {"global"})


def test_function_returning_function_pointer_is_not_variable_storage() -> None:
    source = "extern int (*factory(void))(int); extern int (*callback)(int);"
    assert [v.name for v in find_extern_variables(source)] == ["callback"]


def test_find_extern_variables_skips_a_declaration_with_a_parse_error() -> None:
    """Hypothesis found this: error recovery handed back name 'long' and an unbalanced type."""
    from rebrew.c_syntax.parser import find_extern_variables

    source = "extern unsigned long a];\nint __cdecl __declspec(unsigned long, int) { return 0; }"
    assert find_extern_variables(source) == []
    assert [v.name for v in find_extern_variables("extern unsigned long a[2];\n")] == ["a"]


class TestReplaceFunctionPrototype:
    @pytest.mark.parametrize(
        "assembly",
        [
            "__asm { mov eax, eax }",
            "__asm mov eax, eax\n",
            "__asm {\nLabel:\n mov ecx, eax\n rep movsd\n}",
        ],
    )
    def test_definition_after_msvc_assembly_retains_every_other_byte(self, assembly: str) -> None:
        from rebrew.c_syntax.parser import replace_function_prototype

        old = "int __cdecl later(int value)"
        new = "int __cdecl later(void* value)"
        source = (
            "/* Grüße */\n"
            f"int prior(void) {{ {assembly} return 0; }}\n"
            f"{old} {{ return value != 0; }}\n"
        )
        assert replace_function_prototype(source, "later", new) == source.replace(old, new)

    def test_non_ascii_function_name_replacement(self) -> None:
        from rebrew.c_syntax.parser import replace_function_prototype

        source = "int café(int value) { return value != 0; }\n"
        assert replace_function_prototype(
            source, "café", "int café(void* value)"
        ) == source.replace("café(int value)", "café(void* value)")

    def test_selected_definition_keeps_its_assembly_body(self) -> None:
        from rebrew.c_syntax.parser import replace_function_prototype

        source = "int __cdecl target(int value) { __asm { mov eax, value } return value != 0; }"
        assert replace_function_prototype(
            source, "target", "int __cdecl target(void* value)"
        ) == source.replace("target(int value)", "target(void* value)")


def test_extern_function_names_reuse_the_definition_tree(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without asm, the extern scan parses the text the definition scan already parsed."""
    import rebrew.c_syntax.parser as parser

    source = "extern int __stdcall reuse_ext(void);\nint __cdecl reuse_def(void) { return 0; }\n"
    parser.find_c_function_definitions(source)
    real_parser, language = parser._get_parser()
    parses = []

    class Counting:
        def parse(self, data: bytes) -> object:
            parses.append(data)
            return real_parser.parse(data)

    monkeypatch.setattr(parser, "_get_parser", lambda: (Counting(), language))
    assert parser.find_extern_function_names(source) == ["reuse_ext"]
    assert parses == []


def test_extern_scan_reports_only_extern_declarations_inside_functions() -> None:
    """A local definition is not a global; an extern inside a definition still is."""
    source = (
        "int plain(void) { int local = 1; return local; }\n"
        "int body(void) { extern int shared; return shared; }\n"
        "int kr(a) extern int a; { return a; }\n"
        "int file_scope = 2;\n"
    )
    names = [v.name for v in find_extern_variables(source, include_definitions=True)]
    assert sorted(names) == ["a", "file_scope", "shared"]


def test_msvc_masking_groups_asm_once_per_source(monkeypatch: pytest.MonkeyPatch) -> None:
    """A repeated masking of the same text reuses its asm token walk."""
    import rebrew.c_syntax.parser as parser

    source = "void mask_once(void) { __asm { mov eax, 1 } }\n"
    original = parser._msvc_asm_token_groups
    calls = []

    def counted(text: str) -> Any:
        calls.append(text)
        return original(text)

    monkeypatch.setattr(parser, "_msvc_asm_token_groups", counted)
    first = parser.mask_msvc_syntax(source)
    assert "mov" not in first and len(first) == len(source)
    assert parser.mask_msvc_syntax(source) == first
    assert len(calls) == 1


def test_function_signatures_walk_each_source_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """A repeated signature scan reuses its walk; callers own the returned dict."""
    import rebrew.c_syntax.parser as parser

    source = "int sig_once(int a) { return a; }\n"
    original = parser._function_trees
    calls = []

    def counted(text: str) -> Any:
        calls.append(text)
        return original(text)

    monkeypatch.setattr(parser, "_function_trees", counted)
    parser.function_signatures(source).clear()
    assert parser.function_signatures(source) == {"sig_once": "int sig_once(int a)"}
    assert parser.find_c_function_definitions(source) == [("sig_once", 1)]
    assert calls == [source]


def test_function_trees_mask_each_source_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Scans of the same text share one MSVC masking; another text is masked again."""
    import rebrew.c_syntax.parser as parser

    source = "int __cdecl trees_once(void) { return 1; }\n"
    original = parser.mask_msvc_syntax
    calls = []

    def counted(text: str) -> str:
        calls.append(text)
        return original(text)

    monkeypatch.setattr(parser, "mask_msvc_syntax", counted)
    assert parser.function_signatures(source) == {"trees_once": "int __cdecl trees_once(void)"}
    assert [name for name, *_ in parser.function_definition_spans(source)] == ["trees_once"]
    assert calls == [source]
    changed = source.replace("trees_once", "trees_twice")
    assert list(parser.function_signatures(changed)) == ["trees_twice"]
    assert calls == [source, changed]


def test_function_definitions_reuse_one_walk_per_source(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A repeated scan of the same text skips the parse; callers own their lists."""
    import rebrew.c_syntax.parser as parser

    source = "int memo_first(void) { return 1; }\nint memo_second(int a) { return a; }\n"
    original = parser._function_trees
    calls = []

    def counted(text: str) -> Any:
        calls.append(text)
        return original(text)

    monkeypatch.setattr(parser, "_function_trees", counted)
    first = parser.find_c_function_definitions(source)
    first.clear()
    assert parser.find_c_function_definitions(source) == [("memo_first", 1), ("memo_second", 2)]
    assert calls == [source]
    changed = source.replace("memo_second", "memo_changed")
    assert parser.find_c_function_definitions(changed)[1] == ("memo_changed", 2)
    assert calls == [source, changed]


def test_variable_inventory_reuses_walk_but_isolates_results(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import rebrew.c_syntax.parser as parser

    source = "int cache_inventory_global = 42;\nextern int cache_inventory_external;\n"
    parser._tls.extern_variable_memo = None
    parser._tls.extern_definition_memo = None
    original = parser._variable_tree
    calls = []

    def counted(text: str) -> tuple[Any, bytes]:
        calls.append(text)
        return original(text)

    monkeypatch.setattr(parser, "_variable_tree", counted)
    first = find_extern_variables(source, include_definitions=True)
    first[0].name = "mutated"
    first.clear()
    assert [v.name for v in find_extern_variables(source, include_definitions=True)] == [
        "cache_inventory_global",
        "cache_inventory_external",
    ]
    assert calls == [source]
    assert [v.name for v in find_extern_variables(source)] == ["cache_inventory_external"]
    changed = source.replace("cache_inventory_global", "changed_global")
    assert find_extern_variables(changed, include_definitions=True)[0].name == "changed_global"


def test_an_unclosed_asm_block_is_skipped_and_a_later_closed_one_is_masked() -> None:
    import rebrew.c_syntax.parser as parser

    source = "int f(void) {\n__asm {\n__asm { nop }\nreturn 0;\n"
    masked = parser.mask_msvc_syntax(source)
    assert len(masked) == len(source)
    assert "nop" not in masked
    assert "return 0;" in masked


@pytest.mark.parametrize(
    ("scan", "expected"),
    [("msvc_asm_spans", []), ("find_variable_roles", (set(), set(), {"f"}))],
)
def test_unclosed_asm_blocks_cost_linear_work(scan: str, expected: object) -> None:
    """k unclosed ``__asm {`` lines make about k steps, not a scan to the end per block.

    Both the masking and the variable-scope walk match an ``__asm {`` to its ``}``. Python line
    events inside the parser module count the work, so the bound does not depend on the host's
    speed.
    """
    import sys

    import rebrew.c_syntax.parser as parser

    lines = 400
    source = "int f(void) {\n" + "__asm {\n" * lines
    events = [0]

    def tracer(frame: FrameType, event: str, _arg: object) -> Any:
        if frame.f_code.co_filename != parser.__file__:
            return None
        if event == "line":
            events[0] += 1
        return tracer

    previous = sys.gettrace()
    sys.settrace(tracer)
    try:
        found = getattr(parser, scan)(source)
    finally:
        sys.settrace(previous)
    assert found == expected
    # Measured 46 (masking) and 72 (roles) per line at 400 to 1,600 lines; ~2,460 before the fix.
    assert events[0] <= 100 * lines


def test_rewrite_casts_finds_a_cast_beside_a_long_expression() -> None:
    """A 2,000-term sum is a tree 2,000 levels deep; a per-level walk raised RecursionError."""
    from rebrew.c_syntax.cast_rewrite import rewrite_casts

    terms = " + ".join(f"z{k}" for k in range(2000))
    source = "".join(f"extern int z{k};\n" for k in range(2000)) + (
        f"int f(void) {{ int *p = (int *)0x1000; return *p + {terms}; }}\n"
    )
    text, rows = rewrite_casts(source, {"f": {0x1000: "&g_table"}}, set())
    assert "(int *)&g_table" in text
    assert [row["count"] for row in rows] == [1]


#: Levels of nesting that passed Python's recursion limit in a per-level tree walk.
_DEEP = 2000
_DEEP_INIT = "int x = " + "(" * _DEEP + "1" + ")" * _DEEP + ";\n"
#: A decompiled function the known-names pass rewrites (a0 is a command_s), with a deep expression.
_DEEP_FUNCTION = (
    "unsigned int named_sample(void *a0)\n{\n  int v = "
    + "(" * _DEEP
    + "1"
    + ")" * _DEEP
    + ";\n  return ((unsigned int *)a0)[4];\n}\n"
)


def _deep_entry(name: str, tmp_path: Path) -> object:
    """Run the named C-tree entry point on a 2,000-deep input; its result."""
    from rebrew.c_syntax.name_decomp import apply_known_names
    from rebrew.c_syntax.parser import iter_function_name_and_proto, protected_spans
    from rebrew.c_syntax.signature_parser import (
        extract_function_prototypes,
        extract_function_signatures,
    )
    from rebrew.c_syntax.types import parse_structs, rewrite_param_type
    from rebrew.source.layout import source_layout

    source = tmp_path / "deep.c"
    function = "int f(void) { return 0; }\n"
    match name:
        case "protected_spans":
            return protected_spans(_DEEP_INIT)
        case "iter_function_name_and_proto":
            return [n for n, _p in iter_function_name_and_proto(_DEEP_INIT + function)]
        case "find_c_function_definitions":
            return find_c_function_definitions(_DEEP_INIT + function)
        case "find_extern_variables":
            return [v.name for v in find_extern_variables(_DEEP_INIT + "extern int y;\n")]
        case "type_from_declaration":
            return type_from_declaration("int " + "*" * _DEEP + "p", "p")
        case "parse_structs":
            return parse_structs("struct S { int " + "*" * _DEEP + "p; };\n")["S"].size
        case "rewrite_param_type":
            rewritten = rewrite_param_type(
                _DEEP_INIT + "int f(int a) { return a; }\n", "f", 0, "long"
            )
            return rewritten is not None and "int f(long a)" in rewritten
        case "extract_function_signatures":
            source.write_text(_DEEP_INIT + function, encoding="utf-8")
            return [n for n, _sig in extract_function_signatures(source)]
        case "function_pointer_parameter":
            source.write_text("void f(int (" + "*" * _DEEP + "fp)(void)) { }\n", encoding="utf-8")
            return [n for n, _sig in extract_function_signatures(source)]
        case "extract_function_prototypes":
            source.write_text("int " + "*" * _DEEP + "f(void);\n", encoding="utf-8")
            return len(list(extract_function_prototypes(source)))
        case "apply_known_names":
            definitions = {
                "command_s": "typedef struct command_s { char gap[16]; int named; } command_s;"
            }
            return (
                "a0->named" in apply_known_names(_DEEP_FUNCTION, definitions, pointer_width=8).code
            )
        case "source_layout":
            text = "#if A\n" * _DEEP + function + "#endif\n" * _DEEP
            return [s.kind for s in source_layout(text)[1] if s.kind == "function"]
    raise AssertionError(name)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("protected_spans", []),
        ("iter_function_name_and_proto", ["f"]),
        ("find_c_function_definitions", [("f", 2)]),
        ("find_extern_variables", ["y"]),
        ("type_from_declaration", "int " + "*" * _DEEP),
        ("parse_structs", 4),
        ("rewrite_param_type", True),
        ("extract_function_signatures", ["f"]),
        ("function_pointer_parameter", ["f"]),
        ("extract_function_prototypes", 1),
        ("apply_known_names", True),
        ("source_layout", ["function"]),
    ],
)
def test_a_tree_2000_levels_deep_is_walked(name: str, expected: object, tmp_path: Path) -> None:
    """Each walk over a C tree kept one Python frame per level and raised RecursionError here."""
    assert _deep_entry(name, tmp_path) == expected


def test_nested_sizeof_array_bounds_fold_to_a_cap() -> None:
    """Each ``sizeof(int[...])`` re-entered the array shape; 2,000 of them raised RecursionError."""
    from rebrew.c_syntax.parser import array_type_shape

    def nested(depth: int) -> str:
        bound = "1"
        for _ in range(depth):
            bound = f"sizeof(int[{bound}])"
        return f"int[{bound}]"

    assert array_type_shape(nested(10)) == ("int", (4**10,))
    # Past the cap the bound is unknown and stays its text, as an over-large value does.
    # A bare ``isinstance(..., str)`` also passes ``""``, ``"?"``, or any other
    # placeholder that is not the nested subscript the caller wrote.
    deep = nested(2000)
    assert array_type_shape(deep) == ("int", (deep[len("int[") : -1],))


def test_c_quotient_folds_without_float_rounding() -> None:
    """``(3 * 2**52 - 1) / 3`` truncates to ``2**52 - 1``, never ``2**52``.

    The old float lane computed ``int(left / right)``: the exact quotient
    ``2**52 - 1/3`` rounds through a float, and truncating a rounded-up
    quotient names a bound one too large. The fold now keeps the
    toward-zero quotient in integers (_c_quot/_c_rem), so the bound below
    stays exact, and negative operands truncate toward zero (C
    semantics), not toward negative infinity (Python ``//``).
    """
    from rebrew.c_syntax.parser import _c_quot, _c_rem, array_type_shape

    assert _c_quot(3 * 2**52 - 1, 3) == 2**52 - 1
    assert _c_quot(-7, 2) == -3
    assert _c_quot(7, -2) == -3
    assert _c_quot(-7, -2) == 3
    assert _c_rem(-7, 2) == -1
    assert _c_rem(7, -2) == 1
    assert array_type_shape("int[(0 - 7) / 2 + 10]") == ("int", (7,))


@pytest.mark.parametrize("blocks", [100, 200, 400, 800])
def test_brace_split_conditionals_parse_a_bounded_number_of_variants(
    blocks: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each block whose opening line differs between #ifdef branches was its own whole-source parse."""
    import rebrew.c_syntax.parser as parser

    source = "".join(
        f"#ifdef A\nvoid f{k}(void) {{\n#else\nvoid f{k}(int x) {{\n#endif\n    return;\n}}\n"
        for k in range(blocks)
    )
    parses = [0]
    real_parse = parser.parse_c_source

    def counted(text: Any) -> Any:
        parses[0] += 1
        return real_parse(text)

    monkeypatch.setattr(parser, "parse_c_source", counted)
    found = parser.find_c_function_definitions(source)
    # Each block defines f<k> twice: the #ifdef prototype on its line 2, the #else one on line 4.
    expected = {(f"f{k}", 7 * k + line) for k in range(blocks) for line in (2, 4)}
    assert set(found) == expected
    assert parses[0] <= 8


def test_definitions_on_one_line_come_in_one_order_in_every_process() -> None:
    """Names that start on the same line were ordered by set iteration, which differs per process."""
    source = " ".join(f"int f{k}(void) {{ return {k}; }}" for k in range(6)) + "\n"
    script = (
        "import sys\n"
        "from rebrew.c_syntax.parser import find_c_function_definitions\n"
        "print(find_c_function_definitions(sys.stdin.read()))\n"
    )
    outputs = outputs_under_hash_seeds(script, source)
    assert outputs[0] == repr([(f"f{k}", 1) for k in range(6)]) + "\n"
    assert set(outputs) == {outputs[0]}
