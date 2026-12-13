"""Address anchors locate syntax while metadata owns classification and state."""

lazy from pathlib import Path

import pytest

from rebrew.metadata.anchors import add_address_anchor, parse_address_anchors


class TestAddressAnchors:
    @pytest.mark.parametrize(
        "line",
        ["int f(void) { return 0; } int g_x;", "int f(void) { return 0; } int arr[] = {\n1, 2 };"],
    )
    def test_a_variable_after_a_function_on_the_anchored_line_is_ambiguous(self, line: str) -> None:
        with pytest.raises(ValueError, match="exactly one declaration"):
            parse_address_anchors(f"/* ADDRESS: GAME 0x401000 */\n{line}\n")
        one_line = "/* ADDRESS: GAME 0x401000 */\nint f(void) { return 0; }\n"
        assert [a.name for a in parse_address_anchors(one_line)] == ["f"]

    def test_va_past_sixteen_hex_digits_is_rejected(self) -> None:
        # cli.parse_va bounds VAs at the signed-64-bit VA_MAX (16 hex
        # digits); an anchor past it would mint a TOML key no reader parses.
        source = "// ADDRESS: SERVER 0x" + "f" * 17 + "\nint entry(void) { return 0; }\n"
        with pytest.raises(ValueError, match="hexadecimal va"):
            parse_address_anchors(source)
        padded = "// ADDRESS: SERVER 0x" + "0" * 40 + "1000\nint entry(void) { return 0; }\n"
        assert parse_address_anchors(padded)[0].va == 0x1000

    @pytest.mark.parametrize("blank", [" ", "　", "\x1c", "\x85", " \t "])
    @pytest.mark.parametrize(
        "declaration",
        # The fast anchored-function path, and the full parse a header comment sends it to.
        ["void f(void) {}", "void /* full parse */ f(void) {}"],
    )
    def test_a_line_of_non_ascii_whitespace_is_blank(self, blank: str, declaration: str) -> None:
        source = f"/* ADDRESS: GAME 0x401000 */\n{blank}\n{declaration}\n"
        assert [(a.va, a.name) for a in parse_address_anchors(source)] == [(0x401000, "f")]

    def test_worker_refuses_custom_syntax_even_if_anchors_were_cached(self) -> None:
        from rebrew.config import (
            AddressCommentFormat,
            worker_address_comments,
        )
        from rebrew.errors import WorkerAddressCommentPatternError

        syntax = AddressCommentFormat(
            regex=r"TAG (?P<module>[A-Z]+) (?P<va>0x[0-9]+)",
            template="/* TAG $module $va */",
        )
        source = "// TAG SERVER 0x0\nint entry(void) { return 0; }\n"
        assert parse_address_anchors(source, syntax=syntax)[0].va == 0
        with worker_address_comments():
            with pytest.raises(WorkerAddressCommentPatternError, match="address_comments.regex"):
                parse_address_anchors(source, syntax=syntax)
            standard = source.replace("TAG", "ADDRESS:")
            assert parse_address_anchors(standard)[0].va == 0

    def test_address_comment_body_limit(self) -> None:
        from rebrew.config import ADDRESS_COMMENT_BODY_MAX_CHARS

        prefix, suffix = "ADDRESS: ", " 0x0"
        module = "A" * (ADDRESS_COMMENT_BODY_MAX_CHARS - len(prefix) - len(suffix))
        source = f"// {prefix}{module}{suffix}\nint entry(void) {{ return 0; }}\n"
        assert parse_address_anchors(source)[0].module == module
        with pytest.raises(ValueError, match="full-line ADDRESS"):
            parse_address_anchors(source.replace(module, module + "A"))

    def test_address_comment_body_limit_counts_nfc_code_points(self) -> None:
        from rebrew.config import ADDRESS_COMMENT_BODY_MAX_CHARS

        prefix, suffix = "ADDRESS: ", " 0x0"
        # NFD spelling: raw len is twice the NFC count, so a len()-only
        # fast path would wrongly refuse a body at the NFC limit.
        module_nfd = "é" * (ADDRESS_COMMENT_BODY_MAX_CHARS - len(prefix) - len(suffix))
        source = f"// {prefix}{module_nfd}{suffix}\nint entry(void) {{ return 0; }}\n"
        assert parse_address_anchors(source)

    def test_function_under_elifdef_binds(self) -> None:
        """An anchor on a function in an ``#elifdef`` block used to raise 'exactly one declaration'."""
        source = (
            "#ifdef A\nint a(void) { return 0; }\n#elifdef B\n"
            "// ADDRESS: SERVER 0x10001000\nint b(void) { return 1; }\n#endif\n"
        )
        anchors = parse_address_anchors(source)
        assert [(a.module, a.va, a.name, a.kind) for a in anchors] == [
            ("SERVER", 0x10001000, "b", "FUNCTION")
        ]

    def test_functions_variables_constants_and_shared_targets(self) -> None:
        source = (
            "// ADDRESS: SERVER 0x10001000\n// ADDRESS: CLIENT 0x401000\n"
            "int\nf(int x) { return x; }\n"
            "/* ADDRESS: SERVER 0x10002000 */\nint g;\n"
            '// ADDRESS: CLIENT 0x402000\nstatic const char message[] = "hello";\n'
            "// ADDRESS: SERVER 0x10003000\nextern int (*callback)(void);\n"
        )
        anchors = parse_address_anchors(source)
        assert [(a.module, a.va, a.name, a.kind) for a in anchors] == [
            ("SERVER", 0x10001000, "f", "FUNCTION"),
            ("CLIENT", 0x401000, "f", "FUNCTION"),
            ("SERVER", 0x10002000, "g", "DATA"),
            ("CLIENT", 0x402000, "message", "DATA"),
            ("SERVER", 0x10003000, "callback", "DATA"),
        ]
        assert anchors[0].definition_line == anchors[1].definition_line == 3

    @pytest.mark.parametrize(
        "source",
        [
            "// ADDRESS: S 0x1000\n",
            "// ADDRESS: S nope\nint x;\n",
            "// ADDRESS: S 0x1000\nint a, b;\n",
            '// ADDRESS: S 0x1000\n#include "x.h"\nint x;\n',
            "// ADDRESS: S 0x1000\nf();\nint x;\n",
            "int x; // ADDRESS: S 0x1000\nint y;\n",
        ],
    )
    def test_refuses_malformed_or_ambiguous_binding(self, source: str) -> None:
        with pytest.raises(ValueError, match="line 1:"):
            parse_address_anchors(source)

    def test_refuses_two_same_module_anchors_on_one_declaration(self) -> None:
        """A function anchor stacked over a variable's anchor bound both VAs to
        the variable; one declaration cannot sit at two addresses in a target."""
        source = (
            "/* ADDRESS: CORSAIRS 0x00408785 */\n\n"
            "/* ADDRESS: CORSAIRS 0x004d1a3a */\n"
            "static unsigned int DAT_004d1a3a = 0;\n\n"
            "unsigned int fcn_00408785(void) { return DAT_004d1a3a; }\n"
        )
        with pytest.raises(
            ValueError,
            match=r"line 1: CORSAIRS anchors 0x408785 \(line 1\) and 0x4d1a3a \(line 3\) "
            r"both bind 'DAT_004d1a3a' at line 4",
        ):
            parse_address_anchors(source)

    def test_strings_and_disabled_comment_text_are_not_anchors(self) -> None:
        assert parse_address_anchors('char *s = "// ADDRESS: S 0x1000";\n') == []
        assert parse_address_anchors("/* disabled\n// ADDRESS: S 0x1000\n*/\nint x;") == []

    def test_writer_stacks_targets_and_preserves_crlf(self) -> None:
        source = "int f(void) { return 1; }\r\n"
        first = add_address_anchor(source, "S", 0x1000, "f")
        both = add_address_anchor(first, "C", 0x2000, "f")
        assert "\n" not in both.replace("\r\n", "")
        assert [a.module for a in parse_address_anchors(both)] == ["S", "C"]
        assert add_address_anchor(both, "S", 0x1000, "f") == both


class TestAnchorCache:
    def test_cached_results_are_isolated_and_edits_revalidated(self) -> None:
        source = "// ADDRESS: CACHE 0x1000\nint cache_identity;\n"
        first = parse_address_anchors(source)
        first.clear()
        assert parse_address_anchors(source)[0].name == "cache_identity"
        changed = source.replace("cache_identity", "changed_identity")
        assert parse_address_anchors(changed)[0].name == "changed_identity"
        with pytest.raises(ValueError, match="exactly one"):
            parse_address_anchors(source.replace("int cache_identity;", "int a, b;"))

    def test_cache_retention_is_bounded(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from collections import OrderedDict

        from rebrew.metadata import anchors

        monkeypatch.setattr(anchors, "_ANCHOR_CACHE", OrderedDict())
        monkeypatch.setattr(anchors, "_ANCHOR_CACHE_CHARS", 0)
        monkeypatch.setattr(anchors, "_ANCHOR_CACHE_MAX_CHARS", 100)
        monkeypatch.setattr(anchors, "_ANCHOR_CACHE_MAX_ENTRIES", 2)
        for i in range(10):
            parse_address_anchors(f"// ADDRESS: CACHE 0x{i:04x}\nint value_{i};\n")
            assert len(anchors._ANCHOR_CACHE) <= 2
            assert anchors._ANCHOR_CACHE_CHARS <= 100
        oversized = "// ADDRESS: CACHE 0x1000\nint value;\n" + " " * 101
        assert parse_address_anchors(oversized)[0].name == "value"
        assert all(key[0] != oversized for key in anchors._ANCHOR_CACHE)


class TestNativeCommentQueries:
    def test_metadata_comments_keep_source_order_and_ignore_function_bodies(self) -> None:
        from rebrew.metadata.anchors import metadata_comments

        source = (
            'char *text = "/* STATUS: EXACT */";\n'
            "/* NAME: first */\n"
            "void f(void) { /* STATUS: EXACT */ { /* NAME: local */ } }\n"
            "#if FEATURE\n/* SIZE: 4 */\n#endif\n"
        )
        assert metadata_comments(source) == [(2, "NAME"), (5, "SIZE")]

    def test_metadata_comments_query_each_source_once(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A repeated check of the same text reuses its result; callers own their lists."""
        import rebrew.metadata.anchors as anchors
        from rebrew.c_syntax.parser import comment_nodes

        source = "/* NAME: memo_once */\nint memo_once;\n"
        original = comment_nodes
        calls = []

        def counted(tree: object) -> list[object]:
            calls.append(tree)
            return original(tree)

        monkeypatch.setattr(anchors, "comment_nodes", counted)
        first = anchors.metadata_comments(source)
        first.clear()
        assert anchors.metadata_comments(source) == [(1, "NAME")]
        assert len(calls) == 1
        assert anchors.metadata_comments(source.replace("NAME", "SIZE")) == [(1, "SIZE")]
        assert len(calls) == 2

    def test_metadata_comments_parse_only_text_with_a_reserved_key(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Without any ``KEY:`` text no comment can be reported, so nothing is parsed."""
        import rebrew.metadata.anchors as anchors

        def refuse(_source: object) -> object:
            raise AssertionError("parsed")

        monkeypatch.setattr(anchors, "parse_c_source", refuse)
        assert anchors.metadata_comments("// ADDRESS: SERVER 0x1000\nint a; /* note: x */\n") == []
        monkeypatch.undo()
        assert anchors.metadata_comments("int a; /* NOTE: x */\n") == [(1, "NOTE")]

    def test_comments_within_function_still_bind_address_anchors(self) -> None:
        source = "void f(void) {\n// ADDRESS: TEST 0x1000\nextern int value;\n}\n"
        anchors = parse_address_anchors(source)
        assert [(a.name, a.kind, a.definition_line) for a in anchors] == [("value", "DATA", 3)]


class TestCppAnchorsAndSymbol:
    def test_cpp_methods_const_ctors_dtors_and_ref_returns(self) -> None:
        source = (
            "// ADDRESS: APP 0x1000\n"
            "int Foo::bar(int x) const { return x; }\n"
            "// ADDRESS: APP 0x1020\n"
            "Foo::Foo(int x) : a_(x), b_{0} { }\n"
            "// ADDRESS: APP 0x1040\n"
            "Foo::~Foo() noexcept { }\n"
            "// ADDRESS: APP 0x1060\n"
            "Foo& Foo::self_ref() { return *this; }\n"
            "// ADDRESS: APP 0x1080\n"
            "const Foo* Foo::self_ptr() const { return this; }\n"
            "// ADDRESS: APP 0x10a0\n"
            "std::shared_ptr<std::iostream> GetObj::Body() const { return nullptr; }\n"
            "// ADDRESS: APP 0x10c0\n"
            "Foo&& move_foo(Foo& x) { return static_cast<Foo&&>(x); }\n"
        )
        anchors = parse_address_anchors(source)
        assert [(a.va, a.name, a.kind) for a in anchors] == [
            (0x1000, "Foo::bar", "FUNCTION"),
            (0x1020, "Foo::Foo", "FUNCTION"),
            (0x1040, "Foo::~Foo", "FUNCTION"),
            (0x1060, "Foo::self_ref", "FUNCTION"),
            (0x1080, "Foo::self_ptr", "FUNCTION"),
            (0x10A0, "GetObj::Body", "FUNCTION"),
            (0x10C0, "move_foo", "FUNCTION"),
        ]
        assert "const" in anchors[0].prototype

    def test_cpp_operators(self) -> None:
        source = (
            "// ADDRESS: APP 0x2000\n"
            "Foo& Foo::operator=(const Foo& other) { return *this; }\n"
            "// ADDRESS: APP 0x2020\n"
            "bool Foo::operator==(const Foo& other) const { return true; }\n"
            "// ADDRESS: APP 0x2040\n"
            "int& Foo::operator[](size_t idx) { return data[idx]; }\n"
            "// ADDRESS: APP 0x2060\n"
            "void Foo::operator()(int x) const { }\n"
            "// ADDRESS: APP 0x2080\n"
            "Foo* Foo::operator->() { return this; }\n"
            "// ADDRESS: APP 0x20a0\n"
            "bool operator!=(const Foo& a, const Foo& b) { return false; }\n"
            "// ADDRESS: APP 0x20c0\n"
            "Foo::operator bool() const { return true; }\n"
            "// ADDRESS: APP 0x20e0\n"
            "void* operator new[](size_t n) { return nullptr; }\n"
        )
        anchors = parse_address_anchors(source)
        assert [(a.va, a.name, a.kind) for a in anchors] == [
            (0x2000, "Foo::operator=", "FUNCTION"),
            (0x2020, "Foo::operator==", "FUNCTION"),
            (0x2040, "Foo::operator[]", "FUNCTION"),
            (0x2060, "Foo::operator()", "FUNCTION"),
            (0x2080, "Foo::operator->", "FUNCTION"),
            (0x20A0, "operator!=", "FUNCTION"),
            (0x20C0, "Foo::operator bool", "FUNCTION"),
            (0x20E0, "operator new[]", "FUNCTION"),
        ]

    def test_cpp_namespaces(self) -> None:
        source = (
            "namespace acme {\n"
            "// ADDRESS: APP 0x3000\n"
            "void helper(int x) { }\n"
            "namespace detail {\n"
            "// ADDRESS: APP 0x3020\n"
            "std::string Client::serviceName() const { return s; }\n"
            "// ADDRESS: APP 0x3040\n"
            "Client::~Client() { }\n"
            "} // namespace detail\n"
            "} // namespace acme\n"
        )
        anchors = parse_address_anchors(source)
        assert [(a.va, a.name, a.kind) for a in anchors] == [
            (0x3000, "helper", "FUNCTION"),
            (0x3020, "Client::serviceName", "FUNCTION"),
            (0x3040, "Client::~Client", "FUNCTION"),
        ]

    def test_symbol_comment_paired_with_address_anchor(self) -> None:
        from rebrew.metadata.anchors import metadata_comments

        source = (
            "// ADDRESS: APP 0x4000\n"
            "// SYMBOL: _ZN3Foo3barEi\n"
            "int Foo::bar(int x) const { return x; }\n"
            "// SYMBOL: _ZN3Foo3barEv\n"
            "// ADDRESS: APP 0x4020\n"
            "int Foo::bar() const { return 0; }\n"
            "// ADDRESS: APP_A 0x4040\n"
            "// ADDRESS: APP_B 0x5040\n"
            "// SYMBOL: _ZN3FooD1Ev\n"
            "Foo::~Foo() { }\n"
            "// ADDRESS: APP_A 0x4060\n"
            "// SYMBOL: _ZN3Foo3bazEi\n"
            "// ADDRESS: APP_B 0x5060\n"
            "// SYMBOL: _ZN3Foo3bazEl\n"
            "void Foo::baz(int x) { }\n"
        )
        assert metadata_comments(source) == []
        anchors = parse_address_anchors(source)
        assert [(a.module, a.va, a.name, a.symbol) for a in anchors] == [
            ("APP", 0x4000, "Foo::bar", "_ZN3Foo3barEi"),
            ("APP", 0x4020, "Foo::bar", "_ZN3Foo3barEv"),
            ("APP_A", 0x4040, "Foo::~Foo", "_ZN3FooD1Ev"),
            ("APP_B", 0x5040, "Foo::~Foo", "_ZN3FooD1Ev"),
            ("APP_A", 0x4060, "Foo::baz", "_ZN3Foo3bazEi"),
            ("APP_B", 0x5060, "Foo::baz", "_ZN3Foo3bazEl"),
        ]

    def test_standalone_symbol_comment_still_rejected_by_metadata_comments(self) -> None:
        from rebrew.metadata.anchors import metadata_comments

        source = "// SYMBOL: _legacy_sym\nvoid legacy(void) {}\n"
        assert metadata_comments(source) == [(1, "SYMBOL")]

    def test_malformed_paired_symbol_comment_raises(self) -> None:
        source = "// ADDRESS: APP 0x4000\n// SYMBOL: bad sym with spaces\nvoid f(void) {}\n"
        with pytest.raises(ValueError, match="full-line SYMBOL"):
            parse_address_anchors(source)

    def test_symbol_propagates_to_source_bindings(self, tmp_path: Path) -> None:
        from rebrew.metadata.bindings import read_source_bindings

        cpp = tmp_path / "sample.cpp"
        cpp.write_text(
            "// ADDRESS: APP 0x4000\n"
            "// SYMBOL: _ZNK3Foo3barEi\n"
            "int Foo::bar(int x) const { return x; }\n",
            encoding="utf-8",
        )
        bindings = read_source_bindings(cpp, target_name="APP")
        assert len(bindings) == 1
        assert bindings[0].name == "Foo::bar"
        assert bindings[0].symbol == "_ZNK3Foo3barEi"
        assert bindings[0].va == 0x4000

    @pytest.mark.parametrize(
        ("declaration", "name"),
        [
            ("void A<B<C>>::f() {}", "A<B<C>>::f"),
            ("cooperator f(int (*cb)(void)) { return cb(); }", "f"),
            ("void* Foo::operator new [](size_t n) { return nullptr; }", "Foo::operator new[]"),
            ("Foo::Foo() : x{\n0\n}\n{}", "Foo::Foo"),
        ],
    )
    def test_reviewed_cpp_edge_cases(self, declaration: str, name: str) -> None:
        anchor = parse_address_anchors("// ADDRESS: APP 0x4000\n" + declaration)[0]
        assert anchor.name == name
        if name == "Foo::Foo":
            assert anchor.prototype == "Foo::Foo() : x{ 0 }"

    @pytest.mark.parametrize("second", ["", "// ADDRESS: APP 0x4000\n"])
    def test_refuses_conflicting_symbol_comments(self, second: str) -> None:
        source = "// ADDRESS: APP 0x4000\n// SYMBOL: _first\n" + second
        with pytest.raises(ValueError, match="conflicting SYMBOL"):
            parse_address_anchors(source + "// SYMBOL: _second\nvoid f(void) {}\n")

    def test_symbol_with_custom_address_pattern(self) -> None:
        from rebrew.config import AddressCommentFormat
        from rebrew.metadata.anchors import metadata_comments

        syntax = AddressCommentFormat(
            regex=r"NATIVE (?P<module>[A-Z]+)@(?P<va>0x[0-9a-fA-F]+)",
            template="/* NATIVE $module@$va */",
        )
        source = "/* NATIVE APP@0x4000 */\n// SYMBOL: _f\nvoid f(void) {}\n"
        assert metadata_comments(source) == [(2, "SYMBOL")]
        assert metadata_comments(source, syntax=syntax) == []
        assert parse_address_anchors(source, syntax=syntax)[0].symbol == "_f"
