"""Complete decompiler validation has no GA population size limit."""

from typing import Any

import pytest

from rebrew.c_syntax.parser import function_source_error
from rebrew.matching.llm_seed import MAX_SEED_CHARS, valid_c_source


def _large_body() -> str:
    return "int f(void) { int n=0;" + "n += 1;\n" * 1500 + "return n; }"


class TestCompleteFunctionValidation:
    def test_large_body_is_complete_but_not_a_population_seed(self) -> None:
        body = _large_body()
        assert len(body) > MAX_SEED_CHARS
        assert function_source_error(body, expect_name="f") is None
        assert not valid_c_source(body)

    @pytest.mark.parametrize(
        ("prefix", "suffix", "name", "reason"),
        [
            ('#include "untrusted.h"\n', "", "f", "preprocessor directives are not allowed"),
            (
                "",
                "\nint other(void) { return 1; }",
                "f",
                "expected exactly one function definition",
            ),
            ("", "", "different", "expected function 'different', got 'f'"),
            ("int extra;\n", "", "f", "unexpected top-level code beside the function"),
            ("", "\nnot C {{{", "f", "C syntax contains parser errors"),
        ],
    )
    def test_large_body_retains_structural_and_identity_checks(
        self, prefix: str, suffix: str, name: str, reason: str
    ) -> None:
        # Exact equality, not substring: a wrong-branch error that merely
        # mentions the reason word would pass a membership check.
        assert function_source_error(prefix + _large_body() + suffix, expect_name=name) == reason

    def test_oversized_seed_is_rejected_before_the_parser(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from rebrew.c_syntax import parser as c_parser

        def _unexpected(*args: Any, **kwargs: Any) -> None:
            raise AssertionError("oversized population seed reached the parser")

        monkeypatch.setattr(c_parser, "function_source_error", _unexpected)
        assert not valid_c_source(_large_body())

    @pytest.mark.parametrize("literal", ["asm", "_Pragma(hi)", "__declspec(naked)", "//", "/*"])
    def test_literals_do_not_become_operators(self, literal: str) -> None:
        source = f'int f(void) {{ const char *s="{literal}"; return s != 0; }}'
        assert function_source_error(source, expect_name="f") is None

    @pytest.mark.parametrize(
        "source",
        [
            'int f(void) { const char *a="//"; __declspec(align(16)) int n=0; return n; }',
            'int f(void) { const char *a="/*"; __declspec(naked) int n; const char *b="*/"; return 0; }',
        ],
    )
    def test_string_comment_delimiters_cannot_hide_attributes(self, source: str) -> None:
        assert function_source_error(source) == "unexpected compiler attributes"

    def test_surrogateescape_source_is_accepted(self) -> None:
        legacy = chr(0xDCE9)  # cp1252 byte via read_compile_source surrogateescape
        assert (
            function_source_error(f"int f(void) {{ return 0; }} // Caf{legacy}", expect_name="f")
            is None
        )
        src_legacy = 'int f(void) { const char *s = "Caf' + legacy + '"; return 0; }'
        assert function_source_error(src_legacy, expect_name="f") is None

    @pytest.mark.parametrize(
        "declaration", ["int shadow;", "int shadow=7;", "extern int shadow=7;"]
    )
    def test_extra_storage_requires_ownership_review(self, declaration: str) -> None:
        assert (
            function_source_error(
                declaration + "int f(void) { return 0; }", allow_declarations=True
            )
            == "additional storage definitions are not allowed; use extern declarations"
        )
